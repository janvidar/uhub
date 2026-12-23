/*
 * uhub - A tiny ADC p2p connection hub
 * Copyright (C) 2007-2026, Jan Vidar Krey
 *
 * This program is free software; you can redistribute it and/or modify
 * it under the terms of the GNU General Public License as published by
 * the Free Software Foundation; either version 3 of the License, or
 * (at your option) any later version.
 *
 * This program is distributed in the hope that it will be useful,
 * but WITHOUT ANY WARRANTY; without even the implied warranty of
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
 * GNU General Public License for more details.
 *
 * You should have received a copy of the GNU General Public License
 * along with this program.  If not, see <https://www.gnu.org/licenses/>.
 *
 */

#include "system.h"
#include "uhub_limits.h"
#include "util/config_token.h"
#include "util/list.h"
#include "util/log.h"
#include "util/memory.h"
#include "util/misc.h"
#include "core/config.h"
#include "core/hub.h"
#include "core/plugincallback.h"
#include "core/pluginloader.h"

#include "plugin_api/handle.h"

#ifdef HAVE_DLOPEN
#include <sys/stat.h> /* stat(), S_ISREG, S_IWGRP/S_IWOTH for the plugin perm check */
#endif

struct plugin_callback_data;

struct plugin_hub_internals* get_internals(struct plugin_handle* handle)
{
	/* Checked unconditionally (not just via uhub_assert, which is a no-op under
	   -DNDEBUG): a NULL here would otherwise be a release-build crash. */
	if (!handle || !handle->handle || !handle->handle->internals)
		return NULL;
	return (struct plugin_hub_internals*) handle->handle->internals;
}

#ifdef HAVE_DLOPEN
/* Whoever owns the hub's executable can make it do anything already. Covers a hub
   run as root, or as an account of its own, from somebody's build directory. */
static int plugin_owner_is_trusted(uid_t uid)
{
	struct stat st;
	Dl_info self;

	if (uid == 0 || uid == geteuid())
		return 1;
	if (stat("/proc/self/exe", &st) == 0)
		return st.st_uid == uid;
	return dladdr((void*) &plugin_open, &self) && self.dli_fname && strchr(self.dli_fname, '/')
		&& stat(self.dli_fname, &st) == 0 && st.st_uid == uid;
}

/*
 * The plugin is loaded into the hub's own address space, so a .so that anybody
 * but its owner can rewrite, or exchange for another, is a local code-execution
 * vector. Returns the real path to load it by -- the file that was looked at,
 * whatever becomes of a symbolic link on the way there -- or NULL.
 */
static char* plugin_check_file(const char* filename)
{
	struct stat st;
	struct stat dir_st;
	char* path = realpath(filename, NULL);
	char* dir = NULL;
	const char* reason = NULL;

	if (!path || stat(path, &st) != 0)
	{
		LOG_ERROR("Unable to stat plugin %s: %s", filename, strerror(errno));
		free(path);
		return NULL;
	}

	dir = hub_strdup(path);
	*(strrchr(dir, '/') + 1) = '\0'; /* realpath() is absolute */

	if (!S_ISREG(st.st_mode))
		reason = "not a regular file";
	else if (st.st_mode & (S_IWGRP | S_IWOTH))
		reason = "it is group- or world-writable";
	else if (!plugin_owner_is_trusted(st.st_uid))
		reason = "it is owned by neither root, the hub's user nor the owner of the hub's executable";
	else if (stat(dir, &dir_st) != 0)
		reason = "its directory cannot be examined";
	else if ((dir_st.st_mode & (S_IWGRP | S_IWOTH)) && !(dir_st.st_mode & S_ISVTX))
		reason = "its directory is group- or world-writable";
	else if (!plugin_owner_is_trusted(dir_st.st_uid))
		reason = "its directory is owned by neither root, the hub's user nor the owner of the hub's executable";
	hub_free(dir);

	if (reason)
	{
		LOG_ERROR("Refusing to load plugin %s: %s.", filename, reason);
		free(path);
		return NULL;
	}
	return path;
}
#endif

struct uhub_plugin* plugin_open(const char* filename)
{
	struct uhub_plugin* plugin;
#ifdef HAVE_DLOPEN
	char* path;
#endif
	LOG_PLUGIN("plugin_open: \"%s\"", filename);

#ifdef HAVE_DLOPEN
	path = plugin_check_file(filename);
	if (!path)
		return 0;
#endif

	plugin = (struct uhub_plugin*) hub_malloc_zero(sizeof(struct uhub_plugin));
	if (!plugin)
	{
		return 0;
	}

#ifdef HAVE_DLOPEN
	plugin->handle = dlopen(path, RTLD_LAZY);
	free(path);
#else
	plugin->handle = LoadLibraryExA(filename, NULL, 0);
#endif

	if (!plugin->handle)
	{
#ifdef HAVE_DLOPEN
		LOG_ERROR("Unable to open plugin %s: %s", filename, dlerror());
#else
		LOG_ERROR("Unable to open plugin %s: %d", filename, GetLastError());
#endif
		hub_free(plugin);
		return 0;
	}

	plugin->filename = hub_strdup(filename);
	if (!plugin->filename)
	{
		LOG_ERROR("Unable to allocate memory for plugin filename");
#ifdef HAVE_DLOPEN
		dlclose(plugin->handle);
#else
		FreeLibrary((HMODULE) plugin->handle);
#endif
		hub_free(plugin);
		return 0;
	}

	plugin->internals = hub_malloc_zero(sizeof(struct plugin_hub_internals));
	if (!plugin->internals)
	{
		LOG_ERROR("Unable to allocate memory for plugin internals");
#ifdef HAVE_DLOPEN
		dlclose(plugin->handle);
#else
		FreeLibrary((HMODULE) plugin->handle);
#endif
		hub_free(plugin->filename);
		hub_free(plugin);
		return 0;
	}

	return plugin;
}

void plugin_close(struct uhub_plugin* plugin, struct plugin_handle* handle)
{
	struct plugin_hub_internals* internals = (struct plugin_hub_internals*) plugin->internals;

	LOG_PLUGIN("plugin_close: \"%s\"", plugin->filename);
	/* The callback data belongs to the plugin handle, not to the shared
	   object: plugin->handle is the dlopen() handle. It does not exist yet if
	   the load failed before the handle was set up. */
	if (internals && internals->callback_data)
		plugin_callback_data_destroy(handle, internals->callback_data);
	hub_free(internals);
	plugin->internals = NULL;

	if (plugin->handle)
	{
#ifdef HAVE_DLOPEN
		dlclose(plugin->handle);
#else
		FreeLibrary((HMODULE) plugin->handle);
#endif
	}
	hub_free(plugin->filename);
	hub_free(plugin);
}

void* plugin_lookup_symbol(struct uhub_plugin* plugin, const char* symbol)
{
#ifdef HAVE_DLOPEN
	void* addr = dlsym(plugin->handle, symbol);
	return addr;
#else
	FARPROC addr = GetProcAddress((HMODULE) plugin->handle, symbol);
	return (void*) addr;
#endif
}



struct plugin_handle* plugin_load(const char* filename, const char* config, struct hub_info* hub)
{
	plugin_register_f register_f;
	plugin_unregister_f unregister_f;
	int ret;
	struct plugin_handle* handle;
	struct uhub_plugin* plugin = plugin_open(filename);

	if (!plugin)
		return NULL;

	handle = (struct plugin_handle*) hub_malloc_zero(sizeof(struct plugin_handle));
	if (!handle)
	{
		plugin_close(plugin, NULL);
		return NULL;
	}

	handle->handle = plugin;
	register_f = plugin_lookup_symbol(plugin, "plugin_register");
	unregister_f = plugin_lookup_symbol(plugin, "plugin_unregister");

	// register hub internals
	struct plugin_hub_internals* internals = (struct plugin_hub_internals*) plugin->internals;
	internals->unregister = unregister_f;
	internals->hub = hub;
	internals->callback_data = plugin_callback_data_create();

	// setup callback functions, where the plugin can contact the hub.
	plugin_register_callback_functions(handle);

	if (register_f && unregister_f)
	{
		ret = register_f(handle, config);
		if (ret == 0)
		{
			/* Accept any ABI in [MIN, current]. struct plugin_funcs is unchanged
			   across those versions, so an older plugin's (<=) table is
			   forward-compatible; a table larger than ours means a newer plugin
			   against an older hub, which we must reject. */
			if (handle->plugin_api_version >= PLUGIN_API_VERSION_MIN
				&& handle->plugin_api_version <= PLUGIN_API_VERSION
				&& handle->plugin_funcs_size <= sizeof(struct plugin_funcs))
			{
				LOG_INFO("Loaded plugin: %s: %s, version %s.", filename, handle->name, handle->version);
				LOG_PLUGIN("Plugin API version: %d (func table size: " PRINTF_SIZE_T ")", handle->plugin_api_version, handle->plugin_funcs_size);
				return handle;
			}
			else
			{
				LOG_ERROR("Unable to load plugin: %s - API version mismatch", filename);
				/* plugin_register() succeeded, so the plugin allocated its state
				   (handle->ptr) and may have registered commands. Undo that with
				   its own unregister before we tear the handle down, mirroring the
				   normal plugin_unload path -- otherwise handle->ptr leaks. */
				unregister_f(handle);
				plugin_unregister_callback_functions(handle);
			}
		}
		else
		{
			LOG_ERROR("Unable to load plugin: %s - Failed to initialize: %s", filename, handle->error_msg);
		}
	}

	plugin_close(plugin, handle);
	hub_free(handle);
	return NULL;
}

void plugin_unload(struct plugin_handle* plugin)
{
	struct plugin_hub_internals* internals = get_internals(plugin);
	if (internals)
	{
		/* Run this plugin's per-user cleanups while its code and state are still
		   valid: before unregister frees handle->ptr and before dlclose unmaps
		   the cleanup callbacks. */
		if (internals->hub)
			plugin_user_data_purge_owner(internals->hub, plugin);
		if (internals->unregister)
			internals->unregister(plugin);
	}
	plugin_unregister_callback_functions(plugin);
	plugin_close(plugin->handle, plugin);
	hub_free(plugin);
}

/*
 * Is the given plugin path absolute? A relative path is resolved against the
 * configured plugin_dir (if any); an absolute one is always used verbatim.
 */
static int plugin_path_is_absolute(const char* path)
{
#ifdef HAVE_DLOPEN
	return path[0] == '/';
#else
	/* Windows: "\foo", "/foo" or a drive-qualified path such as "C:\foo". */
	if (path[0] == '\\' || path[0] == '/')
		return 1;
	if (path[0] && path[1] == ':')
		return 1;
	return 0;
#endif
}

/*
 * The module extension differs per platform, so the binary distributions name
 * plugins without one ("mod_topic") and let the loader supply it. That way a
 * single plugins.conf works everywhere. A name that already carries an
 * extension is used exactly as written, so configs naming mod_topic.so keep
 * loading unchanged.
 */
#ifdef HAVE_DLOPEN
#define PLUGIN_EXTENSION ".so"
#else
#define PLUGIN_EXTENSION ".dll"
#endif

/* Returns a newly allocated copy of name, extension appended if it had none. */
static char* plugin_add_extension(const char* name)
{
	const char* base = name;
	const char* p;
	const char* ext = "";
	char* full;
	size_t len;

	for (p = name; *p; p++)
		if (*p == '/' || *p == '\\')
			base = p + 1;

	/* Only the last path component decides: a directory may contain dots. */
	if (!strchr(base, '.'))
		ext = PLUGIN_EXTENSION;

	len = strlen(name) + strlen(ext) + 1;
	full = hub_malloc(len);
	if (!full)
		return NULL;
	snprintf(full, len, "%s%s", name, ext);
	return full;
}

/* Join a directory and a plugin name, inserting a separator if needed. */
static char* plugin_join_path(const char* dir, const char* name)
{
	size_t dlen = strlen(dir);
	int need_sep = (dlen > 0 && dir[dlen - 1] != '/' && dir[dlen - 1] != '\\');
	size_t len = dlen + (need_sep ? 1 : 0) + strlen(name) + 1;
	char* full = hub_malloc(len);
	if (!full)
		return NULL;
	snprintf(full, len, need_sep ? "%s/%s" : "%s%s", dir, name);
	return full;
}

static int plugin_parse_line(char* line, int line_count, void* ptr_data)
{
	(void) line_count;
	struct hub_info* hub = (struct hub_info*) ptr_data;
	struct uhub_plugins* handle = hub->plugins;
	struct cfg_tokens* tokens = cfg_tokenize(line);
	struct plugin_handle* plugin;
	char *directive, *soname, *params;

	if (cfg_token_count(tokens) == 0)
	{
		cfg_tokens_free(tokens);
		return 0;
	}

	if (cfg_token_count(tokens) < 2)
	{
		cfg_tokens_free(tokens);
		return -1;
	}

	directive = cfg_token_get_first(tokens);
	soname    = cfg_token_get_next(tokens);
	params    = cfg_token_get_next(tokens);

	/*
	 * "plugin_dir <path>" sets the base directory prepended to any subsequent
	 * plugin given by a relative soname. It applies to plugin directives that
	 * follow it in the file, so place it before them.
	 */
	if (strcmp(directive, "plugin_dir") == 0 && soname && *soname)
	{
		hub_free(handle->plugin_dir);
		handle->plugin_dir = hub_strdup(soname);
		cfg_tokens_free(tokens);
		return handle->plugin_dir ? 0 : -1;
	}

	if (strcmp(directive, "plugin") == 0 && soname && *soname)
	{
		char* named = plugin_add_extension(soname);
		char* resolved = NULL;
		const char* path;

		if (!named)
		{
			cfg_tokens_free(tokens);
			return -1;
		}
		path = named;

		if (handle->plugin_dir && !plugin_path_is_absolute(named))
		{
			resolved = plugin_join_path(handle->plugin_dir, named);
			if (!resolved)
			{
				hub_free(named);
				cfg_tokens_free(tokens);
				return -1;
			}
			path = resolved;
		}

		if (!params)
			params = "";

		LOG_PLUGIN("Load plugin: \"%s\", params=\"%s\"", path, params);
		plugin = plugin_load(path, params, hub);
		hub_free(resolved);
		hub_free(named);
		if (plugin)
		{
			list_append(handle->loaded, plugin);
			cfg_tokens_free(tokens);
			return 0;
		}
	}

	cfg_tokens_free(tokens);
	return -1;
}

static void plugin_unload_ptr(void* ptr);

/*
 * The plugin set a hub runs when no plugins configuration file is given.
 *
 * Without an authentication plugin no account can ever hold a credential, so
 * a hub with no plugins is one nobody can administer -- every operator and
 * admin command is unreachable. Making that the out-of-the-box state meant a
 * fresh install was never usable until a plugins file had been written, so the
 * hub now carries a default set and plugins.conf is purely an override.
 *
 * Only plugins that work with no data files of their own belong here.
 * mod_welcome needs a motd/rules file that may not exist, mod_selfregister
 * lets any guest claim any free nick, and mod_chat_only / mod_flood and the
 * rest encode policy a hub has to opt into -- none of those can be a default.
 * mod_auth_sqlite is included because SQLite creates the database on open, and
 * mod_logging logs to syslog rather than a path that may not be writable.
 */
struct plugin_default
{
	const char* name;   /* Bare name; the loader supplies the extension. */
	const char* params;
	const char* accounts; /* Account database, if the plugin keeps one. */
};

static const struct plugin_default default_plugins[] = {
	{ "mod_auth_sqlite",  "file=" UHUB_STATE_DIR "/users.db", UHUB_STATE_DIR "/users.db" },
#ifndef WIN32
	{ "mod_logging",      "syslog=true", NULL },
#endif
	{ "mod_topic",        "", NULL },
	{ "mod_chat_history", "", NULL },
	{ "mod_ucmd",         "", NULL },
	{ "mod_users",        "", NULL },
};

/*
 * Loads the built-in plugin set. Unlike a configured plugins file, a default
 * that fails to load is reported and skipped rather than taken as fatal: the
 * operator did not ask for these by name, and killing a hub over a default is
 * exactly the failure this set exists to avoid.
 *
 * The exception is the auth plugin when its database exists. Without it every
 * registered nick is free for a guest to take without a password, and every ban
 * in the database is lifted, so that is a failure (-1). With no database there
 * are no accounts to protect.
 */
static int plugin_load_defaults(struct hub_info* hub)
{
	struct uhub_plugins* handle = hub->plugins;
	size_t i;

	LOG_INFO("No plugin configuration file given, loading default plugins from %s.", UHUB_PLUGIN_DIR);

	for (i = 0; i < (sizeof(default_plugins) / sizeof(default_plugins[0])); i++)
	{
		const struct plugin_default* def = &default_plugins[i];
		struct plugin_handle* plugin;
		char* named = plugin_add_extension(def->name);
		char* path;

		if (!named)
			continue;

		path = plugin_join_path(UHUB_PLUGIN_DIR, named);
		hub_free(named);
		if (!path)
			continue;

		LOG_PLUGIN("Load default plugin: \"%s\", params=\"%s\"", path, def->params);
		plugin = plugin_load(path, def->params, hub);
		hub_free(path);

		if (plugin)
			list_append(handle->loaded, plugin);
		else if (def->accounts && plugin_data_exists(def->accounts))
		{
			LOG_FATAL("Default plugin \"%s\" could not be loaded, but \"%s\" exists: without it, registered "
				"nicks could be used without a password. Check that the user the hub runs as owns the file.",
				def->name, def->accounts);
			return -1;
		}
		else
			LOG_WARN("Skipping default plugin \"%s\" -- it could not be loaded.", def->name);
	}
	return 0;
}

int plugin_data_exists(const char* file)
{
	struct stat st;
	return stat(file, &st) == 0 || (errno != ENOENT && errno != ENOTDIR);
}

/*
 * Reports the plugins the hub would run for this configuration, without
 * loading anything. Used by the -C / -s command line options so that the
 * effective plugin set is answerable without starting the hub.
 */
void plugin_dump_effective(struct hub_config* config)
{
	size_t i;

	if (config && *config->file_plugins)
	{
		fprintf(stdout, "# plugins: from %s\n", config->file_plugins);
		return;
	}

	if (config && !config->plugin_defaults)
	{
		fprintf(stdout, "# plugins: none (plugin_defaults is disabled)\n");
		return;
	}

	fprintf(stdout, "# plugins: built-in defaults, from %s\n", UHUB_PLUGIN_DIR);
	for (i = 0; i < (sizeof(default_plugins) / sizeof(default_plugins[0])); i++)
		fprintf(stdout, "#   %s %s\n", default_plugins[i].name, default_plugins[i].params);
}

/* Take back the plugins loaded before one that failed. */
static void plugin_initialize_undo(struct hub_info* hub)
{
	/* The list holds fully-loaded plugin_handle*; they must go through
	   plugin_unload (unregister + dlclose + free filename/internals), not
	   a plain hub_free_handle which would leak the library handle and skip
	   each plugin's unregister. */
	list_clear(hub->plugins->loaded, plugin_unload_ptr);
	list_destroy(hub->plugins->loaded);
	hub->plugins->loaded = 0;
	hub_free(hub->plugins->plugin_dir);
	hub->plugins->plugin_dir = NULL;
}

int plugin_initialize(struct hub_config* config, struct hub_info* hub)
{
	int ret;

	hub->plugins->loaded = list_create();
	if (!hub->plugins->loaded)
		return -1;

	if (!config)
		return 0;

	if (*config->file_plugins)
	{
		ret = file_read_lines(config->file_plugins, hub, &plugin_parse_line);
		if (ret == -1)
		{
			plugin_initialize_undo(hub);
			return -1;
		}

		/* -2 means the file itself is missing. Falling back to the defaults
		   beats the silent zero-plugin hub that used to result, which looked
		   like it had started correctly but had no working authentication. */
		if (ret != -2)
			return 0;

		LOG_WARN("Plugin configuration file \"%s\" is missing, falling back to the default plugins.",
			config->file_plugins);
	}

	if (config->plugin_defaults && plugin_load_defaults(hub) < 0)
	{
		plugin_initialize_undo(hub);
		return -1;
	}

	return 0;
}

static void plugin_unload_ptr(void* ptr)
{
	struct plugin_handle* plugin = (struct plugin_handle*) ptr;
	plugin_unload(plugin);
}


void plugin_shutdown(struct uhub_plugins* handle)
{
	list_clear(handle->loaded, plugin_unload_ptr);
	list_destroy(handle->loaded);
	hub_free(handle->plugin_dir);
	handle->plugin_dir = NULL;
}

// Used internally only
struct hub_info* plugin_get_hub(struct plugin_handle* plugin)
{
	struct plugin_hub_internals* data = get_internals(plugin);
	return data ? data->hub : NULL;
}

int plugin_is_loaded_api(struct hub_info* hub, const char* soname, size_t min_api)
{
	struct plugin_handle* plugin;
	size_t len = strlen(soname);

	if (!hub->plugins || !hub->plugins->loaded)
		return 0;

	LIST_FOREACH(struct plugin_handle*, plugin, hub->plugins->loaded,
	{
		const char* fn = plugin->handle ? plugin->handle->filename : NULL;
		const char* base;
		const char* p;

		if (!fn)
			continue;

		/* Reduce the stored path to its basename. */
		base = fn;
		for (p = fn; *p; p++)
			if (*p == '/' || *p == '\\')
				base = p + 1;

		/* Match the soname, ignoring any ".so"/".dll" extension. */
		if (strncmp(base, soname, len) == 0 && (base[len] == '\0' || base[len] == '.')
			&& plugin->plugin_api_version >= min_api)
			return 1;
	});
	return 0;
}

int plugin_is_loaded(struct hub_info* hub, const char* soname)
{
	return plugin_is_loaded_api(hub, soname, 0);
}

