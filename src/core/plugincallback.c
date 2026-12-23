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

#include "util/log.h"
#include "util/list.h"
#include "util/memory.h"
#include "adc/message.h"
#include "network/backend.h"
#include "network/tls.h"
#include "util/misc.h"
#include "core/auth.h"
#include "core/commands.h"
#include "core/config.h"
#include "core/hub.h"
#include "core/ioqueue.h"
#include "core/plugincallback.h"
#include "core/plugininvoke.h"
#include "core/pluginloader.h"
#include "core/route.h"
#include "core/usermanager.h"
#include "plugin_api/command_api.h"

/* A command a plugin registered: the hub's own entry, and the plugin's handle
   that dispatch calls through. Owned by the hub, so a command the plugin never
   removed can still be dropped at unload without touching plugin memory, which
   its unregister has usually freed by then. */
struct plugin_command_record
{
	struct command_handle* command;
	struct plugin_command_handle* cmdh;
};

struct plugin_callback_data
{
	struct linked_list* commands; /* struct plugin_command_record */
	/* Every user holding a per-user data entry owned by this plugin, logged in
	   or not, so the entries can all be released when the plugin is unloaded.
	   The user list would miss a user still logging in, or one that has left
	   it but is not destroyed yet. */
	struct linked_list* users;
};

static struct plugin_callback_data* get_callback_data(struct plugin_handle* plugin)
{
	struct plugin_hub_internals* internals = get_internals(plugin);
	return internals ? internals->callback_data : NULL;
}

/*
 * struct plugin_command remains a layout-compatible "view" of hub_command (a
 * prefix of it), and the conversions below are the single place that relies on
 * that, guarded by static assertions so that reordering a member fails the
 * build rather than corrupting memory at runtime.
 *
 * struct plugin_user is NOT such a view: since plugin API version 8 it is
 * opaque to plugins, which reach its properties through the hub.get_user_*
 * accessors further down. The cast is a plain handle conversion and hub_user's
 * layout is free to change, so no assertions are needed here.
 */
_Static_assert(offsetof(struct plugin_command, message) == offsetof(struct hub_command, message), "plugin_command/hub_command layout mismatch");
_Static_assert(offsetof(struct plugin_command, prefix)  == offsetof(struct hub_command, prefix),  "plugin_command/hub_command layout mismatch");
_Static_assert(offsetof(struct plugin_command, args)    == offsetof(struct hub_command, args),    "plugin_command/hub_command layout mismatch");

/* cbfunc_command_arg_next casts the public arg-type enum straight to the internal
   one, so their shared values must stay numerically identical. The offset asserts
   above catch struct reordering; these catch enum reordering. */
_Static_assert((int) plugin_cmd_arg_type_integer     == (int) type_integer,     "command arg-type enum mismatch");
_Static_assert((int) plugin_cmd_arg_type_string      == (int) type_string,      "command arg-type enum mismatch");
_Static_assert((int) plugin_cmd_arg_type_user        == (int) type_user,        "command arg-type enum mismatch");
_Static_assert((int) plugin_cmd_arg_type_address     == (int) type_address,     "command arg-type enum mismatch");
_Static_assert((int) plugin_cmd_arg_type_range       == (int) type_range,       "command arg-type enum mismatch");
_Static_assert((int) plugin_cmd_arg_type_credentials == (int) type_credentials, "command arg-type enum mismatch");

static struct hub_user* as_hub_user(struct plugin_user* user)
{
	return (struct hub_user*) user;
}

static struct plugin_user* as_plugin_user(struct hub_user* user)
{
	return (struct plugin_user*) user;
}

static struct hub_command* as_hub_command(struct plugin_command* cmd)
{
	return (struct hub_command*) cmd;
}

static struct plugin_command* as_plugin_command(struct hub_command* cmd)
{
	return (struct plugin_command*) cmd;
}

static int plugin_command_dispatch(struct command_base* cbase, struct hub_user* user, struct hub_command* cmd)
{
	(void) cbase;
	struct plugin_handle* plugin = (struct plugin_handle*) cmd->ptr;
	struct plugin_callback_data* data = get_callback_data(plugin);
	struct plugin_command_record* rec;
	struct plugin_user* puser = as_plugin_user(user);
	struct plugin_command* pcommand = as_plugin_command(cmd);

	LOG_PLUGIN("plugin_command_dispatch: cmd=%s", cmd->prefix);

	if (!data)
		return 0;

	LIST_FOREACH(struct plugin_command_record*, rec, data->commands,
	{
		if (strcmp(rec->cmdh->prefix, cmd->prefix) == 0)
			return rec->cmdh->handler(plugin, puser, pcommand);
	});
	return 0;
}

static int cbfunc_send_message(struct plugin_handle* plugin, struct plugin_user* user, const char* message)
{
	char* buffer;
	if (!user || !message)
		return 0;
	buffer = adc_msg_escape(message);
	if (!buffer)
		return 0;
	struct adc_message* command = adc_msg_construct(ADC_CMD_IMSG, strlen(buffer) + 6);
	if (!command)
	{
		hub_free(buffer);
		return 0;
	}
	adc_msg_add_argument(command, buffer);
	route_to_user(plugin_get_hub(plugin), as_hub_user(user), command);
	adc_msg_free(command);
	hub_free(buffer);
	return 1;
}

static int cbfunc_user_supports_rich_text(struct plugin_handle* plugin, struct plugin_user* user)
{
	struct hub_info* hub = plugin_get_hub(plugin);
	if (!user)
		return 0;
	return hub->config->chat_rich_text && user_flag_get(as_hub_user(user), feature_rtf0) ? 1 : 0;
}

static int cbfunc_send_rich_message(struct plugin_handle* plugin, struct plugin_user* user, const char* message)
{
	char* buffer;
	struct adc_message* command;
	struct hub_info* hub = plugin_get_hub(plugin);

	if (!user || !message)
		return 0;

	/* The RT flag is only meaningful when the hub allows rich text and the
	 * client negotiated RTF0; otherwise send it as an ordinary message. */
	if (!hub->config->chat_rich_text || !user_flag_get(as_hub_user(user), feature_rtf0))
		return cbfunc_send_message(plugin, user, message);

	buffer = adc_msg_escape(message);
	if (!buffer)
		return 0;
	command = adc_msg_construct(ADC_CMD_IMSG, strlen(buffer) + 10);
	if (!command)
	{
		hub_free(buffer);
		return 0;
	}
	adc_msg_add_argument(command, buffer);
	adc_msg_add_named_argument(command, ADC_MSG_FLAG_RICH_TEXT, "1");
	route_to_user(hub, as_hub_user(user), command);
	adc_msg_free(command);
	hub_free(buffer);
	return 1;
}

static int cbfunc_send_broadcast(struct plugin_handle* plugin, const char* message)
{
	char* buffer;
	if (!message)
		return 0;
	buffer = adc_msg_escape(message);
	if (!buffer)
		return 0;
	struct adc_message* command = adc_msg_construct(ADC_CMD_IMSG, strlen(buffer) + 6);
	if (!command)
	{
		hub_free(buffer);
		return 0;
	}
	adc_msg_add_argument(command, buffer);
	route_to_all(plugin_get_hub(plugin), command);
	adc_msg_free(command);
	hub_free(buffer);
	return 1;
}

static int cbfunc_send_chat(struct plugin_handle* plugin, enum auth_credentials low, enum auth_credentials high, const char* message)
{
	struct hub_info* hub = plugin_get_hub(plugin);
	struct adc_message* command;
	struct hub_user* user;
	struct node* cursor;
	char* buffer;
	int sent = 0;

	if (!message || !hub->users)
		return 0;

	buffer = adc_msg_escape(message);
	if (!buffer)
		return 0;
	command = adc_msg_construct(ADC_CMD_IMSG, strlen(buffer) + 6);
	if (!command)
	{
		hub_free(buffer);
		return 0;
	}
	adc_msg_add_argument(command, buffer);
	LIST_FOREACH_SAFE(struct hub_user*, user, hub->users->list, cursor,
	{
		if (user_is_remote(user) || !user_is_logged_in(user))
			continue;
		if (user->credentials < low || user->credentials > high)
			continue;
		route_to_user(hub, user, command);
		sent++;
	});
	adc_msg_free(command);
	hub_free(buffer);
	return sent;
}

static int cbfunc_send_status(struct plugin_handle* plugin, struct plugin_user* user, int code, const char* message)
{
	char code_str[4];
	char* buffer;
	if (!user || !message)
		return 0;
	buffer = adc_msg_escape(message);
	if (!buffer)
		return 0;
	struct adc_message* command = adc_msg_construct(ADC_CMD_ISTA, strlen(buffer) + 10);
	if (!command)
	{
		hub_free(buffer);
		return 0;
	}
	snprintf(code_str, sizeof(code_str), "%03d", code);
	adc_msg_add_argument(command, code_str);
	adc_msg_add_argument(command, buffer);
	route_to_user(plugin_get_hub(plugin), as_hub_user(user), command);
	adc_msg_free(command);
	hub_free(buffer);
	return 1;
}

static int cbfunc_send_user_command(struct plugin_handle* plugin, struct plugin_user* user, const char* name, int context, const char* command)
{
	char* esc_name;
	if (!user || !name)
		return 0;

	/* ICMD is only meaningful to a client that negotiated UCMD. Others would
	 * discard it, so sending is pure waste -- one message per registered
	 * command on every login. Gated here rather than in the plugin because the
	 * plugin ABI does not expose per-user feature flags. */
	if (!user_flag_get(as_hub_user(user), feature_ucmd))
		return 0;

	esc_name = adc_msg_escape(name);
	if (!esc_name)
		return 0;
	struct adc_message* msg = adc_msg_construct(ADC_CMD_ICMD, strlen(esc_name) + (command ? strlen(command) : 0) + 32);
	if (!msg)
	{
		hub_free(esc_name);
		return 0;
	}
	adc_msg_add_argument(msg, esc_name);                 /* positional: menu name (submenus split by '/') */
	if (command)
	{
		char* esc_cmd = adc_msg_escape(command);
		adc_msg_add_named_argument(msg, "TT", esc_cmd);  /* TT: the line the client sends when chosen */
		hub_free(esc_cmd);
	}
	if (context)
		adc_msg_add_named_argument_int(msg, "CT", context); /* CT: context bitfield (1=hub 2=user 4=search 8=file) */
	route_to_user(plugin_get_hub(plugin), as_hub_user(user), msg);
	adc_msg_free(msg);
	hub_free(esc_name);
	return 1;
}

static int cbfunc_user_disconnect(struct plugin_handle* plugin, struct plugin_user* user)
{
	if (!user)
		return -1;
	hub_disconnect_user(plugin_get_hub(plugin), as_hub_user(user), quit_kicked);
	return 0;
}

static int cbfunc_ban_user(struct plugin_handle* plugin, struct plugin_user* user, int seconds, const char* reason)
{
	struct hub_user* huser;
	time_t expiry;
	if (!user)
		return -1;
	huser = as_hub_user(user);
	/* Same path as the operator !ban: ban by cid+nick, disconnect, persist, and
	   propagate cluster-wide. seconds > 0 makes it a timed ban; 0 is permanent.
	   reason may be NULL. */
	expiry = (seconds > 0) ? time(NULL) + seconds : 0;
	hub_apply_ban(plugin_get_hub(plugin), huser->id.cid, huser->id.nick, expiry, reason, 1);
	return 0;
}

static int cbfunc_unban(struct plugin_handle* plugin, const char* target)
{
	return hub_apply_unban(plugin_get_hub(plugin), target, 1);
}

static int cbfunc_auth_get_user(struct plugin_handle* plugin, const char* nick, struct auth_info* out)
{
	struct auth_info* info = acl_get_access_info(plugin_get_hub(plugin), nick);
	if (!info)
		return 0;
	memcpy(out, info, sizeof(*out));
	hub_free(info);
	return 1;
}

static int cbfunc_auth_register_user(struct plugin_handle* plugin, struct auth_info* user)
{
	return acl_register_user(plugin_get_hub(plugin), user);
}

static int cbfunc_auth_update_user(struct plugin_handle* plugin, struct auth_info* user)
{
	return acl_update_user(plugin_get_hub(plugin), user);
}

static int cbfunc_auth_delete_user(struct plugin_handle* plugin, struct auth_info* user)
{
	if (!user)
		return 0;
	return acl_delete_user(plugin_get_hub(plugin), user->nickname);
}

struct auth_list_relay
{
	auth_list_users_callback callback;
	void* ptr;
	int count;
};

/* Storage plugins hand over whole records; the password stops here. */
static void auth_list_users_relay(const struct auth_info* user, void* ptr)
{
	struct auth_list_relay* relay = (struct auth_list_relay*) ptr;
	struct auth_info copy;

	memcpy(&copy, user, sizeof(copy));
	memset(copy.password, 0, sizeof(copy.password));
	relay->callback(&copy, relay->ptr);
	relay->count++;
}

static int cbfunc_auth_list_users(struct plugin_handle* plugin, auth_list_users_callback callback, void* ptr)
{
	struct auth_list_relay relay;

	if (!callback)
		return -1;

	relay.callback = callback;
	relay.ptr = ptr;
	relay.count = 0;
	if (!plugin_auth_list_users(plugin_get_hub(plugin), auth_list_users_relay, &relay))
		return -1;
	return relay.count;
}

static int cbfunc_command_add(struct plugin_handle* plugin, struct plugin_command_handle* cmdh)
{
	struct plugin_callback_data* data = get_callback_data(plugin);
	struct plugin_command_record* rec;
	struct command_handle* command;

	if (!data || !cmdh)
		return -1;

	command = (struct command_handle*) hub_malloc_zero(sizeof(struct command_handle));
	rec = (struct plugin_command_record*) hub_malloc_zero(sizeof(struct plugin_command_record));
	if (!command || !rec)
	{
		hub_free(command);
		hub_free(rec);
		return -1;
	}

	command->prefix = cmdh->prefix;
	command->length = cmdh->length;
	command->args = cmdh->args;
	command->cred = cmdh->cred;
	command->description = cmdh->description;
	command->origin = cmdh->origin;
	command->handler = plugin_command_dispatch;

	cmdh->internal_handle = command;
	rec->command = command;
	rec->cmdh = cmdh;
	list_append(data->commands, rec);
	command_add(plugin_get_hub(plugin)->commands, command, (void*) plugin);
	return 0;
}

static int cbfunc_command_del(struct plugin_handle* plugin, struct plugin_command_handle* cmdh)
{
	struct plugin_callback_data* data = get_callback_data(plugin);
	struct plugin_command_record* rec;
	struct plugin_command_record* found = NULL;

	if (!data || !cmdh)
		return -1;

	LIST_FOREACH(struct plugin_command_record*, rec, data->commands,
	{
		if (rec->cmdh == cmdh)
		{
			found = rec;
			break;
		}
	});
	if (!found)
		return -1;

	list_remove(data->commands, found);
	command_del(plugin_get_hub(plugin)->commands, found->command);
	hub_free(found->command);
	hub_free(found);
	cmdh->internal_handle = NULL;
	return 0;
}

struct command_foreach_data
{
	struct plugin_handle* plugin;
	hfunc_command_foreach_callback callback;
	void* ptr;
};

static void command_foreach_trampoline(struct command_handle* command, void* ptr)
{
	struct command_foreach_data* data = (struct command_foreach_data*) ptr;
	struct plugin_command_info info;

	info.prefix = command->prefix;
	info.args = command->args;
	info.cred = command->cred;
	info.description = command->description;
	info.origin = command->origin;

	data->callback(data->plugin, &info, data->ptr);
}

static void cbfunc_command_foreach(struct plugin_handle* plugin, enum auth_credentials credentials, hfunc_command_foreach_callback callback, void* ptr)
{
	struct command_foreach_data data;
	data.plugin = plugin;
	data.callback = callback;
	data.ptr = ptr;
	command_foreach(plugin_get_hub(plugin)->commands, credentials, command_foreach_trampoline, &data);
}

size_t cbfunc_command_arg_reset(struct plugin_handle* plugin, struct plugin_command* cmd)
{
	(void) plugin;
	return hub_command_arg_reset(as_hub_command(cmd));
}

struct plugin_command_arg_data* cbfunc_command_arg_next(struct plugin_handle* plugin, struct plugin_command* cmd, enum plugin_command_arg_type t)
{
	(void) plugin;
	return (struct plugin_command_arg_data*) hub_command_arg_next(as_hub_command(cmd), (enum hub_command_arg_type) t);
}

static size_t cbfunc_get_usercount(struct plugin_handle* plugin)
{
	struct hub_info* hub = plugin_get_hub(plugin);
	return hub->users->count;
}

/* Per-user plugin storage. Entries live on hub_user.plugin_data, at most one per
   owning plugin. */
struct plugin_user_data_entry
{
	struct plugin_handle* owner;
	void* data;
	plugin_user_data_free cleanup;
};

static struct plugin_user_data_entry* find_user_data_entry(struct hub_user* huser, struct plugin_handle* owner)
{
	struct plugin_user_data_entry* e;
	struct node* cur;
	if (!huser->plugin_data)
		return NULL;
	LIST_FOREACH_SAFE(struct plugin_user_data_entry*, e, huser->plugin_data, cur,
	{
		if (e->owner == owner)
			return e;
	});
	return NULL;
}

static void cbfunc_set_user_data(struct plugin_handle* plugin, struct plugin_user* user, void* data, plugin_user_data_free cleanup)
{
	struct hub_user* huser;
	struct plugin_user_data_entry* e;

	if (!user)
		return;
	huser = as_hub_user(user);
	e = find_user_data_entry(huser, plugin);

	if (e)
	{
		/* Replacing (or clearing) an existing value: run its cleanup first. */
		if (e->cleanup)
			e->cleanup(plugin, e->data);
		if (data)
		{
			e->data = data;
			e->cleanup = cleanup;
		}
		else
		{
			struct plugin_callback_data* cd = get_callback_data(plugin);
			list_remove(huser->plugin_data, e);
			hub_free(e);
			if (cd && cd->users)
				list_remove(cd->users, huser);
		}
		return;
	}

	if (!data)
		return;

	if (!huser->plugin_data)
	{
		huser->plugin_data = list_create();
		if (!huser->plugin_data)
			return;
	}

	e = (struct plugin_user_data_entry*) hub_malloc_zero(sizeof(*e));
	if (!e)
		return;
	e->owner = plugin;
	e->data = data;
	e->cleanup = cleanup;
	list_append(huser->plugin_data, e);
	{
		struct plugin_callback_data* cd = get_callback_data(plugin);
		if (cd && cd->users)
			list_append(cd->users, huser);
	}
}

static void* cbfunc_get_user_data(struct plugin_handle* plugin, struct plugin_user* user)
{
	struct plugin_user_data_entry* e;
	if (!user)
		return NULL;
	e = find_user_data_entry(as_hub_user(user), plugin);
	return e ? e->data : NULL;
}

static uint64_t cbfunc_get_user_connection_id(struct plugin_handle* plugin, struct plugin_user* user)
{
	(void) plugin;
	if (!user)
		return 0;
	return as_hub_user(user)->connection_id;
}

void plugin_user_data_destroy(struct hub_user* user)
{
	struct plugin_user_data_entry* e;
	if (!user || !user->plugin_data)
		return;
	while ((e = (struct plugin_user_data_entry*) list_get_first(user->plugin_data)))
	{
		struct plugin_callback_data* cd = get_callback_data(e->owner);
		if (e->cleanup)
			e->cleanup(e->owner, e->data);
		list_remove(user->plugin_data, e);
		hub_free(e);
		if (cd && cd->users)
			list_remove(cd->users, user);
	}
	list_destroy(user->plugin_data);
	user->plugin_data = NULL;
}

void plugin_user_data_purge_owner(struct hub_info* hub, struct plugin_handle* owner)
{
	struct plugin_callback_data* cd = get_callback_data(owner);
	struct hub_user* huser;
	(void) hub;
	if (!cd || !cd->users)
		return;
	/* The owner's own record of its users, not the hub's user list: an entry
	   left on a user that list does not hold would outlive the plugin, and its
	   cleanup would later run from unmapped code, with a freed owner that a
	   plugin loaded at the same address would then match. */
	while ((huser = (struct hub_user*) list_get_first(cd->users)))
	{
		struct plugin_user_data_entry* e = find_user_data_entry(huser, owner);
		list_remove(cd->users, huser);
		if (e)
		{
			if (e->cleanup)
				e->cleanup(owner, e->data);
			list_remove(huser->plugin_data, e);
			hub_free(e);
		}
	}
}

/*
 * Property accessors for the opaque struct plugin_user. Strings and the address
 * point straight into the hub's user record -- no copying, so they stay valid
 * only as long as the user does, which the plugin API documents as "for the
 * duration of the callback". A NULL user yields a harmless empty result so
 * plugins can chain accessors without guarding each one.
 */
static sid_t cbfunc_get_user_sid(struct plugin_handle* plugin, struct plugin_user* user)
{
	(void) plugin;
	return user ? as_hub_user(user)->id.sid : 0;
}

static const char* cbfunc_get_user_nick(struct plugin_handle* plugin, struct plugin_user* user)
{
	(void) plugin;
	return user ? as_hub_user(user)->id.nick : "";
}

static const char* cbfunc_get_user_cid(struct plugin_handle* plugin, struct plugin_user* user)
{
	(void) plugin;
	return user ? as_hub_user(user)->id.cid : "";
}

static const char* cbfunc_get_user_user_agent(struct plugin_handle* plugin, struct plugin_user* user)
{
	(void) plugin;
	return user ? as_hub_user(user)->id.user_agent : "";
}

static const struct ip_addr_encap* cbfunc_get_user_address(struct plugin_handle* plugin, struct plugin_user* user)
{
	(void) plugin;
	return user ? &as_hub_user(user)->id.addr : NULL;
}

static enum auth_credentials cbfunc_get_user_credentials(struct plugin_handle* plugin, struct plugin_user* user)
{
	(void) plugin;
	return user ? as_hub_user(user)->credentials : auth_cred_none;
}

static struct plugin_user* cbfunc_get_user_by_nick(struct plugin_handle* plugin, const char* nick)
{
	struct hub_info* hub = plugin_get_hub(plugin);
	struct hub_user* user;

	if (!nick || !hub->users)
		return NULL;

	user = uman_get_user_by_nick(hub->users, nick);
	if (!user)
	{
		/* The nick map is case-sensitive, account lookups are not. */
		struct hub_user* candidate;
		struct node* cursor;
		LIST_FOREACH_SAFE(struct hub_user*, candidate, hub->users->list, cursor,
		{
			if (strcasecmp(candidate->id.nick, nick) == 0)
			{
				user = candidate;
				break;
			}
		});
	}

	if (!user || user_is_remote(user))
		return NULL;
	return as_plugin_user(user);
}

static const char* cbfunc_get_tls_version(struct plugin_handle* plugin, struct plugin_user* user)
{
	(void) plugin;
	struct hub_user* huser = as_hub_user(user);

	/* No local socket: plaintext, or a remote user learned over federation. */
	if (!huser->connection || !net_con_is_ssl(huser->connection))
		return NULL;

	return net_ssl_get_tls_version(huser->connection);
}

static int cbfunc_user_supports_history(struct plugin_handle* plugin, struct plugin_user* user)
{
	(void) plugin;
	return user && user_flag_get(as_hub_user(user), feature_his0) ? 1 : 0;
}

static time_t cbfunc_get_user_history_since(struct plugin_handle* plugin, struct plugin_user* user)
{
	(void) plugin;
	if (!user || !user_flag_get(as_hub_user(user), feature_his0))
		return 0;
	return as_hub_user(user)->history_since;
}

static int cbfunc_send_history_line(struct plugin_handle* plugin, struct plugin_user* user, time_t when, const char* nick, const char* cid, const char* message, int flags)
{
	struct hub_info* hub = plugin_get_hub(plugin);
	struct hub_user* to;
	struct adc_message* command;
	char* text;
	char* who;

	if (!user || !message || !nick)
		return 0;
	to = as_hub_user(user);
	if (!user_flag_get(to, feature_his0))
		return 0;

	text = adc_msg_escape(message);
	who = adc_msg_escape(nick);
	if (!text || !who)
	{
		hub_free(text);
		hub_free(who);
		return 0;
	}

	command = adc_msg_construct(ADC_CMD_IMSG, strlen(text) + strlen(who) + (cid ? strlen(cid) : 0) + 64);
	if (!command)
	{
		hub_free(text);
		hub_free(who);
		return 0;
	}

	adc_msg_add_argument(command, text);
	adc_msg_add_timestamp(command, when);
	adc_msg_add_named_argument(command, ADC_MSG_FLAG_NICK, who);
	/* A client ID is base32, and anything else in its place is not one. */
	if (cid && *cid && strspn(cid, "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567") == strlen(cid))
		adc_msg_add_named_argument(command, ADC_MSG_FLAG_CID, cid);
	if (flags & PLUGIN_CHAT_ACTION)
		adc_msg_add_named_argument(command, ADC_MSG_FLAG_ACTION, "1");
	if ((flags & PLUGIN_CHAT_RICH_TEXT) && hub->config->chat_rich_text && user_flag_get(to, feature_rtf0))
		adc_msg_add_named_argument(command, ADC_MSG_FLAG_RICH_TEXT, "1");
	adc_msg_add_named_argument(command, ADC_MSG_FLAG_HISTORY, "1");

	route_to_user(hub, to, command);
	adc_msg_free(command);
	hub_free(text);
	hub_free(who);
	return 1;
}

static int cbfunc_send_history_end(struct plugin_handle* plugin, struct plugin_user* user, size_t count, int gap)
{
	struct hub_info* hub = plugin_get_hub(plugin);
	struct hub_user* to;
	struct adc_message* command;
	const char* value;

	if (!user)
		return 0;
	to = as_hub_user(user);
	if (!user_flag_get(to, feature_his0))
		return 0;

	command = adc_msg_construct(ADC_CMD_IHIS, 40);
	if (!command)
		return 0;

	value = uhub_ulltoa((uint64_t) count);
	adc_msg_add_named_argument(command, ADC_HIS_FLAG_COUNT, value ? value : "0");
	if (gap)
		adc_msg_add_named_argument(command, ADC_HIS_FLAG_GAP, "1");

	route_to_user(hub, to, command);
	adc_msg_free(command);
	return 1;
}

static time_t cbfunc_get_time(struct plugin_handle* plugin)
{
	struct hub_info* hub = plugin_get_hub(plugin);
	return hub && hub->chat_line_time ? hub->chat_line_time : net_get_time();
}

/* Half the hard send queue limit, less what is queued already: the other half is
   for what else a login brings (a motd, live chat) before the client reads. */
static size_t cbfunc_get_history_space(struct plugin_handle* plugin, struct plugin_user* user)
{
	size_t limit;
	size_t queued;

	if (!user || !as_hub_user(user)->send_queue)
		return 0;

	limit = get_max_send_queue(plugin_get_hub(plugin)) / 2;
	queued = ioq_send_get_bytes(as_hub_user(user)->send_queue);
	return queued < limit ? limit - queued : 0;
}

static char* cbfunc_get_hub_name(struct plugin_handle* plugin)
{
	struct hub_info* hub = plugin_get_hub(plugin);
	char* str_encoded = adc_msg_get_named_argument(hub->command_info, ADC_INF_FLAG_NICK);
	char* str = adc_msg_unescape(str_encoded);
	hub_free(str_encoded);
	return str;
}

static char* cbfunc_get_hub_description(struct plugin_handle* plugin)
{
	struct hub_info* hub = plugin_get_hub(plugin);
	char* str_encoded = adc_msg_get_named_argument(hub->command_info, ADC_INF_FLAG_DESCRIPTION);
	char* str = adc_msg_unescape(str_encoded);
	hub_free(str_encoded);
	return str;
}

static void cbfunc_set_hub_name(struct plugin_handle* plugin, const char* str)
{
	struct hub_info* hub = plugin_get_hub(plugin);
	struct adc_message* command;
	char* new_str = adc_msg_escape(str ? str : hub->config->hub_name);
	if (!new_str)
		return;

	adc_msg_replace_named_argument(hub->command_info, ADC_INF_FLAG_NICK, new_str);

	// Broadcast hub name
	command = adc_msg_construct(ADC_CMD_IINF, (strlen(new_str) + 8));
	if (command)
	{
		adc_msg_add_named_argument(command, ADC_INF_FLAG_NICK, new_str);
		route_to_all(hub, command);
		adc_msg_free(command);
	}
	hub_free(new_str);
}

static void cbfunc_set_hub_description(struct plugin_handle* plugin, const char* str)
{
	struct hub_info* hub = plugin_get_hub(plugin);
	char* new_str = adc_msg_escape(str ? str : hub->config->hub_description);
	if (!new_str)
		return;

	/* Update the local IINF + announce to local clients, and propagate the topic
	   to linked hubs so the whole logical hub shows the same description. */
	hub_update_description(hub, new_str, 1);

	hub_free(new_str);
}

void plugin_register_callback_functions(struct plugin_handle* handle)
{
	handle->hub.send_message = cbfunc_send_message;
	handle->hub.send_rich_message = cbfunc_send_rich_message;
	handle->hub.user_supports_rich_text = cbfunc_user_supports_rich_text;
	handle->hub.send_broadcast_message = cbfunc_send_broadcast;
	handle->hub.send_chat = cbfunc_send_chat;
	handle->hub.send_status_message = cbfunc_send_status;
	handle->hub.send_user_command = cbfunc_send_user_command;
	handle->hub.user_disconnect = cbfunc_user_disconnect;
	handle->hub.ban_user = cbfunc_ban_user;
	handle->hub.unban = cbfunc_unban;
	handle->hub.auth_get_user = cbfunc_auth_get_user;
	handle->hub.auth_register_user = cbfunc_auth_register_user;
	handle->hub.auth_update_user = cbfunc_auth_update_user;
	handle->hub.auth_delete_user = cbfunc_auth_delete_user;
	handle->hub.auth_list_users = cbfunc_auth_list_users;
	handle->hub.command_add = cbfunc_command_add;
	handle->hub.command_del = cbfunc_command_del;
	handle->hub.command_foreach = cbfunc_command_foreach;
	handle->hub.command_arg_reset = cbfunc_command_arg_reset;
	handle->hub.command_arg_next = cbfunc_command_arg_next;
	handle->hub.get_usercount = cbfunc_get_usercount;
	handle->hub.set_user_data = cbfunc_set_user_data;
	handle->hub.get_user_data = cbfunc_get_user_data;
	handle->hub.get_user_connection_id = cbfunc_get_user_connection_id;
	handle->hub.get_user_sid = cbfunc_get_user_sid;
	handle->hub.get_user_nick = cbfunc_get_user_nick;
	handle->hub.get_user_cid = cbfunc_get_user_cid;
	handle->hub.get_user_user_agent = cbfunc_get_user_user_agent;
	handle->hub.get_user_address = cbfunc_get_user_address;
	handle->hub.get_user_credentials = cbfunc_get_user_credentials;
	handle->hub.get_user_by_nick = cbfunc_get_user_by_nick;
	handle->hub.get_name = cbfunc_get_hub_name;
	handle->hub.set_name = cbfunc_set_hub_name;
	handle->hub.get_description = cbfunc_get_hub_description;
	handle->hub.set_description = cbfunc_set_hub_description;
	handle->hub.get_tls_version = cbfunc_get_tls_version;
	handle->hub.user_supports_history = cbfunc_user_supports_history;
	handle->hub.get_user_history_since = cbfunc_get_user_history_since;
	handle->hub.send_history_line = cbfunc_send_history_line;
	handle->hub.send_history_end = cbfunc_send_history_end;
	handle->hub.get_time = cbfunc_get_time;
	handle->hub.get_history_space = cbfunc_get_history_space;
}

void plugin_unregister_callback_functions(struct plugin_handle* handle)
{
	(void) handle;
}

struct plugin_callback_data* plugin_callback_data_create()
{
	struct plugin_callback_data* data = (struct plugin_callback_data*) hub_malloc_zero(sizeof(struct plugin_callback_data));
	LOG_PLUGIN("plugin_callback_data_create()");
	data->commands = list_create();
	data->users = list_create();
	return data;
}

void plugin_callback_data_destroy(struct plugin_handle* plugin, struct plugin_callback_data* data)
{
	LOG_PLUGIN("plugin_callback_data_destroy()");
	if (!data)
		return;
	if (data->commands)
	{
		/* Drop commands the plugin did not remove itself. Its unregister has
		   run, so its command handles may be gone: only the hub's records are
		   touched. */
		struct plugin_command_record* rec;
		size_t left = 0;
		while ((rec = (struct plugin_command_record*) list_get_first(data->commands)))
		{
			list_remove(data->commands, rec);
			command_del(plugin_get_hub(plugin)->commands, rec->command);
			hub_free(rec->command);
			hub_free(rec);
			left++;
		}
		if (left)
			LOG_WARN("A plugin left " PRINTF_SIZE_T " command(s) registered at unload", left);
		list_destroy(data->commands);
	}

	if (data->users)
	{
		/* Emptied by plugin_user_data_purge_owner() at unload; the users are
		   not ours to free either way. */
		list_clear(data->users, NULL);
		list_destroy(data->users);
	}

	hub_free(data);
}
