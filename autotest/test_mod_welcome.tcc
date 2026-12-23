#include "system.h"
#include <utime.h>
#include "plugin_api/handle.h"

/*
 * Unit tests for mod_welcome's message codes, through
 * autotest/mod_welcome_shim.c: register it with a motd file, log a user in,
 * and look at what was sent.
 *
 * The case that mattered: a "%" as the very last character used to step the
 * formatter past the end of the string, so it went on reading whatever memory
 * followed. ASan catches that read; without it the motd may just come out
 * with junk on the end.
 */

extern int mod_welcome_register(struct plugin_handle* plugin, const char* config);
extern int mod_welcome_unregister(struct plugin_handle* plugin);

#define MW_FILE "test_mod_welcome_motd.txt"

static struct plugin_handle mw_plugin;
static char mw_sent[1024];
static char mw_nick[] = "Alice";

static const char* mw_get_nick(struct plugin_handle* p, struct plugin_user* u)
{
	(void) p; (void) u; return mw_nick;
}

static enum auth_credentials mw_get_credentials(struct plugin_handle* p, struct plugin_user* u)
{
	(void) p; (void) u; return auth_cred_user;
}

static int mw_send_message(struct plugin_handle* p, struct plugin_user* u, const char* message)
{
	(void) p; (void) u;
	snprintf(mw_sent, sizeof(mw_sent), "%s", message);
	return 1;
}

static int mw_command(struct plugin_handle* p, struct plugin_command_handle* c)
{
	(void) p; (void) c; return 1;
}

/* What the motd `text` comes out as when a user logs in. */
static const char* mw_motd(const char* text)
{
	FILE* fp = fopen(MW_FILE, "wb");
	char config[64];
	int ok;

	mw_sent[0] = '\0';
	if (!fp)
		return "";
	fputs(text, fp);
	fclose(fp);

	memset(&mw_plugin, 0, sizeof(mw_plugin));
	mw_plugin.hub.get_user_nick = mw_get_nick;
	mw_plugin.hub.get_user_credentials = mw_get_credentials;
	mw_plugin.hub.send_message = mw_send_message;
	mw_plugin.hub.command_add = mw_command;
	mw_plugin.hub.command_del = mw_command;

	snprintf(config, sizeof(config), "motd=%s", MW_FILE);
	ok = mod_welcome_register(&mw_plugin, config) == 0;
	remove(MW_FILE);
	if (!ok)
		return "";
	mw_plugin.funcs.on_user_login(&mw_plugin, NULL);
	mod_welcome_unregister(&mw_plugin);
	return mw_sent;
}

EXO_TEST(mw_motd_plain, {
	return !strcmp(mw_motd("Welcome!"), "Welcome!");
});

EXO_TEST(mw_motd_nick, {
	return !strcmp(mw_motd("Welcome, %n."), "Welcome, Alice.");
});

EXO_TEST(mw_motd_percent, {
	return !strcmp(mw_motd("100%% %c"), "100% user");
});

EXO_TEST(mw_motd_trailing_percent, {
	return !strcmp(mw_motd("Up 100%"), "Up 100%");
});

EXO_TEST(mw_motd_only_percent, {
	return !strcmp(mw_motd("%"), "%");
});

/* ---- HIS0: a returning user is not shown the motd it has seen ---- */

static int mw_his0;
static time_t mw_since;
static time_t mw_now;

static int mw_supports_history(struct plugin_handle* p, struct plugin_user* u) { (void) p; (void) u; return mw_his0; }
static time_t mw_get_since(struct plugin_handle* p, struct plugin_user* u) { (void) p; (void) u; return mw_since; }
static time_t mw_get_time(struct plugin_handle* p) { (void) p; return mw_now; }

/* Whether a user logging in is sent the motd: 'since' and 'now' are relative to
   when the motd file was written. */
static int mw_shown(const char* options, int his0, time_t since, time_t now)
{
	FILE* fp = fopen(MW_FILE, "wb");
	char config[128];
	const time_t written = time(NULL);
	int ok;

	mw_sent[0] = '\0';
	if (!fp)
		return -1;
	fputs("Hello", fp);
	fclose(fp);

	memset(&mw_plugin, 0, sizeof(mw_plugin));
	mw_plugin.hub.get_user_nick = mw_get_nick;
	mw_plugin.hub.get_user_credentials = mw_get_credentials;
	mw_plugin.hub.send_message = mw_send_message;
	mw_plugin.hub.command_add = mw_command;
	mw_plugin.hub.command_del = mw_command;
	mw_plugin.hub.user_supports_history = mw_supports_history;
	mw_plugin.hub.get_user_history_since = mw_get_since;
	mw_plugin.hub.get_time = mw_get_time;
	mw_his0 = his0;
	mw_since = since ? written + since : 0;
	mw_now = written + now;

	snprintf(config, sizeof(config), "motd=%s %s", MW_FILE, options);
	ok = mod_welcome_register(&mw_plugin, config) == 0;
	remove(MW_FILE);
	if (!ok)
		return -1;
	mw_plugin.funcs.on_user_login(&mw_plugin, NULL);
	mod_welcome_unregister(&mw_plugin);
	return !strcmp(mw_sent, "Hello");
}

EXO_TEST(mw_his0_back_soon_is_not_shown_it_again, {
	return mw_shown("", 1, 60, 3600) == 0;
});

EXO_TEST(mw_his0_changed_since_is_shown, {
	return mw_shown("", 1, -60, 3600) == 1;
});

EXO_TEST(mw_his0_away_long_is_shown, {
	return mw_shown("", 1, 60, 8 * 86400) == 1 && mw_shown("again=30", 1, 60, 8 * 86400) == 0;
});

EXO_TEST(mw_his0_again_zero_always_shows, {
	return mw_shown("again=0", 1, 60, 3600) == 1;
});

EXO_TEST(mw_his0_no_time_or_not_agreed_is_shown, {
	return mw_shown("", 1, 0, 3600) == 1 && mw_shown("", 0, 60, 3600) == 1;
});

EXO_TEST(mw_his0_again_must_be_days, {
	return mw_shown("again=soon", 1, 60, 3600) == -1;
});

/* A file older than the user's last visit, but loaded after it, is new to it. */
EXO_TEST(mw_his0_old_file_loaded_since_is_shown, {
	struct utimbuf old;
	FILE* fp = fopen(MW_FILE, "wb");
	const time_t now = time(NULL);
	int ok;

	if (!fp)
		return 0;
	fputs("Hello", fp);
	fclose(fp);
	old.actime = old.modtime = now - 7200;
	if (utime(MW_FILE, &old))
		return 0;

	memset(&mw_plugin, 0, sizeof(mw_plugin));
	mw_plugin.hub.get_user_nick = mw_get_nick;
	mw_plugin.hub.get_user_credentials = mw_get_credentials;
	mw_plugin.hub.send_message = mw_send_message;
	mw_plugin.hub.command_add = mw_command;
	mw_plugin.hub.command_del = mw_command;
	mw_plugin.hub.user_supports_history = mw_supports_history;
	mw_plugin.hub.get_user_history_since = mw_get_since;
	mw_plugin.hub.get_time = mw_get_time;
	mw_his0 = 1;
	mw_since = now - 3600;
	mw_now = now;
	mw_sent[0] = '\0';
	ok = mod_welcome_register(&mw_plugin, "motd=" MW_FILE) == 0;
	remove(MW_FILE);
	if (!ok)
		return 0;
	mw_plugin.funcs.on_user_login(&mw_plugin, NULL);
	mod_welcome_unregister(&mw_plugin);
	return !strcmp(mw_sent, "Hello");
});
