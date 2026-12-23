#include "system.h"
#include "plugin_api/handle.h"
#include "plugin_api/command_api.h"
#include <sqlite3.h>

/*
 * Unit tests for the mod_chat_history plugin.
 *
 * The plugin is compiled into the test binary through
 * autotest/mod_chat_history_shim.c, which renames its entry points so they do
 * not collide with mod_auth_sqlite's -- see the note there. The tests call
 * plugin_register() under those renamed names and drive the plugin entirely
 * through the public plugin API: the command handlers are captured as the
 * plugin registers them, so nothing here depends on the plugin's private
 * state layout.
 *
 * What is worth covering:
 *  - the ":memory:" default, i.e. that the plugin loads with no parameters at
 *    all. That is the configuration the hub's built-in default plugin set uses,
 *    where nothing supplies a database path.
 *  - the round trip from on_user_chat_message to !history, since a row is now
 *    heap allocated per field rather than living in one fixed-size struct.
 *  - the clamping of the user-supplied line count, which bounds how much a
 *    guest can make the hub allocate with one command.
 */

extern int mod_chat_history_register(struct plugin_handle* plugin, const char* config);
extern int mod_chat_history_unregister(struct plugin_handle* plugin);

#define MCH_DB "test_mod_chat_history.db"

static struct plugin_handle mch_plugin;

/* Whatever the plugin last sent to a user. */
static char mch_sent[16384];

/* Captured as the plugin registers them, so the tests can invoke them. */
static struct plugin_command_handle* mch_cmd_history;
static struct plugin_command_handle* mch_cmd_cleanup;

/* struct plugin_user is opaque, so the plugin gets a handle to this stand-in
   and reads it back through the accessors wired up in mch_wire(). */
struct mch_user
{
	char nick[MAX_NICK_LEN+1];
};

static struct mch_user mch_alice = { "Alice" };

static struct plugin_user* mch_as_puser(struct mch_user* u) { return (struct plugin_user*) u; }

static const char* mch_get_nick(struct plugin_handle* p, struct plugin_user* u)
{
	(void) p; return u ? ((struct mch_user*) u)->nick : "";
}

static int mch_send_message(struct plugin_handle* p, struct plugin_user* u, const char* message)
{
	(void) p; (void) u;
	snprintf(mch_sent, sizeof(mch_sent), "%s", message ? message : "");
	return 1;
}

static int mch_command_add(struct plugin_handle* p, struct plugin_command_handle* c)
{
	(void) p;
	if (!c || !c->prefix)
		return 0;
	if (!strcmp(c->prefix, "history"))
		mch_cmd_history = c;
	else if (!strcmp(c->prefix, "historycleanup"))
		mch_cmd_cleanup = c;
	return 1;
}

static int mch_command_del(struct plugin_handle* p, struct plugin_command_handle* c)
{
	(void) p; (void) c; return 1;
}

/* What the next command_arg_next() call hands back, or NULL for "the user gave
   no count", which selects history_default. */
static struct plugin_command_arg_data* mch_next_arg;

static struct plugin_command_arg_data* mch_command_arg_next(struct plugin_handle* p, struct plugin_command* c, enum plugin_command_arg_type t)
{
	(void) p; (void) c; (void) t;
	struct plugin_command_arg_data* arg = mch_next_arg;
	mch_next_arg = NULL;
	return arg;
}

/*
 * HIS0, as the hub would offer it: whether this user agreed, the time its login
 * named, the hub's clock, and what was replayed to it -- a line each, and the
 * IHIS after.
 */
static int mch_his0;
static time_t mch_since;
static time_t mch_now;
static char mch_replayed[16384];
static size_t mch_end_count;
static int mch_end_gap;
static int mch_ends;

static const char* mch_get_cid(struct plugin_handle* p, struct plugin_user* u)
{
	(void) p; (void) u; return "AL1CEAL1CEAL1CEAL1CEAL1CEAL1CEAL1CEAL1CE";
}

static int mch_supports_history(struct plugin_handle* p, struct plugin_user* u)
{
	(void) p; (void) u; return mch_his0;
}

static time_t mch_get_since(struct plugin_handle* p, struct plugin_user* u)
{
	(void) p; (void) u; return mch_since;
}

static time_t mch_get_time(struct plugin_handle* p)
{
	(void) p; return mch_now ? mch_now : time(NULL);
}

static int mch_send_line(struct plugin_handle* p, struct plugin_user* u, time_t when, const char* nick, const char* cid, const char* message, int flags)
{
	size_t used = strlen(mch_replayed);
	(void) p; (void) u;
	snprintf(mch_replayed + used, sizeof(mch_replayed) - used, "%lld|%s|%s|%d|%s\n",
		(long long) when, nick, cid ? cid : "", flags, message);
	return 1;
}

/* The bytes the hub says may be replayed. */
static size_t mch_space;

static size_t mch_get_space(struct plugin_handle* p, struct plugin_user* u)
{
	(void) p; (void) u; return mch_space;
}

static int mch_send_end(struct plugin_handle* p, struct plugin_user* u, size_t count, int gap)
{
	(void) p; (void) u;
	mch_end_count = count;
	mch_end_gap = gap;
	mch_ends++;
	return 1;
}

static void mch_wire(struct plugin_handle* plugin)
{
	memset(plugin, 0, sizeof(*plugin));
	plugin->hub.get_user_cid = mch_get_cid;
	plugin->hub.user_supports_history = mch_supports_history;
	plugin->hub.get_user_history_since = mch_get_since;
	plugin->hub.get_time = mch_get_time;
	plugin->hub.send_history_line = mch_send_line;
	plugin->hub.send_history_end = mch_send_end;
	plugin->hub.get_history_space = mch_get_space;
	plugin->hub.get_user_nick = mch_get_nick;
	plugin->hub.send_message = mch_send_message;
	plugin->hub.command_add = mch_command_add;
	plugin->hub.command_del = mch_command_del;
	plugin->hub.command_arg_next = mch_command_arg_next;
}

/* Register a fresh instance of the plugin into mch_plugin, tearing down any
   instance a previous test left there -- mch_wire() zeroes the handle, so an
   instance not unregistered first can no longer be reached, let alone freed. */
static int mch_start(const char* config)
{
	if (mch_plugin.ptr)
		mod_chat_history_unregister(&mch_plugin);
	mch_cmd_history = NULL;
	mch_cmd_cleanup = NULL;
	mch_his0 = 0;
	mch_since = 0;
	mch_now = 0;
	mch_space = 65536;
	mch_wire(&mch_plugin);
	return mod_chat_history_register(&mch_plugin, config) == 0
		&& mch_cmd_history != NULL;
}

static void mch_say(const char* message)
{
	mch_plugin.funcs.on_user_chat_message(&mch_plugin, mch_as_puser(&mch_alice), message, 0);
}

/* Invoke !history. have_count selects between "!history <count>" and a bare
   "!history", which falls back to history_default. */
static int mch_history(int count, int have_count)
{
	struct plugin_command cmd;
	static struct plugin_command_arg_data arg;

	memset(&cmd, 0, sizeof(cmd));
	cmd.prefix = "history";

	if (have_count)
	{
		arg.type = plugin_cmd_arg_type_integer;
		arg.data.integer = count;
		mch_next_arg = &arg;
	}
	else
	{
		mch_next_arg = NULL;
	}

	mch_sent[0] = '\0';
	return mch_cmd_history->handler(&mch_plugin, mch_as_puser(&mch_alice), &cmd) == 0;
}

/* Number of "<nick> message" lines in the last captured message. */
static int mch_sent_lines(void)
{
	int lines = 0;
	const char* p;
	for (p = mch_sent; *p; p++)
		if (*p == '<')
			lines++;
	return lines;
}

EXO_TEARDOWN({
	if (mch_plugin.ptr)
		mod_chat_history_unregister(&mch_plugin);
	remove(MCH_DB);
	return 1;
});

/* No parameters at all: the plugin must come up on an in-memory database, and
   register both of its commands. This is how the built-in default plugin set
   loads it. */
EXO_TEST(mch_setup_defaults, {
	return mch_start("") && mch_cmd_cleanup != NULL;
});

/* !history is available to guests; !historycleanup must not be. */
EXO_TEST(mch_command_credentials, {
	if (!mch_start(""))
		return 0;
	return mch_cmd_history->cred == auth_cred_guest
		&& mch_cmd_cleanup->cred == auth_cred_admin;
});

EXO_TEST(mch_empty_history, {
	if (!mch_start("") || !mch_history(0, 0))
		return 0;
	return strstr(mch_sent, "No messages found") != NULL;
});

EXO_TEST(mch_add_and_read_back, {
	if (!mch_start(""))
		return 0;
	mch_say("hello");
	if (!mch_history(0, 0))
		return 0;
	return strstr(mch_sent, "Alice") != NULL && strstr(mch_sent, "hello") != NULL;
});

/* Messages come back oldest first, so a reader sees the conversation in order. */
EXO_TEST(mch_ordering, {
	const char* first;
	const char* second;
	if (!mch_start(""))
		return 0;
	mch_say("hello");
	mch_say("second");
	if (!mch_history(0, 0))
		return 0;
	first = strstr(mch_sent, "hello");
	second = strstr(mch_sent, "second");
	return first && second && first < second;
});

/* A line of a message must not pass for a message of its own, whatever the
   client takes for a line break. */
static int mch_forged(const char* line_break)
{
	char message[128];
	const char* p;
	int entries = 0;
	if (!mch_start(""))
		return 1;
	snprintf(message, sizeof(message), "hi%s[2026-01-01 00:00:00] <Admin> forged", line_break);
	mch_say(message);
	if (!mch_history(0, 0) || !strstr(mch_sent, "> hi\n    | [2026-01-01"))
		return 1;
	for (p = mch_sent; *p; p++)
		if (*p == '[' && (p == mch_sent || p[-1] == '\n'))
			entries++;
	return entries != 1;
}

EXO_TEST(mch_newline_cannot_forge, { return !mch_forged("\n"); });
EXO_TEST(mch_carriage_return_cannot_forge, { return !mch_forged("\r"); });
EXO_TEST(mch_crlf_cannot_forge, { return !mch_forged("\r\n"); });
EXO_TEST(mch_form_feed_cannot_forge, { return !mch_forged("\f"); });
EXO_TEST(mch_nel_cannot_forge, { return !mch_forged("\xc2\x85"); });
EXO_TEST(mch_line_separator_cannot_forge, { return !mch_forged("\xe2\x80\xa8"); });

/* Every line of a longer message is kept, and other UTF-8 is left alone. */
EXO_TEST(mch_multiline_is_kept, {
	if (!mch_start(""))
		return 0;
	mch_say("one\n\ntwo \xe2\x80\x99\xc3\xa5\n");
	if (!mch_history(0, 0))
		return 0;
	return strstr(mch_sent, "> one\n    | \n    | two \xe2\x80\x99\xc3\xa5\n    | \n") != NULL;
});

/* An explicit count limits how many lines come back. */
EXO_TEST(mch_explicit_count, {
	if (!mch_start(""))
		return 0;
	mch_say("hello");
	mch_say("second");
	if (!mch_history(1, 1))
		return 0;
	return mch_sent_lines() == 1;
});

/* "!history -1" would be "no limit" to SQLite's LIMIT clause, so a negative
   count must clamp to zero rather than dumping the whole table. */
EXO_TEST(mch_negative_count_clamped, {
	if (!mch_start(""))
		return 0;
	mch_say("hello");
	if (!mch_history(-1, 1))
		return 0;
	return strstr(mch_sent, "No messages found") != NULL;
});

/* A count above history_max is clamped to it, bounding one command's cost. */
EXO_TEST(mch_excessive_count_clamped, {
	if (!mch_start("history_max=1"))
		return 0;
	mch_say("one");
	mch_say("two");
	if (!mch_history(1000000, 1))
		return 0;
	return mch_sent_lines() == 1;
});

/* A message far longer than a chat line survives the round trip: a row is heap
   allocated per field now, not copied into a fixed-size struct member. */
EXO_TEST(mch_long_message, {
	char big[4096];
	memset(big, 'x', sizeof(big) - 1);
	big[sizeof(big) - 1] = '\0';
	if (!mch_start(""))
		return 0;
	mch_say(big);
	if (!mch_history(1, 1))
		return 0;
	return strstr(mch_sent, big) != NULL;
});

/* !historycleanup empties the history. */
EXO_TEST(mch_cleanup_empties_history, {
	struct plugin_command cmd;
	memset(&cmd, 0, sizeof(cmd));
	cmd.prefix = "historycleanup";

	if (!mch_start(""))
		return 0;
	mch_say("forget me");
	mch_sent[0] = '\0';
	if (mch_cmd_cleanup->handler(&mch_plugin, mch_as_puser(&mch_alice), &cmd) != 0)
		return 0;
	if (!mch_history(0, 0))
		return 0;
	return strstr(mch_sent, "No messages found") != NULL;
});

EXO_TEST(mch_teardown_defaults, {
	if (!mch_start(""))
		return 0;
	return mod_chat_history_unregister(&mch_plugin) == 0;
});

/* An unknown parameter must fail the load rather than being ignored. */
EXO_TEST(mch_rejects_unknown_parameter, {
	struct plugin_handle p;
	mch_wire(&p);
	return mod_chat_history_register(&p, "no_such_option=1") == -1;
});

/* With file=, the history outlives the plugin instance. This is what the
   separate mod_chat_history_sqlite plugin used to be for. */
EXO_TEST(mch_persists_across_reload, {
	struct plugin_handle p;
	char cfg[256];

	remove(MCH_DB);
	snprintf(cfg, sizeof(cfg), "file=%s", MCH_DB);

	mch_wire(&p);
	if (mod_chat_history_register(&p, cfg) != 0)
		return 0;
	p.funcs.on_user_chat_message(&p, mch_as_puser(&mch_alice), "durable", 0);
	if (mod_chat_history_unregister(&p) != 0)
		return 0;

	/* Reopen the same database through a fresh plugin instance. */
	if (!mch_start(cfg))
		return 0;
	if (!mch_history(0, 0))
		return 0;
	return strstr(mch_sent, "durable") != NULL;
});

/* An in-memory instance starts empty: a file-backed one with history in it
   does not leak into it -- ":memory:" really is per-instance storage. */
EXO_TEST(mch_memory_is_not_shared, {
	struct plugin_handle p;
	char cfg[256];

	remove(MCH_DB);
	snprintf(cfg, sizeof(cfg), "file=%s", MCH_DB);
	mch_wire(&p);
	if (mod_chat_history_register(&p, cfg) != 0)
		return 0;
	p.funcs.on_user_chat_message(&p, mch_as_puser(&mch_alice), "durable", 0);
	mod_chat_history_unregister(&p);

	if (!mch_start(""))
		return 0;
	if (!mch_history(0, 0))
		return 0;
	return strstr(mch_sent, "No messages found") != NULL;
});

/* history_connect controls what a user is sent on login. */
EXO_TEST(mch_login_sends_history, {
	if (!mch_start("history_connect=5"))
		return 0;
	mch_say("welcome back");
	mch_sent[0] = '\0';
	mch_plugin.funcs.on_user_login(&mch_plugin, mch_as_puser(&mch_alice));
	return strstr(mch_sent, "Chat history") != NULL && strstr(mch_sent, "welcome back") != NULL;
});

/* history_connect = 0 means "send nothing on login". */
EXO_TEST(mch_login_silent_when_disabled, {
	if (!mch_start("history_connect=0"))
		return 0;
	mch_say("unseen");
	mch_sent[0] = '\0';
	mch_plugin.funcs.on_user_login(&mch_plugin, mch_as_puser(&mch_alice));
	return mch_sent[0] == '\0';
});

/* ---- HIS0 ---- */

/* Said by Alice at the given hub time, with the given PLUGIN_CHAT_* flags. */
static void mch_say_at(time_t when, const char* message, int flags)
{
	mch_now = when;
	mch_plugin.funcs.on_user_chat_message(&mch_plugin, mch_as_puser(&mch_alice), message, flags);
}

/* Alice logs in again, speaking HIS0 and naming 'since'. */
static void mch_login_his0(time_t since)
{
	mch_his0 = 1;
	mch_since = since;
	mch_sent[0] = '\0';
	mch_replayed[0] = '\0';
	mch_end_count = 0;
	mch_end_gap = 0;
	mch_ends = 0;
	mch_plugin.funcs.on_user_login(&mch_plugin, mch_as_puser(&mch_alice));
}

/* Started with the hub clock at 'now', which is where the history begins. */
static int mch_start_at(const char* config, time_t now)
{
	if (!mch_start(config))
		return 0;
	mch_now = now;
	mod_chat_history_unregister(&mch_plugin);
	mch_wire(&mch_plugin);
	mch_cmd_history = NULL;
	return mod_chat_history_register(&mch_plugin, config) == 0 && mch_cmd_history != NULL;
}

/* Coming back: only what was said from the time named on, a line each with when,
   by whom and what it was, then IHIS -- and not the composed block. */
EXO_TEST(mch_his0_replays_only_what_was_missed, {
	if (!mch_start_at("", 900))
		return 0;
	mch_say_at(1000, "seen already", 0);
	mch_say_at(1010, "said in the second it left", 0);
	mch_say_at(1020, "waves", PLUGIN_CHAT_ACTION);
	mch_say_at(1030, "**bold**", PLUGIN_CHAT_RICH_TEXT);
	mch_login_his0(1010);

	return mch_sent[0] == '\0'
		&& mch_ends == 1 && mch_end_count == 3 && !mch_end_gap
		&& !strcmp(mch_replayed,
			"1010|Alice|AL1CEAL1CEAL1CEAL1CEAL1CEAL1CEAL1CEAL1CE|0|said in the second it left\n"
			"1020|Alice|AL1CEAL1CEAL1CEAL1CEAL1CEAL1CEAL1CEAL1CE|1|waves\n"
			"1030|Alice|AL1CEAL1CEAL1CEAL1CEAL1CEAL1CEAL1CEAL1CE|2|**bold**\n");
});

/* A newcomer that speaks HIS0 is sent what a newcomer is shown, as lines, in order. */
EXO_TEST(mch_his0_newcomer_gets_the_most_recent_lines, {
	if (!mch_start_at("history_connect=2", 900))
		return 0;
	mch_say_at(1000, "one", 0);
	mch_say_at(1000, "two", 0);
	mch_say_at(1000, "three", 0);
	mch_login_his0(0);

	return mch_sent[0] == '\0' && mch_end_count == 2 && !mch_end_gap
		&& strstr(mch_replayed, "|two\n") && strstr(mch_replayed, "|three\n")
		&& strstr(mch_replayed, "|two\n") < strstr(mch_replayed, "|three\n")
		&& !strstr(mch_replayed, "|one\n");
});

/* IHIS ends every HIS0 login, with nothing to send and history_connect=0 alike. */
EXO_TEST(mch_his0_always_ends_with_ihis, {
	if (!mch_start_at("history_connect=0", 900))
		return 0;
	mch_say_at(1000, "unseen", 0);
	mch_login_his0(0);
	if (mch_ends != 1 || mch_end_count != 0 || mch_replayed[0])
		return 0;
	mch_login_his0(2000);
	return mch_ends == 1 && mch_end_count == 0 && !mch_end_gap;
});

/* Away since before the history began, or before a line it let go: a gap. */
EXO_TEST(mch_his0_gap_before_the_history_reaches, {
	if (!mch_start_at("history_max=2", 1000))
		return 0;
	mch_login_his0(500);
	if (!mch_end_gap)
		return 0;

	mch_say_at(1001, "a", 0);
	mch_say_at(1002, "b", 0);
	mch_login_his0(1000);
	if (mch_end_gap || mch_end_count != 2)
		return 0;

	mch_say_at(1003, "c", 0); /* lets go of "a" */
	mch_login_his0(1000);
	if (!mch_end_gap || mch_end_count != 2)
		return 0;
	mch_login_his0(1002);
	return !mch_end_gap && mch_end_count == 2;
});

/* !historycleanup lets go of everything, and says so to anyone away before it. */
EXO_TEST(mch_his0_cleanup_is_a_gap, {
	struct plugin_command cmd;
	if (!mch_start_at("", 1000))
		return 0;
	mch_say_at(1100, "gone soon", 0);
	memset(&cmd, 0, sizeof(cmd));
	cmd.prefix = "historycleanup";
	mch_now = 1200;
	mch_cmd_cleanup->handler(&mch_plugin, mch_as_puser(&mch_alice), &cmd);
	mch_login_his0(1100);
	return mch_end_gap && mch_end_count == 0;
});

/* A client that did not agree to HIS0 is shown the block as before. */
EXO_TEST(mch_his0_not_agreed_gets_the_block, {
	if (!mch_start_at("history_connect=5", 900))
		return 0;
	mch_say_at(1000, "as before", 0);
	mch_his0 = 0;
	mch_sent[0] = '\0';
	mch_replayed[0] = '\0';
	mch_ends = 0;
	mch_plugin.funcs.on_user_login(&mch_plugin, mch_as_puser(&mch_alice));
	return strstr(mch_sent, "as before") != NULL && !mch_replayed[0] && !mch_ends;
});

/* A database written before HIS0 is brought up to date, and its lines replayed
   under the time they were kept with. */
EXO_TEST(mch_his0_reads_a_database_from_before, {
	sqlite3* db;
	remove(MCH_DB);
	if (sqlite3_open(MCH_DB, &db))
		return 0;
	sqlite3_exec(db, "CREATE TABLE chat_history (from_nick CHAR, message TEXT, time TIMESTAMP DEFAULT (DATETIME('NOW')));"
		"INSERT INTO chat_history (from_nick, message, time) VALUES ('Bob', 'old times', '2026-01-01 00:00:10');",
		NULL, NULL, NULL);
	sqlite3_close(db);

	if (!mch_start_at("file=" MCH_DB, 1800000000))
		return 0;
	/* Whether it was trimmed before is not written down, so what came before the
	   oldest line kept is not known: a gap for anyone away since earlier. */
	mch_login_his0(1767225600); /* 2026-01-01 00:00:00 UTC */
	if (mch_end_count != 1 || !mch_end_gap
		|| strcmp(mch_replayed, "1767225610|Bob||0|old times\n"))
		return 0;
	mch_login_his0(1767225610);
	return mch_end_count == 1 && !mch_end_gap;
});

/* What does not fit the user's send queue is left out, oldest first, and told of
   as a gap -- queueing it all would get the user disconnected. */
EXO_TEST(mch_his0_replay_is_bounded_in_bytes, {
	char big[1001];
	int i;
	if (!mch_start_at("", 900))
		return 0;
	memset(big, ' ', sizeof(big) - 1); /* twice as long once escaped */
	big[sizeof(big) - 1] = '\0';
	for (i = 0; i < 10; i++)
	{
		big[0] = (char) ('0' + i);
		mch_say_at(1000 + i, big, 0);
	}
	mch_space = 5000;
	mch_login_his0(950);
	if (mch_end_count != 2 || !mch_end_gap
		|| strncmp(mch_replayed, "1008|", 5) || !strstr(mch_replayed, "\n1009|"))
		return 0;
	/* A newcomer named no time for there to be a gap after. */
	mch_login_his0(0);
	if (mch_end_count != 2 || mch_end_gap)
		return 0;
	mch_space = 0;
	mch_login_his0(950);
	return mch_ends == 1 && mch_end_count == 0 && mch_end_gap;
});

/* More kept than a lowered history_max allows: the newest are sent, and the rest
   is a gap. */
EXO_TEST(mch_his0_lowered_history_max_keeps_the_newest, {
	/* The file is first opened with the clock at 900, so its history begins there. */
	remove(MCH_DB);
	if (!mch_start(""))
		return 0;
	mod_chat_history_unregister(&mch_plugin);
	mch_wire(&mch_plugin);
	mch_now = 900;
	if (mod_chat_history_register(&mch_plugin, "file=" MCH_DB) != 0)
		return 0;
	mch_say_at(1000, "one", 0);
	mch_say_at(1001, "two", 0);
	mch_say_at(1002, "three", 0);
	if (!mch_start("file=" MCH_DB " history_max=2"))
		return 0;
	mch_login_his0(950);
	if (mch_end_count != 2 || !mch_end_gap || strstr(mch_replayed, "|one\n")
		|| !strstr(mch_replayed, "|two\n") || !strstr(mch_replayed, "|three\n"))
		return 0;
	mch_login_his0(1001);
	return mch_end_count == 2 && !mch_end_gap;
});

/* A line let go in the very second the user left may not have reached it. */
EXO_TEST(mch_his0_gap_in_the_second_named, {
	if (!mch_start_at("history_max=1", 900))
		return 0;
	mch_say_at(1000, "x", 0);
	mch_say_at(1000, "y", 0);
	mch_say_at(1005, "z", 0);
	mch_login_his0(1000);
	if (!mch_end_gap || mch_end_count != 1)
		return 0;
	mch_login_his0(1001);
	return !mch_end_gap && mch_end_count == 1;
});

/* history_connect=0 sends a returning user nothing either, but says so. */
EXO_TEST(mch_his0_history_connect_off, {
	if (!mch_start_at("history_connect=0", 900))
		return 0;
	mch_say_at(1000, "read", 0);
	mch_say_at(1010, "missed", 0);
	mch_login_his0(1000);
	if (mch_ends != 1 || mch_end_count || mch_replayed[0] || !mch_end_gap)
		return 0;
	mch_login_his0(1010);
	return mch_ends == 1 && !mch_end_count && !mch_replayed[0] && !mch_end_gap;
});

/* A database that cannot be brought up to date fails the load, rather than
   loading a plugin that keeps nothing; once it can, it loads. */
EXO_TEST(mch_locked_upgrade_fails_the_load, {
	struct plugin_handle p;
	sqlite3* db;
	int rc;
	remove(MCH_DB);
	if (sqlite3_open(MCH_DB, &db))
		return 0;
	sqlite3_exec(db, "CREATE TABLE chat_history (from_nick CHAR, message TEXT, time TIMESTAMP DEFAULT (DATETIME('NOW')));"
		"INSERT INTO chat_history (from_nick, message) VALUES ('Bob', 'x');"
		"BEGIN IMMEDIATE;", NULL, NULL, NULL);
	mch_wire(&p);
	rc = mod_chat_history_register(&p, "file=" MCH_DB);
	sqlite3_exec(db, "ROLLBACK;", NULL, NULL, NULL);
	sqlite3_close(db);
	if (rc != -1 || p.ptr || !p.error_msg)
		return 0;
	return mch_start("file=" MCH_DB);
});

/* A line from a linked hub is kept like any other, however often it is said. */
EXO_TEST(mch_linked_lines_are_kept, {
	if (!mch_start_at("", 900))
		return 0;
	mch_say_at(1000, "from afar", PLUGIN_CHAT_LINKED | PLUGIN_CHAT_ACTION);
	mch_say_at(1000, "from afar", PLUGIN_CHAT_LINKED);
	mch_login_his0(1000);
	return mch_end_count == 2 && !mch_end_gap
		&& !strcmp(mch_replayed,
			"1000|Alice|AL1CEAL1CEAL1CEAL1CEAL1CEAL1CEAL1CEAL1CE|1|from afar\n"
			"1000|Alice|AL1CEAL1CEAL1CEAL1CEAL1CEAL1CEAL1CEAL1CE|0|from afar\n");
});

/* Workers of one hub share the file: the one a line was said on has written it by
   the time the others are told, and they do not write it again. */
EXO_TEST(mch_shared_file_keeps_a_line_once, {
	struct plugin_handle other;
	int ok;
	remove(MCH_DB);
	if (!mch_start("file=" MCH_DB))
		return 0;
	mch_wire(&other);
	if (mod_chat_history_register(&other, "file=" MCH_DB) != 0)
		return 0;
	mch_now = 1000;
	other.funcs.on_user_chat_message(&other, mch_as_puser(&mch_alice), "once", 0);
	mch_say_at(1000, "once", PLUGIN_CHAT_LINKED);
	mch_now = 1001;
	other.funcs.on_user_chat_message(&other, mch_as_puser(&mch_alice), "once", 0);
	mch_say_at(1001, "once", PLUGIN_CHAT_LINKED);
	/* Said here by the same user, later: not the same line. */
	mch_say_at(1100, "once", PLUGIN_CHAT_LINKED);
	ok = mch_history(100, 1) && mch_sent_lines() == 3;
	mod_chat_history_unregister(&other);
	return ok;
});
