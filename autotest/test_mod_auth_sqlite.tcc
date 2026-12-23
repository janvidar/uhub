#include "system.h"
#include "plugin_api/handle.h"
#include <sqlite3.h>

/*
 * Unit tests for the mod_auth_sqlite plugin's authentication functions.
 *
 * The plugin is compiled into the test binary (see CMakeLists.txt), so its
 * entry point plugin_register() -- normally dlsym'd by the plugin loader --
 * is called directly to populate the funcs table, which the tests then drive
 * against a throwaway SQLite database. This covers the credential round-trip
 * (register -> get -> update -> delete) and, in particular, the case-insensitive
 * nick lookup (report L-8): a guest logging in as "boss" must resolve to a
 * registered "Boss" so it is challenged for a password rather than admitted.
 */

/* mod_auth_sqlite entry points (not declared in any shared header). */
extern int plugin_register(struct plugin_handle* plugin, const char* config);
extern int plugin_unregister(struct plugin_handle* plugin);

#define MAS_DB "test_mod_auth_sqlite.db"

static struct plugin_handle mas_plugin;

/* struct plugin_user is opaque from plugin API 8 on, so the tests hand the
   plugin a handle to this stand-in and wire the accessors it reads it back
   through (see mas_setup). Only this file knows the layout. */
struct mas_user
{
	char cid[MAX_CID_LEN+1];
	char nick[MAX_NICK_LEN+1];
};

static struct plugin_user* mas_as_puser(struct mas_user* u) { return (struct plugin_user*) u; }

static const char* mas_get_nick(struct plugin_handle* p, struct plugin_user* u)
{
	(void) p; return u ? ((struct mas_user*) u)->nick : "";
}

static const char* mas_get_cid(struct plugin_handle* p, struct plugin_user* u)
{
	(void) p; return u ? ((struct mas_user*) u)->cid : "";
}

static struct auth_info mas_info(const char* nick, const char* pass, enum auth_credentials cred)
{
	struct auth_info a;
	memset(&a, 0, sizeof(a));
	snprintf(a.nickname, sizeof(a.nickname), "%s", nick);
	snprintf(a.password, sizeof(a.password), "%s", pass);
	a.credentials = cred;
	return a;
}

/*
 * Every test starts with mas_start() -- a new database with the schema
 * uhub-passwd creates, and the plugin registered on it -- and ends with
 * mas_stop(), so none sees what another registered or banned.
 */
/* A new database, with the users table or (as on a fresh install, before
   uhub-passwd has run) without it, and the plugin registered on it with the
   given extra configuration. */
static int mas_start_with(int users_table, const char* extra)
{
	sqlite3* db = 0;
	int rc = SQLITE_OK;
	char cfg[256];

	remove(MAS_DB);
	if (sqlite3_open(MAS_DB, &db) != SQLITE_OK)
		return 0;
	/* The plugin opens the database but does not create the schema; mirror the
	   one uhub-passwd creates, including the case-insensitive UNIQUE nick. */
	if (users_table)
		rc = sqlite3_exec(db, "CREATE TABLE users (nickname CHAR COLLATE NOCASE NOT NULL UNIQUE, password TEXT, credentials TEXT);", 0, 0, 0);
	sqlite3_close(db);
	if (rc != SQLITE_OK)
		return 0;

	memset(&mas_plugin, 0, sizeof(mas_plugin));
	snprintf(cfg, sizeof(cfg), "file=%s %s", MAS_DB, extra ? extra : "");
	/* auth_is_banned reads the user through the hub accessors, so they must be
	   in place before any ban test runs. */
	mas_plugin.hub.get_user_nick = mas_get_nick;
	mas_plugin.hub.get_user_cid = mas_get_cid;
	return plugin_register(&mas_plugin, cfg) == 0
		&& mas_plugin.funcs.auth_get_user
		&& mas_plugin.funcs.auth_register_user
		&& mas_plugin.funcs.auth_update_user
		&& mas_plugin.funcs.auth_delete_user;
}

static int mas_start(void)
{
	return mas_start_with(1, NULL);
}

/* Run SQL against the test database behind the plugin's back. */
static int mas_exec(const char* sql)
{
	sqlite3* db = 0;
	int ok = sqlite3_open(MAS_DB, &db) == SQLITE_OK
		&& sqlite3_exec(db, sql, 0, 0, 0) == SQLITE_OK;
	sqlite3_close(db);
	return ok;
}

static int mas_stop(int ok)
{
	if (mas_plugin.ptr)
		plugin_unregister(&mas_plugin);
	memset(&mas_plugin, 0, sizeof(mas_plugin));
	remove(MAS_DB);
	return ok;
}

/* mas_start(), with "Boss" (password "secret") registered as a user. */
static int mas_start_with_boss(void)
{
	struct auth_info a = mas_info("Boss", "secret", auth_cred_user);
	return mas_start() && mas_plugin.funcs.auth_register_user(&mas_plugin, &a) == st_allow;
}

EXO_TEST(mas_setup, {
	return mas_stop(mas_start());
});

EXO_TEST(mas_register, {
	struct auth_info a = mas_info("Boss", "secret", auth_cred_user);
	if (!mas_start())
		return mas_stop(0);
	return mas_stop(mas_plugin.funcs.auth_register_user(&mas_plugin, &a) == st_allow);
});

/* The case-insensitive UNIQUE constraint rejects a nick that collides with an
   existing registration only by case (registering "boss" when "Boss" exists). */
EXO_TEST(mas_register_dup_case_rejected, {
	struct auth_info a = mas_info("boss", "other", auth_cred_user);
	struct auth_info got;
	if (!mas_start_with_boss())
		return mas_stop(0);
	memset(&got, 0, sizeof(got));
	if (mas_plugin.funcs.auth_register_user(&mas_plugin, &a) != st_deny)
		return mas_stop(0);
	/* The original registration is intact and unchanged. */
	if (mas_plugin.funcs.auth_get_user(&mas_plugin, "Boss", &got) != st_allow)
		return mas_stop(0);
	return mas_stop(!strcmp(got.nickname, "Boss") && !strcmp(got.password, "secret"));
});

EXO_TEST(mas_get_exact, {
	struct auth_info a;
	if (!mas_start_with_boss())
		return mas_stop(0);
	memset(&a, 0, sizeof(a));
	if (mas_plugin.funcs.auth_get_user(&mas_plugin, "Boss", &a) != st_allow)
		return mas_stop(0);
	return mas_stop(a.credentials == auth_cred_user
		&& !strcmp(a.nickname, "Boss")
		&& !strcmp(a.password, "secret"));
});

/* L-8: a lowercase variant resolves to the registered account and returns its
   canonical stored case. */
EXO_TEST(mas_get_case_lower, {
	struct auth_info a;
	if (!mas_start_with_boss())
		return mas_stop(0);
	memset(&a, 0, sizeof(a));
	if (mas_plugin.funcs.auth_get_user(&mas_plugin, "boss", &a) != st_allow)
		return mas_stop(0);
	return mas_stop(a.credentials == auth_cred_user && !strcmp(a.nickname, "Boss"));
});

EXO_TEST(mas_get_case_upper, {
	struct auth_info a;
	if (!mas_start_with_boss())
		return mas_stop(0);
	memset(&a, 0, sizeof(a));
	return mas_stop(mas_plugin.funcs.auth_get_user(&mas_plugin, "BOSS", &a) == st_allow);
});

EXO_TEST(mas_get_missing, {
	struct auth_info a;
	if (!mas_start_with_boss())
		return mas_stop(0);
	memset(&a, 0, sizeof(a));
	return mas_stop(mas_plugin.funcs.auth_get_user(&mas_plugin, "stranger", &a) == st_default);
});

/* Update matches the nick case-insensitively (a lowercase "boss" updates the
   registered "Boss"), consistent with the get_user lookup. */
EXO_TEST(mas_update_case_insensitive, {
	struct auth_info a = mas_info("boss", "newpass", auth_cred_operator);
	struct auth_info got;
	if (!mas_start_with_boss())
		return mas_stop(0);
	memset(&got, 0, sizeof(got));
	if (mas_plugin.funcs.auth_update_user(&mas_plugin, &a) != st_allow)
		return mas_stop(0);
	if (mas_plugin.funcs.auth_get_user(&mas_plugin, "Boss", &got) != st_allow)
		return mas_stop(0);
	return mas_stop(got.credentials == auth_cred_operator && !strcmp(got.password, "newpass"));
});

struct mas_list
{
	char nicks[4][MAX_NICK_LEN+1];
	int count;
	int leaked_password;
};

static void mas_list_collect(const struct auth_info* user, void* ptr)
{
	struct mas_list* list = (struct mas_list*) ptr;
	if (*user->password)
		list->leaked_password = 1;
	if (list->count < 4)
		snprintf(list->nicks[list->count], sizeof(list->nicks[0]), "%s", user->nickname);
	list->count++;
}

/* auth_list_users passes every account, in case-insensitive nick order, and
   never reads the password column at all. */
EXO_TEST(mas_list_users, {
	struct auth_info a = mas_info("alice", "pw", auth_cred_user);
	struct mas_list list;
	int ok;
	if (!mas_start_with_boss())
		return mas_stop(0);
	memset(&list, 0, sizeof(list));
	if (!mas_plugin.funcs.auth_list_users
		|| mas_plugin.funcs.auth_register_user(&mas_plugin, &a) != st_allow)
		return mas_stop(0);
	ok = mas_plugin.funcs.auth_list_users(&mas_plugin, mas_list_collect, &list) == st_allow
		&& list.count == 2
		&& !strcmp(list.nicks[0], "alice")
		&& !strcmp(list.nicks[1], "Boss")
		&& !list.leaked_password;
	return mas_stop(mas_plugin.funcs.auth_delete_user(&mas_plugin, &a) == st_allow && ok);
});

/* auth_delete_user removes the registered account (returns st_allow), matching
   the nick case-insensitively -- deleting "boss" removes "Boss" -- so a
   subsequent lookup misses. */
EXO_TEST(mas_delete_case_insensitive, {
	struct auth_info a = mas_info("boss", "", auth_cred_user);
	struct auth_info got;
	if (!mas_start_with_boss())
		return mas_stop(0);
	memset(&got, 0, sizeof(got));
	if (mas_plugin.funcs.auth_delete_user(&mas_plugin, &a) != st_allow)
		return mas_stop(0);
	/* The account is gone afterwards (looked up by its registered case). */
	return mas_stop(mas_plugin.funcs.auth_get_user(&mas_plugin, "Boss", &got) == st_default);
});

/* A legacy database whose schema lacks the case-insensitive constraint gains
   it from the index the plugin creates at startup: after registering "Boss",
   the case-variant "boss" is rejected. */
EXO_TEST(mas_defensive_index_upgrades_legacy_db, {
	const char* db2 = "test_mod_auth_sqlite_legacy.db";
	struct plugin_handle p;
	struct auth_info a;
	sqlite3* db = 0;
	char cfg[256];
	int ok;

	remove(db2);
	if (sqlite3_open(db2, &db) != SQLITE_OK)
		return 0;
	/* Old-style schema: plain columns, no case-insensitive uniqueness. */
	if (sqlite3_exec(db, "CREATE TABLE users (nickname TEXT, password TEXT, credentials TEXT);", 0, 0, 0) != SQLITE_OK)
	{
		sqlite3_close(db);
		remove(db2);
		return 0;
	}
	sqlite3_close(db);

	memset(&p, 0, sizeof(p));
	snprintf(cfg, sizeof(cfg), "file=%s", db2);
	if (plugin_register(&p, cfg) != 0)
	{
		remove(db2);
		return 0;
	}

	a = mas_info("Boss", "secret", auth_cred_user);
	ok = (p.funcs.auth_register_user(&p, &a) == st_allow);
	a = mas_info("boss", "other", auth_cred_user);
	ok = ok && (p.funcs.auth_register_user(&p, &a) == st_deny);

	plugin_unregister(&p);
	remove(db2);
	return ok;
});

/* A legacy database that already holds case-duplicate rows must not stop the
   plugin from loading: the index cannot be created (a warning is logged), but
   plugin_register still succeeds. */
EXO_TEST(mas_defensive_index_tolerates_existing_dups, {
	const char* db3 = "test_mod_auth_sqlite_dups.db";
	struct plugin_handle p;
	sqlite3* db = 0;
	char cfg[256];
	int rc;

	remove(db3);
	if (sqlite3_open(db3, &db) != SQLITE_OK)
		return 0;
	rc = sqlite3_exec(db,
		"CREATE TABLE users (nickname TEXT, password TEXT, credentials TEXT);"
		"INSERT INTO users VALUES ('Boss','a','user');"
		"INSERT INTO users VALUES ('boss','b','user');", 0, 0, 0);
	sqlite3_close(db);
	if (rc != SQLITE_OK)
	{
		remove(db3);
		return 0;
	}

	memset(&p, 0, sizeof(p));
	snprintf(cfg, sizeof(cfg), "file=%s", db3);
	rc = plugin_register(&p, cfg);
	if (rc == 0)
		plugin_unregister(&p);
	remove(db3);
	return rc == 0;
});

/* --- Ban storage (auth_ban_add / auth_ban_del / auth_is_banned) --- */

static struct ban_info mas_ban(const char* cid, const char* nick)
{
	struct ban_info b;
	memset(&b, 0, sizeof(b));
	if (cid && *cid)  { b.flags |= ban_cid;      snprintf(b.cid, sizeof(b.cid), "%s", cid); }
	if (nick && *nick){ b.flags |= ban_nickname; snprintf(b.nickname, sizeof(b.nickname), "%s", nick); }
	return b;
}

static struct mas_user mas_puser(const char* cid, const char* nick)
{
	struct mas_user u;
	memset(&u, 0, sizeof(u));
	snprintf(u.cid, sizeof(u.cid), "%s", cid);
	snprintf(u.nick, sizeof(u.nick), "%s", nick);
	return u;
}

#define MAS_CID "3AGHMAASJA2RFNM22AA6753V7B7DYEPNTIWHBAY"

/* mas_start(), with one ban already stored. */
static int mas_start_with_ban(struct ban_info b)
{
	return mas_start() && mas_plugin.funcs.auth_ban_add(&mas_plugin, &b) == st_allow;
}

/* The ban the lookup tests below check against: MAS_CID and "Eviluser". */
#define MAS_EVIL_BAN() mas_start_with_ban(mas_ban(MAS_CID, "Eviluser"))

EXO_TEST(mas_ban_funcs, {
	if (!mas_start())
		return mas_stop(0);
	return mas_stop(mas_plugin.funcs.auth_ban_add
		&& mas_plugin.funcs.auth_ban_del
		&& mas_plugin.funcs.auth_is_banned);
});

EXO_TEST(mas_ban_add, {
	struct ban_info b = mas_ban(MAS_CID, "Eviluser");
	if (!mas_start())
		return mas_stop(0);
	return mas_stop(mas_plugin.funcs.auth_ban_add(&mas_plugin, &b) == st_allow);
});

/* A user matching the banned CID (any nick) is banned; expiry 0 = permanent. */
EXO_TEST(mas_banned_by_cid, {
	struct mas_user u = mas_puser(MAS_CID, "SomeOtherNick");
	time_t exp = -1;
	if (!MAS_EVIL_BAN())
		return mas_stop(0);
	return mas_stop(mas_plugin.funcs.auth_is_banned(&mas_plugin, mas_as_puser(&u), &exp, NULL) == st_deny && exp == 0);
});

/* A user matching the banned nick (any CID), case-insensitively, is banned. */
EXO_TEST(mas_banned_by_nick, {
	struct mas_user u = mas_puser("CLEANCID000000000000000000000000000000A", "eviluser");
	time_t exp = 0;
	if (!MAS_EVIL_BAN())
		return mas_stop(0);
	return mas_stop(mas_plugin.funcs.auth_is_banned(&mas_plugin, mas_as_puser(&u), &exp, NULL) == st_deny);
});

/* An unrelated user is not banned. */
EXO_TEST(mas_not_banned, {
	struct mas_user u = mas_puser("CLEANCID000000000000000000000000000000A", "innocent");
	time_t exp = 0;
	if (!MAS_EVIL_BAN())
		return mas_stop(0);
	return mas_stop(mas_plugin.funcs.auth_is_banned(&mas_plugin, mas_as_puser(&u), &exp, NULL) == st_default);
});

/* #139: a ban lookup that fails refuses the login (as a short temporary ban)
   rather than reading as "not banned". Here the bans table is replaced behind
   the plugin's back with one the query cannot use. */
EXO_TEST(mas_ban_lookup_failure_refused, {
	struct mas_user u = mas_puser(MAS_CID, "Eviluser");
	time_t exp = 0;
	char reason[MAX_BAN_REASON] = "";
	if (!mas_start()
		|| !mas_exec("DROP TABLE bans; CREATE TABLE bans (x INTEGER);"))
		return mas_stop(0);
	return mas_stop(mas_plugin.funcs.auth_is_banned(&mas_plugin, mas_as_puser(&u), &exp, reason) == st_deny
		&& exp > time(NULL) && reason[0] != '\0');
});

/* Another process holding the database locked: the lookup waits out the busy
   timeout and then refuses, instead of letting a banned user in. */
EXO_TEST(mas_ban_lookup_locked_refused, {
	struct mas_user u = mas_puser(MAS_CID, "Eviluser");
	time_t exp = 0;
	sqlite3* other = 0;
	int ok;
	if (!MAS_EVIL_BAN())
		return mas_stop(0);
	if (sqlite3_open(MAS_DB, &other) != SQLITE_OK
		|| sqlite3_exec(other, "BEGIN EXCLUSIVE;", 0, 0, 0) != SQLITE_OK)
	{
		sqlite3_close(other);
		return mas_stop(0);
	}
	ok = mas_plugin.funcs.auth_is_banned(&mas_plugin, mas_as_puser(&u), &exp, NULL) == st_deny;
	sqlite3_exec(other, "ROLLBACK;", 0, 0, 0);
	sqlite3_close(other);
	return mas_stop(ok);
});

/* Once the lock is gone an unrelated user is not banned: the refusal above
   is the lock, not a stuck state. */
EXO_TEST(mas_ban_lookup_after_lock, {
	struct mas_user u = mas_puser("CLEANCID000000000000000000000000000000A", "innocent");
	time_t exp = 0;
	sqlite3* other = 0;
	if (!MAS_EVIL_BAN())
		return mas_stop(0);
	if (sqlite3_open(MAS_DB, &other) != SQLITE_OK
		|| sqlite3_exec(other, "BEGIN EXCLUSIVE; ROLLBACK;", 0, 0, 0) != SQLITE_OK)
	{
		sqlite3_close(other);
		return mas_stop(0);
	}
	sqlite3_close(other);
	return mas_stop(mas_plugin.funcs.auth_is_banned(&mas_plugin, mas_as_puser(&u), &exp, NULL) == st_default);
});

/* Unban by nick (hub offers the target as both fields) removes the record. */
EXO_TEST(mas_ban_del, {
	struct ban_info b = mas_ban("Eviluser", "Eviluser");
	struct mas_user u = mas_puser(MAS_CID, "Eviluser");
	time_t exp = 0;
	if (!MAS_EVIL_BAN())
		return mas_stop(0);
	if (mas_plugin.funcs.auth_ban_del(&mas_plugin, &b) != st_allow)
		return mas_stop(0);
	return mas_stop(mas_plugin.funcs.auth_is_banned(&mas_plugin, mas_as_puser(&u), &exp, NULL) == st_default);
});

/* Deleting a ban that does not exist reports "no opinion" (st_default). */
EXO_TEST(mas_ban_del_missing, {
	struct ban_info b = mas_ban("nope", "nope");
	if (!mas_start())
		return mas_stop(0);
	return mas_stop(mas_plugin.funcs.auth_ban_del(&mas_plugin, &b) == st_default);
});

/* Timed bans: a future expiry is enforced; a past expiry is treated as lifted. */
static struct ban_info mas_ban_exp(const char* cid, const char* nick, time_t expiry)
{
	struct ban_info b = mas_ban(cid, nick);
	b.expiry = expiry;
	return b;
}
EXO_TEST(mas_timed_future_add, {
	struct ban_info b = mas_ban_exp("TIMEDCID000000000000000000000000000000A", "timeduser", 2000000000);
	if (!mas_start())
		return mas_stop(0);
	return mas_stop(mas_plugin.funcs.auth_ban_add(&mas_plugin, &b) == st_allow);
});
EXO_TEST(mas_timed_future_hit, {
	struct mas_user u = mas_puser("TIMEDCID000000000000000000000000000000A", "whoever");
	time_t exp = 0;
	if (!mas_start_with_ban(mas_ban_exp("TIMEDCID000000000000000000000000000000A", "timeduser", 2000000000)))
		return mas_stop(0);
	return mas_stop(mas_plugin.funcs.auth_is_banned(&mas_plugin, mas_as_puser(&u), &exp, NULL) == st_deny && exp == 2000000000);
});
EXO_TEST(mas_timed_past_add, {
	struct ban_info b = mas_ban_exp("EXPIREDCID00000000000000000000000000000A", "expireduser", 1);
	if (!mas_start())
		return mas_stop(0);
	return mas_stop(mas_plugin.funcs.auth_ban_add(&mas_plugin, &b) == st_allow);
});
EXO_TEST(mas_timed_past_miss, {
	struct mas_user u = mas_puser("EXPIREDCID00000000000000000000000000000A", "whoever");
	time_t exp = 0;
	if (!mas_start_with_ban(mas_ban_exp("EXPIREDCID00000000000000000000000000000A", "expireduser", 1)))
		return mas_stop(0);
	return mas_stop(mas_plugin.funcs.auth_is_banned(&mas_plugin, mas_as_puser(&u), &exp, NULL) == st_default);
});

/* A stored ban reason is persisted and returned by auth_is_banned. */
EXO_TEST(mas_reason_add, {
	struct ban_info b = mas_ban("REASONCID00000000000000000000000000000A", "reasonuser");
	if (!mas_start())
		return mas_stop(0);
	snprintf(b.reason, sizeof(b.reason), "spam then flooding");
	return mas_stop(mas_plugin.funcs.auth_ban_add(&mas_plugin, &b) == st_allow);
});
EXO_TEST(mas_reason_hit, {
	struct mas_user u = mas_puser("REASONCID00000000000000000000000000000A", "whoever");
	time_t exp = 0;
	char reason[MAX_BAN_REASON];
	struct ban_info b = mas_ban("REASONCID00000000000000000000000000000A", "reasonuser");
	reason[0] = '\0';
	snprintf(b.reason, sizeof(b.reason), "spam then flooding");
	if (!mas_start_with_ban(b))
		return mas_stop(0);
	return mas_stop(mas_plugin.funcs.auth_is_banned(&mas_plugin, mas_as_puser(&u), &exp, reason) == st_deny
		&& strcmp(reason, "spam then flooding") == 0);
});

EXO_TEARDOWN({
	return mas_stop(1);
});

/* ---- account lookup: unknown, refused, failed (issue #130) --------------- */

/* Not exclusive: a nick the database does not hold is passed on (a guest). */
EXO_TEST(mas_unknown_passed_on, {
	struct auth_info info;
	if (!mas_start())
		return mas_stop(0);
	return mas_stop(mas_plugin.funcs.auth_get_user(&mas_plugin, "stranger", &info) == st_default);
});

/* A database that cannot be read is not one without accounts: nobody can tell
   whether the nick is registered, so it is refused. */
EXO_TEST(mas_damaged_database_refused, {
	struct auth_info info;
	FILE* f;
	int i;
	mas_stop(1);
	f = fopen(MAS_DB, "w");
	if (!f)
		return 0;
	for (i = 0; i < 200; i++)
		fprintf(f, "this is not a database\n");
	fclose(f);
	if (plugin_register(&mas_plugin, "file=" MAS_DB) != 0)
		return mas_stop(0);
	return mas_stop(mas_plugin.funcs.auth_get_user(&mas_plugin, "Boss", &info) == st_deny);
});

/* exclusive: only accounts in this database may log in. */
EXO_TEST(mas_exclusive_unknown_refused, {
	struct auth_info info;
	if (!mas_start_with(1, "exclusive=1"))
		return mas_stop(0);
	return mas_stop(mas_plugin.funcs.auth_get_user(&mas_plugin, "stranger", &info) == st_deny);
});

EXO_TEST(mas_exclusive_account_allowed, {
	struct auth_info info;
	if (!mas_start_with(1, "exclusive=1")
		|| !mas_exec("INSERT INTO users VALUES ('Boss', 'secret', 'admin');"))
		return mas_stop(0);
	return mas_stop(mas_plugin.funcs.auth_get_user(&mas_plugin, "boss", &info) == st_allow
		&& info.credentials == auth_cred_admin);
});

/* #138: exclusive restricts logins, not moderation. A ban is stored and
   applies, and an account can still be deleted. */
EXO_TEST(mas_exclusive_ban_stored, {
	struct ban_info b = mas_ban(MAS_CID, "Eviluser");
	struct mas_user u = mas_puser(MAS_CID, "Eviluser");
	time_t exp = -1;
	if (!mas_start_with(1, "exclusive=1"))
		return mas_stop(0);
	if (mas_plugin.funcs.auth_ban_add(&mas_plugin, &b) != st_allow)
		return mas_stop(0);
	return mas_stop(mas_plugin.funcs.auth_is_banned(&mas_plugin, mas_as_puser(&u), &exp, NULL) == st_deny);
});

EXO_TEST(mas_exclusive_delete_user, {
	struct auth_info a = mas_info("Boss", "", auth_cred_none);
	struct auth_info info;
	if (!mas_start_with(1, "exclusive=1")
		|| !mas_exec("INSERT INTO users VALUES ('Boss', 'secret', 'admin');"))
		return mas_stop(0);
	if (mas_plugin.funcs.auth_delete_user(&mas_plugin, &a) != st_allow)
		return mas_stop(0);
	return mas_stop(mas_plugin.funcs.auth_get_user(&mas_plugin, "boss", &info) == st_deny);
});

/* A stored level that does not parse makes the record unusable: the login is
   refused, not let through at whatever level the lookup started from. "link"
   is one such level -- it would otherwise outrank super. */
EXO_TEST(mas_link_level_refused, {
	struct auth_info info;
	if (!mas_start_with(1, NULL)
		|| !mas_exec("INSERT INTO users VALUES ('Relay', 'secret', 'link');"))
		return mas_stop(0);
	return mas_stop(mas_plugin.funcs.auth_get_user(&mas_plugin, "relay", &info) == st_deny);
});

EXO_TEST(mas_unknown_level_refused, {
	struct auth_info info;
	if (!mas_start_with(1, NULL)
		|| !mas_exec("INSERT INTO users VALUES ('Typo', 'secret', 'amdin');"))
		return mas_stop(0);
	return mas_stop(mas_plugin.funcs.auth_get_user(&mas_plugin, "typo", &info) == st_deny);
});

/* A fresh install has no users table: that is "no accounts", not a failure,
   or the default plugin set would refuse every login on a new hub. */
EXO_TEST(mas_no_users_table_passed_on, {
	struct auth_info info;
	if (!mas_start_with(0, NULL))
		return mas_stop(0);
	return mas_stop(mas_plugin.funcs.auth_get_user(&mas_plugin, "stranger", &info) == st_default);
});

EXO_TEST(mas_no_users_table_exclusive_refused, {
	struct auth_info info;
	if (!mas_start_with(0, "exclusive=1"))
		return mas_stop(0);
	return mas_stop(mas_plugin.funcs.auth_get_user(&mas_plugin, "stranger", &info) == st_deny);
});

/* The table appearing while the hub runs (uhub-passwd) is picked up. */
EXO_TEST(mas_users_table_created_later, {
	struct auth_info info;
	if (!mas_start_with(0, NULL)
		|| !mas_exec("CREATE TABLE users (nickname CHAR COLLATE NOCASE NOT NULL UNIQUE, password TEXT, credentials TEXT);"
		             "INSERT INTO users VALUES ('Boss', 'secret', 'user');"))
		return mas_stop(0);
	return mas_stop(mas_plugin.funcs.auth_get_user(&mas_plugin, "Boss", &info) == st_allow
		&& info.credentials == auth_cred_user);
});

/* A lookup that fails must not let a registered nick in as a guest without
   its password. Here the table is there but not one the query can use. */
EXO_TEST(mas_lookup_failure_refused, {
	struct auth_info info;
	if (!mas_start()
		|| !mas_exec("DROP TABLE users; CREATE TABLE users (something TEXT);"))
		return mas_stop(0);
	return mas_stop(mas_plugin.funcs.auth_get_user(&mas_plugin, "Boss", &info) == st_deny);
});

/* A registered nick whose record carries no credential is refused, not
   treated as unknown. */
EXO_TEST(mas_record_without_credential_refused, {
	struct auth_info info;
	if (!mas_start() || !mas_exec("INSERT INTO users VALUES ('Boss', 'secret', NULL);"))
		return mas_stop(0);
	return mas_stop(mas_plugin.funcs.auth_get_user(&mas_plugin, "Boss", &info) == st_deny);
});


/* An account that is not there was neither updated nor deleted, and saying it
   was would tell an operator that a password had been changed. */
EXO_TEST(mas_update_and_delete_missing, {
	struct auth_info a = mas_info("nobody", "secret", auth_cred_user);
	if (!mas_start_with_boss())
		return mas_stop(0);
	return mas_stop(mas_plugin.funcs.auth_update_user(&mas_plugin, &a) != st_allow
		&& mas_plugin.funcs.auth_delete_user(&mas_plugin, &a) != st_allow);
});
