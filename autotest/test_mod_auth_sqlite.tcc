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

EXO_TEST(mas_setup, {
	sqlite3* db = 0;
	int rc;
	char cfg[256];

	remove(MAS_DB);
	if (sqlite3_open(MAS_DB, &db) != SQLITE_OK)
		return 0;
	/* The plugin opens the database but does not create the schema; mirror the
	   one uhub-passwd creates, including the case-insensitive UNIQUE nick. */
	rc = sqlite3_exec(db, "CREATE TABLE users (nickname CHAR COLLATE NOCASE NOT NULL UNIQUE, password TEXT, credentials TEXT);", 0, 0, 0);
	sqlite3_close(db);
	if (rc != SQLITE_OK)
		return 0;

	memset(&mas_plugin, 0, sizeof(mas_plugin));
	snprintf(cfg, sizeof(cfg), "file=%s", MAS_DB);
	/* auth_is_banned reads the user through the hub accessors, so they must be
	   in place before any ban test runs. */
	mas_plugin.hub.get_user_nick = mas_get_nick;
	mas_plugin.hub.get_user_cid = mas_get_cid;
	return plugin_register(&mas_plugin, cfg) == 0
		&& mas_plugin.funcs.auth_get_user
		&& mas_plugin.funcs.auth_register_user
		&& mas_plugin.funcs.auth_update_user
		&& mas_plugin.funcs.auth_delete_user;
});

EXO_TEST(mas_register, {
	struct auth_info a = mas_info("Boss", "secret", auth_cred_user);
	return mas_plugin.funcs.auth_register_user(&mas_plugin, &a) == st_allow;
});

/* The case-insensitive UNIQUE constraint rejects a nick that collides with an
   existing registration only by case (registering "boss" when "Boss" exists). */
EXO_TEST(mas_register_dup_case_rejected, {
	struct auth_info a = mas_info("boss", "other", auth_cred_user);
	struct auth_info got;
	memset(&got, 0, sizeof(got));
	if (mas_plugin.funcs.auth_register_user(&mas_plugin, &a) != st_deny)
		return 0;
	/* The original registration is intact and unchanged. */
	if (mas_plugin.funcs.auth_get_user(&mas_plugin, "Boss", &got) != st_allow)
		return 0;
	return !strcmp(got.nickname, "Boss") && !strcmp(got.password, "secret");
});

EXO_TEST(mas_get_exact, {
	struct auth_info a;
	memset(&a, 0, sizeof(a));
	if (mas_plugin.funcs.auth_get_user(&mas_plugin, "Boss", &a) != st_allow)
		return 0;
	return a.credentials == auth_cred_user
		&& !strcmp(a.nickname, "Boss")
		&& !strcmp(a.password, "secret");
});

/* L-8: a lowercase variant resolves to the registered account and returns its
   canonical stored case. */
EXO_TEST(mas_get_case_lower, {
	struct auth_info a;
	memset(&a, 0, sizeof(a));
	if (mas_plugin.funcs.auth_get_user(&mas_plugin, "boss", &a) != st_allow)
		return 0;
	return a.credentials == auth_cred_user && !strcmp(a.nickname, "Boss");
});

EXO_TEST(mas_get_case_upper, {
	struct auth_info a;
	memset(&a, 0, sizeof(a));
	return mas_plugin.funcs.auth_get_user(&mas_plugin, "BOSS", &a) == st_allow;
});

EXO_TEST(mas_get_missing, {
	struct auth_info a;
	memset(&a, 0, sizeof(a));
	return mas_plugin.funcs.auth_get_user(&mas_plugin, "stranger", &a) == st_default;
});

/* Update matches the nick case-insensitively (a lowercase "boss" updates the
   registered "Boss"), consistent with the get_user lookup. */
EXO_TEST(mas_update_case_insensitive, {
	struct auth_info a = mas_info("boss", "newpass", auth_cred_operator);
	struct auth_info got;
	memset(&got, 0, sizeof(got));
	if (mas_plugin.funcs.auth_update_user(&mas_plugin, &a) != st_allow)
		return 0;
	if (mas_plugin.funcs.auth_get_user(&mas_plugin, "Boss", &got) != st_allow)
		return 0;
	return got.credentials == auth_cred_operator && !strcmp(got.password, "newpass");
});

/* auth_delete_user removes the registered account (returns st_allow), matching
   the nick case-insensitively -- deleting "boss" removes "Boss" -- so a
   subsequent lookup misses. */
EXO_TEST(mas_delete_case_insensitive, {
	struct auth_info a = mas_info("boss", "", auth_cred_user);
	struct auth_info got;
	memset(&got, 0, sizeof(got));
	if (mas_plugin.funcs.auth_delete_user(&mas_plugin, &a) != st_allow)
		return 0;
	/* The account is gone afterwards (looked up by its registered case). */
	return mas_plugin.funcs.auth_get_user(&mas_plugin, "Boss", &got) == st_default;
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

EXO_TEST(mas_ban_funcs, {
	return mas_plugin.funcs.auth_ban_add
		&& mas_plugin.funcs.auth_ban_del
		&& mas_plugin.funcs.auth_is_banned;
});

EXO_TEST(mas_ban_add, {
	struct ban_info b = mas_ban(MAS_CID, "Eviluser");
	return mas_plugin.funcs.auth_ban_add(&mas_plugin, &b) == st_allow;
});

/* A user matching the banned CID (any nick) is banned; expiry 0 = permanent. */
EXO_TEST(mas_banned_by_cid, {
	struct mas_user u = mas_puser(MAS_CID, "SomeOtherNick");
	time_t exp = -1;
	return mas_plugin.funcs.auth_is_banned(&mas_plugin, mas_as_puser(&u), &exp, NULL) == st_deny && exp == 0;
});

/* A user matching the banned nick (any CID), case-insensitively, is banned. */
EXO_TEST(mas_banned_by_nick, {
	struct mas_user u = mas_puser("CLEANCID000000000000000000000000000000A", "eviluser");
	time_t exp = 0;
	return mas_plugin.funcs.auth_is_banned(&mas_plugin, mas_as_puser(&u), &exp, NULL) == st_deny;
});

/* An unrelated user is not banned. */
EXO_TEST(mas_not_banned, {
	struct mas_user u = mas_puser("CLEANCID000000000000000000000000000000A", "innocent");
	time_t exp = 0;
	return mas_plugin.funcs.auth_is_banned(&mas_plugin, mas_as_puser(&u), &exp, NULL) == st_default;
});

/* Unban by nick (hub offers the target as both fields) removes the record. */
EXO_TEST(mas_ban_del, {
	struct ban_info b = mas_ban("Eviluser", "Eviluser");
	struct mas_user u = mas_puser(MAS_CID, "Eviluser");
	time_t exp = 0;
	if (mas_plugin.funcs.auth_ban_del(&mas_plugin, &b) != st_allow)
		return 0;
	return mas_plugin.funcs.auth_is_banned(&mas_plugin, mas_as_puser(&u), &exp, NULL) == st_default;
});

/* Deleting a ban that does not exist reports "no opinion" (st_default). */
EXO_TEST(mas_ban_del_missing, {
	struct ban_info b = mas_ban("nope", "nope");
	return mas_plugin.funcs.auth_ban_del(&mas_plugin, &b) == st_default;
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
	return mas_plugin.funcs.auth_ban_add(&mas_plugin, &b) == st_allow;
});
EXO_TEST(mas_timed_future_hit, {
	struct mas_user u = mas_puser("TIMEDCID000000000000000000000000000000A", "whoever");
	time_t exp = 0;
	return mas_plugin.funcs.auth_is_banned(&mas_plugin, mas_as_puser(&u), &exp, NULL) == st_deny && exp == 2000000000;
});
EXO_TEST(mas_timed_past_add, {
	struct ban_info b = mas_ban_exp("EXPIREDCID00000000000000000000000000000A", "expireduser", 1);
	return mas_plugin.funcs.auth_ban_add(&mas_plugin, &b) == st_allow;
});
EXO_TEST(mas_timed_past_miss, {
	struct mas_user u = mas_puser("EXPIREDCID00000000000000000000000000000A", "whoever");
	time_t exp = 0;
	return mas_plugin.funcs.auth_is_banned(&mas_plugin, mas_as_puser(&u), &exp, NULL) == st_default;
});

/* A stored ban reason is persisted and returned by auth_is_banned. */
EXO_TEST(mas_reason_add, {
	struct ban_info b = mas_ban("REASONCID00000000000000000000000000000A", "reasonuser");
	snprintf(b.reason, sizeof(b.reason), "spam then flooding");
	return mas_plugin.funcs.auth_ban_add(&mas_plugin, &b) == st_allow;
});
EXO_TEST(mas_reason_hit, {
	struct mas_user u = mas_puser("REASONCID00000000000000000000000000000A", "whoever");
	time_t exp = 0;
	char reason[MAX_BAN_REASON];
	reason[0] = '\0';
	return mas_plugin.funcs.auth_is_banned(&mas_plugin, mas_as_puser(&u), &exp, reason) == st_deny
		&& strcmp(reason, "spam then flooding") == 0;
});

EXO_TEST(mas_teardown, {
	int rc = plugin_unregister(&mas_plugin);
	remove(MAS_DB);
	return rc == 0;
});

/* ---- account lookup: unknown, refused, failed (issue #130) ---------------
 *
 * Each test builds its own database and plugin instance (mx_*), separate from
 * the mas_* fixture above, and tears it down again.
 */

#define MX_DB "test_mod_auth_sqlite_x.db"
#define MX_SCHEMA "CREATE TABLE users (nickname CHAR COLLATE NOCASE NOT NULL UNIQUE, password TEXT, credentials TEXT);"

static struct plugin_handle mx_plugin;

static int mx_exec(const char* sql)
{
	sqlite3* db = 0;
	int ok = sqlite3_open(MX_DB, &db) == SQLITE_OK
		&& (!sql || sqlite3_exec(db, sql, 0, 0, 0) == SQLITE_OK);
	sqlite3_close(db);
	return ok;
}

/* A new database (with the users table, or without it as on a fresh install)
   and the plugin registered on it with the given extra configuration. */
static int mx_start(int users_table, const char* extra)
{
	char cfg[256];
	remove(MX_DB);
	if (!mx_exec(users_table ? MX_SCHEMA : NULL))
		return 0;
	memset(&mx_plugin, 0, sizeof(mx_plugin));
	snprintf(cfg, sizeof(cfg), "file=%s %s", MX_DB, extra ? extra : "");
	mx_plugin.hub.get_user_nick = mas_get_nick;
	mx_plugin.hub.get_user_cid = mas_get_cid;
	return plugin_register(&mx_plugin, cfg) == 0 && mx_plugin.funcs.auth_get_user;
}

static int mx_stop(int ok)
{
	if (mx_plugin.ptr)
		plugin_unregister(&mx_plugin);
	memset(&mx_plugin, 0, sizeof(mx_plugin));
	remove(MX_DB);
	return ok;
}

static plugin_st mx_lookup(const char* nick, struct auth_info* info)
{
	return mx_plugin.funcs.auth_get_user(&mx_plugin, nick, info);
}

/* Not exclusive: a nick the database does not hold is passed on (a guest). */
EXO_TEST(mas_unknown_passed_on, {
	struct auth_info info;
	if (!mx_start(1, NULL))
		return mx_stop(0);
	return mx_stop(mx_lookup("stranger", &info) == st_default);
});

/* exclusive: only accounts in this database may log in. */
EXO_TEST(mas_exclusive_unknown_refused, {
	struct auth_info info;
	if (!mx_start(1, "exclusive=1"))
		return mx_stop(0);
	return mx_stop(mx_lookup("stranger", &info) == st_deny);
});

EXO_TEST(mas_exclusive_account_allowed, {
	struct auth_info info;
	if (!mx_start(1, "exclusive=1") || !mx_exec("INSERT INTO users VALUES ('Boss', 'secret', 'admin');"))
		return mx_stop(0);
	return mx_stop(mx_lookup("boss", &info) == st_allow && info.credentials == auth_cred_admin);
});

/* A fresh install has no users table: that is "no accounts", not a failure,
   or every login on a new hub would be refused. */
EXO_TEST(mas_no_users_table_passed_on, {
	struct auth_info info;
	if (!mx_start(0, NULL))
		return mx_stop(0);
	return mx_stop(mx_lookup("stranger", &info) == st_default);
});

EXO_TEST(mas_no_users_table_exclusive_refused, {
	struct auth_info info;
	if (!mx_start(0, "exclusive=1"))
		return mx_stop(0);
	return mx_stop(mx_lookup("stranger", &info) == st_deny);
});

/* The table appearing while the hub runs (uhub-passwd) is picked up. */
EXO_TEST(mas_users_table_created_later, {
	struct auth_info info;
	if (!mx_start(0, NULL) || !mx_exec(MX_SCHEMA "INSERT INTO users VALUES ('Boss', 'secret', 'user');"))
		return mx_stop(0);
	return mx_stop(mx_lookup("Boss", &info) == st_allow && info.credentials == auth_cred_user);
});

/* A lookup that fails must not let a registered nick in as a guest without
   its password. Here the table is there but not one the query can use. */
EXO_TEST(mas_lookup_failure_refused, {
	struct auth_info info;
	if (!mx_start(1, NULL) || !mx_exec("DROP TABLE users; CREATE TABLE users (something TEXT);"))
		return mx_stop(0);
	return mx_stop(mx_lookup("Boss", &info) == st_deny);
});

/* A registered nick whose record carries no credential is refused, not
   treated as unknown. */
EXO_TEST(mas_record_without_credential_refused, {
	struct auth_info info;
	if (!mx_start(1, NULL) || !mx_exec("INSERT INTO users VALUES ('Boss', 'secret', NULL);"))
		return mx_stop(0);
	return mx_stop(mx_lookup("Boss", &info) == st_deny);
});

/* A database that cannot be read is not one without accounts: nobody can tell
   whether the nick is registered, so it is refused. */
EXO_TEST(mas_damaged_database_refused, {
	struct auth_info info;
	FILE* f = fopen(MX_DB, "w");
	int i;
	int ok;
	if (!f)
		return 0;
	for (i = 0; i < 200; i++)
		fprintf(f, "this is not a database\n");
	fclose(f);
	memset(&mx_plugin, 0, sizeof(mx_plugin));
	ok = plugin_register(&mx_plugin, "file=" MX_DB) != 0 || mx_lookup("Boss", &info) == st_deny;
	return mx_stop(ok);
});

/* #139: a ban lookup that fails refuses the login, as a short ban, rather than
   reading as "not banned". */
static int mx_ban_refused(void)
{
	struct mas_user u = mas_puser(MAS_CID, "Eviluser");
	time_t exp = 0;
	char reason[MAX_BAN_REASON] = "";
	return mx_plugin.funcs.auth_is_banned(&mx_plugin, mas_as_puser(&u), &exp, reason) == st_deny
		&& exp > time(NULL) && reason[0] != '\0';
}

EXO_TEST(mas_ban_lookup_failure_refused, {
	if (!mx_start(1, NULL) || !mx_exec("DROP TABLE bans; CREATE TABLE bans (x INTEGER);"))
		return mx_stop(0);
	return mx_stop(mx_ban_refused());
});

/* Another process holds the database locked, past the busy timeout. */
EXO_TEST(mas_ban_lookup_locked_refused, {
	struct mas_user u = mas_puser(MAS_CID, "innocent");
	time_t exp = 0;
	sqlite3* other = 0;
	int ok;
	if (!mx_start(1, NULL))
		return mx_stop(0);
	ok = sqlite3_open(MX_DB, &other) == SQLITE_OK
		&& sqlite3_exec(other, "BEGIN EXCLUSIVE;", 0, 0, 0) == SQLITE_OK
		&& mx_ban_refused()
		&& sqlite3_exec(other, "ROLLBACK;", 0, 0, 0) == SQLITE_OK
		&& mx_plugin.funcs.auth_is_banned(&mx_plugin, mas_as_puser(&u), &exp, NULL) == st_default;
	sqlite3_close(other);
	return mx_stop(ok);
});
