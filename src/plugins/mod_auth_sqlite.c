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

#include "plugin_api/handle.h"
#include "util/config_token.h"
#include "util/log.h"
#include "util/memory.h"
#include "util/misc.h"
#include <sqlite3.h>

static void set_error_message(struct plugin_handle *plugin, const char *msg) {
    plugin->error_msg = msg;
}

#define SQL_BUSY_TIMEOUT_MS   1000
#define SQL_BAN_RETRY_SECONDS 60

struct sql_data {
    int exclusive;
    sqlite3 *db;
};

static struct sql_data *parse_config(const char *line, struct plugin_handle *plugin) {
    struct sql_data *data = (struct sql_data *)hub_malloc_zero(sizeof(struct sql_data));
    struct cfg_tokens *tokens = cfg_tokenize_params(line);
    char *token = cfg_token_get_first(tokens);

    if (!data)
        return 0;

    while (token) {
        struct cfg_settings *setting = cfg_settings_split(token);

        if (!setting) {
            set_error_message(plugin, "Unable to parse startup parameters");
            cfg_tokens_free(tokens);
            hub_free(data);
            return 0;
        }

        if (strcmp(cfg_settings_get_key(setting), "file") == 0) {
            if (!data->db) {
                /* It holds passwords in clear text, as ADC requires. */
                file_create_private(cfg_settings_get_value(setting), 0600);
                if (file_is_world_readable(cfg_settings_get_value(setting)))
                    LOG_WARN("%s holds passwords and can be read by every user on this machine. "
                             "Run \"chmod o= %s\".",
                             cfg_settings_get_value(setting), cfg_settings_get_value(setting));
                if (sqlite3_open(cfg_settings_get_value(setting), &data->db)) {
                    sqlite3_close(data->db);
                    cfg_tokens_free(tokens);
                    cfg_settings_free(setting);
                    hub_free(data);
                    set_error_message(plugin, "Unable to open database file");
                    return 0;
                }
                /* Another process writing (uhub-passwd, a backup) holds the
                   lock briefly; wait for it rather than fail the lookup. Kept
                   short: the hub is single-threaded and waits with it. */
                sqlite3_busy_timeout(data->db, SQL_BUSY_TIMEOUT_MS);
            }
        } else if (strcmp(cfg_settings_get_key(setting), "exclusive") == 0) {
            if (!string_to_boolean(cfg_settings_get_value(setting), &data->exclusive))
                data->exclusive = 1;
        } else {
            set_error_message(plugin, "Unknown startup parameters given");
            cfg_tokens_free(tokens);
            cfg_settings_free(setting);
            hub_free(data);
            return 0;
        }

        cfg_settings_free(setting);
        token = cfg_token_get_next(tokens);
    }
    cfg_tokens_free(tokens);

    if (!data->db) {
        set_error_message(plugin, "No database file is given, use file=<database>");
        hub_free(data);
        return 0;
    }

    /* Defensively ensure a case-insensitive UNIQUE index on the nick exists, so
       databases created before the schema carried COLLATE NOCASE also reject
       nicks that differ only by case -- matching the case-insensitive lookups.
       Best-effort: it fails on a table that already holds case-duplicate rows;
       warn (so the operator can clean up) and carry on rather than refuse to
       load and break an existing hub.

       A database with no users table at all is not that case -- it is a hub
       that has not had uhub-passwd run against it yet, which is the normal
       state of a fresh install (SQLite creates the file on open). Skip
       silently there, so the first thing a new operator sees is not a warning
       about a database they have not created yet. */
    {
        sqlite3_stmt* stmt = 0;
        int have_users = 0;

        if (sqlite3_prepare_v2(data->db,
                "SELECT 1 FROM sqlite_master WHERE type='table' AND name='users';",
                -1, &stmt, NULL) == SQLITE_OK) {
            have_users = (sqlite3_step(stmt) == SQLITE_ROW);
            sqlite3_finalize(stmt);
        }

        if (have_users) {
            char* err = 0;
            if (sqlite3_exec(data->db,
                    "CREATE UNIQUE INDEX IF NOT EXISTS uhub_users_nickname_nocase "
                    "ON users (nickname COLLATE NOCASE);",
                    NULL, NULL, &err) != SQLITE_OK) {
                fprintf(stderr, "mod_auth_sqlite: case-insensitive nickname uniqueness "
                    "not enforced (%s); resolve any case-duplicate nicks in the database.\n",
                    err ? err : "unknown error");
                sqlite3_free(err);
            }
        }
    }

    /* Ban storage. Unlike the users table (provisioned by uhub-passwd), the bans
       table is created here so an existing hub gains ban persistence on upgrade
       without a manual migration. */
    {
        char* err = 0;
        if (sqlite3_exec(data->db,
                "CREATE TABLE IF NOT EXISTS bans ("
                "cid TEXT NOT NULL DEFAULT '', nickname TEXT NOT NULL DEFAULT '', "
                "expiry INTEGER NOT NULL DEFAULT 0, reason TEXT NOT NULL DEFAULT '');"
                "CREATE INDEX IF NOT EXISTS uhub_bans_cid ON bans (cid);"
                "CREATE INDEX IF NOT EXISTS uhub_bans_nick ON bans (nickname COLLATE NOCASE);",
                NULL, NULL, &err) != SQLITE_OK) {
            fprintf(stderr, "mod_auth_sqlite: could not create bans table (%s)\n",
                err ? err : "unknown error");
            sqlite3_free(err);
        }
        /* Add columns to a bans table created before timed bans / reasons
           existed. Best-effort: fails harmlessly if the column already exists. */
        err = 0;
        sqlite3_exec(data->db, "ALTER TABLE bans ADD COLUMN expiry INTEGER NOT NULL DEFAULT 0;",
            NULL, NULL, &err);
        sqlite3_free(err);
        err = 0;
        sqlite3_exec(data->db, "ALTER TABLE bans ADD COLUMN reason TEXT NOT NULL DEFAULT '';",
            NULL, NULL, &err);
        sqlite3_free(err);
    }

    return data;
}

/* Whether the users table exists: 1, 0, or -1 if that cannot be told. A fresh
   install has none until uhub-passwd creates it (it may do so while the hub
   runs), and that is "no accounts", not a failed lookup -- which a locked or
   damaged database is. */
static int have_users_table(sqlite3* db) {
    sqlite3_stmt* stmt = 0;
    int rc;
    if (sqlite3_prepare_v2(db, "SELECT 1 FROM sqlite_master WHERE type='table' AND name='users';",
            -1, &stmt, NULL) != SQLITE_OK)
        return -1;
    rc = sqlite3_step(stmt);
    sqlite3_finalize(stmt);
    if (rc == SQLITE_ROW)
        return 1;
    return rc == SQLITE_DONE ? 0 : -1;
}

static plugin_st get_user(struct plugin_handle *plugin, const char *nickname, struct auth_info *data) {
    struct sql_data *sql = (struct sql_data *)plugin->ptr;
    sqlite3_stmt *stmt;
    int rc;
    int found = 0;
    int rows = 0;

    memset(data, 0, sizeof(struct auth_info));

    /* Match the nick case-insensitively (COLLATE NOCASE): otherwise a guest
       logging in as "boss" would miss the registered "Boss" account, dodge the
       password challenge, and get online impersonating that identity.

       A lookup that fails is a refusal, not "no such account": answering
       st_default would let a registered nick in as a guest, without its
       password, whenever the database is locked or broken. */
    rc = sqlite3_prepare_v2(sql->db, "SELECT nickname, password, credentials FROM users WHERE nickname=? COLLATE NOCASE;", -1, &stmt, NULL);
    if (rc != SQLITE_OK) {
        if (have_users_table(sql->db) == 0)
            return sql->exclusive ? st_deny : st_default;
        fprintf(stderr, "mod_auth_sqlite: account lookup failed: %s\n", sqlite3_errmsg(sql->db));
        return st_deny;
    }

    if (sqlite3_bind_text(stmt, 1, nickname, -1, SQLITE_STATIC) != SQLITE_OK) {
        sqlite3_finalize(stmt);
        return st_deny;
    }

    while ((rc = sqlite3_step(stmt)) == SQLITE_ROW) {
        const char *nick = (const char *)sqlite3_column_text(stmt, 0);
        const char *pass = (const char *)sqlite3_column_text(stmt, 1);
        const char *cred = (const char *)sqlite3_column_text(stmt, 2);

        rows++;
        if (nick) {
            strncpy(data->nickname, nick, MAX_NICK_LEN);
            data->nickname[MAX_NICK_LEN] = '\0';
        }

        if (pass) {
            strncpy(data->password, pass, MAX_PASS_LEN);
            data->password[MAX_PASS_LEN] = '\0';
        }

        /* A level that does not parse -- "link", or a typo -- leaves the
           record unusable, like one without a level: refused below. */
        if (cred && auth_string_to_cred(cred, &data->credentials))
            found = 1;
    }

    sqlite3_finalize(stmt);

    if (rc != SQLITE_DONE) {
        fprintf(stderr, "mod_auth_sqlite: account lookup failed: %s\n", sqlite3_errmsg(sql->db));
        return st_deny;
    }
    if (found)
        return st_allow;
    /* The nick is registered but its record is unusable (no credential):
       refuse rather than let the nick in as a guest without its password. */
    if (rows)
        return st_deny;
    /* exclusive: only accounts in this database may log in. */
    return sql->exclusive ? st_deny : st_default;
}

static plugin_st register_user(struct plugin_handle *plugin, struct auth_info *user) {
    struct sql_data *sql = (struct sql_data *)plugin->ptr;
    sqlite3_stmt *stmt;
    const char *cred = auth_cred_to_string(user->credentials);
    int rc;

    rc = sqlite3_prepare_v2(sql->db, "INSERT INTO users (nickname, password, credentials) VALUES(?, ?, ?);", -1, &stmt, NULL);
    if (rc != SQLITE_OK) {
        fprintf(stderr, "Unable to add user \"%s\": %s\n", user->nickname, sqlite3_errmsg(sql->db));
        return st_deny;
    }

    sqlite3_bind_text(stmt, 1, user->nickname, -1, SQLITE_STATIC);
    sqlite3_bind_text(stmt, 2, user->password, -1, SQLITE_STATIC);
    sqlite3_bind_text(stmt, 3, cred, -1, SQLITE_STATIC);

    rc = sqlite3_step(stmt);
    sqlite3_finalize(stmt);

    if (rc != SQLITE_DONE) {
        fprintf(stderr, "Unable to add user \"%s\"\n", user->nickname);
        return st_deny;
    }
    return st_allow;
}

static plugin_st update_user(struct plugin_handle *plugin, struct auth_info *user) {
    struct sql_data *sql = (struct sql_data *)plugin->ptr;
    sqlite3_stmt *stmt;
    const char *cred = auth_cred_to_string(user->credentials);
    int rc;

    /* Case-insensitive nick match, consistent with get_user/delete_user (L-8):
       updating "boss" must find the registered "Boss". */
    rc = sqlite3_prepare_v2(sql->db, "UPDATE users SET password=?, credentials=? WHERE nickname=? COLLATE NOCASE;", -1, &stmt, NULL);
    if (rc != SQLITE_OK) {
        fprintf(stderr, "Unable to update user \"%s\": %s\n", user->nickname, sqlite3_errmsg(sql->db));
        return st_deny;
    }

    sqlite3_bind_text(stmt, 1, user->password, -1, SQLITE_STATIC);
    sqlite3_bind_text(stmt, 2, cred, -1, SQLITE_STATIC);
    sqlite3_bind_text(stmt, 3, user->nickname, -1, SQLITE_STATIC);

    rc = sqlite3_step(stmt);
    sqlite3_finalize(stmt);

    if (rc != SQLITE_DONE) {
        fprintf(stderr, "Unable to update user \"%s\"\n", user->nickname);
        return st_deny;
    }
    /* No such account here. Another storage plugin may have it. */
    if (sqlite3_changes(sql->db) == 0)
        return st_default;
    return st_allow;
}

static plugin_st delete_user(struct plugin_handle *plugin, struct auth_info *user) {
    struct sql_data *sql = (struct sql_data *)plugin->ptr;
    sqlite3_stmt *stmt;
    int rc;

    /* "exclusive" governs who may log in, not what an operator may change:
       refusing here left a compromised account impossible to remove (#138). */

    /* Match the nick case-insensitively, consistent with get_user (L-8): a
       nick's identity does not depend on case, so deleting "boss" must remove a
       registered "Boss" rather than silently leave it in place. */
    rc = sqlite3_prepare_v2(sql->db, "DELETE FROM users WHERE nickname=? COLLATE NOCASE;", -1, &stmt, NULL);
    if (rc != SQLITE_OK) {
        fprintf(stderr, "Unable to delete user \"%s\": %s\n", user->nickname, sqlite3_errmsg(sql->db));
        return st_deny;
    }

    sqlite3_bind_text(stmt, 1, user->nickname, -1, SQLITE_STATIC);

    rc = sqlite3_step(stmt);
    sqlite3_finalize(stmt);

    if (rc != SQLITE_DONE) {
        fprintf(stderr, "Unable to delete user \"%s\"\n", user->nickname);
        return st_deny;
    }
    if (sqlite3_changes(sql->db) == 0)
        return st_default;
    return st_allow;
}

/* Every account, nick order. The password is not even read: nobody listing
   accounts has a use for it. */
static plugin_st list_users(struct plugin_handle *plugin, auth_list_users_callback callback, void *ptr) {
    struct sql_data *sql = (struct sql_data *)plugin->ptr;
    sqlite3_stmt *stmt;
    int rc;

    rc = sqlite3_prepare_v2(sql->db, "SELECT nickname, credentials FROM users ORDER BY nickname COLLATE NOCASE;", -1, &stmt, NULL);
    if (rc != SQLITE_OK)
        return st_default;

    while ((rc = sqlite3_step(stmt)) == SQLITE_ROW) {
        const char *nick = (const char *)sqlite3_column_text(stmt, 0);
        const char *cred = (const char *)sqlite3_column_text(stmt, 1);
        struct auth_info info;

        if (!nick || !cred)
            continue;

        memset(&info, 0, sizeof(info));
        strncpy(info.nickname, nick, MAX_NICK_LEN);
        info.nickname[MAX_NICK_LEN] = '\0';
        if (!auth_string_to_cred(cred, &info.credentials))
            continue;
        callback(&info, ptr);
    }

    sqlite3_finalize(stmt);
    return (rc == SQLITE_DONE) ? st_allow : st_default;
}

/* Persist a ban. The hub calls this write-through from !ban / hub_apply_ban. A
   record stores the CID and/or nick present in the ban (empty string when a
   field is not part of the ban). */
static plugin_st ban_add(struct plugin_handle *plugin, const struct ban_info *ban) {
    struct sql_data *sql = (struct sql_data *)plugin->ptr;
    sqlite3_stmt *stmt;
    int rc;

    /* Stored whatever "exclusive" says: the hub only keeps the ban in memory
       otherwise, and it would be gone at the next restart (#138). */
    rc = sqlite3_prepare_v2(sql->db, "INSERT INTO bans (cid, nickname, expiry, reason) VALUES(?, ?, ?, ?);", -1, &stmt, NULL);
    if (rc != SQLITE_OK) {
        fprintf(stderr, "Unable to store ban: %s\n", sqlite3_errmsg(sql->db));
        return st_deny;
    }

    sqlite3_bind_text(stmt, 1, (ban->flags & ban_cid) ? ban->cid : "", -1, SQLITE_STATIC);
    sqlite3_bind_text(stmt, 2, (ban->flags & ban_nickname) ? ban->nickname : "", -1, SQLITE_STATIC);
    sqlite3_bind_int64(stmt, 3, (sqlite3_int64) ban->expiry);
    sqlite3_bind_text(stmt, 4, ban->reason, -1, SQLITE_STATIC);

    rc = sqlite3_step(stmt);
    sqlite3_finalize(stmt);

    if (rc != SQLITE_DONE) {
        fprintf(stderr, "Unable to store ban\n");
        return st_deny;
    }
    return st_allow;
}

/* Remove persisted ban records. The hub offers the unban target as both cid and
   nick (it does not know which the operator typed), so delete any row matching
   either. Returns st_allow if at least one row was removed. */
static plugin_st ban_del(struct plugin_handle *plugin, const struct ban_info *ban) {
    struct sql_data *sql = (struct sql_data *)plugin->ptr;
    sqlite3_stmt *stmt;
    int rc;

    rc = sqlite3_prepare_v2(sql->db,
        "DELETE FROM bans WHERE (nickname <> '' AND nickname = ? COLLATE NOCASE) "
        "OR (cid <> '' AND cid = ?);", -1, &stmt, NULL);
    if (rc != SQLITE_OK) {
        fprintf(stderr, "Unable to remove ban: %s\n", sqlite3_errmsg(sql->db));
        return st_deny;
    }

    sqlite3_bind_text(stmt, 1, (ban->flags & ban_nickname) ? ban->nickname : "", -1, SQLITE_STATIC);
    sqlite3_bind_text(stmt, 2, (ban->flags & ban_cid) ? ban->cid : "", -1, SQLITE_STATIC);

    rc = sqlite3_step(stmt);
    sqlite3_finalize(stmt);

    if (rc != SQLITE_DONE)
        return st_deny;
    return sqlite3_changes(sql->db) > 0 ? st_allow : st_default;
}

/* Login-time query: is this user's CID or nick in the bans table and not yet
   expired? Timed bans (expiry != 0) lift themselves once expiry passes. On a hit
   *expiry is set to the matching record's expiry (0 = permanent). When several
   records match, the most permanent one wins (a permanent 0 sorts first, else
   the latest expiry) so the hub reports the longest-lasting ban. */
/* is_banned() could not tell: answer as a short temporary ban. */
static plugin_st ban_check_failed(struct sql_data *sql, sqlite3_int64 now, time_t *expiry, char *reason) {
    fprintf(stderr, "mod_auth_sqlite: ban lookup failed, refusing the login: %s\n", sqlite3_errmsg(sql->db));
    if (expiry)
        *expiry = (time_t) (now + SQL_BAN_RETRY_SECONDS);
    if (reason) {
        strncpy(reason, "Ban check unavailable, try again shortly", MAX_BAN_REASON - 1);
        reason[MAX_BAN_REASON - 1] = '\0';
    }
    return st_deny;
}

static plugin_st is_banned(struct plugin_handle *plugin, struct plugin_user *user, time_t *expiry, char *reason) {
    struct sql_data *sql = (struct sql_data *)plugin->ptr;
    sqlite3_stmt *stmt;
    sqlite3_int64 now = (sqlite3_int64) time(NULL);
    int rc;
    int banned = 0;

    /* Housekeeping: drop expired timed bans (best-effort). */
    if (sqlite3_prepare_v2(sql->db, "DELETE FROM bans WHERE expiry <> 0 AND expiry <= ?;", -1, &stmt, NULL) == SQLITE_OK) {
        sqlite3_bind_int64(stmt, 1, now);
        sqlite3_step(stmt);
        sqlite3_finalize(stmt);
    }

    /* A lookup that fails is not "not banned": the bans live only here, so a
       locked or broken database would otherwise let every banned user in
       (#139). Refuse for a minute instead, as a temporary ban the client
       retries after. */
    rc = sqlite3_prepare_v2(sql->db,
        "SELECT expiry, reason FROM bans WHERE ((nickname <> '' AND nickname = ? COLLATE NOCASE) "
        "OR (cid <> '' AND cid = ?)) AND (expiry = 0 OR expiry > ?) "
        "ORDER BY (expiry = 0) DESC, expiry DESC LIMIT 1;", -1, &stmt, NULL);
    if (rc != SQLITE_OK)
        return ban_check_failed(sql, now, expiry, reason);

    sqlite3_bind_text(stmt, 1, plugin->hub.get_user_nick(plugin, user), -1, SQLITE_STATIC);
    sqlite3_bind_text(stmt, 2, plugin->hub.get_user_cid(plugin, user), -1, SQLITE_STATIC);
    sqlite3_bind_int64(stmt, 3, now);

    rc = sqlite3_step(stmt);
    if (rc != SQLITE_ROW && rc != SQLITE_DONE) {
        sqlite3_finalize(stmt);
        return ban_check_failed(sql, now, expiry, reason);
    }

    if (rc == SQLITE_ROW) {
        banned = 1;
        if (expiry)
            *expiry = (time_t) sqlite3_column_int64(stmt, 0);
        if (reason) {
            const unsigned char *r = sqlite3_column_text(stmt, 1);
            if (r) {
                strncpy(reason, (const char *) r, MAX_BAN_REASON - 1);
                reason[MAX_BAN_REASON - 1] = '\0';
            }
        }
    }
    sqlite3_finalize(stmt);

    return banned ? st_deny : st_default;
}


int plugin_register(struct plugin_handle *plugin, const char *config) {
    PLUGIN_INITIALIZE(plugin, "SQLite authentication plugin", "1.0", "Authenticate users based on a SQLite database.");

    // Authentication actions.
    plugin->funcs.auth_get_user = get_user;
    plugin->funcs.auth_register_user = register_user;
    plugin->funcs.auth_update_user = update_user;
    plugin->funcs.auth_delete_user = delete_user;
    plugin->funcs.auth_list_users = list_users;

    // Ban storage/retention.
    plugin->funcs.auth_ban_add = ban_add;
    plugin->funcs.auth_ban_del = ban_del;
    plugin->funcs.auth_is_banned = is_banned;

    plugin->ptr = parse_config(config, plugin);
    if (!plugin->ptr)
        return -1;

    return 0;
}

int plugin_unregister(struct plugin_handle *plugin) {
    struct sql_data *sql;
    set_error_message(plugin, 0);
    sql = (struct sql_data *)plugin->ptr;

    if (sql) {
        sqlite3_close(sql->db);
        hub_free(sql);
    }
    return 0;
}
