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
#include "plugin_api/command_api.h"
#include "util/config_token.h"
#include <sqlite3.h>
#include "util/memory.h"
#include "util/misc.h"
#include "util/list.h"
#include "util/cbuffer.h"

/*
 * Chat history, backed by SQLite.
 *
 * This plugin used to come in two flavours -- an in-memory one and a SQLite
 * one -- which differed only in whether the history survived a restart. SQLite
 * is linked into the hub itself for the bulletin board index, so the storage
 * cost the in-memory version saved was zero, and ":memory:" gives back the
 * non-persistent behaviour exactly. Leaving "file" unset selects it, so a hub
 * that wants history but no file on disk still has it.
 */
#define DEFAULT_DATABASE ":memory:"

/* Initial size for the reply buffer; cbuffer grows on demand. */
#define HISTORY_BUFFER_HINT 1024

/* How long to wait for another process (a backup, an sqlite3 shell) to let go of
   the database. Short while running, since the hub is single-threaded and waits
   with it; longer at startup, where giving up means the plugin does not load. */
#define SQL_BUSY_TIMEOUT_MS         1000
#define SQL_BUSY_TIMEOUT_STARTUP_MS 5000

struct chat_history_data
{
	size_t history_max;	///<<< "the maximum number of chat messages kept in history."
	size_t history_default;	///<<< "the default number of chat messages returned if no limit was provided"
	size_t history_connect;	///<<< "the number of chat messages provided when users connect to the hub."
	sqlite3* db;		///<<< "The chat history storage database."
	struct plugin_command_handle* command_history_handle;		///<<< "A handle to the !history command."
	struct plugin_command_handle* command_historycleanup_handle;	///<<< "A handle to the !historycleanup command."
};

/*
 * One row read back out of the history table. The message is heap allocated
 * rather than an inline fixed-size array: a chat line is normally tens of
 * bytes, and reserving the protocol maximum per row meant that reading back
 * the default 25 lines allocated ~15 MB for a few kilobytes of text.
 */
struct chat_history_line
{
	char* message;
	char* from;
	char* time;
};

static void chat_history_line_free(struct chat_history_line* line)
{
	if (!line)
		return;
	hub_free(line->message);
	hub_free(line->from);
	hub_free(line->time);
	hub_free(line);
}

static void chat_history_line_free_handle(void* ptr)
{
	chat_history_line_free((struct chat_history_line*) ptr);
}

static int null_callback(void* ptr, int argc, char **argv, char **colName) {
	(void) ptr; (void) argc; (void) argv; (void) colName;
	return 0; }

static int sql_execute(struct chat_history_data* sql, int (*callback)(void* ptr, int argc, char **argv, char **colName), void* ptr, const char* sql_fmt, ...)
{
	va_list args;
	char query[1024];
	char* errMsg;
	int rc;

	va_start(args, sql_fmt);
	vsnprintf(query, sizeof(query), sql_fmt, args);
	va_end(args);

	rc = sqlite3_exec(sql->db, query, callback, ptr, &errMsg);
	if (rc != SQLITE_OK)
	{
		sqlite3_free(errMsg);
		return -rc;
	}

	rc = sqlite3_changes(sql->db);
	return rc;
}

/* How many seconds back to look for a line another worker has written. Its time is
   the same as here with chat_timestamps on; with them off it is when each was
   told of it. */
#define HISTORY_SHARED_WINDOW "5"

/* The hub's clock, as it stamped the line it relays (TS), where it can say. */
static time_t history_now(struct plugin_handle* plugin)
{
	return plugin->hub.get_time ? plugin->hub.get_time(plugin) : time(NULL);
}

/* A line's time in seconds, for a row written before the ts column existed too. */
#define HISTORY_TS "COALESCE(ts, CAST(strftime('%%s', time) AS INTEGER))"

/* Whether a query runs, and yields a row where one is needed. */
static int query_works(struct chat_history_data* data, const char* query, int need_row)
{
	sqlite3_stmt* stmt;
	int rc;

	if (sqlite3_prepare_v2(data->db, query, -1, &stmt, NULL) != SQLITE_OK)
		return 0;
	rc = sqlite3_step(stmt);
	sqlite3_finalize(stmt);
	return rc == SQLITE_ROW || (!need_row && rc == SQLITE_DONE);
}

/*
 * Create the tables, or bring those of an older version up to date.
 *
 * @return 1 if the database is as the rest of the plugin needs it, or 0 if not --
 *         when another process holds it locked, for one. Nothing would be kept
 *         then, so it has to be noticed here.
 */
static int create_tables(struct plugin_handle* plugin)
{
	const char* table_create = "CREATE TABLE IF NOT EXISTS chat_history"
		"("
			"from_nick CHAR,"
			"message TEXT,"
			"time TIMESTAMP DEFAULT (DATETIME('NOW')),"
			"ts INTEGER,"
			"cid TEXT,"
			"flags INTEGER DEFAULT 0,"
			"linked INTEGER DEFAULT 0"
		");";

	/*
	 * 'floor' is the earliest time from which everything said is kept: when the
	 * history began, or the second after the newest line since let go -- a user
	 * may have left within that line's second without having received it. A user
	 * who last heard from the hub before the floor is told it may have missed
	 * something (HIS0's GP1).
	 */
	const char* meta_create = "CREATE TABLE IF NOT EXISTS chat_history_meta"
		"("
			"key TEXT PRIMARY KEY,"
			"value INTEGER"
		");";

	struct chat_history_data* data = (struct chat_history_data*) plugin->ptr;
	sql_execute(data, null_callback, NULL, table_create);

	/* A database from before HIS0: the columns it lacks. Failing on one that is
	   already there is the expected outcome. */
	sql_execute(data, null_callback, NULL, "ALTER TABLE chat_history ADD COLUMN ts INTEGER;");
	sql_execute(data, null_callback, NULL, "ALTER TABLE chat_history ADD COLUMN cid TEXT;");
	sql_execute(data, null_callback, NULL, "ALTER TABLE chat_history ADD COLUMN flags INTEGER DEFAULT 0;");
	sql_execute(data, null_callback, NULL, "ALTER TABLE chat_history ADD COLUMN linked INTEGER DEFAULT 0;");

	sql_execute(data, null_callback, NULL, meta_create);

	/* Lines already kept from an older version were very likely trimmed to
	   get there: the oldest of them is as far back as anything is known. */
	sql_execute(data, null_callback, NULL,
		"INSERT OR IGNORE INTO chat_history_meta (key, value) VALUES ('floor', "
		"COALESCE((SELECT MIN(" HISTORY_TS ") FROM chat_history), %lld));",
		(long long) history_now(plugin));

	return query_works(data, "SELECT from_nick, message, time, ts, cid, flags, linked FROM chat_history LIMIT 1;", 0)
		&& query_works(data, "SELECT value FROM chat_history_meta WHERE key = 'floor';", 1);
}

/**
 * Add a chat message to history.
 */
static void history_add(struct plugin_handle* plugin, struct plugin_user* from, const char* message, int flags)
{
	struct chat_history_data* data = (struct chat_history_data*) plugin->ptr;
	sqlite3_stmt* stmt;
	int rc;
	const time_t now = history_now(plugin);
	const char* cid = plugin->hub.get_user_cid ? plugin->hub.get_user_cid(plugin, from) : NULL;

	/* Kept under the time the hub stamped it with, which is what a returning
	   client names, and with who said it and what it was, to replay it as it was.

	   A line from a linked hub is left out if that hub has written it here
	   already: the workers of one hub share the database file, and each is told
	   of every line. It was written before it was sent to us, as a line of its
	   own (linked = 0), so one that another peer brought is no reason to. */
	rc = sqlite3_prepare_v2(data->db,
		"INSERT INTO chat_history (from_nick, message, time, ts, cid, flags, linked) "
		"SELECT ?1, ?2, DATETIME(?3, 'unixepoch'), ?3, ?4, ?5, ?6 WHERE ?6 = 0 OR NOT EXISTS "
		"(SELECT 1 FROM chat_history WHERE linked = 0 AND cid = ?4 AND message = ?2 AND ts BETWEEN ?3 - " HISTORY_SHARED_WINDOW " AND ?3);",
		-1, &stmt, NULL);
	if (rc == SQLITE_OK)
	{
		sqlite3_bind_text(stmt, 1, plugin->hub.get_user_nick(plugin, from), -1, SQLITE_STATIC);
		sqlite3_bind_text(stmt, 2, message, -1, SQLITE_STATIC);
		sqlite3_bind_int64(stmt, 3, (sqlite3_int64) now);
		if (cid && *cid)
			sqlite3_bind_text(stmt, 4, cid, -1, SQLITE_STATIC);
		else
			sqlite3_bind_null(stmt, 4);
		sqlite3_bind_int(stmt, 5, flags & (PLUGIN_CHAT_ACTION | PLUGIN_CHAT_RICH_TEXT));
		sqlite3_bind_int(stmt, 6, (flags & PLUGIN_CHAT_LINKED) ? 1 : 0);
		sqlite3_step(stmt);
		sqlite3_finalize(stmt);
	}

	/* What is about to be let go moves the floor past it. */
	rc = sqlite3_prepare_v2(data->db, "UPDATE chat_history_meta SET value = MAX(value, COALESCE((SELECT MAX(" "COALESCE(ts, CAST(strftime('%s', time) AS INTEGER))" ") + 1 FROM chat_history WHERE rowid <= (SELECT rowid FROM chat_history ORDER BY rowid DESC LIMIT ?,1)), value)) WHERE key = 'floor';", -1, &stmt, NULL);
	if (rc == SQLITE_OK)
	{
		sqlite3_bind_int(stmt, 1, (int)data->history_max);
		sqlite3_step(stmt);
		sqlite3_finalize(stmt);
	}

	/* Trim to the newest history_max rows.
	 *
	 * Keyed on rowid, not on time: the time column has one-second resolution,
	 * so several messages routinely share a value. "time <= (the Nth newest
	 * time)" then deletes every message sent in that second rather than just
	 * the ones past the limit. rowid is monotonic per insert, so it orders and
	 * trims exactly. */
	rc = sqlite3_prepare_v2(data->db, "DELETE FROM chat_history WHERE rowid <= (SELECT rowid FROM chat_history ORDER BY rowid DESC LIMIT ?,1);", -1, &stmt, NULL);
	if (rc == SQLITE_OK)
	{
		sqlite3_bind_int(stmt, 1, (int)data->history_max);
		sqlite3_step(stmt);
		sqlite3_finalize(stmt);
	}
}

/**
 * Obtain messages from the chat history as a linked list
 */
static int get_messages_callback(void* ptr, int argc, char **argv, char **colName)
{
	struct linked_list* messages = (struct linked_list*) ptr;
	struct chat_history_line* line = hub_malloc_zero(sizeof(struct chat_history_line));
	int i = 0;

	if (!line)
		return 0;

	for (; i < argc; i++) {
		/* A NULL column value is possible (the schema does not enforce NOT NULL);
		   skip it rather than passing NULL to hub_strdup. */
		if (!argv[i])
			continue;
		if (strcmp(colName[i], "from_nick") == 0)
			line->from = hub_strdup(argv[i]);
		else if (strcmp(colName[i], "message") == 0)
			line->message = hub_strdup(argv[i]);
		else if (strcmp(colName[i], "time") == 0)
			line->time = hub_strdup(argv[i]);
	}

	/* A row that could not be copied in full would render as "(null)", so drop it. */
	if (!line->from || !line->message || !line->time)
	{
		chat_history_line_free(line);
		return 0;
	}

	list_append(messages, line);
	return 0;
}

/* What a line of a message after its first starts with in the block below. */
#define HISTORY_CONTINUATION "\n    | "

/*
 * The length of the line break at 'str', or 0 if there is none: a newline, and
 * whatever else a client may show as one -- CR, VT, FF, and in UTF-8 NEL
 * (U+0085) and the line and paragraph separators (U+2028, U+2029).
 */
static size_t line_break_length(const char* str)
{
	const unsigned char* s = (const unsigned char*) str;

	if (s[0] == '\r' && s[1] == '\n')
		return 2;
	if (s[0] >= '\n' && s[0] <= '\r')
		return 1;
	if (s[0] == 0xc2 && s[1] == 0x85)
		return 2;
	if (s[0] == 0xe2 && s[1] == 0x80 && (s[2] == 0xa8 || s[2] == 0xa9))
		return 3;
	return 0;
}

/*
 * Append a message (or a nick), marking each line of it after the first. The block sets the
 * messages out one to a line, "[time] <nick> text", so a line of a message left
 * at the margin could pose as something another user said.
 */
static void append_message_text(struct cbuffer* buf, const char* message)
{
	const char* start = message;
	const char* pos = message;

	while (*pos)
	{
		size_t len = line_break_length(pos);
		if (!len)
		{
			pos++;
			continue;
		}
		cbuf_append_bytes(buf, start, (size_t) (pos - start));
		cbuf_append(buf, HISTORY_CONTINUATION);
		pos += len;
		start = pos;
	}
	cbuf_append(buf, start);
}

/**
 * Append the rows in 'found' to 'buf', oldest first, consuming the list.
 */
static void append_messages(struct cbuffer* buf, struct linked_list* found)
{
	struct chat_history_line* line = (struct chat_history_line*) list_get_last(found);

	while (line)
	{
		cbuf_append_format(buf, "[%s] <", line->time);
		append_message_text(buf, line->from);
		cbuf_append(buf, "> ");
		append_message_text(buf, line->message);
		cbuf_append(buf, "\n");
		list_remove(found, line);
		chat_history_line_free(line);
		line = (struct chat_history_line*) list_get_last(found);
	}
}

/* One row read back to replay under HIS0. */
struct history_replay_line
{
	char* nick;
	char* message;
	char* cid;
	time_t when;
	int flags;
};

static void replay_line_free(void* ptr)
{
	struct history_replay_line* line = (struct history_replay_line*) ptr;
	if (!line)
		return;
	hub_free(line->nick);
	hub_free(line->message);
	hub_free(line->cid);
	hub_free(line);
}

/* The rows to replay, collected newest first so that what does not fit is the
   oldest. */
struct history_replay
{
	struct linked_list* lines;
	size_t max;	///<<< "the most lines to replay"
	size_t space;	///<<< "bytes left to replay them in"
	int withheld;	///<<< "there was more than that"
};

/* Room for the command, the flags and a timestamp, on top of the strings. */
#define HISTORY_LINE_OVERHEAD 64

/* The length of a string once escaped for the wire. */
static size_t escaped_length(const char* str)
{
	size_t len = 0;
	for (; *str; str++)
		len += (*str == ' ' || *str == '\n' || *str == '\\') ? 2 : 1;
	return len;
}

static int replay_callback(void* ptr, int argc, char **argv, char **colName)
{
	struct history_replay* replay = (struct history_replay*) ptr;
	struct history_replay_line* line;
	const char* nick = NULL;
	const char* message = NULL;
	const char* cid = NULL;
	time_t when = 0;
	size_t size;
	int flags = 0;
	int i;

	for (i = 0; i < argc; i++)
	{
		if (!argv[i])
			continue;
		if (strcmp(colName[i], "from_nick") == 0)
			nick = argv[i];
		else if (strcmp(colName[i], "message") == 0)
			message = argv[i];
		else if (strcmp(colName[i], "cid") == 0)
			cid = argv[i];
		else if (strcmp(colName[i], "at") == 0)
			when = (time_t) strtoll(argv[i], NULL, 10);
		else if (strcmp(colName[i], "flags") == 0)
			flags = uhub_atoi(argv[i]);
	}

	if (!nick || !message)
		return 0;

	size = escaped_length(message) + escaped_length(nick) + (cid ? strlen(cid) : 0) + HISTORY_LINE_OVERHEAD;
	if (list_size(replay->lines) >= replay->max || size > replay->space)
	{
		replay->withheld = 1;
		return 1; /* stops the query */
	}
	replay->space -= size;

	line = (struct history_replay_line*) hub_malloc_zero(sizeof(struct history_replay_line));
	line->nick = hub_strdup(nick);
	line->message = hub_strdup(message);
	line->cid = cid ? hub_strdup(cid) : NULL;
	line->when = when;
	line->flags = flags;
	list_append(replay->lines, line);
	return 0;
}

static time_t history_floor(struct chat_history_data* data)
{
	sqlite3_stmt* stmt;
	time_t floor = 0;

	if (sqlite3_prepare_v2(data->db, "SELECT value FROM chat_history_meta WHERE key = 'floor';", -1, &stmt, NULL) == SQLITE_OK)
	{
		if (sqlite3_step(stmt) == SQLITE_ROW)
			floor = (time_t) sqlite3_column_int64(stmt, 0);
		sqlite3_finalize(stmt);
	}
	return floor;
}

/*
 * HIS0: a line per message, oldest first, and IHIS after them. From the time the
 * user named on, the second itself included -- a line said in it may not have
 * reached the user before it left, and one that did is recognised by it. A user
 * that named no time gets what a newcomer is shown.
 *
 * What is sent is bounded in bytes as well as lines: all of it is queued at once,
 * and a user whose send queue overflows is disconnected. The newest lines are the
 * ones kept, and a returning user is told of the rest as a gap.
 */
static void replay_history(struct plugin_handle* plugin, struct plugin_user* user)
{
	struct chat_history_data* data = (struct chat_history_data*) plugin->ptr;
	struct history_replay replay = { NULL, 0, (size_t) -1, 0 };
	struct history_replay_line* line;
	const time_t since = plugin->hub.get_user_history_since(plugin, user);
	/* The second named is left out where nothing is to be replayed: a user that
	   has read everything names the last line's, and has missed nothing. */
	const time_t from = (since > 0 && !data->history_connect) ? since + 1 : since;
	size_t count = 0;

	if (plugin->hub.get_history_space)
		replay.space = plugin->hub.get_history_space(plugin, user);

	/* history_connect=0 sends no history at login, to anyone. */
	if (data->history_connect)
		replay.max = since > 0 ? data->history_max : data->history_connect;

	replay.lines = list_create();
	sql_execute(data, replay_callback, &replay,
		"SELECT from_nick, message, cid, flags, " HISTORY_TS " AS at FROM chat_history "
		"WHERE " HISTORY_TS " >= %lld ORDER BY rowid DESC;", (long long) from);

	while ((line = (struct history_replay_line*) list_get_last(replay.lines)) != NULL)
	{
		if (plugin->hub.send_history_line(plugin, user, line->when, line->nick, line->cid, line->message, line->flags))
			count++;
		list_remove(replay.lines, line);
		replay_line_free(line);
	}
	list_destroy(replay.lines);

	plugin->hub.send_history_end(plugin, user, count,
		since > 0 && (replay.withheld || since < history_floor(data)));
}

static void user_login(struct plugin_handle* plugin, struct plugin_user* user)
{
	struct chat_history_data* data = (struct chat_history_data*) plugin->ptr;
	struct cbuffer* buf = NULL;
	struct linked_list* found;

	/* A user that agreed to HIS0 is sent the lines themselves, and is not sent
	   the composed block below, which would show them twice. */
	if (plugin->hub.user_supports_history && plugin->hub.send_history_line && plugin->hub.send_history_end
		&& plugin->hub.get_user_history_since && plugin->hub.user_supports_history(plugin, user))
	{
		replay_history(plugin, user);
		return;
	}

	if (!data->history_connect)
		return;

	found = (struct linked_list*) list_create();
	if (!found)
		return;

	sql_execute(data, get_messages_callback, found, "SELECT from_nick,message, datetime(time, 'localtime') as time FROM chat_history ORDER BY rowid DESC LIMIT 0,%d;", (int) data->history_connect);

	if (list_size(found) > 0)
	{
		buf = cbuf_create(HISTORY_BUFFER_HINT);
		cbuf_append(buf, "Chat history:\n\n");
		append_messages(buf, found);
		plugin->hub.send_message(plugin, user, cbuf_get(buf));
		cbuf_destroy(buf);
	}

	list_clear(found, chat_history_line_free_handle);
	list_destroy(found);
}

/**
 * The callback function for handling the !history command.
 */
static int command_history(struct plugin_handle* plugin, struct plugin_user* user, struct plugin_command* cmd)
{
	struct chat_history_data* data = (struct chat_history_data*) plugin->ptr;
	struct cbuffer* buf = cbuf_create(HISTORY_BUFFER_HINT);
	struct linked_list* found = (struct linked_list*) list_create();
	struct plugin_command_arg_data* arg = plugin->hub.command_arg_next(plugin, cmd, plugin_cmd_arg_type_integer);
	int maxlines;

	if (arg)
		maxlines = arg->data.integer;
	else
		maxlines = data->history_default;

	/* Clamp the user-supplied count to [0, history_max]. A negative value is
	 * "no limit" to SQLite's LIMIT clause, so "!history -1" would otherwise
	 * dump the entire table -- a memory-amplification lever. */
	if (maxlines < 0)
		maxlines = 0;
	else if ((size_t) maxlines > data->history_max)
		maxlines = (int) data->history_max;

	sql_execute(data, get_messages_callback, found, "SELECT from_nick,message, datetime(time, 'localtime') as time FROM chat_history ORDER BY rowid DESC LIMIT 0,%d;", maxlines);

	if (list_size(found) > 0)
	{
		cbuf_append_format(buf, "*** %s: Chat History:\n\n", cmd->prefix);
		append_messages(buf, found);
	}
	else
	{
		cbuf_append_format(buf, "*** %s: No messages found.", cmd->prefix);
	}

	plugin->hub.send_message(plugin, user, cbuf_get(buf));
	cbuf_destroy(buf);
	list_clear(found, chat_history_line_free_handle);
	list_destroy(found);

	return 0;
}

static int command_historycleanup(struct plugin_handle* plugin, struct plugin_user* user, struct plugin_command* cmd)
{
	struct chat_history_data* data = (struct chat_history_data*) plugin->ptr;
	struct cbuffer* buf = cbuf_create(128);
	int rc = 0;

	rc = sql_execute(data, null_callback, NULL, "DELETE FROM chat_history;");

	/* Everything up to and including this second is gone. */
	sql_execute(data, null_callback, NULL, "UPDATE chat_history_meta SET value = %lld WHERE key = 'floor';", (long long) history_now(plugin) + 1);

	if (!rc)
		cbuf_append_format(buf, "*** %s: Unable to clean chat history table.", cmd->prefix);
	else
		cbuf_append_format(buf, "*** %s: Cleaned chat history table.", cmd->prefix);

	plugin->hub.send_message(plugin, user, cbuf_get(buf));
	cbuf_destroy(buf);

	sql_execute(data, null_callback, NULL, "VACUUM;");

	return 0;
}

static void set_error_message(struct plugin_handle* plugin, const char* msg)
{
	plugin->error_msg = msg;
}

/* Abandon a half-built configuration. A "file=" earlier on the line may already
   have opened the database, so freeing the struct is not enough. */
static struct chat_history_data* parse_config_failed(struct chat_history_data* data, struct plugin_handle* plugin, const char* msg)
{
	if (data->db)
		sqlite3_close(data->db);
	hub_free(data);
	set_error_message(plugin, msg);
	return 0;
}

static struct chat_history_data* parse_config(const char* line, struct plugin_handle* plugin)
{
	struct chat_history_data* data = (struct chat_history_data*) hub_malloc_zero(sizeof(struct chat_history_data));
	struct cfg_tokens* tokens = cfg_tokenize_params(line);
	char* token = cfg_token_get_first(tokens);

	/* hub_malloc is plain malloc in release builds, so uhub_assert (a no-op under
	   -DNDEBUG) is not enough -- check for real. */
	if (!data)
	{
		cfg_tokens_free(tokens);
		set_error_message(plugin, "Out of memory");
		return 0;
	}

	data->history_max = 200;
	data->history_default = 25;
	data->history_connect = 5;

	while (token)
	{
		struct cfg_settings* setting = cfg_settings_split(token);

		if (!setting)
		{
			cfg_tokens_free(tokens);
			return parse_config_failed(data, plugin, "Unable to parse startup parameters");
		}

		if (strcmp(cfg_settings_get_key(setting), "file") == 0)
		{
			if (!data->db)
			{
				file_create_private(cfg_settings_get_value(setting), 0600);
				if (sqlite3_open(cfg_settings_get_value(setting), &data->db))
				{
					cfg_tokens_free(tokens);
					cfg_settings_free(setting);
					return parse_config_failed(data, plugin, "Unable to open database file");
				}
			}
		}
		else if (strcmp(cfg_settings_get_key(setting), "history_max") == 0)
		{
			data->history_max = (size_t) uhub_atoi(cfg_settings_get_value(setting));
		}
		else if (strcmp(cfg_settings_get_key(setting), "history_default") == 0)
		{
			data->history_default = (size_t) uhub_atoi(cfg_settings_get_value(setting));
		}
		else if (strcmp(cfg_settings_get_key(setting), "history_connect") == 0)
		{
			data->history_connect = (size_t) uhub_atoi(cfg_settings_get_value(setting));
		}
		else
		{
			cfg_tokens_free(tokens);
			cfg_settings_free(setting);
			return parse_config_failed(data, plugin, "Unknown startup parameters given");
		}

		cfg_settings_free(setting);
		token = cfg_token_get_next(tokens);
	}
	cfg_tokens_free(tokens);

	/* No "file" given: keep the history for the lifetime of the hub only.
	   This is what the separate in-memory version of this plugin used to do. */
	if (!data->db && sqlite3_open(DEFAULT_DATABASE, &data->db))
		return parse_config_failed(data, plugin, "Unable to open in-memory database");

	return data;
}

int plugin_register(struct plugin_handle* plugin, const char* config)
{
	struct chat_history_data* data;
	PLUGIN_INITIALIZE(plugin, "Chat history plugin", "2.0", "Provide a global chat history log.");

	plugin->funcs.on_user_chat_message = history_add;
	plugin->funcs.on_user_login = user_login;
	data = parse_config(config, plugin);

	if (!data)
		return -1;

	plugin->ptr = data;

	sqlite3_busy_timeout(data->db, SQL_BUSY_TIMEOUT_STARTUP_MS);
	if (!create_tables(plugin))
	{
		plugin->ptr = 0;
		parse_config_failed(data, plugin, "Unable to create or upgrade the chat history database (is it locked, or read-only?)");
		return -1;
	}
	sqlite3_busy_timeout(data->db, SQL_BUSY_TIMEOUT_MS);

	data->command_history_handle = (struct plugin_command_handle*) hub_malloc(sizeof(struct plugin_command_handle));
	PLUGIN_COMMAND_INITIALIZE(data->command_history_handle, plugin, "history", "?N", auth_cred_guest, &command_history, "Show chat message history.");
	plugin->hub.command_add(plugin, data->command_history_handle);

	data->command_historycleanup_handle = (struct plugin_command_handle*) hub_malloc(sizeof(struct plugin_command_handle));
	PLUGIN_COMMAND_INITIALIZE(data->command_historycleanup_handle, plugin, "historycleanup", "", auth_cred_admin, &command_historycleanup, "Clean chat message history.");
	plugin->hub.command_add(plugin, data->command_historycleanup_handle);

	return 0;
}

int plugin_unregister(struct plugin_handle* plugin)
{
	struct chat_history_data* data = (struct chat_history_data*) plugin->ptr;

	if (data)
	{
		sqlite3_close(data->db);

		plugin->hub.command_del(plugin, data->command_history_handle);
		plugin->hub.command_del(plugin, data->command_historycleanup_handle);
		hub_free(data->command_history_handle);
		hub_free(data->command_historycleanup_handle);
		hub_free(data);
		plugin->ptr = 0;
	}

	return 0;
}
