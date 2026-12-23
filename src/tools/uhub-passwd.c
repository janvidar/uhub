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
#include "adc/adctypes.h"
#include "util/misc.h"
#include <sqlite3.h>
#ifndef WIN32
#include <sys/stat.h> /* chmod(), S_IRUSR/S_IWUSR for restricting the password DB */
#include <termios.h>
#endif

// #define DEBUG_SQL

static sqlite3* db = NULL;
static const char* command = NULL;
static const char* filename = NULL;
static const char* binary = NULL;

typedef int (*command_func_t)(size_t, const char**);

static int create(size_t argc, const char** argv);
static int list(size_t argc, const char** argv);
static int pass(size_t argc, const char** argv);
static int add(size_t argc, const char** argv);
static int del(size_t argc, const char** argv);
static int mod(size_t argc, const char** argv);

static struct commands
{
	command_func_t handle;
	const char* command;
	const char* usage;
} COMMANDS[6] = {
	{ &create, "create", "" },
	{ &list,   "list",   "" },
	{ &add,    "add",    "username [password | -] [credentials = user]" },
	{ &del,    "del",    "username" },
	{ &mod,    "mod",    "username credentials" },
	{ &pass,   "pass",   "username [password | -]" },
};

static void print_usage(const char* str)
{
	fprintf(stderr, "Usage: %s filename %s %s\n", binary, command, str);
	exit(1);
}


/**
 * Validate credentials.
 */
static const char* validate_cred(const char* cred_str)
{
	if (!strcmp(cred_str, "admin"))
		return "admin";

	if (!strcmp(cred_str, "super"))
		return "super";

	if (!strcmp(cred_str, "op"))
		return "op";

	if (!strcmp(cred_str, "user"))
		return "user";

	if (!strcmp(cred_str, "bot"))
		return "bot";

	if (!strcmp(cred_str, "ubot"))
		return "ubot";

	if (!strcmp(cred_str, "opbot"))
		return "opbot";

	if (!strcmp(cred_str, "opubot"))
		return "opubot";

	fprintf(stderr, "Invalid user credentials. Must be one of: 'bot', 'ubot', 'opbot', 'opubot', 'admin', 'super', 'op' or 'user'\n");
	exit(1);
}

static const char* validate_username(const char* username)
{
	const char* tmp;

	// verify length
	if (strlen(username) > MAX_NICK_LEN)
	{
		fprintf(stderr, "User name is too long.\n");
		exit(1);
	}

	/* Nick must not start with a space */
	if (is_white_space(username[0]))
	{
		fprintf(stderr, "User name cannot start with white space.\n");
		exit(1);
	}

	/* Check for ASCII values below 32 */
	for (tmp = username; *tmp; tmp++)
		if ((*tmp < 32) && (*tmp > 0))
		{
			fprintf(stderr, "User name contains illegal characters.\n");
			exit(1);
		}

	if (!is_valid_utf8(username))
	{
		fprintf(stderr, "User name must be utf-8 encoded.\n");
		exit(1);
	}

	return username;
}


static const char* validate_password(const char* password)
{
	// verify length
	if (strlen(password) > MAX_PASS_LEN)
	{
		fprintf(stderr, "Password is too long.\n");
		exit(1);
	}

	if (!is_valid_utf8(password))
	{
		fprintf(stderr, "Password must be utf-8 encoded.\n");
		exit(1);
	}

	return password;
}

/* Read one line from stdin, without its line ending. */
static int read_line(char* buf, size_t size)
{
	size_t len;
	int c;

	if (!fgets(buf, (int) size, stdin))
		return 0;
	len = strcspn(buf, "\r\n");
	if (!buf[len] && len == size - 1)
	{
		/* Cut short. Kept one byte longer than allowed, so it is refused. */
		while ((c = getchar()) != EOF && c != '\n') { }
	}
	buf[len] = '\0';
	return 1;
}

/* Read a password from the terminal without showing it, or from whatever stdin
   is. Unlike an argument it is not visible in the process list, nor kept in the
   history of the shell. */
static const char* read_password(void)
{
	static char password[MAX_PASS_LEN + 3];
	char again[MAX_PASS_LEN + 3];
	int ok;
#ifdef WIN32
	HANDLE in = GetStdHandle(STD_INPUT_HANDLE);
	DWORD saved;
	int tty = GetConsoleMode(in, &saved);
#else
	struct termios saved;
	int tty = isatty(STDIN_FILENO) && tcgetattr(STDIN_FILENO, &saved) == 0;
#endif

	if (!tty)
	{
		if (!read_line(password, sizeof(password)))
			password[0] = '\0';
	}
	else
	{
#ifdef WIN32
		SetConsoleMode(in, saved & ~(DWORD) ENABLE_ECHO_INPUT);
#else
		struct termios silent = saved;
		silent.c_lflag &= ~(tcflag_t) ECHO;
		tcsetattr(STDIN_FILENO, TCSAFLUSH, &silent);
#endif
		fprintf(stderr, "Password: ");
		ok = read_line(password, sizeof(password));
		fprintf(stderr, "\nAgain: ");
		ok = ok && read_line(again, sizeof(again));
		fprintf(stderr, "\n");
#ifdef WIN32
		SetConsoleMode(in, saved);
#else
		tcsetattr(STDIN_FILENO, TCSAFLUSH, &saved);
#endif
		if (!ok || strcmp(password, again))
		{
			fprintf(stderr, "The passwords do not match.\n");
			exit(1);
		}
	}

	if (!*password)
	{
		fprintf(stderr, "No password given.\n");
		exit(1);
	}
	return password;
}

/* The password argument, or if it is missing or "-", one that is asked for. */
static const char* get_password(size_t argc, const char** argv, size_t index)
{
	if (argc <= index || !strcmp(argv[index], "-"))
		return validate_password(read_password());
	return validate_password(argv[index]);
}

static void open_database()
{
	int res;

	file_create_private(filename, 0600);
	res = sqlite3_open(filename, &db);

	if (res)
	{
		fprintf(stderr, "Unable to open database: %s (result=%d)\n", filename, res);
		exit(1);
	}
}


static int create(size_t argc, const char** argv)
{
	(void) argc; (void) argv;
	const char* sql = "CREATE TABLE users"
		"("
			/* COLLATE NOCASE makes the UNIQUE index case-insensitive, matching
			   the case-insensitive nick lookups in mod_auth_sqlite: two nicks
			   differing only in case are the same identity and cannot coexist. */
			"nickname CHAR COLLATE NOCASE NOT NULL UNIQUE,"
			"password CHAR NOT NULL,"
			"credentials CHAR NOT NULL DEFAULT 'user',"
			"created TIMESTAMP DEFAULT (DATETIME('NOW')),"
			"activity TIMESTAMP DEFAULT (DATETIME('NOW'))"
		");";
	char* errMsg;
	int rc;

	open_database();

	rc = sqlite3_exec(db, sql, NULL, NULL, &errMsg);
	if (rc != SQLITE_OK)
	{
		fprintf(stderr, "ERROR: %s\n", errMsg);
		sqlite3_free(errMsg);
		sqlite3_close(db);
		return 1;
	}

	sqlite3_close(db);

#ifndef WIN32
	/* The database stores passwords in cleartext (the ADC challenge-response
	 * needs them), so it is a secret-at-rest: restrict it to the owner. */
	if (chmod(filename, S_IRUSR | S_IWUSR) != 0)
		fprintf(stderr, "Warning: unable to restrict permissions on %s: %s\n", filename, strerror(errno));
#endif

	return 0;
}


static int sql_callback_list(void* ptr, int argc, char **argv, char **colName)
{
	(void) argc;
	int* found = (int*) ptr;
	uhub_assert(strcmp(colName[0], "nickname") == 0 && strcmp(colName[2], "credentials") == 0);
	printf("%s\t%s\n", argv[2], argv[0]);
	(*found)++;
	return 0;
}

static int list(size_t argc, const char** argv)
{
	(void) argc; (void) argv;
	char* errMsg;
	int found = 0;
	int rc;

	open_database();

	rc = sqlite3_exec(db, "SELECT * FROM users;", sql_callback_list, &found, &errMsg);
	if (rc != SQLITE_OK) {
#ifdef DEBUG_SQL
		fprintf(stderr, "SQL: ERROR: %s (%d)\n", errMsg, rc);
#endif
		sqlite3_free(errMsg);
		exit(1);
	}

	sqlite3_close(db);
	return 0;
}


static int add(size_t argc, const char** argv)
{
	const char* user;
	const char* pass;
	const char* cred;
	sqlite3_stmt* stmt;
	int rc;

	if (argc < 1)
		print_usage("username [password | -] [credentials = user]");

	user = validate_username(argv[0]);
	cred = validate_cred(argc > 2 ? argv[2] : "user");
	pass = get_password(argc, argv, 1);

	open_database();

	rc = sqlite3_prepare_v2(db, "INSERT INTO users (nickname, password, credentials) VALUES(?, ?, ?);", -1, &stmt, NULL);
	if (rc != SQLITE_OK)
	{
		fprintf(stderr, "Unable to add user \"%s\": %s\n", user, sqlite3_errmsg(db));
		sqlite3_close(db);
		return 1;
	}

	sqlite3_bind_text(stmt, 1, user, -1, SQLITE_STATIC);
	sqlite3_bind_text(stmt, 2, pass, -1, SQLITE_STATIC);
	sqlite3_bind_text(stmt, 3, cred, -1, SQLITE_STATIC);

	rc = sqlite3_step(stmt);
	sqlite3_finalize(stmt);

	if (rc != SQLITE_DONE)
	{
		fprintf(stderr, "Unable to add user \"%s\"\n", user);
		sqlite3_close(db);
		return 1;
	}

	sqlite3_close(db);
	return 0;
}

static int mod(size_t argc, const char** argv)
{
	const char* user;
	const char* cred;
	sqlite3_stmt* stmt;
	int rc;

	if (argc < 2)
		print_usage("username credentials");

	user = argv[0];
	cred = validate_cred(argv[1]);

	open_database();

	rc = sqlite3_prepare_v2(db, "UPDATE users SET credentials = ? WHERE nickname = ?;", -1, &stmt, NULL);
	if (rc != SQLITE_OK)
	{
		fprintf(stderr, "Unable to set credentials for user \"%s\": %s\n", user, sqlite3_errmsg(db));
		sqlite3_close(db);
		return 1;
	}

	sqlite3_bind_text(stmt, 1, cred, -1, SQLITE_STATIC);
	sqlite3_bind_text(stmt, 2, user, -1, SQLITE_STATIC);

	rc = sqlite3_step(stmt);
	sqlite3_finalize(stmt);

	if (rc != SQLITE_DONE || sqlite3_changes(db) != 1)
	{
		fprintf(stderr, "Unable to set credentials for user \"%s\"\n", user);
		sqlite3_close(db);
		return 1;
	}

	sqlite3_close(db);
	return 0;
}

static int pass(size_t argc, const char** argv)
{
	const char* user;
	const char* password;
	sqlite3_stmt* stmt;
	int rc;

	if (argc < 1)
		print_usage("username [password | -]");

	user = argv[0];
	password = get_password(argc, argv, 1);

	open_database();

	rc = sqlite3_prepare_v2(db, "UPDATE users SET password = ? WHERE nickname = ?;", -1, &stmt, NULL);
	if (rc != SQLITE_OK)
	{
		fprintf(stderr, "Unable to change password for user \"%s\": %s\n", user, sqlite3_errmsg(db));
		sqlite3_close(db);
		return 1;
	}

	sqlite3_bind_text(stmt, 1, password, -1, SQLITE_STATIC);
	sqlite3_bind_text(stmt, 2, user, -1, SQLITE_STATIC);

	rc = sqlite3_step(stmt);
	sqlite3_finalize(stmt);

	if (rc != SQLITE_DONE || sqlite3_changes(db) != 1)
	{
		fprintf(stderr, "Unable to change password for user \"%s\"\n", user);
		sqlite3_close(db);
		return 1;
	}

	sqlite3_close(db);
	return 0;
}


static int del(size_t argc, const char** argv)
{
	const char* user;
	sqlite3_stmt* stmt;
	int rc;

	if (argc < 1)
		print_usage("username");

	user = argv[0];

	open_database();

	rc = sqlite3_prepare_v2(db, "DELETE FROM users WHERE nickname = ?;", -1, &stmt, NULL);
	if (rc != SQLITE_OK)
	{
		fprintf(stderr, "Unable to delete user \"%s\": %s\n", user, sqlite3_errmsg(db));
		sqlite3_close(db);
		return 1;
	}

	sqlite3_bind_text(stmt, 1, user, -1, SQLITE_STATIC);

	rc = sqlite3_step(stmt);
	sqlite3_finalize(stmt);

	if (rc != SQLITE_DONE || sqlite3_changes(db) != 1)
	{
		fprintf(stderr, "Unable to delete user \"%s\".\n", user);
		sqlite3_close(db);
		return 1;
	}

	sqlite3_close(db);
	return 0;
}

void main_usage(const char* binary)
{
	printf(
			"Usage: %s filename command [...]\n"
			"\n"
			"Command syntax:\n"
			"  create\n"
			"  add  username [password | -] [credentials = user]\n"
			"  del  username\n"
			"  mod  username credentials\n"
			"  pass username [password | -]\n"
			"  list\n"
			"\n"
			"Parameters:\n"
			"  'filename' is a database file\n"
			"  'username' is a nickname (UTF-8, up to %i bytes)\n"
			"  'password' is a password (UTF-8, up to %i bytes). Without one, or with\n"
			"  '-', it is asked for, or read from standard input. Other users of the\n"
			"  computer can see one given on the command line.\n"
			"  'credentials' is one of 'bot', 'ubot', 'opbot', 'opubot', 'admin', 'super', 'op' or 'user'\n"
			"\n"
		, binary, MAX_NICK_LEN, MAX_PASS_LEN);
}

int main(int argc, char** argv)
{
	size_t n = 0;
	binary = argv[0];

	if (argc < 3)
	{
		main_usage(argv[0]);
		return 1;
	}

	filename = argv[1];
	command = argv[2];

	for (; n < sizeof(COMMANDS) / sizeof(COMMANDS[0]); n++)
	{
		if (!strcmp(command, COMMANDS[n].command))
			return COMMANDS[n].handle(argc - 3, (const char**) &argv[3]);
	}

	// Unknown command!
	main_usage(argv[0]);
	return 1;
}
