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

#ifndef HAVE_UHUB_MISC_H
#define HAVE_UHUB_MISC_H

#include <stddef.h>
#include <stdint.h>
#include <sys/types.h> /* mode_t, for uhub_mkdir() */
#include <time.h>

typedef int (*file_line_handler_t)(char* line, int line_number, void* data);

extern const char* get_timestamp(time_t time);

extern int is_num(char c);
extern int is_space(char c);
extern int is_white_space(char c);
extern int is_valid_utf8(const char* string);
extern int is_printable_utf8(const char* string, size_t length);
extern int is_valid_base32_char(char c);
extern void base32_encode(const unsigned char* buffer, size_t len, char* result);
extern void base32_decode(const char* src, unsigned char* dst, size_t len);
extern char* strip_white_space(char* string);
extern int strip_off_ini_line_comments(char* line, int line_count);
extern char* strip_off_quotes(char* line);

/**
 * Convert number in str to integer and store it in num.
 * @return 1 on success, or 0 on error.
 */
extern int is_number(const char* str, int* num);

/**
 * Convert the 'bytes' number into a formatted byte size string.
 * E.g. "129012" becomes "125.99 KB".
 * Note, if the output buffer is not large enough then the output
 * will be truncated. The buffer will always be \0 terminated.
 *
 * @param bytes the number that should be formatted.
 * @param[out] buf the buffer the string should be formatted into
 * @param bufsize the size of 'buf'
 * @return A pointer to buf.
 */
extern const char* format_size(size_t bytes, char* buf, size_t bufsize);

extern int file_read_lines(const char* file, void* data, file_line_handler_t handler);

/**
 * Convert a string to a boolean (0 or 1).
 * Example:
 * "yes", "true", "1", "on" sets 1 in boolean, and returns 1.
 * "no", "false", "0", "off" sets 0 in boolean, and returns 1.
 * All other values return 0, and boolean is unchanged.
 */
extern int string_to_boolean(const char* str, int* boolean);

/**
 * Convert number to string.
 * Note: these functions are neither thread-safe nor reentrant.
 * @return pointer to the resulting string, NULL on error
 */
extern const char* uhub_itoa(int val);
extern const char* uhub_ulltoa(uint64_t val);

extern int uhub_atoi(const char* value);

/**
 * Parse a human ban duration into seconds. Accepts a non-negative integer with
 * an optional unit suffix: 's' (seconds, default), 'm' (minutes), 'h' (hours),
 * or 'd' (days). Examples: "3600", "60m", "24h", "7d".
 * @param seconds_out set to the parsed number of seconds on success.
 * @return 0 on success, -1 on a malformed or negative/overflowing value.
 */
extern int parse_duration_seconds(const char* str, int* seconds_out);

/**
 * Copy a string into a fixed size buffer. Unlike strncpy() the destination is
 * always nul-terminated, and nothing beyond it is written -- so the usual
 * strncpy(dst, src, sizeof(dst) - 1) dance, which leaves dst unterminated
 * exactly when src is as wide as dst, is not needed.
 *
 * @return the length of src, so a truncation shows up as a value >= dstsize.
 */
extern size_t uhub_strlcpy(char* dst, const char* src, size_t dstsize);

/**
 * Create a directory, as mkdir(2). The mode is applied where the platform has
 * one; the Windows CRT mkdir() takes a path only, and ignores it.
 *
 * @return 0 on success, -1 with errno set on failure (EEXIST if it is there
 * already).
 */
extern int uhub_mkdir(const char* path, mode_t mode);

/**
 * Rename a file, replacing the target if it exists, as rename(2) does. The
 * Windows CRT rename() refuses to replace a file.
 *
 * @return 0 on success, -1 with errno set on failure.
 */
extern int uhub_rename(const char* from, const char* to);

/**
 * Create an empty file with the given mode, whatever the umask would have
 * allowed on top of it, for a library to open that offers no say in the mode.
 * SQLite takes an empty file for a new database, and gives the journals next to
 * it the same mode. A file that exists already is left as it is, as is a name
 * that is not a plain path (":memory:", "", or a "file:" URI). A failure is
 * left for the open that follows to report. Does nothing on Windows.
 */
extern void file_create_private(const char* path, mode_t mode);

/**
 * open() for a file the hub writes before it gives up root, such as its log and
 * pid file. An account that owns the directory could otherwise put a link there
 * and have root write to a file of its choice. So, as root only:
 *  - a symbolic link is followed only if root owns it and nobody else can
 *    replace it (/dev/stdout is one);
 *  - a file with more than one name (a hard link) is refused.
 * O_TRUNC, if given, is applied after those checks.
 *
 * @return a file descriptor, or -1 with errno set.
 */
extern int file_open_as_root(const char* path, int flags, mode_t mode);

/** @return 1 if any local user may read the file. Always 0 on Windows. */
extern int file_is_world_readable(const char* path);

#ifndef HAVE_STRNDUP
extern char* strndup(const char* string, size_t n);
#endif

#ifndef HAVE_MEMMEM
void* memmem(const void *haystack, size_t haystacklen, const void *needle, size_t needlelen);
#endif

/**
 * Split the string based on split, and place the different parts into list.
 * @return the number of items in the list after split, or -1 if an error occurred.
 */
struct linked_list;
extern int split_string(const char* string, const char* split, struct linked_list* list, int allow_empty);

typedef int (*string_split_handler_t)(char* string, int count, void* data);
extern int string_split(const char* string, const char* split, void* data, string_split_handler_t handler);

#endif /* HAVE_UHUB_MISC_H */


