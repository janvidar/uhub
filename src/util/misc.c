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

#include <sys/stat.h> /* mkdir() */

#include "uhub_limits.h"
#include "util/list.h"
#include "util/log.h"
#include "util/memory.h"
#include "util/misc.h"

static const char* BASE32_ALPHABET = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";

int uhub_mkdir(const char* path, mode_t mode)
{
#ifdef WIN32
	(void) mode;
	return mkdir(path);
#else
	return mkdir(path, mode);
#endif
}

int uhub_rename(const char* from, const char* to)
{
#ifdef WIN32
	if (MoveFileExA(from, to, MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH))
		return 0;
	switch (GetLastError())
	{
		case ERROR_FILE_NOT_FOUND:
		case ERROR_PATH_NOT_FOUND: errno = ENOENT; break;
		case ERROR_DISK_FULL:      errno = ENOSPC; break;
		default:                   errno = EACCES; break;
	}
	return -1;
#else
	return rename(from, to);
#endif
}

void file_create_private(const char* path, mode_t mode)
{
#ifdef WIN32
	(void) path;
	(void) mode;
#else
	struct stat st;
	int fd;

	if (!path || !*path || *path == ':' || strncmp(path, "file:", 5) == 0)
		return;

	/* An existing file must not even be opened: closing it again would drop
	   the locks SQLite holds on it elsewhere in this process. */
	if (stat(path, &st) == 0 || errno != ENOENT)
		return;

	fd = open(path, O_WRONLY | O_CREAT, mode);
	if (fd != -1)
		close(fd);
#endif
}

int file_open_as_root(const char* path, int flags, mode_t mode)
{
#ifdef WIN32
	return open(path, flags, mode);
#else
	struct stat st;
	int fd;

	if (geteuid() != 0)
		return open(path, flags, mode);

	fd = open(path, (flags & ~O_TRUNC) | O_NOFOLLOW, mode);
	if (fd == -1 && lstat(path, &st) == 0 && S_ISLNK(st.st_mode) && st.st_uid == 0)
	{
		/* Safe to follow only if the link cannot be exchanged meanwhile. */
		const char* slash = strrchr(path, '/');
		char* dir = slash ? hub_strndup(path, (slash == path) ? 1 : (size_t) (slash - path)) : hub_strdup(".");
		int trusted = stat(dir, &st) == 0 && st.st_uid == 0
			&& (!(st.st_mode & (S_IWGRP | S_IWOTH)) || (st.st_mode & S_ISVTX));
		hub_free(dir);
		if (trusted)
			fd = open(path, flags & ~O_TRUNC, mode);
		else
			errno = ELOOP;
	}
	if (fd == -1)
		return -1;

	if (fstat(fd, &st) == 0 && S_ISREG(st.st_mode))
	{
		if (st.st_nlink > 1)
		{
			close(fd);
			errno = EMLINK;
			return -1;
		}
		if ((flags & O_TRUNC) && ftruncate(fd, 0) == -1)
		{
			int err = errno;
			close(fd);
			errno = err;
			return -1;
		}
	}
	return fd;
#endif
}

int file_is_world_readable(const char* path)
{
#ifdef WIN32
	(void) path;
	return 0;
#else
	struct stat st;
	return path && stat(path, &st) == 0 && S_ISREG(st.st_mode) && (st.st_mode & S_IROTH);
#endif
}

int is_space(char c)
{
	if (c == ' ') return 1;
	return 0;
}

int is_white_space(char c)
{
	if (c == ' ' || c == '\t' || c == '\r') return 1;
	return 0;
}

static int is_printable(unsigned char c)
{
	if (c >= 32 && c != 0x7f)
		return 1;

	if (c == '\t' || c == '\r' || c == '\n')
		return 1;
	return 0;
}


char* strip_white_space(char* string)
{
	char* pos;

	if (!string)
		return "";

	while (string[0] && is_white_space(string[0])) string++;

	if (!*string)
		return string;

	/* Strip appending whitespace */
	size_t len = strlen(string);
	if (len == 0)
		return string;
	pos = &string[len - 1];
	while (&string[0] < &pos[0] && is_white_space(pos[0])) { pos[0] = 0; pos--; }

	return string;
}

static int is_valid_utf8_str(const unsigned char* string, size_t length)
{
	int expect = 0;
	char div = 0;
	size_t pos = 0;

	if (length == 0) return 1;

	for (pos = 0; pos < length; pos++)
	{
		if (expect)
		{
			if ((string[pos] & 0xC0) == 0x80) expect--;
			else return 0;
		}
		else
		{
			if (string[pos] & 0x80)
			{
				for (div = 0x40; div > 0x08; div /= 2)
				{
					if (string[pos] & div) expect++;
					else break;
				}
				if ((string[pos] & div) || (pos+expect >= length)) return 0;
				switch (expect) {
					case 0:
						return 0;
					case 1:
						/* Out of range */
						if (string[pos] < 0xC2) return 0;
						break;
					case 2:
						/* Out of range */
						if ((string[pos] == 0xE0) && (string[pos+1] < 0xA0 )) return 0;
						/* Surrogates */
						if ((string[pos] == 0xED) && (string[pos+1] > 0x9F )) return 0;
						break;
					case 3:
						/* Out of range */
						if ((string[pos] == 0xF0) && (string[pos+1] < 0x90 )) return 0;
						if (string[pos] > 0xF4) return 0;
						if ((string[pos] == 0xF4) && (string[pos+1] > 0x8F )) return 0;
						break;
				}
			}
		}
	}
	return 1;
}

int is_valid_utf8(const char* string)
{
	return is_valid_utf8_str((const unsigned char*) string, strlen(string));
}

int is_printable_utf8(const char* string, size_t length)
{
	size_t pos = 0;
	for (pos = 0; pos < length; pos++)
	{
		if (!is_printable(string[pos]))
			return 0;
	}
	return is_valid_utf8_str((const unsigned char*) string, length);
}

int is_valid_base32_char(char c)
{
	if ((c >= 'A' && c <= 'Z') || (c >= '2' && c <= '7')) return 1;
	return 0;
}


int is_num(char c)
{
	if (c >= '0' && c <= '9') return 1;
	return 0;
}


void base32_encode(const unsigned char* buffer, size_t len, char* result) {
	unsigned char word = 0;
	size_t n = 0;
	size_t i = 0;
	size_t index = 0;
	for (; i < len;) {
		if (index > 3) {
			word = (buffer[i] & (0xFF >> index));
			index = (index + 5) % 8;
			word <<= index;
			if (i < len - 1)
				word |= buffer[i + 1] >> (8 - index);
			i++;
		} else {
			word = (buffer[i] >> (8 - (index + 5))) & 0x1F;
			index = (index + 5) % 8;
			if (index == 0) i++;
		}
		result[n++] = BASE32_ALPHABET[word];
	}
	result[n] = '\0';
}

void base32_decode(const char* src, unsigned char* dst, size_t len) {
	size_t index = 0;
	size_t offset = 0;
	size_t i = 0;
	memset(dst, 0, len);
	for (i = 0; src[i]; i++) {
		unsigned char n = 0;
		for (; n < 32; n++) if (src[i] == BASE32_ALPHABET[n]) break;
		if (n == 32) continue;
		if (offset >= len) break;
		if (index <= 3) {
			index = (index + 5) % 8;
			if (index == 0) {
				dst[offset++] |= n;
				if (offset == len) break;
			} else {
				dst[offset] |= n << (8 - index);
			}
		} else {
			index = (index + 5) % 8;
			dst[offset++] |= (n >> index);
			if (offset == len) break;
			dst[offset] |= n << (8 - index);
		}
	}
}

int string_split(const char* string, const char* split, void* data, string_split_handler_t handler)
{
	char* buf = hub_strdup(string);
	char* start;
	char* pos;
	int count = 0;

	if (!buf)
		return -1;

	start = buf;
	while ((pos = strstr(start, split)))
	{
		pos[0] = '\0';
		start = strip_white_space(start);
		if (*start)
		{
			if (handler(start, count, data) < 0)
			{
				hub_free(buf);
				return -1;
			}
		}
		start = &pos[1];
		count++;
	}

	start = strip_white_space(start);
	if (*start)
	{
		if (handler(start, count, data) < 0)
		{
			hub_free(buf);
			return -1;
		}
	}
	hub_free(buf);
	return count+1;
}

struct file_read_line_data
{
	file_line_handler_t handler;
	void* data;
};

static int file_read_line_handler(char* line, int count, void* ptr)
{
	struct file_read_line_data* data = (struct file_read_line_data*) ptr;

	LOG_DUMP("Line: %s", line);
	if (data->handler(line, count+1, data->data) < 0)
		return -1;
	return 0;
}

/* Far above any real configuration, ban or account file; it only stops a path
   that never ends (/dev/zero) from eating all memory. */
#define FILE_READ_LINES_MAX (64 * 1024 * 1024)

/* Read all of an open file into a NUL terminated buffer, or return NULL. */
static char* file_read_all(int fd, const char* file, size_t* length)
{
	size_t capacity = MAX_RECV_BUF;
	size_t used = 0;
	char* buf = (char*) hub_malloc(capacity);

	for (;;)
	{
		ssize_t ret = read(fd, buf + used, capacity - used - 1);
		if (ret < 0)
		{
			if (errno == EINTR)
				continue;
			LOG_ERROR("Unable to read from file %s: %s", file, strerror(errno));
			hub_free(buf);
			return NULL;
		}

		if (ret == 0)
			break;

		used += (size_t) ret;
		if (used > FILE_READ_LINES_MAX)
		{
			LOG_ERROR("Unable to read file %s: it is larger than %d bytes", file, FILE_READ_LINES_MAX);
			hub_free(buf);
			return NULL;
		}

		if (capacity - used < 2)
		{
			capacity *= 2;
			buf = (char*) hub_realloc(buf, capacity);
		}
	}

	buf[used] = 0;
	*length = used;
	return buf;
}

int file_read_lines(const char* file, void* data, file_line_handler_t handler)
{
	int fd;
	int ret;
	char* buf;
	size_t length = 0;
	struct file_read_line_data split_data;

	LOG_TRACE("Opening file %s for line reading.", file);

	fd = open(file, 0);
	if (fd == -1)
	{
		LOG_ERROR("Unable to open file %s: %s", file, strerror(errno));
		return -2;
	}

	buf = file_read_all(fd, file, &length);
	close(fd);

	if (!buf)
		return -1;

	if (length == 0)
	{
		LOG_WARN("File is empty.");
		hub_free(buf);
		return 0;
	}

	/* The lines are split as a string, which would end at a NUL and leave the
	   rest of the file -- bans, accounts -- out without a word. */
	if (memchr(buf, 0, length))
	{
		LOG_ERROR("Unable to read file %s: it contains a NUL byte, so it is not a text file", file);
		hub_free(buf);
		return -1;
	}

	/* Parse configuration */
	split_data.handler = handler;
	split_data.data = data;

	ret = string_split(buf, "\n", &split_data, file_read_line_handler);
	hub_free(buf);
	return ret;
}


int uhub_atoi(const char* value) {
	int neg = (value[0] == '-');
	const char* p = value + (neg ? 1 : 0);
	int64_t val = 0;

	/* Parse an optional leading sign followed by decimal digits, stopping at
	 * the first non-digit. Accumulate in a wide type and saturate so a long
	 * digit run never overflows a signed int (undefined behaviour). */
	for (; *p >= '0' && *p <= '9'; p++)
	{
		val = val * 10 + (*p - '0');
		if (val > (int64_t) INT_MAX + 1)
		{
			val = (int64_t) INT_MAX + 1;
			break;
		}
	}

	val = neg ? -val : val;
	if (val > INT_MAX) val = INT_MAX;
	if (val < INT_MIN) val = INT_MIN;
	return (int) val;
}

int parse_duration_seconds(const char* str, int* seconds_out)
{
	int64_t val = 0;
	int64_t mult = 1;
	const char* p = str;
	int digits = 0;

	if (!str)
		return -1;

	while (*p == ' ' || *p == '\t')
		p++;

	for (; *p >= '0' && *p <= '9'; p++)
	{
		val = val * 10 + (*p - '0');
		digits = 1;
		if (val > INT_MAX)          /* keep the pre-multiply value in range */
			return -1;
	}
	if (!digits)
		return -1;

	switch (*p)
	{
		case '\0':
		case 's': mult = 1;     break;
		case 'm': mult = 60;    break;
		case 'h': mult = 3600;  break;
		case 'd': mult = 86400; break;
		default:  return -1;    /* unknown unit */
	}
	if (*p != '\0')
		p++;                    /* consumed the unit char */
	if (*p != '\0')
		return -1;              /* trailing garbage */

	val *= mult;
	if (val > INT_MAX)
		return -1;              /* overflow */

	*seconds_out = (int) val;
	return 0;
}

int is_number(const char* value, int* num)
{
	int len = strlen(value);
	int offset = (value[0] == '-') ? 1 : 0;
	int64_t val = 0;
	int i = offset;

	if (!*(value + offset))
		return 0;

	for (; i < len; i++)
		if (value[i] > '9' || value[i] < '0')
			return 0;

	for (i = offset; i< len; i++)
	{
		val = val * 10 + (value[i] - '0');
		/* Reject values that do not fit in an int rather than overflowing
		 * (signed overflow is undefined behaviour). The +1 leaves room for
		 * INT_MIN's magnitude before the sign is applied below. */
		if (val > (int64_t) INT_MAX + 1)
			return 0;
	}

	val = (value[0] == '-') ? -val : val;
	if (val < INT_MIN || val > INT_MAX)
		return 0;

	*num = (int) val;

	return 1;
}


const char* format_size(size_t bytes, char* buf, size_t bufsize)
{
	static const char* quant[] = { "B", "KiB", "MiB", "GiB", "TiB", "PiB", "EiB", "ZiB", "YiB" };
	size_t b = bytes;
	size_t factor = 0;
	size_t divisor = 1;
	while (b > 1024)
	{
		factor++;
		b = (b >> 10);
		divisor = (divisor << 10);
	}
	uhub_assert(factor < (sizeof(quant) / sizeof(const char*)));
	if (factor >= 2)
		snprintf(buf, bufsize, "%.1f %s", (double) bytes / (double) divisor, quant[factor]);
	else
		snprintf(buf, bufsize, PRINTF_SIZE_T " %s", bytes / divisor, quant[factor]);
	return buf;
}


const char* uhub_itoa(int val)
{
	static char buf[22];

	return snprintf(buf, sizeof(buf), "%d", val) < 0 ? NULL : buf;
}


const char* uhub_ulltoa(uint64_t val)
{
	static char buf[22];

	return snprintf(buf, sizeof(buf), PRINTF_UINT64_T, val) < 0 ? NULL : buf;
}



size_t uhub_strlcpy(char* dst, const char* src, size_t dstsize)
{
	size_t len = strlen(src);
	size_t copy;

	if (!dstsize)
		return len;

	copy = MIN(len, dstsize - 1);
	memcpy(dst, src, copy);
	dst[copy] = 0;
	return len;
}

#ifndef HAVE_STRNDUP
char* strndup(const char* string, size_t n)
{
	size_t max = MIN(strlen(string), n);
	char* tmp = hub_malloc(max+1);
	memcpy(tmp, string, max);
	tmp[max] = 0;
	return tmp;
}
#endif

#ifndef HAVE_MEMMEM
void* memmem(const void *haystack, size_t haystacklen, const void *needle, size_t needlelen)
{
	char* c_buf = (char*) haystack;
	char* c_pat = (char*) needle;
	char* ptr;
	size_t offset = 0;

	if (needlelen == 0 || needlelen > haystacklen)
		return needlelen == 0 ? (void*)haystack : NULL;

	ptr = memchr(c_buf, c_pat[0], haystacklen);

	while (ptr)
	{
		offset = ptr - c_buf;
		if (offset + needlelen > haystacklen)
			return NULL;
		if (!memcmp(ptr, c_pat, needlelen))
			return ptr;
		offset++;
		if (offset >= haystacklen)
			return NULL;
		ptr = memchr(c_buf + offset, c_pat[0], haystacklen - offset);
	}
	return NULL;
}
#endif

int split_string(const char* string, const char* split, struct linked_list* list, int allow_empty)
{
	const char* tmp1;
	char* tmp2;
	int n = 0;

	if (!string || !*string || !split || !*split || !list)
		return -1;

	for (;;)
	{
		tmp1 = strstr(string, split);

		if (tmp1) tmp2 = hub_strndup(string, tmp1 - string);
		else      tmp2 = hub_strdup(string);

		if (!tmp2)
		{
			list_clear(list, hub_free_handle);
			return -1;
		}

		if (*tmp2 || allow_empty)
		{
			/* store in list */
			list_append(list, tmp2);
			n++;
		}
		else
		{
			/* ignore element */
			hub_free(tmp2);
		}

		if (!tmp1) break; /* last element found */

		string = tmp1;
		string += strlen(split);
	}

	return n;
}

const char* get_timestamp(time_t now)
{
	static char ts[32] = {0, };
	struct tm* t  = localtime(&now);
	snprintf(ts, sizeof(ts), "[%02d:%02d]", t->tm_hour, t->tm_min);
	return ts;
}

/*
 * Remove a trailing "# comment" and resolve the escapes \\, \# and \" in place.
 *
 * Any other backslash is an error rather than a backslash dropped with a
 * warning: "c:\uhub\users.conf" read as "c:uhubusers.conf" is a hub that
 * quietly opens the wrong file. A backslash ending the line is one too.
 *
 * @return 0 on success, -1 on an invalid escape (logged; the line is then
 *         left in an unspecified state and must not be used).
 */
int strip_off_ini_line_comments(char* line, int line_count)
{
	char* p = line;
	char* out = line;
	int backslash = 0;

	if (!*line)
		return 0;

	for (; *p; p++)
	{
		if (!backslash)
		{
			if (*p == '\\')
			{
				backslash = 1;
			}
			else if (*p == '#')
			{
				break;
			}
			else
			{
				*out = *p;
				out++;
			}
		}
		else
		{
			if (*p != '\\' && *p != '#' && *p != '\"')
			{
				LOG_ERROR("Invalid backslash escape \"\\%c\" on line %d; write \"\\\\\" for a backslash.",
					*p, line_count);
				return -1;
			}
			*out = *p;
			out++;
			backslash = 0;
		}
	}

	if (backslash)
	{
		LOG_ERROR("A backslash ends line %d; write \"\\\\\" for a backslash.", line_count);
		return -1;
	}

	*out = '\0';
	return 0;
}

int string_to_boolean(const char* str, int* boolean)
{
	if (!str || !*str || !boolean)
		return 0;

	switch (strlen(str))
	{
		case 1:
			if      (str[0] == '1') { *boolean = 1; return 1; }
			else if (str[0] == '0') { *boolean = 0; return 1; }
			return 0;

		case 2:
			if (!strcasecmp(str, "on")) { *boolean = 1; return 1; }
			if (!strcasecmp(str, "no")) { *boolean = 0; return 1; }
			return 0;

		case 3:
			if (!strcasecmp(str, "yes")) { *boolean = 1; return 1; }
			if (!strcasecmp(str, "off")) { *boolean = 0; return 1; }
			return 0;

		case 4:
			if (!strcasecmp(str, "true")) { *boolean = 1; return 1; }
			return 0;

		case 5:
			if (!strcasecmp(str, "false")) { *boolean = 0; return 1; }
			return 0;

		default:
			return 0;
	}
}

char* strip_off_quotes(char* line)
{
	size_t len;

	if (!*line)
		return line;

	len = strlen(line);
	if (len < 2)
		return line;

	if ((line[0] == '"' && line[len - 1] == '"') ||
	    (line[0] == '\'' && line[len - 1] == '\''))
	{
		line[len-1] = '\0';
		return line + 1;
	}
	return line;
}

