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
#include "util/cbuffer.h"
#include "util/memory.h"

#define CBUF_FLAG_CONST_BUFFER 0x01
#define MAX_MSG_LEN 16384

struct cbuffer
{
	size_t capacity;
	size_t size;
	size_t flags;
	char* buf;
};

extern struct cbuffer* cbuf_create(size_t capacity)
{
	struct cbuffer* buf = hub_malloc(sizeof(struct cbuffer));
	if (!buf)
		return NULL;
	buf->capacity = capacity;
	buf->size = 0;
	buf->flags = 0;
	buf->buf = hub_malloc(capacity + 1);
	if (!buf->buf)
	{
		hub_free(buf);
		return NULL;
	}
	buf->buf[0] = '\0';
	return buf;
}

struct cbuffer* cbuf_create_const(const char* buffer)
{
	struct cbuffer* buf = hub_malloc(sizeof(struct cbuffer));
	if (!buf)
		return NULL;
	buf->capacity = 0;
	buf->size = strlen(buffer);
	buf->flags = CBUF_FLAG_CONST_BUFFER;
	buf->buf = (char*) buffer;
	return buf;
}

void cbuf_destroy(struct cbuffer* buf)
{
	if (!(buf->flags & CBUF_FLAG_CONST_BUFFER))
	{
		hub_free(buf->buf);
	}
	hub_free(buf);
}

void cbuf_resize(struct cbuffer* buf, size_t capacity)
{
	char* new_buf;
	uhub_assert(buf->flags == 0);

	/* Check for overflow: capacity + 1 */
	if (capacity >= SIZE_MAX)
		return;

	new_buf = hub_realloc(buf->buf, capacity + 1);
	if (new_buf)
	{
		buf->buf = new_buf;
		buf->capacity = capacity;
	}
}

void cbuf_append_bytes(struct cbuffer* buf, const char* msg, size_t len)
{
	size_t new_size;
	uhub_assert(buf->flags == 0);

	/* Check for overflow: buf->size + len */
	if (len > SIZE_MAX - buf->size)
		return;

	new_size = buf->size + len;
	if (new_size >= buf->capacity)
	{
		cbuf_resize(buf, new_size);
		if (new_size > buf->capacity)  /* resize failed */
			return;
	}

	memcpy(buf->buf + buf->size, msg, len);
	buf->size = new_size;
	buf->buf[buf->size] = '\0';
}

void cbuf_append(struct cbuffer* buf, const char* msg)
{
	size_t len = strlen(msg);
	uhub_assert(buf->flags == 0);
	cbuf_append_bytes(buf, msg, len);
}

void cbuf_append_markdown(struct cbuffer* buf, const char* text)
{
	size_t n;
	for (n = 0; text[n]; n++)
	{
		if (strchr("\\`*_[]<>~|", text[n]))
			cbuf_append_bytes(buf, "\\", 1);
		cbuf_append_bytes(buf, &text[n], 1);
	}
}

void cbuf_append_markdown_code(struct cbuffer* buf, const char* text)
{
	size_t n;
	cbuf_append_bytes(buf, "`", 1);
	for (n = 0; text[n]; n++)
	{
		/* GFM: a '|' splits the table cell even inside a code span. */
		if (text[n] == '|')
			cbuf_append_bytes(buf, "\\", 1);
		cbuf_append_bytes(buf, &text[n], 1);
	}
	cbuf_append_bytes(buf, "`", 1);
}

void cbuf_append_format(struct cbuffer* buf, const char* format, ...)
{
	static char tmp[MAX_MSG_LEN];
	va_list args;
	int bytes;
	uhub_assert(buf->flags == 0);
	va_start(args, format);
	bytes = vsnprintf(tmp, sizeof(tmp), format, args);
	va_end(args);
	if (bytes < 0)
		return;
	/* vsnprintf returns the length it *would* have written; on truncation
	 * tmp only holds sizeof(tmp)-1 bytes plus a NUL. Clamp before memcpy
	 * so we don't read past the static buffer. */
	if ((size_t) bytes >= sizeof(tmp))
		bytes = (int) sizeof(tmp) - 1;
	cbuf_append_bytes(buf, tmp, (size_t) bytes);
}

void cbuf_append_strftime(struct cbuffer* buf, const char* format, const struct tm* tm)
{
	static char tmp[MAX_MSG_LEN];
	size_t bytes;
	uhub_assert(buf->flags == 0);
	bytes = strftime(tmp, sizeof(tmp), format, tm);
	/* strftime() returns 0 if the result (including the terminating NUL) did
	   not fit in tmp; nothing usable was written, so append nothing. Otherwise
	   the count is already < sizeof(tmp) and safe to append. */
	if (bytes == 0)
		return;
	cbuf_append_bytes(buf, tmp, bytes);
}

const char* cbuf_get(struct cbuffer* buf)
{
	return buf->buf;
}

size_t cbuf_size(struct cbuffer* buf)
{
	return buf->size;
}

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

void cbuf_append_quoted(struct cbuffer* buf, const char* text)
{
	const char* start = text;
	const char* pos = text;

	while (*pos)
	{
		size_t len = line_break_length(pos);
		if (!len)
		{
			pos++;
			continue;
		}
		cbuf_append_bytes(buf, start, (size_t) (pos - start));
		cbuf_append(buf, "\n    | ");
		pos += len;
		start = pos;
	}
	cbuf_append(buf, start);
}
