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

#include "util/log.h"
#include "util/memory.h"
#include "util/misc.h"
#include "adc/message.h"
#include "adc/sid.h"
#include "core/user.h"

#ifdef DEBUG
#define ADC_MSG_ASSERT(X) \
	do { \
		uhub_assert(X); \
		uhub_assert(X->cache); \
		uhub_assert(X->capacity); \
		uhub_assert(X->length <= X->capacity); \
		uhub_assert(X->references > 0); \
		uhub_assert(X->length == strlen(X->cache)); \
	} while (0)
#define ADC_MSG_NULL_ON_FREE
#else
#define ADC_MSG_ASSERT(X) do { } while(0)
#endif /* DEBUG */


static int msg_check_escapes(const char* string, size_t len)
{
        char* start = (char*) string;
        while ((start = memchr(start, '\\', len - (start - string))))
        {
                if (start+1 == (string + len))
                        return 0;

                switch (*(++start))
                {
                        case '\\':
                        case 'n':
                        case 's':
                                /* Increment so we don't check the escaped
                                * character next time around. Not doing so
                                * leads to messages with escaped backslashes
                                * being incorrectly reported as having invalid
                                * escapes. */
                                ++start;
                                break;
                        default:
                                return 0;
                }
        }
        return 1;
}


struct adc_message* adc_msg_incref(struct adc_message* msg)
{
#ifndef ADC_MESSAGE_INCREF
	msg->references++;
	return msg;
#else
	struct adc_message* copy = adc_msg_copy(msg);
	return copy;
#endif
}

static void adc_msg_set_length(struct adc_message* msg, size_t len)
{
	msg->length = len;
}

static int adc_msg_grow(struct adc_message* msg, size_t size)
{
	char* buf;
	size_t newsize = 0;

	if (!msg)
		return 0;

	if (msg->capacity > size)
		return 1;

	newsize = size + 2; /* size + termination */
	newsize += (sizeof(size_t) - newsize) % sizeof(size_t); /* alignment padding */

	buf = hub_malloc_zero(newsize);
	if (!buf)
		return 0;

	if (msg->cache)
	{
		memcpy(buf, msg->cache, msg->length);
		hub_free(msg->cache);
	}

	msg->cache = buf;
	msg->capacity = newsize;

	return 1;
}

/*
 * Append string to message cache.
 * NOTE: msg must be unterminated here.
 * Returns 1 on success, 0 on failure (OOM).
 */
static int adc_msg_cache_append(struct adc_message* msg, const char* string, size_t len)
{
	if (!adc_msg_grow(msg, msg->length + len))
	{
		return 0; /* OOM */
	}

	memcpy(&msg->cache[msg->length], string, len);
	adc_msg_set_length(msg, msg->length + len);

	uhub_assert(msg->capacity > msg->length);
	msg->cache[msg->length] = 0;
	return 1;
}

/**
 * Returns position of the first argument of the message.
 * Excludes mandatory arguments for the given type of message
 * like source and target.
 */
int adc_msg_has_source(const struct adc_message* msg)
{
	if (!msg || !msg->cache)
		return 0;
	switch (msg->cache[0])
	{
		case 'B':
		case 'D':
		case 'E':
		case 'F':
			return 1;
		default:
			return 0;
	}
}

int adc_msg_get_arg_offset(struct adc_message* msg)
{
	if (!msg || !msg->cache)
		return -1;

	switch (msg->cache[0])
	{
		/*
		 * The 'U' context carries a CID, so its true offset is
		 * 4 + strlen(cid) - not a constant. The hub never handles a
		 * 'U' message (adc_msg_parse() rejects the prefix), so rather
		 * than return a wrong constant, report "not understood".
		 */
		case 'U':
			return -1;

		/*
		 * The 'C' context carries no SID and no CID (CSUP/CINF/CGET),
		 * so 4 is correct. Only adc_msg_parse_client() produces these.
		 */
		case 'C':
			return 4;

		case 'I':
		case 'H':
			return 4;

		case 'B':
			return  9;

		case 'F':
			return (10 + (list_size(msg->feature_cast_include)*5) + (list_size(msg->feature_cast_exclude)*5));

		case 'D':
		case 'E':
			return 14;
	}
	return -1;
}


int adc_msg_is_empty(struct adc_message* msg)
{
	int offset = adc_msg_get_arg_offset(msg);

	if (offset == -1)
		return -1;

	if (msg->length > 0 && (msg->length - 1) == (size_t) offset)
		return 1;

	return 0;
}


void adc_msg_free(struct adc_message* msg)
{
	if (!msg) return;

	ADC_MSG_ASSERT(msg);

	msg->references--;

	if (msg->references == 0)
	{
#ifdef ADC_MSG_NULL_ON_FREE
		if (msg->cache)
		{
			*msg->cache = 0;
		}
#endif
		hub_free(msg->cache);

		if (msg->feature_cast_include)
		{
			list_clear(msg->feature_cast_include, hub_free_handle);
			list_destroy(msg->feature_cast_include);
			msg->feature_cast_include = 0;
		}

		if (msg->feature_cast_exclude)
		{
			list_clear(msg->feature_cast_exclude, hub_free_handle);
			list_destroy(msg->feature_cast_exclude);
			msg->feature_cast_exclude = 0;
		}

		hub_free(msg);
	}
}


struct adc_message* adc_msg_copy(const struct adc_message* cmd)
{
	char* tmp = 0;
	struct adc_message* copy = (struct adc_message*) hub_malloc_zero(sizeof(struct adc_message));
	if (!copy) return NULL; /* OOM */

	ADC_MSG_ASSERT(cmd);

	/* deep copy */
	copy->cmd                  = cmd->cmd;
	copy->source               = cmd->source;
	copy->target               = cmd->target;
	copy->cache                = 0;
	copy->length               = cmd->length;
	copy->capacity             = 0;
	copy->priority             = cmd->priority;
	copy->references           = 1;
	copy->feature_cast_include = 0;
	copy->feature_cast_exclude = 0;

	if (!adc_msg_grow(copy, copy->length))
	{
		adc_msg_free(copy);
		return NULL; /* OOM */
	}

	if (!copy->cache)
	{
		adc_msg_free(copy);
		return NULL;
	}

	memcpy(copy->cache, cmd->cache, cmd->length);
	copy->cache[copy->length] = 0;

	if (cmd->feature_cast_include)
	{
		copy->feature_cast_include = list_create();
		LIST_FOREACH(char*, tmp, cmd->feature_cast_include,
		{
			list_append(copy->feature_cast_include, hub_strdup(tmp));
		});
	}

	if (cmd->feature_cast_exclude)
	{
		copy->feature_cast_exclude = list_create();
		LIST_FOREACH(char*, tmp, cmd->feature_cast_exclude,
		{
			list_append(copy->feature_cast_exclude, hub_strdup(tmp));
		});
	}

	ADC_MSG_ASSERT(copy);

	return copy;
}


struct adc_message* adc_msg_parse_verify(struct hub_user* u, const char* line, size_t length)
{
	struct adc_message* command = adc_msg_parse(line, length);

	if (!command)
		return 0;

	/* B, D, E and F messages always carry a source SID; the parser has
	   already checked it is four base32 characters. Decide by the message
	   type, not by the SID's value: "AAAA" parses to 0, which is the hub's
	   own reserved SID, so testing the value would wave a message claiming
	   to come from the hub straight through. No user holds SID 0, the
	   unrestricted ones included. */
	if (adc_msg_has_source(command) &&
		(!u || command->source == 0 ||
		 (command->source != u->id.sid && !auth_cred_is_unrestricted(u->credentials))))
	{
		LOG_DEBUG("Command does not match user's SID (command->source=%d, user->id.sid=%d)", command->source, (u ? u->id.sid : 0));
		adc_msg_free(command);
		return 0;
	}

	return command;
}


/*
 * Shared implementation behind adc_msg_parse() and adc_msg_parse_client().
 *
 * All the UTF-8, escape, length and argument-offset validation lives here so
 * it cannot drift between the two entry points. The only difference between
 * the two is which context prefixes are accepted:
 *
 *   allow_client_ctx == 0: the hub contexts (B/D/E/F/H/I), and only those.
 *                          'U' and 'C' are rejected - accepting them here
 *                          would let a logged-in client inject a
 *                          client-to-client line into the hub dispatch, and
 *                          adc_msg_parse_verify()'s anti-spoofing check
 *                          cannot catch it because such messages carry no
 *                          source SID.
 *   allow_client_ctx == 1: only 'C'. Every hub context is rejected, and
 *                          source/target stay 0 - a client connection has no
 *                          SID space.
 */
static struct adc_message* adc_msg_parse_ex(const char* line, size_t length, int allow_client_ctx)
{
	struct adc_message* command;
	char prefix;
	size_t n = 0;
	char temp_sid[5];
	int ok = 1;
	int need_terminate = 0;
	struct linked_list* feature_cast_list;
	size_t features = 0;

	if (length < 4)
		return NULL;

	command = (struct adc_message*) hub_malloc_zero(sizeof(struct adc_message));
	if (command == NULL)
		return NULL; /* OOM */

	prefix = line[0];

	if (!is_printable_utf8(line, length))
	{
		LOG_DEBUG("Dropped message with non-printable UTF-8 characters.");
		hub_free(command);
		return NULL;
	}

	if (!msg_check_escapes(line, length))
	{
		LOG_DEBUG("Dropped message with invalid ADC escape.");
		hub_free(command);
		return NULL;
	}

	if (line[length-1] != '\n')
	{
		need_terminate = 1;
	}

	if (!adc_msg_grow(command, length + need_terminate))
	{
		hub_free(command);
		return NULL; /* OOM */
	}

	adc_msg_set_length(command, length + need_terminate);
	memcpy(command->cache, line, length);

	/* Ensure we are zero terminated */
	command->cache[length] = 0;
	command->cache[length+need_terminate] = 0;

	command->cmd = FOURCC(line[0], line[1], line[2], line[3]);
	command->priority = 0;
	command->references = 1;

	if (allow_client_ctx)
	{
		/*
		 * Client-to-client context. No source or target SID exists on a
		 * client connection, so both are left at 0. Same minimum length
		 * as the other 4-character-command contexts.
		 */
		ok = (prefix == 'C' && length > 3);
	}
	else
	{
		switch (prefix)
		{
			case 'U':
			case 'C':
				/* these should never be seen on a hub */
				ok = 0;
				break;

			case 'I':
			case 'H':
				ok = (length > 3);
				break;

			case 'B':
				ok = (length > 8 &&
						is_space(line[4]) &&
						is_valid_base32_char(line[5]) &&
						is_valid_base32_char(line[6]) &&
						is_valid_base32_char(line[7]) &&
						is_valid_base32_char(line[8]));

				if (!ok) break;

				temp_sid[0] = line[5];
				temp_sid[1] = line[6];
				temp_sid[2] = line[7];
				temp_sid[3] = line[8];
				temp_sid[4] = '\0';

				command->source = string_to_sid(temp_sid);
				break;

			case 'F':
				ok = (length > 8 &&
						is_space(line[4]) &&
						is_valid_base32_char(line[5]) &&
						is_valid_base32_char(line[6]) &&
						is_valid_base32_char(line[7]) &&
						is_valid_base32_char(line[8]));

				if (!ok) break;

				temp_sid[0] = line[5];
				temp_sid[1] = line[6];
				temp_sid[2] = line[7];
				temp_sid[3] = line[8];
				temp_sid[4] = '\0';

				command->source = string_to_sid(temp_sid);

				/* Create feature cast lists */
				command->feature_cast_include = list_create();
				command->feature_cast_exclude = list_create();

				if (!command->feature_cast_include || !command->feature_cast_exclude)
				{
					list_destroy(command->feature_cast_include);
					list_destroy(command->feature_cast_exclude);
					hub_free(command->cache);
					hub_free(command);
					return NULL; /* OOM */
				}

				n = 10;
				while (n < length && (line[n] == '+' || line[n] == '-'))
				{
					if (line[n++] == '+')
						feature_cast_list = command->feature_cast_include;
					else
						feature_cast_list = command->feature_cast_exclude;

					/* Matching costs one lookup per feature per user, so the list
					   is kept short. Refused rather than cut: a feature left out
					   would send the message to the wrong users. Duplicates
					   count, since the length of the list is what locates the
					   arguments that follow (adc_msg_get_arg_offset). */
					if (n + 4 > length || ++features > ADC_FEATURE_CAST_MAX)
					{
						ok = 0;
						break;
					}

					temp_sid[0] = line[n++];
					temp_sid[1] = line[n++];
					temp_sid[2] = line[n++];
					temp_sid[3] = line[n++];
					temp_sid[4] = '\0';

					list_append(feature_cast_list, hub_strdup(temp_sid));
				}

				if  (n == 10)
					ok = 0;
				break;

			case 'D':
			case 'E':
				ok = (length > 13 &&
						is_space(line[4]) &&
						is_valid_base32_char(line[5]) &&
						is_valid_base32_char(line[6]) &&
						is_valid_base32_char(line[7]) &&
						is_valid_base32_char(line[8]) &&
						is_space(line[9]) &&
						is_valid_base32_char(line[10]) &&
						is_valid_base32_char(line[11]) &&
						is_valid_base32_char(line[12]) &&
						is_valid_base32_char(line[13]));

				if (!ok) break;

				temp_sid[0] = line[5];
				temp_sid[1] = line[6];
				temp_sid[2] = line[7];
				temp_sid[3] = line[8];
				temp_sid[4] = '\0';

				command->source = string_to_sid(temp_sid);

				temp_sid[0] = line[10];
				temp_sid[1] = line[11];
				temp_sid[2] = line[12];
				temp_sid[3] = line[13];
				temp_sid[4] = '\0';

				command->target = string_to_sid(temp_sid);
				break;

			default:
				ok = 0;
		}
	}

	if (need_terminate)
	{
		command->cache[length] = '\n';
	}

	if (!ok)
	{
		adc_msg_free(command);
		return NULL;
	}

	/* At this point the arg_offset should point to a space, or the end of message */
	int arg_offset = adc_msg_get_arg_offset(command);
	if (arg_offset < 0 || (size_t) arg_offset >= command->length)
	{
		ok = 0;
	}
	else if (command->cache[arg_offset] == ' ')
	{
		if (command->cache[arg_offset+1] == ' ') ok = 0;
	}
	else if (command->cache[arg_offset] == '\n') ok = 1;
	else ok = 0;

	if (!ok)
	{
		adc_msg_free(command);
		return NULL;
	}

	ADC_MSG_ASSERT(command);
	return command;
}


struct adc_message* adc_msg_parse(const char* line, size_t length)
{
	return adc_msg_parse_ex(line, length, 0);
}


struct adc_message* adc_msg_parse_client(const char* line, size_t length)
{
	return adc_msg_parse_ex(line, length, 1);
}


struct adc_message* adc_msg_create(const char* line)
{
	return adc_msg_parse(line, strlen(line));
}

struct adc_message* adc_msg_construct_keepalive()
{
	struct adc_message* msg = adc_msg_construct(0, 1);
	if (!msg)
		return NULL; /* OOM */

	msg->cache[0] = '\n';
	adc_msg_set_length(msg, 1);
	msg->cache[msg->length] = 0;
	return msg;
}

struct adc_message* adc_msg_construct_source(fourcc_t fourcc, sid_t source, size_t size)
{
	struct adc_message* msg = adc_msg_construct(fourcc, size + 4 + 1);
	if (!msg)
		return NULL;

	adc_msg_add_argument(msg, sid_to_string(source));
	msg->source = source;
	return msg;
}

struct adc_message* adc_msg_construct_source_dest(fourcc_t fourcc, sid_t source, sid_t dest, size_t size)
{
	struct adc_message* msg = adc_msg_construct(fourcc, size + 4 + 4 + 1);
	if (!msg)
		return NULL;

	adc_msg_add_argument(msg, sid_to_string(source));
	adc_msg_add_argument(msg, sid_to_string(dest));
	msg->source = source;
	msg->target = dest;
	return msg;
}


struct adc_message* adc_msg_construct(fourcc_t fourcc, size_t size)
{
	struct adc_message* msg = (struct adc_message*) hub_malloc_zero(sizeof(struct adc_message));
	if (!msg)
		return NULL; /* OOM */

	if (!adc_msg_grow(msg, sizeof(fourcc) + size + 1))
	{
		hub_free(msg);
		return NULL; /* OOM */
	}

	if (fourcc)
	{
		msg->cache[0] = (char) ((fourcc >> 24) & 0xff);
		msg->cache[1] = (char) ((fourcc >> 16) & 0xff);
		msg->cache[2] = (char) ((fourcc >>  8) & 0xff);
		msg->cache[3] = (char) ((fourcc      ) & 0xff);
		msg->cache[4] = '\n';

		/* Ensure we are zero terminated */
		adc_msg_set_length(msg, 5);
		msg->cache[msg->length] = 0;
	}

	msg->cmd = fourcc;
	msg->priority = 0;
	msg->references = 1;
	return msg;
}


/*
 * How many positional arguments come before the named ones, for the messages
 * where one of them can start with the name of a flag: the text of a MSG, the
 * SID of a QUI ("DIAA") and the description of a STA.
 */
static int adc_msg_positional_arguments(const struct adc_message* cmd)
{
	const char* name = &cmd->cache[1];
	if (!strncmp(name, "MSG", 3) || !strncmp(name, "QUI", 3))
		return 1;
	if (!strncmp(name, "STA", 3))
		return 2;
	return 0;
}

/*
 * Where the named arguments of a message may start: at the space before the
 * first of them, or the end of the message. What comes before is neither read
 * nor removed as one, whatever it starts with.
 */
static int adc_msg_get_named_offset(struct adc_message* cmd)
{
	int offset = adc_msg_get_arg_offset(cmd);
	int skip;

	if (offset < 0)
		return offset;

	for (skip = adc_msg_positional_arguments(cmd); skip > 0 && (size_t) offset + 1 < cmd->length; skip--)
	{
		const char* next = memchr(&cmd->cache[offset + 1], ' ', cmd->length - (offset + 1));
		offset = next ? (int) (next - cmd->cache) : (int) cmd->length;
	}
	return offset;
}


int adc_msg_remove_named_argument(struct adc_message* cmd, const char prefix_[2])
{
	char* start;
	char* end;
	char* endInfo;
	size_t endlen;
	char prefix[4] = { ' ', prefix_[0], prefix_[1], '\0' };
	int found = 0;
	int arg_offset = adc_msg_get_named_offset(cmd);
	size_t temp_len = 0;

	if (arg_offset < 0 || (size_t) arg_offset >= cmd->length)
		return 0;

	adc_msg_unterminate(cmd);

	start = memmem(&cmd->cache[arg_offset], (cmd->length - arg_offset), prefix, 3);
	while (start)
	{
		endInfo = &cmd->cache[cmd->length];

		if  (&start[0] < &endInfo[0])
		{
			end = memchr(&start[1], ' ', &endInfo[0]-&start[1]);
		}
		else
		{
			end = NULL;
		}

		if (end)
		{

			temp_len = &end[0] - &start[0]; // strlen(start);
			endlen = strlen(end);

			memmove(start, end, endlen);
			start[endlen] = '\0';
			found++;
			if (temp_len <= cmd->length)
				adc_msg_set_length(cmd, cmd->length - temp_len);
		}
		else
		{
			size_t start_len = strlen(start);
			found++;
			if (start_len <= cmd->length)
				adc_msg_set_length(cmd, cmd->length - start_len);
			start[0] = '\0';
			break;
		}
		start = memmem(&cmd->cache[arg_offset], (cmd->length - arg_offset), prefix, 3);
	}

	adc_msg_terminate(cmd);

	return found;
}


int adc_msg_has_named_argument(struct adc_message* cmd, const char prefix_[2])
{
	int count = 0;
	char* start;
	char prefix[4] = { ' ', prefix_[0], prefix_[1], '\0' };
	int arg_offset = adc_msg_get_named_offset(cmd);

	ADC_MSG_ASSERT(cmd);

	if (arg_offset < 0 || (size_t) arg_offset >= cmd->length)
		return 0;

	start = memmem(&cmd->cache[arg_offset], (cmd->length - arg_offset), prefix, 3);
	while (start)
	{
		count++;
		if ((size_t) (&start[0] - &cmd->cache[0]) < 1+cmd->length)
			start = memmem(&start[1], (&cmd->cache[cmd->length] - &start[1]), prefix, 3);
		else
			start = NULL;
	}

	return count;
}


char* adc_msg_get_named_argument(struct adc_message* cmd, const char prefix_[2])
{
	char* start;
	char* end;
	char* argument;
	size_t length;
	char prefix[4] = { ' ', prefix_[0], prefix_[1], '\0' };
	int arg_offset = adc_msg_get_named_offset(cmd);

	ADC_MSG_ASSERT(cmd);

	if (arg_offset < 0 || (size_t) arg_offset >= cmd->length)
		return NULL;

	start = memmem(&cmd->cache[arg_offset], cmd->length - arg_offset, prefix, 3);
	if (!start)
		return NULL;

	start = &start[3];
	end = strchr(start, ' ');
	if (!end) end = &cmd->cache[cmd->length];
	length = &end[0] - &start[0];

	argument = hub_strndup(start, length);
	if (!argument)
		return NULL; /* OOM */

	if (length > 0 && argument[length-1] == '\n')
	{
		argument[length-1] = 0;
	}

	return argument;
}


int adc_msg_clean_arguments(struct adc_message* cmd, int unique, const char* keep)
{
	unsigned char seen[65536 / 8];
	int offset = adc_msg_get_arg_offset(cmd);
	int removed = 0;
	char* in;
	char* out;
	char* end;

	if (offset < 0 || (size_t) offset >= cmd->length)
		return 0;

	memset(seen, 0, sizeof(seen));
	adc_msg_unterminate(cmd);
	end = &cmd->cache[cmd->length];
	in = out = &cmd->cache[offset];

	/* Each argument is taken together with the space in front of it. */
	while (in < end && *in == ' ')
	{
		char* next = memchr(in + 1, ' ', (size_t) (end - (in + 1)));
		size_t len = (size_t) ((next ? next : end) - in);
		int drop = (len == 1);

		if (unique && len >= 3)
		{
			unsigned int name = ((unsigned int) (unsigned char) in[1] << 8) | (unsigned char) in[2];
			const char* k;
			int kept = 0;
			for (k = keep; k[0] && k[1]; k += 2)
				kept |= (k[0] == in[1] && k[1] == in[2]);
			drop = !kept && (seen[name / 8] & (1 << (name % 8)));
			seen[name / 8] |= (unsigned char) (1 << (name % 8));
		}

		if (drop)
		{
			removed++;
		}
		else
		{
			memmove(out, in, len);
			out += len;
		}
		in += len;
	}

	if (removed)
	{
		memmove(out, in, (size_t) (end - in)); /* nothing, for a well-formed message */
		out += end - in;
		*out = '\0';
		adc_msg_set_length(cmd, (size_t) (out - cmd->cache));
	}
	adc_msg_terminate(cmd);
	return removed;
}

int adc_msg_replace_named_argument(struct adc_message* cmd, const char prefix[2], const char* string)
{
	ADC_MSG_ASSERT(cmd);

	while (adc_msg_has_named_argument(cmd, prefix))
	{
		adc_msg_remove_named_argument(cmd, prefix);
	}

	if (adc_msg_add_named_argument(cmd, prefix, string) == -1)
	{
		return -1;
	}

	ADC_MSG_ASSERT(cmd);

	return 0;
}


int adc_msg_add_timestamp(struct adc_message* cmd, time_t timestamp)
{
	const char* value;

	ADC_MSG_ASSERT(cmd);

	/* Times before the epoch cannot be expressed in the TS flag; a hub whose
	   clock is that far off relays 0 rather than a negative timestamp. */
	if (timestamp < 0)
		timestamp = 0;

	value = uhub_ulltoa((uint64_t) timestamp);
	if (!value)
		return -1;

	return adc_msg_replace_named_argument(cmd, ADC_MSG_FLAG_TIMESTAMP, value);
}


int adc_msg_remove_timestamp(struct adc_message* cmd)
{
	int count = 0;

	ADC_MSG_ASSERT(cmd);

	while (adc_msg_has_named_argument(cmd, ADC_MSG_FLAG_TIMESTAMP))
		count += adc_msg_remove_named_argument(cmd, ADC_MSG_FLAG_TIMESTAMP);

	return count;
}


int adc_msg_remove_history_flags(struct adc_message* cmd)
{
	return adc_msg_remove_named_argument(cmd, ADC_MSG_FLAG_HISTORY)
		+ adc_msg_remove_named_argument(cmd, ADC_MSG_FLAG_NICK)
		+ adc_msg_remove_named_argument(cmd, ADC_MSG_FLAG_CID);
}


void adc_msg_terminate(struct adc_message* cmd)
{
	if (cmd->length == 0 || cmd->cache[cmd->length - 1] != '\n')
	{
		adc_msg_cache_append(cmd, "\n", 1);
	}
	ADC_MSG_ASSERT(cmd);
}

void adc_msg_unterminate(struct adc_message* cmd)
{
	ADC_MSG_ASSERT(cmd);

	if (cmd->length > 0 && cmd->cache[cmd->length-1] == '\n')
	{
		cmd->length--;
		cmd->cache[cmd->length] = 0;
	}
}

int adc_msg_add_named_argument(struct adc_message* cmd, const char prefix[2], const char* string)
{
	if (!string)
		return -1;

	ADC_MSG_ASSERT(cmd);

	adc_msg_unterminate(cmd);
	if (!adc_msg_cache_append(cmd, " ", 1) ||
	    !adc_msg_cache_append(cmd, prefix, 2) ||
	    !adc_msg_cache_append(cmd, string, strlen(string)))
	{
		return -1;
	}
	adc_msg_terminate(cmd);
	return 0;
}

int adc_msg_add_named_argument_string(struct adc_message* cmd, const char prefix[2], const char* string)
{
	char* escaped = adc_msg_escape(string);
	int ret = adc_msg_add_named_argument(cmd, prefix, escaped);
	hub_free(escaped);
	return ret;
}

int adc_msg_add_named_argument_int(struct adc_message* cmd, const char prefix[2], int num)
{
	const char* s = uhub_itoa(num);
	int ret = adc_msg_add_named_argument(cmd, prefix, s);
	return ret;
}

int adc_msg_add_named_argument_uint64(struct adc_message* cmd, const char prefix[2], uint64_t num)
{
	const char* s = uhub_ulltoa(num);
	int ret = adc_msg_add_named_argument(cmd, prefix, s);
	return ret;
}

/*
 * Replace one positional argument in place, keeping every other argument where
 * it is. Unlike adc_msg_replace_named_argument() -- which removes and re-adds,
 * so the field ends up last -- position matters here: the protocol field of a
 * CTM is the first argument and nothing else identifies it.
 *
 * The replacement may be longer or shorter than what it replaces, so the tail
 * of the message is moved and the buffer grown when needed.
 */
int adc_msg_replace_argument(struct adc_message* cmd, int offset, const char* string)
{
	size_t arg_start = 0;
	size_t arg_end = 0;
	size_t old_len, new_len, tail;
	int count = 0;
	int found = 0;
	int arg_offset = adc_msg_get_arg_offset(cmd);
	char* pos;

	ADC_MSG_ASSERT(cmd);

	if (!string || offset < 0)
		return -1;

	if (arg_offset < 1 || (size_t) arg_offset > cmd->length)
		return -1;

	adc_msg_unterminate(cmd);

	/* Walk the space separated arguments, as adc_msg_get_argument() does. */
	pos = strchr(&cmd->cache[arg_offset - 1], ' ');
	while (pos)
	{
		char* end = strchr(&pos[1], ' ');
		if (count == offset)
		{
			arg_start = (size_t) (&pos[1] - cmd->cache);
			arg_end = end ? (size_t) (end - cmd->cache) : cmd->length;
			found = 1;
			break;
		}
		count++;
		pos = end;
	}

	if (!found)
	{
		adc_msg_terminate(cmd);
		return -1;
	}

	old_len = arg_end - arg_start;
	new_len = strlen(string);

	/* Room for the longer argument, the terminating newline and the NUL. */
	if (new_len > old_len && !adc_msg_grow(cmd, cmd->length + (new_len - old_len) + 1))
	{
		adc_msg_terminate(cmd);
		return -1; /* OOM */
	}

	tail = cmd->length - arg_end;
	memmove(&cmd->cache[arg_start + new_len], &cmd->cache[arg_end], tail);
	memcpy(&cmd->cache[arg_start], string, new_len);
	adc_msg_set_length(cmd, cmd->length + new_len - old_len);
	cmd->cache[cmd->length] = 0;

	adc_msg_terminate(cmd);

	ADC_MSG_ASSERT(cmd);
	return 0;
}


int adc_msg_add_argument(struct adc_message* cmd, const char* string)
{
	if (!string)
		return -1;

	ADC_MSG_ASSERT(cmd);

	adc_msg_unterminate(cmd);
	if (!adc_msg_cache_append(cmd, " ", 1) ||
	    !adc_msg_cache_append(cmd, string, strlen(string)))
	{
		return -1;
	}
	adc_msg_terminate(cmd);
	return 0;
}


char* adc_msg_get_argument(struct adc_message* cmd, int offset)
{
	char* start;
	char* end;
	char* argument;
	int count = 0;
	int arg_offset = adc_msg_get_arg_offset(cmd);

	ADC_MSG_ASSERT(cmd);

	if (arg_offset < 1 || (size_t) arg_offset > cmd->length)
		return 0;

	adc_msg_unterminate(cmd);

	start = strchr(&cmd->cache[arg_offset - 1], ' ');
	while (start)
	{
		end = strchr(&start[1], ' ');
		if (count == offset)
		{
			if (end)
			{
				argument = hub_strndup(&start[1], (&end[0] - &start[1]));
			}
			else
			{
				argument = hub_strdup(&start[1]);
				if (argument && *argument && argument[strlen(argument)-1] == '\n')
					argument[strlen(argument)-1] = 0;
			}

			if (!argument)
			{
				adc_msg_terminate(cmd);
				return 0; /* OOM */
			}

			if (*argument)
			{
				adc_msg_terminate(cmd);
				return argument;
			}
			else
			{
				hub_free(argument);
			}
		}
		count++;
		start = end;
	}

	adc_msg_terminate(cmd);
	return 0;
}

size_t adc_msg_escape_length(const char* str)
{
	size_t add = 0;
	size_t n = 0;
	for (; str[n]; n++)
		if (str[n] == ' ' || str[n] == '\n' || str[n] == '\\') add++;
	return n + add;
}


size_t adc_msg_unescape_length(const char* str)
{
	size_t sub = 0;
	size_t n = 0;
	int escape = 0;
	for (; str[n]; n++)
	{
		if (escape)
		{
			escape = 0;
		}
		else
		{
			if (str[n] == '\\')
			{
				escape = 1;
				sub++;
			}
		}
	}
	return n - sub;
}


char* adc_msg_unescape(const char* string)
{
	size_t dstlen = adc_msg_unescape_length(string) + 1;
	char* new_string = hub_malloc(dstlen);
	if (!new_string)
		return NULL;
	char* ptr = (char*) new_string;
	char* str = (char*) string;
	int escaped = 0;

	while (*str)
	{
		if (escaped) {
			if (*str == 's')
				*ptr++ = ' ';
			else if (*str == '\\')
				*ptr++ = '\\';
			else if (*str == 'n')
				*ptr++ = '\n';
			else
				*ptr++ = *str;
			escaped = 0;
		} else {
			if (*str == '\\')
				escaped = 1;
			else
				*ptr++ = *str;
		}
		str++;
	}
	*ptr = 0;
	return new_string;
}

int adc_msg_unescape_to_target(const char* string, char* target, size_t target_size)
{
	size_t w = 0;
	char* ptr = (char*) target;
	char* str = (char*) string;
	int escaped = 0;

	if (target_size == 0)
		return 0;

	while (*str && w < (target_size-1))
	{
		if (escaped) {
			if (*str == 's')
				*ptr++ = ' ';
			else if (*str == '\\')
				*ptr++ = '\\';
			else if (*str == 'n')
				*ptr++ = '\n';
			else
				*ptr++ = *str;
			w++;
			escaped = 0;
		} else {
			if (*str == '\\')
				escaped = 1;
			else
			{
				*ptr++ = *str;
				w++;
			}
		}
		str++;
	}
	*ptr = 0;
	w++;
	return w;
}

char* adc_msg_escape(const char* string)
{
	char* str = hub_malloc(adc_msg_escape_length(string)+1);
	size_t n = 0;
	size_t i = 0;
	if (!str)
		return NULL; /* OOM */
	for (i = 0; i < strlen(string); i++)
	{
		switch (string[i]) {
			case '\\': /* fall through */
					str[n++] = '\\';
					str[n++] = '\\';
					break;
			case '\n':
					str[n++] = '\\';
					str[n++] = 'n';
					break;
			case ' ':
					str[n++] = '\\';
					str[n++] = 's';
					break;
			default:
					str[n++] = string[i];
					break;
		}
	}
	str[n] = '\0';
	return str;
}

