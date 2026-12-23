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

#ifndef HAVE_UHUB_COMMAND_H
#define HAVE_UHUB_COMMAND_H

#include <stddef.h>
#include <stdint.h>
#include <time.h>
#include "adc/adcconst.h"
#include "util/list.h"

struct hub_user;

/* Longest feature list of an F message ("+TCP4-NAT0..."); one with more is
   not a valid message. Real clients name one or two. */
#define ADC_FEATURE_CAST_MAX 16

struct adc_message
{
	fourcc_t cmd;
	sid_t source;
	sid_t target;
	char* cache;
	size_t length;
	size_t capacity;
	size_t priority;
	size_t references;
	struct linked_list*  feature_cast_include;
	struct linked_list*  feature_cast_exclude;
};

enum msg_status_level
{
	status_level_info  = 0, /* Success/informative status message */
	status_level_error = 1, /* Recoverable error */
	status_level_fatal = 2, /* Fatal error (disconnect) */
};

/**
 * Increase the reference counter for an ADC message struct.
 * NOTE: Always use the returned value, and not the passed value, as
 * it ensures we can actually copy the value if needed.
 */
extern struct adc_message* adc_msg_incref(struct adc_message* msg);

/**
 * Decrease the reference counter, and free the memory when appropriate.
 */
extern void adc_msg_free(struct adc_message* msg);

/**
 * Perform deep copy a command.
 * NOTE: 'references' will be zero for the copied command.
 * @return a copy of cmd or NULL if not able to allocate memory.
 */
extern struct adc_message* adc_msg_copy(const struct adc_message* cmd);

/**
 * This will parse 'string' and return it as a adc_message struct, or
 * NULL if not able to allocate memory or 'string' does not contain
 * a valid ADC command.
 *
 * The message is only considered valid if the user who sent it
 * is the rightful origin of the message.
 */
/**
 * Whether the message's context carries a source SID (B, D, E and F). Decide
 * on this rather than on msg->source, which is 0 both when there is no source
 * and for "AAAA", the hub's own reserved SID.
 */
extern int adc_msg_has_source(const struct adc_message* msg);

extern struct adc_message* adc_msg_parse_verify(struct hub_user* u, const char* string, size_t length);

/**
 * This will parse 'string' and return it as a adc_message struct, or
 * NULL if not able to allocate memory or 'string' does not contain
 * a valid ADC command.
 */
extern struct adc_message* adc_msg_parse(const char* string, size_t length);

/**
 * Parse a client-to-client ('C' context) command.
 *
 * Accepts ONLY the 'C' prefix; every hub context (B/D/E/F/H/I/U) is rejected.
 * Shares all the UTF-8, escape and length validation of adc_msg_parse().
 * The returned message always has source and target set to 0, since a
 * client connection has no SID space.
 *
 * NOTE: this is deliberately a separate entry point. adc_msg_parse() must
 * keep rejecting 'C', because adc_msg_parse_verify() cannot check a
 * client-to-client message against the sender's SID (there is none), so
 * letting 'C' through the hub-side parser would bypass the anti-spoofing
 * check rather than fail it.
 *
 * @return a new message, or NULL if the line is not a valid C context command.
 */
extern struct adc_message* adc_msg_parse_client(const char* line, size_t length);

/**
 * This will construct a adc_message based on 'string'.
 * Only to be used for server generated commands.
 */
extern struct adc_message* adc_msg_create(const char* string);

/**
 * Construct a message with the given 'fourcc' and allocate
 * 'size' bytes for later use.
 */
extern struct adc_message* adc_msg_construct(fourcc_t fourcc, size_t size);

/**
 * Construct a keepalive message: a single line terminator, no command.
 */
extern struct adc_message* adc_msg_construct_keepalive();

/**
 * Construct a message for the given 'fourcc' and add a source SID to it,
 * in addition pre-allocate 'size' bytes at the end of the message.
 */
extern struct adc_message* adc_msg_construct_source(fourcc_t fourcc, sid_t source, size_t size);
extern struct adc_message* adc_msg_construct_source_dest(fourcc_t fourcc, sid_t source, sid_t dest, size_t size);

/**
 * Remove a named argument from the command.
 *
 * @arg prefix a 2 character argument prefix
 * @return the number of named arguments removed.
 */
extern int adc_msg_remove_named_argument(struct adc_message* cmd, const char prefix[2]);

/**
 * Count the number of arguments matching the given 2 character prefix.
 *
 * @arg prefix a 2 character argument prefix
 * @return the number of matching arguments
 */
extern int adc_msg_has_named_argument(struct adc_message* cmd, const char prefix[2]);

/**
 * Returns a named arguments based on the 2 character prefix.
 * If multiple matching arguments exists, only the first one will be returned
 * by this function.
 *
 * NOTE: Returned memory must be free'd with hub_free().
 *
 * @arg prefix a 2 character argument prefix
 * @return the argument or NULL if OOM/not found.
 */
extern char* adc_msg_get_named_argument(struct adc_message* cmd, const char prefix[2]);

/**
 * @param cmd command to be checked
 * @return 1 if the command does not have any arguments (parameters), 0 otherwise, -1 if cmd is invalid.
 */
extern int adc_msg_is_empty(struct adc_message* cmd);

/**
 * Returns the argument on the offset position in the command.
 * If offset is invalid NULL is returned.
 *
 * NOTE: Returned memory must be free'd with hub_free().
 *
 * @return the argument or NULL if OOM/not found.
 */
extern char* adc_msg_get_argument(struct adc_message* cmd, int offset);

/**
 * Replace the positional argument at the given offset, in place -- the
 * argument keeps its position and every other argument keeps its own. Use this
 * where the position is what identifies the field (the protocol field of a
 * CTM, for instance), since adc_msg_replace_named_argument() moves the field it
 * rewrites to the end of the message.
 *
 * @arg offset zero-based argument index, as for adc_msg_get_argument().
 * @arg string must be escaped (see adc_msg_escape).
 * @return  0 if successful, or -1 if there is no such argument (or on OOM).
 */
extern int adc_msg_replace_argument(struct adc_message* cmd, int offset, const char* string);

/**
 * Replace a named argument in the command.
 * This will remove any matching arguments (multiple, or none),
 * then add 'string' as an argument using the given prefix.
 *
 * @arg prefix a 2 character argument prefix
 * @arg string must be escaped (see adc_msg_escape).
 * @return  0 if successful, or -1 if an error occurred.
 */
extern int adc_msg_replace_named_argument(struct adc_message* cmd, const char prefix[2], const char* string);

/**
 * Stamp a message with the time it is relayed, as the "TS" named argument
 * (seconds since the Unix epoch). Any TS already present is replaced, so a
 * timestamp supplied by a client is never passed on to the recipients.
 *
 * @arg timestamp seconds since the Unix epoch; negative values are clamped to 0.
 * @return  0 if successful, or -1 if an error occurred.
 */
extern int adc_msg_add_timestamp(struct adc_message* cmd, time_t timestamp);

/**
 * Remove every "TS" named argument from the command, so a message is relayed
 * without a timestamp (see the chat_timestamps hub option).
 *
 * @return the number of named arguments removed.
 */
extern int adc_msg_remove_timestamp(struct adc_message* cmd);

/**
 * Remove empty arguments (two spaces in a row, or one at the end). With unique
 * set, also remove every named argument that repeats an earlier one, so that all
 * who read the message see the same value -- except for the names listed in keep
 * ("NIID"), for a caller that wants to refuse those itself.
 *
 * Not for MSG, whose first argument is text.
 *
 * @return the number of arguments removed.
 */
extern int adc_msg_clean_arguments(struct adc_message* cmd, int unique, const char* keep);

/**
 * Remove the flags that mark a MSG as replayed from history (HIS0: "HI", "NI"
 * and "ID"). Only the hub says those, so they are taken out of any message a
 * client or a linked hub sends. The text itself is never touched, even where it
 * starts with the same letters.
 *
 * @return the number of named arguments removed.
 */
extern int adc_msg_remove_history_flags(struct adc_message* cmd);

/**
 * Append an argument
 *
 * @arg string must be escaped (see adc_msg_escape).
 * @return  0 if successful, or -1 if an error occurred (out of memory).
 */
extern int adc_msg_add_argument(struct adc_message* cmd, const char* string);

/**
 * Append a named argument
 *
 * @arg prefix a 2 character argument prefix
 * @arg string must be escaped (see adc_msg_escape).
 * @return  0 if successful, or -1 if an error occurred (out of memory).
 */
extern int adc_msg_add_named_argument(struct adc_message* cmd, const char prefix[2], const char* string);

/**
 * Append a string as a named argument.
 * The string will automatcally be escaped, if you do not wish to escape th string use adc_msg_add_named_argument() instead.
 *
 * @arg prefix a 2 character argument prefix
 * @arg string must NOT be escaped
 * @return  0 if successful, or -1 if an error occurred (out of memory).
 */
extern int adc_msg_add_named_argument_string(struct adc_message* cmd, const char prefix[2], const char* string);

/**
 * Append an integer as a named argument.
 */
extern int adc_msg_add_named_argument_int(struct adc_message* cmd, const char prefix[2], int integer);
extern int adc_msg_add_named_argument_uint64(struct adc_message* cmd, const char prefix[2], uint64_t num);

/**
 * Convert a ADC command escaped string to a regular string.
 * @return string or NULL if out of memory
 */
extern char* adc_msg_unescape(const char* string);

/**
 * Convert a ADC command escaped string to a regular string.
 * @return The number of bytes written to target. If the target is not large enough then
 * the -1 is returned, but the string is guaranteed to always be \0 terminated.
 */
extern int adc_msg_unescape_to_target(const char* string, char* target, size_t target_size);


/**
 * Convert a string to a ADC command escaped string.
 * @return adc command escaped string or NULL if out of memory.
 */
extern char* adc_msg_escape(const char* string);

/**
 * This will ensure a newline is at the end of the command.
 */
void adc_msg_terminate(struct adc_message* cmd);

/**
 * This will remove any newline from the end of the command
 */
void adc_msg_unterminate(struct adc_message* cmd);

/**
 * @return the offset for the first command argument in msg->cache.
 * or -1 if the command is not understood.
 * NOTE: 'C' commands (only produced by adc_msg_parse_client()) return 4,
 * as they carry neither a SID nor a CID. 'U' commands return -1: their
 * real offset is 4 + lengthOf(cid), which is not a constant, and the hub
 * never handles them.
 */
int adc_msg_get_arg_offset(struct adc_message* msg);

#endif /* HAVE_UHUB_COMMAND_H */
