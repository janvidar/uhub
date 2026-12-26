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

#include "uhub_limits.h"
#include <openssl/rand.h>
#include "util/log.h"
#include "util/memory.h"
#include "util/misc.h"
#include "util/tiger.h"
#include "adc/message.h"
#include "adc/sid.h"
#include "network/connection.h"
#include "network/dnsresolver.h"
#include "network/network.h"
#include "core/auth.h"
#include "core/bbs.h"
#include "core/commands.h"
#include "core/config.h"
#include "core/eventid.h"
#include "core/eventqueue.h"
#include "core/hbri.h"
#include "core/hub.h"
#include "core/hubevent.h"
#include "core/inf.h"
#include "core/ipcount.h"
#include "core/ioqueue.h"
#include "core/link.h"
#include "core/netevent.h"
#include "core/plugininvoke.h"
#include "core/pluginloader.h"
#include "core/regserver.h"
#include "core/route.h"
#include "core/usermanager.h"

struct hub_info* g_hub = 0;

/* The hub detects floods against the configured flood_ctl_* thresholds; the
 * action is delegated to plugins via the on_flood_detected event. A plugin may
 * return st_allow to let the offending message through, st_deny to drop it
 * quietly (the plugin handled it - e.g. disconnected or warned itself), or
 * st_default (also the no-plugin case) to get the hub's built-in response:
 * drop the message and send the configured msg_user_flood_* warning. */
#define CHECK_FLOOD(TYPE, WARN) \
	if (flood_control_check(&u->flood_ ## TYPE , hub->config->flood_ctl_  ## TYPE, hub->config->flood_ctl_interval, net_get_time()) && !user_is_unrestricted(u)) \
	{ \
		plugin_st flood_action = plugin_flood_detected(hub, u, flood_type_ ## TYPE); \
		if (flood_action != st_allow) \
		{ \
			if (flood_action == st_default && (WARN)) \
			{ \
				hub_send_flood_warning(hub, u, hub->config->msg_user_flood_ ## TYPE); \
			} \
			break; \
		} \
	}

/* Before a message reaches a plugin or anybody else, its sender must have logged
   in: until then even the credentials on the user are only what was claimed. */
#define CHECK_LOGGED_IN \
	if (!user_is_logged_in(u)) \
	{ \
		ret = -1; \
		break; \
	}

#define ROUTE_MSG \
	if (user_is_logged_in(u)) \
	{ \
		ret = route_message(hub, u, cmd); \
	} \
	else \
	{ \
		ret = -1; \
	} \
	break;

/* Whether limits do not apply to the user: only once the credentials are proven,
   not for whoever has merely named a bot's nick in an INF. */
static int user_is_unrestricted(struct hub_user* user)
{
	return user_is_logged_in(user) && auth_cred_is_unrestricted(user->credentials);
}

/* Whether a search names a hash. A "TR" that is none does not count, or it would
   be a way around the limit on search terms. */
static int hub_search_is_for_hash(struct adc_message* cmd)
{
	char* tth = adc_msg_get_named_argument(cmd, ADC_SCH_FLAG_TTH);
	size_t len = tth ? strlen(tth) : 0;
	size_t i;
	int ok = (len == MAX_CID_LEN);
	for (i = 0; ok && i < len; i++)
		ok = is_valid_base32_char(tth[i]);
	hub_free(tth);
	return ok;
}

/**
 * Returns 1 if a search request must be rejected because its longest substring
 * include term ("AN") is shorter than the configured limit_min_search.
 *
 * Substring searches on very short terms (such as a single letter) match a huge
 * number of files and generate a lot of traffic, so the hub can require search
 * terms to be a few characters long. Exact content (TTH) searches are cheap and
 * are never restricted, and searches without any include term (e.g. by size or
 * extension only) are left alone.
 */
static int hub_search_is_too_short(struct hub_info* hub, struct adc_message* cmd)
{
	int min = hub->config->limit_min_search;
	int offset = 0;
	char* arg;
	int has_include = 0;
	size_t longest = 0;

	if (min <= 0)
		return 0;

	/* Exact content (TTH) searches resolve to a single file; never reject them. */
	if (hub_search_is_for_hash(cmd))
		return 0;

	while ((arg = adc_msg_get_argument(cmd, offset++)) != NULL)
	{
		if (strncmp(arg, ADC_SCH_FLAG_INCLUDE, 2) == 0)
		{
			size_t len = strlen(arg) - 2;
			has_include = 1;
			if (len > longest)
				longest = len;
		}
		hub_free(arg);
	}

	return (has_include && longest < (size_t) min);
}

int hub_handle_message(struct hub_info* hub, struct hub_user* u, const char* line, size_t length)
{
	int ret = 0;
	struct adc_message* cmd = 0;

	LOG_PROTO("recv %s: %s", sid_to_string(u->id.sid), line);

	if (user_is_disconnecting(u))
		return -1;

	cmd = adc_msg_parse_verify(u, line, length);
	if (cmd)
	{
		switch (cmd->cmd)
		{
			case ADC_CMD_HTCP:
				/* HBRI secondary-protocol validation reply. This arrives on a
				   fresh connection as its very first command (no HSUP), so it
				   is handled before the normal handshake. The validation
				   connection is always closed afterwards. Flood-checked like
				   the other pre-login commands: the peer is unauthenticated
				   here and each reply costs a token verification. */
				CHECK_FLOOD(extras, 0);
				/* Only as a connection's first command: once it has sent SUP
				   it is a login, not a validation connection, and the reply
				   would close it. */
				if (u->state != state_protocol)
					break;
				ret = hbri_handle_validation(hub, u, cmd);
				break;

			case ADC_CMD_HSUP:
				CHECK_FLOOD(extras, 0);
				ret = hub_handle_support(hub, u, cmd);
				break;

			case ADC_CMD_HPAS:
				CHECK_FLOOD(extras, 0);
				ret = hub_handle_password(hub, u, cmd);
				break;

			case ADC_CMD_BINF:
				CHECK_FLOOD(update, 1);
				ret = hub_handle_info(hub, u, cmd);
				break;

			case ADC_CMD_DINF:
			case ADC_CMD_EINF:
			case ADC_CMD_FINF:
			case ADC_CMD_BQUI:
			case ADC_CMD_DQUI:
			case ADC_CMD_EQUI:
			case ADC_CMD_FQUI:
				/* these must never be allowed for security reasons, so we ignore them. */
				CHECK_FLOOD(extras, 1);
				break;

			case ADC_CMD_EMSG:
			case ADC_CMD_DMSG:
			case ADC_CMD_BMSG:
			case ADC_CMD_FMSG:
				CHECK_FLOOD(chat, 1);
				ret = hub_handle_chat_message(hub, u, cmd);
				break;

			case ADC_CMD_HBBL:
				/* BBS0. A subscription is a standing instruction to send data,
				   obtained with one short command, so the rate at which a
				   session may issue these is bounded like the other extras. */
				CHECK_FLOOD(extras, 1);
				if (!user_is_logged_in(u))
				{
					ret = -1;
					break;
				}
				bbs_handle_subscribe(hub, u, cmd);
				break;

			case ADC_CMD_HBBP:
				CHECK_FLOOD(extras, 1);
				if (!user_is_logged_in(u))
				{
					ret = -1;
					break;
				}
				bbs_handle_post(hub, u, cmd);
				break;

			case ADC_CMD_BSCH:
			case ADC_CMD_DSCH:
			case ADC_CMD_ESCH:
			case ADC_CMD_FSCH:
				CHECK_LOGGED_IN;
				cmd->priority = -1;
				CHECK_FLOOD(search, 1);
				/* An empty argument ends the list for some who read it, and
				   not for others: what follows it would go unchecked. */
				adc_msg_clean_arguments(cmd, 0, "");
				if (plugin_handle_search(hub, u, cmd->cache) == st_deny)
					break;
				if (hub_search_is_too_short(hub, cmd) && !auth_cred_is_unrestricted(u->credentials))
				{
					hub_send_status(hub, u, status_msg_search_too_short, status_level_error);
					break;
				}
				hub->metrics.searches++;
				ROUTE_MSG;

			case ADC_CMD_FRES: // spam
			case ADC_CMD_BRES: // spam
			case ADC_CMD_ERES: // pointless.
				CHECK_FLOOD(extras, 1);
				break;

			case ADC_CMD_DRES:
				CHECK_LOGGED_IN;
				cmd->priority = -1;
				/* A client answers searches on its own, so a user with a large
				   share sends many: what goes over the limit is dropped without
				   a word, and is not held against the user (mod_flood). */
				{
					time_t window = u->flood_results.time;
					if (flood_control_check(&u->flood_results, hub->config->flood_ctl_results, hub->config->flood_ctl_interval, net_get_time())
						&& !user_is_unrestricted(u))
					{
						/* The window ends when it would have: sending on does
						   not extend it, as it does for the other limits. */
						u->flood_results.time = window;
						break;
					}
				}
				if (plugin_handle_search_result(hub, u, uman_get_user_by_sid(hub->users, cmd->target), cmd->cache) == st_deny)
					break;
				hub->metrics.search_results++;
				ROUTE_MSG;

			case ADC_CMD_DPSR:
			case ADC_CMD_FPSR:
				/* PFSR (partial file sharing): PSR lists the chunks a user has
				   verified for a hash. An active requester is answered directly
				   over UDP; a passive one is answered through the hub. This is
				   search traffic generated by the client automatically, so it
				   is accounted against the search flood counter and dropped
				   silently rather than warned about. */
				CHECK_LOGGED_IN;
				cmd->priority = -1;
				CHECK_FLOOD(search, 0);
				hub->metrics.partial_results++;
				ROUTE_MSG;

			case ADC_CMD_BPSR: // spam
			case ADC_CMD_EPSR: // spam
				/* PSR is only defined for the F and U contexts, so a broadcast
				   or echo variant is never legitimate. */
				CHECK_FLOOD(extras, 1);
				break;

			case ADC_CMD_DRCM:
			case ADC_CMD_ERCM:
				if (!user_is_logged_in(u))
				{
					ret = -1;
					break;
				}
				cmd->priority = -1;
				CHECK_FLOOD(connect, 1);
				if (plugin_handle_revconnect(hub, u, uman_get_user_by_sid(hub->users, cmd->target)) == st_deny)
					break;
				hub->metrics.rev_connect_requests++;
				ROUTE_MSG;

			case ADC_CMD_DCTM:
			case ADC_CMD_ECTM:
				if (!user_is_logged_in(u))
				{
					ret = -1;
					break;
				}
				cmd->priority = -1;
				CHECK_FLOOD(connect, 1);
				if (plugin_handle_connect(hub, u, uman_get_user_by_sid(hub->users, cmd->target)) == st_deny)
					break;
				hub->metrics.connect_requests++;
				ROUTE_MSG;

			case ADC_CMD_DNAT:
			case ADC_CMD_ENAT:
			case ADC_CMD_DRNT:
			case ADC_CMD_ERNT:
				/* NATT (NAT traversal): relayed verbatim between the two peers,
				   like DCTM/DRCM. The hub only passes these through; the hole-
				   punching is entirely client-driven. Like a CTM, each asks the
				   recipient to connect to a port the sender names, so plugins
				   get the same say. */
				if (!user_is_logged_in(u))
				{
					ret = -1;
					break;
				}
				cmd->priority = -1;
				CHECK_FLOOD(connect, 1);
				if (plugin_handle_connect(hub, u, uman_get_user_by_sid(hub->users, cmd->target)) == st_deny)
					break;
				ROUTE_MSG;

			case ADC_CMD_BCTM:
			case ADC_CMD_FCTM:
			case ADC_CMD_BRCM:
			case ADC_CMD_FRCM:
			case ADC_CMD_BNAT:
			case ADC_CMD_FNAT:
			case ADC_CMD_BRNT:
			case ADC_CMD_FRNT:
				/* Connection setup is between two users. */
				CHECK_FLOOD(extras, 1);
				break;

			case ADC_CMD_BCMD:
			case ADC_CMD_DCMD:
			case ADC_CMD_ECMD:
			case ADC_CMD_FCMD:
			case ADC_CMD_HCMD:
				CHECK_FLOOD(extras, 1);
				break;

			default:
				/* Extensions the hub does not know are relayed, but not what
				   only a hub may say. */
				CHECK_FLOOD(extras, 1);
				if (!route_user_may_send(cmd))
					break;
				ROUTE_MSG;
		}
		adc_msg_free(cmd);
	}
	else
	{
		if (!user_is_logged_in(u))
		{
			ret = -1;
		}
	}

	return ret;
}


int hub_handle_support(struct hub_info* hub, struct hub_user* u, struct adc_message* cmd)
{
	int ret = 0;
	int index = 0;
	int ok = 1;
	char* arg = adc_msg_get_argument(cmd, index);

	if (hub->status == hub_status_disabled && u->state == state_protocol)
	{
		on_login_failure(hub, u, status_msg_hub_disabled);
		hub_free(arg);
		return -1;
	}

	while (arg)
	{
		if (strlen(arg) == 6)
		{
			fourcc_t fourcc = FOURCC(arg[2], arg[3], arg[4], arg[5]);
			if (strncmp(arg, ADC_SUP_FLAG_ADD, 2) == 0)
			{
				user_support_add(u, fourcc);
			}
			else if (strncmp(arg, ADC_SUP_FLAG_REMOVE, 2) == 0)
			{
				user_support_remove(u, fourcc);
			}
			else
			{
				ok = 0;
			}
		}
		else
		{
			ok = 0;
		}

		index++;
		hub_free(arg);
		arg = adc_msg_get_argument(cmd, index);
	}

	if (u->state == state_protocol)
	{
		if (index == 0) ok = 0; /* Need to support *SOMETHING*, at least BASE */
		if (!ok)
		{
			/* disconnect user. Do not send crap during initial handshake! */
			hub_disconnect_user(hub, u, quit_logon_error);
			return -1;
		}

		if (user_flag_get(u, feature_base))
		{
			/* User supports ADC/1.0 and a hash we know */
			if (user_flag_get(u, feature_tiger))
			{
				hub_send_handshake(hub, u);
				if (u->connection)
					net_con_set_timeout(u->connection, TIMEOUT_HANDSHAKE);
			}
			else
			{
				// no common hash algorithm.
				hub_send_status(hub, u, status_msg_proto_no_common_hash, status_level_fatal);
				hub_disconnect_user(hub, u, quit_protocol_error);
			}
		}
		else if (user_flag_get(u, feature_bas0))
		{
			if (hub->config->obsolete_clients)
			{
				hub_send_handshake(hub, u);
				if (u->connection)
					net_con_set_timeout(u->connection, TIMEOUT_HANDSHAKE);
			}
			else
			{
				/* disconnect user for using an obsolete client. */
				char* tmp = adc_msg_escape(hub->config->msg_proto_obsolete_adc0);
				struct adc_message* message = adc_msg_construct(ADC_CMD_IMSG, 6 + (tmp ? strlen(tmp) : 0));
				if (message)
				{
					adc_msg_add_argument(message, tmp);
					route_to_user(hub, u, message);
					adc_msg_free(message);
				}
				hub_free(tmp);
				hub_disconnect_user(hub, u, quit_protocol_error);
			}
		}
		else
		{
			/* Not speaking a compatible protocol - just disconnect. */
			hub_disconnect_user(hub, u, quit_logon_error);
		}
	}

	return ret;
}

static int check_duplicate_logins_ok(struct hub_info* hub, struct hub_user* user);

int hub_handle_password(struct hub_info* hub, struct hub_user* u, struct adc_message* cmd)
{
	char* password = adc_msg_get_argument(cmd, 0);
	int ret = 0;

	if (u->state == state_verify)
	{
		if (hub->config->auth_proxy)
		{
			/* One answer per challenge: while the master has yet to reply, a
			   repeated HPAS is ignored rather than forwarded. Only the first
			   reply would count, and each one costs the master a check. */
			if (link_auth_pending_has(u))
			{
				hub_free(password);
				return 0;
			}

			/* Slave: forward the challenge-response to the master to verify
			   (the master holds the password). The login completes in
			   hub_auth_proxy_verified() when the master replies (LVRS). */
			if (password && link_auth_proxy_verify(hub, u, acl_password_generate_challenge(hub, u), password))
			{
				hub_free(password);
				return 0; /* paused until LVRS */
			}
			/* No master link reachable -- cannot verify. */
			on_login_failure(hub, u, status_msg_auth_invalid_password);
			hub_free(password);
			return -1;
		}

		if (acl_password_verify(hub, u, password))
		{
			/* Another login may have claimed this CID/nick while we were
			   waiting for the password response. */
			int status = check_duplicate_logins_ok(hub, u);
			if (!status)
			{
				on_login_success(hub, u);
			}
			else
			{
				on_login_failure(hub, u, (enum status_message) status);
				ret = -1;
			}
		}
		else
		{
			on_login_failure(hub, u, status_msg_auth_invalid_password);
			ret = -1;
		}
	}

	hub_free(password);
	return ret;
}

/*
 * Master-slave auth (slave side): the master verified (or rejected) a proxied
 * login (LVRS). Complete the login that paused in hub_handle_password().
 */
void hub_auth_proxy_verified(struct hub_info* hub, struct hub_user* user, int ok)
{
	if (user->state != state_verify)
		return; /* stale (user disconnected or already resolved) */

	if (ok)
	{
		int status = check_duplicate_logins_ok(hub, user);
		if (!status)
			on_login_success(hub, user);
		else
			on_login_failure(hub, user, (enum status_message) status);
	}
	else
	{
		on_login_failure(hub, user, status_msg_auth_invalid_password);
	}
}


int hub_chat_message_is_command(struct hub_info* hub, struct hub_user* u, struct adc_message* cmd, const char* message)
{
	if (message[0] != '!' && message[0] != '+')
		return 0;

	/* RTF0: in a rich text message, a leading "![" starts an inline image
	 * embed -- ![description](url) -- and not a hub command. */
	if (hub->config->chat_rich_text && message[0] == '!' && message[1] == '[' && user_flag_get(u, feature_rtf0))
	{
		char* rich_text = adc_msg_get_named_argument(cmd, ADC_MSG_FLAG_RICH_TEXT);
		int is_rich_text = (rich_text && strcmp(rich_text, "1") == 0);
		hub_free(rich_text);
		if (is_rich_text)
			return 0;
	}

	return 1;
}

/* Whether a flag of a chat message is set, i.e. "1". */
static int chat_flag_is_set(struct adc_message* cmd, const char prefix[2])
{
	char* value = adc_msg_get_named_argument(cmd, prefix);
	int set = value && !strcmp(value, "1");
	hub_free(value);
	return set;
}

void hub_log_chat_line(struct hub_info* hub, struct hub_user* u, struct adc_message* cmd, const char* message, time_t when, int flags)
{
	/* What the line was, for whatever keeps it: a /me, and rich text as far as
	   anyone on this hub is shown it as such. */
	if (chat_flag_is_set(cmd, ADC_MSG_FLAG_ACTION))
		flags |= PLUGIN_CHAT_ACTION;
	if (hub->config->chat_rich_text && chat_flag_is_set(cmd, ADC_MSG_FLAG_RICH_TEXT))
		flags |= PLUGIN_CHAT_RICH_TEXT;

	hub->chat_line_time = when;
	plugin_log_chat_message(hub, u, message, flags);
	hub->chat_line_time = 0;
}

int hub_handle_chat_message(struct hub_info* hub, struct hub_user* u, struct adc_message* cmd)
{
	char* message = adc_msg_get_argument(cmd, 0);
	char* message_decoded = NULL;
	int ret = 0;
	int relay = 1;
	int broadcast;
	int private_msg;
	int command;
	int offset;

	if (!message)
		return 0;

	message_decoded = adc_msg_unescape(message);
	if (!message_decoded)
	{
		hub_free(message);
		return 0;
	}

	if (!user_is_logged_in(u))
	{
		hub_free(message_decoded);
		hub_free(message);
		return 0;
	}

	/* Feature-cast chat is main chat shown to some of the users: the same
	   commands, mute, plugin policy and logging apply. */
	broadcast = (cmd->cache[0] == 'B' || cmd->cache[0] == 'F');
	private_msg = (cmd->cache[0] == 'D' || cmd->cache[0] == 'E');
	command = hub_chat_message_is_command(hub, u, cmd, message);

	if (broadcast && command)
	{
		/*
		 * A message such as "++message" is handled as "+message", by removing the first character.
		 * The first character is removed by memmoving the string one byte to the left.
		 */
		if (message[1] == message[0])
		{
			relay = 1;
			offset = adc_msg_get_arg_offset(cmd);
			memmove(cmd->cache+offset+1, cmd->cache+offset+2, cmd->length - offset - 1);
			cmd->length--;
		}
		else
		{
			relay = command_invoke(hub->commands, u, message_decoded);
		}
	}

	/* Mute is hub state, set by the !mute command, so it stays here. Chat
	   privilege policy is the mod_chat_is_privileged plugin's job and reaches
	   us through the on_chat_msg / on_private_msg hooks below. */
	if (relay && broadcast && user_flag_get(u, flag_muted))
		relay = 0;

	if (relay)
	{
		plugin_st status = st_default;
		if (broadcast)
		{
			status = plugin_handle_chat_message(hub, u, message_decoded, 0);
		}
		else if (private_msg)
		{
			struct hub_user* target = uman_get_user_by_sid(hub->users, cmd->target);
			if (target)
				status = plugin_handle_private_message(hub, u, target, message_decoded, 0);
			else
				relay = 0;
		}

		if (status == st_deny)
			relay = 0;
	}

	/* A plugin hook, or the command the message carried, may have disconnected
	   the sender -- a kick for what it just said -- and still let the message
	   through. It is not relayed then. */
	if (relay && user_is_disconnecting(u))
		relay = 0;

	if (relay)
	{
		/* adc_msg_remove_named_argument(cmd, "PM"); */

		/* Stamp the message with the hub's clock before it is relayed, so every
		   recipient -- and every linked hub -- sees the same time. A TS sent by
		   the client is discarded either way: the timestamp is the hub's view of
		   when the message was relayed, not a value the sender gets to choose. */
		if (hub->config->chat_timestamps)
			adc_msg_add_timestamp(cmd, net_get_time());
		else
			adc_msg_remove_timestamp(cmd);

		/* Nor does the sender get to pass a line off as replayed history, said
		   by someone else. */
		adc_msg_remove_history_flags(cmd);

		if (broadcast)
		{
			hub_log_chat_line(hub, u, cmd, message_decoded, net_get_time(), 0);
			hub->metrics.chat_messages++;
		}
		else if (private_msg)
		{
			hub->metrics.private_messages++;
		}
		ret = route_message(hub, u, cmd);
	}
	hub_free(message);
	hub_free(message_decoded);
	return ret;
}

int hub_history_is_available(struct hub_info* hub)
{
	/* HIS0 asks for every line of main chat to carry the hub's TS, which is what
	   a returning client names back in HT; and something has to keep the lines
	   and replay them, which a mod_chat_history from before plugin API 10 loads
	   without being able to do. */
	return hub->config->chat_timestamps && plugin_is_loaded_api(hub, "mod_chat_history", 10);
}

void hub_send_support(struct hub_info* hub, struct hub_user* u)
{
	struct adc_message* support;

	if (!user_is_connecting(u) && !user_is_logged_in(u))
		return;

	/* HIS0 changes what the hub sends at login -- no welcome text already seen,
	   history a line at a time -- so it is announced only to a client that
	   offered it, and the shared ISUP everyone else gets stays as it was. What a
	   client offered and was not answered with is not agreed. */
	if (!user_flag_get(u, feature_his0))
	{
		route_to_user(hub, u, hub->command_support);
		return;
	}

	if (!hub_history_is_available(hub))
	{
		user_flag_unset(u, feature_his0);
		route_to_user(hub, u, hub->command_support);
		return;
	}

	support = adc_msg_copy(hub->command_support);
	if (!support || adc_msg_add_argument(support, ADC_SUP_FLAG_ADD ADC_EXT_HIS0) < 0)
	{
		adc_msg_free(support);
		user_flag_unset(u, feature_his0);
		route_to_user(hub, u, hub->command_support);
		return;
	}
	route_to_user(hub, u, support);
	adc_msg_free(support);
}


void hub_send_sid(struct hub_info* hub, struct hub_user* u)
{
	sid_t sid;
	struct adc_message* command;
	if (user_is_connecting(u))
	{
		command = adc_msg_construct(ADC_CMD_ISID, 10);
		if (!command)
			return; /* OOM */
		sid = uman_get_free_sid(hub->users, u);
		if (!sid)
		{
			/* No SID to give: the local window is full, or this node has yet
			   to lease one. SID 0 (AAAA) is the hub's own, and a user holding
			   it would share it with every other such user and slip past the
			   source-SID check, so refuse the login instead. */
			adc_msg_free(command);
			LOG_WARN("No free SID for a new user; refusing the login");
			on_login_failure(hub, u, status_msg_hub_full);
			return;
		}
		adc_msg_add_argument(command, (const char*) sid_to_string(sid));
		route_to_user(hub, u, command);
		adc_msg_free(command);
	}
}


void hub_send_ping(struct hub_info* hub, struct hub_user* user)
{
	/* This will just send a newline, despite appearing to do more below. */
	struct adc_message* ping = adc_msg_construct(0, 0);
	if (!ping)
		return; /* OOM */
	ping->cache[0]     = '\n';
	ping->cache[1]     = 0;
	ping->length       = 1;
	ping->priority     = 1;
	route_to_user(hub, user, ping);
	adc_msg_free(ping);
}


void hub_send_hubinfo(struct hub_info* hub, struct hub_user* u)
{
	struct adc_message* info = adc_msg_copy(hub->command_info);
	int value = 0;
	uint64_t size = 0;

	if (!info)
		return; /* OOM */

	if (user_flag_get(u, feature_ping))
	{
		adc_msg_add_named_argument(info, "UC", uhub_itoa(hub_get_user_count(hub)));
		adc_msg_add_named_argument(info, "MC", uhub_itoa(hub_get_max_user_count(hub)));
		adc_msg_add_named_argument(info, "SS", uhub_ulltoa(hub_get_shared_size(hub)));
		adc_msg_add_named_argument(info, "SF", uhub_ulltoa(hub_get_shared_files(hub)));

		/* Maximum/minimum share size */
		size = hub_get_max_share(hub);
		if (size) adc_msg_add_named_argument(info, "XS", uhub_ulltoa(size));
		size = hub_get_min_share(hub);
		if (size) adc_msg_add_named_argument(info, "MS", uhub_ulltoa(size));

		/* Maximum/minimum upload slots allowed per user */
		value = hub_get_max_slots(hub);
		if (value) adc_msg_add_named_argument(info, "XL", uhub_itoa(value));
		value = hub_get_min_slots(hub);
		if (value) adc_msg_add_named_argument(info, "ML", uhub_itoa(value));

		/* guest users must be on min/max hubs */
		value = hub_get_max_hubs_user(hub);
		if (value) adc_msg_add_named_argument(info, "XU", uhub_itoa(value));
		value = hub_get_min_hubs_user(hub);
		if (value) adc_msg_add_named_argument(info, "MU", uhub_itoa(value));

		/* registered users must be on min/max hubs */
		value = hub_get_max_hubs_reg(hub);
		if (value) adc_msg_add_named_argument(info, "XR", uhub_itoa(value));
		value = hub_get_min_hubs_reg(hub);
		if (value) adc_msg_add_named_argument(info, "MR", uhub_itoa(value));

		/* operators must be on min/max hubs */
		value = hub_get_max_hubs_op(hub);
		if (value) adc_msg_add_named_argument(info, "XO", uhub_itoa(value));
		value = hub_get_min_hubs_op(hub);
		if (value) adc_msg_add_named_argument(info, "MO", uhub_itoa(value));

		/* uptime in seconds */
		adc_msg_add_named_argument(info, "UP", uhub_itoa((int) difftime(time(0), hub->tm_started)));

		/* Optional descriptive fields (escaped; omitted when not configured) */
		{
			/* Normalize the advertised hub address to a complete adc:// or
			 * adcs:// URL with a port (same form as the registration announce),
			 * filling in a missing scheme/port from tls_enable/server_port. */
			char hh[256 + 80];
			if (regserver_hub_url(hub->config->hub_address, hub->config->tls_enable,
					hub->config->server_port, hub->tls_keyprint, hh, sizeof(hh)))
				adc_msg_add_named_argument_string(info, "HH", hh);
		}
		if (*hub->config->hub_website)
			adc_msg_add_named_argument_string(info, "WS", hub->config->hub_website);
		if (*hub->config->hub_network)
			adc_msg_add_named_argument_string(info, "NE", hub->config->hub_network);
		if (*hub->config->hub_owner)
			adc_msg_add_named_argument_string(info, "OW", hub->config->hub_owner);
	}

	if (user_is_connecting(u) || user_is_logged_in(u))
	{
		route_to_user(hub, u, info);
	}
	adc_msg_free(info);

	/* Only send banner when connecting */
	if (hub->config->show_banner && user_is_connecting(u))
	{
		route_to_user(hub, u, hub->command_banner);
	}
}

void hub_send_handshake(struct hub_info* hub, struct hub_user* u)
{
	user_flag_set(u, flag_pipeline);
	hub_send_support(hub, u);
	hub_send_sid(hub, u);
	if (user_is_disconnecting(u))
		return;
	hub_send_hubinfo(hub, u);
	route_flush_pipeline(hub, u);

	if (!user_is_disconnecting(u))
	{
		user_set_state(u, state_identify);
	}
}

void hub_send_password_challenge(struct hub_info* hub, struct hub_user* u)
{
	struct adc_message* igpa;
	igpa = adc_msg_construct(ADC_CMD_IGPA, 41);
	if (!igpa)
		return; /* OOM */
	adc_msg_add_argument(igpa, acl_password_generate_challenge(hub, u));
	user_set_state(u, state_verify);
	route_to_user(hub, u, igpa);
	adc_msg_free(igpa);
}

/* Format an ADC status code as "<severity><2-digit error>" into a 4-byte
 * buffer, e.g. (status_level_error, ADC_STATUS_HUB_GENERIC) -> "110". */
static void set_status_code(enum msg_status_level level, int code, char buffer[4])
{
	buffer[0] = ('0' + (int) level);
	buffer[1] = ('0' + (code / 10));
	buffer[2] = ('0' + (code % 10));
	buffer[3] = 0;
}

void hub_send_flood_warning(struct hub_info* hub, struct hub_user* u, const char* message)
{
	struct adc_message* msg;
	char* tmp;
	char code[4];

	if (user_flag_get(u, flag_flood))
		return;

	msg = adc_msg_construct(ADC_CMD_ISTA, 128);
	if (msg)
	{
		tmp = adc_msg_escape(message);
		set_status_code(status_level_error, ADC_STATUS_HUB_GENERIC, code);
		adc_msg_add_argument(msg, code);
		adc_msg_add_argument(msg, tmp);
		hub_free(tmp);

		route_to_user(hub, u, msg);
		user_flag_set(u, flag_flood);
		adc_msg_free(msg);
	}
}

static int check_duplicate_logins_ok(struct hub_info* hub, struct hub_user* user)
{
	struct hub_user* lookup1;
	struct hub_user* lookup2;

	lookup1 = uman_get_user_by_nick(hub->users, user->id.nick);
	if (lookup1)
		return status_msg_inf_error_nick_taken;

	lookup2 = uman_get_user_by_cid(hub->users, user->id.cid);
	if (lookup2)
		return status_msg_inf_error_cid_taken;

	return 0;
}

static void hub_event_dispatcher(void* callback_data, struct event_data* message)
{
	int status;
	struct hub_info* hub = (struct hub_info*) callback_data;
	struct hub_user* user = (struct hub_user*) message->ptr;
	uhub_assert(hub != NULL);

	switch (message->id)
	{
		case UHUB_EVENT_USER_JOIN:
		{
			if (user_is_disconnecting(user))
				break;

			if (message->flags)
			{
				hub_send_password_challenge(hub, user);
			}
			else
			{
				/* Race condition, we could have two messages for two logins queued up.
				   So make sure we don't let the second client in. */
				status = check_duplicate_logins_ok(hub, user);
				if (!status)
				{
					on_login_success(hub, user);
				}
				else
				{
					on_login_failure(hub, user, (enum status_message) status);
				}
			}
			break;
		}

		case UHUB_EVENT_USER_QUIT:
		{
			uman_remove(hub->users, user);
			uman_send_quit_message(hub, hub->users, user);
			/* Propagate the local user's departure to linked hubs. */
			link_broadcast_local_quit(hub, user);
			on_logout_user(hub, user);
			hub_schedule_destroy_user(hub, user);
			break;
		}

		case UHUB_EVENT_USER_DESTROY:
		{
			route_clear_dirty(hub, user);
			user_destroy(user);
			break;
		}

		case UHUB_EVENT_HUB_SHUTDOWN:
		{
			struct hub_user* u = (struct hub_user*) list_get_first(hub->users->list);
			while (u)
			{
				uman_remove(hub->users, u);
				user_destroy(u);
				u = (struct hub_user*) list_get_first(hub->users->list);
			}
			break;
		}


		default:
			/* No handler for this event type; nothing to do. */
			break;
	}
}


static void hub_update_stats(struct hub_info* hub)
{
	const int factor = TIMEOUT_STATS;
	struct net_statistics* total;
	struct net_statistics* intermediate;
	net_stats_get(&intermediate, &total);

	hub->stats.net_tx = (intermediate->tx / factor);
	hub->stats.net_rx = (intermediate->rx / factor);
	hub->stats.net_tx_peak = MAX(hub->stats.net_tx, hub->stats.net_tx_peak);
	hub->stats.net_rx_peak = MAX(hub->stats.net_rx, hub->stats.net_rx_peak);
	hub->stats.net_tx_total = total->tx;
	hub->stats.net_rx_total = total->rx;

	net_stats_reset();
}

static void hub_timer_statistics(struct timeout_evt* t)
{
	struct hub_info* hub = (struct hub_info*) t->ptr;
	hub_update_stats(hub);
	timeout_queue_reschedule(net_backend_get_timeout_queue(), hub->stats.timeout, TIMEOUT_STATS);
}

static size_t hub_keepalive_tick(struct hub_info* hub)
{
	int interval = hub->config->keepalive_interval;
	if (interval > 0 && interval < TIMEOUT_KEEPALIVE)
		return (size_t) interval;
	return TIMEOUT_KEEPALIVE;
}

static void hub_timer_keepalive(struct timeout_evt* t)
{
	struct hub_info* hub = (struct hub_info*) t->ptr;
	int interval = hub->config->keepalive_interval;

	if (interval > 0)
	{
		struct adc_message* msg = NULL;
		struct hub_user* user;
		struct node* it;
		time_t now = net_get_time();

		LIST_FOREACH_SAFE(struct hub_user*, user, hub->users->list, it,
		{
			if (!user_keepalive_due(user, now, interval))
				continue;

			if (!msg)
			{
				msg = adc_msg_construct_keepalive();
				if (!msg)
					break;
			}

			route_to_user(hub, user, msg);
			hub->metrics.keepalives++;
		});

		adc_msg_free(msg);
	}

	timeout_queue_reschedule(net_backend_get_timeout_queue(), hub->keepalive, hub_keepalive_tick(hub));
}

static struct net_connection* start_listening_socket(const char* bind_addr, uint16_t port, int backlog, int reuseport, struct hub_info* hub)
{
	struct net_connection* server;
	struct sockaddr_storage addr;
	socklen_t sockaddr_size;
	int sd, ret;

	if (ip_convert_address(bind_addr, port, (struct sockaddr*) &addr, &sockaddr_size) == -1)
	{
		return 0;
	}

	sd = net_socket_create(addr.ss_family, SOCK_STREAM, IPPROTO_TCP);
	if (sd == -1)
	{
		return 0;
	}

	if ((net_set_reuseaddress(sd, 1) == -1) || (net_set_nonblocking(sd, 1) == -1))
	{
		net_close(sd);
		return 0;
	}

	/* When several worker processes share the client-facing port, set
	   SO_REUSEPORT so the kernel load-balances connections across them. */
	if (reuseport && net_set_reuseport(sd, 1) == -1)
	{
		LOG_ERROR("start_listening_socket(): server_reuseport is set but SO_REUSEPORT is unavailable");
		net_close(sd);
		return 0;
	}

	ret = net_bind(sd, (struct sockaddr*) &addr, sockaddr_size);
	if (ret == -1)
	{
		LOG_ERROR("hub_start_service(): Unable to bind to TCP local address. errno=%d, str=%s", net_error(), net_error_string(net_error()));
		net_close(sd);
		return 0;
	}

	ret = net_listen(sd, backlog);
	if (ret == -1)
	{
		LOG_ERROR("hub_start_service(): Unable to listen to socket");
		net_close(sd);
		return 0;
	}

	server = net_con_create();
	net_con_initialize(server, sd, net_on_accept, hub, NET_EVENT_READ);

	return server;
}

struct server_alt_port_data
{
	struct hub_info* hub;
	struct hub_config* config;
};

static int server_alt_port_start_one(char* line, int count, void* ptr)
{
	(void) count;
	struct server_alt_port_data* data = (struct server_alt_port_data*) ptr;

	int port = uhub_atoi(line);
	struct net_connection* con = start_listening_socket(data->config->server_bind_addr, port, data->config->server_listen_backlog, data->config->server_reuseport, data->hub);
	if (con)
	{
		list_append(data->hub->server_alt_ports, con);
		LOG_INFO("Listening on alternate port %d...", port);
		return 0;
	}
	return -1;
}

static void server_alt_port_start(struct hub_info* hub, struct hub_config* config)
{
	struct server_alt_port_data data;

	if (!config->server_alt_ports || !*config->server_alt_ports)
		return;

	hub->server_alt_ports = (struct linked_list*) list_create();

	data.hub = hub;
	data.config = config;

	string_split(config->server_alt_ports, ",", &data, server_alt_port_start_one);
}

static void server_alt_port_clear(void* ptr)
{
	struct net_connection* con = (struct net_connection*) ptr;
	if (con)
	{
		net_con_close(con);
		hub_free(con);
	}
}

static void server_alt_port_stop(struct hub_info* hub)
{
	if (hub->server_alt_ports)
	{
		list_clear(hub->server_alt_ports, &server_alt_port_clear);
		list_destroy(hub->server_alt_ports);
	}
}

/*
 * The certificate and key a hub uses when it has not been given any.
 *
 * They live in the state directory rather than next to the configuration:
 * a generated private key is state the hub creates, not something an operator
 * edits, and packaging marks the configuration directory as files it must not
 * overwrite on upgrade.
 */
#define UHUB_DEFAULT_TLS_CERT UHUB_STATE_DIR "/server.crt"
#define UHUB_DEFAULT_TLS_KEY  UHUB_STATE_DIR "/server.key"

/* The second pair, with tls_ml_dsa. Always the hub's own. */
#define UHUB_ML_DSA_TLS_CERT UHUB_STATE_DIR "/server-mldsa.crt"
#define UHUB_ML_DSA_TLS_KEY  UHUB_STATE_DIR "/server-mldsa.key"

/*
 * Resolves which certificate and key to use, creating a self-signed pair when
 * the hub has not been given one.
 *
 * Generation happens only for the managed pair, and only when the key is
 * absent. A configured tls_private_key that does not exist is an error, not a
 * cue to generate: silently replacing a certificate an operator meant to use
 * would change the hub's advertised identity, which for ADC -- where clients
 * pin the key fingerprint -- is the one thing that must not happen by accident.
 *
 * Returns 1 when a pair is ready to load, 0 when the hub must not start, and
 * -1 when TLS was on by default but optional (tls_require off) and could not
 * be set up -- the caller then runs without it.
 */
static int resolve_ssl_certificates(struct hub_config* config, const char** cert, const char** key)
{
	int managed = !*config->tls_certificate && !*config->tls_private_key;

	*cert = managed ? UHUB_DEFAULT_TLS_CERT : config->tls_certificate;
	*key  = managed ? UHUB_DEFAULT_TLS_KEY  : config->tls_private_key;

	if (!managed)
	{
		/* Half-configured is a mistake worth naming: falling back to the
		   managed pair here would quietly ignore the path that was given. */
		if (!**cert || !**key)
		{
			LOG_FATAL("Both tls_certificate and tls_private_key must be set, or neither.");
			return 0;
		}
		return 1;
	}

	if (access(*key, F_OK) == 0)
		return 1;

	/* The state directory is created by the installation, but a hub run
	   straight out of a build tree has never had one. */
	if (uhub_mkdir(UHUB_STATE_DIR, 0750) == -1 && errno != EEXIST)
		LOG_DEBUG("Unable to create %s: %s", UHUB_STATE_DIR, strerror(errno));

	LOG_INFO("No TLS certificate yet, creating a self-signed one: %s", *cert);
	if (!net_ssl_certificate_create(*cert, *key, PRODUCT))
	{
		/* With TLS required -- the default -- running without it would turn
		   every client away, so this is fatal. Only a hub that has made TLS
		   optional falls back to plain text, and says so. */
		if (config->tls_require)
		{
			LOG_FATAL("Unable to create a TLS certificate in %s, and tls_require is on. "
				"Set tls_certificate and tls_private_key to use your own, or "
				"tls_require=no to allow running in plain text.", UHUB_STATE_DIR);
			return 0;
		}
		LOG_WARN("Unable to create a TLS certificate in %s -- continuing without TLS. "
			"Set tls_certificate and tls_private_key to use your own, or "
			"tls_enable=no to stop offering it.", UHUB_STATE_DIR);
		return -1;
	}
	return 1;
}

/* Create the ML-DSA pair unless it is there. Returns 0 if the hub must not start. */
static int resolve_ml_dsa_certificate(void)
{
	if (access(UHUB_ML_DSA_TLS_KEY, F_OK) == 0)
		return 1;

	LOG_INFO("Creating a self-signed ML-DSA certificate: %s", UHUB_ML_DSA_TLS_CERT);
	if (uhub_mkdir(UHUB_STATE_DIR, 0750) == -1 && errno != EEXIST)
		LOG_DEBUG("Unable to create %s: %s", UHUB_STATE_DIR, strerror(errno));
	if (net_ssl_certificate_create_ml_dsa(UHUB_ML_DSA_TLS_CERT, UHUB_ML_DSA_TLS_KEY, PRODUCT))
		return 1;

	LOG_FATAL("tls_ml_dsa is on, but no ML-DSA certificate could be created in %s.", UHUB_STATE_DIR);
	return 0;
}

int hub_prepare_certificates(struct hub_config* config)
{
	const char* cert;
	const char* key;

	if (!config->tls_enable)
		return 1;
	/* Below 0 the hub goes on without TLS, as each worker finds out itself. */
	if (resolve_ssl_certificates(config, &cert, &key) == 0)
		return 0;
	return !config->tls_ml_dsa || resolve_ml_dsa_certificate();
}

/*
 * Load the ML-DSA certificate. This has to come before the classical one, since
 * the hub's keyprint and link key are those of the certificate loaded last.
 */
static int load_ml_dsa_certificate(struct hub_info* hub)
{
	char print[80];

	if (!resolve_ml_dsa_certificate())
		return 0;

	if (!ssl_load_certificate(hub->ctx, UHUB_ML_DSA_TLS_CERT)
		|| !ssl_load_private_key(hub->ctx, UHUB_ML_DSA_TLS_KEY)
		|| !ssl_check_private_key(hub->ctx))
	{
		LOG_FATAL("tls_ml_dsa is on, but %s could not be used.", UHUB_ML_DSA_TLS_CERT);
		return 0;
	}

	if (net_ssl_get_keyprint(hub->ctx, print, sizeof(print)))
		LOG_INFO("ML-DSA certificate keyprint: %s", print);
	if (net_ssl_get_link_key(hub->ctx, print, sizeof(print)))
		LOG_INFO("ML-DSA link key (for peers' link_keys): %s", print);
	return 1;
}

static int load_ssl_certificates(struct hub_info* hub, struct hub_config* config)
{
	if (config->tls_enable)
	{
		const char* cert;
		const char* key;
		int resolved = resolve_ssl_certificates(config, &cert, &key);

		if (resolved == 0)
			return 0;

		if (resolved < 0)
		{
			/* Every other consumer -- the probe's TLS demultiplexing, the
			   advertised address, the metrics warning -- reads tls_enable, so
			   clear it rather than leave them disagreeing with reality. */
			config->tls_enable = 0;
			return 1;
		}

		hub->ctx = net_ssl_context_create(config->tls_version, config->tls_ciphersuite, config->tls_ciphersuites);

		if (!hub->ctx)
		  return 0;

		if (!net_ssl_context_set_groups(hub->ctx, config->tls_groups))
			return 0;

		if (config->tls_ml_dsa && !load_ml_dsa_certificate(hub))
			return 0;

		if (ssl_load_certificate(hub->ctx, cert) &&
			ssl_load_private_key(hub->ctx, key) &&
			ssl_check_private_key(hub->ctx))
		{
			char keyprint[80];
			LOG_INFO("Enabling TLS (%s), using certificate: %s, private key: %s", net_ssl_get_provider(), cert, key);

			/* Cache the certificate's KEYP keyprint so it can be advertised in
			 * adcs:// URLs (HH field / registration) without re-hashing per use. */
			if (net_ssl_get_keyprint(hub->ctx, keyprint, sizeof(keyprint)))
				hub->tls_keyprint = hub_strdup(keyprint);
			else
				LOG_WARN("Unable to compute TLS certificate keyprint; adcs:// URLs will omit ?kp=.");

			/* Hub links authenticate both ends by certificate: ask every
			   connection on the port for one, without requiring it. ADC
			   clients and browsers offer none, and nothing but link_accept()
			   looks at one that is offered. The same context presents our
			   certificate when we dial a peer. */
			if (!net_ssl_context_request_peer_cert(hub->ctx))
			{
				LOG_ERROR("Unable to set up client certificate requests for hub links.");
				return 0;
			}
			if (net_ssl_get_link_key(hub->ctx, keyprint, sizeof(keyprint)))
			{
				hub->tls_link_key = hub_strdup(keyprint);
				LOG_INFO("Link key (for peers' link_keys): %s", keyprint);
			}
			return 1;
		}
		return 0;
	}
	return 1;
}

static int print_link_key(struct hub_config* config, const char* cert, int managed)
{
	struct ssl_context_handle* ctx;
	char key[80];
	int ok;

	if (!*cert)
	{
		fprintf(stderr, "tls_certificate is not set.\n");
		return 1;
	}
	if (access(cert, R_OK) != 0)
	{
		if (managed)
			fprintf(stderr, "No certificate in %s yet: the hub creates one when it first starts with TLS on.\n", cert);
		else
			fprintf(stderr, "Unable to read %s: %s\n", cert, strerror(errno));
		return 1;
	}

	ctx = net_ssl_context_create(config->tls_version, config->tls_ciphersuite, config->tls_ciphersuites);
	ok = ctx && ssl_load_certificate(ctx, cert) && net_ssl_get_link_key(ctx, key, sizeof(key));
	if (ctx)
		net_ssl_context_destroy(ctx);
	if (!ok)
	{
		fprintf(stderr, "Unable to read a certificate from %s\n", cert);
		return 1;
	}
	fprintf(stdout, "%s\n", key);
	return 0;
}

int hub_print_link_key(struct hub_config* config)
{
	int managed = !*config->tls_certificate && !*config->tls_private_key;
	int ret = print_link_key(config, managed ? UHUB_DEFAULT_TLS_CERT : config->tls_certificate, managed);

	if (ret == 0 && config->tls_ml_dsa)
		ret = print_link_key(config, UHUB_ML_DSA_TLS_CERT, 1);
	return ret;
}

static void unload_ssl_certificates(struct hub_info* hub)
{
	if (hub->ctx)
		net_ssl_context_destroy(hub->ctx);
	hub_free(hub->tls_keyprint);
	hub->tls_keyprint = NULL;
	hub_free(hub->tls_link_key);
	hub->tls_link_key = NULL;
}

/*
 * A random secret unknown to clients. It keys the password challenge (GPA) and
 * the HBRI token MAC, so it comes from the CSPRNG or not at all: a fallback
 * built from a pointer, the time and the process ID could be searched for, and
 * both of those would become predictable.
 *
 * @return 1 on success, 0 if no random numbers are available.
 */
static int hub_init_secret(struct hub_info* hub)
{
	if (RAND_bytes(hub->hub_secret, (int) sizeof(hub->hub_secret)) != 1)
	{
		LOG_FATAL("Unable to generate the hub secret: no random numbers available.");
		return 0;
	}
	return 1;
}

struct hub_info* hub_start_service(struct hub_config* config)
{
	struct hub_info* hub = 0;
	int ipv6_supported;

	hub = hub_malloc_zero(sizeof(struct hub_info));
	if (!hub)
	{
		LOG_FATAL("Unable to allocate memory for hub");
		return 0;
	}

	/* First, while there is nothing else to undo. */
	if (!hub_init_secret(hub))
	{
		hub_free(hub);
		return 0;
	}

	hub->tm_started = time(0);

	/* Size the DNS worker pool before any outbound lookup spawns it. */
	net_dns_set_pool_size((size_t) config->dns_thread_pool_size);

	ipv6_supported = net_is_ipv6_supported();
	if (ipv6_supported)
		LOG_DEBUG("IPv6 supported.");
	else
		LOG_DEBUG("IPv6 not supported.");

	hub->server = start_listening_socket(config->server_bind_addr, config->server_port, config->server_listen_backlog, config->server_reuseport, hub);
	if (!hub->server)
	{
		hub_free(hub);
		LOG_FATAL("Unable to start hub service");
		return 0;
	}
	LOG_INFO("Starting " PRODUCT "/" VERSION ", listening on %s:%d...", net_get_local_address(hub->server->sd), config->server_port);

	if (!load_ssl_certificates(hub, config))
	{
		hub_free(hub);
		return 0;
	}

	/* Log the address clients should connect to: adcs://host:port with the
	 * certificate keyprint (?kp=) when TLS is on, else adc://host:port. Prefer
	 * the configured hub_address; fall back to the bound local address. */
	{
		char url[256 + 80];
		const char* addr = (config->hub_address && *config->hub_address)
			? config->hub_address : net_get_local_address(hub->server->sd);
		if (regserver_hub_url(addr, config->tls_enable, config->server_port, hub->tls_keyprint, url, sizeof(url)))
			LOG_INFO("Connect address: %s", url);
	}

	/* Plain text only on request: say so when it was asked for, on every
	   start, and that the request will stop working (TODO, phase 3). */
	if (!config->tls_enable)
		LOG_WARN("TLS is off: clients, their passwords and hub links travel in plain text. "
			"tls_enable=no is deprecated and will be removed in a future release.");
	else if (!config->tls_require)
		LOG_WARN("TLS is optional (tls_require=no): clients may still connect in plain text. "
			"tls_require=no is deprecated and will be removed in a future release.");

	/* The metrics endpoint checks its bearer token over whatever transport the
	 * request arrives on. With TLS off, a scrape (token included) crosses the
	 * network in cleartext -- warn so it is only scraped over loopback/TLS. */
	if (config->metrics_enable && *config->metrics_token && !config->tls_enable)
		LOG_WARN("Metrics endpoint is enabled without TLS: the bearer token is sent in cleartext. Scrape only over loopback or a TLS-enabled port.");

	hub->config = config;
	hub->users = NULL;

	hub->users = uman_init(config->node_id, config->node_count);
	if (!hub->users)
	{
		net_con_close(hub->server);
		hub_free(hub);
		return 0;
	}

	if (event_queue_initialize(&hub->queue, hub_event_dispatcher, (void*) hub) == -1)
	{
		net_con_close(hub->server);
		uman_shutdown(hub->users);
		hub_free(hub);
		return 0;
	}

	hub->recvbuf = hub_malloc(MAX_RECV_BUF);
	hub->sendbuf = hub_malloc(MAX_SEND_BUF);
	if (!hub->recvbuf || !hub->sendbuf)
	{
		net_con_close(hub->server);
		hub_free(hub->recvbuf);
		hub_free(hub->sendbuf);
		uman_shutdown(hub->users);
		hub_free(hub);
		return 0;
	}

	hub->logout_info  = (struct linked_list*) list_create();
	hub->write_queue  = (struct linked_list*) list_create();

	hub->ipcount = ipcount_create();
	if (!hub->ipcount)
		LOG_WARN("hub_start_service(): unable to allocate per-IP connection tracker; max_connections_per_ip will not be enforced.");

	server_alt_port_start(hub, config);

	hub->status = hub_status_running;

	/* Start hub-to-hub linking (outbound). Incoming links are detected on the
	   normal hub port by probe.c. Done after the hub is running so the reactor
	   is ready to drive the outbound connect. */
	link_start(hub);

	g_hub = hub;

	if (net_backend_get_timeout_queue())
	{
		hub->stats.timeout = hub_malloc_zero(sizeof(struct timeout_evt));
		timeout_evt_initialize(hub->stats.timeout, hub_timer_statistics, hub);
		timeout_queue_insert(net_backend_get_timeout_queue(), hub->stats.timeout, TIMEOUT_STATS);

		hub->keepalive = hub_malloc_zero(sizeof(struct timeout_evt));
		timeout_evt_initialize(hub->keepalive, hub_timer_keepalive, hub);
		timeout_queue_insert(net_backend_get_timeout_queue(), hub->keepalive, hub_keepalive_tick(hub));
	}

	// Start the hub command sub-system
	hub->commands = command_initialize(hub);

	return hub;
}


void hub_shutdown_service(struct hub_info* hub)
{
	LOG_DEBUG("hub_shutdown_service()");

	link_stop(hub);

	regserver_cleanup(hub);

	if (net_backend_get_timeout_queue())
	{
		timeout_queue_remove(net_backend_get_timeout_queue(), hub->stats.timeout);
		hub_free(hub->stats.timeout);

		timeout_queue_remove(net_backend_get_timeout_queue(), hub->keepalive);
		hub_free(hub->keepalive);
	}

	unload_ssl_certificates(hub);
	bbs_posters_clear(hub);

	event_queue_shutdown(hub->queue);
	net_con_close(hub->server);
	server_alt_port_stop(hub);
	uman_shutdown(hub->users);
	ipcount_destroy(hub->ipcount);
	hub->status = hub_status_stopped;
	hub_free(hub->sendbuf);
	hub_free(hub->recvbuf);
	list_clear(hub->logout_info, hub_free_handle);
	list_destroy(hub->logout_info);
	list_clear(hub->write_queue, NULL);
	list_destroy(hub->write_queue);
	command_shutdown(hub->commands);
	hub_free(hub);
	hub = 0;
	g_hub = 0;
}

int hub_plugins_load(struct hub_info* hub)
{
	/* An empty file_plugins no longer means "no plugins": it selects the
	   built-in default set, which plugin_initialize() resolves. Only an
	   explicit plugin_defaults = no leaves the hub with none. */
	if ((!hub->config->file_plugins || !*hub->config->file_plugins) && !hub->config->plugin_defaults)
		return 0;

	hub->plugins = hub_malloc_zero(sizeof(struct uhub_plugins));
	if (!hub->plugins)
		return -1;

	if (plugin_initialize(hub->config, hub) < 0)
	{
		hub_free(hub->plugins);
		hub->plugins = 0;
		return -1;
	}

	/* Notify plugins that they are all loaded and the hub is up. Also fires on
	   the !reload path (unload then load), which is the intended semantics. */
	plugin_hub_started(hub);
	return 0;
}

void hub_plugins_unload(struct hub_info* hub)
{
	if (hub->plugins)
	{
		/* Give plugins a chance to flush/persist before they are torn down. */
		plugin_hub_shutdown(hub);
		plugin_shutdown(hub->plugins);
		hub_free(hub->plugins);
		hub->plugins = 0;
	}
}

void hub_update_description(struct hub_info* hub, const char* escaped_desc, int propagate)
{
	struct adc_message* command;

	if (!hub->command_info || !escaped_desc)
		return;

	/* Update the hub's own IINF and announce the change to local clients. */
	adc_msg_replace_named_argument(hub->command_info, ADC_INF_FLAG_DESCRIPTION, escaped_desc);
	command = adc_msg_construct(ADC_CMD_IINF, (int) (strlen(escaped_desc) + 8));
	if (command)
	{
		adc_msg_add_named_argument(command, ADC_INF_FLAG_DESCRIPTION, escaped_desc);
		route_to_all(hub, command);
		adc_msg_free(command);
	}

	/* Propagate to linked hubs so a topic set on one node (or worker) shows on
	   all of them. A description applied from a link is not re-propagated, which
	   keeps a full mesh loop-free. */
	if (propagate)
		link_broadcast_description(hub, escaped_desc);
}

int hub_apply_ban(struct hub_info* hub, const char* cid, const char* nick, time_t expiry, const char* reason, int propagate)
{
	struct hub_user* u;
	int stored = 0;

	/* Add to this node's runtime ACL so the user cannot reconnect here
	   (check_acl consults the ACL at login). One record carries both identifiers,
	   the expiry (0 = permanent) and the optional reason. */
	acl_ban_add(hub->acl, cid, nick, expiry, reason);

	/* Persist the ban through a storage plugin (write-through), so it survives a
	   reload/restart -- the runtime ACL above is rebuilt from config on reload.
	   No-op when no storage plugin is loaded, in which case the ban lives only in
	   the in-memory ACL and is lost on restart. Done regardless of propagate, so
	   each node persists its own copy of a cluster-wide ban. */
	{
		struct ban_info ban;
		memset(&ban, 0, sizeof(ban));
		ban.expiry = expiry;
		if (cid && *cid)
		{
			ban.flags |= ban_cid;
			strncpy(ban.cid, cid, MAX_CID_LEN);
			ban.cid[MAX_CID_LEN] = '\0';
		}
		if (nick && *nick)
		{
			ban.flags |= ban_nickname;
			strncpy(ban.nickname, nick, MAX_NICK_LEN);
			ban.nickname[MAX_NICK_LEN] = '\0';
		}
		if (reason && *reason)
		{
			strncpy(ban.reason, reason, sizeof(ban.reason) - 1);
			ban.reason[sizeof(ban.reason) - 1] = '\0';
		}
		/* A store that refuses is not the same as no store: the operator
		   believes the ban is kept, and it is gone at the next restart. Said
		   out loud rather than swallowed, which is how #138 went unnoticed. */
		if (ban.flags && plugin_ban_add(hub, &ban) == st_deny)
		{
			LOG_WARN("Ban on \"%s\" was refused by the storage plugin; it lasts only until the hub restarts.",
				(nick && *nick) ? nick : (cid ? cid : ""));
			stored = -1;
		}
	}

	/* Disconnect a matching locally-connected user. The session lives on exactly
	   one node; that node drops it here, while remote-user records on other nodes
	   are cleaned up by the owning node's LQUI. */
	if (cid && *cid)
	{
		u = uman_get_user_by_cid(hub->users, cid);
		if (u && !user_is_remote(u))
			hub_disconnect_user(hub, u, quit_banned);
	}
	if (nick && *nick)
	{
		u = uman_get_user_by_nick(hub->users, nick);
		if (u && !user_is_remote(u))
			hub_disconnect_user(hub, u, quit_banned);
	}

	/* Propagate cluster-wide so the ban applies on every node. A ban received
	   over a link is applied with propagate = 0 (loop-free on a full mesh). The
	   expiry is an absolute time, so every node agrees on when it lifts. */
	if (propagate)
		link_broadcast_ban(hub, cid, nick, expiry, reason);

	return stored;
}

int hub_apply_unban(struct hub_info* hub, const char* target, int propagate)
{
	int removed = 0;
	size_t len;

	/* A target arrives from chat (!unban) or from a link, decoded either way,
	   and is re-sent to every linked hub as the rest of an LUBN line; a CR/LF
	   in it would inject a command there. No identifier contains one. */
	if (!target || !*target || strpbrk(target, "\r\n"))
		return 0;
	len = strlen(target);

	/* The same string may be present as a banned nick, a banned CID, or a
	   banned IP/range (a !ban records both a nick and a CID); lift it from each
	   list it appears in. */
	if (acl_user_unban_nick(hub->acl, target) == 0)
		removed++;
	if (acl_user_unban_cid(hub->acl, target) == 0)
		removed++;
	if (acl_user_unban_ip(hub->acl, target) == 0)
		removed++;
	removed += acl_timed_unban(hub->acl, target);

	/* Remove any persisted record through the storage plugin. target may be a
	   nick or a CID, so offer it as both and let the plugin match either. */
	{
		struct ban_info ban;
		memset(&ban, 0, sizeof(ban));
		/* Offer only whole identifiers: a target cut down to fit a field names
		   something else (a 40-character string must not lift the ban on the
		   CID that is its first 39). */
		if (len <= MAX_NICK_LEN)
		{
			ban.flags |= ban_nickname;
			memcpy(ban.nickname, target, len + 1);
		}
		if (len == MAX_CID_LEN && strspn(target, "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567") == MAX_CID_LEN)
		{
			ban.flags |= ban_cid;
			memcpy(ban.cid, target, len + 1);
		}
		if (ban.flags && plugin_ban_del(hub, &ban) == st_allow)
			removed++;
	}

	/* Propagate cluster-wide, mirroring hub_apply_ban. An unban received over a
	   link is applied with propagate = 0 (loop-free on a full mesh). */
	if (removed && propagate)
		link_broadcast_unban(hub, target);

	return removed;
}

void hub_set_variables(struct hub_info* hub, struct acl_handle* acl)
{
	char* tmp;
	char* server = adc_msg_escape(PRODUCT_STRING); /* may be NULL on OOM; only used as a size hint below */

	hub->acl = acl;
	hub->command_info = adc_msg_construct(ADC_CMD_IINF, 15);
	if (hub->command_info)
	{
		adc_msg_add_named_argument(hub->command_info, ADC_INF_FLAG_CLIENT_TYPE, ADC_CLIENT_TYPE_HUB);
		adc_msg_add_named_argument(hub->command_info, ADC_INF_FLAG_USER_AGENT_PRODUCT, PRODUCT);
		adc_msg_add_named_argument(hub->command_info, ADC_INF_FLAG_USER_AGENT_VERSION, GIT_VERSION);

		tmp = adc_msg_escape(hub->config->hub_name);
		adc_msg_add_named_argument(hub->command_info, ADC_INF_FLAG_NICK, tmp);
		hub_free(tmp);

		tmp = adc_msg_escape(hub->config->hub_description);
		adc_msg_add_named_argument(hub->command_info, ADC_INF_FLAG_DESCRIPTION, tmp);
		hub_free(tmp);
	}

	if (bbs_initialize(hub->config, &hub->bbs) < 0)
	{
		LOG_FATAL("Unable to load the bulletin board configuration.");
		hub->status = hub_status_shutdown;
	}
	/* After a reload: carry subscriptions over to the new boards. */
	bbs_subscriptions_reattach(hub);

	/* Reserve room for the base features plus the four runtime-appended,
	 * optional ones (" ADHBRI", " ADUCMD", " ADRTF0" and " ADBBS0", 7 bytes
	 * each). */
	hub->command_support = adc_msg_construct(ADC_CMD_ISUP, 6 + strlen(ADC_PROTO_SUPPORT) + 28);
	if (hub->command_support)
	{
		adc_msg_add_argument(hub->command_support, ADC_PROTO_SUPPORT);
		if (hbri_is_enabled(hub))
			adc_msg_add_argument(hub->command_support, ADC_SUP_FLAG_ADD ADC_EXT_HBRI);
		/* RTF0 lets clients embed images in chat by URL, so it is only offered
		 * when rich text is allowed. */
		if (hub->config->chat_rich_text)
			adc_msg_add_argument(hub->command_support, ADC_SUP_FLAG_ADD ADC_EXT_RTF0);
		/* BBS0 is announced only with boards to serve. A hub that does not want
		 * a bulletin board declines by saying nothing. TIGR is unconditional in
		 * ADC_PROTO_SUPPORT, which BBS0 requires: every identifier in it is a
		 * Tiger tree hash. */
		if (bbs_is_enabled(hub))
			adc_msg_add_argument(hub->command_support, ADC_SUP_FLAG_ADD ADC_EXT_BBS0);
	}

	hub->command_banner = adc_msg_construct(ADC_CMD_ISTA, 100 + (server ? strlen(server) : 0));
	if (hub->command_banner)
	{
		char code[4];
		if (hub->config->show_banner_sys_info)
			tmp = adc_msg_escape("Powered by " PRODUCT_STRING " on " OPSYS "/" CPUINFO);
		else
			tmp = adc_msg_escape("Powered by " PRODUCT_STRING);
		set_status_code(status_level_info, ADC_STATUS_GENERIC, code);
		adc_msg_add_argument(hub->command_banner, code);
		adc_msg_add_argument(hub->command_banner, tmp);
		hub_free(tmp);
	}

	if (hub_plugins_load(hub) < 0)
	{
		LOG_FATAL("Unable to load plugins.");
		hub->status = hub_status_shutdown;
	}
	else
	{
		hub->status = (hub->config->hub_enabled ? hub_status_running : hub_status_disabled);

		/* UCMD (ADC user commands) is only meaningful when mod_ucmd is loaded to
		 * publish the ICMD entries; advertise it only then. */
		if (hub->command_support && plugin_is_loaded(hub, "mod_ucmd"))
			adc_msg_add_argument(hub->command_support, ADC_SUP_FLAG_ADD ADC_EXT_UCMD);
	}

	/* After a reload: a hub whose key was taken out of link_keys goes. */
	link_check_keys(hub);

	hub_free(server);
}


void hub_free_variables(struct hub_info* hub)
{
	hub_plugins_unload(hub);

	bbs_subscriptions_detach(hub);
	bbs_shutdown(hub->bbs);
	hub->bbs = NULL;

	adc_msg_free(hub->command_info);
	adc_msg_free(hub->command_banner);
	adc_msg_free(hub->command_support);
}


/**
 * @param hub The hub instance this message is sent from.
 * @param user The user this message is sent to.
 * @param msg See enum status_message
 * @param level See enum status_level
 */
void hub_send_status(struct hub_info* hub, struct hub_user* user, enum status_message msg, enum msg_status_level level)
{
	struct hub_config* cfg = hub->config;
	struct adc_message* cmd = adc_msg_construct(ADC_CMD_ISTA, 6);
	struct adc_message* qui = adc_msg_construct(ADC_CMD_IQUI, 512);
	char code[4];
	char buf[256];
	char tl_flag[16];
	char reason_buf[320];
	const char* text = 0;
	const char* flag = 0;
	char* escaped_text = 0;
	int reconnect_time = 0;
	int redirect = 0;

	if (!cmd || !qui)
	{
		adc_msg_free(cmd);
		adc_msg_free(qui);
		return;
	}

/* Stringize, with one level of macro expansion, so RECONNECT_TIME_TEMP_BAN
 * (e.g. 600) yields the string "600" for the "TL" flag below. */
#define HUB_STR_(x) #x
#define HUB_STR(x) HUB_STR_(x)
#define STATUS(CODE, MSG, FLAG, RCONTIME, REDIRECT) case status_ ## MSG : set_status_code(level, CODE, code); text = cfg->MSG; flag = FLAG; reconnect_time = RCONTIME; redirect = REDIRECT; break
	switch (msg)
	{
		STATUS(ADC_STATUS_HUB_FULL, msg_hub_full, 0, RECONNECT_TIME_HUB_FULL, 1);
		STATUS(ADC_STATUS_HUB_DISABLED, msg_hub_disabled, 0, -1, 1);
		STATUS(ADC_STATUS_REGISTERED_ONLY, msg_hub_registered_users_only, 0, 0, 1);
		STATUS(ADC_STATUS_INF_FIELD_BAD, msg_inf_error_nick_missing, 0, 0, 0);
		STATUS(ADC_STATUS_INF_FIELD_BAD, msg_inf_error_nick_multiple, 0, 0, 0);
		STATUS(ADC_STATUS_NICK_INVALID, msg_inf_error_nick_invalid, 0, 0, 0);
		STATUS(ADC_STATUS_NICK_INVALID, msg_inf_error_nick_long, 0, 0, 0);
		STATUS(ADC_STATUS_NICK_INVALID, msg_inf_error_nick_short, 0, 0, 0);
		STATUS(ADC_STATUS_NICK_INVALID, msg_inf_error_nick_spaces, 0, 0, 0);
		STATUS(ADC_STATUS_NICK_INVALID, msg_inf_error_nick_bad_chars, 0, 0, 0);
		STATUS(ADC_STATUS_NICK_INVALID, msg_inf_error_nick_not_utf8, 0, 0, 0);
		STATUS(ADC_STATUS_NICK_TAKEN, msg_inf_error_nick_taken, 0, 0, 0);
		STATUS(ADC_STATUS_NICK_INVALID, msg_inf_error_nick_restricted, 0, 0, 0);
		STATUS(ADC_STATUS_INF_FIELD_BAD, msg_inf_error_cid_invalid, "FBID", 0, 0);
		STATUS(ADC_STATUS_INF_FIELD_BAD, msg_inf_error_cid_missing, "FMID", 0, 0);
		STATUS(ADC_STATUS_CID_TAKEN, msg_inf_error_cid_taken, 0, 0, 0);
		STATUS(ADC_STATUS_INF_FIELD_BAD, msg_inf_error_pid_missing, "FMPD", 0, 0);
		STATUS(ADC_STATUS_INVALID_PID, msg_inf_error_pid_invalid, "FBPD", 0, 0);
		STATUS(ADC_STATUS_BANNED_PERMANENTLY, msg_ban_permanently, 0, 0, 0);
		STATUS(ADC_STATUS_BANNED_TEMPORARILY, msg_ban_temporarily, 0, RECONNECT_TIME_TEMP_BAN, 0);
		STATUS(ADC_STATUS_INVALID_PASSWORD, msg_auth_invalid_password, 0, 0, 0);
		STATUS(ADC_STATUS_LOGIN_GENERIC, msg_auth_user_not_found, 0, 0, 0);
		STATUS(ADC_STATUS_DISCONNECT_GENERIC, msg_error_no_memory, 0, 0, 0);
		STATUS(ADC_STATUS_LOGIN_GENERIC, msg_auth_unavailable, 0, RECONNECT_TIME_AUTH_UNAVAILABLE, 0);
		STATUS(ADC_STATUS_INF_FIELD_BAD, msg_user_share_size_low,   "FB" ADC_INF_FLAG_SHARED_SIZE, 0, 1);
		STATUS(ADC_STATUS_INF_FIELD_BAD, msg_user_share_size_high,  "FB" ADC_INF_FLAG_SHARED_SIZE, 0, 1);
		STATUS(ADC_STATUS_INF_FIELD_BAD, msg_user_slots_low,        "FB" ADC_INF_FLAG_UPLOAD_SLOTS, 0, 1);
		STATUS(ADC_STATUS_INF_FIELD_BAD, msg_user_slots_high,       "FB" ADC_INF_FLAG_UPLOAD_SLOTS, 0, 1);
		STATUS(ADC_STATUS_INF_FIELD_BAD, msg_user_hub_limit_low, 0, 0, 1);
		STATUS(ADC_STATUS_INF_FIELD_BAD, msg_user_hub_limit_high, 0, 0, 1);
		STATUS(ADC_STATUS_GENERIC, msg_search_too_short, 0, 0, 0);
		STATUS(ADC_STATUS_NO_COMMON_HASH, msg_proto_no_common_hash, 0, -1, 1);
		STATUS(ADC_STATUS_PROTOCOL_GENERIC, msg_proto_obsolete_adc0, 0, -1, 1);
	}
#undef STATUS
#undef HUB_STR
#undef HUB_STR_

	/* For a temporary ban, emit the actual remaining time (resolved during the
	   login ACL check) as the TL reconnect hint, falling back to the default. */
	if (msg == status_msg_ban_temporarily)
	{
		if (user->ban_reconnect_time > 0)
			reconnect_time = user->ban_reconnect_time;
		snprintf(tl_flag, sizeof(tl_flag), "TL%d", reconnect_time);
		flag = tl_flag;
	}

	/* Append the per-ban reason (resolved during the login ACL check) to the
	   configured ban message, so the banned user is told why. */
	if ((msg == status_msg_ban_permanently || msg == status_msg_ban_temporarily)
		&& text && user->ban_reason[0])
	{
		snprintf(reason_buf, sizeof(reason_buf), "%s: %s", text, user->ban_reason);
		text = reason_buf;
	}

	escaped_text = adc_msg_escape(text);
	if (!escaped_text)
	{
		adc_msg_free(cmd);
		adc_msg_free(qui);
		return;
	}

	adc_msg_add_argument(cmd, code);
	adc_msg_add_argument(cmd, escaped_text);

	if (flag)
	{
		adc_msg_add_argument(cmd, flag);
	}

	route_to_user(hub, user, cmd);

	if (level >= status_level_fatal)
	{
		adc_msg_add_argument(qui, sid_to_string(user->id.sid));

		snprintf(buf, 230, "MS%s", escaped_text);
		adc_msg_add_argument(qui, buf);

		if (reconnect_time != 0)
		{
			snprintf(buf, sizeof(buf), "TL%d", reconnect_time);
			adc_msg_add_argument(qui, buf);
		}

		if (redirect && *hub->config->redirect_addr)
		{
			snprintf(buf, 255, "RD%s", hub->config->redirect_addr);
			adc_msg_add_argument(qui, buf);
		}
		route_to_user(hub, user, qui);
	}

	hub_free(escaped_text);
	adc_msg_free(cmd);
	adc_msg_free(qui);
}

void hub_redirect_user(struct hub_info* hub, struct hub_user* user, const char* address)
{
	struct adc_message* qui = adc_msg_construct(ADC_CMD_IQUI, 512);
	char buf[300];

	if (!qui)
		return;

	/* Tell the client to reconnect elsewhere: an IQUI carrying the user's own
	 * SID plus an RD (redirect) flag, mirroring the redirect path in
	 * hub_send_status(). The caller has validated the address, so it needs no
	 * escaping. The message is routed before the disconnect, whose pre-close
	 * flush pushes it to the socket. */
	adc_msg_add_argument(qui, sid_to_string(user->id.sid));
	snprintf(buf, sizeof(buf), "RD%s", address);
	adc_msg_add_argument(qui, buf);
	route_to_user(hub, user, qui);
	adc_msg_free(qui);

	hub_disconnect_user(hub, user, quit_disconnected);
}

const char* hub_get_status_message(struct hub_info* hub, enum status_message msg)
{
#define STATUS(MSG) case status_ ## MSG : return cfg->MSG; break
	struct hub_config* cfg = hub->config;
	switch (msg)
	{
		STATUS(msg_hub_full);
		STATUS(msg_hub_disabled);
		STATUS(msg_hub_registered_users_only);
		STATUS(msg_inf_error_nick_missing);
		STATUS(msg_inf_error_nick_multiple);
		STATUS(msg_inf_error_nick_invalid);
		STATUS(msg_inf_error_nick_long);
		STATUS(msg_inf_error_nick_short);
		STATUS(msg_inf_error_nick_spaces);
		STATUS(msg_inf_error_nick_bad_chars);
		STATUS(msg_inf_error_nick_not_utf8);
		STATUS(msg_inf_error_nick_taken);
		STATUS(msg_inf_error_nick_restricted);
		STATUS(msg_inf_error_cid_invalid);
		STATUS(msg_inf_error_cid_missing);
		STATUS(msg_inf_error_cid_taken);
		STATUS(msg_inf_error_pid_missing);
		STATUS(msg_inf_error_pid_invalid);
		STATUS(msg_ban_permanently);
		STATUS(msg_ban_temporarily);
		STATUS(msg_auth_invalid_password);
		STATUS(msg_auth_user_not_found);
		STATUS(msg_error_no_memory);
		STATUS(msg_auth_unavailable);
		STATUS(msg_user_share_size_low);
		STATUS(msg_user_share_size_high);
		STATUS(msg_user_slots_low);
		STATUS(msg_user_slots_high);
		STATUS(msg_user_hub_limit_low);
		STATUS(msg_user_hub_limit_high);
		STATUS(msg_search_too_short);
		STATUS(msg_proto_no_common_hash);
		STATUS(msg_proto_obsolete_adc0);
	}
#undef STATUS
	return "Unknown";
}

const char* hub_get_status_message_log(struct hub_info* hub, enum status_message msg)
{
	(void) hub;
#define STATUS(MSG) case status_ ## MSG : return #MSG; break
	switch (msg)
	{
		STATUS(msg_hub_full);
		STATUS(msg_hub_disabled);
		STATUS(msg_hub_registered_users_only);
		STATUS(msg_inf_error_nick_missing);
		STATUS(msg_inf_error_nick_multiple);
		STATUS(msg_inf_error_nick_invalid);
		STATUS(msg_inf_error_nick_long);
		STATUS(msg_inf_error_nick_short);
		STATUS(msg_inf_error_nick_spaces);
		STATUS(msg_inf_error_nick_bad_chars);
		STATUS(msg_inf_error_nick_not_utf8);
		STATUS(msg_inf_error_nick_taken);
		STATUS(msg_inf_error_nick_restricted);
		STATUS(msg_inf_error_cid_invalid);
		STATUS(msg_inf_error_cid_missing);
		STATUS(msg_inf_error_cid_taken);
		STATUS(msg_inf_error_pid_missing);
		STATUS(msg_inf_error_pid_invalid);
		STATUS(msg_ban_permanently);
		STATUS(msg_ban_temporarily);
		STATUS(msg_auth_invalid_password);
		STATUS(msg_auth_user_not_found);
		STATUS(msg_error_no_memory);
		STATUS(msg_auth_unavailable);
		STATUS(msg_user_share_size_low);
		STATUS(msg_user_share_size_high);
		STATUS(msg_user_slots_low);
		STATUS(msg_user_slots_high);
		STATUS(msg_user_hub_limit_low);
		STATUS(msg_user_hub_limit_high);
		STATUS(msg_search_too_short);
		STATUS(msg_proto_no_common_hash);
		STATUS(msg_proto_obsolete_adc0);
	}
#undef STATUS
	return "unknown";
}


size_t hub_get_user_count(struct hub_info* hub)
{
	return hub->users->count;
}

size_t hub_get_max_user_count(struct hub_info* hub)
{
	return hub->config->max_users;
}

uint64_t hub_get_shared_size(struct hub_info* hub)
{
	return hub->users->shared_size;
}

uint64_t hub_get_shared_files(struct hub_info* hub)
{
	return hub->users->shared_files;
}

uint64_t hub_get_min_share(struct hub_info* hub)
{
	uint64_t size = hub->config->limit_min_share;
	size *= (1024 * 1024);
	return size;
}

uint64_t hub_get_max_share(struct hub_info* hub)
{
        uint64_t size = hub->config->limit_max_share;
        size *= (1024 * 1024);
        return size;
}

size_t hub_get_min_slots(struct hub_info* hub)
{
	return hub->config->limit_min_slots;
}

size_t hub_get_max_slots(struct hub_info* hub)
{
	return hub->config->limit_max_slots;
}

size_t hub_get_max_hubs_total(struct hub_info* hub)
{
	return hub->config->limit_max_hubs;
}

size_t hub_get_max_hubs_user(struct hub_info* hub)
{
	return hub->config->limit_max_hubs_user;
}

size_t hub_get_min_hubs_user(struct hub_info* hub)
{
	return hub->config->limit_min_hubs_user;
}

size_t hub_get_max_hubs_reg(struct hub_info* hub)
{
	return hub->config->limit_max_hubs_reg;
}

size_t hub_get_min_hubs_reg(struct hub_info* hub)
{
	return hub->config->limit_min_hubs_reg;
}

size_t hub_get_max_hubs_op(struct hub_info* hub)
{
	return hub->config->limit_max_hubs_op;
}

size_t hub_get_min_hubs_op(struct hub_info* hub)
{
	return hub->config->limit_min_hubs_op;
}

void hub_schedule_destroy_user(struct hub_info* hub, struct hub_user* user)
{
	struct event_data post;
	memset(&post, 0, sizeof(post));
	post.id = UHUB_EVENT_USER_DESTROY;
	post.ptr = user;
	event_queue_post(hub->queue, &post);

	if (user->id.sid)
	{
		sid_free(hub->users->sids, user->id.sid);
	}
}

void hub_disconnect_all(struct hub_info* hub)
{
	struct event_data post;
	memset(&post, 0, sizeof(post));
	post.id = UHUB_EVENT_HUB_SHUTDOWN;
	post.ptr = 0;
	event_queue_post(hub->queue, &post);
}

void hub_event_loop(struct hub_info* hub)
{
	/* Tested before the first iteration, not after it: a hub that failed to
	   start (its plugins did not load) is already shutting down, and a first
	   net_backend_process() would block until a client happened to connect --
	   leaving a hub that logged FATAL still holding its port. */
	while (hub->status == hub_status_running || hub->status == hub_status_disabled)
	{
		net_backend_process();
		event_queue_process(hub->queue);
		/* Flush deferred writes last, so output queued while handling events
		   (notably the user-list dump and presence sent on login) is sent in
		   this iteration instead of waiting for the next reactor wakeup -- which
		   on an idle hub is a timer, delaying logins by seconds. */
		route_flush_dirty(hub);
	}


	if (hub->status == hub_status_shutdown)
	{
		LOG_DEBUG("Removing all users...");
		event_queue_process(hub->queue);
		event_queue_process(hub->queue);
		hub_disconnect_all(hub);
		event_queue_process(hub->queue);
		hub->status = hub_status_stopped;
	}
}


void hub_disconnect_user(struct hub_info* hub, struct hub_user* user, int reason)
{
	struct event_data post;
	int need_notify = 0;
	int was_logged_in;

	/* is user already being disconnected ? */
	if (user_is_disconnecting(user))
	{
		return;
	}

	/* Drop the user from the master-auth pending registry (if proxying) before
	   it is freed, so a late LACR/LVRS never dereferences it. */
	link_auth_pending_forget(user);

	/* Best-effort flush of queued output before closing. Writes are normally
	   deferred to route_flush_dirty() at end of the event-loop iteration, but a
	   status message routed immediately before a disconnect (e.g. a fatal login
	   error) must still be pushed to the socket before it is closed. */
	if (user->connection && !ioq_send_is_empty(user->send_queue))
		handle_net_write(user);

	/* stop reading from user. A remote/federated user (learned over a link) has
	   no local socket, and a plugin may call user_disconnect on one, so guard the
	   connection before dereferencing it. */
	if (user->connection)
	{
		net_shutdown_r(net_con_get_sd(user->connection));
		net_con_close(user->connection);
		user->connection = 0;
	}

	LOG_TRACE("hub_disconnect_user(), user=%p, reason=%d, state=%d", user, reason, user->state);

	/* Capture "logged in" (i.e. present in the user manager) before the cleanup
	   state transition below flips it. */
	was_logged_in = user_is_logged_in(user);
	/* A disabled hub refuses new logins but keeps serving the users it has,
	   and a reloading one keeps them too, so one leaving is announced as on a
	   running hub. Only a hub going down skips the quit. */
	need_notify = was_logged_in &&
		(hub->status == hub_status_running || hub->status == hub_status_disabled
		 || hub->status == hub_status_restart);
	user->quit_reason = reason;
	user_set_state(user, state_cleanup);

	if (user_is_remote(user))
	{
		/* A remote user (kicked here, or disconnected by a plugin) must leave
		   the user manager now, not from UHUB_EVENT_USER_QUIT. Until it does,
		   the link layer can still find it by SID or in the user list, and an
		   LQUI or a lost link frees it on the spot -- leaving the queued QUIT
		   and DESTROY events to unlink and free it a second time. Once
		   unlinked only the DESTROY event holds it, and user_destroy() never
		   touches origin_link, so the link may go away first. Like a remote
		   user leaving over the link, this skips on_logout_user() and the LQUI
		   broadcast, which are for local users. */
		if (was_logged_in)
		{
			uman_remove(hub->users, user);
			if (need_notify)
				uman_send_quit_message(hub, hub->users, user);
		}
		hub_schedule_destroy_user(hub, user);
		return;
	}

	if (need_notify)
	{
		memset(&post, 0, sizeof(post));
		post.id     = UHUB_EVENT_USER_QUIT;
		post.ptr    = user;
		event_queue_post(hub->queue, &post);
	}
	else
	{
		/* This path does not go through UHUB_EVENT_USER_QUIT, which is what
		   unlinks a user from the user manager. A logged-in user reaches here
		   only when the hub is not running (e.g. shutting down); if left linked
		   it would be freed by UHUB_EVENT_USER_DESTROY yet still sit in the user
		   list, and the UHUB_EVENT_HUB_SHUTDOWN sweep -- which calls uman_remove
		   on every listed user -- would then touch freed memory. Unlink it here
		   so destroy operates on an already-removed user. */
		if (was_logged_in)
			uman_remove(hub->users, user);
		hub_schedule_destroy_user(hub, user);
	}
}

void hub_logout_log(struct hub_info* hub, struct hub_user* user)
{
	struct hub_logout_info* loginfo = hub_malloc_zero(sizeof(struct hub_logout_info));
	if (!loginfo) return;
	loginfo->time = time(NULL);
	memcpy(loginfo->cid, user->id.cid, sizeof(loginfo->cid));
	memcpy(loginfo->nick, user->id.nick, sizeof(loginfo->nick));
	memcpy(&loginfo->addr, &user->id.addr, sizeof(struct ip_addr_encap));
	loginfo->reason = user->quit_reason;

	list_append(hub->logout_info, loginfo);
	while (list_size(hub->logout_info) > (size_t) hub->config->max_logout_log)
	{
		list_remove_first(hub->logout_info, hub_free_handle);
	}
}
