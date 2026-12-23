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
#include "util/log.h"
#include "util/memory.h"
#include "adc/message.h"
#include "adc/adcconst.h"
#include "network/connection.h"
#include "core/bbs.h"
#include "core/config.h"
#include "core/hub.h"
#include "core/ioqueue.h"
#include "core/ipcount.h"
#include "core/netevent.h"
#include "core/plugincallback.h"
#include "core/user.h"

/* Monotonic source for hub_user.connection_id. Single-threaded hub, so a plain
   counter is fine; starts at 1 so 0 can mean "unset". Wrap after 2^64 is not a
   practical concern. */
static uint64_t g_next_connection_id = 1;

static uint64_t next_connection_id(void)
{
	return g_next_connection_id++;
}

struct hub_user* user_create(struct hub_info* hub, struct net_connection* con, struct ip_addr_encap* addr)
{
	struct hub_user* user = NULL;

	LOG_TRACE("user_create(), hub=%p, con[sd=%d]", hub, net_con_get_sd(con));

	user = (struct hub_user*) hub_malloc_zero(sizeof(struct hub_user));

	if (user == NULL)
		return NULL; /* OOM */

	user->send_queue = ioq_send_create();
	user->recv_queue = ioq_recv_create();

	if (!user->send_queue || !user->recv_queue)
	{
		/* OOM: reject the connection. The caller still owns 'con' and
		   will close it, since we have not taken ownership yet. */
		ioq_send_destroy(user->send_queue);
		ioq_recv_destroy(user->recv_queue);
		hub_free(user);
		return NULL;
	}

	user->connection = con;
	net_con_reinitialize(user->connection, net_event, user, NET_EVENT_READ);

	memcpy(&user->id.addr, addr, sizeof(struct ip_addr_encap));
	user->tm_connected = time(NULL);
	user->connection_id = next_connection_id();
	user_set_state(user, state_protocol);

	flood_control_reset(&user->flood_chat);
	flood_control_reset(&user->flood_connect);
	flood_control_reset(&user->flood_search);
	flood_control_reset(&user->flood_update);
	flood_control_reset(&user->flood_extras);
	flood_control_reset(&user->flood_results);

	user->hub = hub;
	return user;
}


void user_destroy(struct hub_user* user)
{
	LOG_TRACE("user_destroy(), user=%p", user);

	/* Release the per-IP connection slot inherited from the probe (local users
	   only; remote users never hold one). */
	if (user->counted)
	{
		ipcount_decrement(user->hub->ipcount, &user->id.addr);
		user->counted = 0;
	}

	ioq_recv_destroy(user->recv_queue);
	ioq_send_destroy(user->send_queue);

	if (user->connection)
	{
		LOG_TRACE("user_destory() -> net_con_close(%p)", user->connection);
		net_con_close(user->connection);
	}

	/* Run every plugin's per-user cleanup before the user memory goes away. */
	plugin_user_data_destroy(user);

	adc_msg_free(user->info);
	adc_msg_free(user->auth_pending_inf);
	user_clear_feature_cast_support(user);
	bbs_user_unsubscribe_all(user);
	hub_free(user);
}

void user_set_state(struct hub_user* user, enum user_state state)
{
	if ((user->state == state_cleanup && state != state_disconnected) || (user->state == state_disconnected))
	{
		return;
	}

	user->state = state;
}

void user_set_info(struct hub_user* user, struct adc_message* cmd)
{
	adc_msg_free(user->info);
	if (cmd)
	{
		user->info = adc_msg_incref(cmd);
	}
	else
	{
		user->info = 0;
	}
}

int user_info_update_fits(const struct hub_info* hub, const struct hub_user* user, const struct adc_message* cmd)
{
	size_t limit = MAX((size_t) MAX_INF_SIZE, 2 * (size_t) hub->config->max_recv_buffer);

	/* The sum is what the result can be at most; a real INF is nowhere near. */
	return !user->info || user->info->length + cmd->length <= limit;
}

void user_update_info(struct hub_user* u, struct adc_message* cmd)
{
	/*
	 * Collect the prefixes of fields that don't actually change anything, so
	 * they can be stripped from 'cmd' (the broadcast message) after the merge
	 * loop. 'cmd' is walked by argument offset below, so we can't remove while
	 * iterating; we defer the removals. The cap is generous -- a real INF has
	 * far fewer fields -- and any overflow is simply left in the broadcast,
	 * which is harmless (just not optimized).
	 */
	char noop[256][2];
	size_t noop_count = 0;
	char prefix[2];
	char* argument;
	size_t n = 0;
	struct adc_message* cmd_new = adc_msg_copy(u->info);
	if (!cmd_new)
	{
		/* OOM: keep the previous info and drop this update. */
		return;
	}

	/*
	 * Merge each incoming field into cmd_new, but skip fields whose value is
	 * identical to what the user already advertises. Such no-op fields are
	 * removed from 'cmd' so they are not rebroadcast; if every field is a no-op
	 * the caller's adc_msg_is_empty() guard suppresses the broadcast entirely.
	 * The comparison is against the *old* u->info, which is still in place --
	 * it is only replaced by user_set_info() at the end.
	 */
	argument = adc_msg_get_argument(cmd, n++);
	while (argument)
	{
		if (strlen(argument) >= 2)
		{
			char* current;
			prefix[0] = argument[0];
			prefix[1] = argument[1];

			current = u->info ? adc_msg_get_named_argument(u->info, prefix) : NULL;
			if (current && strcmp(current, argument + 2) == 0)
			{
				/* No change: drop it from the broadcast (deferred). */
				if (noop_count < (sizeof(noop) / sizeof(noop[0])))
				{
					noop[noop_count][0] = prefix[0];
					noop[noop_count][1] = prefix[1];
					noop_count++;
				}
			}
			else
			{
				adc_msg_replace_named_argument(cmd_new, prefix, argument+2);
			}
			hub_free(current);
		}

		hub_free(argument);
		argument = adc_msg_get_argument(cmd, n++);
	}

	for (n = 0; n < noop_count; n++)
		adc_msg_remove_named_argument(cmd, noop[n]);

	user_set_info(u, cmd_new);
	adc_msg_free(cmd_new);
}


static int convert_support_fourcc(int fourcc)
{
	switch (fourcc)
	{
		case FOURCC('B','A','S','0'):
			return feature_bas0;

		case FOURCC('B','A','S','E'):
			return feature_base;

		/* UCMD is the spelling in ADC-EXT 3.7 and what the hub advertises.
		   UCM0 is accepted only because uhub advertised it by mistake in
		   0.7.1, so clients that mirrored it keep working. */
		case FOURCC('U','C','M','D'):
		case FOURCC('U','C','M','0'):
			return feature_ucmd;

		case FOURCC('Z','L','I','F'):
			return feature_zlif;

		case FOURCC('B','B','S','0'):
			return feature_bbs;

		case FOURCC('T','I','G','R'):
			return feature_tiger;

		case FOURCC('B','L','O','M'):
		case FOURCC('B','L','O','0'):
			return feature_bloom;

		case FOURCC('P','I','N','G'):
			return feature_ping;

		case FOURCC('L','I','N','K'):
			return feature_link;

		/* ADCS is the ADC-EXT spelling of the client-to-client TLS flag;
		   ADC0 is what the extension was called while it was a draft, and
		   what the DC++ family still announces. They are tracked apart
		   because which one a client announced decides which spelling of the
		   protocol it recognises -- see route_adcs_translate(). */
		case FOURCC('A','D','C','S'):
			return feature_adcs;

		case FOURCC('A','D','C','0'):
			return feature_adc0;

		case FOURCC('H','B','R','I'):
			return feature_hbri;

		case FOURCC('R','T','F','0'):
			return feature_rtf0;

		case FOURCC('H','I','S','0'):
			return feature_his0;

		// ignore these extensions, they are not useful for the hub.
		case FOURCC('D','H','T','0'):
			return 0;

		default:
			LOG_DEBUG("Unknown extension: %x", fourcc);
			return 0;
	}
}

void user_support_add(struct hub_user* user, int fourcc)
{
	int feature_mask = convert_support_fourcc(fourcc);
	user->flags |= feature_mask;
}

int user_flag_get(struct hub_user* user, enum user_flags flag)
{
    return user->flags & flag;
}

void user_flag_set(struct hub_user* user, enum user_flags flag)
{
    user->flags |= flag;
}

void user_flag_unset(struct hub_user* user, enum user_flags flag)
{
    user->flags &= ~flag;
}

void user_set_nat_override(struct hub_user* user)
{
	user_flag_set(user, flag_nat);
}

int user_is_nat_override(struct hub_user* user)
{
	return user_flag_get(user, flag_nat);
}

void user_support_remove(struct hub_user* user, int fourcc)
{
	int feature_mask = convert_support_fourcc(fourcc);
	user->flags &= ~feature_mask;
}

int user_have_feature_cast_support(struct hub_user* user, char feature[4])
{
	char* tmp;
	LIST_FOREACH(char*, tmp, user->feature_cast,
	{
		if (strncmp(tmp, feature, 4) == 0)
			return 1;
	});
	return 0;
}

int user_set_feature_cast_support(struct hub_user* u, char feature[4])
{
	if (!u->feature_cast)
	{
		u->feature_cast = list_create();
	}

	/* Every feature cast is matched against this list, so it holds each
	   feature once, and no more of them than any real client has. */
	if (user_have_feature_cast_support(u, feature))
		return 1;
	if (list_size(u->feature_cast) >= USER_FEATURE_CAST_MAX)
		return 0;

	list_append(u->feature_cast, hub_strndup(feature, 4));
	return 1;
}

void user_clear_feature_cast_support(struct hub_user* u)
{
	if (u->feature_cast)
	{
		list_clear(u->feature_cast, hub_free_handle);
		list_destroy(u->feature_cast);
		u->feature_cast = 0;
	}
}

int user_is_logged_in(struct hub_user* user)
{
	if (user->state == state_normal)
		return 1;
	return 0;
}

int user_is_connecting(struct hub_user* user)
{
	if (user->state == state_protocol || user->state == state_identify || user->state == state_verify)
		return 1;
	return 0;
}

int user_is_protocol_negotiating(struct hub_user* user)
{
	if (user->state == state_protocol)
		return 1;
	return 0;
}

int user_is_disconnecting(struct hub_user* user)
{
	if (user->state == state_cleanup || user->state == state_disconnected)
		return 1;
	return 0;
}

int user_is_remote(struct hub_user* user)
{
	return user->origin_link != NULL;
}

int user_is_silent(struct hub_user* user, time_t now, int seconds)
{
	if (user_is_remote(user) || !user->connection)
		return 0;

	return difftime(now, net_con_get_last_recv(user->connection)) >= (double) seconds;
}

int user_keepalive_due(struct hub_user* user, time_t now, int interval)
{
	if (interval <= 0)
		return 0;

	if (user_is_remote(user) || !user->connection)
		return 0;

	if (!user_is_logged_in(user) || user_is_disconnecting(user))
		return 0;

	if (ioq_send_get_bytes(user->send_queue))
		return 0;

	return difftime(now, net_con_get_last_send(user->connection)) >= (double) interval;
}

struct hub_user* user_create_remote(struct hub_info* hub, struct hub_link* link, struct adc_message* info)
{
	struct hub_user* user;
	char* nick_raw;
	char* nick;
	char* cid;

	if (!info || !info->source)
		return NULL;

	nick_raw = adc_msg_get_named_argument(info, ADC_INF_FLAG_NICK);
	cid = adc_msg_get_named_argument(info, ADC_INF_FLAG_CLIENT_ID);
	if (!nick_raw || !cid || strlen(cid) != MAX_CID_LEN)
	{
		hub_free(nick_raw);
		hub_free(cid);
		return NULL;
	}
	nick = adc_msg_unescape(nick_raw);
	hub_free(nick_raw);
	if (!nick || strlen(nick) > MAX_NICK_LEN)
	{
		hub_free(nick);
		hub_free(cid);
		return NULL;
	}

	user = (struct hub_user*) hub_malloc_zero(sizeof(struct hub_user));
	if (!user)
	{
		hub_free(nick);
		hub_free(cid);
		return NULL;
	}

	user->hub = hub;
	user->origin_link = link;          /* marks the user as remote */
	user->connection = NULL;           /* no local socket */
	user->id.sid = info->source;       /* peer-assigned SID (peer's window) */
	memcpy(user->id.nick, nick, strlen(nick));
	user->id.nick[strlen(nick)] = 0;
	memcpy(user->id.cid, cid, MAX_CID_LEN);
	user->id.cid[MAX_CID_LEN] = 0;
	user->credentials = auth_cred_guest;
	user->info = adc_msg_incref(info); /* the BINF we re-broadcast locally */
	user->tm_connected = time(NULL);
	user->connection_id = next_connection_id();
	user_set_state(user, state_normal);

	hub_free(nick);
	hub_free(cid);
	return user;
}

int user_is_protected(struct hub_user* user)
{
	return auth_cred_is_protected(user->credentials);
}

/**
 * Returns 1 if a user is registered.
 * Only registered users will be let in if the hub is configured for registered
 * users only.
 */
int user_is_registered(struct hub_user* user)
{
	return auth_cred_is_registered(user->credentials);
}

void user_net_io_want_write(struct hub_user* user)
{
	net_con_update(user->connection, NET_EVENT_READ | NET_EVENT_WRITE);
}

void user_net_io_want_read(struct hub_user* user)
{
	net_con_update(user->connection, NET_EVENT_READ);
}

const char* user_get_quit_reason_string(enum user_quit_reason reason)
{
	switch (reason)
	{
		case quit_unknown:          return "unknown";        break;
		case quit_disconnected:     return "disconnected";   break;
		case quit_kicked:           return "kicked";         break;
		case quit_banned:           return "banned";         break;
		case quit_timeout:          return "timeout";        break;
		case quit_send_queue:       return "send queue";     break;
		case quit_memory_error:     return "out of memory";  break;
		case quit_socket_error:     return "socket error";   break;
		case quit_protocol_error:   return "protocol error"; break;
		case quit_logon_error:      return "login error";    break;
		case quit_update_error:     return "update error";   break;
		case quit_hub_disabled:     return "hub disabled";   break;
		case quit_ghost_timeout:    return "ghost";          break;
	}

	return "unknown";
}

const char* user_get_address(struct hub_user* user)
{
	return ip_convert_to_string(&user->id.addr);
}
