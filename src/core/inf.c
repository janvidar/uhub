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
#include "util/misc.h"
#include "util/tiger.h"
#include "adc/message.h"
#include "adc/sid.h"
#include "core/auth.h"
#include "core/config.h"
#include "core/eventid.h"
#include "core/eventqueue.h"
#include "core/hbri.h"
#include "core/hubevent.h"
#include "core/inf.h"
#include "core/link.h"
#include "core/plugininvoke.h"
#include "core/route.h"
#include "network/connection.h"
#include "core/usermanager.h"
#include "plugin_api/types.h"

/*
 * These flags can only be set by the hub.
 * Make sure we don't allow clients to specify these themselves.
 *
 * NOTE: Some of them are legacy ADC flags and no longer used, these
 * should be removed at some point in the future when functionality no
 * longer depend on them.
 */
static void remove_server_restricted_flags(struct adc_message* cmd)
{
	adc_msg_remove_named_argument(cmd, ADC_INF_FLAG_CLIENT_TYPE); /* Client type flag (CT, obsoletes BO, RG, OP, HU) */
	adc_msg_remove_named_argument(cmd, "BO"); /* Obsolete: bot flag (CT) */
	adc_msg_remove_named_argument(cmd, "RG"); /* Obsolete: registered user flag (CT) */
	adc_msg_remove_named_argument(cmd, "OP"); /* Obsolete: operator flag (CT) */
	adc_msg_remove_named_argument(cmd, "HU"); /* Obsolete: hub flag (CT) */
	adc_msg_remove_named_argument(cmd, "HI"); /* Obsolete: hidden user flag */
	adc_msg_remove_named_argument(cmd, "TO"); /* Client to client token - should not be seen here */
	adc_msg_remove_named_argument(cmd, ADC_INF_FLAG_REFERER);
}

static int set_feature_cast_supports(struct hub_user* u, struct adc_message* cmd)
{
	char *it, *tmp;

	if (adc_msg_has_named_argument(cmd, ADC_INF_FLAG_SUPPORT))
	{
		tmp = adc_msg_get_named_argument(cmd, ADC_INF_FLAG_SUPPORT);
		if (!tmp)
			return -1; /* OOM: leave SUPPORT flags unset; login still proceeds */

		user_clear_feature_cast_support(u);

		it = tmp;
		size_t len = strlen(it);
		while (len >= 4)
		{
			char feature[5];
			memcpy(feature, it, 4);
			feature[4] = '\0';
			user_set_feature_cast_support(u, feature);
			/* Skip 4 chars plus optional separator */
			if (len > 4)
			{
				it += 5;
				len -= 5;
			}
			else
			{
				break;
			}
		}
		hub_free(tmp);
	}
	return 0;
}


/*
 * The INF "SU" field is a comma-separated list of 4-character feature tokens
 * (e.g. "ADC0,TCP4,UDP4") that the hub re-broadcasts to other clients. Remove
 * one feature token from that list, rewriting the SU argument in place (or
 * removing it entirely if it becomes empty). Feature tokens contain no
 * ADC-special characters, so the rewritten value needs no re-escaping.
 *
 * Returns 1 if the feature was present (and removed), 0 otherwise.
 */
static int remove_support_feature(struct adc_message* cmd, const char* feature)
{
	char* su;
	char* out;
	char* rd;
	char* wr;
	int removed = 0;

	if (!adc_msg_has_named_argument(cmd, ADC_INF_FLAG_SUPPORT))
		return 0;

	su = adc_msg_get_named_argument(cmd, ADC_INF_FLAG_SUPPORT);
	if (!su)
		return 0;

	out = hub_malloc(strlen(su) + 1);
	if (!out)
	{
		hub_free(su);
		return 0;
	}

	wr = out;
	rd = su;
	while (*rd)
	{
		char* comma = strchr(rd, ',');
		size_t toklen = comma ? (size_t) (comma - rd) : strlen(rd);

		if (toklen == 4 && memcmp(rd, feature, 4) == 0)
		{
			removed = 1;
		}
		else if (toklen > 0)
		{
			if (wr != out)
				*wr++ = ',';
			memcpy(wr, rd, toklen);
			wr += toklen;
		}

		rd += toklen;
		if (*rd == ',')
			rd++;
	}
	*wr = '\0';

	if (removed)
	{
		if (*out)
			adc_msg_replace_named_argument(cmd, ADC_INF_FLAG_SUPPORT, out);
		else
			adc_msg_remove_named_argument(cmd, ADC_INF_FLAG_SUPPORT);
	}

	hub_free(su);
	hub_free(out);
	return removed;
}


static int check_hash_tiger(const char* cid, const char* pid)
{
	char x_pid[64];
	uint64_t raw_pid[8];   /* 64 bytes, naturally aligned for tiger() -- no type-pun */
	uint64_t tiger_res[3];

	memset(x_pid, 0, sizeof(x_pid));
	memset(raw_pid, 0, sizeof(raw_pid));

	base32_decode(pid, (unsigned char*) raw_pid, MAX_CID_LEN);
	tiger(raw_pid, TIGERSIZE, tiger_res);
	base32_encode((unsigned char*) tiger_res, TIGERSIZE, x_pid);
	x_pid[MAX_CID_LEN] = 0;
	if (strncasecmp(x_pid, cid, MAX_CID_LEN) == 0)
		return 1;
	return 0;
}


static int check_cid(struct hub_info* hub, struct hub_user* user, struct adc_message* cmd)
{
    (void) hub;
	size_t pos;
	char* cid = adc_msg_get_named_argument(cmd, ADC_INF_FLAG_CLIENT_ID);
	char* pid = adc_msg_get_named_argument(cmd, ADC_INF_FLAG_PRIVATE_ID);

	if (!cid || !pid)
	{
		hub_free(cid);
		hub_free(pid);
		return status_msg_error_no_memory;
	}

	if (strlen(cid) != MAX_CID_LEN)
	{
		hub_free(cid);
		hub_free(pid);
		return status_msg_inf_error_cid_invalid;
	}

	if (strlen(pid) != MAX_CID_LEN)
	{
		hub_free(cid);
		hub_free(pid);
		return status_msg_inf_error_pid_invalid;
	}

	for (pos = 0; pos < MAX_CID_LEN; pos++)
	{
		if (!is_valid_base32_char(cid[pos]))
		{
			hub_free(cid);
			hub_free(pid);
			return status_msg_inf_error_cid_invalid;
		}

		if (!is_valid_base32_char(pid[pos]))
		{
			hub_free(cid);
			hub_free(pid);
			return status_msg_inf_error_pid_invalid;
		}
	}

	if (!check_hash_tiger(cid, pid))
	{
		hub_free(cid);
		hub_free(pid);
		return status_msg_inf_error_cid_invalid;
	}

	/* Set the cid in the user object */
	memcpy(user->id.cid, cid, MAX_CID_LEN);
	user->id.cid[MAX_CID_LEN] = 0;

	hub_free(cid);
	hub_free(pid);
	return 0;
}


static int check_required_login_flags(struct hub_info* hub, struct hub_user* user, struct adc_message* cmd)
{
    (void) hub;
    (void) user;
    int num = 0;

	num = adc_msg_has_named_argument(cmd, ADC_INF_FLAG_CLIENT_ID);
	if (num != 1)
	{
		if (!num)
			return status_msg_inf_error_cid_missing;
		return status_msg_inf_error_cid_invalid;
	}

	num = adc_msg_has_named_argument(cmd, ADC_INF_FLAG_PRIVATE_ID);
	if (num != 1)
	{
		if (!num)
			return status_msg_inf_error_pid_missing;
		return status_msg_inf_error_pid_invalid;
	}

	num = adc_msg_has_named_argument(cmd, ADC_INF_FLAG_NICK);
	if (num != 1)
	{
		if (!num)
			return status_msg_inf_error_nick_missing;
		return status_msg_inf_error_nick_multiple;
	}
	return 0;
}


/**
 * This will check the ip address of the user, and
 * remove any wrong address, and replace it with the correct one
 * as seen by the hub.
 */
/*
 * @return 1 if cmd advertises a syntactically valid address in the given
 * protocol family. The address itself is not used; this only answers whether
 * the client claims connectivity over that family.
 */
static int check_network_secondary_ok(struct adc_message* cmd, int af)
{
	const char* flag = (af == AF_INET6) ? ADC_INF_FLAG_IPV6_ADDR : ADC_INF_FLAG_IPV4_ADDR;
	char* addr = adc_msg_get_named_argument(cmd, flag);
	int ok = addr && *addr && (af == AF_INET6 ? ip_is_valid_ipv6(addr) : ip_is_valid_ipv4(addr));
	hub_free(addr);
	return ok;
}

/*
 * When a logged-in HBRI client signals second-family connectivity in an INF
 * update, ask it to prove that over a secondary connection. Does nothing if
 * HBRI is disabled or the client does not support it. The advertised value is
 * only a trigger; the address itself comes from the validation connection.
 *
 * A re-challenge fires when the client advertises an address that differs from
 * the one currently published -- otherwise a roaming client's validated address
 * would be broadcast forever after it stopped being reachable. flag_hbri_want
 * throttles this: it is set here and cleared on a successful validation, so a
 * client that never completes one cannot trigger an ITCP per INF update.
 */
static void check_hbri_update(struct hub_info* hub, struct hub_user* user, struct adc_message* cmd)
{
	int sec_af;
	const char* flag;
	char* advertised;
	char* current;
	int is_new;

	if (!hbri_is_enabled(hub) || !user_flag_get(user, feature_hbri))
		return;

	sec_af = (user->id.addr.af == AF_INET) ? AF_INET6 : AF_INET;
	if (!check_network_secondary_ok(cmd, sec_af))
		return;

	/* Never validate the IPv4 address of a nat_override user: it is a trusted
	   claim precisely because the hub cannot observe a useful one, and a
	   validation would replace it with the observed address (see check_network). */
	if (sec_af == AF_INET && user_is_nat_override(user))
		return;

	if (user_flag_get(user, flag_hbri_want))
		return; /* a challenge is already outstanding */

	flag = (sec_af == AF_INET6) ? ADC_INF_FLAG_IPV6_ADDR : ADC_INF_FLAG_IPV4_ADDR;
	advertised = adc_msg_get_named_argument(cmd, flag);
	current = user->info ? adc_msg_get_named_argument(user->info, flag) : 0;

	is_new = advertised && *advertised && (!current || strcmp(advertised, current) != 0);

	hub_free(advertised);
	hub_free(current);

	if (is_new)
	{
		user_flag_set(user, flag_hbri_want);
		hbri_send_validation_request(hub, user);
	}
}

static int check_network(struct hub_info* hub, struct hub_user* user, struct adc_message* cmd)
{
	const char* address = user_get_address(user);

	/* Check for NAT override address */
	if (acl_is_ip_nat_override(hub->acl, address))
	{
		char* client_given_ip = adc_msg_get_named_argument(cmd, ADC_INF_FLAG_IPV4_ADDR);
		if (client_given_ip && strcmp(client_given_ip, "0.0.0.0") != 0 && ip_is_valid_ipv4(client_given_ip))
		{
			user_set_nat_override(user);

			/*
			 * nat_override trusts the client's IPv4 claim because the hub cannot
			 * observe anything better -- behind the same NAT it only ever sees the
			 * client's LAN address. That is a property of IPv4 behind NAT, not of
			 * the client, and it does not carry over to IPv6: there is no NAT
			 * there, and HBRI can observe the address on a validation connection.
			 * So still record the HBRI intent, and stash the secondary UDP port
			 * for the validation to pick up, exactly as the normal path below.
			 *
			 * Only ever for an IPv6 secondary. If the user reached us over IPv6,
			 * the secondary family is the very IPv4 address nat_override was
			 * configured to trust, and a validation would overwrite that claim
			 * with the observed address -- defeating the option.
			 */
			user->hbri_udp_port[0] = 0;
			if (user->id.addr.af == AF_INET && hbri_is_enabled(hub)
				&& user_flag_get(user, feature_hbri)
				&& check_network_secondary_ok(cmd, AF_INET6))
			{
				user_flag_set(user, flag_hbri_want);
				hbri_remember_udp_port(user, cmd, AF_INET6);
			}

			adc_msg_remove_named_argument(cmd, ADC_INF_FLAG_IPV6_ADDR);
			adc_msg_remove_named_argument(cmd, ADC_INF_FLAG_IPV6_UDP_PORT);
			hub_free(client_given_ip);
			return 0;
		}
		hub_free(client_given_ip);
	}

	/*
	 * Both advertised addresses are discarded and replaced with the one the hub
	 * observes. If the client signalled the other protocol family and supports
	 * HBRI, that intent is recorded as a flag; only a successful validation
	 * connection (see hbri.c) puts a second-family address in the INF.
	 */
	if (hbri_is_enabled(hub) && user_flag_get(user, feature_hbri)
		&& check_network_secondary_ok(cmd, (user->id.addr.af == AF_INET) ? AF_INET6 : AF_INET))
		user_flag_set(user, flag_hbri_want);

	adc_msg_remove_named_argument(cmd, ADC_INF_FLAG_IPV4_ADDR);
	adc_msg_remove_named_argument(cmd, ADC_INF_FLAG_IPV6_ADDR);

	/* The login INF is the client's full state, so an absent secondary U-flag
	   means "no port" rather than "unchanged": start from empty. */
	user->hbri_udp_port[0] = 0;

	if (user->id.addr.af == AF_INET)
	{
		hbri_remember_udp_port(user, cmd, AF_INET6);
		adc_msg_remove_named_argument(cmd, ADC_INF_FLAG_IPV6_UDP_PORT);
		adc_msg_add_named_argument(cmd, ADC_INF_FLAG_IPV4_ADDR, address);
	}
	else if (user->id.addr.af == AF_INET6)
	{
		hbri_remember_udp_port(user, cmd, AF_INET);
		adc_msg_remove_named_argument(cmd, ADC_INF_FLAG_IPV4_UDP_PORT);
		adc_msg_add_named_argument(cmd, ADC_INF_FLAG_IPV6_ADDR, address);
	}
	return 0;
}

/*
 * @return 1 if the hub currently publishes an address for family 'af' in the
 * user's INF. For the secondary family that means HBRI validation succeeded.
 */
static int have_address_for(struct hub_user* user, int af)
{
	const char* flag = (af == AF_INET6) ? ADC_INF_FLAG_IPV6_ADDR : ADC_INF_FLAG_IPV4_ADDR;
	char* current = user->info ? adc_msg_get_named_argument(user->info, flag) : 0;
	int have = current && *current;
	hub_free(current);
	return have;
}

/*
 * Post-login INF updates may not change the addresses the hub resolved at login.
 * The secondary family's UDP port may only be published once that family's
 * address has been proven over a validation connection; until then it is
 * remembered and stripped, so a later validation can pick it up.
 */
static void strip_network(struct hub_user* user, struct adc_message* cmd)
{
	int sec_af;
	const char* udp_flag;

	adc_msg_remove_named_argument(cmd, ADC_INF_FLAG_IPV6_ADDR);
	adc_msg_remove_named_argument(cmd, ADC_INF_FLAG_IPV4_ADDR);

	sec_af = (user->id.addr.af == AF_INET) ? AF_INET6
		: (user->id.addr.af == AF_INET6) ? AF_INET : -1;
	if (sec_af == -1)
		return;

	hbri_remember_udp_port(user, cmd, sec_af);

	/* Once the address is validated the client owns that port: it can only
	   redirect traffic to a different port on its own proven address. */
	if (have_address_for(user, sec_af))
		return;

	udp_flag = (sec_af == AF_INET6) ? ADC_INF_FLAG_IPV6_UDP_PORT : ADC_INF_FLAG_IPV4_UDP_PORT;
	adc_msg_remove_named_argument(cmd, udp_flag);
}

static int nick_length_ok(const char* nick)
{
	size_t length = strlen(nick);
	if (length <= 1)
	{
		return nick_invalid_short;
	}

	if (length > MAX_NICK_LEN)
	{
		return nick_invalid_long;
	}

	return nick_ok;
}


static int nick_bad_characters(const char* nick)
{
	const char* tmp;

	/* Nick must not start with a space */
	if (nick[0] == ' ')
		return nick_invalid_spaces;

	/* Reject ASCII control characters: values below 32 and DEL (0x7f). High
	   bytes (>= 0x80, the UTF-8 continuation/lead range) are left alone. */
	for (tmp = nick; *tmp; tmp++)
	{
		unsigned char c = (unsigned char) *tmp;
		if (c < 32 || c == 0x7f)
			return nick_invalid_bad_ascii;
	}

	return nick_ok;
}


static int nick_is_utf8(const char* nick)
{
	/*
	 * Nick should be valid utf-8, but
	 * perhaps we should check if the nick is unicode normalized?
	 */
	if (!is_valid_utf8(nick))
		return nick_invalid_bad_utf8;
	return nick_ok;
}


static int check_nick(struct hub_info* hub, struct hub_user* user, struct adc_message* cmd)
{
    (void) hub;
	char* nick;
	char* tmp;
	enum nick_status status;

	tmp = adc_msg_get_named_argument(cmd, ADC_INF_FLAG_NICK);
	if (!tmp) return 0;
	nick = adc_msg_unescape(tmp);
	hub_free(tmp); tmp = 0;
	if (!nick) return 0;

	status = nick_length_ok(nick);
	if (status != nick_ok)
	{
		hub_free(nick);
		if (status == nick_invalid_short)
			return status_msg_inf_error_nick_short;
		return status_msg_inf_error_nick_long;
	}

	status = nick_bad_characters(nick);
	if (status != nick_ok)
	{
		hub_free(nick);
		if (status == nick_invalid_spaces)
			return status_msg_inf_error_nick_spaces;
		return status_msg_inf_error_nick_bad_chars;
	}

	status = nick_is_utf8(nick);
	if (status != nick_ok)
	{
		hub_free(nick);
		return status_msg_inf_error_nick_not_utf8;
	}

	if (user_is_connecting(user))
	{
		memcpy(user->id.nick, nick, strlen(nick));
		user->id.nick[strlen(nick)] = 0;
	}

	hub_free(nick);
	return 0;
}


/*
 * Drop a colliding session that is a ghost rather than a live user, either
 * because its connection is already finished, or because the newcomer proved
 * the same identity (check_cid() only accepts a CID matching the tiger hash of
 * the presented PID) and the incumbent has been silent for `silence` seconds.
 * The quit is queued ahead of this login's join event, so the user manager is
 * clean by the time the new user is added (see hub_event_dispatcher).
 *
 * @return 1 if the user was evicted and the collision is resolved.
 */
static int evict_ghost(struct hub_info* hub, struct hub_user* incumbent, struct hub_user* user, int silence)
{
	int same_identity;

	if (user_is_remote(incumbent) || !incumbent->connection)
		return 0;

	same_identity = !strcmp(incumbent->id.cid, user->id.cid);

	if (!net_con_is_dead(incumbent->connection) &&
	    !(same_identity && user_is_silent(incumbent, net_get_time(), silence)))
		return 0;

	LOG_DEBUG("check_logged_in: evicting ghost session for %s (CID %s)", incumbent->id.nick, incumbent->id.cid);
	hub_disconnect_user(hub, incumbent, quit_ghost_timeout);
	return 1;
}

static int check_logged_in(struct hub_info* hub, struct hub_user* user, struct adc_message* cmd)
{
    (void) cmd;
	struct hub_user* lookup1 = uman_get_user_by_nick(hub->users, user->id.nick);
	struct hub_user* lookup2 = uman_get_user_by_cid(hub->users, user->id.cid);

	if (lookup1 == user)
	{
		return 0;
	}

	/* A live client is expected to be heard from at least as often as the hub
	   pokes it, so the keepalive interval doubles as the silence a ghost has to
	   have kept; with the keepalive disabled, fall back to how long TCP waits
	   before probing. */
	int silence = hub->config->keepalive_interval > 0 ? hub->config->keepalive_interval : KEEPALIVE_IDLE;

	if (lookup1 && evict_ghost(hub, lookup1, user, silence))
	{
		if (lookup2 == lookup1)
			lookup2 = NULL;
		lookup1 = NULL;
	}

	if (lookup2 && evict_ghost(hub, lookup2, user, silence))
		lookup2 = NULL;

	if (lookup1 || lookup2)
	{
		if (lookup1 == lookup2)
		{
			if (user_flag_get(lookup1, flag_choke))
			{
				LOG_DEBUG("check_logged_in: exact same user is already logged in, but likely ghost: %s", user->id.nick);

				// Old user unable to swallow data.
				// Disconnect the existing user, and allow new user to enter.
				hub_disconnect_user(hub, lookup1, quit_ghost_timeout);
			}
			else
			{
				LOG_DEBUG("check_logged_in: exact same user is already logged in: %s", user->id.nick);
				return status_msg_inf_error_cid_taken;
			}
		}
		else
		{
			if (lookup1)
			{
				LOG_DEBUG("check_logged_in: nickname is in use: %s", user->id.nick);
				return status_msg_inf_error_nick_taken;
			}
			else
			{
				LOG_DEBUG("check_logged_in: CID is in use: %s", user->id.cid);
				return status_msg_inf_error_cid_taken;
			}
		}
	}
	return 0;
}


/*
 * It is possible to do user-agent checking here.
 * But this is not something we want to do, and is deprecated in the ADC specification.
 * One should rather look at capabilities/features.
 */
static int check_user_agent(struct hub_info* hub, struct hub_user* user, struct adc_message* cmd)
{
    (void) hub;
	char* ua_name_encoded = 0;
	char* ua_version_encoded = 0;
	char* str = 0;
	size_t offset = 0;

	/* Get client user agent version */
	ua_name_encoded = adc_msg_get_named_argument(cmd, ADC_INF_FLAG_USER_AGENT_PRODUCT);
	ua_version_encoded = adc_msg_get_named_argument(cmd, ADC_INF_FLAG_USER_AGENT_VERSION);
	if (ua_name_encoded)
	{
		str = adc_msg_unescape(ua_name_encoded);
		if (str)
		{
			offset = MIN(strlen(str), MAX_UA_LEN);
			memcpy(user->id.user_agent, str, offset);
			hub_free(str);
		}
	}

	if (ua_version_encoded)
	{
		str = adc_msg_unescape(ua_version_encoded);
		if (str)
		{
			memcpy(user->id.user_agent + offset, str, MIN(strlen(str), MAX_UA_LEN - offset));
			hub_free(str);
		}
	}

	/* Ensure the user agent is NUL-terminated regardless of the memcpy lengths above. */
	user->id.user_agent[MAX_UA_LEN] = '\0';

	hub_free(ua_name_encoded);
	hub_free(ua_version_encoded);
	return 0;
}


static void set_ban_reason(struct hub_user* user, const char* reason)
{
	if (reason && *reason)
	{
		/* Truncation is intentional; copy an explicit length so the compiler
		 * does not read this as an accidentally unterminated strncpy. */
		size_t len = MIN(strlen(reason), sizeof(user->ban_reason) - 1);
		memcpy(user->ban_reason, reason, len);
		user->ban_reason[len] = '\0';
	}
	else
		user->ban_reason[0] = '\0';
}

static int check_acl(struct hub_info* hub, struct hub_user* user, struct adc_message* cmd)
{
	time_t now = time(NULL);
    (void) cmd;
	user->ban_reason[0] = '\0';

	if (acl_is_ip_banned(hub->acl, user_get_address(user)))
	{
		return status_msg_ban_permanently;
	}

	if (acl_is_cid_banned(hub->acl, user->id.cid))
	{
		set_ban_reason(user, acl_ban_reason(hub->acl, user->id.cid, NULL, now));
		return status_msg_ban_permanently;
	}

	if (acl_is_user_banned(hub->acl, user->id.nick))
	{
		set_ban_reason(user, acl_ban_reason(hub->acl, NULL, user->id.nick, now));
		return status_msg_ban_permanently;
	}

	/* Persisted bans held by a storage plugin (survive restart/reload, where the
	   in-memory ACL above is rebuilt from config only). The plugin reports the
	   ban's expiry so a still-active timed ban is shown as temporary with the
	   correct reconnect time, not as a permanent ban, plus its reason. */
	{
		time_t expiry = 0;
		char reason[MAX_BAN_REASON];
		reason[0] = '\0';
		if (plugin_is_banned(hub, user, &expiry, reason) == st_deny)
		{
			time_t remaining = expiry ? expiry - now : 0;
			set_ban_reason(user, reason);
			if (expiry && remaining > 0)
			{
				user->ban_reconnect_time = (int) remaining;
				return status_msg_ban_temporarily;
			}
			return status_msg_ban_permanently;
		}
	}

	/* Timed (expiring) runtime bans. Expired entries are purged by this call. */
	{
		time_t remaining = acl_timed_ban_remaining(hub->acl, user->id.cid, user->id.nick, now);
		if (remaining > 0)
		{
			set_ban_reason(user, acl_ban_reason(hub->acl, user->id.cid, user->id.nick, now));
			user->ban_reconnect_time = (int) remaining;
			return status_msg_ban_temporarily;
		}
	}

	if (acl_is_user_denied(hub->acl, user->id.nick))
	{
		return status_msg_inf_error_nick_restricted;
	}

	/* Policy plugins may dynamically restrict nicks / CIDs. */
	if (plugin_check_nick(hub, user->id.nick) == st_deny)
	{
		return status_msg_inf_error_nick_restricted;
	}

	if (plugin_check_cid(hub, user->id.cid) == st_deny)
	{
		return status_msg_inf_error_cid_invalid;
	}

	/* Late IP check: the user object and its resolved address are known now (the
	   early check at accept time only had the raw address), so plugins get a
	   second, user-aware chance to reject the connection. */
	if (plugin_check_ip_late(hub, user, &user->id.addr) == st_deny)
	{
		return status_msg_ban_permanently;
	}

	return 0;
}

static int check_limits(struct hub_info* hub, struct hub_user* user, struct adc_message* cmd)
{
	char* arg = adc_msg_get_named_argument(cmd, ADC_INF_FLAG_SHARED_SIZE);
	char* endptr;
	if (arg)
	{
		int64_t shared_size = strtoll(arg, &endptr, 10);
		if (endptr == arg || shared_size < 0)
			shared_size = 0;

		if (user_is_logged_in(user))
		{
			hub->users->shared_size  -= user->limits.shared_size;
			hub->users->shared_size  += shared_size;
		}
		user->limits.shared_size = shared_size;
		hub_free(arg);
		arg = 0;
	}

	arg = adc_msg_get_named_argument(cmd, ADC_INF_FLAG_SHARED_FILES);
	if (arg)
	{
		long shared_files = strtol(arg, &endptr, 10);
		if (endptr == arg || shared_files < 0 || shared_files > INT_MAX)
			shared_files = 0;

		if (user_is_logged_in(user))
		{
			hub->users->shared_files -= user->limits.shared_files;
			hub->users->shared_files += (int)shared_files;
		}
		user->limits.shared_files = (int)shared_files;
		hub_free(arg);
		arg = 0;
	}

	arg = adc_msg_get_named_argument(cmd, ADC_INF_FLAG_COUNT_HUB_NORMAL);
	if (arg)
	{
		long num = strtol(arg, &endptr, 10);
		if (endptr == arg || num < 0 || num > INT_MAX) num = 0;
		user->limits.hub_count_user = (int)num;
		hub_free(arg);
		arg = 0;
	}

	arg = adc_msg_get_named_argument(cmd, ADC_INF_FLAG_COUNT_HUB_REGISTER);
	if (arg)
	{
		long num = strtol(arg, &endptr, 10);
		if (endptr == arg || num < 0 || num > INT_MAX) num = 0;
		user->limits.hub_count_registered = (int)num;
		hub_free(arg);
		arg = 0;
	}

	arg = adc_msg_get_named_argument(cmd, ADC_INF_FLAG_COUNT_HUB_OPERATOR);
	if (arg)
	{
		long num = strtol(arg, &endptr, 10);
		if (endptr == arg || num < 0 || num > INT_MAX) num = 0;
		user->limits.hub_count_operator = (int)num;
		hub_free(arg);
		arg = 0;
	}

	arg = adc_msg_get_named_argument(cmd, ADC_INF_FLAG_UPLOAD_SLOTS);
	if (arg)
	{
		long num = strtol(arg, &endptr, 10);
		if (endptr == arg || num < 0 || num > INT_MAX) num = 0;
		user->limits.upload_slots = (int)num;
		hub_free(arg);
		arg = 0;
	}

	/* summarize total slots */
	user->limits.hub_count_total = user->limits.hub_count_user + user->limits.hub_count_registered + user->limits.hub_count_operator;

	if (!user_is_protected(user))
	{
		if (user->limits.shared_size < hub_get_min_share(hub) && hub_get_min_share(hub))
		{
			return status_msg_user_share_size_low;
		}

		if (user->limits.shared_size > hub_get_max_share(hub) && hub_get_max_share(hub))
		{
			return status_msg_user_share_size_high;
		}

		if ((user->limits.hub_count_user           > hub_get_max_hubs_user(hub)  && hub_get_max_hubs_user(hub)) ||
			(user->limits.hub_count_registered > hub_get_max_hubs_reg(hub)   && hub_get_max_hubs_reg(hub))  ||
			(user->limits.hub_count_operator   > hub_get_max_hubs_op(hub)    && hub_get_max_hubs_op(hub))   ||
			(user->limits.hub_count_total      > hub_get_max_hubs_total(hub) && hub_get_max_hubs_total(hub)))
		{
			return status_msg_user_hub_limit_high;
		}

		if ((user->limits.hub_count_user           < hub_get_min_hubs_user(hub)  && hub_get_min_hubs_user(hub)) ||
			(user->limits.hub_count_registered < hub_get_min_hubs_reg(hub)   && hub_get_min_hubs_reg(hub))  ||
			(user->limits.hub_count_operator   < hub_get_min_hubs_op(hub)    && hub_get_min_hubs_op(hub)))
		{
			return status_msg_user_hub_limit_low;
		}

		if (user->limits.upload_slots < hub_get_min_slots(hub) && hub_get_min_slots(hub))
		{
			return status_msg_user_slots_low;
		}

		if (user->limits.upload_slots > hub_get_max_slots(hub) && hub_get_max_slots(hub))
		{
			return status_msg_user_slots_high;
		}
	}
	return 0;
}

/*
 * Set the expected credentials. Returns 1 if authentication is needed, 0 if
 * not, or a (negative) status_msg_* code if the nick may not log in at all:
 * an auth plugin refused it (e.g. one with "exclusive" set, for a nick it does
 * not hold), or, on an auth_proxy slave, the master did.
 */
static int set_credentials(struct hub_info* hub, struct hub_user* user, struct adc_message* cmd)
{
	int ret = 0;

	if (hub->config->auth_proxy)
	{
		/* Slave: the credential was resolved by the master (LACR). A non-guest
		   credential means the account is registered and must prove a password
		   (verified via the master in hub_handle_password); "none" means the
		   master refused the nick. With no master reachable the query was never
		   sent, and nobody can say whether the nick is registered: refuse, or
		   a guest could use it without its password. */
		if (!user->auth_proxy_resolved)
			return status_msg_auth_unavailable;
		user->credentials = user->auth_proxy_cred;
		if (user->credentials == auth_cred_none)
			return status_msg_hub_registered_users_only;
		ret = (user->credentials > auth_cred_guest) ? 1 : 0;
	}
	else
	{
		/* Ask the plugins directly rather than through acl_get_access_info(),
		   which cannot tell "refused" from "unknown" -- and a refusal must not
		   turn into a guest login. */
		struct auth_info info;
		plugin_st status;
		memset(&info, 0, sizeof(info));
		status = plugin_auth_get_user(hub, user->id.nick, &info);
		if (status == st_allow)
		{
			user->credentials = info.credentials;
			ret = 1;
		}
		else if (status == st_deny)
		{
			return status_msg_hub_registered_users_only;
		}
		else
		{
			user->credentials = auth_cred_guest;
		}
	}

	switch (user->credentials)
	{
		case auth_cred_none:
			break;

		case auth_cred_bot:
			adc_msg_add_argument(cmd, ADC_INF_FLAG_CLIENT_TYPE ADC_CLIENT_TYPE_BOT);
			break;

		case auth_cred_ubot:
			adc_msg_add_argument(cmd, ADC_INF_FLAG_CLIENT_TYPE ADC_CLIENT_TYPE_BOT);
			break;

		case auth_cred_guest:
			/* Nothing to be added to the info message */
			break;

		case auth_cred_user:
			adc_msg_add_argument(cmd, ADC_INF_FLAG_CLIENT_TYPE ADC_CLIENT_TYPE_REGISTERED_USER);
			break;

		case auth_cred_operator:
			adc_msg_add_argument(cmd, ADC_INF_FLAG_CLIENT_TYPE ADC_CLIENT_TYPE_OPERATOR);
			break;

		case auth_cred_opbot:
			adc_msg_add_argument(cmd, ADC_INF_FLAG_CLIENT_TYPE ADC_CLIENT_TYPE_HUBBOT);
			break;

		case auth_cred_opubot:
			adc_msg_add_argument(cmd, ADC_INF_FLAG_CLIENT_TYPE ADC_CLIENT_TYPE_HUBBOT);
			break;

		case auth_cred_super:
			adc_msg_add_argument(cmd, ADC_INF_FLAG_CLIENT_TYPE ADC_CLIENT_TYPE_SUPER_USER);
			break;

		case auth_cred_admin:
			adc_msg_add_argument(cmd, ADC_INF_FLAG_CLIENT_TYPE ADC_CLIENT_TYPE_ADMIN);
			break;

		case auth_cred_link:
			break;
 	}

	return ret;
}



static int check_is_hub_full(struct hub_info* hub, struct hub_user* user)
{
	/*
	 * If hub is full, don't let users in, but we still want to allow
	 * operators and admins to enter the hub.
	 */
	if (hub->config->max_users && hub->users->count >= (size_t) hub->config->max_users && !user_is_protected(user))
	{
		return 1;
	}
	return 0;
}


static int check_registered_users_only(struct hub_info* hub, struct hub_user* user)
{
	if (hub->config->registered_users_only && !user_is_registered(user))
	{
		return 1;
	}
	return 0;
}

/*
 * HIS0's HT is between the client and this hub: how far into main chat it has
 * read, which no one else is told. Read from the login INF only, and only where
 * HIS0 was agreed; taken out of every INF either way, before it can be relayed.
 */
static void take_history_time(struct hub_user* user, struct adc_message* cmd)
{
	char* value;
	time_t now;

	if (!adc_msg_has_named_argument(cmd, ADC_INF_FLAG_HISTORY_TIME))
		return;

	value = adc_msg_get_named_argument(cmd, ADC_INF_FLAG_HISTORY_TIME);
	adc_msg_remove_named_argument(cmd, ADC_INF_FLAG_HISTORY_TIME);

	if (value && user_is_connecting(user) && user_flag_get(user, feature_his0)
		&& *value && strlen(value) <= 19 && strspn(value, "0123456789") == strlen(value))
	{
		/* One from the future is not a time this hub could have said anything at. */
		unsigned long long at = strtoull(value, NULL, 10);
		now = net_get_time();
		if (now > 0 && at <= (unsigned long long) now)
			user->history_since = (time_t) at;
	}
	hub_free(value);
}

int hub_handle_info_common(struct hub_user* user, struct adc_message* cmd)
{
	/* One value for each field, or the hub would check one and others use another.
	   A login that repeats its identity is left for the login checks to refuse. */
	adc_msg_clean_arguments(cmd, 1, user_is_connecting(user)
		? ADC_INF_FLAG_NICK ADC_INF_FLAG_CLIENT_ID ADC_INF_FLAG_PRIVATE_ID : "");

	/* Remove server restricted flags */
	remove_server_restricted_flags(cmd);
	take_history_time(user, cmd);

	/*
	 * ADCS in the support cast advertises that the client accepts TLS
	 * client-to-client connections. ADC0 is the same claim in the spelling that
	 * predates ADCS 1.0 -- which is why the protocol string is still
	 * "ADCS/0.10" -- and much of the installed base still sends it, so both are
	 * understood.
	 *
	 * Both are also gated: only a client whose own hub connection is confirmed
	 * TLS may advertise either, otherwise it is stripped rather than
	 * re-broadcast. Fail closed, and strip both spellings -- gating one and not
	 * the other would leave the claim reachable under its other name.
	 */
	if (!(user->connection && net_con_is_ssl(user->connection)))
	{
		int stripped = remove_support_feature(cmd, "ADCS");
		stripped |= remove_support_feature(cmd, "ADC0");

		/*
		 * Worth saying out loud, and at a level a release build prints: from
		 * here on no other client can tell this one does encrypted transfers,
		 * so peers that insist on them refuse it and peers that do not will
		 * offer it plain ADC/1.0. A client connecting over adc:// to a hub that
		 * also serves adcs:// is the common way into this, and the resulting
		 * "why can I not download from that user" is otherwise unanswerable
		 * from either end.
		 */
		if (stripped)
			LOG_INFO("%s advertised encrypted client connections (ADCS/ADC0) over a plaintext "
				"hub connection; stripped. Transfers with this user will be arranged as "
				"plain ADC/1.0.",
				user->id.nick[0] ? user->id.nick : "a user still logging in");
	}

	/* Update/set the feature cast flags. */
	set_feature_cast_supports(user, cmd);

	return 0;
}

static int hub_handle_info_low_bandwidth(struct hub_info* hub, struct hub_user* user, struct adc_message* cmd)
{
    (void) user;

	if (hub->config->low_bandwidth_mode)
	{
		adc_msg_remove_named_argument(cmd, ADC_INF_FLAG_USER_AGENT_VERSION);
		adc_msg_remove_named_argument(cmd, ADC_INF_FLAG_USER_AGENT_PRODUCT);
		adc_msg_remove_named_argument(cmd, ADC_INF_FLAG_SHARED_FILES);
		adc_msg_remove_named_argument(cmd, ADC_INF_FLAG_COUNT_HUB_NORMAL);
		adc_msg_remove_named_argument(cmd, ADC_INF_FLAG_COUNT_HUB_REGISTER);
		adc_msg_remove_named_argument(cmd, ADC_INF_FLAG_COUNT_HUB_OPERATOR);
		adc_msg_remove_named_argument(cmd, ADC_INF_FLAG_UPLOAD_SPEED);
		adc_msg_remove_named_argument(cmd, ADC_INF_FLAG_DOWNLOAD_SPEED);
		adc_msg_remove_named_argument(cmd, ADC_INF_FLAG_AUTO_SLOTS);
		adc_msg_remove_named_argument(cmd, ADC_INF_FLAG_AUTO_SLOTS_MAX);
		adc_msg_remove_named_argument(cmd, ADC_INF_FLAG_AWAY);
		adc_msg_remove_named_argument(cmd, ADC_INF_FLAG_DESCRIPTION);
		adc_msg_remove_named_argument(cmd, ADC_INF_FLAG_EMAIL);
	}

	return 0;
}

#define INF_CHECK(FUNC, HUB, USER, CMD) \
	do { \
		int ret = FUNC(HUB, USER, CMD); \
		if (ret < 0) \
			return ret; \
	} while(0)

static int hub_perform_login_checks(struct hub_info* hub, struct hub_user* user, struct adc_message* cmd)
{
	/* Make syntax checks.  */
	INF_CHECK(check_required_login_flags, hub, user, cmd);
	INF_CHECK(check_cid,                  hub, user, cmd);
	INF_CHECK(check_nick,                 hub, user, cmd);
	INF_CHECK(check_network,              hub, user, cmd);
	INF_CHECK(check_user_agent,           hub, user, cmd);
	INF_CHECK(check_acl,                  hub, user, cmd);
	INF_CHECK(check_logged_in,            hub, user, cmd);
	return 0;
}

/**
 * Perform additional INF checks used at time of login.
 *
 * @return 0 if success, <0 if error, >0 if authentication needed.
 */
int hub_handle_info_login(struct hub_info* hub, struct hub_user* user, struct adc_message* cmd)
{
	int code = 0;

	INF_CHECK(hub_perform_login_checks, hub, user, cmd);

	/* Private ID must never be broadcasted - drop it! */
	adc_msg_remove_named_argument(cmd, ADC_INF_FLAG_PRIVATE_ID);

	code = set_credentials(hub, user, cmd);
	if (code < 0)
		return code;

	/* Note: this must be done *after* set_credentials. */
	if (check_is_hub_full(hub, user))
	{
		return status_msg_hub_full;
	}

	if (check_registered_users_only(hub, user))
	{
		return status_msg_hub_registered_users_only;
	}

	INF_CHECK(check_limits, hub, user, cmd);

	/* strip off stuff if low_bandwidth_mode is enabled */
	hub_handle_info_low_bandwidth(hub, user, cmd);

	/* Set initial user info */
	user_set_info(user, cmd);

	return code;
}

/*
 * Run the login checks for a connecting user's BINF and either fail the login
 * or post the join event. Takes ownership of cmd (frees it). Factored so it can
 * be invoked both inline and when resuming a master-proxied login.
 */
int hub_complete_inf_login(struct hub_info* hub, struct hub_user* user, struct adc_message* cmd)
{
	int ret = hub_handle_info_login(hub, user, cmd);
	if (ret < 0)
	{
		on_login_failure(hub, user, ret);
		adc_msg_free(cmd);
		return -1;
	}
	else
	{
		struct event_data post;
		memset(&post, 0, sizeof(post));
		post.id    = UHUB_EVENT_USER_JOIN;
		post.ptr   = user;
		post.flags = ret; /* 0 - all OK, 1 - need authentication */
		event_queue_post(hub->queue, &post);
		adc_msg_free(cmd);
		return 0;
	}
}

/*
 * Master-slave auth: the master replied (LACR) with this nick's credential.
 * Record it and resume the paused login using the held BINF.
 */
void hub_auth_proxy_resolve(struct hub_info* hub, struct hub_user* user, enum auth_credentials cred)
{
	struct adc_message* inf = user->auth_pending_inf;
	user->auth_proxy_cred = cred;
	user->auth_proxy_resolved = 1;
	user->auth_pending_inf = NULL;
	if (inf)
		hub_complete_inf_login(hub, user, inf); /* takes ownership */
}

/*
 * Whether a logged-in user may take this nick: it has to pass what a login under
 * it would, short of asking for a password. A registered nick needs one, so it is
 * out of reach unless it is the user's own in another spelling.
 */
static int nick_change_ok(struct hub_info* hub, const struct hub_user* user, const char* nick)
{
	/* A copy, since the user is indexed by the nick it has. */
	struct hub_user as = *user;
	struct auth_info info;

	memcpy(as.id.nick, nick, strlen(nick) + 1);
	if (check_acl(hub, &as, NULL) < 0)
		return 0;

	if (strcasecmp(user->id.nick, nick) == 0)
		return 1;

	/* Only the master knows which nicks are registered. */
	if (hub->config->auth_proxy)
		return 0;

	memset(&info, 0, sizeof(info));
	return plugin_auth_get_user(hub, nick, &info) == st_default;
}

/*
 * If user is in the connecting state, we need to do fairly
 * strict checking of all arguments.
 * This means we disconnect users when they provide invalid data
 * during the login sequence.
 * When users are merely updating their data after successful login
 * we can just ignore any invalid data and not broadcast it.
 *
 * The data we need to check is:
 * - nick name (valid, not taken, etc)
 * - CID/PID (valid, not taken, etc).
 * - IP addresses (IPv4 and IPv6)
 */
int hub_handle_info(struct hub_info* hub, struct hub_user* user, const struct adc_message* cmd_unmodified)
{
	int ret;
	struct adc_message* cmd = adc_msg_copy(cmd_unmodified);
	if (!cmd) return -1; /* OOM */

	cmd->priority = 1;

	hub_handle_info_common(user, cmd);

	/* If user is logging in, perform more checks,
	   otherwise only a few things need to be checked.
	 */
	if (user_is_connecting(user))
	{
		/*
		 * Don't allow the user to send multiple INF messages in this stage!
		 * Since that can have serious side-effects.
		 *
		 * user->info is not set until the login completes, so during an
		 * auth_proxy login pause (waiting for the master's LACR) it stays NULL.
		 * auth_pending_inf, held only for that window, is what rejects a second
		 * BINF then -- otherwise each repeat would fire another master auth
		 * query (amplification) and leak the previously held BINF copy.
		 */
		if (user->info || user->auth_pending_inf)
		{
			adc_msg_free(cmd);
			return 0;
		}

		/*
		 * Master-slave auth: a slave holds no accounts, so it must ask the
		 * master whether this nick is registered before deciding to challenge.
		 * Pause the login (holding the BINF) until the master replies (LACR),
		 * at which point hub_auth_proxy_resolve() resumes it. If there is no
		 * master link, fall through: the login checks refuse the login.
		 */
		if (hub->config->auth_proxy && !user->auth_proxy_resolved)
		{
			/* Validate the nick before it goes anywhere near the master link:
			   it is decoded from the BINF, so an escaped "\n" in it is a real
			   newline by now, and the master would run whatever follows as a
			   command from a trusted hub. check_nick() also stores the result
			   on the user (the login checks repeat it harmlessly). */
			int sent;
			ret = check_required_login_flags(hub, user, cmd);
			if (ret == 0)
				ret = check_nick(hub, user, cmd);
			if (ret < 0)
			{
				on_login_failure(hub, user, ret);
				adc_msg_free(cmd);
				return -1;
			}
			sent = link_auth_query(hub, user, user->id.nick);
			if (sent)
			{
				user->auth_pending_inf = adc_msg_copy(cmd);
				adc_msg_free(cmd);
				return 0;
			}
		}

		return hub_complete_inf_login(hub, user, cmd);
	}
	else
	{
		/* These must not be allowed updated, let's remove them! */
		adc_msg_remove_named_argument(cmd, ADC_INF_FLAG_PRIVATE_ID);
		adc_msg_remove_named_argument(cmd, ADC_INF_FLAG_CLIENT_ID);

		/* Before anything in the update takes effect: ignore all of it or none. */
		if (!user_info_update_fits(hub, user, cmd))
		{
			LOG_DEBUG("Ignoring an INF update from %s: the INF would grow too large", sid_to_string(user->id.sid));
			adc_msg_free(cmd);
			return 0;
		}

		/*
		 * Post-login nick changes are disabled by default: the NI is stripped so
		 * it is neither applied nor relayed. A plugin may opt one in per-change by
		 * returning st_allow from on_change_nick, but only after the new nick has
		 * passed the same checks as at login (see nick_change_ok) and does not
		 * collide with another user. On success the nick is re-indexed and the NI
		 * is kept so it is applied (user_update_info) and broadcast. Local scope
		 * only -- cluster nick uniqueness across linked hubs is not consulted here.
		 */
		if (adc_msg_has_named_argument(cmd, ADC_INF_FLAG_NICK))
		{
			int applied = 0;
			char* enc = adc_msg_get_named_argument(cmd, ADC_INF_FLAG_NICK);
			char* new_nick = enc ? adc_msg_unescape(enc) : NULL;
			hub_free(enc);

			if (new_nick
				&& nick_length_ok(new_nick) == nick_ok
				&& nick_bad_characters(new_nick) == nick_ok
				&& nick_is_utf8(new_nick) == nick_ok
				&& nick_change_ok(hub, user, new_nick)
				&& plugin_change_nick(hub, user, new_nick) == st_allow
				&& uman_change_nick(hub->users, user, new_nick) == 0)
			{
				applied = 1;
				on_nick_change(hub, user, new_nick);
			}

			hub_free(new_nick);

			if (!applied)
				adc_msg_remove_named_argument(cmd, ADC_INF_FLAG_NICK);
		}

		ret = check_limits(hub, user, cmd);
		if (ret < 0)
		{
			on_update_failure(hub, user, ret);
			adc_msg_free(cmd);
			return -1;
		}

		/*
		 * HBRI: a logged-in dual-stack client may add or change its
		 * second-family address in an update. The address itself is stripped
		 * from the broadcast below (clients cannot change their IP via an
		 * update), but if it is new we ask the client to prove it; on success
		 * it is broadcast as a validated update. This is detected before
		 * strip_network() removes the address.
		 */
		check_hbri_update(hub, user, cmd);

		strip_network(user, cmd);
		hub_handle_info_low_bandwidth(hub, user, cmd);

		user_update_info(user, cmd);

		if (!adc_msg_is_empty(cmd))
		{
			route_message(hub, user, cmd);
			/* Propagate the updated INF to linked hubs. */
			link_broadcast_local_inf(hub, user);
		}

		adc_msg_free(cmd);
	}

	return 0;
}
