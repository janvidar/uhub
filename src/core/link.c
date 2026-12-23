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
#include <limits.h>
#include <openssl/evp.h>
#include <openssl/hmac.h>
#include <openssl/rand.h>
#include "util/memory.h"
#include "util/misc.h"
#include "util/tiger.h"
#include "adc/adctypes.h"
#include "core/link.h"

static int link_const_time_equal(const char* a, const char* b, size_t len)
{
	unsigned char diff = 0;
	size_t i;
	for (i = 0; i < len; i++)
		diff |= (unsigned char) (a[i] ^ b[i]);
	return diff == 0;
}

int link_nonce_valid(const char* nonce)
{
	return nonce && strlen(nonce) == LINK_NONCE_LEN &&
		strspn(nonce, "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567") == LINK_NONCE_LEN;
}

void link_auth_response(const char* secret, const char* client_nonce,
	const char* server_nonce, int from_client, char* out)
{
	unsigned char mac[EVP_MAX_MD_SIZE];
	unsigned int mac_len = 0;
	char context[128];
	size_t sl = secret ? strlen(secret) : 0;
	int n;

	out[0] = 0;
	if (!sl || sl > INT_MAX || !link_nonce_valid(client_nonce) ||
		!link_nonce_valid(server_nonce) || strcmp(client_nonce, server_nonce) == 0)
		return;

	/* The sender's role and both nonces are bound in, so a response can be
	   neither reflected back to its author nor replayed into another session. */
	n = snprintf(context, sizeof(context), "uhub-link-v2 %c %s %s",
		from_client ? 'C' : 'S', client_nonce, server_nonce);
	if (n <= 0 || n >= (int) sizeof(context))
		return;
	if (!HMAC(EVP_sha256(), secret, (int) sl, (const unsigned char*) context,
			(size_t) n, mac, &mac_len) || mac_len < LINK_AUTH_MAC_BYTES)
		return;

	base32_encode(mac, LINK_AUTH_MAC_BYTES, out);
	out[LINK_AUTH_RESPONSE_LEN] = 0;
}

int link_auth_verify(const char* secret, const char* client_nonce,
	const char* server_nonce, int from_client, const char* response)
{
	char expected[LINK_AUTH_RESPONSE_LEN + 1];

	if (!response || strlen(response) != LINK_AUTH_RESPONSE_LEN)
		return 0;

	link_auth_response(secret, client_nonce, server_nonce, from_client, expected);
	return expected[0] &&
		link_const_time_equal(response, expected, LINK_AUTH_RESPONSE_LEN);
}

int link_make_nonce(char* out)
{
	unsigned char raw[TIGERSIZE];

	if (RAND_bytes(raw, sizeof(raw)) != 1)
	{
		out[0] = 0;
		return 0;
	}
	base32_encode(raw, TIGERSIZE, out);
	out[LINK_NONCE_LEN] = 0;
	return 1;
}

/* ------------------------------------------------------------------------- *
 * Networked link handshake (B1b).
 *
 * Links reuse the normal hub port: the connecting hub sends "LCHA <nonce>" as
 * its first bytes, which probe.c detects (like HSUP/TLS) and hands to
 * link_accept(). Both sides then run a role-bound mutual challenge-response:
 *
 *   ->  LCHA <nonce>        (each side challenges the other)
 *   <-  LRES <response>     HMAC over the sender's role and both nonces
 *   <-  LACK                sent once we have verified the peer's LRES
 *
 * A side is "established" once it has both verified the peer's LRES (the peer
 * knows the secret) and received the peer's LACK (the peer verified ours).
 * Each side accepts exactly one LCHA, then one valid LRES, then one LACK; any
 * other order, a repeat, or a handshake message after establishment closes the
 * link. Without that, a peer could replay our own challenge back to us and
 * have us compute the answer it then presents as its own.
 * ------------------------------------------------------------------------- */

#include <stdarg.h>
#include <stdlib.h>
#include "util/log.h"
#include "util/list.h"
#include "adc/message.h"
#include "adc/sid.h"
#include "network/connection.h"
#include "network/network.h"
#include "network/ipcalc.h"
#include "network/timeout.h"
#ifndef WINSOCK
#include <sys/un.h>   /* Unix-domain worker links; POSIX only (see UDS section) */
#endif
#include <unistd.h>
#include "uhub_limits.h"
#include "core/config.h"
#include "core/hub.h"
#include "core/inf.h"
#include "core/user.h"
#include "core/usermanager.h"
#include "core/route.h"
#include "core/auth.h"
#include "core/plugininvoke.h"
#include "util/credentials.h"
#include "plugin_api/types.h"

/* Longest handshake line, and the size of the lines this file formats itself. */
#define LINK_RECV_MAX 1024

/* Longest line on an established link, newline included: anything a client can
   say (max_recv_buffer is capped at MAX_RECV_BUF), plus the link command in
   front of it and the fields the hub adds. Fixed rather than taken from the
   configuration, since the two ends may be configured differently. */
#define LINK_LINE_MAX (MAX_RECV_BUF + 256)

/* Receive buffer of an established link: a partial line of the longest kind,
   and still room for a whole TLS record. */
#define LINK_RECV_BUF (LINK_LINE_MAX + 16384)

/* A peer that leaves more than this unread is given up on. The roster of a
   large hub goes out in one burst, so the limit also grows with the hub (see
   link_send_limit). */
#define LINK_SEND_MAX (8 * 1024 * 1024)

#define LINK_TIMEOUT  30

/* Seconds before a failed or lost outbound link is tried again. The delay
   doubles up to the maximum, and starts over once a link has stayed up for
   LINK_STABLE seconds: a link that is refused right after the handshake
   counts as a failure. */
#define LINK_RETRY_MIN 1
#define LINK_RETRY_MAX 60
#define LINK_STABLE    60

enum link_state
{
	link_state_handshake,
	link_state_established,
};

/* Bytes waiting to be written: data[pos..len). */
struct link_buf
{
	char* data;
	size_t pos;
	size_t len;
	size_t cap;
};

/* One entry of link_peer: where to dial, and when to try again. */
struct link_peer
{
	struct hub_info* hub;
	char* address;
	int delay;                              /* seconds before the next retry */
	uint64_t instance;                      /* the hub that last answered there, 0 = unknown */
	char key[80];                           /* and its link key; empty for a Unix socket */
	struct timeout_evt retry;
};

struct hub_link
{
	struct hub_info* hub;
	struct net_connection* connection;
	struct net_connect_handle* connect_job; /* outbound only, while connecting */
	enum link_state state;
	int is_client;                          /* 1 = we initiated, 0 = we accepted */
	int peer_verified;                      /* we verified the peer's LRES */
	int got_ok;                             /* we received the peer's LACK */
	char nonce[LINK_NONCE_LEN + 1];         /* the challenge WE sent */
	char peer_nonce[LINK_NONCE_LEN + 1];    /* the challenge the peer sent us */
	char* recvbuf;
	size_t recvcap;                         /* LINK_RECV_MAX, then LINK_RECV_BUF once established */
	size_t recvlen;
	struct link_buf sending;                /* being written; a blocked TLS write is retried from the same bytes */
	struct link_buf queued;                 /* what follows it */
	int want_write;                         /* waiting for the socket to take more */
	int broken;                             /* a write failed: nothing more is sent, and the link is about to close */
	struct link_peer* peer;                 /* outbound: the link_peer entry this link was dialled for */
	uint64_t peer_instance;                 /* the peer's instance id from its LACK, 0 = not given */
	time_t established;                     /* when the handshake completed */
	char* peer_desc;                        /* for logging */
	int granted_node_id;                    /* coordinator side: window index granted to this link, or -1 */
	int window_requested;                   /* member side: we sent LWRQ here and await LWIN */
	int tls_pending;                        /* outbound: TLS handshake under way, LCHA not sent yet */
	char peer_key[80];                      /* TCP links: the peer's link key, once checked against link_keys */
	char secret[LINK_TLS_SECRET_LEN + 1];   /* TCP links: the handshake key, exported from this TLS session; empty = link_secret */
};

/* All active links (singleton hub), for teardown. */
static struct linked_list* g_links = 0;

/* The peers we dial (struct link_peer), for as long as linking runs. */
static struct linked_list* g_link_peers = 0;

/* Random id of this running hub, sent in LACK. Two links with the same one
   lead to the same hub. */
static uint64_t g_instance = 0;

/* Slave side of master-slave auth: connecting users whose login is paused
   awaiting a master reply (LACR/LVRS), found by SID when the reply arrives. */
static struct linked_list* g_auth_pending = 0;
static struct hub_user* link_auth_pending_take(struct hub_link* link, const char* tagstr);
static void link_auth_pending_fail(struct hub_link* link);
static struct hub_link* link_master(void);

/* Coordinator side (this hub is node 0 of a cluster): bitmap of which window
   indices [0, g_win_count) are in use, so we can lease free windows to members
   that connect with node_id = -1. NULL on a non-coordinator. */
static char* g_win_used = 0;
static int   g_win_count = 0;

/* Reserve the lowest free window index (>0; 0 is the coordinator's own); mark it
   used and return it, or -1 if the cluster is full / we are not a coordinator. */
static int link_grant_window(void)
{
	int i;
	if (!g_win_used)
		return -1;
	for (i = 1; i < g_win_count; i++)
	{
		if (!g_win_used[i])
		{
			g_win_used[i] = 1;
			return i;
		}
	}
	return -1;
}

/* The index of the leasable window that is exactly [lo, hi], or -1. Window 0
   is the coordinator's own and never leased. */
static int link_window_index(unsigned long lo, unsigned long hi)
{
	sid_t w;
	unsigned long idx;
	if (!g_win_used || g_win_count < 2)
		return -1;
	w = SID_MAX / (sid_t) g_win_count;
	idx = lo / w;
	if (idx < 1 || idx >= (unsigned long) g_win_count)
		return -1;
	if (lo != idx * w || hi != idx * w + w - 1)
		return -1;
	return (int) idx;
}

static void link_release_window(int idx)
{
	if (g_win_used && idx > 0 && idx < g_win_count)
		g_win_used[idx] = 0;
}

/* Coordinator election: each participating node has an election id -- 0 for a
   forced coordinator (node_id == 0), a random value for an electing node
   (node_id == -1). On each link the lower id wins and coordinates; the loser
   leases. g_window_set is 1 once this node holds a usable SID window. */
static uint64_t g_election_id = 0;
static int      g_window_set  = 0;
static int      g_window_leased = 0; /* our window came from a coordinator: we are a member */
static unsigned long g_lease_lo = 0;  /* the leased window, while g_window_leased */
static unsigned long g_lease_hi = 0;

/* This node won the election: ensure it owns window 0 and can grant windows. */
static void link_become_coordinator(struct hub_info* hub)
{
	int n = hub->config->node_count;
	if (n < 2)
		n = 2;

	if (!g_win_used)
	{
		g_win_count = n;
		g_win_used = (char*) hub_malloc_zero((size_t) g_win_count);
		if (g_win_used)
			g_win_used[0] = 1; /* window 0 is the coordinator's own */
	}
	if (!g_window_set)
	{
		/* We were pending (node_id = -1): claim window 0 for ourselves. */
		sid_t w = SID_MAX / (sid_t) g_win_count;
		uman_set_sid_window(hub->users, 1, w - 1);
		g_window_set = 1;
	}
	LOG_INFO("link: won SID-window election -> coordinator (window 0 of %d)", g_win_count);
}

static int  link_begin_handshake(struct hub_link* link);
static int  link_tls_authenticate(struct hub_link* link);
static void link_send_inf(struct hub_link* link, struct hub_user* user);
static void link_send_roster(struct hub_link* link);
static void link_handle_remote_inf(struct hub_link* link, const char* binf);
static void link_handle_remote_quit(struct hub_link* link, const char* sidstr);
static void link_handle_route(struct hub_link* link, const char* adcstr);
static void link_remove_remote_users(struct hub_link* link);
static void link_peer_retry(struct link_peer* peer, int was_stable);

static void link_disconnect(struct hub_link* link)
{
	struct link_peer* peer = link->peer;
	int was_stable = link->state == link_state_established
		&& net_get_time() - link->established >= LINK_STABLE;

	/* Nothing more goes out here: what follows tells our clients about the
	   users that are lost, and must not write to this peer. */
	link->broken = 1;

	/* Netsplit: drop every remote user we learned over this link before the
	   link struct goes away, telling local clients those users have quit. */
	link_remove_remote_users(link);

	/* Auth slave: logins waiting on this link will get no answer. */
	link_auth_pending_fail(link);

	/* Coordinator side: return this member's leased window to the free pool. */
	link_release_window(link->granted_node_id);

	if (link->connect_job)
	{
		net_connect_destroy(link->connect_job);
		link->connect_job = 0;
	}
	if (link->connection)
	{
		net_con_close(link->connection);
		link->connection = 0;
	}
	if (g_links)
		list_remove(g_links, link);
	hub_free(link->peer_desc);
	OPENSSL_cleanse(link->secret, sizeof(link->secret));
	hub_free(link->recvbuf);
	hub_free(link->sending.data);
	hub_free(link->queued.data);
	hub_free(link);

	/* Only link_stop() drops a link for good; it clears link->peer first. */
	if (peer)
		link_peer_retry(peer, was_stable);
}

/*
 * The link protocol is line-based and has no escaping of its own, so a CR or
 * LF inside a field would end the line early and start another, which the
 * peer then runs as a command from a trusted hub. Every write goes through
 * one of the checks below, so a field that slipped past validation upstream
 * is dropped here instead of being injected.
 */

/* `buf` is exactly one line: it ends in '\n' and has no CR/LF before that. */
static int link_is_one_line(const char* buf, size_t len)
{
	return len > 0 && buf[len - 1] == '\n'
		&& !memchr(buf, '\n', len - 1) && !memchr(buf, '\r', len - 1);
}

/* `field` contains no CR/LF at all (safe to embed in a line). */
static int link_field_ok(const char* field)
{
	return field && !strpbrk(field, "\r\n");
}

/* How much a peer may leave unread: enough for a full roster. */
static size_t link_send_limit(struct hub_link* link)
{
	return MAX((size_t) LINK_SEND_MAX,
		(size_t) link->hub->config->max_recv_buffer * hub_get_user_count(link->hub));
}

static void link_buf_append(struct link_buf* b, const char* data, size_t len)
{
	if (!len)
		return;

	if (b->len + len > b->cap)
	{
		b->cap = MAX(b->cap * 2, b->len + len);
		b->data = hub_realloc(b->data, b->cap);
	}
	memcpy(b->data + b->len, data, len);
	b->len += len;
}

/* Give up on a link that cannot be written to. The callers are in the middle
   of walking the links or the users, so it is closed from the event loop. */
static void link_set_broken(struct hub_link* link)
{
	link->broken = 1;
	net_con_set_timeout(link->connection, 1);
}

/* Write as much as the socket takes, and ask for an event if some is left.
   Returns -1 if the link is broken. */
static int link_flush(struct hub_link* link)
{
	int want_write = 0;

	while (!link->broken)
	{
		struct link_buf* b = &link->sending;
		ssize_t ret;

		if (b->pos == b->len)
		{
			struct link_buf empty;
			memset(&empty, 0, sizeof(empty));
			if (!link->queued.len)
			{
				/* All sent. Keep a small buffer for the next line, but not
				   one that grew for a roster. */
				b->pos = b->len = 0;
				if (b->cap > LINK_LINE_MAX)
				{
					hub_free(b->data);
					*b = empty;
				}
				break;
			}
			hub_free(b->data);
			*b = link->queued;
			link->queued = empty;
		}

		/* `sending` is never appended to, so that after a blocked TLS write
		   this is the same buffer and length again, as SSL_write() requires. */
		ret = net_con_send(link->connection, b->data + b->pos, b->len - b->pos);
		if (ret < 0)
		{
			LOG_WARN("link: unable to write to %s; closing the link", link->peer_desc);
			link_set_broken(link);
		}
		else if (ret == 0)
		{
			want_write = 1;
			break;
		}
		else
			b->pos += (size_t) ret;
	}

	if (link->broken)
		return -1;
	if (want_write != link->want_write)
	{
		link->want_write = want_write;
		net_con_update(link->connection, NET_EVENT_READ | (want_write ? NET_EVENT_WRITE : 0));
	}
	return 0;
}

/* Send prefix (may be empty) and body as one line. It is sent whole or not at
   all: what the socket does not take now is kept and sent when it does.
   Returns -1 if the line was not sent. */
static int link_write(struct hub_link* link, const char* prefix, const char* body, size_t len)
{
	size_t plen = strlen(prefix);

	if (link->broken)
		return -1;
	if (plen + len > LINK_LINE_MAX)
	{
		/* The peer would close the link on it. */
		LOG_WARN("link: not sending a line of %d bytes to %s: too long", (int) (plen + len), link->peer_desc);
		return -1;
	}
	if (link->sending.len - link->sending.pos + link->queued.len + plen + len > link_send_limit(link))
	{
		LOG_WARN("link: %s is not reading what it is sent; closing the link", link->peer_desc);
		link_set_broken(link);
		return -1;
	}
	link_buf_append(&link->queued, prefix, plen);
	link_buf_append(&link->queued, body, len);

	/* Already waiting for the socket: the event will send this too. */
	return link->want_write ? 0 : link_flush(link);
}

static int link_send_line(struct hub_link* link, const char* buf, size_t len)
{
	if (!link_is_one_line(buf, len))
	{
		LOG_WARN("link: refusing to send a malformed line to %s", link->peer_desc);
		return -1;
	}
	return link_write(link, "", buf, len);
}

/* Send `prefix` followed by `body`, which must itself be one line (an ADC
   message cache, which ends in '\n'). */
static int link_send_prefixed(struct hub_link* link, const char* prefix, const char* body, size_t len)
{
	if (!link_is_one_line(body, len))
	{
		LOG_WARN("link: refusing to send a malformed line to %s", link->peer_desc);
		return -1;
	}
	return link_write(link, prefix, body, len);
}

/* Send one line to every established link. */
static void link_send_all(const char* buf, size_t len)
{
	struct hub_link* link;
	if (!g_links)
		return;
	LIST_FOREACH(struct hub_link*, link, g_links,
	{
		if (link->state == link_state_established)
			link_send_line(link, buf, len);
	});
}

static int link_sendf(struct hub_link* link, const char* fmt, ...)
{
	char buf[LINK_RECV_MAX - 1]; /* the peer's limit during the handshake, including the newline */
	va_list ap;
	int n;

	va_start(ap, fmt);
	n = vsnprintf(buf, sizeof(buf), fmt, ap);
	va_end(ap);
	if (n <= 0 || n >= (int) sizeof(buf))
		return -1;

	return link_send_line(link, buf, (size_t) n);
}

/* Copy the next space-delimited token from p into out, returning a pointer to
   the remainder (after the space), or to the end if there was no space. Used to
   parse the fixed leading fields of auth-proxy messages, leaving a trailing
   field (e.g. a nick that may contain spaces) as the remainder. */
static const char* link_tok(const char* p, char* out, size_t outsz)
{
	const char* sp = strchr(p, ' ');
	size_t n = sp ? (size_t) (sp - p) : strlen(p);
	if (n >= outsz)
		n = outsz - 1;
	memcpy(out, p, n);
	out[n] = 0;
	return sp ? sp + 1 : p + strlen(p);
}

/* Both handshake responses are computed over the nonces in a fixed order --
   the connecting side's first -- so the two ends agree on the input. */
static const char* link_client_nonce(const struct hub_link* link)
{
	return link->is_client ? link->nonce : link->peer_nonce;
}

static const char* link_server_nonce(const struct hub_link* link)
{
	return link->is_client ? link->peer_nonce : link->nonce;
}

/* Whether link leads to the running hub `instance` whose link key is `key`. The
   instance id is only what the peer says it is, so where both keys are known they
   must agree: one linked hub cannot pass for another. (A Unix-socket link has no
   key; its peer runs on this machine and holds link_secret.) */
static int link_leads_to(const struct hub_link* link, uint64_t instance, const char* key)
{
	return instance && link->peer_instance == instance
		&& (!*key || !*link->peer_key || strcmp(key, link->peer_key) == 0);
}

/* An established link to that hub, or NULL. */
static struct hub_link* link_find_instance(uint64_t instance, const char* key)
{
	struct hub_link* link;
	if (!g_links || !instance)
		return NULL;
	LIST_FOREACH(struct hub_link*, link, g_links,
	{
		if (link->state == link_state_established && !link->broken && link_leads_to(link, instance, key))
			return link;
	});
	return NULL;
}

/*
 * The handshake is complete: refuse the link (-1) if it leads to this very
 * hub, or to one we are linked with already. The latter is normal when two
 * hubs name each other in link_peer, and since links are retried both ends
 * get through sooner or later. Users belong to the link they were announced
 * on, so of two links the one that carries the users must stay.
 *
 * Only the hub with the lower instance id refuses. If both did, and saw two
 * links complete in a different order, each would close the one the other
 * kept.
 */
static int link_check_duplicate(struct hub_link* link)
{
	struct hub_link* other;

	if (link->peer_instance && link->peer_instance == g_instance)
	{
		LOG_ERROR("link: %s is this hub itself; not linking to it", link->peer_desc);
		link->peer = NULL; /* do not try again */
		return -1;
	}
	other = link_find_instance(link->peer_instance, link->peer_key);
	if (!other || g_instance > link->peer_instance)
		return 0;

	LOG_INFO("link: already linked with the hub at %s (as %s); closing the second link",
		link->peer_desc, other->peer_desc);
	/* Unless the peer lost the first link and we have not noticed: writing to
	   it is what makes TCP find out. The peer tries again. */
	link_send_line(other, "\n", 1);
	return -1;
}

/* Process one complete handshake line (NUL-terminated, no newline).
   Returns 0 to continue, -1 to close the link (caller disconnects). */
static int link_process_line(struct hub_link* link, const char* line)
{
	const char* secret = *link->secret ? link->secret : link->hub->config->link_secret;

	/* An empty line does nothing (see link_check_duplicate). */
	if (!*line && link->state == link_state_established)
		return 0;

	if (strncmp(line, "LINF ", 5) == 0)
	{
		/* Roster entry / INF update from the peer. Only valid once the link is
		   authenticated. */
		if (link->state != link_state_established)
			return -1;
		link_handle_remote_inf(link, line + 5);
		return 0;
	}

	if (strncmp(line, "LQUI ", 5) == 0)
	{
		if (link->state != link_state_established)
			return -1;
		link_handle_remote_quit(link, line + 5);
		return 0;
	}

	if (strncmp(line, "LDSC ", 5) == 0)
	{
		/* Hub description (topic) change from a peer. Apply locally without
		   re-propagating (loop-safe on a full mesh). */
		if (link->state != link_state_established)
			return -1;
		/* The description goes into our IINF as a named argument, so it must
		   be one ADC-escaped token: a space would add fields of the peer's
		   choosing to the hub INF every client receives. */
		if (strchr(line + 5, ' '))
		{
			LOG_WARN("link: ignoring malformed description from %s", link->peer_desc);
			return 0;
		}
		hub_update_description(link->hub, line + 5, 0);
		return 0;
	}

	if (strncmp(line, "LBAN ", 5) == 0)
	{
		/* Cluster-wide ban from a peer: "LBAN <expiry> <cid> <nick> <reason>".
		   Apply locally (ban + disconnect a matching local user) without
		   re-propagating. expiry is an absolute unix time (0 = permanent); the
		   reason (rest of the line) may be empty. */
		const char* p = line + 5;   /* <expiry> */
		char* end = NULL;
		long long expiry;
		const char* cidp;
		const char* sp;
		const char* nickp;
		const char* sp2;
		const char* reason;
		char cid[MAX_CID_LEN + 1];
		char enick[MAX_NICK_LEN * 2 + 1]; /* ADC-escaped: at most twice as long */
		char* nick;
		size_t clen, nlen;
		if (link->state != link_state_established)
			return -1;
		expiry = strtoll(p, &end, 10);
		if (end == p || *end != ' ')
			return -1;
		cidp = end + 1;             /* <cid> */
		sp = strchr(cidp, ' ');
		if (!sp)
			return -1;
		clen = (size_t) (sp - cidp);
		nickp = sp + 1;             /* <nick> (one ADC-escaped token) */
		sp2 = strchr(nickp, ' ');
		if (sp2)
		{
			nlen = (size_t) (sp2 - nickp);
			reason = sp2 + 1;       /* <reason> (rest, may be empty) */
		}
		else
		{
			nlen = strlen(nickp);
			reason = "";
		}
		/* Never truncate an identifier to fit: a cut-down nick or CID names
		   somebody else. */
		if (clen > MAX_CID_LEN || nlen >= sizeof(enick))
		{
			LOG_WARN("link: ignoring malformed ban from %s", link->peer_desc);
			return 0;
		}
		memcpy(cid, cidp, clen);
		cid[clen] = 0;
		memcpy(enick, nickp, nlen);
		enick[nlen] = 0;
		nick = adc_msg_unescape(enick);
		if (!nick || strlen(nick) > MAX_NICK_LEN)
		{
			LOG_WARN("link: ignoring malformed ban from %s", link->peer_desc);
			hub_free(nick);
			return 0;
		}
		hub_apply_ban(link->hub, cid, nick, (time_t) expiry, reason[0] ? reason : NULL, 0);
		hub_free(nick);
		return 0;
	}

	if (strncmp(line, "LUBN ", 5) == 0)
	{
		/* Cluster-wide unban from a peer: "LUBN <target>". Apply locally
		   (remove a matching ban) without re-propagating. */
		if (link->state != link_state_established)
			return -1;
		hub_apply_unban(link->hub, line + 5, 0);
		return 0;
	}

	if (strncmp(line, "LACQ ", 5) == 0)
	{
		/* Auth master: a slave asks whether <nick> is registered. Reply
		   "LACR <sid> <cred>": the account's credential, "guest" if no plugin
		   knows the nick, or "none" if one refused it (the slave then refuses
		   the login, as we would). The first field is echoed verbatim: it
		   names the slave's pending login (a SID, tagged by newer slaves), so
		   the slave can match the reply. */
		char sid[16];
		const char* nick;
		struct auth_info info;
		plugin_st status;
		const char* cred = auth_cred_to_string(auth_cred_guest);
		if (link->state != link_state_established)
			return -1;
		nick = link_tok(line + 5, sid, sizeof(sid));
		memset(&info, 0, sizeof(info));
		status = plugin_auth_get_user(link->hub, nick, &info);
		if (status == st_allow)
			cred = auth_cred_to_string(info.credentials);
		else if (status == st_deny)
			cred = auth_cred_to_string(auth_cred_none);
		link_sendf(link, "LACR %s %s\n", sid, cred);
		return 0;
	}

	if (strncmp(line, "LVFY ", 5) == 0)
	{
		/* Auth master: verify a slave's proxied login. "LVFY <sid> <challenge>
		   <response> <nick>". Reply "LVRS <sid> <ok> <cred>". The password
		   never leaves this node. */
		char sid[16], chal[64], resp[64];
		const char* nick;
		struct auth_info* info;
		int ok = 0;
		const char* cred = auth_cred_to_string(auth_cred_guest);
		if (link->state != link_state_established)
			return -1;
		nick = link_tok(line + 5, sid, sizeof(sid));
		nick = link_tok(nick, chal, sizeof(chal));
		nick = link_tok(nick, resp, sizeof(resp));
		info = acl_get_access_info(link->hub, nick);
		if (info)
		{
			ok = acl_password_verify_raw(info->password, chal, resp);
			if (ok)
				cred = auth_cred_to_string(info->credentials);
		}
		link_sendf(link, "LVRS %s %d %s\n", sid, ok, cred);
		hub_free(info);
		return 0;
	}

	if (strncmp(line, "LACR ", 5) == 0)
	{
		/* Auth slave: the master answered our LACQ with the nick's credential.
		   Resume the paused login. */
		char sid[16];
		const char* credstr;
		struct hub_user* user;
		/* A reply we cannot read is a refusal, not a guest login. */
		enum auth_credentials cred = auth_cred_none;
		if (link->state != link_state_established)
			return -1;
		/* Only the master we asked may answer: a reply settles a pending
		   login's credential, so from any other peer it would let that peer
		   log a user in as whoever it liked. */
		credstr = link_tok(line + 5, sid, sizeof(sid));
		user = link_auth_pending_take(link, sid);
		if (!user)
		{
			LOG_DEBUG("link: ignoring LACR from %s for a login it was not asked about", link->peer_desc);
			return 0; /* user gone, or asked of another link */
		}
		auth_string_to_cred(credstr, &cred);
		hub_auth_proxy_resolve(link->hub, user, cred);
		return 0;
	}

	if (strncmp(line, "LVRS ", 5) == 0)
	{
		/* Auth slave: the master verified (or rejected) our LVFY. Complete the
		   paused login. */
		char sid[16], okstr[8];
		const char* rest;
		struct hub_user* user;
		if (link->state != link_state_established)
			return -1;
		/* Only the master we asked may answer (see LACR). */
		rest = link_tok(line + 5, sid, sizeof(sid));
		link_tok(rest, okstr, sizeof(okstr));
		user = link_auth_pending_take(link, sid);
		if (!user)
		{
			LOG_DEBUG("link: ignoring LVRS from %s for a login it was not asked about", link->peer_desc);
			return 0;
		}
		hub_auth_proxy_verified(link->hub, user, atoi(okstr));
		return 0;
	}

	if (strncmp(line, "LRTE ", 5) == 0)
	{
		if (link->state != link_state_established)
			return -1;
		link_handle_route(link, line + 5);
		return 0;
	}

	if (strncmp(line, "LELC ", 5) == 0)
	{
		/* Coordinator election: compare ids; the lower one coordinates. */
		uint64_t peerid;
		uint64_t myid;
		int i_win;
		if (link->state != link_state_established)
			return -1;
		/* A static node (node_id > 0) does not take part: it owns a fixed
		   window, and its election id of 0 would otherwise win every time and
		   make it grant windows that overlap the static ones. */
		if (link->hub->config->node_id > 0)
			return 0;
		peerid = strtoull(line + 5, NULL, 16);
		myid = (link->hub->config->node_id == 0) ? 0 : g_election_id;
		/* Lower id wins; an exact tie (astronomically unlikely) is broken by
		   the link role so both ends agree -- the acceptor coordinates. */
		i_win = (myid < peerid) || (myid == peerid && link->is_client == 0);
		if (i_win)
		{
			/* A member already leased its window from a coordinator, and
			   granting from a bitmap of its own would hand out windows the
			   real coordinator also grants -- its own included. The loser
			   leases from the coordinator instead. */
			if (!g_window_leased)
				link_become_coordinator(link->hub);
		}
		else if (g_win_used)
		{
			/* Two coordinators: both claimed window 0 and lease from their own
			   pools. Election is per link, so two pending nodes that won
			   elsewhere first can meet like this. Merging their rosters would
			   collide SIDs; refuse the link and say why. */
			LOG_ERROR("link: %s is a coordinator too; refusing the link (SID windows would "
				"collide -- give the cluster one node_id = 0)", link->peer_desc);
			link_sendf(link, "LERR\n");
			return -1;
		}
		else if (!g_window_set)
		{
			/* We lost and still need a window: lease one from the winner. */
			if (link_sendf(link, "LWRQ\n") >= 0)
				link->window_requested = 1;
		}
		else if (g_window_leased)
		{
			/* We hold a window leased earlier, and are linking to the winner
			   again: after our link to it dropped (it returned the window to
			   its pool) or after it restarted (it forgot every lease). Tell it
			   which window is ours, so it is not leased to anyone else. */
			link_sendf(link, "LWRQ %lu %lu\n", g_lease_lo, g_lease_hi);
		}
		return 0;
	}

	if (strcmp(line, "LWRQ") == 0 || strncmp(line, "LWRQ ", 5) == 0)
	{
		/* Coordinator: a member is requesting a SID window lease. */
		int idx;
		sid_t w, lo, hi;
		if (link->state != link_state_established)
			return -1;
		if (!g_win_used)
		{
			/* Not a coordinator (we won this link's election as a member):
			   the peer gets its window from the coordinator. Not an error, so
			   the link stays. */
			LOG_DEBUG("link: ignoring window request from %s; not a coordinator", link->peer_desc);
			return 0;
		}
		if (link->granted_node_id > 0)
		{
			/* One lease per link: granting another would overwrite the record
			   of the first, which would then never return to the pool. */
			LOG_WARN("link: %s already holds window %d; ignoring repeated request",
				link->peer_desc, link->granted_node_id);
			return 0;
		}
		if (line[4] == ' ')
		{
			/* "LWRQ <min> <max>": a member reclaiming the window it holds. */
			char* end;
			unsigned long rlo = strtoul(line + 5, &end, 10);
			unsigned long rhi = strtoul(end, &end, 10);
			idx = link_window_index(rlo, rhi);
			if (idx < 0 || g_win_used[idx])
			{
				LOG_ERROR("link: %s holds SID window [%lu, %lu], which %s; refusing the link",
					link->peer_desc, rlo, rhi, idx < 0 ? "is not one we lease" : "is in use elsewhere");
				link_sendf(link, "LERR\n");
				return -1;
			}
			g_win_used[idx] = 1;
			link->granted_node_id = idx;
			LOG_INFO("link: %s reclaimed SID window [%lu, %lu] (node %d)", link->peer_desc, rlo, rhi, idx);
			return 0;
		}
		idx = link_grant_window();
		if (idx < 0)
		{
			LOG_WARN("link: no free SID window to lease to %s", link->peer_desc);
			link_sendf(link, "LERR\n");
			return -1;
		}
		w  = SID_MAX / (sid_t) g_win_count;
		lo = (sid_t) idx * w;
		if (lo == 0) lo = 1; /* SID 0 reserved */
		hi = (sid_t) idx * w + w - 1;
		link->granted_node_id = idx;
		link_sendf(link, "LWIN %u %u\n", (unsigned) lo, (unsigned) hi);
		LOG_INFO("link: leased SID window [%u, %u] (node %d) to %s",
			(unsigned) lo, (unsigned) hi, idx, link->peer_desc);
		return 0;
	}

	if (strncmp(line, "LWIN ", 5) == 0)
	{
		/* Member: the coordinator granted us a window; apply it. */
		char* end;
		unsigned long lo, hi;
		if (link->state != link_state_established)
			return -1;
		/* Only an answer to our own request, and only while we have no
		   window: a grant from anywhere else, or a second one, would move the
		   window under users who already hold SIDs from it. */
		if (!link->window_requested || g_window_set)
		{
			LOG_WARN("link: unrequested window grant from %s", link->peer_desc);
			return -1;
		}
		link->window_requested = 0;
		lo = strtoul(line + 5, &end, 10);
		hi = strtoul(end, &end, 10);
		if (hi <= lo)
		{
			LOG_WARN("link: invalid window grant from %s", link->peer_desc);
			return -1;
		}
		uman_set_sid_window(link->hub->users, (sid_t) lo, (sid_t) hi);
		g_window_set = 1;
		g_window_leased = 1;
		g_lease_lo = lo;
		g_lease_hi = hi;
		LOG_INFO("link: leased SID window [%lu, %lu] from %s", lo, hi, link->peer_desc);
		return 0;
	}

	/* Everything below is the handshake, which is over once established. */
	if (link->state != link_state_handshake)
	{
		LOG_WARN("link: unexpected handshake message from %s", link->peer_desc);
		return -1;
	}

	if (strncmp(line, "LCHA ", 5) == 0)
	{
		char resp[LINK_AUTH_RESPONSE_LEN + 1];
		/* One challenge per side, well-formed, and never our own echoed back. */
		if (link->peer_nonce[0] || !link_nonce_valid(line + 5) ||
			strcmp(link->nonce, line + 5) == 0)
		{
			LOG_WARN("link: invalid challenge from %s", link->peer_desc);
			return -1;
		}
		memcpy(link->peer_nonce, line + 5, LINK_NONCE_LEN + 1);
		link_auth_response(secret, link_client_nonce(link), link_server_nonce(link),
			link->is_client, resp);
		if (!resp[0])
			return -1;
		return link_sendf(link, "LRES %s\n", resp);
	}
	else if (strncmp(line, "LRES ", 5) == 0)
	{
		/* The peer's answer must follow its own challenge (we need both nonces)
		   and come only once; it is computed for the peer's role, not ours. */
		if (!link->peer_nonce[0] || link->peer_verified ||
			!link_auth_verify(secret, link_client_nonce(link), link_server_nonce(link),
				!link->is_client, line + 5))
		{
			LOG_WARN("link: authentication failed from %s", link->peer_desc);
			link_sendf(link, "LERR\n");
			return -1;
		}
		link->peer_verified = 1;
		if (link_sendf(link, "LACK %016llx\n", (unsigned long long) g_instance) < 0)
			return -1;
	}
	else if (strcmp(line, "LACK") == 0 || strncmp(line, "LACK ", 5) == 0)
	{
		/* The peer cannot have verified us before it has proven itself. */
		if (!link->peer_verified || link->got_ok)
		{
			LOG_WARN("link: unexpected LACK from %s", link->peer_desc);
			return -1;
		}
		link->got_ok = 1;
		if (line[4])
			link->peer_instance = strtoull(line + 5, NULL, 16);
		if (link->peer)
		{
			link->peer->instance = link->peer_instance;
			memcpy(link->peer->key, link->peer_key, sizeof(link->peer->key));
		}
	}
	else if (strcmp(line, "LERR") == 0)
	{
		LOG_WARN("link: peer %s reported authentication failure", link->peer_desc);
		return -1;
	}
	else
	{
		LOG_WARN("link: unexpected handshake message from %s", link->peer_desc);
		return -1;
	}

	if (link->peer_verified && link->got_ok && link->state != link_state_established)
	{
		if (link_check_duplicate(link) < 0)
			return -1;
		link->state = link_state_established;
		link->established = net_get_time();
		net_con_clear_timeout(link->connection);
		LOG_INFO("link established with %s (%s)", link->peer_desc,
			link->is_client ? "outbound" : "inbound");

		/* Send our local roster snapshot so the peer learns our users. */
		link_send_roster(link);

		/* Coordinator election: nodes that participate (forced coordinator
		   node_id == 0, or electing node_id == -1) announce their election id.
		   The lower id wins and coordinates; see the LELC handler. The window
		   lease (LWRQ) is deferred until the election decides who is member. */
		if (link->hub->config->node_id <= 0)
			link_sendf(link, "LELC %016llx\n", (unsigned long long) g_election_id);
	}
	return 0;
}

/* The longest line this link may receive now, newline included. A peer that
   has not proven itself gets no large buffer. */
static size_t link_line_limit(const struct hub_link* link)
{
	return link->state == link_state_established ? LINK_LINE_MAX : LINK_RECV_MAX - 1;
}

static int link_handle_read(struct hub_link* link)
{
	size_t space;
	ssize_t r;

	do
	{
		char* start;
		char* nl;

		if (link->state == link_state_established && link->recvcap < LINK_RECV_BUF)
		{
			link->recvcap = LINK_RECV_BUF;
			link->recvbuf = hub_realloc(link->recvbuf, link->recvcap);
		}

		space = link->recvcap - link->recvlen - 1;
		r = net_con_recv(link->connection, link->recvbuf + link->recvlen, space);
		if (r == 0)
			return 0;  /* EWOULDBLOCK */
		if (r < 0)
			return -1; /* closed/error */

		link->recvlen += (size_t) r;
		link->recvbuf[link->recvlen] = 0;

		start = link->recvbuf;
		while ((nl = memchr(start, '\n', (link->recvbuf + link->recvlen) - start)) != NULL)
		{
			*nl = 0;
			if (nl > start && nl[-1] == '\r')
				nl[-1] = 0;
			if (link_process_line(link, start) < 0)
				return -1;
			start = nl + 1;
		}

		link->recvlen = (link->recvbuf + link->recvlen) - start;
		memmove(link->recvbuf, start, link->recvlen);

		if (link->recvlen >= link_line_limit(link))
		{
			LOG_WARN("link: oversized line from %s", link->peer_desc);
			return -1;
		}

		/* The rest of a TLS record that did not fit is in the TLS buffer,
		   where no read event announces it. */
	} while ((size_t) r == space && net_con_is_ssl(link->connection));
	return 0;
}

static void link_net_event(struct net_connection* con, int events, void* arg)
{
	struct hub_link* link = (struct hub_link*) arg;
	(void) con;

	if (events & NET_EVENT_TIMEOUT)
	{
		if (!link->broken) /* else link_set_broken() has said why */
			LOG_WARN("link: handshake timed out with %s", link->peer_desc);
		link_disconnect(link);
		return;
	}
	if (events & NET_EVENT_ERROR)
	{
		if (link->tls_pending)
			LOG_WARN("link: TLS handshake with %s failed", link->peer_desc);
		link_disconnect(link);
		return;
	}
	if ((events & NET_EVENT_WRITE) && link->want_write && link_flush(link) < 0)
	{
		link_disconnect(link);
		return;
	}
	if (events & NET_EVENT_READ)
	{
		/* Our outbound TLS handshake has completed: check who answered, then
		   the link protocol starts. */
		if (link->tls_pending)
		{
			link->tls_pending = 0;
			if (link_tls_authenticate(link) < 0 || link_begin_handshake(link) < 0)
			{
				link_disconnect(link);
				return;
			}
		}
		if (link_handle_read(link) < 0 || link->broken)
			link_disconnect(link);
	}
}

static struct hub_link* link_create_internal(struct hub_info* hub, int is_client, const char* desc)
{
	struct hub_link* link = hub_malloc_zero(sizeof(struct hub_link));
	if (!link)
		return 0;
	link->hub = hub;
	link->is_client = is_client;
	link->state = link_state_handshake;
	link->granted_node_id = -1;
	link->recvcap = LINK_RECV_MAX;
	link->recvbuf = hub_malloc(link->recvcap);
	link->peer_desc = hub_strdup(desc ? desc : "?");
	if (g_links)
		list_append(g_links, link);
	return link;
}

static int link_begin_handshake(struct hub_link* link)
{
	if (!link_make_nonce(link->nonce))
		return -1;
	return link_sendf(link, "LCHA %s\n", link->nonce);
}

int link_key_pinned(const char* keys, const char* key)
{
	const char* p = keys;

	if (!keys || !key || !*key)
		return 0;
	while (*p)
	{
		char one[128];
		size_t len;
		while (*p == ' ' || *p == ',' || *p == '\t')
			p++;
		len = strcspn(p, ", \t");
		if (len > 0 && len < sizeof(one))
		{
			memcpy(one, p, len);
			one[len] = 0;
			if (net_ssl_keyprint_equal(one, key))
				return 1;
		}
		p += len;
	}
	return 0;
}

/*
 * A TCP link is authenticated by TLS: both ends present the hub's own
 * certificate, and each requires the other's key to be one it has pinned
 * (link_keys). Once that holds, the link handshake runs keyed on a value
 * exported from this very TLS session rather than on a shared secret, which
 * binds it to the session: there is nothing a relay in the middle could
 * forward, since it would have to be both ends of one session.
 *
 * Returns 0 to go on, -1 to close the link.
 */
static int link_tls_authenticate(struct hub_link* link)
{
	char key[80];
	char keyprint[80];
	unsigned char exported[LINK_TLS_SECRET_LEN / 2];
	size_t i;

	if (!net_ssl_get_peer_link_key(link->connection, key, sizeof(key)))
	{
		LOG_WARN("link: %s presented no certificate; a hub link needs one whose key is in link_keys",
			link->peer_desc);
		return -1;
	}
	if (!link_key_pinned(link->hub->config->link_keys, key))
	{
		/* The certificate keyprint from a hub's adcs:// address is the easy
		   thing to paste by mistake: it is not the key, and changes with
		   every renewal. */
		if (net_ssl_get_peer_keyprint(link->connection, keyprint, sizeof(keyprint))
			&& link_key_pinned(link->hub->config->link_keys, keyprint))
			LOG_WARN("link: %s is listed in link_keys by its certificate keyprint %s; list its link key instead: %s",
				link->peer_desc, keyprint, key);
		else
			LOG_WARN("link: refusing %s: its link key %s is not in link_keys", link->peer_desc, key);
		return -1;
	}
	if (!net_ssl_export_keying_material(link->connection, LINK_TLS_EXPORTER_LABEL, exported, sizeof(exported)))
	{
		LOG_WARN("link: unable to derive the handshake key for %s", link->peer_desc);
		return -1;
	}
	for (i = 0; i < sizeof(exported); i++)
		snprintf(link->secret + 2 * i, 3, "%02x", exported[i]);
	OPENSSL_cleanse(exported, sizeof(exported));
	memcpy(link->peer_key, key, sizeof(link->peer_key));
	LOG_INFO("link: %s authenticated by link key %s", link->peer_desc, key);
	return 0;
}

void link_check_keys(struct hub_info* hub)
{
	struct hub_link* link;
	struct node* cursor;

	if (!g_links)
		return;

	/* Closing a link removes it from the list, and its users' departure is told
	   to the other links; so start over after each one. */
	do
	{
		LIST_FOREACH_SAFE(struct hub_link*, link, g_links, cursor,
		{
			/* No key: a Unix-socket link, or one still in its TLS handshake,
			   which is checked against the new list when that completes. */
			if (*link->peer_key && !link_key_pinned(hub->config->link_keys, link->peer_key))
				break;
		});
		if (link)
		{
			LOG_WARN("link: closing the link with %s: its link key %s is no longer in link_keys",
				link->peer_desc, link->peer_key);
			link_disconnect(link);
		}
	} while (link);
}

/* A TCP link needs TLS and pinned keys; say which is missing. */
static int link_tcp_possible(struct hub_info* hub, const char* desc)
{
	if (!hub->config->tls_enable || !hub->ctx)
	{
		LOG_WARN("link: no TCP link with %s: hub links run over TLS, and TLS is off (tls_enable)", desc);
		return 0;
	}
	if (!*hub->config->link_keys)
	{
		LOG_WARN("link: no TCP link with %s: link_keys is empty", desc);
		return 0;
	}
	return 1;
}

/* Start the link protocol on a link we dialled over TCP: a TLS handshake in
   which we present our certificate, then -- once the peer's key checks out --
   LCHA (here if the handshake completes at once, else in link_net_event).
   Returns -1 if the link cannot start. */
static int link_open_outbound(struct hub_link* link)
{
	ssize_t ret;

	if (!link_tcp_possible(link->hub, link->peer_desc))
		return -1;

	link->tls_pending = 1;
	net_con_update(link->connection, NET_EVENT_READ | NET_EVENT_WRITE);
	ret = net_con_ssl_handshake(link->connection, net_con_ssl_mode_client, link->hub->ctx);
	if (ret < 0)
		return -1;
	if (ret > 0)
	{
		/* Completed at once; no event will say so. */
		link->tls_pending = 0;
		if (link_tls_authenticate(link) < 0)
			return -1;
		return link_begin_handshake(link);
	}
	return 0;
}

static struct hub_link* link_take_connection(struct hub_info* hub, struct net_connection* con, int is_client, const char* desc)
{
	struct hub_link* link = link_create_internal(hub, is_client, desc);
	if (!link)
		return 0;
	link->connection = con;
	net_con_reinitialize(con, link_net_event, link, NET_EVENT_READ);
	net_con_set_timeout(con, LINK_TIMEOUT);
	return link;
}

int link_adopt(struct hub_info* hub, struct net_connection* con, int is_client, const char* desc)
{
	struct hub_link* link;

	if (!*hub->config->link_secret)
	{
		LOG_WARN("link: rejecting link with %s (link_secret not configured)", desc ? desc : "?");
		return 0; /* caller closes the connection */
	}

	link = link_take_connection(hub, con, is_client, desc);
	if (!link)
		return 0;

	/* Each side sends its challenge at once; an accepted peer's "LCHA
	   <nonce>" is already waiting to be read. */
	if (link_begin_handshake(link) < 0)
		link_disconnect(link);
	return 1; /* ownership taken (even if we just closed it) */
}

int link_dial_adopt(struct hub_info* hub, struct net_connection* con, const char* desc)
{
	struct hub_link* link = link_take_connection(hub, con, 1, desc);
	if (!link)
		return 0;
	if (link_open_outbound(link) < 0)
		link_disconnect(link);
	return 1;
}

int link_accept(struct hub_info* hub, struct net_connection* con, struct ip_addr_encap* addr)
{
	const char* desc = ip_convert_to_string(addr);
	struct hub_link* link;

	/* Links run over TLS, so a plain-text link on the port is a peer that is
	   out of date or misconfigured -- or not one of ours. Unix-socket links
	   do not come through here. */
	if (!net_con_is_ssl(con))
	{
		LOG_WARN("link: refusing a plain-text link from %s; hub links run over TLS", desc);
		return 0;
	}
	if (!link_tcp_possible(hub, desc))
		return 0;

	link = link_take_connection(hub, con, 0, desc);
	if (!link)
		return 0;
	if (link_tls_authenticate(link) < 0 || link_begin_handshake(link) < 0)
	{
		link_disconnect(link);
		return 1; /* ownership taken (even if we just closed it) */
	}

	/* The probe has read the start of the LCHA off the connection already, so
	   no read event announces it: read it now, as
	   probe.c does for an ADC or HTTP connection. */
	net_con_callback(con, NET_EVENT_READ);
	return 1;
}

static void link_connect_callback(struct net_connect_handle* handle, enum net_connect_status status, struct net_connection* con, void* ptr)
{
	struct hub_link* link = (struct hub_link*) ptr;
	(void) handle;

	link->connect_job = 0;
	if (status != net_connect_status_ok || !con)
	{
		LOG_WARN("link: could not connect to %s (status %d)", link->peer_desc, (int) status);
		link_disconnect(link);
		return;
	}

	link->connection = con;
	net_set_keepalive(net_con_get_sd(con), 1); /* as on the connections we accept */
	net_con_reinitialize(con, link_net_event, link, NET_EVENT_READ);
	net_con_set_timeout(con, LINK_TIMEOUT);
	if (link_open_outbound(link) < 0)
		link_disconnect(link);
}

/* -------------------------------------------------------------------------
 * Unix-domain-socket transport.
 *
 * On a multi-core box one logical hub runs as several worker processes that
 * share the client port (SO_REUSEPORT) and link to each other. Those inter-
 * worker links must NOT use the shared client port -- a TCP connection there
 * would be load-balanced to an arbitrary worker -- so they run over per-worker
 * Unix domain sockets instead. The link protocol itself is transport-agnostic;
 * only the listen/connect plumbing differs.
 * ------------------------------------------------------------------------- */

/* Unix-domain worker-to-worker links are a POSIX-only transport (no sockaddr_un
   on Windows, and the multi-worker model that needs them is fork-based). TCP
   links remain available everywhere. */
#ifndef WINSOCK
static struct net_connection* g_uds_listen = 0;
static char g_uds_path[108] = {0}; /* sun_path is ~108 bytes */

/* Attach a freshly connected/accepted link fd (TCP or UDS) to a new link and
   start the handshake. Takes ownership of fd. */
static int link_attach_fd(struct hub_info* hub, int fd, int is_client, const char* desc, struct link_peer* peer)
{
	struct hub_link* link;
	struct net_connection* con;

	if (!*hub->config->link_secret)
	{
		LOG_WARN("link: rejecting link from %s (link_secret not configured)", desc);
		net_close(fd);
		return 0;
	}
	if (net_set_nonblocking(fd, 1) == -1)
	{
		net_close(fd);
		return 0;
	}
	con = net_con_create();
	if (!con)
	{
		net_close(fd);
		return 0;
	}
	link = link_create_internal(hub, is_client, desc);
	if (!link)
	{
		net_con_destroy(con);
		net_close(fd);
		return 0;
	}
	link->peer = peer;
	link->connection = con;
	net_con_initialize(con, fd, link_net_event, link, NET_EVENT_READ);
	net_con_set_timeout(con, LINK_TIMEOUT);
	if (link_begin_handshake(link) < 0)
		link_disconnect(link);
	return 1;
}

static void link_uds_on_accept(struct net_connection* con, int event, void* arg)
{
	struct hub_info* hub = (struct hub_info*) arg;
	struct ip_addr_encap dummy;
	int server_fd = net_con_get_sd(con);

	if (event == NET_EVENT_TIMEOUT)
	{
		net_con_accept_resume(con);
		return;
	}

	memset(&dummy, 0, sizeof(dummy));
	for (;;)
	{
		int fd = net_accept(server_fd, &dummy);
		if (fd == -1)
		{
			net_con_accept_pause(con); /* no-op when merely drained */
			break;
		}
		link_attach_fd(hub, fd, 0, "unix-socket", NULL);
	}
}

static int link_uds_listen(struct hub_info* hub, const char* path)
{
	struct sockaddr_un addr;
	int sd;

	if (strlen(path) >= sizeof(addr.sun_path))
	{
		LOG_ERROR("link: link_socket path too long: %s", path);
		return -1;
	}

	sd = net_socket_create(AF_UNIX, SOCK_STREAM, 0);
	if (sd == -1)
		return -1;

	unlink(path); /* clear a stale socket from a previous run */
	memset(&addr, 0, sizeof(addr));
	addr.sun_family = AF_UNIX;
	strncpy(addr.sun_path, path, sizeof(addr.sun_path) - 1);

	if (net_bind(sd, (struct sockaddr*) &addr, sizeof(addr)) == -1)
	{
		LOG_ERROR("link: unable to bind link socket %s", path);
		net_close(sd);
		return -1;
	}
	if (net_listen(sd, 16) == -1 || net_set_nonblocking(sd, 1) == -1)
	{
		net_close(sd);
		unlink(path);
		return -1;
	}

	g_uds_listen = net_con_create();
	if (!g_uds_listen)
	{
		net_close(sd);
		unlink(path);
		return -1;
	}
	net_con_initialize(g_uds_listen, sd, link_uds_on_accept, hub, NET_EVENT_READ);
	strncpy(g_uds_path, path, sizeof(g_uds_path) - 1);
	LOG_INFO("link: listening for hub links on unix socket %s", path);
	return 0;
}

/* Returns 1 if a link was created, which then sees to the retries; else 0. */
static int link_uds_connect(struct link_peer* peer)
{
	const char* path = peer->address;
	struct sockaddr_un addr;
	int sd;

	sd = net_socket_create(AF_UNIX, SOCK_STREAM, 0);
	if (sd == -1)
		return 0;

	memset(&addr, 0, sizeof(addr));
	addr.sun_family = AF_UNIX;
	strncpy(addr.sun_path, path, sizeof(addr.sun_path) - 1);

	/* A local connect completes at once or fails, so we avoid the async-connect
	   machinery. Non-blocking, or a peer too busy to accept would hang us. */
	if (net_set_nonblocking(sd, 1) == -1
		|| net_connect(sd, (struct sockaddr*) &addr, sizeof(addr)) == -1)
	{
		LOG_WARN("link: unable to connect to peer hub socket %s: %s", path, strerror(errno));
		net_close(sd);
		return 0;
	}
	if (!link_attach_fd(peer->hub, sd, 1, path, peer))
		return 0;
	LOG_INFO("link: connected to peer hub on unix socket %s", path);
	return 1;
}
#endif /* !WINSOCK */

/* Split "host:port". Returns the port, or 0 (and says why) if it is not one. */
static int link_parse_address(const char* peer, char* host, size_t hostsz)
{
	const char* colon = strrchr(peer, ':');
	size_t hlen;
	int port;

	if (!colon || colon == peer)
	{
		LOG_ERROR("link: invalid link_peer '%s' (expected host:port)", peer);
		return 0;
	}
	hlen = (size_t) (colon - peer);
	if (hlen >= hostsz)
	{
		LOG_ERROR("link: link_peer host too long");
		return 0;
	}
	memcpy(host, peer, hlen);
	host[hlen] = 0;
	port = uhub_atoi(colon + 1);
	if (port <= 0 || port > 65535)
	{
		LOG_ERROR("link: invalid port in link_peer '%s'", peer);
		return 0;
	}
	return port;
}

/* Returns 1 if a link was created, which then sees to the retries; else 0. */
static int link_connect(struct link_peer* peer)
{
	char host[256];
	int port = link_parse_address(peer->address, host, sizeof(host));
	struct hub_link* link;

	if (!port)
		return 0;

	link = link_create_internal(peer->hub, 1, peer->address);
	link->peer = peer;
	link->connect_job = net_con_connect(host, (uint16_t) port, link_connect_callback, link);
	if (!link->connect_job)
	{
		LOG_ERROR("link: unable to start connection to %s", peer->address);
		link_disconnect(link);
		return 1;
	}
	LOG_INFO("link: connecting to upstream hub %s...", peer->address);
	return 1;
}

static void link_peer_dial(struct link_peer* peer)
{
	int created;
#ifndef WINSOCK
	if (peer->address[0] == '/')
		created = link_uds_connect(peer);
	else
#endif
		created = link_connect(peer);
	if (!created)
		link_peer_retry(peer, 0);
}

static void link_peer_on_timer(struct timeout_evt* evt)
{
	struct link_peer* peer = (struct link_peer*) evt->ptr;

	/* That hub has linked to us meanwhile: nothing to do until it is gone. */
	if (link_find_instance(peer->instance, peer->key))
	{
		timeout_queue_insert(net_backend_get_timeout_queue(), &peer->retry, LINK_RETRY_MAX);
		return;
	}
	link_peer_dial(peer);
}

/* The link to peer failed or was lost: dial it again in a while. */
static void link_peer_retry(struct link_peer* peer, int was_stable)
{
	if (was_stable)
		peer->delay = LINK_RETRY_MIN;
	LOG_INFO("link: trying %s again in %d seconds", peer->address, peer->delay);
	timeout_queue_insert(net_backend_get_timeout_queue(), &peer->retry, (size_t) peer->delay);
	peer->delay = MIN(peer->delay * 2, LINK_RETRY_MAX);
}

/* Whether this link_peer entry can work at all; if not, say why. */
static int link_peer_valid(struct hub_info* hub, const char* address)
{
	char host[256];
	if (address[0] == '/')
	{
#ifndef WINSOCK
		if (!*hub->config->link_secret)
		{
			LOG_ERROR("link: not linking to %s: a Unix-socket link needs link_secret", address);
			return 0;
		}
		if (strlen(address) >= sizeof(((struct sockaddr_un*) 0)->sun_path))
		{
			LOG_ERROR("link: link_peer path too long: %s", address);
			return 0;
		}
		return 1;
#else
		LOG_WARN("link: Unix-domain peer '%s' ignored; not supported on this platform", address);
		return 0;
#endif
	}
	return link_tcp_possible(hub, address) && link_parse_address(address, host, sizeof(host));
}

static void link_peer_add(struct hub_info* hub, const char* address)
{
	struct link_peer* peer = hub_malloc_zero(sizeof(struct link_peer));
	peer->hub = hub;
	peer->address = hub_strdup(address);
	peer->delay = LINK_RETRY_MIN;
	timeout_evt_initialize(&peer->retry, link_peer_on_timer, peer);
	list_append(g_link_peers, peer);
	link_peer_dial(peer);
}

static void link_peer_free(void* ptr)
{
	struct link_peer* peer = (struct link_peer*) ptr;
	if (timeout_evt_is_scheduled(&peer->retry))
		timeout_queue_remove(net_backend_get_timeout_queue(), &peer->retry);
	hub_free(peer->address);
	hub_free(peer);
}

void link_start(struct hub_info* hub)
{
	struct hub_config* cfg = hub->config;

	/* The link state is process-wide; starting again (a second hub in the same
	   process, as the tests do) replaces it rather than leaking it. */
	link_stop(hub);

	g_links = list_create();
	g_link_peers = list_create();
	g_auth_pending = list_create();
	do
		RAND_bytes((unsigned char*) &g_instance, sizeof(g_instance));
	while (!g_instance);

	/* Election state. A forced coordinator (node_id == 0) uses id 0 and always
	   wins; an electing node (node_id == -1) uses a random id. Both announce
	   their id over each link (LELC) and the lower wins. g_window_set is true
	   for any node that already holds a window (statically configured node_id
	   >= 0); an electing node starts pending until it wins or leases. */
	g_window_set = (cfg->node_id >= 0) ? 1 : 0;
	g_window_leased = 0;
	g_lease_lo = g_lease_hi = 0;
	g_election_id = 0;
	if (cfg->node_id < 0)
		RAND_bytes((unsigned char*) &g_election_id, sizeof(g_election_id));

	/* Federation config sanity: if this hub participates in linking at all
	   (connects out, or accepts links via a shared secret) but its SIDs are not
	   partitioned, local SIDs from different hubs overlap and collide when
	   rosters are exchanged. Warn loudly -- set node_count to the cluster size
	   and a unique node_id on every node. (node_id >= node_count is caught
	   separately in uman_init.) */
	if ((*cfg->link_peer || *cfg->link_secret || *cfg->link_keys) && cfg->node_count <= 1 && cfg->node_id >= 0)
		LOG_WARN("Hub linking is configured but node_count is 1: SIDs are not "
		         "partitioned, so the users a linked hub announces from this hub's "
		         "SID range are refused. Set node_count "
		         "to the cluster size and a unique node_id on each node "
		         "(or node_id = -1 to lease a window dynamically).");

	/* Coordinator (node 0 of a cluster): track window usage so members that
	   connect with node_id = -1 can lease a free window. Window 0 is ours. */
	if (cfg->node_id == 0 && cfg->node_count > 1)
	{
		g_win_count = cfg->node_count;
		g_win_used = (char*) hub_malloc_zero((size_t) g_win_count);
		if (g_win_used)
			g_win_used[0] = 1;
		LOG_INFO("link: cluster coordinator (node 0 of %d); leasing SID windows on request", g_win_count);
	}

	/* Inbound links: a TCP listener already exists on the client port (probe.c
	   detects "LCHA"); additionally listen on a Unix socket if configured, for
	   same-host worker-to-worker links that bypass the shared client port. */
	if (*cfg->link_socket)
	{
#ifndef WINSOCK
		link_uds_listen(hub, cfg->link_socket);
#else
		LOG_WARN("link: link_socket is set but Unix-domain links are not supported on this platform; ignoring");
#endif
	}

	/* link_peer may be a comma-separated list of peers (to form a mesh of
	   worker processes); connect to each, and keep trying. A peer beginning with "/" is a Unix
	   socket path, otherwise host:port over TCP. */
	if (*cfg->link_peer)
	{
		char* list = hub_strdup(cfg->link_peer);
		char* save = 0;
		char* peer;
		for (peer = strtok_r(list, ",", &save); peer; peer = strtok_r(0, ",", &save))
		{
			while (*peer == ' ' || *peer == '\t')
				peer++;
			if (!*peer)
				continue;
			if (link_peer_valid(hub, peer))
				link_peer_add(hub, peer);
		}
		hub_free(list);
	}
}

void link_stop(struct hub_info* hub)
{
	struct hub_link* link;
	(void) hub;

	if (!g_links)
		return;

	/* Shutting down (or restarting the link layer): drop the logins waiting
	   on a master first, so closing the links does not refuse each of them
	   while the hub is being torn down. The users are owned elsewhere. */
	if (g_auth_pending)
	{
		list_clear(g_auth_pending, hub_free_handle);
		list_destroy(g_auth_pending);
		g_auth_pending = 0;
	}

	/* No more retries, and none for the links closed below. */
	LIST_FOREACH(struct hub_link*, link, g_links,
	{
		link->peer = NULL;
	});
	list_clear(g_link_peers, link_peer_free);
	list_destroy(g_link_peers);
	g_link_peers = 0;

	while ((link = (struct hub_link*) list_get_first(g_links)) != NULL)
		link_disconnect(link); /* removes itself from g_links */

	list_destroy(g_links);
	g_links = 0;

#ifndef WINSOCK
	if (g_uds_listen)
	{
		net_con_close(g_uds_listen);
		g_uds_listen = 0;
	}
	if (*g_uds_path)
	{
		unlink(g_uds_path);
		g_uds_path[0] = 0;
	}
#endif

	hub_free(g_win_used);
	g_win_used = 0;
	g_win_count = 0;
}

/* Send one user's INF to the peer as "LINF <binf>". user->info->cache is a
   complete "BINF <sid> ...\n" line, so it terminates the LINF line itself. */
static void link_send_inf(struct hub_link* link, struct hub_user* user)
{
	if (!user->info || !user->info->cache)
		return;
	link_send_prefixed(link, "LINF ", user->info->cache, user->info->length);
}

/* Send a snapshot of our local users to the peer (one LINF per user). Remote
   users are never relayed (avoids loops in a >2-node mesh; that's B4). */
static void link_send_roster(struct hub_link* link)
{
	struct hub_user* user;
	LIST_FOREACH(struct hub_user*, user, link->hub->users->list,
	{
		if (user_is_logged_in(user) && !user_is_remote(user))
			link_send_inf(link, user);
	});
}

/* Forward a local user's INF (join or update) to every established link. */
void link_broadcast_local_inf(struct hub_info* hub, struct hub_user* user)
{
	struct hub_link* link;
	(void) hub;
	if (!g_links || user_is_remote(user))
		return;
	LIST_FOREACH(struct hub_link*, link, g_links,
	{
		if (link->state == link_state_established)
			link_send_inf(link, user);
	});
}

/* Forward a local user's departure to every established link. */
void link_broadcast_local_quit(struct hub_info* hub, struct hub_user* user)
{
	char buf[64];
	int n;
	(void) hub;
	if (!g_links || user_is_remote(user))
		return;
	n = snprintf(buf, sizeof(buf), "LQUI %s\n", sid_to_string(user->id.sid));
	if (n <= 0 || n >= (int) sizeof(buf))
		return;
	link_send_all(buf, (size_t) n);
}

/* Propagate a hub description (topic) change to every established link. The
   description is already ADC-escaped, so it has no spaces or newlines and is
   safe to send as a single LDSC token. */
void link_broadcast_description(struct hub_info* hub, const char* escaped_desc)
{
	char* buf;
	size_t size;
	(void) hub;
	if (!g_links || !link_field_ok(escaped_desc))
		return;
	size = strlen(escaped_desc) + sizeof("LDSC \n");
	buf = hub_malloc(size);
	snprintf(buf, size, "LDSC %s\n", escaped_desc);
	link_send_all(buf, size - 1);
	hub_free(buf);
}

/* Propagate a ban to every established link. Format:
   "LBAN <expiry> <cid> <nick> <reason>", with the absolute-unix-time expiry first
   (0 = permanent), then the CID (fixed-width base32, no spaces), the nick
   ADC-escaped so it is a single token (a nick may contain spaces, which would
   otherwise shift the field boundary: banning "Admin x" must not ban "Admin"
   on the peer), then the reason taking the rest of the line (may be empty and
   may contain spaces, but no CR/LF). */
void link_broadcast_ban(struct hub_info* hub, const char* cid, const char* nick, time_t expiry, const char* reason)
{
	char buf[512];
	char safe[MAX_BAN_REASON];
	char* enick;
	size_t i;
	int n;
	(void) hub;
	if (!g_links)
		return;
	/* Sanitise the reason for the line-based link protocol: strip CR/LF. */
	safe[0] = '\0';
	if (reason)
	{
		strncpy(safe, reason, sizeof(safe) - 1);
		safe[sizeof(safe) - 1] = '\0';
		for (i = 0; safe[i]; i++)
			if (safe[i] == '\n' || safe[i] == '\r')
				safe[i] = ' ';
	}
	enick = adc_msg_escape(nick ? nick : "");
	if (!enick)
		return;
	n = snprintf(buf, sizeof(buf), "LBAN %lld %s %s %s\n", (long long) expiry, cid ? cid : "", enick, safe);
	hub_free(enick);
	if (n <= 0 || n >= (int) sizeof(buf))
		return;
	link_send_all(buf, (size_t) n);
}

/* Propagate an unban to every established link. Format: "LUBN <target>", where
   target is a nick, CID or IP/range and takes the rest of the line (a nick may
   legitimately contain spaces). */
void link_broadcast_unban(struct hub_info* hub, const char* target)
{
	char buf[256];
	int n;
	(void) hub;
	if (!g_links || !target || !*target || !link_field_ok(target))
		return;
	n = snprintf(buf, sizeof(buf), "LUBN %s\n", target);
	if (n <= 0 || n >= (int) sizeof(buf))
		return;
	link_send_all(buf, (size_t) n);
}

/* Whether link leads to a hub named in our link_peer: we dialled it, or that
   hub dialled us first and our own attempt was the second link (see
   link_check_duplicate). */
static int link_is_upstream(struct hub_link* link)
{
	struct link_peer* peer;
	if (link->is_client)
		return 1;
	if (!link->peer_instance)
		return 0;
	LIST_FOREACH(struct link_peer*, peer, g_link_peers,
	{
		if (link_leads_to(link, peer->instance, peer->key))
			return 1;
	});
	return 0;
}

/* The upstream (master) link for a slave: the first established one. */
static struct hub_link* link_master(void)
{
	struct hub_link* link;
	if (!g_links)
		return 0;
	LIST_FOREACH(struct hub_link*, link, g_links,
	{
		if (link->state == link_state_established && !link->broken && link_is_upstream(link))
			return link;
	});
	return 0;
}

/* One login waiting on the master: the user, the link the request went out on
   (only that link may answer it), and which request it was. */
struct link_auth_wait
{
	struct hub_user* user;
	struct hub_link* link;
	int verify;             /* 1: LVFY (a password check), 0: LACQ */
};

/* The entry for `user`, or for the first login waiting on `link` when user is
   NULL. Users are compared by pointer: the registry never dereferences a user
   it has not matched. */
static struct link_auth_wait* link_auth_pending_find(struct hub_user* user, struct hub_link* link)
{
	struct link_auth_wait* entry;
	struct node* cursor;
	if (!g_auth_pending)
		return 0;
	LIST_FOREACH_SAFE(struct link_auth_wait*, entry, g_auth_pending, cursor,
	{
		if (user ? entry->user == user : entry->link == link)
			return entry;
	});
	return 0;
}

/* Is `user` waiting on the master? */
int link_auth_pending_has(struct hub_user* user)
{
	return link_auth_pending_find(user, NULL) != NULL;
}

/* Register `user` as waiting on `link`, at most once. A client can repeat
   HPAS while its first LVFY is in flight; a second entry would outlive the user,
   since link_auth_pending_forget() runs once per disconnect, and a later reply
   would then match the freed user. */
static void link_auth_pending_add(struct hub_user* user, struct hub_link* link, int verify)
{
	struct link_auth_wait* entry;
	if (!g_auth_pending || link_auth_pending_has(user))
		return;
	entry = hub_malloc_zero(sizeof(struct link_auth_wait));
	if (!entry)
		return;
	entry->user = user;
	entry->link = link;
	entry->verify = verify;
	list_append(g_auth_pending, entry);
}

/* The link to the master is gone, and with it every answer still owed over it.
   Refuse those logins now, as the master would have: waiting for the login
   timeout leaves them for whichever link is master next to settle. A refusal
   can disconnect the user, which forgets it, so look the next one up afresh. */
static void link_auth_pending_fail(struct hub_link* link)
{
	struct link_auth_wait* entry;
	while ((entry = link_auth_pending_find(NULL, link)) != NULL)
	{
		struct hub_user* user = entry->user;
		int verify = entry->verify;
		list_remove(g_auth_pending, entry);
		hub_free(entry);
		LOG_WARN("link: lost %s while %s waited on it; refusing the login", link->peer_desc, user->id.nick);
		if (verify)
			hub_auth_proxy_verified(link->hub, user, 0);
		else
			hub_auth_proxy_resolve(link->hub, user, auth_cred_none);
	}
}

/* The tag a request to the master carries in its first field: the user's SID
   and its connection id, "AAAB.0000001f". The master echoes the field verbatim
   in its reply (as older masters do), and the reply is matched on the whole
   tag. A SID alone is reused once its user leaves, so a late reply could
   otherwise land on the next user to hold it -- one that may be waiting on the
   master for a different nick. */
#define LINK_AUTH_TAG_LEN (4 + 1 + 8)

static void link_auth_tag(struct hub_user* user, char out[LINK_AUTH_TAG_LEN + 1])
{
	snprintf(out, LINK_AUTH_TAG_LEN + 1, "%s.%08x", sid_to_string(user->id.sid),
		(unsigned) (user->connection_id & 0xffffffffu));
}

/* Slave: ask the master whether `user`'s nick is registered (LACQ). Returns 1
   if sent (login should pause), 0 if no master link is available. */
int link_auth_query(struct hub_info* hub, struct hub_user* user, const char* nick)
{
	struct hub_link* master = link_master();
	char tag[LINK_AUTH_TAG_LEN + 1];
	(void) hub;
	/* The nick is the last field, so it may contain spaces, but a CR/LF would
	   end the line and inject a command into the master link. */
	if (!master || !nick || !*nick || !link_field_ok(nick))
		return 0;
	link_auth_tag(user, tag);
	if (link_sendf(master, "LACQ %s %s\n", tag, nick) < 0)
		return 0;
	link_auth_pending_add(user, master, 0);
	return 1;
}

/* Slave: forward the password challenge-response to the master to verify
   (LVFY). Returns 1 if sent (login should pause), 0 if no master link or the
   request could not be sent -- the caller then fails the login rather than
   leaving it waiting for a reply that will never come. */
int link_auth_proxy_verify(struct hub_info* hub, struct hub_user* user, const char* challenge, const char* response)
{
	struct hub_link* master = link_master();
	char tag[LINK_AUTH_TAG_LEN + 1];
	(void) hub;
	if (!master || !link_field_ok(challenge) || !link_field_ok(response) || strchr(response, ' '))
		return 0;
	link_auth_tag(user, tag);
	if (link_sendf(master, "LVFY %s %s %s %s\n", tag, challenge, response, user->id.nick) < 0)
		return 0;
	link_auth_pending_add(user, master, 1);
	return 1;
}

/* Remove a user from the pending-auth registry (on disconnect/destroy). */
void link_auth_pending_forget(struct hub_user* user)
{
	/* The registry holds at most one entry per user, but forgetting all of
	   them keeps a freed user out of it regardless. */
	struct link_auth_wait* entry;
	while ((entry = link_auth_pending_find(user, NULL)) != NULL)
	{
		list_remove(g_auth_pending, entry);
		hub_free(entry);
	}
}

/* Find and remove the pending user matching `tagstr` (the tag echoed in the
   master's reply, see link_auth_tag) whose request went out on `link`. NULL if
   it is gone (e.g. disconnected meanwhile), or was asked of another link. */
static struct hub_user* link_auth_pending_take(struct hub_link* link, const char* tagstr)
{
	char tag[LINK_AUTH_TAG_LEN + 1];
	struct link_auth_wait* entry;
	struct link_auth_wait* found = 0;
	struct hub_user* user;
	struct node* cursor;
	if (!g_auth_pending || strlen(tagstr) != LINK_AUTH_TAG_LEN)
		return 0;
	LIST_FOREACH_SAFE(struct link_auth_wait*, entry, g_auth_pending, cursor,
	{
		link_auth_tag(entry->user, tag);
		if (entry->link == link && !strcmp(tag, tagstr))
		{
			found = entry;
			break;
		}
	});
	if (!found)
		return 0;
	user = found->user;
	list_remove(g_auth_pending, found);
	hub_free(found);
	return user;
}

/* Reconcile a remote user's updated INF with what the hub has on record. The
   peer sends the full INF each time, so it names the user's CID and nick. A
   CID never changes: an update naming another is refused (-1). A nick may,
   where a plugin allows it on the peer; it is re-indexed here, or, if the new
   nick is not valid or is taken on this side, the old one is put back in the
   INF so clients keep seeing the nick the hub knows the user by. */
static int link_remote_inf_update(struct hub_link* link, struct hub_user* user, struct adc_message* info)
{
	char* cid = adc_msg_get_named_argument(info, ADC_INF_FLAG_CLIENT_ID);
	char* nick_raw = adc_msg_get_named_argument(info, ADC_INF_FLAG_NICK);
	char* nick = nick_raw ? adc_msg_unescape(nick_raw) : NULL;
	int ret = 0;

	if (!cid || strcmp(cid, user->id.cid))
	{
		LOG_WARN("link: %s changed the CID of remote user %s; ignoring the update",
			link->peer_desc, user->id.nick);
		ret = -1;
	}
	else if (!nick || strcmp(nick, user->id.nick))
	{
		if (!nick || !*nick || strlen(nick) > MAX_NICK_LEN
			|| uman_change_nick(link->hub->users, user, nick) != 0)
		{
			char* old = adc_msg_escape(user->id.nick);
			LOG_WARN("link: %s renamed remote user %s to a nick that is invalid or taken; keeping the old one",
				link->peer_desc, user->id.nick);
			if (!old || adc_msg_replace_named_argument(info, ADC_INF_FLAG_NICK, old) < 0)
				ret = -1;
			hub_free(old);
		}
	}

	hub_free(cid);
	hub_free(nick_raw);
	hub_free(nick);
	return ret;
}

/* Inject a remote user from a peer's INF, and announce it to local clients. */
static void link_handle_remote_inf(struct hub_link* link, const char* binf)
{
	struct adc_message* info = adc_msg_parse(binf, strlen(binf));
	struct hub_user* user;

	/* Presence is a BINF. Anything else carrying a nick and a CID would become
	   the user's INF: sent to every client as it logs in, and a directed one
	   forwarded over every link once per remote user there. */
	if (!info || info->cmd != ADC_CMD_BINF)
	{
		LOG_WARN("link: malformed remote INF from %s", link->peer_desc);
		adc_msg_free(info);
		return;
	}

	/* Existing SID -> this is an INF update for a remote user we already hold. */
	user = uman_get_user_by_sid(link->hub->users, info->source);
	if (user)
	{
		if (user->origin_link != link)
		{
			/* SID owned by a local user or another link -- ignore (B5). */
			adc_msg_free(info);
			return;
		}
		if (link_remote_inf_update(link, user, info) < 0)
		{
			adc_msg_free(info);
			return;
		}
		adc_msg_free(user->info);
		user->info = adc_msg_incref(info);
		adc_msg_free(info);
		route_info_message(link->hub, user); /* relay the update to local clients */
		return;
	}

	/* A peer allocates from its own window, never ours, so a user from ours
	   means two nodes allocate from one window: a misconfigured node_id. Left
	   alone, it surfaces only when both pick the same SID, and the peer's
	   users take SIDs this node would hand out next. */
	if (sid_pool_in_window(link->hub->users->sids, info->source))
	{
		LOG_ERROR("link: %s announced a user with SID %s, from this node's own SID window; "
			"refusing it (does every node have its own node_id?)",
			link->peer_desc, sid_to_string(info->source));
		adc_msg_free(info);
		return;
	}

	user = user_create_remote(link->hub, link, info);
	if (!user)
	{
		adc_msg_free(info);
		return;
	}

	if (uman_add_remote(link->hub->users, user) != 0)
	{
		/* SID/nick/CID already in use across the cluster (B5 will resolve such
		   collisions; for now we just drop the duplicate). */
		LOG_WARN("link: remote user %s (sid %s) rejected as duplicate from %s",
			user->id.nick, sid_to_string(user->id.sid), link->peer_desc);
		user_destroy(user);
		adc_msg_free(info);
		return;
	}
	adc_msg_free(info); /* user holds its own reference */

	LOG_INFO("link: injected remote user %s (sid %s) from %s",
		user->id.nick, sid_to_string(user->id.sid), link->peer_desc);

	/* Announce the federated user to our local clients. */
	route_info_message(link->hub, user);
}

/* A remote user (sid) has left the peer hub: remove it locally. */
static void link_handle_remote_quit(struct hub_link* link, const char* sidstr)
{
	sid_t sid = string_to_sid(sidstr);
	struct hub_user* user = sid ? uman_get_user_by_sid(link->hub->users, sid) : NULL;

	if (!user || user->origin_link != link)
		return; /* unknown SID or not learned over this link */

	LOG_INFO("link: remote user %s (sid %s) left, from %s",
		user->id.nick, sidstr, link->peer_desc);
	uman_send_quit_message(link->hub, link->hub->users, user);
	uman_remove_remote(link->hub->users, user);
	user_destroy(user);
}

/* Forward a directed ADC message to the peer that owns the target user. */
void link_forward_message(struct hub_link* link, struct adc_message* msg)
{
	if (!link || link->state != link_state_established || !msg || !msg->cache)
		return;
	LOG_DEBUG("link: forwarding directed message to %s", link->peer_desc);
	/* "LRTE " + the full ADC message (which ends in '\n'). */
	link_send_prefixed(link, "LRTE ", msg->cache, msg->length);
}

/* Relay a locally-originated public chat/search broadcast to every link, once
   each. Presence (INF/QUI) is excluded -- it uses the B3 delta path -- and
   messages whose source is a remote user are not relayed (loop prevention: a
   broadcast that arrived over a link is delivered locally only). */
void link_relay_broadcast(struct hub_info* hub, struct adc_message* msg)
{
	struct hub_user* src;
	struct hub_link* link;

	switch (msg->cmd)
	{
		case ADC_CMD_BMSG:
		case ADC_CMD_FMSG:
		case ADC_CMD_BSCH:
		case ADC_CMD_FSCH:
			break;
		default:
			return; /* not a relayable broadcast (e.g. BINF presence) */
	}

	if (!g_links)
		return;

	src = uman_get_user_by_sid(hub->users, msg->source);
	if (!src || user_is_remote(src))
		return; /* only relay messages that originated on this hub */

	LIST_FOREACH(struct hub_link*, link, g_links,
	{
		if (link->state == link_state_established)
			link_forward_message(link, msg);
	});
}

/* The time a peer stamped a message with, or 0 if it has none that this hub's
   clock has reached. */
static time_t link_message_time(struct adc_message* msg)
{
	char* value = adc_msg_get_named_argument(msg, ADC_MSG_FLAG_TIMESTAMP);
	unsigned long long at = 0;

	if (value && *value && strlen(value) <= 19 && strspn(value, "0123456789") == strlen(value))
		at = strtoull(value, NULL, 10);
	hub_free(value);
	return at <= (unsigned long long) net_get_time() ? (time_t) at : 0;
}

/*
 * Stamp chat forwarded by a peer, and return the time it is relayed with.
 *
 * Public chat gets this hub's time: a returning client names the newest time it
 * was sent to be replayed what it missed (HIS0), and the clocks of two hubs
 * differ. Over a Unix socket the peer is a worker of the same hub, on the same
 * clock and possibly writing the same history, so its time is kept -- as it is
 * for private messages, which are not replayed, and where it is when the message
 * was actually said. A message without one (an older hub) gets a local one.
 *
 * With chat_timestamps off the flag is stripped instead, so a peer cannot put
 * timestamps on a hub that does not want them. Non-chat traffic (searches,
 * connect requests) is left alone.
 */
static time_t link_stamp_message(struct hub_link* link, struct adc_message* msg)
{
	struct hub_info* hub = link->hub;
	time_t when = net_get_time();
	int is_public = 0;

	switch (msg->cmd)
	{
		case ADC_CMD_BMSG:
		case ADC_CMD_FMSG:
			is_public = 1;
			break;

		case ADC_CMD_DMSG:
		case ADC_CMD_EMSG:
			break;

		default:
			return when;
	}

	if (!hub->config->chat_timestamps)
	{
		adc_msg_remove_timestamp(msg);
	}
	else if (is_public)
	{
		if (!net_con_is_ssl(link->connection))
		{
			time_t said = link_message_time(msg);
			if (said)
				when = said;
		}
		adc_msg_add_timestamp(msg, when);
	}
	else if (!adc_msg_has_named_argument(msg, ADC_MSG_FLAG_TIMESTAMP))
	{
		adc_msg_add_timestamp(msg, when);
	}

	/* Only this hub replays history to its users (HIS0). */
	adc_msg_remove_history_flags(msg);
	return when;
}

/* Tell the plugins of main chat said on a peer, as they are of our own users',
   so that the chat history has all that users here are shown. */
static void link_log_chat(struct hub_info* hub, struct hub_user* sender, struct adc_message* msg, time_t when)
{
	char* message;
	char* decoded;

	if (msg->cmd != ADC_CMD_BMSG && msg->cmd != ADC_CMD_FMSG)
		return;

	message = adc_msg_get_argument(msg, 0);
	decoded = message ? adc_msg_unescape(message) : NULL;
	if (decoded)
		hub_log_chat_line(hub, sender, msg, decoded, when, PLUGIN_CHAT_LINKED);
	hub_free(decoded);
	hub_free(message);
}

/* Whether a peer may route this message for one of its users: what a uhub
   peer relays and nothing else. Broadcasts are chat and searches
   (link_relay_broadcast). Directed messages are whatever the hub routes for
   its own users (see hub_handle_message), which leaves out presence and quits
   -- those travel as LINF/LQUI -- and the echoed search replies. */
static int link_route_allowed(const struct adc_message* msg)
{
	switch (msg->cache[0])
	{
		case 'B':
		case 'F':
			return msg->cmd == ADC_CMD_BMSG || msg->cmd == ADC_CMD_FMSG ||
				msg->cmd == ADC_CMD_BSCH || msg->cmd == ADC_CMD_FSCH;

		case 'D':
		case 'E':
			return msg->cmd != ADC_CMD_ERES && msg->cmd != ADC_CMD_EPSR &&
				route_user_may_send(msg);

		default:
			return 0;
	}
}

/* A peer forwarded a directed message whose target is on our side: re-route it
   locally. The original sender is a remote user we already hold. */
static void link_handle_route(struct hub_link* link, const char* adcstr)
{
	struct adc_message* msg = adc_msg_parse(adcstr, strlen(adcstr));
	struct hub_user* sender;

	if (!msg)
	{
		LOG_WARN("link: malformed routed message from %s", link->peer_desc);
		return;
	}

	/* A BINF here would show clients a nick, a CID or operator flags the hub
	   never recorded for the user; the others are refused from our own users. */
	if (!link_route_allowed(msg))
	{
		LOG_WARN("link: %s routed a %.4s, which peers do not relay", link->peer_desc, msg->cache);
		adc_msg_free(msg);
		return;
	}

	/* route_message() dereferences the source user for echo (E) messages, so a
	   known sender is required -- and it must be a remote user learned over
	   THIS link. A user's messages only ever arrive over the link to the node
	   it is connected to, so any other source SID is a peer speaking for
	   someone it does not own: one of our local users (an operator, say,
	   whose PMs a bot obeys), or a user on a third node. */
	sender = uman_get_user_by_sid(link->hub->users, msg->source);
	if (sender && sender->origin_link != link)
	{
		LOG_WARN("link: %s routed a message as sid %s, which it does not own",
			link->peer_desc, sid_to_string(msg->source));
	}
	else if (sender)
	{
		const time_t when = link_stamp_message(link, msg);
		link_log_chat(link->hub, sender, msg, when);
		LOG_DEBUG("link: delivering routed message from sid %s (via %s)",
			sid_to_string(msg->source), link->peer_desc);
		route_message(link->hub, sender, msg);
	}
	else
		LOG_WARN("link: routed message from unknown sid via %s", link->peer_desc);

	adc_msg_free(msg);
}

/* Remove every remote user learned over `link` (netsplit / link teardown). */
static void link_remove_remote_users(struct hub_link* link)
{
	struct linked_list* doomed;
	struct hub_user* user;

	if (!link->hub || !link->hub->users)
		return;

	doomed = list_create();
	if (!doomed)
		return;

	LIST_FOREACH(struct hub_user*, user, link->hub->users->list,
	{
		if (user->origin_link == link)
			list_append(doomed, user);
	});

	while ((user = (struct hub_user*) list_get_first(doomed)) != NULL)
	{
		list_remove(doomed, user);
		LOG_INFO("link: removing remote user %s (link to %s lost)", user->id.nick, link->peer_desc);
		uman_send_quit_message(link->hub, link->hub->users, user);
		uman_remove_remote(link->hub->users, user);
		user_destroy(user);
	}
	list_destroy(doomed);
}
