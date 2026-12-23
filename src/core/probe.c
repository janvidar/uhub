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
#include "network/connection.h"
#include "network/network.h"
#include "core/config.h"
#include "core/hub.h"
#include "core/ipcount.h"
#include "core/link.h"
#include "core/metrics.h"
#include "core/probe.h"
#include "core/regserver.h"
#include "core/user.h"
#include "probe.h"

#define PROBE_RECV_SIZE 12
#define PROBE_TLS_HANDSHAKE 22 /* content type of the record a ClientHello is in */
static char probe_recvbuf[PROBE_RECV_SIZE];

enum probe_protocol probe_classify(const char* buf, size_t len)
{
	const unsigned char* b = (const unsigned char*) buf;

	if (len < 4)
		return probe_protocol_incomplete;

	/* TLS ClientHello: handshake record (22), major version 3, handshake type
	   client_hello (1), and the version echoed at offset 9. Needs 11 bytes. */
	if (len >= 11 && b[0] == 22 && b[1] == 3 && b[5] == 1 && b[9] == b[1])
		return probe_protocol_tls;

	if (memcmp(buf, "HSUP", 4) == 0 || memcmp(buf, "HTCP", 4) == 0)
		return probe_protocol_adc;

	if (memcmp(buf, "LCHA", 4) == 0)
		return probe_protocol_link;

	if (memcmp(buf, "GET ", 4) == 0 || memcmp(buf, "POST", 4) == 0 || memcmp(buf, "HEAD", 4) == 0)
		return probe_protocol_http;

	return probe_protocol_unsupported;
}

/*
 * Where to send a plain ADC client when TLS is required: tls_require_redirect_addr
 * if set, else this hub's own adcs:// address with its keyprint -- hub_address
 * when configured, otherwise the address and port the client actually reached,
 * which is right even for a hub bound to a wildcard address or an alt port.
 */
static int probe_tls_redirect_address(struct hub_probe* probe, char* out, size_t out_size)
{
	struct hub_config* config = probe->hub->config;
	int sd = net_con_get_sd(probe->connection);
	int port = net_get_local_port(sd);

	if (*config->tls_require_redirect_addr)
	{
		int n = snprintf(out, out_size, "%s", config->tls_require_redirect_addr);
		return n > 0 && (size_t) n < out_size;
	}

	if (port < 1)
		port = config->server_port;

	if (*config->hub_address &&
	    regserver_hub_url(config->hub_address, 1, port, probe->hub->tls_keyprint, out, out_size))
		return 1;

	return regserver_hub_url(net_get_local_address(sd), 1, port, probe->hub->tls_keyprint, out, out_size);
}

/* Tell a plain ADC client to come back over TLS: a SUP, a SID and a QUI that
   carries the redirect, which is all a client reads before it has logged in.

   The IINF in between is the hub's INF a client expects after the SID, with a
   placeholder name: the real hub is not being shown here, only pointed at.
   Anything reading this exchange -- a pinger, a hub list -- must read on to
   the IQUI rather than take the name from that IINF, or it records the hub as
   "Redirecting..." and never sees the RD address (#136). */
static void probe_send_tls_redirect(struct hub_probe* probe)
{
	char addr[512];
	char buf[1024];
	char* escaped;
	int len;

	if (!probe_tls_redirect_address(probe, addr, sizeof(addr)))
	{
		LOG_TRACE("Not TLS connection - no redirect address, closing connection.");
		return;
	}

	escaped = adc_msg_escape(addr);
	len = snprintf(buf, sizeof(buf),
		"ISUP " ADC_PROTO_SUPPORT "\nISID AAAB\nIINF NIRedirecting...\n"
		"IQUI AAAB MSThis\\shub\\srequires\\san\\sencrypted\\s(adcs://)\\sconnection. RD%s\n", escaped);
	hub_free(escaped);
	if (len > 0 && (size_t) len < sizeof(buf))
		net_con_send(probe->connection, buf, (size_t) len);
	LOG_TRACE("Not TLS connection - Redirecting to %s.", addr);
}

/* Start a TLS handshake and re-probe the *decrypted* stream once it completes.
   net_ssl_callback() drives the handshake and re-enters probe_net_event() with
   NET_EVENT_READ when the connection is established, or NET_EVENT_ERROR when it
   failed. This lets ADC and the HTTP metrics endpoint share a port over TLS too. */
static void probe_start_tls(struct hub_probe* probe)
{
	if (!probe->hub->config->tls_enable)
	{
		LOG_TRACE("Probed TLS connection. TLS disabled in hub.");
		probe_destroy(probe);
		return;
	}

	LOG_TRACE("Probed TLS connection");
	probe->tls = 1;
	if (net_con_ssl_handshake(probe->connection, net_con_ssl_mode_server, probe->hub->ctx) < 0)
	{
		LOG_TRACE("TLS handshake negotiation failed.");
		probe_destroy(probe);
	}
}

static void probe_net_event(struct net_connection* con, int events, void *arg)
{
	(void) arg;
	struct hub_probe* probe = (struct hub_probe*) net_con_get_ptr(con);
	if (events == NET_EVENT_TIMEOUT || (events & NET_EVENT_ERROR))
	{
		probe_destroy(probe);
		return;
	}

	if (events & NET_EVENT_READ)
	{
		int bytes;

		/* Only a TLS record starts with 22, so one byte decides it, and the TLS
		   layer waits for the rest. Peeked at, since the handshake reads it. */
		if (!probe->tls)
		{
			bytes = net_con_peek(con, probe_recvbuf, 1);
			if (bytes < 0)
			{
				probe_destroy(probe);
				return;
			}
			if (bytes == 0)
				return;
			if (probe_recvbuf[0] == PROBE_TLS_HANDSHAKE)
			{
				probe_start_tls(probe);
				return;
			}
		}

		/* Taken off the socket, not peeked at: fewer than 4 bytes left there
		   would have the backend call us over and over until more arrive. */
		bytes = net_con_prefetch(con, probe_recvbuf, PROBE_RECV_SIZE);
		if (bytes < 0)
		{
			probe_destroy(probe);
			return;
		}

		if (bytes >= 4)
		{
			enum probe_protocol proto = probe_classify(probe_recvbuf, (size_t) bytes);

			/* "HSUP" starts a normal login; "HTCP" starts an HBRI secondary-
			   protocol validation connection (see hbri.c). Both are ADC and
			   handled by the per-user command dispatcher once a user exists. */
			if (proto == probe_protocol_adc)
			{
				LOG_TRACE("Probed ADC");
				if (!probe->tls && probe->hub->config->tls_enable && probe->hub->config->tls_require)
				{
					probe_send_tls_redirect(probe);
				}
				else
				{
					struct hub_user* user = user_create(probe->hub, probe->connection, &probe->addr);
					if (user)
					{
						probe->connection = 0;
						/* Transfer the per-IP connection slot from the probe to
						   the user so it is released only when the user is torn
						   down (see user_destroy), not now at probe_destroy. */
						user->counted = probe->counted;
						probe->counted = 0;
						/* No read event announces the bytes we prefetched. Kick the
						   freshly installed handler once so it processes them. */
						net_con_callback(con, NET_EVENT_READ);
					}
				}
				probe_destroy(probe);
				return;
			}
			else if (proto == probe_protocol_link)
			{
				/* Hub-to-hub link handshake (see link.c). Links reuse the
				   normal hub port; hand the connection to the link layer. */
				LOG_TRACE("Probed hub link connection from %s", ip_convert_to_string(&probe->addr));
				if (link_accept(probe->hub, probe->connection, &probe->addr))
					probe->connection = 0; /* ownership transferred to the link */
				probe_destroy(probe);
				return;
			}
			else if (proto == probe_protocol_http)
			{
				/* Looks like HTTP (plaintext, or decrypted on a TLS connection). If
				   the metrics endpoint is enabled (and a token is configured) or
				   http_redirect_addr is set, hand the connection off to the HTTP
				   handler; it does its own method/path/token checks, picks between
				   metrics and the redirect, and transparently uses TLS when con is
				   encrypted. Otherwise it stays unsupported. */
				if (metrics_http_wanted(probe->hub))
				{
					LOG_TRACE("Probed HTTP connection - serving metrics / redirect (%s)", ip_convert_to_string(&probe->addr));
					/* The per-IP connection slot goes with it, as for a user. */
					metrics_handle_connection(probe->hub, probe->connection, &probe->addr, probe->counted);
					probe->connection = 0;
					probe->counted = 0;
					/* See the ADC branch. */
					net_con_callback(con, NET_EVENT_READ);
					probe_destroy(probe);
					return;
				}

				/* Looks like HTTP - Not supported, but we log it. */
				LOG_TRACE("Probed HTTP connection. Not supported closing connection (%s)", ip_convert_to_string(&probe->addr));
				const char* buf = "501 Not implemented\r\n\r\n";
				net_con_send(con, buf, strlen(buf));
			}
			else
			{
				LOG_TRACE("Probed unsupported protocol: %x%x%x%x.", (int) probe_recvbuf[0], (int) probe_recvbuf[1], (int) probe_recvbuf[2], (int) probe_recvbuf[3]);
			}
			probe_destroy(probe);
			return;
		}
	}
}

struct hub_probe* probe_create(struct hub_info* hub, int sd, struct ip_addr_encap* addr)
{
	struct hub_probe* probe = (struct hub_probe*) hub_malloc_zero(sizeof(struct hub_probe));

	if (probe == NULL)
		return NULL; /* OOM */

	LOG_TRACE("probe_create(): %p", probe);

	probe->hub = hub;
	probe->connection = net_con_create();
	net_con_initialize(probe->connection, sd, probe_net_event, probe, NET_EVENT_READ);
	net_con_set_timeout(probe->connection, TIMEOUT_CONNECTED);

	memcpy(&probe->addr, addr, sizeof(struct ip_addr_encap));
	return probe;
}

void probe_destroy(struct hub_probe* probe)
{
	LOG_TRACE("probe_destroy(): %p (connection=%p)", probe, probe->connection);
	/* Release the per-IP slot unless it was transferred to a user (which then
	   owns it). Also covers the link handoff, which does not track. */
	if (probe->counted)
	{
		ipcount_decrement(probe->hub->ipcount, &probe->addr);
		probe->counted = 0;
	}
	if (probe->connection)
	{
		net_con_close(probe->connection);
		probe->connection = 0;
	}
	hub_free(probe);
}
