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
#include "util/cbuffer.h"
#include "util/list.h"
#include "network/connection.h"
#include "network/network.h"
#include "network/backend.h"
#include "network/ipcalc.h"
#include "adc/adcconst.h"
#include "adc/message.h"
#include "core/config.h"
#include "core/hub.h"
#include "core/user.h"
#include "core/usermanager.h"
#include "core/ioqueue.h"
#include "core/ipcount.h"
#include "core/metrics.h"

/* Hard cap on the request bytes we are willing to buffer before giving up. The
   metrics endpoint only ever needs the request line plus a small header block,
   so anything beyond this is malformed or hostile. */
#define METRICS_REQ_MAX 4096

/* How long (seconds) a metrics client may take to send a complete request or
   receive the response before we drop it. */
#define METRICS_TIMEOUT 10

enum metrics_phase
{
	METRICS_PHASE_READ,   /* still accumulating the HTTP request */
	METRICS_PHASE_WRITE,  /* draining the prepared response */
};

struct metrics_connection
{
	struct hub_info* hub;
	struct net_connection* connection;
	struct ip_addr_encap addr;
	enum metrics_phase phase;
	size_t req_len;                  /* bytes accumulated in req */
	char req[METRICS_REQ_MAX + 1];   /* request accumulator, always NUL-terminated */
	struct cbuffer* response;        /* full HTTP response, built once */
	size_t resp_sent;                /* bytes of response already written */
	int counted;                     /* holds a per-IP connection slot (hub->ipcount) */
};

static void metrics_destroy(struct metrics_connection* m)
{
	LOG_TRACE("metrics_destroy(): %p", m);
	if (m->counted)
		ipcount_decrement(m->hub->ipcount, &m->addr);
	if (m->connection)
	{
		net_con_close(m->connection);
		m->connection = NULL;
	}
	if (m->response)
	{
		cbuf_destroy(m->response);
		m->response = NULL;
	}
	hub_free(m);
}

/*
 * Length-aware comparison that does not short-circuit on the first differing
 * byte of equal-length inputs, so the configured token is not trivially
 * recoverable by timing the response. (Lengths may differ in timing; the token
 * length is not the secret.)
 */
static int token_equal(const char* a, const char* b)
{
	size_t la = strlen(a);
	size_t lb = strlen(b);
	size_t n = (la < lb) ? la : lb;
	size_t i;
	unsigned char diff = (unsigned char) (la != lb);
	for (i = 0; i < n; i++)
		diff |= (unsigned char) (a[i] ^ b[i]);
	return diff == 0;
}

/*
 * Build the Prometheus text-exposition body. Everything here is read straight
 * from the existing hub/network counters except the metrics.* counters added
 * for this endpoint. The connection is plain or TLS transparently -- net_con_*
 * handles the encryption, so this code is unaware of which transport is in use.
 */
static void metrics_build_body(struct hub_info* hub, struct cbuffer* body)
{
	struct net_statistics* intermediate = NULL;
	struct net_statistics* total = NULL;
	size_t uptime = (size_t) difftime(time(0), hub->tm_started);

	net_stats_get(&intermediate, &total);

#define METRIC(name, type, help) \
	cbuf_append(body, "# HELP " name " " help "\n# TYPE " name " " type "\n")

	METRIC("uhub_uptime_seconds", "gauge", "Seconds since the hub started.");
	cbuf_append_format(body, "uhub_uptime_seconds " PRINTF_SIZE_T "\n", uptime);

	METRIC("uhub_users", "gauge", "Currently logged-in users.");
	cbuf_append_format(body, "uhub_users " PRINTF_SIZE_T "\n", hub->users->count);

	METRIC("uhub_users_peak", "gauge", "Peak number of logged-in users.");
	cbuf_append_format(body, "uhub_users_peak " PRINTF_SIZE_T "\n", hub->users->count_peak);

	METRIC("uhub_users_max", "gauge", "Configured maximum number of users.");
	cbuf_append_format(body, "uhub_users_max %d\n", hub->config->max_users);

	METRIC("uhub_shared_bytes", "gauge", "Total bytes shared by connected users.");
	cbuf_append_format(body, "uhub_shared_bytes %" PRIu64 "\n", hub_get_shared_size(hub));

	METRIC("uhub_shared_files", "gauge", "Total files shared by connected users.");
	cbuf_append_format(body, "uhub_shared_files %" PRIu64 "\n", hub_get_shared_files(hub));

	METRIC("uhub_logins_total", "counter", "Successful user logins.");
	cbuf_append_format(body, "uhub_logins_total %" PRIu64 "\n", hub->metrics.logins);

	METRIC("uhub_login_failures_total", "counter", "Rejected or failed login attempts.");
	cbuf_append_format(body, "uhub_login_failures_total %" PRIu64 "\n", hub->metrics.login_failures);

	METRIC("uhub_logouts_total", "counter", "Logged-in users that disconnected.");
	cbuf_append_format(body, "uhub_logouts_total %" PRIu64 "\n", hub->metrics.logouts);

	METRIC("uhub_chat_messages_total", "counter", "Public chat messages accepted for routing.");
	cbuf_append_format(body, "uhub_chat_messages_total %" PRIu64 "\n", hub->metrics.chat_messages);

	METRIC("uhub_searches_total", "counter", "Search requests accepted for routing.");
	cbuf_append_format(body, "uhub_searches_total %" PRIu64 "\n", hub->metrics.searches);

	METRIC("uhub_search_results_total", "counter", "Search results relayed.");
	cbuf_append_format(body, "uhub_search_results_total %" PRIu64 "\n", hub->metrics.search_results);

	METRIC("uhub_partial_results_total", "counter", "Partial file sharing responses relayed (PFSR).");
	cbuf_append_format(body, "uhub_partial_results_total %" PRIu64 "\n", hub->metrics.partial_results);

	METRIC("uhub_private_messages_total", "counter", "Private chat messages accepted for routing.");
	cbuf_append_format(body, "uhub_private_messages_total %" PRIu64 "\n", hub->metrics.private_messages);

	METRIC("uhub_connect_requests_total", "counter", "Active connect requests (ConnectToMe).");
	cbuf_append_format(body, "uhub_connect_requests_total %" PRIu64 "\n", hub->metrics.connect_requests);

	METRIC("uhub_rev_connect_requests_total", "counter", "Passive connect requests (ReverseConnectToMe).");
	cbuf_append_format(body, "uhub_rev_connect_requests_total %" PRIu64 "\n", hub->metrics.rev_connect_requests);

	METRIC("uhub_broadcasts_total", "counter", "Messages broadcast to all users.");
	cbuf_append_format(body, "uhub_broadcasts_total %" PRIu64 "\n", hub->metrics.broadcasts);

	METRIC("uhub_feature_casts_total", "counter", "Feature-cast messages routed to subscribers.");
	cbuf_append_format(body, "uhub_feature_casts_total %" PRIu64 "\n", hub->metrics.feature_casts);

	METRIC("uhub_keepalives_total", "counter", "Keepalives sent to idle connections.");
	cbuf_append_format(body, "uhub_keepalives_total %" PRIu64 "\n", hub->metrics.keepalives);

	METRIC("uhub_net_tx_bytes_total", "counter", "Total bytes transmitted by the hub.");
	cbuf_append_format(body, "uhub_net_tx_bytes_total " PRINTF_SIZE_T "\n", hub->stats.net_tx_total);

	METRIC("uhub_net_rx_bytes_total", "counter", "Total bytes received by the hub.");
	cbuf_append_format(body, "uhub_net_rx_bytes_total " PRINTF_SIZE_T "\n", hub->stats.net_rx_total);

	/* The net_statistics "total" only folds in the current window on the stats
	   timer tick, so add the not-yet-flushed intermediate window for an accurate
	   running count. */
	METRIC("uhub_connections_accepted_total", "counter", "Connections accepted.");
	cbuf_append_format(body, "uhub_connections_accepted_total " PRINTF_SIZE_T "\n", total->accept + intermediate->accept);

	METRIC("uhub_connections_closed_total", "counter", "Connections closed.");
	cbuf_append_format(body, "uhub_connections_closed_total " PRINTF_SIZE_T "\n", total->closed + intermediate->closed);

	METRIC("uhub_connections_errors_total", "counter", "Connection errors.");
	cbuf_append_format(body, "uhub_connections_errors_total " PRINTF_SIZE_T "\n", total->errors + intermediate->errors);

	METRIC("uhub_tls_accept_total", "counter", "Inbound TLS handshakes accepted.");
	cbuf_append_format(body, "uhub_tls_accept_total " PRINTF_SIZE_T "\n", total->tls_accept + intermediate->tls_accept);

	/* LibreSSL does not tell which group was used; see net_ssl_get_tls_group(). */
#if !defined(LIBRESSL_VERSION_NUMBER)
	METRIC("uhub_tls_accept_post_quantum_total", "counter", "Inbound TLS handshakes with a post-quantum key exchange.");
	cbuf_append_format(body, "uhub_tls_accept_post_quantum_total " PRINTF_SIZE_T "\n", total->tls_accept_pq + intermediate->tls_accept_pq);
#endif

	METRIC("uhub_tls_connect_total", "counter", "Outbound TLS handshakes completed.");
	cbuf_append_format(body, "uhub_tls_connect_total " PRINTF_SIZE_T "\n", total->tls_connect + intermediate->tls_connect);

	METRIC("uhub_tls_error_total", "counter", "TLS errors.");
	cbuf_append_format(body, "uhub_tls_error_total " PRINTF_SIZE_T "\n", total->tls_error + intermediate->tls_error);

	METRIC("uhub_tls_close_total", "counter", "TLS connections closed.");
	cbuf_append_format(body, "uhub_tls_close_total " PRINTF_SIZE_T "\n", total->tls_close + intermediate->tls_close);

	/* Current send/receive rates (bytes/sec, normalised over the stats window). */
	METRIC("uhub_net_tx_rate_bytes", "gauge", "Current transmit rate in bytes per second.");
	cbuf_append_format(body, "uhub_net_tx_rate_bytes " PRINTF_SIZE_T "\n", hub->stats.net_tx);

	METRIC("uhub_net_rx_rate_bytes", "gauge", "Current receive rate in bytes per second.");
	cbuf_append_format(body, "uhub_net_rx_rate_bytes " PRINTF_SIZE_T "\n", hub->stats.net_rx);

	METRIC("uhub_net_tx_rate_bytes_peak", "gauge", "Peak transmit rate in bytes per second.");
	cbuf_append_format(body, "uhub_net_tx_rate_bytes_peak " PRINTF_SIZE_T "\n", hub->stats.net_tx_peak);

	METRIC("uhub_net_rx_rate_bytes_peak", "gauge", "Peak receive rate in bytes per second.");
	cbuf_append_format(body, "uhub_net_rx_rate_bytes_peak " PRINTF_SIZE_T "\n", hub->stats.net_rx_peak);

	/* A single pass over the logged-in users produces the per-user breakdowns:
	   IP family, active vs passive (whether a routable IP is advertised), the
	   aggregate send-queue backlog, and the credential-class histogram. */
	{
		struct hub_user* user;
		size_t ipv4 = 0, ipv6 = 0, active = 0, passive = 0;
		size_t send_queue_bytes = 0;
		size_t cred_guest = 0, cred_registered = 0, cred_operator = 0, cred_admin = 0, cred_bot = 0;

		LIST_FOREACH(struct hub_user*, user, hub->users->list,
		{
			if (user->id.addr.af == AF_INET6)
				ipv6++;
			else
				ipv4++;

			/* The hub always injects I4/I6 (the observed address), so presence of
			   an IP says nothing about reachability. A client signals active mode
			   by advertising its own port (U4/U6); the hub never injects those, so
			   their presence means the client offered a way to be connected to. */
			if (user->info &&
				(adc_msg_has_named_argument(user->info, ADC_INF_FLAG_IPV4_UDP_PORT) ||
				 adc_msg_has_named_argument(user->info, ADC_INF_FLAG_IPV6_UDP_PORT)))
				active++;
			else
				passive++;

			if (user->send_queue)
				send_queue_bytes += ioq_send_get_bytes(user->send_queue);

			switch (user->credentials)
			{
				case auth_cred_guest:    cred_guest++; break;
				case auth_cred_user:     cred_registered++; break;
				case auth_cred_bot:
				case auth_cred_ubot:     cred_bot++; break;
				case auth_cred_operator:
				case auth_cred_opbot:
				case auth_cred_opubot:   cred_operator++; break;
				case auth_cred_admin:
				case auth_cred_super:    cred_admin++; break;
				default: break;
			}
		});

		METRIC("uhub_users_ipv4", "gauge", "Logged-in users connected over IPv4.");
		cbuf_append_format(body, "uhub_users_ipv4 " PRINTF_SIZE_T "\n", ipv4);

		METRIC("uhub_users_ipv6", "gauge", "Logged-in users connected over IPv6.");
		cbuf_append_format(body, "uhub_users_ipv6 " PRINTF_SIZE_T "\n", ipv6);

		METRIC("uhub_users_active", "gauge", "Users advertising a routable address (can accept TCP).");
		cbuf_append_format(body, "uhub_users_active " PRINTF_SIZE_T "\n", active);

		METRIC("uhub_users_passive", "gauge", "Users not advertising a routable address (passive).");
		cbuf_append_format(body, "uhub_users_passive " PRINTF_SIZE_T "\n", passive);

		METRIC("uhub_send_queue_bytes", "gauge", "Total bytes queued for sending across all users.");
		cbuf_append_format(body, "uhub_send_queue_bytes " PRINTF_SIZE_T "\n", send_queue_bytes);

		METRIC("uhub_users_by_credential", "gauge", "Logged-in users by credential class.");
		cbuf_append_format(body, "uhub_users_by_credential{credential=\"guest\"} " PRINTF_SIZE_T "\n", cred_guest);
		cbuf_append_format(body, "uhub_users_by_credential{credential=\"registered\"} " PRINTF_SIZE_T "\n", cred_registered);
		cbuf_append_format(body, "uhub_users_by_credential{credential=\"bot\"} " PRINTF_SIZE_T "\n", cred_bot);
		cbuf_append_format(body, "uhub_users_by_credential{credential=\"operator\"} " PRINTF_SIZE_T "\n", cred_operator);
		cbuf_append_format(body, "uhub_users_by_credential{credential=\"admin\"} " PRINTF_SIZE_T "\n", cred_admin);
	}

	/* Event-loop processing time per reactor iteration (Prometheus histogram).
	   The idle poll wait is excluded, so this reflects main-thread saturation. */
	{
		struct net_loop_stats ls;
		uint64_t cumulative = 0;
		int i;

		net_backend_get_loop_stats(&ls);

		cbuf_append(body,
			"# HELP uhub_event_loop_seconds Event-loop processing time per iteration in seconds (excludes the idle poll wait).\n"
			"# TYPE uhub_event_loop_seconds histogram\n");
		for (i = 0; i < ls.n_buckets; i++)
		{
			cumulative += ls.counts[i];
			cbuf_append_format(body, "uhub_event_loop_seconds_bucket{le=\"%g\"} %" PRIu64 "\n", ls.bounds[i], cumulative);
		}
		cumulative += ls.counts[ls.n_buckets]; /* +Inf */
		cbuf_append_format(body, "uhub_event_loop_seconds_bucket{le=\"+Inf\"} %" PRIu64 "\n", cumulative);
		cbuf_append_format(body, "uhub_event_loop_seconds_sum %f\n", ls.sum);
		cbuf_append_format(body, "uhub_event_loop_seconds_count %" PRIu64 "\n", ls.count);
	}

#undef METRIC
}

/* Prepare the full HTTP response and switch the connection over to writing it. */
static void metrics_send_response(struct metrics_connection* m, int code, const char* reason, const char* content_type, struct cbuffer* body, const char* extra_headers)
{
	struct cbuffer* resp = cbuf_create(body ? cbuf_size(body) + 256 : 256);

	cbuf_append_format(resp, "HTTP/1.1 %d %s\r\n", code, reason);
	cbuf_append_format(resp, "Content-Type: %s\r\n", content_type);
	cbuf_append_format(resp, "Content-Length: " PRINTF_SIZE_T "\r\n", body ? cbuf_size(body) : (size_t) 0);
	if (extra_headers)
		cbuf_append(resp, extra_headers);
	cbuf_append(resp, "Connection: close\r\n\r\n");
	if (body)
		cbuf_append_bytes(resp, cbuf_get(body), cbuf_size(body));

	m->response = resp;
	m->resp_sent = 0;
	m->phase = METRICS_PHASE_WRITE;
	net_con_update(m->connection, NET_EVENT_WRITE);
}

/* Tiny canned text/plain error response. */
static void metrics_send_error(struct metrics_connection* m, int code, const char* reason, const char* extra_headers)
{
	struct cbuffer* body = cbuf_create(64);
	cbuf_append_format(body, "%d %s\n", code, reason);
	metrics_send_response(m, code, reason, "text/plain; charset=utf-8", body, extra_headers);
	cbuf_destroy(body);
}

/*
 * Validate a complete HTTP request against the configured metrics path and
 * token. Pure: no I/O and no global state, so it is exercised directly by the
 * unit tests. metrics_handle_request() maps the result to a response.
 */
enum metrics_result metrics_classify_request(const char* req, const char* metrics_path, const char* metrics_token)
{
	const char* p;
	char path[512];
	size_t path_len;
	const char* line;
	int authorized = 0;

	/* Method: only GET serves metrics. */
	if (strncmp(req, "GET ", 4) != 0)
		return METRICS_BAD_METHOD;

	/* Path: from after "GET " up to the next space, stripping any query string. */
	p = req + 4;
	path_len = 0;
	while (p[path_len] && p[path_len] != ' ' && p[path_len] != '?'
		&& p[path_len] != '\r' && p[path_len] != '\n')
	{
		if (path_len >= sizeof(path) - 1)
			return METRICS_URI_TOO_LONG;
		path[path_len] = p[path_len];
		path_len++;
	}
	path[path_len] = '\0';

	if (strcmp(path, metrics_path) != 0)
		return METRICS_NOT_FOUND;

	/* Authorization: Bearer <token> -- scan the header lines case-insensitively. */
	line = strstr(req, "\r\n");
	while (line)
	{
		line += 2; /* step over the CRLF onto the next header line */
		if (line[0] == '\r' || line[0] == '\0')
			break; /* reached the blank line that ends the headers */

		if (strncasecmp(line, "Authorization:", 14) == 0)
		{
			const char* v = line + 14;
			const char* end;
			char token[256];
			size_t tlen = 0;

			while (*v == ' ' || *v == '\t')
				v++;
			if (strncasecmp(v, "Bearer", 6) == 0 && (v[6] == ' ' || v[6] == '\t'))
			{
				v += 6;
				while (*v == ' ' || *v == '\t')
					v++;
				end = v;
				while (*end && *end != '\r' && *end != '\n')
					end++;
				/* trim trailing whitespace */
				while (end > v && (end[-1] == ' ' || end[-1] == '\t'))
					end--;
				tlen = (size_t) (end - v);
				if (tlen < sizeof(token))
				{
					memcpy(token, v, tlen);
					token[tlen] = '\0';
					if (token_equal(token, metrics_token))
						authorized = 1;
				}
			}
			break; /* only the first Authorization header matters */
		}
		line = strstr(line, "\r\n");
	}

	return authorized ? METRICS_OK : METRICS_FORBIDDEN;
}

/* The request target (path) of a request line, without any query string, or
   0 if it does not fit in out. */
static int http_request_path(const char* req, char* out, size_t out_size)
{
	const char* p = strchr(req, ' ');
	size_t len = 0;

	if (!p)
		return 0;
	p++;
	while (p[len] && p[len] != ' ' && p[len] != '?' && p[len] != '\r' && p[len] != '\n')
	{
		if (len >= out_size - 1)
			return 0;
		out[len] = p[len];
		len++;
	}
	out[len] = '\0';
	return 1;
}

enum metrics_result http_classify_request(const char* req, const char* metrics_path, const char* metrics_token, int redirect)
{
	enum metrics_result result;
	char path[512];

	if (!metrics_token)
		return redirect ? METRICS_REDIRECT : METRICS_NOT_FOUND;

	result = metrics_classify_request(req, metrics_path, metrics_token);
	if (!redirect)
		return result;

	/* A POST to the metrics path is still told off for its method; a POST
	   anywhere else is just someone in the wrong place. */
	if (result == METRICS_NOT_FOUND)
		return METRICS_REDIRECT;
	if (result == METRICS_BAD_METHOD && (!http_request_path(req, path, sizeof(path)) || strcmp(path, metrics_path) != 0))
		return METRICS_REDIRECT;
	return result;
}

int http_redirect_valid_url(const char* url)
{
	const char* p;

	if (!url)
		return 0;
	/* https:// only: a browser sent to an http:// site leaves the hub's
	   address for one in plain text. */
	if (strncmp(url, "https://", 8))
		return 0;
	p = url + 8;
	if (!*p)
		return 0;
	for (; *p; p++)
	{
		unsigned char c = (unsigned char) *p;
		if (c <= ' ' || c == 0x7f || c == '"' || c == '<' || c == '>')
			return 0;
	}
	return 1;
}

int metrics_plain_text_allowed(int tls_enable, int is_tls, const struct ip_addr_encap* peer)
{
	return is_tls || !tls_enable || ip_is_loopback(peer);
}

int metrics_http_wanted(struct hub_info* hub)
{
	struct hub_config* config = hub->config;
	return (config->metrics_enable && *config->metrics_token) || http_redirect_valid_url(config->http_redirect_addr);
}

/*
 * The request line and headers are complete. Classify the request, then queue
 * the metrics document, the redirect, or the matching error response.
 */
static void metrics_handle_request(struct metrics_connection* m)
{
	struct hub_config* config = m->hub->config;
	const char* token = (config->metrics_enable && *config->metrics_token) ? config->metrics_token : NULL;
	int redirect = http_redirect_valid_url(config->http_redirect_addr);
	enum metrics_result result = http_classify_request(m->req, config->metrics_path, token, redirect);

	/* The metrics path in plain text from off this host: refuse it whether or
	   not the token was right, so a scraper set up over http:// fails
	   visibly instead of working while it leaks the token. */
	if ((result == METRICS_OK || result == METRICS_FORBIDDEN) &&
	    !metrics_plain_text_allowed(config->tls_enable, net_con_is_ssl(m->connection), &m->addr))
	{
		LOG_DEBUG("metrics: refused a plain-text request from %s; use https://", ip_convert_to_string(&m->addr));
		metrics_send_error(m, 403, "Forbidden: use https://", NULL);
		return;
	}

	switch (result)
	{
		case METRICS_REDIRECT:
		{
			struct cbuffer* body = cbuf_create(256);
			struct cbuffer* headers = cbuf_create(256);
			cbuf_append_format(body, "<html><body><a href=\"%s\">%s</a></body></html>\n", config->http_redirect_addr, config->http_redirect_addr);
			cbuf_append_format(headers, "Location: %s\r\n", config->http_redirect_addr);
			metrics_send_response(m, 307, "Temporary Redirect", "text/html; charset=utf-8", body, cbuf_get(headers));
			cbuf_destroy(headers);
			cbuf_destroy(body);
			return;
		}

		case METRICS_BAD_METHOD:
			metrics_send_error(m, 405, "Method Not Allowed", "Allow: GET\r\n");
			return;

		case METRICS_URI_TOO_LONG:
			metrics_send_error(m, 414, "URI Too Long", NULL);
			return;

		case METRICS_NOT_FOUND:
			metrics_send_error(m, 404, "Not Found", NULL);
			return;

		case METRICS_FORBIDDEN:
			metrics_send_error(m, 403, "Forbidden", "WWW-Authenticate: Bearer\r\n");
			return;

		case METRICS_OK:
		{
			struct cbuffer* body = cbuf_create(2048);
			metrics_build_body(m->hub, body);
			metrics_send_response(m, 200, "OK", "text/plain; version=0.0.4; charset=utf-8", body, NULL);
			cbuf_destroy(body);
			return;
		}
	}
}

static void metrics_net_event(struct net_connection* con, int events, void* arg)
{
	struct metrics_connection* m = (struct metrics_connection*) arg;

	if (events & NET_EVENT_TIMEOUT)
	{
		metrics_destroy(m);
		return;
	}

	if (m->phase == METRICS_PHASE_READ && (events & NET_EVENT_READ))
	{
		ssize_t bytes = net_con_recv(con, m->req + m->req_len, METRICS_REQ_MAX - m->req_len);
		if (bytes < 0)
		{
			metrics_destroy(m);
			return;
		}
		if (bytes == 0)
			return; /* EWOULDBLOCK/EINTR -- wait for more */

		m->req_len += (size_t) bytes;
		m->req[m->req_len] = '\0';

		if (strstr(m->req, "\r\n\r\n"))
		{
			metrics_handle_request(m); /* transitions to WRITE phase */
			return;
		}

		if (m->req_len >= METRICS_REQ_MAX)
		{
			metrics_send_error(m, 431, "Request Header Fields Too Large", NULL);
			return;
		}
		return;
	}

	if (m->phase == METRICS_PHASE_WRITE && (events & NET_EVENT_WRITE))
	{
		size_t total = cbuf_size(m->response);
		while (m->resp_sent < total)
		{
			ssize_t sent = net_con_send(con, cbuf_get(m->response) + m->resp_sent, total - m->resp_sent);
			if (sent < 0)
			{
				metrics_destroy(m);
				return;
			}
			if (sent == 0)
				return; /* EWOULDBLOCK -- resume on the next writable event */
			m->resp_sent += (size_t) sent;
		}
		/* Response fully written. */
		metrics_destroy(m);
		return;
	}
}

void metrics_handle_connection(struct hub_info* hub, struct net_connection* con, struct ip_addr_encap* addr, int counted)
{
	struct metrics_connection* m = (struct metrics_connection*) hub_malloc_zero(sizeof(struct metrics_connection));
	if (!m)
	{
		net_con_close(con); /* OOM -- just drop it */
		if (counted)
			ipcount_decrement(hub->ipcount, addr);
		return;
	}

	LOG_TRACE("metrics_handle_connection(): %p from %s", m, ip_convert_to_string(addr));

	m->hub = hub;
	m->connection = con;
	m->counted = counted;
	m->phase = METRICS_PHASE_READ;
	memcpy(&m->addr, addr, sizeof(struct ip_addr_encap));

	net_con_reinitialize(con, metrics_net_event, m, NET_EVENT_READ);
	net_con_set_timeout(con, METRICS_TIMEOUT);
}
