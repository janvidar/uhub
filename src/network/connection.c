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
#include "uhub_limits.h"
#include "util/log.h"
#include "util/memory.h"
#include "network/connection.h"
#include "network/dnsresolver.h"
#include "network/network.h"
#include "network/common.h"
#include "network/backend.h"

static int is_blocked_or_interrupted()
{
	int err = net_error();
	return
#ifdef WINSOCK
				err == WSAEWOULDBLOCK
#else
				err == EWOULDBLOCK
#endif
				|| err == EINTR;
}

ssize_t net_con_send(struct net_connection* con, const void* buf, size_t len)
{
	int ret;
	if (!con->ssl)
	{
		ret = net_send(con->sd, buf, len, UHUB_SEND_SIGNAL);
		if (ret == -1)
		{
			if (is_blocked_or_interrupted())
				return 0;
			return -1;
		}
	}
	else
	{
		ret = net_ssl_send(con, buf, len);
	}
	if (ret > 0)
		con->last_send = net_get_time();
	return ret;
}

#ifdef HAVE_FUNC_WRITEV
ssize_t net_con_writev(struct net_connection* con, const struct iovec* iov, int iovcnt)
{
	/* Plaintext scatter-gather only. TLS coalescing is handled in the send
	   queue (SSL_write has no iovec form), so this is never called on an SSL
	   connection. */
	ssize_t ret = writev(con->sd, iov, iovcnt);
	if (ret == -1)
	{
		if (is_blocked_or_interrupted())
			return 0;
		return -1;
	}
	con->last_send = net_get_time();
	return ret;
}
#endif

static ssize_t net_con_recv_raw(struct net_connection* con, void* buf, size_t len)
{
	int ret;
	if (!con->ssl)
	{
		ret = net_recv(con->sd, buf, len, 0);
		if (ret == -1)
		{
			if (is_blocked_or_interrupted())
				return 0;
			return -net_error();
		}
		else if (ret == 0)
		{
			return -1;
		}
	}
	else
	{
		ret = net_ssl_recv(con, buf, len);
	}
	if (ret > 0)
		con->last_recv = net_get_time();
	return ret;
}

ssize_t net_con_recv(struct net_connection* con, void* buf, size_t len)
{
	size_t held = MIN(con->prefetch_len, len);
	ssize_t ret;

	if (!held)
		return net_con_recv_raw(con, buf, len);

	memcpy(buf, con->prefetch, held);
	con->prefetch_len -= held;
	memmove(con->prefetch, con->prefetch + held, con->prefetch_len);
	if (held == len)
		return (ssize_t) held;

	/* Read on: over TLS the rest of the record is already in the SSL layer,
	   where no event announces it. An error here comes back on the next call. */
	ret = net_con_recv_raw(con, (char*) buf + held, len - held);
	return (ssize_t) held + (ret > 0 ? ret : 0);
}

ssize_t net_con_prefetch(struct net_connection* con, void* buf, size_t len)
{
	len = MIN(len, (size_t) NET_CON_PREFETCH_MAX);

	while (con->prefetch_len < len)
	{
		ssize_t ret = net_con_recv_raw(con, con->prefetch + con->prefetch_len, len - con->prefetch_len);
		if (ret < 0)
			return ret;
		if (ret == 0)
			break;
		con->prefetch_len += (size_t) ret;
	}

	len = MIN(len, con->prefetch_len);
	memcpy(buf, con->prefetch, len);
	return (ssize_t) len;
}

int net_con_accept_pause(struct net_connection* listener)
{
	switch (net_error())
	{
#ifdef WINSOCK
		case WSAEMFILE:
		case WSAENOBUFS:
#else
		case EMFILE:
		case ENFILE:
		case ENOBUFS:
		case ENOMEM:
#endif
			net_con_update(listener, 0);
			net_con_set_timeout(listener, 1);
			return 1;
		default:
			return 0;
	}
}

void net_con_accept_resume(struct net_connection* listener)
{
	net_con_update(listener, NET_EVENT_READ);
}

ssize_t net_con_peek(struct net_connection* con, void* buf, size_t len)
{
	int ret;
	if (con->ssl)
		return net_ssl_peek(con, buf, len);

	ret = net_recv(con->sd, buf, len, MSG_PEEK);
	if (ret == -1)
	{
		if (is_blocked_or_interrupted())
			return 0;
		return -net_error();
	}
	else if (ret == 0)
		return -1;
	return ret;
}

int net_con_is_ssl(struct net_connection* con)
{
	return !!con->ssl;
}

int net_con_is_dead(struct net_connection* con)
{
	char byte;
	ssize_t ret;

	if (!con || con->sd == -1 || (con->flags & NET_CLEANUP))
		return 1;

	if (net_get_socket_error(con->sd) != 0)
		return 1;

	/* The raw socket, not net_con_peek(): that goes through SSL_peek() on a TLS
	   connection, which drains the socket into OpenSSL's buffer and leaves
	   level-triggered epoll with no read event to re-fire. */
	ret = net_recv(con->sd, &byte, 1, MSG_PEEK);
	if (ret == 0)
		return 1;
	if (ret == -1 && !is_blocked_or_interrupted())
		return 1;

	return 0;
}

int net_con_get_sd(struct net_connection* con)
{
	return con->sd;
}

void* net_con_get_ptr(struct net_connection* con)
{
	return con->ptr;
}

time_t net_con_get_last_send(struct net_connection* con)
{
	return con->last_send;
}

time_t net_con_get_last_recv(struct net_connection* con)
{
	return con->last_recv;
}

void net_con_update(struct net_connection* con, int events)
{
	if (con->ssl)
		net_ssl_update(con, events);
	else
		net_backend_update(con, events);
}

void net_con_reinitialize(struct net_connection* con, net_connection_cb callback, const void* ptr, int events)
{
	con->callback = callback;
	con->ptr = (void*) ptr;
	net_con_update(con, events);
}

void net_con_destroy(struct net_connection* con)
{
	if (con && con->ssl)
		net_ssl_destroy(con);
	hub_free(con);
}

void net_con_callback(struct net_connection* con, int events)
{
	if (con->flags & NET_CLEANUP)
		return;

	if (events == NET_EVENT_TIMEOUT)
	{
		LOG_TRACE("net_con_callback(%p, TIMEOUT)", con);
		con->callback(con, events, con->ptr);
		return;
	}

	if (con->ssl)
		net_ssl_callback(con, events);
	else
		con->callback(con, events, con->ptr);
}

struct net_connect_job
{
	struct net_connection* con;
	struct net_connect_handle* handle;
	struct sockaddr_storage addr;
	struct net_connect_job* next;
	int connecting; /* 0 = connect() not yet issued, 1 = in progress */
};

struct net_connect_handle
{
	const char* address;
	uint16_t port;
	void* ptr;
	net_connect_cb callback;
	struct net_dns_job* dns;
	const struct net_dns_result* result;
	struct net_connect_job* job4;
	struct net_connect_job* job6;
	enum net_connect_status last_error;
};

static void net_connect_callback(struct net_connect_handle* handle, enum net_connect_status status, struct net_connection* con);
static void net_connect_job_internal_cb(struct net_connection* con, int event, void* ptr);
static int net_connect_process_queue(struct net_connect_handle* handle, struct net_connect_job* job);

static const char* net_connect_status_to_string(enum net_connect_status status)
{
	switch (status)
	{
		case net_connect_status_ok:             return "connected";
		case net_connect_status_host_not_found: return "host not found";
		case net_connect_status_no_address:     return "no usable address";
		case net_connect_status_dns_error:      return "DNS error";
		case net_connect_status_refused:        return "connection refused";
		case net_connect_status_unreachable:    return "network unreachable";
		case net_connect_status_timeout:        return "connection timed out";
		case net_connect_status_socket_error:   return "socket error";
	}
	return "unknown error";
}

/*
 * Every address in both families has been exhausted without connecting.
 * This is the only place an outbound-connect failure is logged: per-address
 * failures are kept at trace level, so "network unreachable" is reported only
 * when every candidate address - IPv6 and IPv4 alike - was unreachable. If
 * either family connects, this path is never reached and nothing is logged.
 */
static void net_connect_report_failure(struct net_connect_handle* handle)
{
	LOG_ERROR("Unable to connect to %s:%d: %s", handle->address, (int) handle->port,
		net_connect_status_to_string(handle->last_error));
	net_stats_add_error();
	net_connect_callback(handle, handle->last_error, NULL);
}

/** Winsock has error codes of its own; map those a connect gives to errno's. */
static int net_connect_errno(int err)
{
#ifdef WINSOCK
	switch (err)
	{
		case WSAEWOULDBLOCK:
		case WSAEINPROGRESS:  return EINPROGRESS;
		case WSAEALREADY:     return EALREADY;
		case WSAEINTR:        return EINTR;
		case WSAECONNREFUSED: return ECONNREFUSED;
		case WSAENETUNREACH:  return ENETUNREACH;
		case WSAEHOSTUNREACH: return EHOSTUNREACH;
		case WSAETIMEDOUT:    return ETIMEDOUT;
	}
#endif
	return err;
}

/**
 * Check if a connection job is completed.
 * @return -1 on completed with an error, 0 on not yet completed, or 1 if completed successfully (connected).
 */
static int net_connect_job_check(struct net_connect_job* job)
{
	struct net_connection* con = job->con;
	int af = job->addr.ss_family;
	enum net_connect_status status;
	int sockerr;

	if (!job->connecting)
	{
		/* Initial attempt: issue the non-blocking connect once. */
		int ret = net_connect(net_con_get_sd(con), (struct sockaddr*) &job->addr, af == AF_INET ? sizeof(struct sockaddr_in) : sizeof(struct sockaddr_in6));
		job->connecting = 1;
		if (ret == 0)
		{
			LOG_TRACE("net_connect_job_check(): Socket connected!");
			job->con = NULL;
			net_con_clear_timeout(con);
			net_connect_callback(job->handle, net_connect_status_ok, con);
			return 1;
		}
		sockerr = net_connect_errno(net_error());
		if (sockerr == EALREADY || sockerr == EINPROGRESS || sockerr == EWOULDBLOCK || sockerr == EINTR)
			return 0; /* in progress -- wait for the socket to become writable */
	}
	else
	{
		/* The attempt has completed (the socket is writable). Retrieve the
		   result with SO_ERROR: re-calling connect() does not reliably report
		   the connection error on BSD/macOS (it may return EINVAL/EISCONN). */
		sockerr = net_connect_errno(net_get_socket_error(net_con_get_sd(con)));
		if (sockerr == 0)
		{
			LOG_TRACE("net_connect_job_check(): Socket connected!");
			job->con = NULL;
			net_con_clear_timeout(con);
			net_connect_callback(job->handle, net_connect_status_ok, con);
			return 1;
		}
	}
	LOG_TRACE("net_connect_job_check(): Socket error (%d)!", sockerr);

	switch (sockerr)
	{
		case ECONNREFUSED:
			status = net_connect_status_refused;
			break;
		case ENETUNREACH:
		case EHOSTUNREACH:
			status = net_connect_status_unreachable;
			break;
		case ETIMEDOUT:
			status = net_connect_status_timeout;
			break;

		default:
			status = net_connect_status_socket_error;
	}

	/*
	 * This address failed. Record the reason but do not invoke the terminal
	 * callback here: the caller will try the next address and only report
	 * failure once every address has been exhausted.
	 */
	job->handle->last_error = status;
	return -1;
}

static void net_connect_job_free(struct net_connect_job* job)
{
	if (job->con)
		net_con_close(job->con);
	job->handle = NULL;
	job->next = NULL;
	hub_free(job);
}

static void net_connect_job_stop(struct net_connect_job* job)
{
	if (job->addr.ss_family == AF_INET6)
	{
		job->handle->job6 = job->next;
	}
	else
	{
		job->handle->job4 = job->next;
	}

	net_connect_job_free(job);
}

static int net_connect_depleted(struct net_connect_handle* handle)
{
	return (!handle->job6 && !handle->job4);
}

static int net_connect_job_process(struct net_connect_job* job)
{
	int sd;
	if (!job->con)
	{
		sd = net_socket_create(job->addr.ss_family, SOCK_STREAM, IPPROTO_TCP);
		if (sd == -1)
		{
			LOG_DEBUG("net_connect_job_process: Unable to create socket!");
			job->handle->last_error = net_connect_status_socket_error;
			return -1;
		}

		job->con = 	net_con_create();
		net_con_initialize(job->con, sd, net_connect_job_internal_cb, job, NET_EVENT_WRITE);
		net_con_set_timeout(job->con, TIMEOUT_CONNECTED);
	}

	return net_connect_job_check(job);
}


/*
 * Drop a connect job that has failed (timed out or errored) and try the next
 * address of the same family. If no connection attempt remains in either
 * family, report the connect failure to the caller (using the last recorded
 * error).
 *
 * @return 1 if a connection succeeded synchronously (the handle has been
 *         destroyed and must not be touched), 0 otherwise.
 */
static int net_connect_failover(struct net_connect_handle* handle, struct net_connect_job* job)
{
	struct net_connect_job* next_job = job->next;

	/* Frees job and advances the family list head to next_job. */
	net_connect_job_stop(job);

	if (next_job && net_connect_process_queue(handle, next_job) == 1)
		return 1; /* connected - handle destroyed */

	if (net_connect_depleted(handle))
	{
		LOG_TRACE("No more addresses left. Unable to connect!");
		net_connect_report_failure(handle);
	}
	return 0;
}

/*
 * Internal callback used to establish an outbound connection.
 */
static void net_connect_job_internal_cb(struct net_connection* con, int event, void* ptr)
{
	(void) ptr;
	struct net_connect_job* job = net_con_get_ptr(con);
	struct net_connect_handle* handle = job->handle;

	if (event == NET_EVENT_TIMEOUT)
	{
		handle->last_error = net_connect_status_timeout;
		net_connect_failover(handle, job);
		return;
	}

	if (event == NET_EVENT_WRITE)
	{
		int ret = net_connect_job_process(job);
		if (ret < 0)
			net_connect_failover(handle, job);
		/* ret == 0: still connecting; ret == 1: connected (handle destroyed). */
	}
}


static void net_connect_cancel(struct net_connect_handle* handle)
{
	struct net_connect_job* job;

	job = handle->job6;
	while (job)
	{
		job = job->next;
		net_connect_job_free(handle->job6);
		handle->job6 = job;
	}

	job = handle->job4;
	while (job)
	{
		job = job->next;
		net_connect_job_free(handle->job4);
		handle->job4 = job;
	}
}


static int net_connect_process_queue(struct net_connect_handle* handle, struct net_connect_job* job)
{
	(void) handle;
	int ret;
	while (job)
	{
		ret = net_connect_job_process(job);
		if (ret < 0)
		{
			/* This address failed; drop it and move on to the next one.
			 * net_connect_job_stop() frees job, so capture the successor
			 * first to avoid walking freed memory. */
			struct net_connect_job* next = job->next;
			net_connect_job_stop(job);
			job = next;
			continue;
		}
		else if (ret == 0)
		{
			// Connection in progress; wait for the socket event.
			return 0;
		}
		else
		{
			// Connected.
			return 1;
		}
	}
	return -1;
}

static int net_connect_process(struct net_connect_handle* handle)
{
	if (net_connect_process_queue(handle, handle->job6) == 1)
		return 1; // Connected - cool!

	if (net_connect_process_queue(handle, handle->job4) == 1)
		return 1;

	// Neither family has a connection attempt left: every address failed
	// synchronously (or there were none to try).
	if (net_connect_depleted(handle))
	{
		net_connect_report_failure(handle);
		return -1;
	}

	return 0;
}


static int net_connect_job_schedule(struct net_connect_handle* handle, struct ip_addr_encap* addr)
{
	struct net_connect_job* job;
	struct sockaddr_in* addr4;
	struct sockaddr_in6* addr6;

	if (addr->af == AF_INET6 && !net_is_ipv6_supported())
	{
		LOG_TRACE("net_connect_job_schedule(): Skipping IPv6 support since IPv6 is not supported.");
		return 0;
	}
	else
	{
		job = hub_malloc_zero(sizeof(struct net_connect_job));
		job->handle = handle;
		if (addr->af == AF_INET6)
		{
			addr6 = (struct sockaddr_in6*) &job->addr;
			LOG_TRACE("net_connect_job_schedule(): Scheduling IPv6 connect job.");
			addr6->sin6_family = AF_INET6;
			addr6->sin6_port = htons(handle->port);
			memcpy(&addr6->sin6_addr, &addr->internal_ip_data.in6, sizeof(struct in6_addr));

			// prepend
			job->next = handle->job6;
			handle->job6 = job;
		}
		else
		{
			addr4 = (struct sockaddr_in*) &job->addr;
			LOG_TRACE("net_connect_job_schedule(): Scheduling IPv4 connect job.");
			addr4->sin_family = AF_INET;
			addr4->sin_port = htons(handle->port);
			memcpy(&addr4->sin_addr, &addr->internal_ip_data.in, sizeof(struct in_addr));

			// prepend
			job->next = handle->job4;
			handle->job4 = job;
		}
	}
	return 1;
}


/*
 * Callback when the DNS results are ready.
 * Create a list of IPv6 and IPv4 addresses, then
 * start connecting to them one by one until one succeeds.
 */
static int net_con_connect_dns_callback(struct net_dns_job* job, const struct net_dns_result* result)
{
	struct ip_addr_encap* addr;
	struct net_connect_handle* handle = (struct net_connect_handle*) net_dns_job_get_ptr(job);
	handle->dns = NULL;
	size_t usable = 0;

	LOG_TRACE("net_con_connect(): async - Got DNS results");
	if (!result)
	{
		LOG_DEBUG("net_con_connect() - Unable to lookup host!");
		net_connect_callback(handle, net_connect_status_dns_error, NULL);
		return 1;
	}

	if (!net_dns_result_size(result))
	{
		LOG_DEBUG("net_con_connect() - Host not found!");
		net_connect_callback(handle, net_connect_status_host_not_found, NULL);
		return 1;
	}

	handle->result = result;

	// Extract results into a separate list of IPv4 and IPv6 addresses.
	addr = net_dns_result_first(result);
	while (addr)
	{
		if (net_connect_job_schedule(handle, addr))
			usable++;
		addr = net_dns_result_next(result);
	}

	if (!usable)
	{
		LOG_DEBUG("net_con_connect() - No usable addresses!");
		net_connect_callback(handle, net_connect_status_no_address, NULL);
		return 0;
	}

	net_connect_process(handle);

	return 0;
}

// typedef void (*net_connect_cb)(struct net_connect_handle*, enum net_connect_handle_code, struct net_connection* con);

struct net_connect_handle* net_con_connect(const char* address, uint16_t port, net_connect_cb callback, void* ptr)
{
	struct net_connect_handle* handle = hub_malloc_zero(sizeof(struct net_connect_handle));

	handle->address = hub_strdup(address);
	handle->port = port;
	handle->ptr = ptr;
	handle->callback = callback;
	handle->last_error = net_connect_status_socket_error;

	handle->dns = net_dns_gethostbyname(address, AF_UNSPEC, net_con_connect_dns_callback, handle);
	if (!handle->dns)
	{
		LOG_TRACE("net_con_connect(): Unable to create DNS lookup job.");
		hub_free((char*) handle->address);
		hub_free(handle);
		return NULL;
	}

	return handle;
}

void net_connect_destroy(struct net_connect_handle* handle)
{
	hub_free((char*) handle->address);

	// cancel DNS job if pending
	if (handle->dns)
		net_dns_job_cancel(handle->dns);

	// Stop any connect jobs.
	net_connect_cancel(handle);

	// free any DNS results
	net_dns_result_free(handle->result);

	hub_free(handle);
}

static void net_connect_callback(struct net_connect_handle* handle, enum net_connect_status status, struct net_connection* con)
{
	uhub_assert(handle->callback != NULL);

	// Call the callback
	handle->callback(handle, status, con, handle->ptr);
	handle->callback = NULL;

	// Cleanup
	net_connect_destroy(handle);
}

static void timeout_callback(struct timeout_evt* evt)
{
	net_con_callback((struct net_connection*) evt->ptr, NET_EVENT_TIMEOUT);
}


void net_con_set_timeout(struct net_connection* con, int seconds)
{
	if (!con->timeout)
	{
		con->timeout = hub_malloc_zero(sizeof(struct timeout_evt));
		timeout_evt_initialize(con->timeout, timeout_callback, con);
		timeout_queue_insert(net_backend_get_timeout_queue(), con->timeout, seconds);
	}
	else
	{
		timeout_queue_reschedule(net_backend_get_timeout_queue(), con->timeout, seconds);
	}
}

void net_con_clear_timeout(struct net_connection* con)
{
	if (con->timeout)
	{
		/* One that has fired is no longer scheduled, but still ours to free. */
		if (timeout_evt_is_scheduled(con->timeout))
			timeout_queue_remove(net_backend_get_timeout_queue(), con->timeout);
		hub_free(con->timeout);
		con->timeout = 0;
	}
}

