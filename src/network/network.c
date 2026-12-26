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
#include "network/backend.h"
#include "network/dnsresolver.h"
#include "network/network.h"
#include "network/tls.h"

#ifndef WINSOCK
#include <netinet/tcp.h> /* TCP_KEEPIDLE / TCP_KEEPALIVE / TCP_KEEPINTVL / TCP_KEEPCNT */
#endif

static int is_ipv6_supported = -1; /* -1 = CHECK, 0 = NO, 1 = YES */
static int net_initialized = 0;

static struct net_statistics stats;
static struct net_statistics stats_total;

#if defined(IPV6_BINDV6ONLY)
#define SOCK_DUAL_STACK_OPT IPV6_BINDV6ONLY
#elif defined(IPV6_V6ONLY)
#define SOCK_DUAL_STACK_OPT IPV6_V6ONLY
#endif


int net_initialize()
{
#ifdef WINSOCK
	struct WSAData wsa;
#endif
	if (!net_initialized)
	{
		LOG_TRACE("Initializing network monitor.");

#ifdef WINSOCK
		if (WSAStartup(MAKEWORD(2, 2), &wsa) != NO_ERROR)
		{
			LOG_ERROR("Unable to initialize winsock.");
			return -1;
		}
#endif /* WINSOCK */

		if (!net_backend_init()
			|| !net_ssl_library_init()
			)
		{
#ifdef WINSOCK
			WSACleanup();
#endif
			return -1;
		}

		net_dns_initialize();

		net_stats_initialize();
		net_initialized = 1;
		return 0;
	}
	return -1;
}

size_t net_get_max_sockets()
{
#ifdef HAVE_GETRLIMIT
	struct rlimit limits;
	if (getrlimit(RLIMIT_NOFILE, &limits) == 0)
	{
		/* accept() fails at the soft limit, so that is the one that counts.
		   Raise it as far as we may, and report what we actually got. */
		rlim_t want = MIN(limits.rlim_max, (rlim_t) 65536);
		if (limits.rlim_cur < want)
		{
			struct rlimit raised = limits;
			raised.rlim_cur = want;
			if (setrlimit(RLIMIT_NOFILE, &raised) == 0)
				limits.rlim_cur = want;
			else
				LOG_WARN("Unable to raise the open file limit from %lu to %lu: %s",
					(unsigned long) limits.rlim_cur, (unsigned long) want, strerror(errno));
		}
		return (size_t) MIN(limits.rlim_cur, (rlim_t) 65536);
	}
	LOG_ERROR("getrlimit() failed");
	return 1024;
#else
#ifdef WIN32
	return FD_SETSIZE;
#else
	LOG_WARN("System does not have getrlimit(): constrained to 1024 sockets");
	return 1024;
#endif
#endif /* HAVE_GETRLIMIT */
}


int net_destroy()
{
	if (net_initialized)
	{
		LOG_TRACE("Shutting down network monitor");

		net_dns_destroy();

		net_backend_shutdown();

		net_ssl_library_shutdown();

#ifdef WINSOCK
		WSACleanup();
#endif
		net_initialized = 0;
		return 0;
	}
	return -1;
}

static void net_error_out(int fd, const char* func)
{
	int err = net_error();
	LOG_ERROR("%s, fd=%d: %s (%d)", func, fd, net_error_string(err), err);
}

int net_error()
{
#ifdef WINSOCK
	return WSAGetLastError();
#else
	return errno;
#endif
}


const char* net_error_string(int code)
{
#ifdef WINSOCK
	/* Winsock codes are not errno values, so strerror() knows nothing of them;
	   the system message table does. */
	static char string[256];
	DWORD len = FormatMessageA(FORMAT_MESSAGE_FROM_SYSTEM | FORMAT_MESSAGE_IGNORE_INSERTS,
		NULL, (DWORD) code, MAKELANGID(LANG_NEUTRAL, SUBLANG_DEFAULT), string, sizeof(string), NULL);
	/* It ends in ".\r\n", which a log line does not want. */
	while (len && (string[len - 1] == '\n' || string[len - 1] == '\r' || string[len - 1] == '.' || string[len - 1] == ' '))
		string[--len] = '\0';
	if (!len)
		snprintf(string, sizeof(string), "error code: %d", code);
	return string;
#else
	return strerror(code);
#endif
}


static int net_setsockopt(int fd, int level, int opt, const void* optval, socklen_t optlen)
{
	int ret = -1;
#ifdef WINSOCK
	ret = setsockopt(fd, level, opt, (const char*) optval, optlen);
#else
	ret = setsockopt(fd, level, opt, optval, optlen);
#endif

	if (ret == -1)
	{
		net_error_out(fd, "net_setsockopt");
	}

	return ret;
}

static int net_getsockopt(int fd, int level, int opt, void* optval, socklen_t* optlen)
{
	int ret = -1;
#ifdef WINSOCK
	ret = getsockopt(fd, level, opt, (char*) optval, optlen);
#else
	ret = getsockopt(fd, level, opt, optval, optlen);
#endif

	if (ret == -1)
	{
		net_error_out(fd, "net_getsockopt");
	}

	return ret;
}

int net_get_socket_error(int fd)
{
	int err = 0;
	socklen_t len = sizeof(err);
	if (net_getsockopt(fd, SOL_SOCKET, SO_ERROR, &err, &len) == -1)
		return net_error();
	return err;
}


int net_set_nonblocking(int fd, int toggle)
{
	int ret = -1;
#ifdef WINSOCK
	u_long on = toggle ? 1 : 0;
	ret = ioctlsocket(fd, FIONBIO, &on);
#else
#ifdef __sun__
	int flags = fcntl(fd, F_GETFL, 0);
	if (flags != -1)
	{
		if (toggle) flags |= O_NONBLOCK;
		else        flags &= ~O_NONBLOCK;
		ret = fcntl(fd, F_SETFL, flags);
	}
#else
	ret = ioctl(fd, FIONBIO, &toggle);
#endif
#endif
	/* Suppress ENOTSOCK: FIONBIO is a socket ioctl, so it can fail on a
	   non-socket fd (e.g. the notify self-pipe). On the platforms uhub runs,
	   FIONBIO does work on pipes; where it would not, the notify pipe is only
	   read after the reactor reports it readable, so a blocking fd is benign.
	   Guarded for WINSOCK, where net_error() returns Winsock codes and the
	   notify pipe does not exist. */
	if (ret == -1
#ifndef WINSOCK
	    && net_error() != ENOTSOCK
#endif
	)
	{
		net_error_out(fd, "net_set_nonblocking");
	}
	return ret;
}

/* NOTE: Possibly only supported on BSD and OSX? */
int net_set_nosigpipe(int fd, int toggle)
{
	(void) fd; (void) toggle;
	int ret = -1;
#ifdef SO_NOSIGPIPE
	/* Call setsockopt() directly rather than net_setsockopt() so we can vet
	   the error ourselves instead of logging it twice. ENOTSOCK is expected
	   and harmless when fd is not a socket (e.g. the notify self-pipe, whose
	   read end is monitored like a connection); SIGPIPE suppression does not
	   apply there, so silently ignore it. */
	ret = setsockopt(fd, SOL_SOCKET, SO_NOSIGPIPE, &toggle, sizeof(toggle));
	if (ret == -1 && net_error() != ENOTSOCK)
	{
		net_error_out(fd, "net_set_nosigpipe");
	}
#endif
	return ret;
}

int net_set_close_on_exec(int fd, int toggle)
{
#ifdef WINSOCK
	/* No-op on Windows: there is no exec()-style call that would inherit
	   the socket, so close-on-exec semantics do not apply. */
	(void) fd;
	(void) toggle;
	return 0;
#else
	return fcntl(fd, F_SETFD, toggle);
#endif
}

int net_set_linger(int fd, int toggle)
{
	int ret;
	ret = net_setsockopt(fd, SOL_SOCKET, SO_LINGER, &toggle, sizeof(toggle));
	if (ret == -1)
	{
		net_error_out(fd, "net_set_linger");
	}
	return ret;
}

int net_set_keepalive(int fd, int toggle)
{
	int ret;
	ret = net_setsockopt(fd, SOL_SOCKET, SO_KEEPALIVE, &toggle, sizeof(toggle));
	if (ret == -1)
	{
		net_error_out(fd, "net_set_keepalive");
		return ret;
	}

	/*
	 * Tune the per-socket keepalive timers so a dead peer is detected in a few
	 * minutes instead of the OS default of ~2 hours. Best-effort: a platform
	 * that lacks one of these options simply keeps its default, so the return
	 * values are intentionally ignored (no error spam). The idle option is
	 * TCP_KEEPIDLE on Linux and Windows, TCP_KEEPALIVE on the BSDs/macOS.
	 * Windows takes all three from Windows 10 1709 on, in seconds as elsewhere;
	 * its setsockopt() wants a char pointer, hence the cast.
	 */
	if (toggle)
	{
#if defined(TCP_KEEPIDLE)
		{ int v = KEEPALIVE_IDLE;  (void) setsockopt(fd, IPPROTO_TCP, TCP_KEEPIDLE,  (const char*) &v, sizeof(v)); }
#elif defined(TCP_KEEPALIVE)
		{ int v = KEEPALIVE_IDLE;  (void) setsockopt(fd, IPPROTO_TCP, TCP_KEEPALIVE, (const char*) &v, sizeof(v)); }
#endif
#if defined(TCP_KEEPINTVL)
		{ int v = KEEPALIVE_INTVL; (void) setsockopt(fd, IPPROTO_TCP, TCP_KEEPINTVL, (const char*) &v, sizeof(v)); }
#endif
#if defined(TCP_KEEPCNT)
		{ int v = KEEPALIVE_CNT;   (void) setsockopt(fd, IPPROTO_TCP, TCP_KEEPCNT,   (const char*) &v, sizeof(v)); }
#endif
	}
	return ret;
}


int net_set_reuseaddress(int fd, int toggle)
{
	int ret;
	ret = net_setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &toggle, sizeof(toggle));
	if (ret == -1)
	{
		net_error_out(fd, "net_set_reuseaddress");
	}
	return ret;
}

int net_set_reuseport(int fd, int toggle)
{
#ifdef SO_REUSEPORT
	int ret = net_setsockopt(fd, SOL_SOCKET, SO_REUSEPORT, &toggle, sizeof(toggle));
	if (ret == -1)
	{
		net_error_out(fd, "net_set_reuseport");
	}
	return ret;
#else
	(void) fd;
	(void) toggle;
	return -1; /* not supported on this platform */
#endif
}

int net_set_sendbuf_size(int fd, size_t size)
{
	return net_setsockopt(fd, SOL_SOCKET, SO_SNDBUF, &size, sizeof(size));
}

int net_get_sendbuf_size(int fd, size_t* size)
{
	socklen_t sz = sizeof(*size);
	return net_getsockopt(fd, SOL_SOCKET, SO_SNDBUF, size, &sz);
}

int net_set_recvbuf_size(int fd, size_t size)
{
	return net_setsockopt(fd, SOL_SOCKET, SO_RCVBUF, &size, sizeof(size));
}

int net_get_recvbuf_size(int fd, size_t* size)
{
	socklen_t sz = sizeof(*size);
	return net_getsockopt(fd, SOL_SOCKET, SO_RCVBUF, size, &sz);
}



int net_close(int fd)
{
#ifdef WINSOCK
	int ret = closesocket(fd);
#else
	int ret = close(fd);
#endif

	if (ret == 0)
	{
		net_stats_add_close();
	}
	else
	{
		if (ret != -1)
		{
			net_stats_add_error();
		}
	}
	return ret;
}

int net_shutdown_r(int fd)
{
#ifdef WINSOCK
	return shutdown(fd, SD_RECEIVE);
#else
	return shutdown(fd, SHUT_RD);
#endif
}

int net_shutdown_w(int fd)
{
#ifdef WINSOCK
	return shutdown(fd, SD_SEND);
#else
	return shutdown(fd, SHUT_WR);
#endif
}

int net_shutdown_rw(int fd)
{
#ifdef WINSOCK
	return shutdown(fd, SD_BOTH);
#else
	return shutdown(fd, SHUT_RDWR);
#endif
}

int net_accept(int fd, struct ip_addr_encap* ipaddr)
{
	struct sockaddr_storage addr;
        struct sockaddr_in*  addr4;
        struct sockaddr_in6* addr6;
	socklen_t addr_size;
	int ret = 0;
	addr_size = sizeof(struct sockaddr_storage);

	memset(&addr, 0, addr_size);
	addr4 = (struct sockaddr_in*) &addr;
	addr6 = (struct sockaddr_in6*) &addr;

	ret = accept(fd, (struct sockaddr*) &addr, &addr_size);

	if (ret == -1)
	{
		switch (net_error())
		{
#if defined(__HAIKU__)
			case ETIMEDOUT:
#endif
#if defined(__linux__)
			case ENETDOWN:
			case EPROTO:
			case ENOPROTOOPT:
			case EHOSTDOWN:
			case ENONET:
			case EHOSTUNREACH:
			case EOPNOTSUPP:
				errno = EWOULDBLOCK;
#endif
#ifdef WINSOCK
			case WSAEWOULDBLOCK:
				break;
#else
			case EWOULDBLOCK:
				break;
#endif
			default:
			{
				/* Callers look at the error, so logging must not disturb it. */
				int err = errno;
				net_error_out(fd, "net_accept");
				net_stats_add_error();
				errno = err;
				return -1;
			}
		}
	}
	else
	{
		net_stats_add_accept();

		if (ipaddr)
		{
			memset(ipaddr, 0, sizeof(struct ip_addr_encap));
			ipaddr->af = addr.ss_family;;
			if (ipaddr->af == AF_INET6)
			{
				char address[INET6_ADDRSTRLEN+1] = { 0, };
				net_address_to_string(AF_INET6, (void*) &addr6->sin6_addr, address, INET6_ADDRSTRLEN+1);
				if (strchr(address, '.'))
				{
					/* Hack to convert IPv6 mapped IPv4 addresses to true IPv4 addresses */
					ipaddr->af = AF_INET;
					net_string_to_address(AF_INET, address, (void*) &ipaddr->internal_ip_data.in);
				}
				else
				{
					memcpy(&ipaddr->internal_ip_data.in6, &addr6->sin6_addr, sizeof(struct in6_addr));
				}
			}
			else
			{
				memcpy(&ipaddr->internal_ip_data.in, &addr4->sin_addr, sizeof(struct in_addr));
			}
		}
	}

	return ret;
}


int net_local_address_for(const struct ip_addr_encap* remote, uint16_t port, struct ip_addr_encap* out)
{
	struct sockaddr_storage storage;
	struct sockaddr_in*  addr4 = (struct sockaddr_in*)  &storage;
	struct sockaddr_in6* addr6 = (struct sockaddr_in6*) &storage;
	socklen_t addr_size;
	int sd;
	int ok = 0;

	if (!remote || !out)
		return 0;

	if (remote->af != AF_INET && remote->af != AF_INET6)
		return 0;

	if (remote->af == AF_INET6 && !net_is_ipv6_supported())
		return 0;

	sd = net_socket_create(remote->af, SOCK_DGRAM, 0);
	if (sd == -1)
		return 0;

	memset(&storage, 0, sizeof(storage));
	if (remote->af == AF_INET6)
	{
		addr6->sin6_family = AF_INET6;
		addr6->sin6_port = htons(port);
		memcpy(&addr6->sin6_addr, &remote->internal_ip_data.in6, sizeof(struct in6_addr));
		addr_size = sizeof(struct sockaddr_in6);
	}
	else
	{
		addr4->sin_family = AF_INET;
		addr4->sin_port = htons(port);
		memcpy(&addr4->sin_addr, &remote->internal_ip_data.in, sizeof(struct in_addr));
		addr_size = sizeof(struct sockaddr_in);
	}

	/* Sends nothing: this only records the peer and runs the route lookup. */
	if (net_connect(sd, (struct sockaddr*) &storage, addr_size) == 0)
	{
		addr_size = sizeof(storage);
		memset(&storage, 0, sizeof(storage));

		if (getsockname(sd, (struct sockaddr*) &storage, &addr_size) == 0
			&& storage.ss_family == remote->af)
		{
			/* Unusable answers: no source chosen, or IPv4 in IPv6 spelling. */
			if (remote->af == AF_INET6)
				ok = !IN6_IS_ADDR_UNSPECIFIED(&addr6->sin6_addr)
					&& !IN6_IS_ADDR_V4MAPPED(&addr6->sin6_addr);
			else
				ok = addr4->sin_addr.s_addr != htonl(INADDR_ANY);

			if (ok)
			{
				memset(out, 0, sizeof(*out));
				out->af = remote->af;
				if (remote->af == AF_INET6)
					memcpy(&out->internal_ip_data.in6, &addr6->sin6_addr, sizeof(struct in6_addr));
				else
					memcpy(&out->internal_ip_data.in, &addr4->sin_addr, sizeof(struct in_addr));
			}
		}
	}

	net_close(sd);
	return ok;
}


int net_connect(int fd, const struct sockaddr *serv_addr, socklen_t addrlen)
{
	/*
	 * Thin wrapper used by the happy-eyeballs connect state machine in
	 * connection.c, which polls this repeatedly across both address
	 * families and owns all error reporting. Errors are deliberately not
	 * logged here: doing so would announce e.g. an unreachable IPv6 address
	 * even when the IPv4 address goes on to connect successfully. The state
	 * machine reports a failure only once every address has been exhausted.
	 */
	return connect(fd, serv_addr, addrlen);
}



int net_is_ipv6_supported()
{
	if (is_ipv6_supported == -1)
	{
		int ret = socket(PF_INET6, SOCK_DGRAM, IPPROTO_UDP);
		if (ret == -1)
		{
#ifdef WINSOCK
			if (net_error() == WSAEAFNOSUPPORT)
#else
			if (net_error() == EAFNOSUPPORT)
#endif
			{
				LOG_TRACE("net_is_ipv6_supported(): IPv6 is not supported on this system.");
				is_ipv6_supported = 0;
				return 0;
			}

			net_error_out(ret, "net_is_ipv6_supported");
		}
		else
		{
#ifdef SOCK_DUAL_STACK_OPT
			int off = 0;
			if (net_setsockopt(ret, IPPROTO_IPV6, SOCK_DUAL_STACK_OPT, (char*) &off, sizeof(off)) < 0)
			{
				LOG_ERROR("net_socket_create(): Dual stack IPv6/IPv4 is not supported.");
				is_ipv6_supported = 0;
			}
			else
			{
				is_ipv6_supported = 1;
			}
#else
			is_ipv6_supported = 0;
#endif
			net_close(ret);
		}
	}
	return is_ipv6_supported;
}


int net_socket_create(int af, int type, int protocol)
{
	int sd = socket(af, type, protocol);
	if (sd == -1)
	{
		net_error_out(sd, "net_socket_create");
		return -1;
	}

#ifdef SOCK_DUAL_STACK_OPT
	/* BSD style */
	if (af == AF_INET6)
	{
		int off = 0;
		if (net_setsockopt(sd, IPPROTO_IPV6, SOCK_DUAL_STACK_OPT, (char*) &off, sizeof(off)) < 0)
		{
			LOG_ERROR("net_socket_create():  Cannot set socket to dual stack mode IPv6/IPv4 (%d - %s).", net_error(), net_error_string(net_error()));
		}
	}
#endif
	return sd;
}

/*
 * inet_ntop() / inet_pton() on every platform, Windows included (Winsock has
 * had them since Vista). Windows once went through WSAAddressToStringA()
 * instead, which leaves an IPv4-mapped address as "::ffff:a.b.c.d" -- and
 * net_accept() then failed to read that back as IPv4, so on a dual-stack
 * listener every IPv4 client came out as 0.0.0.0.
 */
const char* net_address_to_string(int af, const void* src, char* dst, socklen_t cnt)
{
	if (inet_ntop(af, src, dst, cnt))
	{
		/* IPv6 mapped IPv4 address. Only strip the prefix when there is
		 * enough room left -- with cnt < 8 the subtraction would wrap
		 * and memmove would walk arbitrary memory. */
		if (af == AF_INET6 && cnt > 7 && strncmp(dst, "::ffff:", 7) == 0)
		{
			memmove(dst, dst + 7, cnt - 7);
		}
		return dst;
	}
	return NULL;
}

int net_string_to_address(int af, const char* src, void* dst)
{
	return inet_pton(af, src, dst);
}

const char* net_get_peer_address(int fd)
{
	static char address[INET6_ADDRSTRLEN+1];
	struct sockaddr_storage storage;
	struct sockaddr_in6* name6;
	struct sockaddr_in*  name4;
	struct sockaddr*     name;
	socklen_t namelen;

	memset(address, 0, sizeof(address));
	namelen = sizeof(struct sockaddr_storage);
	memset(&storage, 0, namelen);

	name6 = (struct sockaddr_in6*) &storage;
	name4 = (struct sockaddr_in*)  &storage;
	name  = (struct sockaddr*)     &storage;

	if (getpeername(fd, (struct sockaddr*) name, &namelen) != -1)
	{
		int af = storage.ss_family;
		if (af == AF_INET6)
		{
			net_address_to_string(af, (void*) &name6->sin6_addr, address, sizeof(address));
		}
		else
		{
			net_address_to_string(af, (void*) &name4->sin_addr, address, sizeof(address));
		}
		return address;
	}
	else
	{
		net_error_out(fd, "net_get_peer_address");
		net_stats_add_error();
	}

	return "0.0.0.0";
}

const char* net_get_local_address(int fd)
{
	static char address[INET6_ADDRSTRLEN+1];
	struct sockaddr_storage storage;
	struct sockaddr_in6* name6;
	struct sockaddr_in*  name4;
	struct sockaddr*     name;
	socklen_t namelen;

	memset(address, 0, sizeof(address));
	namelen = sizeof(struct sockaddr_storage);
	memset(&storage, 0, namelen);

	name6 = (struct sockaddr_in6*) &storage;
	name4 = (struct sockaddr_in*)  &storage;
	name  = (struct sockaddr*)     &storage;

	if (getsockname(fd, (struct sockaddr*) name, &namelen) != -1)
	{
		int af = storage.ss_family;
		if (af == AF_INET6)
		{
			net_address_to_string(af, (void*) &name6->sin6_addr, address, sizeof(address));
		}
		else
		{
			net_address_to_string(af, (void*) &name4->sin_addr, address, sizeof(address));
		}
		return address;
	}
	else
	{
		net_error_out(fd, "net_get_local_address");
		net_stats_add_error();
	}

	return "0.0.0.0";
}

int net_get_local_port(int fd)
{
	struct sockaddr_storage storage;
	socklen_t namelen = sizeof(storage);

	memset(&storage, 0, sizeof(storage));
	if (getsockname(fd, (struct sockaddr*) &storage, &namelen) == -1)
	{
		net_error_out(fd, "net_get_local_port");
		net_stats_add_error();
		return -1;
	}
	if (storage.ss_family == AF_INET6)
		return ntohs(((struct sockaddr_in6*) &storage)->sin6_port);
	if (storage.ss_family == AF_INET)
		return ntohs(((struct sockaddr_in*) &storage)->sin_port);
	return -1;
}



ssize_t net_recv(int fd, void* buf, size_t len, int flags)
{
	ssize_t ret = recv(fd, buf, len, flags);
	if (ret >= 0)
	{
		net_stats_add_rx(ret);
	}
	else
	{
#ifdef WINSOCK
		if (net_error() != WSAEWOULDBLOCK)
#else
		if (net_error() != EWOULDBLOCK)
#endif
		{
			/* net_error_out(fd, "net_recv"); */
			net_stats_add_error();
		}
	}
	return ret;
}


ssize_t net_send(int fd, const void* buf, size_t len, int flags)
{
	ssize_t ret = send(fd, buf, len, flags);
	if (ret >= 0)
	{
		net_stats_add_tx(ret);
	}
	else
	{
#ifdef WINSOCK
		if (net_error() != WSAEWOULDBLOCK)
#else
		if (net_error() != EWOULDBLOCK)
#endif
		{
			/* net_error_out(fd, "net_send"); */
			net_stats_add_error();
		}
	}
	return ret;
}


int net_bind(int fd, const struct sockaddr *my_addr, socklen_t addrlen)
{
	int ret = bind(fd, my_addr, addrlen);
	if (ret == -1)
	{
		net_error_out(fd, "net_bind");
		net_stats_add_error();
	}
	return ret;
}


int net_listen(int fd, int backlog)
{
	int ret = listen(fd, backlog);
	if (ret == -1)
	{
		net_error_out(fd, "net_listen");
		net_stats_add_error();
	}
	return ret;
}


void net_stats_initialize()
{
	memset(&stats_total, 0, sizeof(struct net_statistics));
	stats_total.timestamp = time(NULL);

	memset(&stats, 0, sizeof(struct net_statistics));
	stats.timestamp = time(NULL);
}

void net_stats_get(struct net_statistics** intermediate, struct net_statistics** total)
{
	*intermediate = &stats;
	*total = &stats_total;
}

void net_stats_reset()
{
	stats_total.tx += stats.tx;
	stats_total.rx += stats.rx;
	stats_total.accept += stats.accept;
	stats_total.errors += stats.errors;
	stats_total.closed += stats.closed;
	stats_total.tls_accept += stats.tls_accept;
	stats_total.tls_accept_pq += stats.tls_accept_pq;
	stats_total.tls_connect += stats.tls_connect;
	stats_total.tls_error += stats.tls_error;
	stats_total.tls_close += stats.tls_close;

	memset(&stats, 0, sizeof(struct net_statistics));
	stats.timestamp = time(NULL);
}

int net_stats_timeout()
{
	return (difftime(time(NULL), stats.timestamp) > TIMEOUT_STATS) ? 1 : 0;
}

void net_stats_add_tx(size_t bytes)
{
	stats.tx += bytes;
}

void net_stats_add_rx(size_t bytes)
{
	stats.rx += bytes;
}

void net_stats_add_accept()
{
	stats.accept++;
}

void net_stats_add_error()
{
	stats.errors++;
}

void net_stats_add_close()
{
	stats.closed++;
}

void net_stats_tls_add_accept()
{
	stats.tls_accept++;
}

void net_stats_tls_add_accept_pq()
{
	stats.tls_accept_pq++;
}

void net_stats_tls_add_connect()
{
	stats.tls_connect++;
}

void net_stats_tls_add_error()
{
	stats.tls_error++;
}

void net_stats_tls_add_close()
{
	stats.tls_close++;
}
