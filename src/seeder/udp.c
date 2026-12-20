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

#include <openssl/evp.h>
#include <openssl/rand.h>

#include "network/network.h"
#include "seeder/udp.h"
#include "util/log.h"
#include "util/memory.h"
#include "util/misc.h"

struct seed_udp
{
	int sd4;     /** -1 until the first IPv4 send. */
	int sd6;     /** -1 until the first IPv6 send. */
	int failed4; /** Opening the socket failed once; do not retry on every search. */
	int failed6;
};

/* ------------------------------------------------------------------ SUDP */

int seed_sudp_parse_key(const char* b32, uint8_t key[SEED_SUDP_KEY_LEN])
{
	size_t i;

	if (!b32 || !key || strlen(b32) != SEED_SUDP_KEY_STR_LEN)
		return 0;

	/* base32_decode() skips characters outside the alphabet, so a key with one
	   in it would decode to something the searcher never chose. */
	for (i = 0; i < SEED_SUDP_KEY_STR_LEN; i++)
	{
		if (!is_valid_base32_char(b32[i]))
			return 0;
	}

	base32_decode(b32, key, SEED_SUDP_KEY_LEN);
	return 1;
}

size_t seed_sudp_encrypted_size(size_t len)
{
	/* The prefix block, the message, and 1..16 bytes of padding. */
	return 16 + len + (16 - (len % 16));
}

size_t seed_sudp_encrypt_with_prefix(const uint8_t key[SEED_SUDP_KEY_LEN],
	const uint8_t prefix[16], const void* plain, size_t len, uint8_t* out, size_t out_size)
{
	static const uint8_t zero_iv[16] = { 0 };
	uint8_t buf[SEED_UDP_MAX_DATAGRAM];
	size_t total;
	size_t pad;
	EVP_CIPHER_CTX* ctx;
	int written = 0;
	int final = 0;
	size_t result = 0;

	if (!key || !prefix || (!plain && len) || !out)
		return 0;

	total = seed_sudp_encrypted_size(len);
	if (total > sizeof(buf) || total > out_size)
		return 0;

	pad = total - 16 - len;
	memcpy(buf, prefix, 16);
	if (len)
		memcpy(buf + 16, plain, len);
	memset(buf + 16 + len, (int) pad, pad);

	ctx = EVP_CIPHER_CTX_new();
	if (!ctx)
		return 0;

	/* The padding is already in the buffer, so the cipher must not add its own
	   -- with it on, a message that is a whole number of blocks would come out
	   one block longer than any SUDP receiver expects. */
	if (EVP_EncryptInit_ex(ctx, EVP_aes_128_cbc(), NULL, key, zero_iv) == 1
		&& EVP_CIPHER_CTX_set_padding(ctx, 0) == 1
		&& EVP_EncryptUpdate(ctx, out, &written, buf, (int) total) == 1
		&& EVP_EncryptFinal_ex(ctx, out + written, &final) == 1
		&& (size_t) (written + final) == total)
	{
		result = total;
	}

	EVP_CIPHER_CTX_free(ctx);
	memset(buf, 0, sizeof(buf));
	return result;
}

size_t seed_sudp_encrypt(const uint8_t key[SEED_SUDP_KEY_LEN],
	const void* plain, size_t len, uint8_t* out, size_t out_size)
{
	uint8_t prefix[16];

	if (RAND_bytes(prefix, sizeof(prefix)) != 1)
		return 0;

	return seed_sudp_encrypt_with_prefix(key, prefix, plain, len, out, out_size);
}

/* ---------------------------------------------------------------- sockets */

struct seed_udp* seed_udp_create(void)
{
	struct seed_udp* udp = (struct seed_udp*) hub_malloc_zero(sizeof(struct seed_udp));
	udp->sd4 = -1;
	udp->sd6 = -1;
	return udp;
}

void seed_udp_destroy(struct seed_udp* udp)
{
	if (!udp)
		return;

	if (udp->sd4 != -1)
		net_close(udp->sd4);
	if (udp->sd6 != -1)
		net_close(udp->sd6);
	hub_free(udp);
}

/** The socket for @p af, opened on first use; -1 if there is none. */
static int seed_udp_socket(struct seed_udp* udp, int af)
{
	int* sd = (af == AF_INET6) ? &udp->sd6 : &udp->sd4;
	int* failed = (af == AF_INET6) ? &udp->failed6 : &udp->failed4;

	if (*sd != -1 || *failed)
		return *sd;

	if (af == AF_INET6 && !net_is_ipv6_supported())
	{
		*failed = 1;
		return -1;
	}

	*sd = net_socket_create(af, SOCK_DGRAM, 0);
	if (*sd == -1)
	{
		LOG_WARN("seed_udp: cannot open an %s UDP socket; answering through the hub instead.",
			af == AF_INET6 ? "IPv6" : "IPv4");
		*failed = 1;
		return -1;
	}

	/* A full send buffer must cost one result, never a stalled event loop. */
	net_set_nonblocking(*sd, 1);
	net_set_close_on_exec(*sd, 1);
	return *sd;
}

int seed_udp_send(struct seed_udp* udp, const char* address, uint16_t port,
	const void* buf, size_t len)
{
	struct sockaddr_storage storage;
	socklen_t addr_len;
	int af;
	int sd;
	ssize_t sent;

	if (!udp || !address || !*address || !port || !buf || !len || len > SEED_UDP_MAX_DATAGRAM)
		return 0;

	memset(&storage, 0, sizeof(storage));
	af = strchr(address, ':') ? AF_INET6 : AF_INET;

	if (af == AF_INET6)
	{
		struct sockaddr_in6* a6 = (struct sockaddr_in6*) &storage;
		if (net_string_to_address(AF_INET6, address, &a6->sin6_addr) != 1)
			return 0;
		a6->sin6_family = AF_INET6;
		a6->sin6_port = htons(port);
		addr_len = sizeof(*a6);
	}
	else
	{
		struct sockaddr_in* a4 = (struct sockaddr_in*) &storage;
		if (net_string_to_address(AF_INET, address, &a4->sin_addr) != 1)
			return 0;
		a4->sin_family = AF_INET;
		a4->sin_port = htons(port);
		addr_len = sizeof(*a4);
	}

	sd = seed_udp_socket(udp, af);
	if (sd == -1)
		return 0;

	sent = sendto(sd, buf, len, 0, (struct sockaddr*) &storage, addr_len);
	if (sent < 0 || (size_t) sent != len)
	{
		LOG_DEBUG("seed_udp: sending %zu bytes to %s port %u failed: %s",
			len, address, (unsigned) port, net_error_string(net_error()));
		return 0;
	}

	net_stats_add_tx((size_t) sent);
	return 1;
}
