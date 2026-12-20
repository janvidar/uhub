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

/*
 * UDP search results, plain (URES) and encrypted (SUDP).
 *
 * ADC sends the answer to an active searcher -- one that advertised a UDP port
 * in U4 or U6 -- straight to that port rather than through the hub. A searcher
 * that also supports SUDP puts a key in its search (KY), and the answer is then
 * encrypted with it:
 *
 *   AES-128-CBC, a zero IV, the plaintext prefixed with 16 random bytes and
 *   padded to the block size PKCS#5 style (always at least one byte, so a
 *   whole block of padding when the length is already a multiple of 16).
 *
 * The random prefix stands in for the IV; the receiver decrypts and throws the
 * first block away. Only sending is implemented: the seeder advertises no UDP
 * port of its own, so every answer to its own searches comes through the hub.
 */

#ifndef HAVE_UHUB_SEEDER_UDP_H
#define HAVE_UHUB_SEEDER_UDP_H

#include "system.h"

/** Bytes in an SUDP key (AES-128). */
#define SEED_SUDP_KEY_LEN 16

/** Length of an SUDP key in base32, as it appears in KY: ceil(128 / 5). */
#define SEED_SUDP_KEY_STR_LEN 26

/** Largest datagram the seeder will send; a search result is a few hundred bytes. */
#define SEED_UDP_MAX_DATAGRAM 1400

struct seed_udp;

/**
 * Decode a KY value.
 *
 * @return 1 and the key in @p key when @p b32 is exactly SEED_SUDP_KEY_STR_LEN
 *         base32 characters, 0 for anything else (which leaves the answer
 *         unencrypted rather than unsent).
 */
extern int seed_sudp_parse_key(const char* b32, uint8_t key[SEED_SUDP_KEY_LEN]);

/**
 * Encrypt @p plain with @p key, using @p prefix as the 16 bytes that precede it.
 * Deterministic, for the tests; the daemon calls seed_sudp_encrypt().
 *
 * @return the number of bytes written to @p out, or 0 if @p out_size is too
 *         small or the cipher failed.
 */
extern size_t seed_sudp_encrypt_with_prefix(const uint8_t key[SEED_SUDP_KEY_LEN],
	const uint8_t prefix[16], const void* plain, size_t len, uint8_t* out, size_t out_size);

/** seed_sudp_encrypt_with_prefix() with a fresh random prefix. */
extern size_t seed_sudp_encrypt(const uint8_t key[SEED_SUDP_KEY_LEN],
	const void* plain, size_t len, uint8_t* out, size_t out_size);

/** The size of the ciphertext for @p len bytes of plaintext. */
extern size_t seed_sudp_encrypted_size(size_t len);

/**
 * A sender for search results. Sockets are opened per address family the first
 * time one is needed, so a host with no IPv6 never tries.
 */
extern struct seed_udp* seed_udp_create(void);
extern void seed_udp_destroy(struct seed_udp* udp);

/**
 * Send one datagram to @p address (an IPv4 or IPv6 literal) and @p port.
 *
 * @return 1 if the kernel accepted it, 0 otherwise. Acceptance is all UDP can
 *         say: a datagram that is lost on the way is not reported.
 */
extern int seed_udp_send(struct seed_udp* udp, const char* address, uint16_t port,
	const void* buf, size_t len);

#endif /* HAVE_UHUB_SEEDER_UDP_H */
