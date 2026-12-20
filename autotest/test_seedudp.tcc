#include "system.h"
#include "network/network.h"
#include "seeder/udp.h"
#include "testutil_net.h"

#include <openssl/evp.h>

/*
 * UDP search results and their SUDP encryption.
 *
 * The cipher is checked against OpenSSL doing the same job its own way: SUDP's
 * padding is PKCS#5, which for a 16-byte block is exactly what EVP's default
 * PKCS#7 padding produces, so encrypting prefix||message with padding on must
 * give the same bytes -- and decrypting with padding on must accept them.
 */

#define SU_KEY_B32 "ABCDEFGHIJKLMNOPQRSTUVWXYZ"

static const uint8_t su_prefix[16] = {
	0x10, 0x32, 0x54, 0x76, 0x98, 0xba, 0xdc, 0xfe,
	0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef
};

EXO_SETUP({
	return test_net_acquire();
});

EXO_TEARDOWN({
	test_net_release();
	return 1;
});

static int su_key(uint8_t key[SEED_SUDP_KEY_LEN])
{
	return seed_sudp_parse_key(SU_KEY_B32, key);
}

/* EVP's own CBC with its own padding, over prefix||plain: the reference. */
static int su_reference(const uint8_t* key, const uint8_t* prefix, const char* plain, size_t len,
	uint8_t* out, int* out_len)
{
	static const uint8_t iv[16] = { 0 };
	uint8_t in[256];
	EVP_CIPHER_CTX* ctx = EVP_CIPHER_CTX_new();
	int a = 0, b = 0, ok;

	memcpy(in, prefix, 16);
	memcpy(in + 16, plain, len);
	ok = ctx && EVP_EncryptInit_ex(ctx, EVP_aes_128_cbc(), NULL, key, iv) == 1
		&& EVP_EncryptUpdate(ctx, out, &a, in, (int) (16 + len)) == 1
		&& EVP_EncryptFinal_ex(ctx, out + a, &b) == 1;
	EVP_CIPHER_CTX_free(ctx);
	*out_len = a + b;
	return ok;
}

/* Decrypt with padding checked, drop the first block, return the message. */
static int su_decrypt(const uint8_t* key, const uint8_t* cipher, size_t len, char* out, size_t* out_len)
{
	static const uint8_t iv[16] = { 0 };
	uint8_t plain[SEED_UDP_MAX_DATAGRAM + 32];
	EVP_CIPHER_CTX* ctx = EVP_CIPHER_CTX_new();
	int a = 0, b = 0, ok;

	ok = ctx && EVP_DecryptInit_ex(ctx, EVP_aes_128_cbc(), NULL, key, iv) == 1
		&& EVP_DecryptUpdate(ctx, plain, &a, cipher, (int) len) == 1
		&& EVP_DecryptFinal_ex(ctx, plain + a, &b) == 1
		&& a + b >= 16;
	EVP_CIPHER_CTX_free(ctx);
	if (!ok)
		return 0;
	*out_len = (size_t) (a + b - 16);
	memcpy(out, plain + 16, *out_len);
	return 1;
}

/* ------------------------------------------------------------------ keys */

EXO_TEST(seedudp_key_valid, {
	uint8_t key[SEED_SUDP_KEY_LEN];
	/* "AAAA..." is all zero bits, so the key is all zero bytes. */
	uint8_t zero[SEED_SUDP_KEY_LEN] = { 0 };
	return seed_sudp_parse_key(SU_KEY_B32, key)
		&& seed_sudp_parse_key("AAAAAAAAAAAAAAAAAAAAAAAAAA", key)
		&& memcmp(key, zero, sizeof(zero)) == 0;
});

EXO_TEST(seedudp_key_decodes_base32, {
	uint8_t key[SEED_SUDP_KEY_LEN];
	/* "7777..." is all one bits: the 128 that fit, with two to spare. */
	uint8_t ones[SEED_SUDP_KEY_LEN];
	memset(ones, 0xff, sizeof(ones));
	return seed_sudp_parse_key("77777777777777777777777774", key)
		&& memcmp(key, ones, sizeof(ones)) == 0;
});

EXO_TEST(seedudp_key_rejected, {
	uint8_t key[SEED_SUDP_KEY_LEN];
	return !seed_sudp_parse_key(NULL, key)
		&& !seed_sudp_parse_key("", key)
		&& !seed_sudp_parse_key("ABCDEFGHIJKLMNOPQRSTUVWXY", key)    /* 25 */
		&& !seed_sudp_parse_key("ABCDEFGHIJKLMNOPQRSTUVWXYZA", key)  /* 27 */
		&& !seed_sudp_parse_key("abcdefghijklmnopqrstuvwxyz", key)   /* lower case */
		&& !seed_sudp_parse_key("ABCDEFGHIJKLMNOPQRSTUVWXY1", key)   /* 1 is not base32 */
		&& !seed_sudp_parse_key("ABCDEFGHIJKLMNOPQRSTUVWXY=", key);
});

/* ---------------------------------------------------------------- cipher */

EXO_TEST(seedudp_encrypted_size, {
	/* Always at least one byte of padding: a whole block when already aligned. */
	return seed_sudp_encrypted_size(0) == 32
		&& seed_sudp_encrypted_size(1) == 32
		&& seed_sudp_encrypted_size(15) == 32
		&& seed_sudp_encrypted_size(16) == 48
		&& seed_sudp_encrypted_size(17) == 48;
});

EXO_TEST(seedudp_encrypt_matches_reference, {
	static const char* msgs[] = { "", "U", "URES ABCDEFGHIJKLMNO\n", "URES ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789 FN/seed/a SI1\n" };
	uint8_t key[SEED_SUDP_KEY_LEN];
	size_t i;

	if (!su_key(key))
		return 0;

	for (i = 0; i < sizeof(msgs) / sizeof(msgs[0]); i++)
	{
		uint8_t ours[256], ref[256];
		int ref_len = 0;
		size_t len = strlen(msgs[i]);
		size_t n = seed_sudp_encrypt_with_prefix(key, su_prefix, msgs[i], len, ours, sizeof(ours));

		if (!n || n != seed_sudp_encrypted_size(len) || n % 16 != 0)
			return 0;
		if (!su_reference(key, su_prefix, msgs[i], len, ref, &ref_len))
			return 0;
		if ((size_t) ref_len != n || memcmp(ours, ref, n) != 0)
			return 0;
	}
	return 1;
});

/* A message that fills its last block exactly gets a whole block of padding. */
EXO_TEST(seedudp_encrypt_aligned_message, {
	uint8_t key[SEED_SUDP_KEY_LEN];
	uint8_t out[128];
	char back[128];
	size_t back_len = 0;
	const char* msg = "0123456789abcdef"; /* 16 bytes */
	size_t n;

	if (!su_key(key))
		return 0;
	n = seed_sudp_encrypt_with_prefix(key, su_prefix, msg, 16, out, sizeof(out));
	return n == 48 && su_decrypt(key, out, n, back, &back_len)
		&& back_len == 16 && memcmp(back, msg, 16) == 0;
});

EXO_TEST(seedudp_encrypt_round_trip_random_prefix, {
	uint8_t key[SEED_SUDP_KEY_LEN];
	uint8_t a[128], b[128];
	char back[128];
	size_t back_len = 0;
	const char* msg = "URES MUAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA FN/seed/x SI1 SL1\n";
	size_t len = strlen(msg);
	size_t na, nb;

	if (!su_key(key))
		return 0;
	na = seed_sudp_encrypt(key, msg, len, a, sizeof(a));
	nb = seed_sudp_encrypt(key, msg, len, b, sizeof(b));

	/* The random prefix is what makes two encryptions of one result differ. */
	return na && na == nb && memcmp(a, b, na) != 0
		&& su_decrypt(key, a, na, back, &back_len)
		&& back_len == len && memcmp(back, msg, len) == 0;
});

EXO_TEST(seedudp_encrypt_refuses_small_buffer, {
	uint8_t key[SEED_SUDP_KEY_LEN];
	uint8_t out[32];
	char big[SEED_UDP_MAX_DATAGRAM];

	if (!su_key(key))
		return 0;
	memset(big, 'x', sizeof(big));
	return seed_sudp_encrypt_with_prefix(key, su_prefix, "0123456789abcdef", 16, out, sizeof(out)) == 0
		&& seed_sudp_encrypt_with_prefix(key, su_prefix, big, sizeof(big), out, sizeof(out)) == 0
		&& seed_sudp_encrypt_with_prefix(NULL, su_prefix, "a", 1, out, sizeof(out)) == 0;
});

/* --------------------------------------------------------------- sending */

/* A UDP socket on 127.0.0.1 with a kernel-chosen port, to receive what is sent. */
static int su_receiver(uint16_t* port)
{
	struct sockaddr_in addr;
	socklen_t len = sizeof(addr);
	int sd = socket(AF_INET, SOCK_DGRAM, 0);

	if (sd == -1)
		return -1;

	memset(&addr, 0, sizeof(addr));
	addr.sin_family = AF_INET;
	addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
	if (bind(sd, (struct sockaddr*) &addr, sizeof(addr)) != 0
		|| getsockname(sd, (struct sockaddr*) &addr, &len) != 0)
	{
		close(sd);
		return -1;
	}

	*port = ntohs(addr.sin_port);
	return sd;
}

static ssize_t su_receive(int sd, void* buf, size_t size)
{
	struct timeval tv = { 2, 0 };
	setsockopt(sd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
	return recv(sd, buf, size, 0);
}

EXO_TEST(seedudp_send_plain, {
	struct seed_udp* udp = seed_udp_create();
	const char* msg = "URES MUAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA FN/seed/a SI1 SL1\n";
	char buf[512];
	uint16_t port = 0;
	int sd = su_receiver(&port);
	ssize_t got = -1;
	int ok;

	ok = sd != -1 && seed_udp_send(udp, "127.0.0.1", port, msg, strlen(msg));
	if (ok)
		got = su_receive(sd, buf, sizeof(buf));
	ok = ok && got == (ssize_t) strlen(msg) && memcmp(buf, msg, (size_t) got) == 0;

	if (sd != -1)
		close(sd);
	seed_udp_destroy(udp);
	return ok;
});

EXO_TEST(seedudp_send_encrypted, {
	struct seed_udp* udp = seed_udp_create();
	const char* msg = "URES MUAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA FN/seed/a SI1 SL1\n";
	uint8_t key[SEED_SUDP_KEY_LEN];
	uint8_t cipher[SEED_UDP_MAX_DATAGRAM];
	uint8_t buf[512];
	char back[512];
	size_t back_len = 0;
	size_t n;
	uint16_t port = 0;
	int sd = su_receiver(&port);
	ssize_t got = -1;
	int ok;

	ok = sd != -1 && su_key(key);
	n = ok ? seed_sudp_encrypt(key, msg, strlen(msg), cipher, sizeof(cipher)) : 0;
	ok = ok && n && seed_udp_send(udp, "127.0.0.1", port, cipher, n);
	if (ok)
		got = su_receive(sd, buf, sizeof(buf));
	ok = ok && got == (ssize_t) n
		&& su_decrypt(key, buf, (size_t) got, back, &back_len)
		&& back_len == strlen(msg) && memcmp(back, msg, back_len) == 0;

	if (sd != -1)
		close(sd);
	seed_udp_destroy(udp);
	return ok;
});

EXO_TEST(seedudp_send_refuses_bad_target, {
	struct seed_udp* udp = seed_udp_create();
	char big[SEED_UDP_MAX_DATAGRAM + 1];
	int ok;

	memset(big, 'x', sizeof(big));
	ok = !seed_udp_send(udp, "127.0.0.1", 0, "x", 1)
		&& !seed_udp_send(udp, "", 4000, "x", 1)
		&& !seed_udp_send(udp, NULL, 4000, "x", 1)
		&& !seed_udp_send(udp, "not-an-address", 4000, "x", 1)
		&& !seed_udp_send(udp, "300.1.2.3", 4000, "x", 1)
		&& !seed_udp_send(udp, "127.0.0.1", 4000, "", 0)
		&& !seed_udp_send(udp, "127.0.0.1", 4000, big, sizeof(big))
		&& !seed_udp_send(NULL, "127.0.0.1", 4000, "x", 1);
	seed_udp_destroy(udp);
	return ok;
});

EXO_TEST(seedudp_destroy_null, {
	seed_udp_destroy(NULL);
	return 1;
});
