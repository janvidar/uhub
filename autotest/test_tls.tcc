#include "system.h"
#include "network/tls.h"
#include "network/timeout.h"
#include "testutil_net.h"
#include "network/network.h"
#include "network/connection.h"
#include "network/backend.h"
#include <sys/socket.h>
#include <sys/stat.h>
#include <openssl/opensslv.h> /* LIBRESSL_VERSION_NUMBER */

/*
 * Unit tests for the TLS backend (network/openssl.c) -- the parts that do not
 * need a live handshake or the reactor: library init, provider string, SSL
 * context creation with tls_version/cipher enforcement, certificate/key
 * loading, and the ADC KEYP keyprint (SHA-256 of the DER certificate, base32).
 *
 * Uses a checked-in self-signed test certificate under autotest/. UHUB_TEST_DIR
 * is the absolute path to that directory, injected by CMake, so the fixtures
 * resolve regardless of the working directory. Cert loading and the keyprint do
 * not verify the certificate chain or expiry, so the fixture never goes stale.
 */

#define TLS_CERT UHUB_TEST_DIR "/tls-test-cert.pem"
#define TLS_KEY  UHUB_TEST_DIR "/tls-test-key.pem"
/* SHA-256 of the DER encoding of tls-test-cert.pem, base32 (RFC 4648). */
#define TLS_CERT_KEYPRINT "SHA256/7LTBHRI6DRARELTAMUCE3MXHGRZQRZHCIKYE4GHP4S3GV4LETMZQ"
/* The same keyprint written in lower case: base32 and the hash name are both
   case-insensitive, so this must compare equal to the one above. */
#define TLS_CERT_KEYPRINT_LC "sha256/7ltbhri6drareltamuce3mxhgrzqrzhcikye4ghp4s3gv4letmzq"

/* A cipher list valid on both OpenSSL and LibreSSL (an empty list would make
   SSL_CTX_set_cipher_list fail and the context creation return NULL). */
#define TLS_CIPHERS "DEFAULT"

EXO_TEST(tls_library_init, { return net_ssl_library_init() == 1; });

EXO_TEST(tls_provider_nonempty, {
	const char* p = net_ssl_get_provider();
	return p && *p;
});

/* --- context creation + tls_version enforcement ------------------------- */

EXO_TEST(tls_ctx_version_1_2, {
	struct ssl_context_handle* c = net_ssl_context_create("1.2", TLS_CIPHERS, "");
	int ok = (c != NULL);
	if (c) net_ssl_context_destroy(c);
	return ok;
});

EXO_TEST(tls_ctx_version_1_3, {
	struct ssl_context_handle* c = net_ssl_context_create("1.3", TLS_CIPHERS, "");
	int ok = (c != NULL);
	if (c) net_ssl_context_destroy(c);
	return ok;
});

/* TLS 1.0/1.1 are not selectable; empty/unknown versions are rejected. */
EXO_TEST(tls_ctx_version_1_1_rejected, {
	return net_ssl_context_create("1.1", TLS_CIPHERS, "") == NULL;
});
EXO_TEST(tls_ctx_version_empty_rejected, {
	return net_ssl_context_create("", TLS_CIPHERS, "") == NULL;
});
EXO_TEST(tls_ctx_version_junk_rejected, {
	return net_ssl_context_create("nope", TLS_CIPHERS, "") == NULL;
});

/* An unusable cipher list is rejected. */
EXO_TEST(tls_ctx_bad_cipher_rejected, {
	return net_ssl_context_create("1.2", "this-is-not-a-cipher", "") == NULL;
});

/* --- outbound (client) certificate verification -------------------------- */

/* A DNS name is accepted as the identity the peer must present. */
EXO_TEST(tls_client_verify_hostname, {
	struct ssl_context_handle* c = net_ssl_context_create("1.2", TLS_CIPHERS, "");
	int ok;
	if (!c) return 0;
	ok = net_ssl_context_set_client_verify(c, "images.example.org") == 1;
	net_ssl_context_destroy(c);
	return ok;
});

/* So is an IP literal, which is matched against the iPAddress SANs instead. */
EXO_TEST(tls_client_verify_ipv4_literal, {
	struct ssl_context_handle* c = net_ssl_context_create("1.2", TLS_CIPHERS, "");
	int ok;
	if (!c) return 0;
	ok = net_ssl_context_set_client_verify(c, "192.0.2.10") == 1;
	net_ssl_context_destroy(c);
	return ok;
});

EXO_TEST(tls_client_verify_ipv6_literal, {
	struct ssl_context_handle* c = net_ssl_context_create("1.2", TLS_CIPHERS, "");
	int ok;
	if (!c) return 0;
	ok = net_ssl_context_set_client_verify(c, "2001:db8::1") == 1;
	net_ssl_context_destroy(c);
	return ok;
});

/* Fails closed: with no identity there is nothing to verify against. */
EXO_TEST(tls_client_verify_requires_identity, {
	struct ssl_context_handle* c = net_ssl_context_create("1.2", TLS_CIPHERS, "");
	int ok;
	if (!c) return 0;
	ok = net_ssl_context_set_client_verify(c, NULL) == 0
		&& net_ssl_context_set_client_verify(c, "") == 0;
	net_ssl_context_destroy(c);
	return ok;
});

EXO_TEST(tls_client_verify_null_context, {
	return net_ssl_context_set_client_verify(NULL, "example.org") == 0;
});

/* Setting it twice replaces the identity rather than leaking the first. */
EXO_TEST(tls_client_verify_replaces, {
	struct ssl_context_handle* c = net_ssl_context_create("1.2", TLS_CIPHERS, "");
	int ok;
	if (!c) return 0;
	ok = net_ssl_context_set_client_verify(c, "a.example.org") == 1
		&& net_ssl_context_set_client_verify(c, "b.example.org") == 1;
	net_ssl_context_destroy(c);
	return ok;
});

/* --- certificate / key loading ------------------------------------------ */

EXO_TEST(tls_load_cert_and_key, {
	struct ssl_context_handle* c = net_ssl_context_create("1.2", TLS_CIPHERS, "");
	int ok = c
		&& ssl_load_certificate(c, TLS_CERT) == 1
		&& ssl_load_private_key(c, TLS_KEY) == 1
		&& ssl_check_private_key(c) == 1;
	if (c) net_ssl_context_destroy(c);
	return ok;
});

EXO_TEST(tls_load_cert_missing_file, {
	struct ssl_context_handle* c = net_ssl_context_create("1.2", TLS_CIPHERS, "");
	int r = c ? ssl_load_certificate(c, UHUB_TEST_DIR "/no-such-cert.pem") : 1;
	if (c) net_ssl_context_destroy(c);
	return r == 0;
});

/* --- KEYP keyprint ------------------------------------------------------ */

EXO_TEST(tls_keyprint_exact, {
	struct ssl_context_handle* c = net_ssl_context_create("1.2", TLS_CIPHERS, "");
	char kp[128];
	int ok = c
		&& ssl_load_certificate(c, TLS_CERT) == 1
		&& net_ssl_get_keyprint(c, kp, sizeof(kp)) == 1
		&& !strcmp(kp, TLS_CERT_KEYPRINT);
	if (c) net_ssl_context_destroy(c);
	return ok;
});

/* No certificate loaded -> keyprint fails cleanly (not a crash). */
EXO_TEST(tls_keyprint_no_cert, {
	struct ssl_context_handle* c = net_ssl_context_create("1.2", TLS_CIPHERS, "");
	char kp[128];
	int r = c ? net_ssl_get_keyprint(c, kp, sizeof(kp)) : -1;
	if (c) net_ssl_context_destroy(c);
	return r == 0;
});

/* Output buffer too small for "SHA256/" + 52 chars -> fails, no truncation. */
EXO_TEST(tls_keyprint_small_buffer, {
	struct ssl_context_handle* c = net_ssl_context_create("1.2", TLS_CIPHERS, "");
	char kp[8];
	int r = -1;
	if (c && ssl_load_certificate(c, TLS_CERT) == 1)
		r = net_ssl_get_keyprint(c, kp, sizeof(kp));
	if (c) net_ssl_context_destroy(c);
	return r == 0;
});

/* --- keyprint comparison ------------------------------------------------ */

/* Base32 (and the hash name) are case-insensitive, so a keyprint copied out of
   a hub's config in either case pins the same certificate. */
EXO_TEST(tls_keyprint_equal_same_case, {
	return net_ssl_keyprint_equal(TLS_CERT_KEYPRINT, TLS_CERT_KEYPRINT) == 1;
});

EXO_TEST(tls_keyprint_equal_ignores_case, {
	return net_ssl_keyprint_equal(TLS_CERT_KEYPRINT, TLS_CERT_KEYPRINT_LC) == 1
		&& net_ssl_keyprint_equal(TLS_CERT_KEYPRINT_LC, TLS_CERT_KEYPRINT) == 1;
});

/* Only ASCII letters fold: the digits and the '/' must survive untouched, so a
   keyprint differing only in a digit is still a different keyprint. */
EXO_TEST(tls_keyprint_equal_digits_are_not_folded, {
	return net_ssl_keyprint_equal("SHA256/22222", "SHA256/22223") == 0;
});

/*
 * The comparison has no early exit to observe: a difference in the very first
 * character and a difference in the very last are both simply "not equal", and
 * the loop runs the full length either way. Position-independence is the
 * testable shape of the constant-time property.
 */
EXO_TEST(tls_keyprint_equal_difference_anywhere, {
	char first[128];
	char last[128];
	size_t len;

	snprintf(first, sizeof(first), "%s", TLS_CERT_KEYPRINT);
	snprintf(last, sizeof(last), "%s", TLS_CERT_KEYPRINT);
	len = strlen(first);

	/* 'S' -> 'T' and the trailing 'Q' -> 'R': both inside the base32/name
	   alphabet, so nothing but the position of the change differs. */
	first[0] = 'T';
	last[len - 1] = 'R';

	return net_ssl_keyprint_equal(first, TLS_CERT_KEYPRINT) == 0
		&& net_ssl_keyprint_equal(last, TLS_CERT_KEYPRINT) == 0
		&& net_ssl_keyprint_equal(TLS_CERT_KEYPRINT, first) == 0
		&& net_ssl_keyprint_equal(TLS_CERT_KEYPRINT, last) == 0;
});

/* A prefix is not a match, in either direction. */
EXO_TEST(tls_keyprint_equal_length_differs, {
	return net_ssl_keyprint_equal("SHA256/ABCD", "SHA256/ABC") == 0
		&& net_ssl_keyprint_equal("SHA256/ABC", "SHA256/ABCD") == 0;
});

/* Nothing compares equal to nothing: an absent keyprint is not a pass. */
EXO_TEST(tls_keyprint_equal_empty_and_null, {
	return net_ssl_keyprint_equal("", "") == 0
		&& net_ssl_keyprint_equal(NULL, TLS_CERT_KEYPRINT) == 0
		&& net_ssl_keyprint_equal(TLS_CERT_KEYPRINT, NULL) == 0
		&& net_ssl_keyprint_equal(NULL, NULL) == 0;
});

/* --- peer keyprint ------------------------------------------------------ */

EXO_TEST(tls_peer_keyprint_null_connection, {
	char kp[128];
	return net_ssl_get_peer_keyprint(NULL, kp, sizeof(kp)) == 0;
});

/* --- key exchange groups ------------------------------------------------- */

#define TLS_GROUPS "SecP384r1MLKEM1024:X25519MLKEM768:secp384r1"

static int tls_groups_accepted(const char* groups)
{
	struct ssl_context_handle* ctx = net_ssl_context_create("1.2", TLS_CIPHERS, "");
	int ok = ctx && net_ssl_context_set_groups(ctx, groups);
	if (ctx)
		net_ssl_context_destroy(ctx);
	return ok;
}

EXO_TEST(tls_groups_default, { return tls_groups_accepted(TLS_GROUPS); });
EXO_TEST(tls_groups_empty, { return tls_groups_accepted("") && tls_groups_accepted(NULL); });
EXO_TEST(tls_groups_unknown_skipped, { return tls_groups_accepted("NoSuchGroup:secp384r1:AnotherOne"); });
EXO_TEST(tls_groups_all_unknown, { return !tls_groups_accepted("NoSuchGroup:AnotherOne"); });

/* --- full handshake + encrypted round-trip ------------------------------ */

struct tls_ep { int connected; int error; };

/* net_ssl_callback forwards to this once the handshake completes (READ) or
   fails (ERROR); it is not called during the handshake itself. */
static void tls_hs_cb(struct net_connection* con, int events, void* ptr)
{
	struct tls_ep* ep = (struct tls_ep*) ptr;
	(void) con;
	if (events & (NET_EVENT_ERROR | NET_EVENT_TIMEOUT))
		ep->error = 1;
	else
		ep->connected = 1;
}

/*
 * Drive a real TLS handshake between two net_connections over a socketpair,
 * through the reactor, then send an encrypted message each way. Exercises the
 * handshake state machine (net_con_ssl_handshake / net_con_ssl_accept /
 * net_con_ssl_connect / net_ssl_callback) and net_ssl_send / net_ssl_recv --
 * the functional path the context/keyprint tests above do not reach.
 */
EXO_TEST(tls_handshake_and_data, {
	struct ssl_context_handle* sctx = 0;
	struct ssl_context_handle* cctx = 0;
	struct net_connection* scon = 0;
	struct net_connection* ccon = 0;
	struct tls_ep sep;
	struct tls_ep cep;
	int fds[2];
	int ok = 0;
	int i;
	char buf[64];
	const char* c2s = "client->server";
	const char* s2c = "server->client";
	ssize_t n;
	const char* ver;

	/* Brace initializers are avoided above: a top-level comma inside an
	   EXO_TEST() body would be parsed as a macro-argument separator. */
	memset(&sep, 0, sizeof(sep));
	memset(&cep, 0, sizeof(cep));
	fds[0] = -1;
	fds[1] = -1;

	if (!test_net_acquire())
		return 0;

	sctx = net_ssl_context_create("1.2", TLS_CIPHERS, "");
	cctx = net_ssl_context_create("1.2", TLS_CIPHERS, "");
	if (!sctx || !cctx)
		goto done;
	if (ssl_load_certificate(sctx, TLS_CERT) != 1 || ssl_load_private_key(sctx, TLS_KEY) != 1)
		goto done;

	if (socketpair(AF_UNIX, SOCK_STREAM, 0, fds) != 0)
		goto done;
	net_set_nonblocking(fds[0], 1);
	net_set_nonblocking(fds[1], 1);

	scon = net_con_create();
	ccon = net_con_create();
	if (!scon || !ccon)
		goto done;
	net_con_initialize(scon, fds[0], tls_hs_cb, &sep, NET_EVENT_READ);
	net_con_initialize(ccon, fds[1], tls_hs_cb, &cep, NET_EVENT_READ);
	fds[0] = fds[1] = -1; /* the connections own the descriptors now */

	net_con_ssl_handshake(scon, net_con_ssl_mode_server, sctx);
	net_con_ssl_handshake(ccon, net_con_ssl_mode_client, cctx);

	/* Pump until both ends finish the handshake (bounded so a regression that
	   never completes fails the assertion instead of hanging forever). */
	for (i = 0; i < 500 && !(sep.connected && cep.connected) && !sep.error && !cep.error; i++)
		net_backend_process();
	if (!(sep.connected && cep.connected))
		goto done;

	ver = net_ssl_get_tls_version(scon);
	if (!ver || strncmp(ver, "TLSv1.", 6) != 0)
		goto done;

	/* client -> server */
	if (net_ssl_send(ccon, c2s, strlen(c2s)) != (ssize_t) strlen(c2s))
		goto done;
	n = 0;
	for (i = 0; i < 500 && n <= 0; i++)
	{
		net_backend_process();
		n = net_ssl_recv(scon, buf, sizeof(buf));
	}
	if (n != (ssize_t) strlen(c2s) || memcmp(buf, c2s, strlen(c2s)) != 0)
		goto done;

	/* server -> client */
	if (net_ssl_send(scon, s2c, strlen(s2c)) != (ssize_t) strlen(s2c))
		goto done;
	n = 0;
	for (i = 0; i < 500 && n <= 0; i++)
	{
		net_backend_process();
		n = net_ssl_recv(ccon, buf, sizeof(buf));
	}
	if (n != (ssize_t) strlen(s2c) || memcmp(buf, s2c, strlen(s2c)) != 0)
		goto done;

	ok = 1;

done:
	/* net_con_close() defers the free; the last test_net_release() ->
	   net_destroy() -> net_backend_shutdown() -> net_cleanup_process() runs it.
	   Pumping net_backend_process() here instead would block: with no pending
	   event the poll waits up to TIMEOUT_QUEUE_MAX seconds. */
	if (scon) net_con_close(scon);
	if (ccon) net_con_close(ccon);
	if (fds[0] >= 0) close(fds[0]);
	if (fds[1] >= 0) close(fds[1]);
	if (sctx) net_ssl_context_destroy(sctx);
	if (cctx) net_ssl_context_destroy(cctx);
	test_net_release();
	return ok;
});

static void tls_settle_cb(struct timeout_evt* evt)
{
	*(int*) evt->ptr = 1;
}

/* Run the loop for at least a second. The first timer may be due at once, if the
   loop has not turned for a while; the second counts from a current clock. */
static void tls_settle(void)
{
	struct timeout_evt evt;
	int fired;
	int seconds;

	for (seconds = 1; seconds <= 2; seconds++)
	{
		fired = 0;
		timeout_evt_initialize(&evt, tls_settle_cb, &fired);
		timeout_queue_insert(net_backend_get_timeout_queue(), &evt, seconds);
		while (!fired)
			net_backend_process();
	}
}

/*
 * A peer that takes the connection and then says nothing. The handshake waits
 * for it to speak, so the loop must sleep: watching for the socket to become
 * writable, which it always is, ran it flat out until the timeout.
 */
static int tls_silent_peer_wakeups(enum net_con_ssl_mode mode)
{
	struct ssl_context_handle* ctx = net_ssl_context_create("1.2", TLS_CIPHERS, "");
	struct net_connection* con = net_con_create();
	struct tls_ep ep;
	int fds[2];
	int wakeups = 0;

	memset(&ep, 0, sizeof(ep));
	if (!ctx || socketpair(AF_UNIX, SOCK_STREAM, 0, fds) != 0)
		return -1;
	net_set_nonblocking(fds[0], 1);
	/* Other files' DNS lookups each left a wakeup, if nothing ran the loop since. */
	tls_settle();
	net_con_initialize(con, fds[0], tls_hs_cb, &ep, NET_EVENT_READ | NET_EVENT_WRITE);
	net_con_set_timeout(con, 1);
	if (net_con_ssl_handshake(con, mode, ctx) != 0)
		return -1;
	/* What an owner asks for meanwhile must not change what is waited for. */
	net_con_update(con, NET_EVENT_READ | NET_EVENT_WRITE);

	while (!ep.error && !ep.connected && wakeups < 100000)
	{
		net_backend_process();
		wakeups++;
	}
	net_con_close(con);
	close(fds[1]);
	net_ssl_context_destroy(ctx);
	return ep.error ? wakeups : -1;
}

/* Other files' timers may wake the loop too, but only a few times a second. */
EXO_TEST(tls_silent_server_does_not_spin, {
	int wakeups = tls_silent_peer_wakeups(net_con_ssl_mode_client);
	return wakeups > 0 && wakeups < 50;
});

EXO_TEST(tls_silent_client_does_not_spin, {
	int wakeups = tls_silent_peer_wakeups(net_con_ssl_mode_server);
	return wakeups > 0 && wakeups < 50;
});

/*
 * The peer accessor over a real handshake: the client must fingerprint the
 * server's certificate to exactly the keyprint the server's own context
 * advertises, since that is the whole basis of pinning "?kp=" from a hub URL.
 * The server end of the same handshake asked for no client certificate, so it
 * must report 0 -- "no peer certificate" is not an empty string to compare
 * against but a failure to verify.
 */
EXO_TEST(tls_peer_keyprint_handshake, {
	struct ssl_context_handle* sctx = 0;
	struct ssl_context_handle* cctx = 0;
	struct net_connection* scon = 0;
	struct net_connection* ccon = 0;
	struct net_connection* plain = 0;
	struct tls_ep sep;
	struct tls_ep cep;
	int fds[2];
	int pfds[2];
	int ok = 0;
	int i;
	char kp[128];
	char small[8];

	memset(&sep, 0, sizeof(sep));
	memset(&cep, 0, sizeof(cep));
	fds[0] = fds[1] = -1;
	pfds[0] = pfds[1] = -1;

	if (!test_net_acquire())
		return 0;

	sctx = net_ssl_context_create("1.2", TLS_CIPHERS, "");
	cctx = net_ssl_context_create("1.2", TLS_CIPHERS, "");
	if (!sctx || !cctx)
		goto done;
	if (ssl_load_certificate(sctx, TLS_CERT) != 1 || ssl_load_private_key(sctx, TLS_KEY) != 1)
		goto done;

	if (socketpair(AF_UNIX, SOCK_STREAM, 0, fds) != 0)
		goto done;
	net_set_nonblocking(fds[0], 1);
	net_set_nonblocking(fds[1], 1);

	scon = net_con_create();
	ccon = net_con_create();
	if (!scon || !ccon)
		goto done;
	net_con_initialize(scon, fds[0], tls_hs_cb, &sep, NET_EVENT_READ);
	net_con_initialize(ccon, fds[1], tls_hs_cb, &cep, NET_EVENT_READ);
	fds[0] = fds[1] = -1;

	/* A connection that never handshakes has no peer certificate either. */
	if (socketpair(AF_UNIX, SOCK_STREAM, 0, pfds) != 0)
		goto done;
	net_set_nonblocking(pfds[0], 1);
	plain = net_con_create();
	if (!plain)
		goto done;
	net_con_initialize(plain, pfds[0], tls_hs_cb, &sep, NET_EVENT_READ);
	pfds[0] = -1;
	if (net_ssl_get_peer_keyprint(plain, kp, sizeof(kp)) != 0)
		goto done;

	net_con_ssl_handshake(scon, net_con_ssl_mode_server, sctx);
	net_con_ssl_handshake(ccon, net_con_ssl_mode_client, cctx);

	for (i = 0; i < 500 && !(sep.connected && cep.connected) && !sep.error && !cep.error; i++)
		net_backend_process();
	if (!(sep.connected && cep.connected))
		goto done;

	/* What the client saw is what the server's context advertises. */
	if (net_ssl_get_peer_keyprint(ccon, kp, sizeof(kp)) != 1)
		goto done;
	if (strcmp(kp, TLS_CERT_KEYPRINT) != 0)
		goto done;
	if (!net_ssl_keyprint_equal(kp, TLS_CERT_KEYPRINT_LC))
		goto done;

	/* Too small for "SHA256/" + 52 characters: refused, never truncated (a
	   truncated keyprint would compare unequal and look like an attack). */
	if (net_ssl_get_peer_keyprint(ccon, small, sizeof(small)) != 0)
		goto done;

	/* No client certificate was requested or sent. */
	if (net_ssl_get_peer_keyprint(scon, kp, sizeof(kp)) != 0)
		goto done;

	ok = 1;

done:
	if (scon) net_con_close(scon);
	if (ccon) net_con_close(ccon);
	if (plain) net_con_close(plain);
	if (fds[0] >= 0) close(fds[0]);
	if (fds[1] >= 0) close(fds[1]);
	if (pfds[0] >= 0) close(pfds[0]);
	if (pfds[1] >= 0) close(pfds[1]);
	if (sctx) net_ssl_context_destroy(sctx);
	if (cctx) net_ssl_context_destroy(cctx);
	test_net_release();
	return ok;
});

/*
 * Shake hands between a server and a client limited to the given groups. Copies
 * the group the server reports to @p out, or "failed".
 */
static int tls_negotiate(const char* server, const char* client, const char* version, char* out, size_t out_size)
{
	struct ssl_context_handle* sctx = net_ssl_context_create("1.2", TLS_CIPHERS, "");
	struct ssl_context_handle* cctx = net_ssl_context_create(version, TLS_CIPHERS, "");
	struct net_connection* scon;
	struct net_connection* ccon;
	struct tls_ep sep = { 0, 0 };
	struct tls_ep cep = { 0, 0 };
	int fds[2];
	int i;

	if (!sctx || !cctx
		|| !ssl_load_certificate(sctx, TLS_CERT) || !ssl_load_private_key(sctx, TLS_KEY)
		|| !net_ssl_context_set_groups(sctx, server) || !net_ssl_context_set_groups(cctx, client)
		|| socketpair(AF_UNIX, SOCK_STREAM, 0, fds) != 0)
		return 0;

	net_set_nonblocking(fds[0], 1);
	net_set_nonblocking(fds[1], 1);
	scon = net_con_create();
	ccon = net_con_create();
	net_con_initialize(scon, fds[0], tls_hs_cb, &sep, NET_EVENT_READ);
	net_con_initialize(ccon, fds[1], tls_hs_cb, &cep, NET_EVENT_READ);
	net_con_ssl_handshake(scon, net_con_ssl_mode_server, sctx);
	net_con_ssl_handshake(ccon, net_con_ssl_mode_client, cctx);
	for (i = 0; i < 500 && !(sep.connected && cep.connected) && !sep.error && !cep.error; i++)
		net_backend_process();

	snprintf(out, out_size, "%s", sep.connected && cep.connected ? net_ssl_get_tls_group(scon) : "failed");

	net_con_close(scon);
	net_con_close(ccon);
	net_ssl_context_destroy(sctx);
	net_ssl_context_destroy(cctx);
	return 1;
}

/* Whether the TLS library names the group of an inbound connection. */
#if defined(LIBRESSL_VERSION_NUMBER)
#define TLS_NAMES_GROUPS 0
#else
#define TLS_NAMES_GROUPS 1
#endif

static size_t tls_accepted_pq(void)
{
	struct net_statistics* now;
	struct net_statistics* total;
	net_stats_get(&now, &total);
	return now->tls_accept_pq + total->tls_accept_pq;
}

EXO_TEST(tls_group_classical, {
	char group[64];
	size_t before = tls_accepted_pq();
	if (!TLS_NAMES_GROUPS)
		EXO_SKIP("this TLS library does not name the group");
	return tls_negotiate(TLS_GROUPS, "secp384r1", "1.2", group, sizeof(group))
		&& !strcmp(group, "secp384r1")
		&& tls_accepted_pq() == before;
});

EXO_TEST(tls_group_none_in_common, {
	char group[64];
	return tls_negotiate(TLS_GROUPS, "X25519", "1.2", group, sizeof(group))
		&& !strcmp(group, "failed");
});

/* The client sends its first key for P-384, and must still end up with the
   hybrid, which the server puts first. */
EXO_TEST(tls_group_post_quantum_preferred, {
	char group[64];
	size_t before = tls_accepted_pq();
	if (!TLS_NAMES_GROUPS || !tls_groups_accepted("X25519MLKEM768"))
		EXO_SKIP("this TLS library has no X25519MLKEM768 or does not name the group");
	return tls_negotiate(TLS_GROUPS, "secp384r1:X25519MLKEM768", "1.3", group, sizeof(group))
		&& !strcmp(group, "X25519MLKEM768")
		&& tls_accepted_pq() == before + 1;
});

EXO_TEST(tls_group_strongest_preferred, {
	char group[64];
	if (!TLS_NAMES_GROUPS || !tls_groups_accepted("SecP384r1MLKEM1024"))
		EXO_SKIP("this TLS library has no SecP384r1MLKEM1024 or does not name the group");
	return tls_negotiate(TLS_GROUPS, "X25519MLKEM768:SecP384r1MLKEM1024", "1.3", group, sizeof(group))
		&& !strcmp(group, "SecP384r1MLKEM1024");
});

/*
 * Certificate generation (net_ssl_certificate_create).
 *
 * A hub that has never been given a certificate creates one for itself. What
 * matters is not the certificate's contents -- ADC pins the key fingerprint and
 * ignores the subject -- but that the pair is usable, that the key is not
 * readable by anyone else, and above all that it is stable: the fingerprint is
 * the hub's identity to every client that has pinned it.
 */

#define TLS_GEN_CERT "test_tls_generated.crt"
#define TLS_GEN_KEY  "test_tls_generated.key"

static int tls_gen_keyprint(const char* cert, const char* key, char* out, size_t out_size)
{
	struct ssl_context_handle* ctx = net_ssl_context_create("1.2", TLS_CIPHERS, NULL);
	int ok = 0;
	if (!ctx)
		return 0;
	if (ssl_load_certificate(ctx, cert) && ssl_load_private_key(ctx, key)
		&& ssl_check_private_key(ctx))
		ok = net_ssl_get_keyprint(ctx, out, out_size);
	net_ssl_context_destroy(ctx);
	return ok;
}

/* A freshly generated pair at TLS_GEN_CERT / TLS_GEN_KEY, for each test that
   looks at one. */
static int tls_gen_fresh(void)
{
	remove(TLS_GEN_CERT);
	remove(TLS_GEN_KEY);
	return net_ssl_certificate_create(TLS_GEN_CERT, TLS_GEN_KEY, "uhub") == 1;
}

EXO_SETUP({
	return test_net_acquire();
});

EXO_TEARDOWN({
	remove(TLS_GEN_CERT);
	remove(TLS_GEN_KEY);
	test_net_release();
	return 1;
});

EXO_TEST(tls_generate_setup, {
	return tls_gen_fresh();
});

/* The generated pair loads, and the key matches the certificate. */
EXO_TEST(tls_generate_usable, {
	char kp[80];
	return tls_gen_fresh()
		&& tls_gen_keyprint(TLS_GEN_CERT, TLS_GEN_KEY, kp, sizeof(kp))
		&& !strncmp(kp, "SHA256/", 7);
});

/* The private key must not be readable by anyone but its owner. */
EXO_TEST(tls_generate_key_is_private, {
	struct stat st;
	if (!tls_gen_fresh() || stat(TLS_GEN_KEY, &st) != 0)
		return 0;
	return (st.st_mode & (S_IRWXG | S_IRWXO)) == 0;
});

/* Generating again produces a different key: the caller, not this function, is
   what must decline to overwrite an existing pair. This is why the hub keys
   generation on the key file being absent -- a regenerated certificate is a new
   hub identity to every client that pinned the old one. */
EXO_TEST(tls_generate_is_not_idempotent, {
	char before[80];
	char after[80];
	if (!tls_gen_fresh() || !tls_gen_keyprint(TLS_GEN_CERT, TLS_GEN_KEY, before, sizeof(before)))
		return 0;
	if (!net_ssl_certificate_create(TLS_GEN_CERT, TLS_GEN_KEY, "uhub"))
		return 0;
	if (!tls_gen_keyprint(TLS_GEN_CERT, TLS_GEN_KEY, after, sizeof(after)))
		return 0;
	return strcmp(before, after) != 0;
});

/* A path that cannot be written fails cleanly rather than half-creating. */
EXO_TEST(tls_generate_bad_path, {
	return net_ssl_certificate_create("no_such_dir/x.crt", "no_such_dir/x.key", "uhub") == 0;
});

/* --- ML-DSA next to a classical certificate ------------------------------- */

#define TLS_PQ_CERT "test_tls_mldsa.crt"
#define TLS_PQ_KEY  "test_tls_mldsa.key"

#if !defined(LIBRESSL_VERSION_NUMBER) && OPENSSL_VERSION_NUMBER >= 0x30500000L
#define TLS_ML_DSA 1
#else
#define TLS_ML_DSA 0
#endif

/* The keyprint of the certificate a client is given by a server with both. */
static int tls_dual_presented(int classical_only, char* own, char* pq, char* presented, size_t size)
{
	struct ssl_context_handle* sctx = net_ssl_context_create("1.2", TLS_CIPHERS, "");
	struct ssl_context_handle* cctx = net_ssl_context_create("1.2", TLS_CIPHERS, "");
	struct net_connection* scon;
	struct net_connection* ccon;
	struct tls_ep sep = { 0, 0 };
	struct tls_ep cep = { 0, 0 };
	int fds[2];
	int i;
	int ok;

	remove(TLS_PQ_CERT);
	remove(TLS_PQ_KEY);
	ok = sctx && cctx
		&& net_ssl_certificate_create_ml_dsa(TLS_PQ_CERT, TLS_PQ_KEY, "uhub")
		&& ssl_load_certificate(sctx, TLS_PQ_CERT) && ssl_load_private_key(sctx, TLS_PQ_KEY)
		&& ssl_check_private_key(sctx) && net_ssl_get_keyprint(sctx, pq, size)
		&& ssl_load_certificate(sctx, TLS_CERT) && ssl_load_private_key(sctx, TLS_KEY)
		&& ssl_check_private_key(sctx) && net_ssl_get_keyprint(sctx, own, size);
	remove(TLS_PQ_CERT);
	remove(TLS_PQ_KEY);
	if (!ok || (classical_only && !net_ssl_context_set_classical_signatures(cctx))
		|| socketpair(AF_UNIX, SOCK_STREAM, 0, fds) != 0)
		return 0;

	net_set_nonblocking(fds[0], 1);
	net_set_nonblocking(fds[1], 1);
	scon = net_con_create();
	ccon = net_con_create();
	net_con_initialize(scon, fds[0], tls_hs_cb, &sep, NET_EVENT_READ);
	net_con_initialize(ccon, fds[1], tls_hs_cb, &cep, NET_EVENT_READ);
	net_con_ssl_handshake(scon, net_con_ssl_mode_server, sctx);
	net_con_ssl_handshake(ccon, net_con_ssl_mode_client, cctx);
	for (i = 0; i < 500 && !(sep.connected && cep.connected) && !sep.error && !cep.error; i++)
		net_backend_process();
	ok = sep.connected && cep.connected && net_ssl_get_peer_keyprint(ccon, presented, size);

	net_con_close(scon);
	net_con_close(ccon);
	net_ssl_context_destroy(sctx);
	net_ssl_context_destroy(cctx);
	return ok;
}

EXO_TEST(tls_ml_dsa_presented_to_those_who_can, {
	char own[80];
	char pq[80];
	char got[80];
	if (!TLS_ML_DSA)
		EXO_SKIP("this TLS library has no ML-DSA");
	return tls_dual_presented(0, own, pq, got, sizeof(got))
		&& !strcmp(got, pq);
});

/* What the hub's own client tools ask for, and the keyprint the hub gives out. */
EXO_TEST(tls_ml_dsa_classical_client, {
	char own[80];
	char pq[80];
	char got[80];
	if (!TLS_ML_DSA)
		EXO_SKIP("this TLS library has no ML-DSA");
	return tls_dual_presented(1, own, pq, got, sizeof(got))
		&& !strcmp(got, own) && !strcmp(own, TLS_CERT_KEYPRINT);
});

EXO_TEST(tls_ml_dsa_unsupported, {
	if (TLS_ML_DSA)
		EXO_SKIP("this TLS library has ML-DSA");
	return !net_ssl_certificate_create_ml_dsa(TLS_PQ_CERT, TLS_PQ_KEY, "uhub")
		&& access(TLS_PQ_KEY, F_OK) != 0;
});
