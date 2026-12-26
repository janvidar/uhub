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

#include "util/log.h"
#include "util/memory.h"
#include "util/misc.h"
#include "network/connection.h"
#include "network/ipcalc.h"
#include "network/network.h"
#include "network/common.h"
#include "network/tls.h"
#include "network/backend.h"

#include <sys/stat.h> /* fchmod() on the generated private key */
#ifdef WIN32
#include <io.h> /* _commit(), the Windows fsync() */
#endif
#include <openssl/x509.h>
#include <openssl/x509v3.h>
#include <openssl/sha.h>

/*
 * uhub targets OpenSSL >= 3.0 (released 2021) or the contemporaneous
 * LibreSSL >= 3.4. Both ship the opaque-struct API and TLS 1.3 unconditionally,
 * so the code below needs no version shims: TLS1_3_VERSION, the
 * SSL_CTX_set_min_proto_version() interface and SSL_OP_NO_COMPRESSION are always
 * available. LibreSSL reports its own LIBRESSL_VERSION_NUMBER (and masquerades
 * as OpenSSL 2.0.0 via OPENSSL_VERSION_NUMBER), so it is checked separately.
 */
#if defined(LIBRESSL_VERSION_NUMBER)
#  if LIBRESSL_VERSION_NUMBER < 0x3040000fL
#    error "uhub requires LibreSSL >= 3.4.0"
#  endif
#elif OPENSSL_VERSION_NUMBER < 0x30000000L
#  error "uhub requires OpenSSL >= 3.0.0 or LibreSSL >= 3.4.0"
#endif

/* The first version with ML-KEM and ML-DSA. */
#if !defined(LIBRESSL_VERSION_NUMBER) && OPENSSL_VERSION_NUMBER >= 0x30500000L
#  define TLS_IS_OPENSSL_3_5 1
#else
#  define TLS_IS_OPENSSL_3_5 0
#endif
#define TLS_HAS_ML_DSA TLS_IS_OPENSSL_3_5

void net_stats_add_tx(size_t bytes);
void net_stats_add_rx(size_t bytes);
void net_stats_tls_add_accept();
void net_stats_tls_add_errors();
void net_stats_tls_add_accept();


struct net_ssl_openssl
{
	SSL* ssl;
	BIO* bio;
	enum ssl_state state;
	int events;
	int ssl_read_events;
	int ssl_write_events;
	uint32_t flags;
	size_t bytes_rx;
	size_t bytes_tx;
};

struct net_context_openssl
{
	SSL_CTX* ssl;
	char* client_verify_host; /* Identity required of the peer, and the SNI sent, on client handshakes. NULL = no verification. */
};

static struct net_ssl_openssl* get_handle(struct net_connection* con)
{
	uhub_assert(con);
	return (struct net_ssl_openssl*) con->ssl;
}

#ifdef DEBUG
static const char* get_state_str(enum ssl_state state)
{
	switch (state)
	{
		case tls_st_none:			return "tls_st_none";
		case tls_st_error:			return "tls_st_error";
		case tls_st_accepting:		return "tls_st_accepting";
		case tls_st_connecting:		return "tls_st_connecting";
		case tls_st_connected:		return "tls_st_connected";
		case tls_st_disconnecting:	return "tls_st_disconnecting";
	}
	uhub_assert(!"This should not happen - invalid state!");
	return "(UNKNOWN STATE)";
}
#endif

static void net_ssl_set_state(struct net_ssl_openssl* handle, enum ssl_state new_state)
{
	LOG_DEBUG("net_ssl_set_state(): prev_state=%s, new_state=%s", get_state_str(handle->state), get_state_str(new_state));
	handle->state = new_state;
}

const char* net_ssl_get_provider()
{
	return OPENSSL_VERSION_TEXT;
}

int net_ssl_library_init()
{
	/*
	 * OpenSSL >= 1.1.0 and LibreSSL initialize themselves lazily on first use;
	 * the old SSL_library_init() / SSL_load_error_strings() calls are no longer
	 * needed (they are no-op macros on modern OpenSSL).
	 */
	LOG_TRACE("Initializing OpenSSL...");
	return 1;
}

int net_ssl_library_shutdown()
{
	/*
	 * Modern OpenSSL and LibreSSL clean up automatically at process exit, so the
	 * legacy ERR/ENGINE/CONF/EVP teardown is unnecessary (and already compiles to
	 * no-ops on OpenSSL 3.0). Nothing to do here.
	 */
	return 1;
}

static void add_io_stats(struct net_ssl_openssl* handle)
{
	unsigned long num_read = BIO_number_read(handle->bio);
	unsigned long num_write = BIO_number_written(handle->bio);

	if (num_read > handle->bytes_rx)
	{
		net_stats_add_rx(num_read - handle->bytes_rx);
		handle->bytes_rx = num_read;
	}

	if (num_write > handle->bytes_tx)
	{
		net_stats_add_tx(num_write - handle->bytes_tx);
		handle->bytes_tx = num_write;
	}
}

/*
 * Map the configured tls_version string to the matching minimum protocol-version
 * constant. Used with a single TLS_method() context plus
 * SSL_CTX_set_min_proto_version(), which is the modern replacement for selecting
 * a per-version SSL_METHOD and juggling SSL_OP_NO_TLSv1* flags. Returns -1 on an
 * unrecognised version.
 *
 * Only "1.2" and "1.3" are accepted: TLS 1.0/1.1 are deprecated and no longer
 * offered as a configurable floor.
 */
static int tls_version_to_min_proto(const char* tls_version)
{
	if (!tls_version || !*tls_version)
	{
		LOG_ERROR("tls_version is not set.");
		return -1;
	}

	if (!strcmp(tls_version, "1.2"))
		return TLS1_2_VERSION;
	if (!strcmp(tls_version, "1.3"))
		return TLS1_3_VERSION;

	LOG_ERROR("Unsupported tls_version: %s (must be \"1.2\" or \"1.3\")", tls_version);
	return -1;
}

/**
 * List of supported protocols for ALPN.
 * We only support "adc" protocol.
 */
unsigned char alpn_protocols[] = {
     3, 'a', 'd', 'c',
};

/**
 * Callback for the server to select a protocol from the list
 * sent by the client via ALPN.
 *
 * A client that offers ALPN without "adc" -- a web browser or curl reaching
 * the metrics endpoint or the HTTP redirect over HTTPS offers h2 and
 * http/1.1 -- gets no ALPN answer at all. Answering "adc" regardless, as this
 * once did (and with the length byte included in the name), selects a
 * protocol the client never offered, which RFC 7301 forbids and OpenSSL
 * clients reject: the handshake failed with "bad extension".
 */
static int alpn_server_select_protocol(SSL *ssl, const unsigned char **out, unsigned char *outlen,
                                 const unsigned char *in, unsigned int inlen, void *arg)
{
	(void) ssl; (void) arg;
	if (SSL_select_next_proto((unsigned char **)out, outlen,
	                          alpn_protocols, sizeof(alpn_protocols), in, inlen) != OPENSSL_NPN_NEGOTIATED)
		return SSL_TLSEXT_ERR_NOACK;
	return SSL_TLSEXT_ERR_OK;
}

/**
 * Create a new SSL context.
 */
struct ssl_context_handle* net_ssl_context_create(const char* tls_version, const char* tls_ciphersuite, const char* tls_ciphersuites)
{
	struct net_context_openssl* ctx = (struct net_context_openssl*) hub_malloc_zero(sizeof(struct net_context_openssl));
	long flags = 0;
	int min_proto;

	if (!ctx)
		return NULL;

	min_proto = tls_version_to_min_proto(tls_version);
	if (min_proto < 0)
	{
		hub_free(ctx);
		return NULL;
	}

	ctx->ssl = SSL_CTX_new(TLS_method());
	if (!ctx->ssl)
	{
		LOG_ERROR("Unable to create SSL context");
		hub_free(ctx);
		return NULL;
	}

	/* Set the minimum acceptable protocol version; the upper bound is left
	 * open so newer protocols (e.g. TLS 1.3) are used when available. */
	if (!SSL_CTX_set_min_proto_version(ctx->ssl, min_proto))
	{
		LOG_ERROR("Unable to set minimum TLS protocol version.");
		SSL_CTX_free(ctx->ssl);
		hub_free(ctx);
		return NULL;
	}

	SSL_CTX_set_quiet_shutdown(ctx->ssl, 1);

	/* Disable compression to mitigate the CRIME attack. */
	LOG_TRACE("Disabling SSL compression.");
	flags |= SSL_OP_NO_COMPRESSION;

	/* Honour the server's cipher ordering rather than the client's, so the
	 * strongest mutually-supported suite is chosen instead of the client's
	 * preference. Ignored on client contexts. */
	flags |= SSL_OP_CIPHER_SERVER_PREFERENCE;

	/* Refuse client-initiated renegotiation (a DoS/again amplification vector).
	 * TLS 1.3 has no renegotiation; this covers 1.2. LibreSSL spells it
	 * differently. A provider with neither must not be used unnoticed. */
#if defined(SSL_OP_NO_RENEGOTIATION)
	flags |= SSL_OP_NO_RENEGOTIATION;
#elif defined(SSL_OP_NO_CLIENT_RENEGOTIATION)
	flags |= SSL_OP_NO_CLIENT_RENEGOTIATION;
#else
#error "The TLS library offers no way to refuse client-initiated renegotiation."
#endif

	SSL_CTX_set_options(ctx->ssl, flags);

	/* Set the preferred TLS 1.2 (and earlier) cipher list. */
	if (SSL_CTX_set_cipher_list(ctx->ssl, tls_ciphersuite) != 1)
	{
		LOG_ERROR("Unable to set cipher suite.");
		SSL_CTX_free(ctx->ssl);
		hub_free(ctx);
		return NULL;
	}

	/* Set the preferred TLS 1.3 cipher suites. These live in a separate
	 * namespace from the list above and are ignored by SSL_CTX_set_cipher_list(),
	 * so without this the tls_ciphersuites option would have no effect. An empty
	 * string is accepted and leaves the library defaults in place. */
	if (tls_ciphersuites && *tls_ciphersuites && SSL_CTX_set_ciphersuites(ctx->ssl, tls_ciphersuites) != 1)
	{
		LOG_ERROR("Unable to set TLS 1.3 cipher suites.");
		SSL_CTX_free(ctx->ssl);
		hub_free(ctx);
		return NULL;
	}

	SSL_CTX_set_alpn_select_cb(ctx->ssl, alpn_server_select_protocol, NULL);

	return (struct ssl_context_handle*) ctx;
}

/*
 * OpenSSL 3.5 treats groups joined by ':' as equals, and picks one the client
 * already sent a key for over a better one it would have to ask for. Only '/'
 * puts one ahead of the next. Older versions and LibreSSL just take the list
 * in order.
 */
#if TLS_IS_OPENSSL_3_5
#define TLS_GROUP_SEPARATOR '/'
#else
#define TLS_GROUP_SEPARATOR ':'
#endif

static int group_is_post_quantum(const char* name)
{
	return strstr(name, "MLKEM") != NULL;
}

int net_ssl_context_set_groups(struct ssl_context_handle* ctx_, const char* groups)
{
	struct net_context_openssl* ctx = (struct net_context_openssl*) ctx_;
	const char* pos = groups;
	char* list;
	char* name;
	char* sep;
	size_t used = 0;
	int post_quantum = 0;
	int ok;

	if (!ctx || !ctx->ssl)
		return 0;

	if (!groups || !*groups)
		return 1;

	list = hub_malloc_zero(strlen(groups) + 1);
	name = hub_malloc_zero(strlen(groups) + 1);

	/* The libraries refuse a whole list over one group they do not know, so
	 * try each on its own and keep those that work. */
	while (*pos)
	{
		size_t len = strcspn(pos, ":");
		memcpy(name, pos, len);
		name[len] = '\0';
		pos += len;
		if (*pos == ':')
			pos++;
		if (!len)
			continue;

		if (SSL_CTX_set1_groups_list(ctx->ssl, name) != 1)
		{
			ERR_clear_error();
			LOG_INFO("TLS group %s is not supported by %s, skipping it.", name, net_ssl_get_provider());
			continue;
		}

		if (used)
			list[used++] = ':';
		memcpy(list + used, name, len);
		used += len;
		post_quantum |= group_is_post_quantum(name);
	}

	if (used)
		LOG_INFO("TLS groups: %s%s", list, post_quantum ? "" : " (no post-quantum key exchange)");

	for (sep = list; *sep; sep++)
	{
		if (*sep == ':')
			*sep = TLS_GROUP_SEPARATOR;
	}

	ok = used && SSL_CTX_set1_groups_list(ctx->ssl, list) == 1;
	if (!ok)
	{
		ERR_clear_error();
		LOG_ERROR("None of the TLS groups \"%s\" can be used with %s.", groups, net_ssl_get_provider());
	}

	hub_free(name);
	hub_free(list);
	return ok;
}

int net_ssl_context_set_client_verify(struct ssl_context_handle* ctx_, const char* hostname)
{
	struct net_context_openssl* ctx = (struct net_context_openssl*) ctx_;
	X509_VERIFY_PARAM* param;
	char* copy;

	if (!ctx || !ctx->ssl || !hostname || !*hostname)
		return 0;

	if (SSL_CTX_set_default_verify_paths(ctx->ssl) != 1)
	{
		LOG_ERROR("net_ssl_context_set_client_verify: no system certificate trust store: %s",
			ERR_error_string(ERR_get_error(), NULL));
		return 0;
	}

	param = SSL_CTX_get0_param(ctx->ssl);
	if (!param)
	{
		LOG_ERROR("net_ssl_context_set_client_verify: no verification parameters on the context.");
		return 0;
	}

	X509_VERIFY_PARAM_set_hostflags(param, X509_CHECK_FLAG_NO_PARTIAL_WILDCARDS);

	/*
	 * An IP literal must be checked against the iPAddress SANs; passed to
	 * set1_host() it would be compared as a DNS name and could never match.
	 * set1_ip_asc() rejects anything that is not an address, which is exactly
	 * the discrimination needed here -- but it leaves an entry on the error
	 * queue when it does, so clear that before the handshake reads it.
	 */
	if (X509_VERIFY_PARAM_set1_ip_asc(param, hostname) != 1)
	{
		ERR_clear_error();
		if (X509_VERIFY_PARAM_set1_host(param, hostname, 0) != 1)
		{
			LOG_ERROR("net_ssl_context_set_client_verify: unable to require the peer identity \"%s\".", hostname);
			return 0;
		}
	}

	copy = hub_strdup(hostname);
	if (!copy)
		return 0;

	SSL_CTX_set_verify(ctx->ssl, SSL_VERIFY_PEER, NULL);
	SSL_CTX_set_verify_depth(ctx->ssl, 9);

	hub_free(ctx->client_verify_host);
	ctx->client_verify_host = copy;
	return 1;
}

void net_ssl_context_destroy(struct ssl_context_handle* ctx_)
{
	struct net_context_openssl* ctx = (struct net_context_openssl*) ctx_;
	SSL_CTX_free(ctx->ssl);
	hub_free(ctx->client_verify_host);
	hub_free(ctx);
}

int ssl_load_certificate(struct ssl_context_handle* ctx_, const char* pem_file)
{
	struct net_context_openssl* ctx = (struct net_context_openssl*) ctx_;
	if (SSL_CTX_use_certificate_chain_file(ctx->ssl, pem_file) != 1)
	{
		LOG_ERROR("SSL_CTX_use_certificate_chain_file: %s", ERR_error_string(ERR_get_error(), NULL));
		return 0;
	}

	return 1;
}

int ssl_load_private_key(struct ssl_context_handle* ctx_, const char* pem_file)
{
	struct net_context_openssl* ctx = (struct net_context_openssl*) ctx_;
	if (SSL_CTX_use_PrivateKey_file(ctx->ssl, pem_file, SSL_FILETYPE_PEM) != 1)
	{
		LOG_ERROR("SSL_CTX_use_PrivateKey_file: %s", ERR_error_string(ERR_get_error(), NULL));
		return 0;
	}
	return 1;
}

/* Validity of a generated certificate. ADC pins the key fingerprint rather
 * than checking an expiry date, and the hub never regenerates -- see
 * net_ssl_certificate_create() -- so this only has to outlast the deployment.
 */
#define UHUB_CERT_VALIDITY_DAYS (3650)

/*
 * Push a file's contents out to the storage layer. POSIX spells this fsync();
 * on Windows it is _commit(), and there are no file permissions to narrow, so
 * pem_set_mode() is a no-op there.
 */
static int pem_sync(FILE* fh)
{
#ifdef WIN32
	return _commit(fileno(fh));
#else
	return fsync(fileno(fh));
#endif
}

static int pem_set_mode(int fd, mode_t mode)
{
#ifdef WIN32
	(void) fd; (void) mode;
	return 0;
#else
	return fchmod(fd, mode);
#endif
}

/*
 * Rename over the target. POSIX rename() replaces an existing file; the
 * Windows CRT one fails with EEXIST instead, so remove the target first. That
 * loses atomicity on Windows, but only for the case where a file is already
 * there -- which the caller has already established is not the case for the
 * private key.
 */
static int pem_rename(const char* tmp, const char* path)
{
#ifdef WIN32
	unlink(path);
#endif
	return rename(tmp, path);
}

/*
 * Write one PEM file atomically: to a temporary file in the same directory,
 * then rename over the target. The rename is what makes it atomic, and doing
 * it in the same directory is what makes the rename possible.
 */
static int write_pem_atomic(const char* path, mode_t mode, int (*emit)(FILE*, void*), void* arg)
{
	char* tmp;
	size_t len = strlen(path) + sizeof(".tmpXXXXXX");
	int fd;
	FILE* fh;
	int ok;

	tmp = hub_malloc(len);
	if (!tmp)
		return 0;
	snprintf(tmp, len, "%s.tmpXXXXXX", path);

	fd = mkstemp(tmp);
	if (fd == -1)
	{
		LOG_ERROR("Unable to create %s: %s", tmp, strerror(errno));
		hub_free(tmp);
		return 0;
	}

	/* mkstemp() gives 0600; widen only where the file is not secret. */
	if (pem_set_mode(fd, mode) == -1)
	{
		LOG_ERROR("Unable to set permissions on %s: %s", tmp, strerror(errno));
		close(fd);
		unlink(tmp);
		hub_free(tmp);
		return 0;
	}

	fh = fdopen(fd, "w");
	if (!fh)
	{
		LOG_ERROR("Unable to write %s: %s", tmp, strerror(errno));
		close(fd);
		unlink(tmp);
		hub_free(tmp);
		return 0;
	}

	ok = emit(fh, arg);
	/* Flush before the rename: a successful PEM_write_ is not a written file. */
	if (ok && (fflush(fh) != 0 || pem_sync(fh) != 0))
	{
		LOG_ERROR("Unable to flush %s: %s", tmp, strerror(errno));
		ok = 0;
	}
	fclose(fh);

	if (ok && pem_rename(tmp, path) == -1)
	{
		LOG_ERROR("Unable to rename %s to %s: %s", tmp, path, strerror(errno));
		ok = 0;
	}

	if (!ok)
		unlink(tmp);
	hub_free(tmp);
	return ok;
}

static int emit_private_key(FILE* fh, void* arg)
{
	if (PEM_write_PrivateKey(fh, (EVP_PKEY*) arg, NULL, NULL, 0, NULL, NULL) == 1)
		return 1;
	LOG_ERROR("PEM_write_PrivateKey: %s", ERR_error_string(ERR_get_error(), NULL));
	return 0;
}

static int emit_certificate(FILE* fh, void* arg)
{
	if (PEM_write_X509(fh, (X509*) arg) == 1)
		return 1;
	LOG_ERROR("PEM_write_X509: %s", ERR_error_string(ERR_get_error(), NULL));
	return 0;
}

/* The key of a generated certificate: ECDSA on P-384.
 *
 * Ed25519 would be the nicer key -- smaller, no curve to name, no digest to
 * choose -- but LibreSSL's TLS stack refuses to serve an Ed25519 certificate
 * ("unknown certificate type") even though its EVP layer will happily generate
 * one, and a hub built with either must be able to use the pair. P-384 is
 * accepted by both providers, and is in the default groups and signature
 * algorithms of both.
 *
 * EVP_PKEY_CTX_new_id() rather than OpenSSL 3.0's shorter EVP_PKEY_Q_keygen(),
 * which LibreSSL does not have. */
static EVP_PKEY* generate_ec_key(void)
{
	EVP_PKEY* pkey = NULL;
	EVP_PKEY_CTX* kctx = EVP_PKEY_CTX_new_id(EVP_PKEY_EC, NULL);
	int ok = kctx
		&& EVP_PKEY_keygen_init(kctx) == 1
		&& EVP_PKEY_CTX_set_ec_paramgen_curve_nid(kctx, NID_secp384r1) == 1
		&& EVP_PKEY_keygen(kctx, &pkey) == 1;
	EVP_PKEY_CTX_free(kctx);
	return ok ? pkey : NULL;
}

/* Takes ownership of @p pkey. @p md is NULL for a key type with its own digest. */
static int create_certificate(EVP_PKEY* pkey, const EVP_MD* md, const char* cert_file, const char* key_file, const char* cn)
{
	X509* cert = NULL;
	X509_NAME* name;
	ASN1_INTEGER* serial = NULL;
	BIGNUM* bn = NULL;
	int ok = 0;

	if (!pkey)
	{
		LOG_ERROR("Unable to generate a key: %s", ERR_error_string(ERR_get_error(), NULL));
		goto out;
	}

	cert = X509_new();
	if (!cert)
		goto out;

	/* X509_set_version() takes the zero-based version, so 2 is X.509 v3. */
	if (X509_set_version(cert, 2) != 1)
		goto out;

	/* A random serial rather than a counter: nothing here keeps state between
	 * runs, and a self-signed certificate has no issuer to be unique against. */
	bn = BN_new();
	serial = ASN1_INTEGER_new();
	if (!bn || !serial || BN_rand(bn, 159, BN_RAND_TOP_ANY, BN_RAND_BOTTOM_ANY) != 1
		|| !BN_to_ASN1_INTEGER(bn, serial) || X509_set_serialNumber(cert, serial) != 1)
	{
		LOG_ERROR("Unable to set the certificate serial number: %s", ERR_error_string(ERR_get_error(), NULL));
		goto out;
	}

	if (!X509_gmtime_adj(X509_getm_notBefore(cert), 0)
		|| !X509_gmtime_adj(X509_getm_notAfter(cert), (long) UHUB_CERT_VALIDITY_DAYS * 24 * 60 * 60))
		goto out;

	if (X509_set_pubkey(cert, pkey) != 1)
		goto out;

	/* Self-signed: subject and issuer are the same name. */
	name = X509_get_subject_name(cert);
	if (!name || X509_NAME_add_entry_by_txt(name, "CN", MBSTRING_ASC,
			(const unsigned char*) cn, -1, -1, 0) != 1)
	{
		LOG_ERROR("Unable to set the certificate subject: %s", ERR_error_string(ERR_get_error(), NULL));
		goto out;
	}
	if (X509_set_issuer_name(cert, name) != 1)
		goto out;

	if (X509_sign(cert, pkey, md) == 0)
	{
		LOG_ERROR("Unable to sign the certificate: %s", ERR_error_string(ERR_get_error(), NULL));
		goto out;
	}

	/* Key first: a certificate without its key is useless, and leaving the
	 * certificate behind on a failure would make the next start believe a pair
	 * already exists. */
	if (!write_pem_atomic(key_file, 0600, emit_private_key, pkey))
		goto out;
	if (!write_pem_atomic(cert_file, 0644, emit_certificate, cert))
	{
		unlink(key_file);
		goto out;
	}

	ok = 1;

out:
	if (!ok && ERR_peek_error())
		LOG_ERROR("Certificate generation failed: %s", ERR_error_string(ERR_get_error(), NULL));
	ASN1_INTEGER_free(serial);
	BN_free(bn);
	X509_free(cert);
	EVP_PKEY_free(pkey);
	return ok;
}

int net_ssl_certificate_create(const char* cert_file, const char* key_file, const char* cn)
{
	return create_certificate(generate_ec_key(), EVP_sha384(), cert_file, key_file, cn);
}

int net_ssl_certificate_create_ml_dsa(const char* cert_file, const char* key_file, const char* cn)
{
#if TLS_HAS_ML_DSA
	return create_certificate(EVP_PKEY_Q_keygen(NULL, NULL, "ML-DSA-87"), NULL, cert_file, key_file, cn);
#else
	(void) cert_file; (void) key_file; (void) cn;
	LOG_ERROR("%s has no ML-DSA: OpenSSL 3.5 or later is needed.", net_ssl_get_provider());
	return 0;
#endif
}

int net_ssl_context_set_classical_signatures(struct ssl_context_handle* ctx_)
{
#if TLS_HAS_ML_DSA
	struct net_context_openssl* ctx = (struct net_context_openssl*) ctx_;
	return SSL_CTX_set1_sigalgs_list(ctx->ssl,
		"ECDSA+SHA256:ECDSA+SHA384:ECDSA+SHA512:ed25519:ed448:"
		"RSA-PSS+SHA256:RSA-PSS+SHA384:RSA-PSS+SHA512:"
		"rsa_pss_pss_sha256:rsa_pss_pss_sha384:rsa_pss_pss_sha512:"
		"RSA+SHA256:RSA+SHA384:RSA+SHA512") == 1;
#else
	(void) ctx_;
	return 1;
#endif
}

int ssl_check_private_key(struct ssl_context_handle* ctx_)
{
	struct net_context_openssl* ctx = (struct net_context_openssl*) ctx_;
	if (SSL_CTX_check_private_key(ctx->ssl) != 1)
	{
		LOG_FATAL("SSL_CTX_check_private_key: Private key does not match the certificate public key: %s", ERR_error_string(ERR_get_error(), NULL));
		return 0;
	}
	return 1;
}

/**
 * The shared half of the keyprint accessors: hash @p cert and format the KEYP.
 * Used for both the certificate installed in one of our own contexts and the
 * one a peer presented, which must be fingerprinted identically or the two
 * could never be compared.
 */
static int keyprint_from_x509(X509* cert, const char* who, char* out, size_t out_size)
{
	unsigned char* der = NULL;
	int der_len;
	unsigned char digest[SHA256_DIGEST_LENGTH];
	char b32[(SHA256_DIGEST_LENGTH * 8 + 4) / 5 + 1]; /* 52 base32 chars + NUL */
	int n;

	/* ADC KEYP hashes the DER (ASN.1) encoding of the certificate with SHA256. */
	der_len = i2d_X509(cert, &der);
	if (der_len <= 0 || !der)
	{
		LOG_ERROR("%s: i2d_X509 failed: %s", who, ERR_error_string(ERR_get_error(), NULL));
		return 0;
	}

	SHA256(der, (size_t) der_len, digest);
	OPENSSL_free(der);

	base32_encode(digest, sizeof(digest), b32);

	/* KEYP form: "<hash-name>/<base32>", e.g. "SHA256/G3PJC4F4MQ5KOX...". */
	n = snprintf(out, out_size, "SHA256/%s", b32);
	if (n < 0 || (size_t) n >= out_size)
		return 0;
	return 1;
}

int net_ssl_get_keyprint(struct ssl_context_handle* ctx_, char* out, size_t out_size)
{
	struct net_context_openssl* ctx = (struct net_context_openssl*) ctx_;
	X509* cert;

	if (!ctx || !ctx->ssl || !out || out_size == 0)
		return 0;

	/* The leaf (server) certificate previously installed with
	 * SSL_CTX_use_certificate_chain_file(); SSL_CTX_get0_certificate() returns
	 * an internal pointer we must not free. */
	cert = SSL_CTX_get0_certificate(ctx->ssl);
	if (!cert)
	{
		LOG_ERROR("net_ssl_get_keyprint: no certificate loaded in context.");
		return 0;
	}

	return keyprint_from_x509(cert, "net_ssl_get_keyprint", out, out_size);
}

int net_ssl_get_peer_keyprint(struct net_connection* con, char* out, size_t out_size)
{
	struct net_ssl_openssl* handle;
	X509* cert;
	int ret;

	if (!con || !out || out_size == 0)
		return 0;

	/* Not a TLS connection, or the handshake never got far enough to have a
	   handle: there is no peer certificate to speak of. */
	handle = (struct net_ssl_openssl*) con->ssl;
	if (!handle || !handle->ssl)
		return 0;

	/*
	 * OpenSSL 3.0 renamed this to SSL_get1_peer_certificate() and leaves the
	 * old name only as a deprecated macro; LibreSSL >= 3.4 always has the old
	 * name, and only grew the new one later. Either way the reference returned
	 * is ours to free.
	 */
#if defined(LIBRESSL_VERSION_NUMBER)
	cert = SSL_get_peer_certificate(handle->ssl);
#else
	cert = SSL_get1_peer_certificate(handle->ssl);
#endif
	if (!cert)
		return 0;

	ret = keyprint_from_x509(cert, "net_ssl_get_peer_keyprint", out, out_size);
	X509_free(cert);
	return ret;
}

/**
 * The link-key half: hash the certificate's public key (its DER
 * SubjectPublicKeyInfo) rather than the whole certificate, so a certificate
 * renewed on the same key keeps the same value. Same "SHA256/<base32>" form.
 */
static int link_key_from_x509(X509* cert, const char* who, char* out, size_t out_size)
{
	unsigned char* der = NULL;
	int der_len;
	unsigned char digest[SHA256_DIGEST_LENGTH];
	char b32[(SHA256_DIGEST_LENGTH * 8 + 4) / 5 + 1];
	int n;

	der_len = i2d_X509_PUBKEY(X509_get_X509_PUBKEY(cert), &der);
	if (der_len <= 0 || !der)
	{
		LOG_ERROR("%s: i2d_X509_PUBKEY failed: %s", who, ERR_error_string(ERR_get_error(), NULL));
		return 0;
	}

	SHA256(der, (size_t) der_len, digest);
	OPENSSL_free(der);
	base32_encode(digest, sizeof(digest), b32);

	n = snprintf(out, out_size, "SHA256/%s", b32);
	if (n < 0 || (size_t) n >= out_size)
		return 0;
	return 1;
}

int net_ssl_get_link_key(struct ssl_context_handle* ctx_, char* out, size_t out_size)
{
	struct net_context_openssl* ctx = (struct net_context_openssl*) ctx_;
	X509* cert;

	if (!ctx || !ctx->ssl || !out || out_size == 0)
		return 0;
	cert = SSL_CTX_get0_certificate(ctx->ssl);
	if (!cert)
		return 0;
	return link_key_from_x509(cert, "net_ssl_get_link_key", out, out_size);
}

int net_ssl_get_peer_link_key(struct net_connection* con, char* out, size_t out_size)
{
	struct net_ssl_openssl* handle;
	X509* cert;
	int ret;

	if (!con || !out || out_size == 0)
		return 0;
	handle = (struct net_ssl_openssl*) con->ssl;
	if (!handle || !handle->ssl)
		return 0;
#if defined(LIBRESSL_VERSION_NUMBER)
	cert = SSL_get_peer_certificate(handle->ssl);
#else
	cert = SSL_get1_peer_certificate(handle->ssl);
#endif
	if (!cert)
		return 0;
	ret = link_key_from_x509(cert, "net_ssl_get_peer_link_key", out, out_size);
	X509_free(cert);
	return ret;
}

int net_ssl_export_keying_material(struct net_connection* con, const char* label, unsigned char* out, size_t out_len)
{
	struct net_ssl_openssl* handle;

	if (!con || !label || !out || out_len == 0)
		return 0;
	handle = (struct net_ssl_openssl*) con->ssl;
	if (!handle || !handle->ssl)
		return 0;
	if (SSL_export_keying_material(handle->ssl, out, out_len, label, strlen(label), NULL, 0, 0) != 1)
	{
		LOG_ERROR("SSL_export_keying_material failed: %s", ERR_error_string(ERR_get_error(), NULL));
		return 0;
	}
	return 1;
}

/* Take whatever certificate the peer offers: who it is gets decided by the
   caller, against the keys it has pinned, not by a chain to some CA. */
static int verify_accept_any(int preverify_ok, X509_STORE_CTX* store)
{
	(void) preverify_ok;
	(void) store;
	return 1;
}

int net_ssl_context_request_peer_cert(struct ssl_context_handle* ctx_)
{
	struct net_context_openssl* ctx = (struct net_context_openssl*) ctx_;
	static const unsigned char sid_ctx[] = "uhub";

	if (!ctx || !ctx->ssl)
		return 0;
	/* SSL_VERIFY_PEER without FAIL_IF_NO_PEER_CERT: a server asks every
	   client for a certificate and takes a handshake without one. A
	   session-id context is required once peers are verified, or a resumed
	   session fails. */
	SSL_CTX_set_verify(ctx->ssl, SSL_VERIFY_PEER, verify_accept_any);
	return SSL_CTX_set_session_id_context(ctx->ssl, sid_ctx, sizeof(sid_ctx) - 1) == 1;
}

/** ASCII fold to upper case without branching on the character value. */
static unsigned char keyprint_upper(unsigned char c)
{
	unsigned int d = (unsigned int) ((c - 'a') & 0xff);
	unsigned int is_lower = ((d - 26u) >> 8) & 1u;  /* 1 exactly when c is 'a'..'z' */
	return (unsigned char) (c - (is_lower * 32u));
}

int net_ssl_keyprint_equal(const char* a, const char* b)
{
	size_t len;
	size_t i;
	unsigned char diff = 0;

	if (!a || !b)
		return 0;

	len = strlen(a);
	if (len == 0 || len != strlen(b))
		return 0;

	/* Base32 is case-insensitive and so is the hash name, so both sides are
	   folded; the loop runs to the end regardless of where the first
	   difference is, so nothing is learned from how long the answer took. */
	for (i = 0; i < len; i++)
		diff |= (unsigned char) (keyprint_upper((unsigned char) a[i]) ^ keyprint_upper((unsigned char) b[i]));

	return diff == 0;
}

/*
 * Say what OpenSSL actually objected to.
 *
 * Without this a refused handshake is invisible: handle_openssl_error() below
 * returns -2, the caller closes the socket, and the log says only that a
 * connection went away. The reason matters most against clients too old to
 * negotiate what a current OpenSSL offers by default -- "no shared cipher",
 * "unsupported protocol", "version too low" are all one line here and
 * guesswork without it.
 *
 * INFO, not WARN: a hub on a public port fails handshakes all day (scanners,
 * probes, wrong-port browsers) and none of it is the operator's problem. The
 * daemons that need it -- uhub-seeder and uhub-fuse -- print INFO by default,
 * the hub shows it with -v.
 */
static void log_openssl_error(struct net_connection* con, const char* call, int ret, int err)
{
	unsigned long e;
	char buf[256];
	int fd = net_con_get_sd(con);
	int any = 0;

	while ((e = ERR_get_error()) != 0)
	{
		ERR_error_string_n(e, buf, sizeof(buf));
		LOG_INFO("TLS[fd=%d] %s: %s", fd, call, buf);
		any = 1;
	}

	if (any)
		return;

	/*
	 * SSL_ERROR_SYSCALL with an empty queue is the common shape of "the peer
	 * hung up in the middle of the handshake", which an old client does when it
	 * dislikes what it was offered and has nothing polite to say about it.
	 */
	if (err == SSL_ERROR_SYSCALL)
	{
		if (ret == 0)
			LOG_INFO("TLS[fd=%d] %s: the peer closed the connection", fd, call);
		else
			LOG_INFO("TLS[fd=%d] %s: %s", fd, call, strerror(errno));
		return;
	}

	LOG_INFO("TLS[fd=%d] %s: SSL_get_error() = %d, nothing in the error queue", fd, call, err);
}

/*
 * The other half of the same question: what a handshake that *did* complete
 * settled on. "TLSv1.0 / DES-CBC3-SHA" in the log answers a whole class of
 * complaint about old clients before anyone has to reproduce anything.
 */
static void log_openssl_established(struct net_connection* con, const char* how)
{
	LOG_INFO("TLS[fd=%d] %s: %s, cipher %s, group %s", net_con_get_sd(con), how,
		net_ssl_get_tls_version(con), net_ssl_get_tls_cipher(con), net_ssl_get_tls_group(con));
}

/** Which call is being reported, for the log line above. */
static const char* ssl_state_call(struct net_ssl_openssl* handle)
{
	switch (handle->state)
	{
		case tls_st_accepting:  return "SSL_accept()";
		case tls_st_connecting: return "SSL_connect()";
		default:                return "SSL_read()/SSL_write()";
	}
}

static int handle_openssl_error(struct net_connection* con, int ret, int read)
{
	struct net_ssl_openssl* handle = get_handle(con);
	int err = SSL_get_error(handle->ssl, ret);
	switch (err)
	{
		case SSL_ERROR_ZERO_RETURN:
			// Not really an error, but SSL was shut down.
			return -1;

		case SSL_ERROR_WANT_READ:
			if (read)
				handle->ssl_read_events = NET_EVENT_READ;
			else
				handle->ssl_write_events = NET_EVENT_READ;
			return 0;

		case SSL_ERROR_WANT_WRITE:
			if (read)
				handle->ssl_read_events = NET_EVENT_WRITE;
			else
				handle->ssl_write_events = NET_EVENT_WRITE;
			return 0;

		case SSL_ERROR_SSL:
		case SSL_ERROR_SYSCALL:
			log_openssl_error(con, ssl_state_call(handle), ret, err);
			net_ssl_set_state(handle, tls_st_error);
			net_stats_tls_add_error();
			return -2;
	}

	log_openssl_error(con, ssl_state_call(handle), ret, err);
	net_stats_tls_add_error();
	return -2;
}

/*
 * Finish one step of a handshake. Until it is complete only the event OpenSSL is
 * waiting for is watched: a socket is nearly always writable, so watching for
 * that without need spins the event loop for as long as the peer stays silent.
 */
static ssize_t handshake_step_done(struct net_connection* con, ssize_t ret)
{
	struct net_ssl_openssl* handle = get_handle(con);

	if (ret > 0)
	{
		net_ssl_set_state(handle, tls_st_connected);
		handle->ssl_read_events = 0;
		net_ssl_update(con, NET_EVENT_READ);
		return ret;
	}

	ret = handle_openssl_error(con, ret, 1);
	if (ret == 0)
		net_backend_update(con, handle->ssl_read_events);
	return ret;
}

ssize_t net_con_ssl_accept(struct net_connection* con)
{
	struct net_ssl_openssl* handle = get_handle(con);
	ssize_t ret;
	net_ssl_set_state(handle, tls_st_accepting);

	/* Clear the thread error queue first so SSL_get_error() (via
	 * handle_openssl_error) reflects only this call and does not misread a
	 * stale error left by an earlier operation. */
	ERR_clear_error();
	ret = SSL_accept(handle->ssl);
	LOG_PROTO("SSL_accept() ret=%d", ret);
	ret = handshake_step_done(con, ret);
	if (ret > 0)
	{
		net_stats_tls_add_accept();
		if (group_is_post_quantum(net_ssl_get_tls_group(con)))
			net_stats_tls_add_accept_pq();
		log_openssl_established(con, "accepted");
	}
	return ret;
}

ssize_t net_con_ssl_connect(struct net_connection* con)
{
	struct net_ssl_openssl* handle = get_handle(con);
	ssize_t ret;
	net_ssl_set_state(handle, tls_st_connecting);

	/* Clear the thread error queue first (see net_con_ssl_accept). */
	ERR_clear_error();
	ret = SSL_connect(handle->ssl);
	LOG_PROTO("SSL_connect() ret=%d", ret);

	ret = handshake_step_done(con, ret);
	if (ret > 0)
	{
		net_stats_tls_add_connect();
		log_openssl_established(con, "dialled");
	}
	else if (ret < 0)
	{
		LOG_ERROR("net_con_ssl_connect: ret=%d", (int) ret);
	}
	return ret;
}

ssize_t net_con_ssl_handshake(struct net_connection* con, enum net_con_ssl_mode ssl_mode, struct ssl_context_handle* ssl_ctx)
{
	uhub_assert(con);
	uhub_assert(ssl_ctx);

	struct net_context_openssl* ctx = (struct net_context_openssl*) ssl_ctx;
	struct net_ssl_openssl* handle = (struct net_ssl_openssl*) hub_malloc_zero(sizeof(struct net_ssl_openssl));

	if (!handle)
	{
		LOG_ERROR("Unable to allocate memory for SSL handle");
		return -1;
	}

	handle->ssl = SSL_new(ctx->ssl);
	if (!handle->ssl)
	{
		LOG_ERROR("Unable to create new SSL stream");
		hub_free(handle);
		return -1;
	}

	SSL_set_fd(handle->ssl, con->sd);
	handle->bio = SSL_get_rbio(handle->ssl);
	con->ssl = (struct ssl_handle*) handle;

	if (ssl_mode == net_con_ssl_mode_server)
	{
		return net_con_ssl_accept(con);
	}
	else
	{
		/* Send SNI when the context requires a named identity of the peer: a
		   virtual-hosted server would otherwise answer with its default
		   certificate, which then fails that very check. RFC 6066 forbids a
		   literal address in SNI, so an IP identity sends none. */
		if (ctx->client_verify_host
			&& !ip_is_valid_ipv4(ctx->client_verify_host)
			&& !ip_is_valid_ipv6(ctx->client_verify_host))
		{
			SSL_set_tlsext_host_name(handle->ssl, ctx->client_verify_host);
		}
		return net_con_ssl_connect(con);
	}
}

ssize_t net_ssl_send(struct net_connection* con, const void* buf, size_t len)
{
	struct net_ssl_openssl* handle = get_handle(con);

	LOG_TRACE("net_ssl_send(), state=%d", (int) handle->state);

	if (handle->state == tls_st_error)
		return -2;

	uhub_assert(handle->state == tls_st_connected);
	

	ERR_clear_error();
	ssize_t ret = SSL_write(handle->ssl, buf, len);
	add_io_stats(handle);
	LOG_PROTO("SSL_write(con=%p, buf=%p, len=" PRINTF_SIZE_T ") => %d", con, buf, len, ret);
	if (ret > 0)
		handle->ssl_write_events = 0;
	else
		ret = handle_openssl_error(con, ret, 0);

	net_ssl_update(con, handle->events);  // Update backend only
	return ret;
}

ssize_t net_ssl_recv(struct net_connection* con, void* buf, size_t len)
{
	struct net_ssl_openssl* handle = get_handle(con);
	ssize_t ret;

	if (handle->state == tls_st_error)
		return -2;

	if (handle->state == tls_st_accepting || handle->state == tls_st_connecting)
		return -1;

	uhub_assert(handle->state == tls_st_connected);

	ERR_clear_error();

	ret = SSL_read(handle->ssl, buf, len);
	add_io_stats(handle);
	LOG_PROTO("SSL_read(con=%p, buf=%p, len=" PRINTF_SIZE_T ") => %d", con, buf, len, ret);
	if (ret > 0)
		handle->ssl_read_events = 0;
	else
		ret = handle_openssl_error(con, ret, 1);

	net_ssl_update(con, handle->events);  // Update backend only
	return ret;
}

ssize_t net_ssl_peek(struct net_connection* con, void* buf, size_t len)
{
	struct net_ssl_openssl* handle = get_handle(con);
	ssize_t ret;

	if (handle->state == tls_st_error)
		return -2;

	if (handle->state == tls_st_accepting || handle->state == tls_st_connecting)
		return -1;

	uhub_assert(handle->state == tls_st_connected);

	ERR_clear_error();

	/* Like net_ssl_recv(), but SSL_peek() leaves the decrypted bytes in the SSL
	   buffer so a later SSL_read() (by the user or metrics handler this probe
	   hands off to) still sees them. */
	ret = SSL_peek(handle->ssl, buf, len);
	add_io_stats(handle);
	LOG_PROTO("SSL_peek(con=%p, buf=%p, len=" PRINTF_SIZE_T ") => %d", con, buf, len, ret);
	if (ret > 0)
		handle->ssl_read_events = 0;
	else
		ret = handle_openssl_error(con, ret, 1);

	net_ssl_update(con, handle->events);  // Update backend only
	return ret;
}

void net_ssl_update(struct net_connection* con, int events)
{
	struct net_ssl_openssl* handle = get_handle(con);
	handle->events = events;

	/* The handshake decides what it waits for; see handshake_step_done(). */
	if (handle->state == tls_st_accepting || handle->state == tls_st_connecting)
		return;

	net_backend_update(con, handle->events | handle->ssl_read_events | handle->ssl_write_events);
}

void net_ssl_shutdown(struct net_connection* con)
{
	struct net_ssl_openssl* handle = get_handle(con);
	if (handle)
	{
		SSL_shutdown(handle->ssl);
		SSL_clear(handle->ssl);
	}
}

void net_ssl_destroy(struct net_connection* con)
{
	struct net_ssl_openssl* handle = get_handle(con);
	LOG_TRACE("net_ssl_destroy: %p", con);
	SSL_free(handle->ssl);
	hub_free(handle);
}

void net_ssl_callback(struct net_connection* con, int events)
{
	struct net_ssl_openssl* handle = get_handle(con);
	int ret;

	switch (handle->state)
	{
		case tls_st_none:
			con->callback(con, events, con->ptr);
			break;

		case tls_st_error:
			con->callback(con, NET_EVENT_ERROR, con->ptr);
			break;

		case tls_st_accepting:
			ret = net_con_ssl_accept(con);
			if (ret == 0)
				break; /* handshake still in progress */
			/* Success delivers READ so the connection processes any buffered
			   bytes; a hard error or peer close must deliver ERROR, not READ,
			   mirroring the tls_st_connecting branch below. */
			con->callback(con, (ret > 0) ? NET_EVENT_READ : NET_EVENT_ERROR, con->ptr);
			break;

		case tls_st_connecting:
			ret = net_con_ssl_connect(con);
			if (ret == 0)
				return;

			if (ret > 0)
			{
				LOG_DEBUG("%p SSL connected!", con);
				con->callback(con, NET_EVENT_READ, con->ptr);
			}
			else
			{
				LOG_DEBUG("%p SSL handshake failed!", con);
				con->callback(con, NET_EVENT_ERROR, con->ptr);
			}
			break;

		case tls_st_connected:
			if (handle->ssl_read_events & events)
				events |= NET_EVENT_READ;
			if (handle->ssl_write_events & events)
				events |= NET_EVENT_WRITE;
			con->callback(con, events, con->ptr);
			break;

		case tls_st_disconnecting:
			return;
	}
}

const char* net_ssl_get_tls_version(struct net_connection* con)
{
	struct net_ssl_openssl* handle = get_handle(con);
	return SSL_get_version(handle->ssl);
}

const char* net_ssl_get_tls_cipher(struct net_connection* con)
{
	struct net_ssl_openssl* handle = get_handle(con);
	const SSL_CIPHER *cipher = SSL_get_current_cipher(handle->ssl);
	return SSL_CIPHER_get_name(cipher);
}

const char* net_ssl_get_tls_group(struct net_connection* con)
{
	struct net_ssl_openssl* handle = get_handle(con);
	const char* name = NULL;

	/* LibreSSL has no way to ask. */
#if defined(LIBRESSL_VERSION_NUMBER)
	(void) handle;
#else
	int id = SSL_get_negotiated_group(handle->ssl);
	if (id != NID_undef)
		name = SSL_group_to_name(handle->ssl, id);
#endif
	return name ? name : "unknown";
}

