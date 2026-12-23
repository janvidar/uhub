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

#ifndef HAVE_UHUB_ADC_CLIENT_H
#define HAVE_UHUB_ADC_CLIENT_H

#include "util/log.h"
#include "util/memory.h"
#include "util/misc.h"
#include "util/tiger.h"
#include "adc/message.h"
#include "adc/sid.h"
#include "network/connection.h"
#include "network/network.h"
#include "network/notify.h"
#include "core/ioqueue.h"
#include "core/user.h"

#define ADC_BUFSIZE 16384

/**
 * Room for an ADC keyprint: "SHA256/" plus the 52 base32 characters of a
 * SHA-256 digest, plus the terminator.
 */
#define ADC_KEYPRINT_MAX 64

/** Room for an SU feature list, including the terminating NUL. */
#define ADC_SUPPORT_MAX 64

struct ADC_client;

/**
 * Security contract of this transport
 * ===================================
 *
 * An "adcs://" URL gets a TLS connection, but TLS on its own only says the
 * connection is private -- not who is on the other end of it. This client trusts
 * the hub with a great deal: the CT bits that decide whether a peer may command
 * it, the addresses it is told to dial, and (when a password is configured) a
 * challenge it answers with tiger(password + challenge). An attacker who can
 * intercept the connection and is not authenticated away gets all of that.
 *
 * The hub is therefore authenticated by *keyprint pinning*, not by the public
 * CA system: an ADC hub's certificate is normally self-signed, and the hub
 * publishes the fingerprint of it in its own URL:
 *
 *     adcs://hub.example.org:1511/?kp=SHA256/<52 base32 characters>
 *
 * When the URL passed to ADC_client_connect() carries such a "kp=", the peer
 * certificate is fingerprinted once the handshake completes and compared
 * against it; a mismatch (or a hub that presents no certificate at all) aborts
 * the connection before a single byte of ADC is exchanged, and is reported as
 * ADC_CLIENT_SSL_KEYPRINT_ERROR. A keyprint naming a hash algorithm this build
 * does not implement, or one that is not a well-formed keyprint, is refused by
 * ADC_client_connect() rather than ignored.
 *
 * When the URL carries no "kp=", the connection is encrypted but
 * **unauthenticated** -- exactly as interceptable as it has always been. This
 * is permitted (it is the only thing that works against a hub whose keyprint
 * the operator does not know, and uhub-admin and adcrush rely on it) but it is
 * not silent: a warning naming the hub is logged on the first connect. Any
 * deployment that cares about the integrity of the hub link should pin a
 * keyprint. A plain "adc://" URL is unencrypted and unauthenticated and warns
 * for neither.
 */

/**
 * Events delivered to the adc_client_cb callback.
 *
 * Each event names the member of struct ADC_client_callback_data that is
 * valid for it; every other member of the union is undefined. Events
 * documented as "no data" are invoked with a NULL data pointer, and a few
 * events may pass NULL even though they normally carry data (noted below),
 * so a callback must always check the pointer before dereferencing it.
 *
 * All payloads -- including the strings inside them -- are owned by the
 * client and are only valid for the duration of the callback. A consumer
 * that needs to keep anything must copy it.
 */
enum ADC_client_callback_type
{
	ADC_CLIENT_NAME_LOOKUP      = 1000, /* no data (not currently emitted) */
	ADC_CLIENT_CONNECTING       = 1001, /* no data */
	ADC_CLIENT_CONNECTED        = 1002, /* no data */
	ADC_CLIENT_DISCONNECTED     = 1003, /* no data */
	ADC_CLIENT_SSL_HANDSHAKE    = 1101, /* no data */
	ADC_CLIENT_SSL_OK           = 1102, /* data->tls_info */
	ADC_CLIENT_SSL_KEYPRINT_ERROR
	                            = 1103, /* data->keyprint; the hub did not present
	                                       the pinned certificate, so the
	                                       connection was dropped without logging
	                                       in. Always followed by
	                                       ADC_CLIENT_DISCONNECTED. This is a
	                                       configuration error or an interception
	                                       attempt, never a transient fault: a
	                                       consumer that reconnects on
	                                       DISCONNECTED must stop when it sees
	                                       this. */

	ADC_CLIENT_LOGGING_IN       = 2001, /* no data */
	ADC_CLIENT_PASSWORD_REQ     = 2002, /* no data */
	ADC_CLIENT_LOGGED_IN        = 2003, /* no data */
	ADC_CLIENT_LOGIN_ERROR      = 2004, /* data->status, but NULL when the
	                                       failure is local (no password
	                                       configured for a hub asking for
	                                       one) rather than a hub status. */

	ADC_CLIENT_PROTOCOL_STATUS  = 3001, /* data->status */
	ADC_CLIENT_MESSAGE          = 3002, /* data->chat */
	ADC_CLIENT_CONNECT_REQ      = 3003, /* data->message (CTM) */
	ADC_CLIENT_REVCONNECT_REQ   = 3004, /* data->message (RCM) */
	ADC_CLIENT_SEARCH_REQ       = 3005, /* data->message (SCH) */
	ADC_CLIENT_SEARCH_REP       = 3006, /* data->message (RES) */

	ADC_CLIENT_USER_JOIN        = 4001, /* data->user */
	ADC_CLIENT_USER_QUIT        = 4002, /* data->quit */
	ADC_CLIENT_USER_UPDATE      = 4003, /* data->user: the whole user, with the
	                                       partial INF merged in */

	ADC_CLIENT_HUB_INFO         = 5001, /* data->hubinfo */

	/* BBS0 bulletin boards. Both carry data->message: this library models the
	   board grammar no more than it models the search grammar. */
	ADC_CLIENT_BBS_BOARD        = 5101, /* data->message (IBBD) */
	ADC_CLIENT_BBS_ENTRY        = 5102, /* data->message (IBBL) */

	/* Every line received from the hub, raw, before it is dispatched. Set only
	   by tests that need to observe commands this client does not model -- the
	   BBS0 descriptors and index entries, for instance. */
	ADC_CLIENT_RAW_LINE         = 6001,
};

struct ADC_hub_info
{
	char* name;
	char* description;
	char* version;
};

enum ADC_chat_message_flags
{
	chat_flags_none = 0,
	chat_flags_action = 1,
	chat_flags_private = 2
};

struct ADC_chat_message
{
	sid_t from_sid;
	sid_t to_sid;
	char* message;
	int flags;
};

#define MAX_DESC_LEN 128
struct ADC_user
{
	sid_t sid;
	char cid[MAX_CID_LEN+1];
	char name[MAX_NICK_LEN+1];
	char description[MAX_DESC_LEN+1];
	/**
	 * The address to reach this peer at, as the hub published it: its I4, or
	 * its I6 when the hub published no I4. Empty when it published neither.
	 *
	 * IPv4 is preferred because a peer reachable over both is reachable over
	 * IPv4, and not every client is. The fallback is what makes an IPv6-only
	 * peer connectable at all -- reading I4 alone left one with no address,
	 * and every connect request from it silently unanswered.
	 */
	char address[INET6_ADDRSTRLEN+1];

	/**
	 * The I4 and I6 the hub published, each "" when absent, and the UDP ports
	 * the user advertised for them (U4, U6), each 0 when absent or not a valid
	 * port. A UDP port is what makes a user active for searches: a search
	 * result is sent to it directly rather than routed through the hub.
	 */
	char address4[INET6_ADDRSTRLEN+1];
	char address6[INET6_ADDRSTRLEN+1];
	uint16_t udp_port4;
	uint16_t udp_port6;

	char version[MAX_UA_LEN+1];

	/**
	 * The CT (client type) bits from the user's INF: 1 bot, 2 registered,
	 * 4 operator, 8 super, 16 admin, 32 the hub itself. It is a mask, so an
	 * operator that is also a bot has both bits set -- test with '&'. Zero
	 * when the user advertised no CT at all, which is the ordinary case for
	 * an unregistered user.
	 */
	int client_type;

	/**
	 * The SU (support) feature list from the user's INF, verbatim: a comma
	 * separated list of four character tokens such as "TCP4,UDP4,ADCS". Empty
	 * when the user advertised none.
	 *
	 * This is what says whether a peer can be connected to at all (TCP4/TCP6)
	 * and whether it understands encrypted client-to-client transfers (ADCS,
	 * or ADC0 in the spelling that predates ADCS 1.0).
	 */
	char support[ADC_SUPPORT_MAX];
};

/**
 * Parse the value of an ADC CT argument into client-type bits.
 *
 * @param ct the argument value, or NULL.
 * @return the bits, or 0 when @p ct is NULL, empty or not a number.
 */
int ADC_client_parse_client_type(const char* ct);

/**
 * Parse the value of an ADC U4 or U6 argument: a decimal UDP port.
 *
 * @param port the argument value, or NULL.
 * @return the port, or 0 when @p port is NULL, empty, not a number or outside
 *         1..65535.
 */
uint16_t ADC_client_parse_udp_port(const char* port);

/**
 * Merge an INF into a user: every field the INF carries replaces the one in
 * @p user, a field it carries empty is cleared, and a field it leaves out is
 * kept. This is ADC's rule for every INF after a user's first, which is what
 * makes a user switching to passive (an empty U4) or changing nick visible.
 * The derived address is worked out again afterwards.
 */
void ADC_client_user_apply_inf(struct ADC_user* user, struct adc_message* msg);

struct ADC_client_quit_reason
{
	sid_t sid;
	sid_t initator; // 0 = default/hub.
	char message[128]; // optional
	int flags;
};

struct ADC_client_tls_info
{
	const char* cipher;
	const char* version;
};

/** Why a pinned hub failed verification. Both strings are NUL-terminated and
    may be "" -- notably `presented` is empty when the hub sent no certificate. */
struct ADC_client_keyprint_error
{
	const char* expected;   /* the "kp=" from the hub URL */
	const char* presented;  /* what the hub actually presented, or "" */
};

struct ADC_client_status
{
	int code;       /* full 3-digit ADC status code */
	int severity;   /* 0 = success, 1 = recoverable, 2 = fatal */
	char* message;

	/*
	 * Set when the status came from another user rather than from the hub
	 * (DSTA/ESTA), which is how a peer refuses a connect request: 0 for a hub
	 * status. A refusal names what it refused, so the two fields it carries are
	 * broken out here -- without them a failed transfer looks, from this end,
	 * exactly like a CTM that was never answered at all.
	 */
	sid_t from;
	char* protocol; /* the "PR" flag: the protocol of the refused CTM/RCM */
	char* token;    /* the "TO" flag: the token it named */
};

/**
 * Payload for one callback invocation. Which member is valid is determined
 * entirely by the enum ADC_client_callback_type the callback was invoked
 * with -- see the per-event comments on that enum.
 */
struct ADC_client_callback_data
{
	union {
		struct ADC_hub_info* hubinfo;         /* ADC_CLIENT_HUB_INFO */
		struct ADC_chat_message* chat;        /* ADC_CLIENT_MESSAGE */
		struct ADC_user* user;                /* ADC_CLIENT_USER_JOIN */
		struct ADC_client_quit_reason* quit;  /* ADC_CLIENT_USER_QUIT */
		struct ADC_client_tls_info* tls_info; /* ADC_CLIENT_SSL_OK */
		struct ADC_client_keyprint_error* keyprint; /* ADC_CLIENT_SSL_KEYPRINT_ERROR */
		struct ADC_client_status* status;     /* ADC_CLIENT_PROTOCOL_STATUS, ADC_CLIENT_LOGIN_ERROR */
		const char* line;                     /* ADC_CLIENT_RAW_LINE */

		/* The raw parsed command, for the events that have no richer payload:
		   ADC_CLIENT_SEARCH_REQ, ADC_CLIENT_SEARCH_REP, ADC_CLIENT_CONNECT_REQ,
		   ADC_CLIENT_REVCONNECT_REQ, ADC_CLIENT_BBS_BOARD and
		   ADC_CLIENT_BBS_ENTRY. The search/CTM/RCM and board grammars belong to
		   the consumer, not to this transport, so the arguments are left
		   unparsed here.

		   The message is owned by the client and is freed as soon as the
		   callback returns: it is valid for the duration of the call only.
		   Do not retain the pointer, free it, or take a reference to it --
		   copy out whatever is needed instead. */
		struct adc_message* message;
	};
};

sid_t ADC_client_get_sid(const struct ADC_client* client);
const char* ADC_client_get_cid(const struct ADC_client* client);
const char* ADC_client_get_nick(const struct ADC_client* client);
const char* ADC_client_get_description(const struct ADC_client* client);
void* ADC_client_get_ptr(const struct ADC_client* client);

/**
 * The keyprint pinned by the URL this client was last pointed at, or "" when
 * none was given (in which case the hub is not authenticated -- see the
 * security contract above).
 */
const char* ADC_client_get_keyprint(const struct ADC_client* client);

/**
 * Extract the "kp=" keyprint from an ADC hub URL.
 *
 * The keyprint lives in the query string of the URL --
 * "adcs://host:1511/?kp=SHA256/<52 base32 chars>" -- and is what pins the hub's
 * certificate. Only the SHA256 form is implemented; any other hash name is a
 * failure rather than something to skip past, since silently ignoring a
 * keyprint the operator asked for would leave the connection unauthenticated
 * while looking configured.
 *
 * Pure: it parses a string and touches nothing else.
 *
 * @param address the URL.
 * @param out receives the keyprint verbatim (e.g. "SHA256/ABC..."), or "" when
 *            there is none. Set to "" on every outcome but success.
 * @param out_size size of @p out; ADC_KEYPRINT_MAX is always enough.
 *
 * @return 1 a keyprint was found and is usable, 0 the URL pins no keyprint,
 *         -1 the URL carries a keyprint that is malformed, of an unknown hash
 *         algorithm, or of the wrong length.
 */
int ADC_client_parse_keyprint(const char* address, char* out, size_t out_size);

typedef int (*adc_client_cb)(struct ADC_client*, enum ADC_client_callback_type, struct ADC_client_callback_data* data);

struct ADC_client* ADC_client_create(const char* nickname, const char* description, void* ptr);
void ADC_client_set_callback(struct ADC_client* client, adc_client_cb);
void ADC_client_set_password(struct ADC_client* client, const char* password);
void ADC_client_set_pid(struct ADC_client* client, const char* pid);

/**
 * Set the comma-separated SU feature list this client advertises in its INF,
 * for example "TCP4,ADCS". Pass NULL or "" to advertise none, which is the
 * default and the right answer for a client that does not listen.
 *
 * SU is a claim other clients act on: TCP4/TCP6 says connections are accepted,
 * so a client that omits it is treated as passive and never dialled, and ADCS
 * says those connections are encrypted. ADC0 is the older spelling of ADCS and
 * is understood from peers, but not what this end sends. Claim only what is
 * true -- advertising
 * TCP4 without a reachable listener makes every transfer to this client fail
 * to connect rather than fall back.
 *
 * Takes effect on the next INF, so it must be set before ADC_client_connect().
 *
 * @return 1 if stored, 0 if @p su is longer than ADC_SUPPORT_MAX - 1 (refused
 *         rather than truncated, since a truncated token is a different claim).
 */
int ADC_client_set_support(struct ADC_client* client, const char* su);

/** The SU currently advertised, or "" if none. Never NULL. */
const char* ADC_client_get_support(const struct ADC_client* client);

/**
 * Did the hub announce @p feature (a bare FOURCC, e.g. "BBS0") in its ISUP?
 *
 * The hub's announcement is what authorises a client to use an extension, and
 * it is per connection: the list is cleared when a connection attempt starts
 * and rebuilt from every ISUP received, so a hub that withdraws a feature with
 * "RMBBS0" mid-session is honoured, and nothing survives a reconnect.
 *
 * Matching is case insensitive and on whole tokens, so "BBS" never matches
 * "BBS0".
 *
 * @return 1 if the hub announced it and has not withdrawn it.
 */
int ADC_client_hub_supports(const struct ADC_client* client, const char* feature);

/**
 * The hub's announced features as a comma separated list of bare FOURCCs
 * ("BASE,TIGR,BBS0"), or "" before an ISUP has arrived. Never NULL. For
 * logging; use ADC_client_hub_supports() to test for one.
 */
const char* ADC_client_hub_support_list(const struct ADC_client* client);

/**
 * Another user on the hub as its INFs have left it, or NULL when @p sid is not
 * logged in (or is this client). The pointer is valid until that user quits
 * or the connection ends; copy what has to outlive that.
 */
const struct ADC_user* ADC_client_get_user(struct ADC_client* client, sid_t sid);

/** The number of other users this client knows of. */
size_t ADC_client_user_count(struct ADC_client* client);

/* --------------------------------------------------------------------- HBRI */

/*
 * HBRI ("hybrid connectivity") is an unofficial ADC extension, originally from
 * AirDC++, that lets a dual-stack client be published with both an IPv4 and an
 * IPv6 address instead of only the one it happened to connect over.
 *
 * A hub can only see the address a client arrived from, so a dual-stack client
 * that reaches a dual-stack hub over IPv6 is published to everyone as
 * IPv6-only -- and is undialable by every peer that has no IPv6, which on most
 * hubs is most of them. HBRI closes that gap:
 *
 *   1. the client offers ADHBRI in its handshake, and names an address for the
 *      other protocol family in its INF;
 *   2. the hub answers with ITCP: its own address and port in that family,
 *      plus an opaque token naming the session;
 *   3. the client opens a second connection to that address -- necessarily over
 *      the other protocol -- and sends "HTCP TO<token>" as its first command;
 *   4. the hub publishes the address it observed there, and closes it.
 *
 * Nothing the client says about its addresses is believed: the INF address is a
 * *signal* that this end thinks it has connectivity in that family, and what
 * gets published is what the hub saw on the validation connection. A failed or
 * absent validation costs nothing -- the session stays logged in, with one
 * protocol.
 *
 * Which address to name is the question this end has to answer, and a
 * multi-homed hub is what makes it answerable: the hub's name resolves in both
 * families, so the routing table can be asked which source address this host
 * would use to reach the hub over the family it did not connect over. That
 * costs one unconnected UDP socket and sends nothing (see
 * net_local_address_for), and a host with no route in that family simply fails
 * -- which is exactly the case where nothing should be advertised.
 */

/**
 * Room for a validation token, including the terminator. uhub mints a 43
 * character one (a SID prefix plus a Tiger MAC), but the token is opaque to a
 * client, so this is deliberately generous.
 */
#define ADC_HBRI_TOKEN_MAX 64

/**
 * A parsed ITCP: where the hub wants to be dialled back, over which protocol,
 * and the token that names the session. Broken out so the parse can be tested
 * without a socket -- it runs on hub-supplied bytes and decides what this
 * client connects to.
 */
struct ADC_client_hbri_request
{
	int af;                              /**< AF_INET or AF_INET6 */
	char address[INET6_ADDRSTRLEN + 1];  /**< the hub's address in that family */
	uint16_t port;                       /**< 1 - 65535 */
	char token[ADC_HBRI_TOKEN_MAX];      /**< echoed back verbatim, still escaped */
};

/**
 * Parse an ITCP validation request into @p out.
 *
 * The protocol family is named by which address flag the hub used (I6 with P6,
 * or I4 with P4); everything is checked before it is believed, since a
 * malformed request would otherwise decide what this client dials.
 *
 * Pure: it reads a message and touches nothing else.
 *
 * @return 1 if the request is well formed and usable, 0 otherwise -- in which
 *         case @p out is left zeroed.
 */
int ADC_client_parse_hbri_request(struct adc_message* cmd, struct ADC_client_hbri_request* out);

/**
 * Take part in HBRI.
 *
 * Off by default, and opting in is a claim: it adds ADHBRI to the handshake,
 * puts this host's addresses in the INF, and answers an ITCP by opening a
 * second connection to the hub. Only a client that wants to be dialled by peers
 * -- one with a listening socket -- has anything to gain from it.
 *
 * Must be set before ADC_client_connect(); the handshake is where it is
 * announced.
 */
void ADC_client_set_hbri(struct ADC_client* client, int enable);

/** @return 1 if this client takes part in HBRI. */
int ADC_client_get_hbri(const struct ADC_client* client);

/**
 * May this client connect to @p addr because the hub said so?
 *
 * Every address of another user, and the HBRI address, is only the hub's word,
 * and a hostile hub could name a service on this host or on its network. So an
 * address may be no narrower in scope than the hub's own: a hub reached over
 * the Internet cannot name a private address, and only a hub on this host can
 * name this host.
 *
 * @param allow_private accept private addresses from any hub, for a client on
 *                      the same network as the users of a public hub.
 * @return 1 if it may.
 */
int ADC_client_may_dial(const struct ADC_client* client, const struct ip_addr_encap* addr, int allow_private);

/** The rule behind ADC_client_may_dial(), for a hub at @p hub (NULL: unknown). */
int ADC_client_scope_ok(const struct ip_addr_encap* hub, const struct ip_addr_encap* addr, int allow_private);

/**
 * Users remembered per hub. A hub can invent as many as there are SIDs, so what
 * it can make a client store needs a ceiling; users past it are not seen.
 */
#define ADC_CLIENT_MAX_USERS 32768

/**
 * This host's own address in family @p af (AF_INET or AF_INET6), as the source
 * address the routing table would use to reach the hub -- "", never NULL, when
 * there is no route in that family, or before it has been worked out.
 *
 * The address for the family the connection was made over is read off the
 * socket and is known as soon as it connects. The other one is worked out from
 * the hub's other DNS records, needs a lookup, and only exists at all when HBRI
 * is enabled -- so it appears some time after the connection does, or never.
 *
 * This is the address before any NAT; what the hub publishes is what the hub
 * sees, which behind NAT is a different address.
 *
 * The string is held in a small ring of static buffers shared with the rest of
 * the address formatting, so a caller that keeps it must copy it out.
 */
const char* ADC_client_get_local_address(const struct ADC_client* client, int af);

/**
 * Build the INF this client would send, without sending it or needing a
 * connection. The caller owns the message and must adc_msg_free() it.
 *
 * Exists so that what goes on the wire can be asserted directly: an INF is only
 * otherwise observable over a live socket, which is how a missing SU field went
 * unnoticed.
 *
 * @return the message, or NULL if @p client is NULL or allocation failed.
 */
struct adc_message* ADC_client_build_info(struct ADC_client* client);

/**
 * Offer an additional feature in the HSUP sent at connect, e.g. "ADBBS0".
 *
 * Must be called before ADC_client_connect(). May be called more than once;
 * each feature is appended to the handshake in the order given.
 */
void ADC_client_add_support(struct ADC_client* client, const char* feature);

/**
 * Add a named argument to the login INF, e.g. "I6::1" or "U612345".
 *
 * Must be called before ADC_client_connect(). May be called more than once.
 * The field is appended after everything this client builds itself, so it can
 * state what the client does not model -- a second-family address for HBRI.
 * A field containing a space is rejected (INF arguments are space separated).
 */
void ADC_client_add_inf(struct ADC_client* client, const char* field);
void ADC_client_destroy(struct ADC_client* client);
/**
 * Connect to @p address ("adc://host:port" or "adcs://host:port[/?kp=...]").
 * @return 1 if the attempt was started, 0 if the URL is unusable -- which
 *         includes a keyprint that is malformed or of an unknown algorithm.
 */
int ADC_client_connect(struct ADC_client* client, const char* address);
void ADC_client_disconnect(struct ADC_client* client);
void ADC_client_send(struct ADC_client* client, struct adc_message* msg);

/**
 * Send a keepalive if the connection has gone quiet for @p interval seconds.
 *
 * ADC's keepalive is an empty line, which a hub is required to accept and
 * ignore. It is worth sending for two reasons. A NAT or a stateful firewall
 * between the client and the hub drops the state behind an idle flow after a
 * few minutes, and once it has, the connection is gone without either end
 * being told. And a connection that has *already* been torn down behind our
 * back looks exactly like an idle one: only a write draws out the RST, so
 * without one a dead hub link reads as quiet for ever.
 *
 * Silence means silence in both directions -- anything received is proof the
 * connection is alive, and the ACKs it draws keep the same middlebox state
 * fresh -- so this only fires when nothing at all has crossed the socket.
 *
 * Only a logged-in connection with an empty send queue qualifies: a queue with
 * bytes still in it is either activity of its own or a peer that is not
 * reading, and adding a newline to it would prove nothing either way.
 *
 * The caller decides how often to ask; asking more often than @p interval is
 * expected and cheap.
 *
 * @param interval Seconds of silence before a keepalive is due; 0 disables it.
 * @return 1 if a keepalive was sent.
 */
int ADC_client_keepalive(struct ADC_client* client, int interval);

#endif /* HAVE_UHUB_ADC_CLIENT_H */


