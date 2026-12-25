#include "system.h"
#include "util/misc.h"
#include "adc/message.h"
#include "network/network.h"
#include "network/backend.h"
#include "network/dnsresolver.h"
#include "network/timeout.h"

#include <poll.h>
#include "tools/adcclient.h"
#include "testutil_net.h"

/*
 * The client library's roster: the first INF a hub sends for a user is the
 * whole of it, and every later one only what changed. A user going passive
 * (an empty U4), changing nick or dropping an address is only visible by
 * merging those into what is already known.
 *
 * The merge itself is called directly; the roster is driven over loopback,
 * with the test standing in for the hub, as test_adchbri.tcc does.
 */

#define AR_CID  "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
#define AR_CID2 "BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB"

static struct adc_message* ar_msg(const char* line)
{
	return adc_msg_parse(line, strlen(line));
}

/* A user built from one INF, the way a join builds it. */
static void ar_user_from(struct ADC_user* user, const char* line)
{
	struct adc_message* msg = ar_msg(line);

	memset(user, 0, sizeof(*user));
	if (msg)
	{
		ADC_client_user_apply_inf(user, msg);
		adc_msg_free(msg);
	}
}

/* Merge another INF into @p user. */
static int ar_apply(struct ADC_user* user, const char* line)
{
	struct adc_message* msg = ar_msg(line);

	if (!msg)
		return 0;
	ADC_client_user_apply_inf(user, msg);
	adc_msg_free(msg);
	return 1;
}

#define AR_FULL "BINF AAAB ID" AR_CID " NIalice DEhello VE++\\s0.868 I41.2.3.4 U41234 I6::1 U65678 SUTCP4,UDP4 CT2\n"

/* ---------------------------------------------------------------------------
 * The merge
 * ------------------------------------------------------------------------- */

EXO_TEST(adcroster_apply_full, {
	struct ADC_user u;
	ar_user_from(&u, AR_FULL);
	return strcmp(u.cid, AR_CID) == 0
		&& strcmp(u.name, "alice") == 0
		&& strcmp(u.description, "hello") == 0
		&& strcmp(u.version, "++ 0.868") == 0
		&& strcmp(u.address4, "1.2.3.4") == 0
		&& strcmp(u.address6, "::1") == 0
		&& strcmp(u.address, "1.2.3.4") == 0
		&& u.udp_port4 == 1234 && u.udp_port6 == 5678
		&& strcmp(u.support, "TCP4,UDP4") == 0
		&& u.client_type == 2;
});

/* A field the INF leaves out is kept. */
EXO_TEST(adcroster_apply_keeps_absent, {
	struct ADC_user u;
	ar_user_from(&u, AR_FULL);
	return ar_apply(&u, "BINF AAAB DEbusy\n")
		&& strcmp(u.description, "busy") == 0
		&& strcmp(u.name, "alice") == 0
		&& strcmp(u.cid, AR_CID) == 0
		&& strcmp(u.address4, "1.2.3.4") == 0
		&& u.udp_port4 == 1234 && u.udp_port6 == 5678
		&& strcmp(u.support, "TCP4,UDP4") == 0
		&& u.client_type == 2;
});

/* Going passive: an empty U4 clears the port, the address stays. */
EXO_TEST(adcroster_apply_empty_port_clears, {
	struct ADC_user u;
	ar_user_from(&u, AR_FULL);
	return ar_apply(&u, "BINF AAAB U4 SUTCP4\n")
		&& u.udp_port4 == 0 && u.udp_port6 == 5678
		&& strcmp(u.address4, "1.2.3.4") == 0
		&& strcmp(u.support, "TCP4") == 0;
});

/* And back to active again. */
EXO_TEST(adcroster_apply_port_set, {
	struct ADC_user u;
	ar_user_from(&u, "BINF AAAB ID" AR_CID " NIbob I41.2.3.4\n");
	return u.udp_port4 == 0
		&& ar_apply(&u, "BINF AAAB U44000\n")
		&& u.udp_port4 == 4000;
});

/* Dropping I4 makes the derived address fall back to I6. */
EXO_TEST(adcroster_apply_address_rederived, {
	struct ADC_user u;
	ar_user_from(&u, AR_FULL);
	if (!ar_apply(&u, "BINF AAAB I4\n"))
		return 0;
	if (u.address4[0] || strcmp(u.address, "::1") != 0)
		return 0;
	if (!ar_apply(&u, "BINF AAAB I6\n"))
		return 0;
	if (u.address[0])
		return 0;
	return ar_apply(&u, "BINF AAAB I45.6.7.8\n")
		&& strcmp(u.address, "5.6.7.8") == 0;
});

EXO_TEST(adcroster_apply_nick_and_ct, {
	struct ADC_user u;
	ar_user_from(&u, AR_FULL);
	return ar_apply(&u, "BINF AAAB NIalice2 CT\n")
		&& strcmp(u.name, "alice2") == 0
		&& u.client_type == 0;
});

/* Escapes are undone in an update as they are in a join. */
EXO_TEST(adcroster_apply_unescapes, {
	struct ADC_user u;
	ar_user_from(&u, AR_FULL);
	return ar_apply(&u, "BINF AAAB DEout\\sto\\slunch\n")
		&& strcmp(u.description, "out to lunch") == 0;
});

/* A port that is no port reads as none, not as the old one. */
EXO_TEST(adcroster_apply_bad_port, {
	struct ADC_user u;
	ar_user_from(&u, AR_FULL);
	return ar_apply(&u, "BINF AAAB U4junk U670000\n")
		&& u.udp_port4 == 0 && u.udp_port6 == 0;
});

EXO_TEST(adcroster_apply_null, {
	struct ADC_user u;
	struct adc_message* msg = ar_msg("BINF AAAB NIx\n");
	ar_user_from(&u, AR_FULL);
	ADC_client_user_apply_inf(NULL, msg);
	ADC_client_user_apply_inf(&u, NULL);
	adc_msg_free(msg);
	return strcmp(u.name, "alice") == 0;
});

/* ---------------------------------------------------------------------------
 * The roster, against a hub played by the test
 * ------------------------------------------------------------------------- */

static struct ADC_client* ar_client = NULL;
static int ar_listener = -1;
static int ar_hub = -1;
static uint16_t ar_port = 0;
static int ar_connected = 0;
static int ar_lines = 0;
static int ar_joins = 0;
static int ar_updates = 0;
static int ar_quits = 0;
static struct ADC_user ar_last;   /* the user the last join or update carried */
static struct timeout_evt ar_tick;

static void ar_tick_fired(struct timeout_evt* t)
{
	(void) t;
}

static int ar_callback(struct ADC_client* client, enum ADC_client_callback_type type,
	struct ADC_client_callback_data* data)
{
	(void) client;
	switch (type)
	{
		case ADC_CLIENT_CONNECTED:
			ar_connected = 1;
			break;
		case ADC_CLIENT_RAW_LINE:
			ar_lines++;
			break;
		case ADC_CLIENT_USER_JOIN:
			ar_joins++;
			if (data && data->user)
				memcpy(&ar_last, data->user, sizeof(ar_last));
			break;
		case ADC_CLIENT_USER_UPDATE:
			ar_updates++;
			if (data && data->user)
				memcpy(&ar_last, data->user, sizeof(ar_last));
			break;
		case ADC_CLIENT_USER_QUIT:
			ar_quits++;
			break;
		default:
			break;
	}
	return 1;
}

static int ar_ready(int fd, int msec)
{
	struct pollfd p;

	p.fd = fd;
	p.events = POLLIN;
	p.revents = 0;
	return poll(&p, 1, msec) == 1 && (p.revents & POLLIN) != 0;
}

/* One turn of the loop, never waiting more than a second for nothing. */
static void ar_turn(void)
{
	if (!timeout_evt_is_scheduled(&ar_tick))
		timeout_queue_insert(net_backend_get_timeout_queue(), &ar_tick, 1);
	net_backend_process();
}

static int ar_make_listener(uint16_t* out_port)
{
	struct sockaddr_in addr;
	socklen_t len = sizeof(addr);
	int sd = socket(AF_INET, SOCK_STREAM, 0);

	if (sd == -1)
		return -1;

	memset(&addr, 0, sizeof(addr));
	addr.sin_family = AF_INET;
	addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);

	if (bind(sd, (struct sockaddr*) &addr, sizeof(addr)) != 0
		|| getsockname(sd, (struct sockaddr*) &addr, &len) != 0
		|| listen(sd, 4) != 0)
	{
		close(sd);
		return -1;
	}

	*out_port = ntohs(addr.sin_port);
	return sd;
}

static void ar_stop(void)
{
	if (ar_client)
		ADC_client_destroy(ar_client);
	ar_client = NULL;
	if (ar_hub != -1)
		close(ar_hub);
	ar_hub = -1;
	if (ar_listener != -1)
		close(ar_listener);
	ar_listener = -1;
}

/* A client connected to the test's hub, whose end is ar_hub. */
static int ar_start(void)
{
	char url[64];
	time_t deadline;

	ar_stop();
	ar_connected = ar_lines = ar_joins = ar_updates = ar_quits = 0;
	memset(&ar_last, 0, sizeof(ar_last));

	ar_listener = ar_make_listener(&ar_port);
	if (ar_listener == -1)
		return 0;

	ar_client = ADC_client_create("rostertest", "", NULL);
	ADC_client_set_callback(ar_client, ar_callback);

	/* Timers count from the loop's last turn. After a slow test that is long ago,
	   and the connect would time out at once. */
	ar_turn();

	snprintf(url, sizeof(url), "adc://127.0.0.1:%u", (unsigned) ar_port);
	if (!ADC_client_connect(ar_client, url))
		return 0;

	deadline = time(NULL) + 10;
	while (!ar_connected && time(NULL) <= deadline)
	{
		net_dns_wait_idle();
		net_dns_process();
		ar_turn();
	}

	if (!ar_connected || !ar_ready(ar_listener, 1000))
		return 0;

	ar_hub = accept(ar_listener, NULL, NULL);
	return ar_hub != -1;
}

/* Send the client one line as the hub, and let it read it. */
static int ar_send(const char* line)
{
	int before = ar_lines;
	size_t len = strlen(line);
	time_t deadline = time(NULL) + 5;

	if (send(ar_hub, line, len, 0) != (ssize_t) len)
		return 0;

	while (ar_lines == before && time(NULL) <= deadline)
		ar_turn();

	return ar_lines != before;
}

EXO_SETUP({
	if (!test_net_acquire())
		return 0;
	memset(&ar_tick, 0, sizeof(ar_tick));
	timeout_evt_initialize(&ar_tick, ar_tick_fired, NULL);
	return 1;
});

EXO_TEARDOWN({
	ar_stop();
	if (timeout_evt_is_scheduled(&ar_tick))
		timeout_queue_remove(net_backend_get_timeout_queue(), &ar_tick);
	test_net_release();
	return 1;
});

EXO_TEST(adcroster_join, {
	const struct ADC_user* u;
	int ok = ar_start() && ar_send(AR_FULL);

	u = ok ? ADC_client_get_user(ar_client, string_to_sid("AAAB")) : NULL;
	ok = ok && ar_joins == 1 && ar_updates == 0
		&& u && strcmp(u->name, "alice") == 0
		&& strcmp(ar_last.name, "alice") == 0
		&& ADC_client_user_count(ar_client) == 1;
	ar_stop();
	return ok;
});

/* The update hands over the whole user, not the fragment. */
EXO_TEST(adcroster_update_merged, {
	const struct ADC_user* u;
	int ok = ar_start() && ar_send(AR_FULL) && ar_send("BINF AAAB U4\n");

	u = ok ? ADC_client_get_user(ar_client, string_to_sid("AAAB")) : NULL;
	ok = ok && ar_joins == 1 && ar_updates == 1
		&& ar_last.udp_port4 == 0 && ar_last.udp_port6 == 5678
		&& strcmp(ar_last.name, "alice") == 0
		&& strcmp(ar_last.cid, AR_CID) == 0
		&& strcmp(ar_last.address4, "1.2.3.4") == 0
		&& u && u->udp_port4 == 0 && strcmp(u->name, "alice") == 0;
	ar_stop();
	return ok;
});

/* An INF that repeats the CID for a known SID is still an update. */
EXO_TEST(adcroster_full_again_is_update, {
	int ok = ar_start() && ar_send(AR_FULL)
		&& ar_send("BINF AAAB ID" AR_CID " NIalice3\n");
	ok = ok && ar_joins == 1 && ar_updates == 1
		&& strcmp(ar_last.name, "alice3") == 0
		&& ar_last.udp_port4 == 1234;
	ar_stop();
	return ok;
});

/* A partial INF for a SID never seen joining is dropped. */
EXO_TEST(adcroster_update_unknown_dropped, {
	int ok = ar_start() && ar_send("BINF AAAC NIghost\n");
	ok = ok && ar_joins == 0 && ar_updates == 0
		&& ADC_client_get_user(ar_client, string_to_sid("AAAC")) == NULL
		&& ADC_client_user_count(ar_client) == 0;
	ar_stop();
	return ok;
});

/* After a quit the SID is free, and a new user taking it is a join. */
EXO_TEST(adcroster_quit_forgets, {
	int ok = ar_start() && ar_send(AR_FULL) && ar_send("IQUI AAAB\n");
	ok = ok && ar_quits == 1
		&& ADC_client_get_user(ar_client, string_to_sid("AAAB")) == NULL
		&& ADC_client_user_count(ar_client) == 0
		&& ar_send("BINF AAAB U4\n") && ar_updates == 0
		&& ar_send("BINF AAAB ID" AR_CID2 " NIcarol\n")
		&& ar_joins == 2 && strcmp(ar_last.name, "carol") == 0
		&& ar_last.udp_port4 == 0;
	ar_stop();
	return ok;
});

/* Users are kept apart by SID. */
EXO_TEST(adcroster_two_users, {
	const struct ADC_user* a;
	const struct ADC_user* b;
	int ok = ar_start() && ar_send(AR_FULL)
		&& ar_send("BINF AAAC ID" AR_CID2 " NIdave U49999\n")
		&& ar_send("BINF AAAC U4\n");

	a = ok ? ADC_client_get_user(ar_client, string_to_sid("AAAB")) : NULL;
	b = ok ? ADC_client_get_user(ar_client, string_to_sid("AAAC")) : NULL;
	ok = ok && a && b && a->udp_port4 == 1234 && b->udp_port4 == 0
		&& strcmp(b->name, "dave") == 0
		&& ADC_client_user_count(ar_client) == 2;
	ar_stop();
	return ok;
});

/* The roster belongs to one connection. */
EXO_TEST(adcroster_cleared_on_disconnect, {
	int ok = ar_start() && ar_send(AR_FULL)
		&& ADC_client_user_count(ar_client) == 1;
	if (ok)
		ADC_client_disconnect(ar_client);
	ok = ok && ADC_client_user_count(ar_client) == 0
		&& ADC_client_get_user(ar_client, string_to_sid("AAAB")) == NULL;
	ar_stop();
	return ok;
});

EXO_TEST(adcroster_null_client, {
	return ADC_client_get_user(NULL, 1) == NULL && ADC_client_user_count(NULL) == 0;
});
