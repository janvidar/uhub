#include "system.h"
#include "uhub_limits.h"
#include "util/memory.h"
#include "network/backend.h"
#include "network/connection.h"
#include "network/network.h"
#include "network/timeout.h"
#include "tools/adcclient.h"
#include "testutil_net.h"

/*
 * The client's connection to a hub, against a hub played by hand over loopback:
 * what a hub says after the client's owner has hung up must reach nobody.
 */

static int acl_listen = -1;     /* the hub's port */
static int acl_hub = -1;        /* the hub's end of the connection */
static uint16_t acl_port;
static struct timeout_evt acl_tick;

static int acl_hang_up;         /* disconnect on a login error, as the seeder does */
static int acl_errors;
static int acl_disconnects;
static int acl_lines;           /* lines handed over in all */
static char acl_last[128];

/* net_backend_process() sleeps until the next timeout; keep one a second away. */
static void acl_tick_cb(struct timeout_evt* t)
{
	timeout_queue_reschedule(net_backend_get_timeout_queue(), t, 1);
}

static int acl_callback(struct ADC_client* client, enum ADC_client_callback_type type, struct ADC_client_callback_data* data)
{
	switch (type)
	{
		case ADC_CLIENT_RAW_LINE:
			acl_lines++;
			snprintf(acl_last, sizeof(acl_last), "%s", data->line);
			break;
		case ADC_CLIENT_LOGIN_ERROR:
			acl_errors++;
			if (acl_hang_up)
				ADC_client_disconnect(client);
			break;
		case ADC_CLIENT_DISCONNECTED:
			acl_disconnects++;
			break;
		default:
			break;
	}
	return 1;
}

static void acl_pump_until(int* counter, int value)
{
	time_t deadline = time(NULL) + 20;
	while (*counter < value && time(NULL) < deadline)
		net_backend_process();
}

static int acl_accept(void)
{
	time_t deadline = time(NULL) + 20;
	if (acl_hub >= 0)
		close(acl_hub);
	acl_hub = -1;
	while (acl_hub < 0 && time(NULL) < deadline)
	{
		net_backend_process();
		acl_hub = accept(acl_listen, NULL, NULL);
	}
	return acl_hub >= 0;
}

static int acl_say(const char* text)
{
	return send(acl_hub, text, strlen(text), 0) == (ssize_t) strlen(text);
}

static struct ADC_client* acl_connect(void)
{
	char address[64];
	struct ADC_client* client = ADC_client_create("tester", "", NULL);
	acl_hang_up = 0;
	acl_errors = 0;
	acl_disconnects = 0;
	acl_lines = 0;
	acl_last[0] = '\0';
	ADC_client_set_callback(client, acl_callback);
	snprintf(address, sizeof(address), "adc://127.0.0.1:%d", (int) acl_port);
	if (!ADC_client_connect(client, address) || !acl_accept())
	{
		ADC_client_destroy(client);
		return NULL;
	}
	return client;
}

EXO_SETUP({
	struct sockaddr_in addr;
	socklen_t len = sizeof(addr);
	if (!test_net_acquire())
		return 0;
	timeout_evt_initialize(&acl_tick, acl_tick_cb, NULL);
	timeout_queue_insert(net_backend_get_timeout_queue(), &acl_tick, 1);
	memset(&addr, 0, sizeof(addr));
	addr.sin_family = AF_INET;
	addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
	acl_listen = socket(AF_INET, SOCK_STREAM, 0);
	if (acl_listen < 0 || bind(acl_listen, (struct sockaddr*) &addr, sizeof(addr)) != 0
		|| listen(acl_listen, 4) != 0 || getsockname(acl_listen, (struct sockaddr*) &addr, &len) != 0)
		return 0;
	net_set_nonblocking(acl_listen, 1);
	acl_port = ntohs(addr.sin_port);
	return 1;
});

EXO_TEARDOWN({
	if (acl_hub >= 0)
		close(acl_hub);
	if (acl_listen >= 0)
		close(acl_listen);
	timeout_queue_remove(net_backend_get_timeout_queue(), &acl_tick);
	test_net_release();
	return 1;
});

/* The owner hangs up over an error; the rest of the packet asks for a login INF
   and for a password, and answering either wrote to a connection that is gone. */
EXO_TEST(adcclient_nothing_after_hanging_up, {
	struct ADC_client* client = acl_connect();
	int ok;
	if (!client)
		return 0;
	acl_hang_up = 1;
	ok = acl_say("ISTA 226 go\\saway\nISID AAAB\nIGPA AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA\nISTA 226 again\n");
	acl_pump_until(&acl_errors, 1);
	ok = ok && acl_errors == 1 && acl_lines == 1 && acl_disconnects == 0;
	ADC_client_destroy(client);
	return ok;
});

/* A line cut short by the end of one connection is not the start of the next. */
EXO_TEST(adcclient_half_a_line_is_not_carried_over, {
	struct ADC_client* client = acl_connect();
	char address[64];
	int ok;
	if (!client)
		return 0;
	ok = acl_say("ISUP ADBASE\nIMSG half");
	acl_pump_until(&acl_lines, 1);
	shutdown(acl_hub, SHUT_RDWR);
	acl_pump_until(&acl_disconnects, 1);
	snprintf(address, sizeof(address), "adc://127.0.0.1:%d", (int) acl_port);
	ok = ok && acl_disconnects == 1 && ADC_client_connect(client, address) && acl_accept();
	ok = ok && acl_say("ISUP ADTIGR\n");
	acl_pump_until(&acl_lines, 2);
	ok = ok && strcmp(acl_last, "ISUP ADTIGR") == 0;
	ADC_client_destroy(client);
	return ok;
});
