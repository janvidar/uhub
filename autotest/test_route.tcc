#include "system.h"
#include "util/memory.h"
#include "network/network.h"
#include "core/config.h"
#include "core/hub.h"
#include "core/usermanager.h"
#include "core/route.h"
#include "core/ioqueue.h"
#include "core/user.h"
#include "adc/message.h"
#include "testutil_net.h"

/*
 * Unit tests for route.c's send-queue ceiling, the slow-reader / send-queue
 * exhaustion cap. The hard limit is MAX(max_send_buffer floor, max_recv_buffer
 * per connected user), so a user that drains slowly is allowed more headroom as
 * the hub fills, but never less than the floor; the soft limit is fixed.
 */

static struct hub_info* rt_hub = 0;

/* A hub with just the config and user manager the limits are computed from.
   Each test sets the user count it needs. */
EXO_SETUP({
	if (!test_net_acquire())
		return 0;
	rt_hub = (struct hub_info*) hub_malloc_zero(sizeof(struct hub_info));
	if (!rt_hub)
		return 0;
	rt_hub->config = (struct hub_config*) hub_malloc_zero(sizeof(struct hub_config));
	rt_hub->users = uman_init(0, 1);
	if (!rt_hub->config || !rt_hub->users)
		return 0;
	config_defaults(rt_hub->config);
	/* Explicit, round values so the expected ceilings are unambiguous. */
	rt_hub->config->max_send_buffer = 1000;
	rt_hub->config->max_recv_buffer = 100;
	rt_hub->config->max_send_buffer_soft = 500;
	return 1;
});

/* No users: the hard limit is the configured floor. */
EXO_TEST(route_maxq_floor_zero_users, {
	rt_hub->users->count = 0;
	return get_max_send_queue(rt_hub) == 1000;
});

/* Many users: the per-user term (100 * 20 = 2000) exceeds the floor and wins. */
EXO_TEST(route_maxq_scales_with_users, {
	rt_hub->users->count = 20;
	return get_max_send_queue(rt_hub) == 2000;
});

/* Few users: the per-user term (100 * 5 = 500) is below the floor, so the
   floor is kept. */
EXO_TEST(route_maxq_floor_respected, {
	rt_hub->users->count = 5;
	return get_max_send_queue(rt_hub) == 1000;
});

/* The soft (choke) limit is the fixed configured value. */
EXO_TEST(route_maxq_soft_is_fixed, {
	rt_hub->users->count = 999;
	return get_max_send_queue_soft(rt_hub) == 500;
});

/* ---- a user whose login user list has not drained yet ------------------- */

static struct hub_user* rt_user = 0;

/* A connected user with 'queued' bytes waiting, 'backlog' of them user list. */
static int rt_route_with(size_t queued, size_t backlog)
{
	struct adc_message* msg = adc_msg_create("IMSG hello\n");
	int disconnected;
	rt_hub->users->count = 0;
	rt_hub->queue = 0;
	rt_hub->write_queue = list_create();
	rt_user = (struct hub_user*) hub_malloc_zero(sizeof(struct hub_user));
	rt_user->hub = rt_hub;
	rt_user->send_queue = ioq_send_create();
	rt_user->send_queue->size = queued;
	rt_user->login_backlog = backlog;
	/* Only compared with NULL: the write itself is deferred. */
	rt_user->connection = (struct net_connection*) rt_user;
	user_flag_set(rt_user, flag_dirty);
	route_to_user(rt_hub, rt_user, msg);
	disconnected = user_flag_get(rt_user, flag_choke) != 0;
	adc_msg_free(msg);
	ioq_send_destroy(rt_user->send_queue);
	hub_free(rt_user);
	list_destroy(rt_hub->write_queue);
	rt_hub->write_queue = 0;
	return disconnected;
}

/* Queued data past the soft limit marks the user as lagging... */
EXO_TEST(route_backlog_none, { return rt_route_with(800, 0) == 1; });

/* ...but not the user list, however large. */
EXO_TEST(route_backlog_not_counted, { return rt_route_with(50000, 50000) == 0; });

/* What is queued on top of it still counts. */
EXO_TEST(route_backlog_rest_counted, { return rt_route_with(50800, 50000) == 1; });

/* The allowance shrinks as the queue drains and is not handed out again. */
EXO_TEST(route_backlog_shrinks, {
	struct hub_user u;
	struct adc_message* msg = adc_msg_create("IMSG hello\n");
	size_t after;
	memset(&u, 0, sizeof(u));
	rt_hub->users->count = 0;
	u.hub = rt_hub;
	u.send_queue = ioq_send_create();
	u.send_queue->size = 100;
	u.login_backlog = 50000;
	u.connection = (struct net_connection*) &u;
	user_flag_set(&u, flag_dirty);
	route_to_user(rt_hub, &u, msg);
	after = u.login_backlog;
	adc_msg_free(msg);
	ioq_send_destroy(u.send_queue);
	return after == 100;
});

EXO_TEARDOWN({
	if (rt_hub)
	{
		uman_shutdown(rt_hub->users);
		free_config(rt_hub->config);
		hub_free(rt_hub->config);
		hub_free(rt_hub);
	}
	rt_hub = 0;
	test_net_release();
	return 1;
});
