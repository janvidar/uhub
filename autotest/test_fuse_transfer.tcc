#include "system.h"
#include <sys/socket.h>
#include "adc/message.h"
#include "adc/sid.h"
#include "network/backend.h"
#include "network/connection.h"
#include "network/ipcalc.h"
#include "network/network.h"
#include "network/timeout.h"
#include "seeder/cache.h"
#include "seeder/cc.h"
#include "seeder/grant.h"
#include "util/memory.h"
#include "util/tth.h"
#include "fuse/bridge.h"
#include "fuse/config.h"
#include "fuse/roster.h"
#include "fuse/session.h"
#include "testutil_net.h"

/*
 * Fetching files for uhub-fuse, with the hub, the bridge and the clock replaced.
 * transfer.c is compiled in here a second time under other names; the transfers
 * themselves are real, over its real port, and the tests are the peers.
 */

static time_t tt_clock;
static time_t tt_time(time_t* out) { if (out) *out = tt_clock; return tt_clock; }

/* What was sent to the hub. */
static sid_t tt_ctm_to;
static int tt_ctms;
static int tt_searches;
static char tt_token[SEED_TOKEN_MAX + 1];

static const char* tt_own_cid(struct fs_session* s)
{
	(void) s;
	return "MOUNTAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";
}

static int tt_send_ctm(struct fs_session* s, sid_t to, const char* protocol, uint16_t port, const char* token)
{
	(void) s; (void) protocol; (void) port;
	tt_ctm_to = to;
	tt_ctms++;
	snprintf(tt_token, sizeof(tt_token), "%s", token);
	return 1;
}

static int tt_send_search(struct fs_session* s, const char* tth, const char* token)
{
	(void) s; (void) tth; (void) token;
	tt_searches++;
	return 1;
}

static void tt_complete(struct fs_bridge* bridge, struct fs_task* task, int result)
{
	(void) bridge;
	task->result = result;
	task->done = 1;
}

#define time                        tt_time
#define fs_session_own_cid          tt_own_cid
#define fs_session_send_ctm         tt_send_ctm
#define fs_session_send_search_tth  tt_send_search
#define fs_bridge_complete          tt_complete
#define fs_transfer_create          tt_x_create
#define fs_transfer_destroy         tt_x_destroy
#define fs_transfer_support         tt_x_support
#define fs_transfer_want            tt_x_want
#define fs_transfer_want_from       tt_x_want_from
#define fs_transfer_abandon         tt_x_abandon
#define fs_transfer_want_filelist   tt_x_want_filelist
#define fs_transfer_filelist        tt_x_filelist
#define fs_transfer_open_file       tt_x_open_file
#define fs_transfer_close_file      tt_x_close_file
#define fs_transfer_read            tt_x_read
#define fs_transfer_max_cached_size tt_x_max_cached_size
#define fs_transfer_stream_open     tt_x_stream_open
#define fs_transfer_stream_close    tt_x_stream_close
#define fs_transfer_request_range   tt_x_request_range
#define fs_transfer_complete_task   tt_x_complete_task
#define fs_transfer_peek            tt_x_peek
#define fs_transfer_on_search_result tt_x_on_search_result
#define fs_transfer_on_connect_req  tt_x_on_connect_req
#define fs_transfer_tick            tt_x_tick
#define fs_transfer_abort_all       tt_x_abort_all
#include "fuse/transfer.c"
#undef time

#define TT_DIR   "test_fuse_transfer.tmp"
#define TT_SIZE  (2 * 1024 * 1024)
#define TT_PEERS 8
#define TT_MISS  "KX3TQ7ZVN5PLQGKD3NDBK6ZTZG5PYQXSNMFYVJH"

static struct fs_session tt_session;
static struct fs_transfer* tt = NULL;
static struct timeout_evt tt_evt;
static char* tt_data = NULL;
static char tt_tth[SEED_TTH_STR_LEN + 1];
static int tt_fds[TT_PEERS + 1];
static uint16_t tt_port;

/* Keeps the event loop from sleeping. */
static void tt_evt_cb(struct timeout_evt* evt)
{
	timeout_queue_insert(net_backend_get_timeout_queue(), evt, 1);
}

static void tt_cid(int peer, char out[SEED_CID_LEN + 1])
{
	memset(out, 'A' + peer, SEED_CID_LEN);
	out[SEED_CID_LEN] = '\0';
}

static uint16_t tt_free_port(void)
{
	struct sockaddr_in addr;
	socklen_t len = sizeof(addr);
	int fd = socket(AF_INET, SOCK_STREAM, 0);
	memset(&addr, 0, sizeof(addr));
	addr.sin_family = AF_INET;
	addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
	if (bind(fd, (struct sockaddr*) &addr, sizeof(addr)) != 0 || getsockname(fd, (struct sockaddr*) &addr, &len) != 0)
		addr.sin_port = 0;
	close(fd);
	return ntohs(addr.sin_port);
}

static void tt_stop(void)
{
	int i;
	for (i = 0; i <= TT_PEERS; i++)
	{
		if (tt_fds[i] != -1)
			close(tt_fds[i]);
		tt_fds[i] = -1;
	}
	tt_x_destroy(tt);
	tt = NULL;
	fs_roster_destroy(tt_session.roster);
	tt_session.roster = NULL;
}

/* An empty cache, and TT_PEERS peers on the hub: SIDs and CIDs 1, 2, ... */
static int tt_start(void)
{
	struct fs_config cfg;
	char cid[SEED_CID_LEN + 1];
	char line[256];
	struct adc_message* msg;
	int i;

	tt_stop();
	if (system("rm -rf " TT_DIR) != 0)
		return 0;
	tt_clock = time(NULL);
	tt_ctms = tt_searches = 0;
	tt_ctm_to = 0;
	memset(&tt_session, 0, sizeof(tt_session));
	tt_session.state = FS_SESSION_ONLINE;
	tt_session.roster = fs_roster_create();
	for (i = 1; i <= TT_PEERS; i++)
	{
		tt_cid(i, cid);
		snprintf(line, sizeof(line), "BINF %s ID%s NIpeer%d I4127.0.0.1\n", sid_to_string((sid_t) i), cid, i);
		msg = adc_msg_parse(line, strlen(line));
		if (fs_roster_update(tt_session.roster, msg, tt_clock) != FS_ROSTER_ADDED)
			return 0;
		adc_msg_free(msg);
	}
	memset(&cfg, 0, sizeof(cfg));
	fs_config_defaults(&cfg);
	hub_free(cfg.cache_dir);
	cfg.cache_dir = hub_strdup(TT_DIR);
	hub_free(cfg.transfer_bind_addr);
	cfg.transfer_bind_addr = hub_strdup("127.0.0.1");
	tt_port = tt_free_port();
	cfg.transfer_port = tt_port;
	cfg.download_timeout = 60;
	tt = tt_x_create(&tt_session, &cfg);
	fs_config_free(&cfg);
	return tt != NULL;
}

EXO_SETUP({
	uint8_t root[TTH_SIZE];
	int i;
	for (i = 0; i <= TT_PEERS; i++)
		tt_fds[i] = -1;
	if (!test_net_acquire())
		return 0;
	tt_data = (char*) hub_malloc(TT_SIZE);
	for (i = 0; i < TT_SIZE; i++)
		tt_data[i] = (char) (i * 7 + i / 251);
	tth(tt_data, TT_SIZE, root);
	tth_to_string(root, tt_tth);
	timeout_evt_initialize(&tt_evt, tt_evt_cb, NULL);
	timeout_queue_insert(net_backend_get_timeout_queue(), &tt_evt, 1);
	return 1;
});

EXO_TEARDOWN({
	tt_stop();
	timeout_queue_remove(net_backend_get_timeout_queue(), &tt_evt);
	hub_free(tt_data);
	test_net_release();
	return system("rm -rf " TT_DIR) == 0;
});

/* Time passes on the mount, a second at a time. */
static void tt_wait(int seconds)
{
	while (seconds--)
	{
		tt_clock++;
		tt_x_tick(tt);
	}
}

/* Run the loop until fd has something to read. */
static int tt_readable(int fd)
{
	time_t deadline = time(NULL) + 20;
	char c;
	while (time(NULL) < deadline)
	{
		if (recv(fd, &c, 1, MSG_PEEK | MSG_DONTWAIT) >= 0)
			return 1;
		if (errno != EAGAIN && errno != EINTR)
			return 0;
		net_backend_process();
	}
	return 0;
}

static int tt_expect(int fd, const char* prefix)
{
	char line[256];
	size_t n = 0;
	while (n < sizeof(line) - 1 && tt_readable(fd) && recv(fd, &line[n], 1, 0) == 1)
	{
		if (line[n++] == '\n')
			break;
	}
	line[n] = '\0';
	return !strncmp(line, prefix, strlen(prefix));
}

static int tt_put(int fd, const char* data, size_t len)
{
	time_t deadline = time(NULL) + 20;
	size_t sent = 0;
	while (sent < len && time(NULL) < deadline)
	{
		ssize_t n = send(fd, data + sent, len - sent, MSG_DONTWAIT | MSG_NOSIGNAL);
		if (n > 0)
			sent += (size_t) n;
		else if (errno != EAGAIN)
			return 0;
		net_backend_process();
	}
	return sent == len;
}

/* The peer connects as it was asked to, and announces the file. */
static int tt_deliver_start(int peer, const char* name, size_t size)
{
	struct sockaddr_in addr;
	char cid[SEED_CID_LEN + 1];
	char line[256];
	int fd = socket(AF_INET, SOCK_STREAM, 0);
	memset(&addr, 0, sizeof(addr));
	addr.sin_family = AF_INET;
	addr.sin_port = htons(tt_port);
	addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
	tt_fds[peer] = fd;
	if (tt_ctm_to != (sid_t) peer || connect(fd, (struct sockaddr*) &addr, sizeof(addr)) != 0)
		return 0;
	/* macOS ignores MSG_DONTWAIT in send(), and a send that blocks here waits
	   for the loop this same thread runs. */
	if (net_set_nonblocking(fd, 1) == -1)
		return 0;
	tt_cid(peer, cid);
	if (!tt_put(fd, "CSUP ADBASE ADTIGR\n", 19) || !tt_expect(fd, "CSUP ") || !tt_expect(fd, "CINF "))
		return 0;
	snprintf(line, sizeof(line), "CINF ID%s TO%s\n", cid, tt_token);
	if (!tt_put(fd, line, strlen(line)) || !tt_expect(fd, "CGET file "))
		return 0;
	snprintf(line, sizeof(line), "CSND file %s 0 %lu\n", name, (unsigned long) size);
	return tt_put(fd, line, strlen(line));
}

/* Has the mount hung up on that peer? */
static int tt_hung_up(int peer)
{
	char c;
	return tt_readable(tt_fds[peer]) && recv(tt_fds[peer], &c, 1, MSG_DONTWAIT) <= 0;
}

static void tt_pump_until(const int* flag)
{
	time_t deadline = time(NULL) + 20;
	while (!*flag && time(NULL) < deadline)
		net_backend_process();
}

static char tt_name[SEED_TTH_STR_LEN + 8];

static int tt_want(struct fs_task* task, const char* tth)
{
	memset(task, 0, sizeof(*task));
	snprintf(tt_name, sizeof(tt_name), "TTH/%s", tth);
	return tt_x_want(tt, tth, task);
}

EXO_TEST(fuse_transfer_fetches, {
	struct fs_task task;
	int ok = tt_start() && tt_want(&task, tt_tth) == FS_TASK_PARKED && tt_searches == 1;
	if (ok)
		tt_x_on_search_result(tt, 1, tt_tth, TT_SIZE);
	ok = ok && tt_deliver_start(1, tt_name, TT_SIZE) && tt_put(tt_fds[1], tt_data, TT_SIZE);
	tt_pump_until(&task.done);
	ok = ok && task.done && task.result == 0 && tt_x_peek(tt, tt_tth, NULL);
	tt_stop();
	return ok;
});

/* Junk from the first peer to answer: the next one that offered it is asked, and
   the first not again. */
EXO_TEST(fuse_transfer_junk_goes_to_next_peer, {
	struct fs_task task;
	char* junk = (char*) hub_malloc_zero(TT_SIZE);
	int ok = tt_start() && tt_want(&task, tt_tth) == FS_TASK_PARKED;
	if (ok)
	{
		tt_x_on_search_result(tt, 1, tt_tth, TT_SIZE);
		tt_x_on_search_result(tt, 1, tt_tth, TT_SIZE);
		tt_x_on_search_result(tt, 2, tt_tth, TT_SIZE);
	}
	ok = ok && tt_ctms == 1 && tt_deliver_start(1, tt_name, TT_SIZE) && tt_put(tt_fds[1], junk, TT_SIZE) && tt_hung_up(1);
	ok = ok && !task.done && tt_ctms == 2 && tt_deliver_start(2, tt_name, TT_SIZE) && tt_put(tt_fds[2], tt_data, TT_SIZE);
	tt_pump_until(&task.done);
	ok = ok && task.done && task.result == 0;
	hub_free(junk);
	tt_stop();
	return ok;
});

/* With nobody else to ask, the reader gets EIO when the time is up. */
EXO_TEST(fuse_transfer_only_junk, {
	struct fs_task task;
	char* junk = (char*) hub_malloc_zero(TT_SIZE);
	int ok = tt_start() && tt_want(&task, tt_tth) == FS_TASK_PARKED;
	if (ok)
		tt_x_on_search_result(tt, 1, tt_tth, TT_SIZE);
	ok = ok && tt_deliver_start(1, tt_name, TT_SIZE) && tt_put(tt_fds[1], junk, TT_SIZE) && tt_hung_up(1);
	if (ok)
	{
		tt_wait(20);
		tt_x_on_search_result(tt, 1, tt_tth, TT_SIZE);
	}
	ok = ok && tt_ctms == 1 && !task.done;
	if (ok)
		tt_wait(60);
	ok = ok && task.done && task.result == -EIO;
	hub_free(junk);
	tt_stop();
	return ok;
});

/* A peer that hangs up without the file is passed over within a second. */
EXO_TEST(fuse_transfer_hangup_goes_to_next_peer, {
	struct fs_task task;
	int ok = tt_start() && tt_want(&task, tt_tth) == FS_TASK_PARKED;
	int i;
	if (ok)
	{
		tt_x_on_search_result(tt, 1, tt_tth, TT_SIZE);
		tt_x_on_search_result(tt, 2, tt_tth, TT_SIZE);
	}
	ok = ok && tt_deliver_start(1, tt_name, TT_SIZE);
	if (ok)
	{
		close(tt_fds[1]);
		tt_fds[1] = -1;
		for (i = 0; i < 100 && seed_cc_download_progress(tt_token, NULL); i++)
			net_backend_process();
		tt_wait(1);
	}
	ok = ok && tt_ctms == 2 && tt_ctm_to == 2;
	tt_stop();
	return ok;
});

/* A trickle is dropped for a peer that offers the file too ... */
EXO_TEST(fuse_transfer_trickle_goes_to_next_peer, {
	struct fs_task task;
	int ok = tt_start() && tt_want(&task, tt_tth) == FS_TASK_PARKED;
	if (ok)
	{
		tt_x_on_search_result(tt, 1, tt_tth, TT_SIZE);
		tt_x_on_search_result(tt, 2, tt_tth, TT_SIZE);
	}
	ok = ok && tt_deliver_start(1, tt_name, TT_SIZE) && tt_put(tt_fds[1], tt_data, 100);
	if (ok)
		tt_wait(16);
	ok = ok && tt_hung_up(1) && tt_ctms == 2 && tt_ctm_to == 2;
	tt_stop();
	return ok;
});

/* ... and when the time is up in any case, so it holds nothing any more. */
EXO_TEST(fuse_transfer_trickle_ends_with_the_deadline, {
	struct fs_task task;
	struct seed_cache_stats stats;
	int ok = tt_start() && tt_want(&task, tt_tth) == FS_TASK_PARKED;
	if (ok)
		tt_x_on_search_result(tt, 1, tt_tth, TT_SIZE);
	ok = ok && tt_deliver_start(1, tt_name, TT_SIZE) && tt_put(tt_fds[1], tt_data, 100);
	if (ok)
		tt_wait(30);
	ok = ok && !task.done;
	if (ok)
		tt_wait(31);
	ok = ok && task.done && task.result == -ETIMEDOUT && tt_hung_up(1);
	if (ok)
		seed_cache_get_stats(tt->cache, &stats);
	ok = ok && stats.active_ingests == 0;
	tt_stop();
	return ok;
});

/* A download that gets somewhere is finished for the next reader. */
EXO_TEST(fuse_transfer_good_download_outlives_reader, {
	struct fs_task task;
	int ok = tt_start() && tt_want(&task, tt_tth) == FS_TASK_PARKED;
	int i;
	if (ok)
		tt_x_on_search_result(tt, 1, tt_tth, TT_SIZE);
	ok = ok && tt_deliver_start(1, tt_name, TT_SIZE) && tt_put(tt_fds[1], tt_data, TT_SIZE / 2);
	for (i = 0; ok && i < 20; i++)
		net_backend_process();
	if (ok)
		tt_wait(61);
	ok = ok && task.done && task.result == -ETIMEDOUT;
	ok = ok && tt_want(&task, tt_tth) == FS_TASK_PARKED && tt_ctms == 1
		&& tt_put(tt_fds[1], tt_data + TT_SIZE / 2, TT_SIZE / 2);
	tt_pump_until(&task.done);
	ok = ok && task.done && task.result == 0;
	tt_stop();
	return ok;
});

/* Four downloads without a reader do not keep a fifth from starting. */
EXO_TEST(fuse_transfer_abandoned_downloads_make_room, {
	struct fs_task task;
	char name[SEED_TTH_STR_LEN + 1];
	int ok = tt_start();
	int i;
	for (i = 1; ok && i <= 4; i++)
	{
		snprintf(name, sizeof(name), "%s", TT_MISS);
		name[0] = (char) ('A' + i);
		ok = tt_want(&task, name) == FS_TASK_PARKED;
		tt_x_on_search_result(tt, (sid_t) i, name, TT_SIZE);
		ok = ok && tt_deliver_start(i, tt_name, TT_SIZE) && tt_put(tt_fds[i], tt_data, 100);
		tt_x_abandon(tt, &task);
	}
	ok = ok && tt_want(&task, tt_tth) == FS_TASK_PARKED;
	if (ok)
		tt_x_on_search_result(tt, 5, tt_tth, TT_SIZE);
	ok = ok && tt_hung_up(1) && tt_deliver_start(5, tt_name, TT_SIZE) && tt_put(tt_fds[5], tt_data, TT_SIZE);
	tt_pump_until(&task.done);
	ok = ok && task.done && task.result == 0;
	tt_stop();
	return ok;
});

/* A file list that trickles in is given up with the reader. */
EXO_TEST(fuse_transfer_filelist_trickle, {
	struct fs_task task;
	char cid[SEED_CID_LEN + 1];
	int ok;
	tt_cid(3, cid);
	memset(&task, 0, sizeof(task));
	ok = tt_start() && tt_x_want_filelist(tt, cid, &task) == FS_TASK_PARKED
		&& tt_deliver_start(3, "files.xml.bz2", 5000) && tt_put(tt_fds[3], tt_data, 100);
	if (ok)
		tt_wait(61);
	ok = ok && task.done && task.result == -ETIMEDOUT && tt_hung_up(3);
	tt_stop();
	return ok;
});

/* Not logged in: nobody to ask, so nobody is kept waiting. */
EXO_TEST(fuse_transfer_not_logged_in, {
	struct fs_task task;
	char cid[SEED_CID_LEN + 1];
	int ok = tt_start();
	tt_cid(1, cid);
	tt_session.state = FS_SESSION_CONNECTING;
	ok = ok && tt_want(&task, tt_tth) == -ENOTCONN && tt_x_want_filelist(tt, cid, &task) == -ENOTCONN
		&& tt_x_request_range(tt, cid, tt_tth, 0, 10, tt_token) == -ENOTCONN;
	tt_stop();
	return ok;
});

/* The mount's own tick runs while a hub is silent in the middle of the login. */
EXO_TEST(fuse_session_ticks_before_login, {
	struct fs_config cfg;
	struct fs_session* s;
	struct sockaddr_in addr;
	socklen_t len = sizeof(addr);
	char url[64];
	int hub = socket(AF_INET, SOCK_STREAM, 0);
	time_t until;
	int ok;
	memset(&addr, 0, sizeof(addr));
	addr.sin_family = AF_INET;
	addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
	if (bind(hub, (struct sockaddr*) &addr, sizeof(addr)) != 0 || listen(hub, 1) != 0
		|| getsockname(hub, (struct sockaddr*) &addr, &len) != 0)
		return 0;
	snprintf(url, sizeof(url), "adc://127.0.0.1:%d", (int) ntohs(addr.sin_port));
	memset(&cfg, 0, sizeof(cfg));
	fs_config_defaults(&cfg);
	hub_free(cfg.address);
	cfg.address = hub_strdup(url);
	hub_free(cfg.cache_dir);
	cfg.cache_dir = hub_strdup(TT_DIR);
	s = fs_session_create(&cfg);
	fs_config_free(&cfg);
	if (!s || !fs_session_start(s))
		return 0;
	ok = timeout_evt_is_scheduled(s->tick);
	for (until = time(NULL) + 2; time(NULL) < until; )
		net_backend_process();
	ok = ok && s->state == FS_SESSION_CONNECTING && timeout_evt_is_scheduled(s->tick);
	s->running = 0;
	fs_session_destroy(s);
	close(hub);
	return ok;
});
