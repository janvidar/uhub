#include "system.h"
#include "util/memory.h"

/*
 * The window a large file is read through. stream.c is compiled in here a second
 * time, under other names, with the request to the peer replaced: the test is
 * the peer.
 */
#define fs_stream_open     ts_open
#define fs_stream_close    ts_close
#define fs_stream_token    ts_token
#define fs_stream_abandon  ts_abandon
#define fs_stream_abort    ts_abort
#define fs_stream_expired  ts_expired
#define fs_stream_on_body  ts_on_body
#define fs_stream_on_done  ts_on_done
#define fs_stream_read     ts_read
#define fs_transfer_request_range ts_request_range
#define fs_transfer_complete_task ts_complete_task
#include "fuse/stream.c"

#define TS_SIZE (64 * 1024 * 1024)

static char ts_body[FS_STREAM_WINDOW];
static int ts_dummy;

int ts_request_range(struct fs_transfer* t, const char* cid, const char* tth,
	uint64_t start, uint64_t len, char out_token[SEED_TOKEN_MAX + 1])
{
	(void) t; (void) cid; (void) tth; (void) start; (void) len;
	strcpy(out_token, "tok");
	return 0;
}

void ts_complete_task(struct fs_transfer* t, struct fs_task* task, int result)
{
	(void) t; (void) task; (void) result;
}

static struct fs_stream* ts_start(void)
{
	return ts_open((struct fs_transfer*) &ts_dummy, "TTH", "CID", TS_SIZE);
}

/* Read one byte at offset: -1 when it has to be fetched first. */
static int ts_byte(struct fs_stream* s, uint64_t offset)
{
	struct fs_task task;
	char c;
	int got;
	int result;
	memset(&task, 0, sizeof(task));
	result = ts_read(s, offset, &c, 1, &task, &got);
	if (result == FS_TASK_PARKED)
	{
		ts_abandon(s, &task);
		return -1;
	}
	return (result == 0 && got == 1) ? (unsigned char) c : -2;
}

/* The window from offset, filled with c. */
static int ts_fetch(struct fs_stream* s, uint64_t offset, char c)
{
	if (ts_byte(s, offset) != -1)
		return 0;
	memset(ts_body, c, sizeof(ts_body));
	if (!ts_on_body(s, offset, ts_body, (size_t) (s->want_end - s->want_start)))
		return 0;
	ts_on_done(s, 1);
	return ts_byte(s, offset) == c;
}

EXO_TEST(fuse_stream_reads_window, {
	struct fs_stream* s = ts_start();
	int ok = ts_fetch(s, 0, 'a') && ts_byte(s, 100) == 'a';
	ts_close(s);
	return ok;
});

/* A seek starts a request that overwrites the window. While it runs, and after
   it was given up half way, the old range is not there any more. */
EXO_TEST(fuse_stream_failed_seek_drops_window, {
	struct fs_stream* s = ts_start();
	int during;
	int after;
	if (!ts_fetch(s, 0, 'a') || ts_byte(s, 32 * 1024 * 1024) != -1)
		return 0;
	memset(ts_body, 'b', 4096);
	ts_on_body(s, 32 * 1024 * 1024, ts_body, 4096);
	during = ts_byte(s, 10);
	ts_abort(s, -EIO);
	after = ts_byte(s, 10);
	ts_close(s);
	return during == -1 && after == -1;
});
