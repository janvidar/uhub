#include "system.h"
#include "util/log.h"
#include "util/misc.h"
#include "uhub_limits.h"
#include <sys/stat.h>

EXO_TEST(is_num_0,  { return is_num('0'); });
EXO_TEST(is_num_1,  { return is_num('1'); });
EXO_TEST(is_num_2,  { return is_num('2'); });
EXO_TEST(is_num_3,  { return is_num('3'); });
EXO_TEST(is_num_4,  { return is_num('4'); });
EXO_TEST(is_num_5,  { return is_num('5'); });
EXO_TEST(is_num_6,  { return is_num('6'); });
EXO_TEST(is_num_7,  { return is_num('7'); });
EXO_TEST(is_num_8,  { return is_num('8'); });
EXO_TEST(is_num_9,  { return is_num('9'); });
EXO_TEST(is_num_10, { return !is_num('/'); });
EXO_TEST(is_num_11, { return !is_num(':'); });

EXO_TEST(is_space_1, { return is_space(' '); });
EXO_TEST(is_space_2, { return !is_space('\t'); });
EXO_TEST(is_white_space_1, { return is_white_space(' '); });
EXO_TEST(is_white_space_2, { return is_white_space('\t'); });
EXO_TEST(is_white_space_3, { return !is_white_space('A'); });
EXO_TEST(is_white_space_4, { return !is_white_space('!'); });

EXO_TEST(itoa_1, { return strcmp(uhub_itoa(0), "0") == 0; });
EXO_TEST(itoa_2, { return strcmp(uhub_itoa(1), "1") == 0; });
EXO_TEST(itoa_3, { return strcmp(uhub_itoa(-1), "-1") == 0; });
EXO_TEST(itoa_4, { return strcmp(uhub_itoa(255), "255") == 0; });
EXO_TEST(itoa_5, { return strcmp(uhub_itoa(-3), "-3") == 0; });
EXO_TEST(itoa_6, { return strcmp(uhub_itoa(-2147483647), "-2147483647") == 0; });
EXO_TEST(itoa_7, { return strcmp(uhub_itoa(2147483647), "2147483647") == 0; });
EXO_TEST(itoa_8, { return strcmp(uhub_itoa(-65536), "-65536") == 0; });

EXO_TEST(base32_valid_1,  { return is_valid_base32_char('A'); });
EXO_TEST(base32_valid_2,  { return is_valid_base32_char('B'); });
EXO_TEST(base32_valid_3,  { return is_valid_base32_char('C'); });
EXO_TEST(base32_valid_4,  { return is_valid_base32_char('D'); });
EXO_TEST(base32_valid_5,  { return is_valid_base32_char('E'); });
EXO_TEST(base32_valid_6,  { return is_valid_base32_char('F'); });
EXO_TEST(base32_valid_7,  { return is_valid_base32_char('G'); });
EXO_TEST(base32_valid_8,  { return is_valid_base32_char('H'); });
EXO_TEST(base32_valid_9,  { return is_valid_base32_char('I'); });
EXO_TEST(base32_valid_10, { return is_valid_base32_char('J'); });
EXO_TEST(base32_valid_11, { return is_valid_base32_char('K'); });
EXO_TEST(base32_valid_12, { return is_valid_base32_char('L'); });
EXO_TEST(base32_valid_13, { return is_valid_base32_char('M'); });
EXO_TEST(base32_valid_14, { return is_valid_base32_char('N'); });
EXO_TEST(base32_valid_15, { return is_valid_base32_char('O'); });
EXO_TEST(base32_valid_16, { return is_valid_base32_char('P'); });
EXO_TEST(base32_valid_17, { return is_valid_base32_char('Q'); });
EXO_TEST(base32_valid_18, { return is_valid_base32_char('R'); });
EXO_TEST(base32_valid_19, { return is_valid_base32_char('S'); });
EXO_TEST(base32_valid_20, { return is_valid_base32_char('T'); });
EXO_TEST(base32_valid_21, { return is_valid_base32_char('U'); });
EXO_TEST(base32_valid_22, { return is_valid_base32_char('V'); });
EXO_TEST(base32_valid_23, { return is_valid_base32_char('W'); });
EXO_TEST(base32_valid_24, { return is_valid_base32_char('X'); });
EXO_TEST(base32_valid_25, { return is_valid_base32_char('Y'); });
EXO_TEST(base32_valid_26, { return is_valid_base32_char('Z'); });
EXO_TEST(base32_valid_27, { return is_valid_base32_char('2'); });
EXO_TEST(base32_valid_28, { return is_valid_base32_char('3'); });
EXO_TEST(base32_valid_29, { return is_valid_base32_char('4'); });
EXO_TEST(base32_valid_30, { return is_valid_base32_char('5'); });
EXO_TEST(base32_valid_31, { return is_valid_base32_char('6'); });
EXO_TEST(base32_valid_32, { return is_valid_base32_char('7'); });

EXO_TEST(base32_invalid_1,  { return !is_valid_base32_char('a'); });
EXO_TEST(base32_invalid_2,  { return !is_valid_base32_char('b'); });
EXO_TEST(base32_invalid_3,  { return !is_valid_base32_char('c'); });
EXO_TEST(base32_invalid_4,  { return !is_valid_base32_char('d'); });
EXO_TEST(base32_invalid_5,  { return !is_valid_base32_char('e'); });
EXO_TEST(base32_invalid_6,  { return !is_valid_base32_char('f'); });
EXO_TEST(base32_invalid_7,  { return !is_valid_base32_char('g'); });
EXO_TEST(base32_invalid_8,  { return !is_valid_base32_char('h'); });
EXO_TEST(base32_invalid_9,  { return !is_valid_base32_char('i'); });
EXO_TEST(base32_invalid_10, { return !is_valid_base32_char('j'); });
EXO_TEST(base32_invalid_11, { return !is_valid_base32_char('k'); });
EXO_TEST(base32_invalid_12, { return !is_valid_base32_char('l'); });
EXO_TEST(base32_invalid_13, { return !is_valid_base32_char('m'); });
EXO_TEST(base32_invalid_14, { return !is_valid_base32_char('n'); });
EXO_TEST(base32_invalid_15, { return !is_valid_base32_char('o'); });
EXO_TEST(base32_invalid_16, { return !is_valid_base32_char('p'); });
EXO_TEST(base32_invalid_17, { return !is_valid_base32_char('q'); });
EXO_TEST(base32_invalid_18, { return !is_valid_base32_char('r'); });
EXO_TEST(base32_invalid_19, { return !is_valid_base32_char('s'); });
EXO_TEST(base32_invalid_20, { return !is_valid_base32_char('t'); });
EXO_TEST(base32_invalid_21, { return !is_valid_base32_char('u'); });
EXO_TEST(base32_invalid_22, { return !is_valid_base32_char('v'); });
EXO_TEST(base32_invalid_23, { return !is_valid_base32_char('w'); });
EXO_TEST(base32_invalid_24, { return !is_valid_base32_char('x'); });
EXO_TEST(base32_invalid_25, { return !is_valid_base32_char('y'); });
EXO_TEST(base32_invalid_26, { return !is_valid_base32_char('z'); });
EXO_TEST(base32_invalid_27, { return !is_valid_base32_char('0'); });
EXO_TEST(base32_invalid_28, { return !is_valid_base32_char('1'); });
EXO_TEST(base32_invalid_29, { return !is_valid_base32_char('8'); });
EXO_TEST(base32_invalid_30, { return !is_valid_base32_char('9'); });
EXO_TEST(base32_invalid_31, { return !is_valid_base32_char('@'); });

EXO_TEST(utf8_valid_1, { return is_valid_utf8("abcdefghijklmnopqrstuvwxyz"); });
EXO_TEST(utf8_valid_2, { return is_valid_utf8("ABCDEFGHIJKLMNOPQRSTUVWXYZ"); });
EXO_TEST(utf8_valid_3, { return is_valid_utf8("0123456789"); });

static const char test_utf_seq_1[] = { 0x65, 0x00 }; // valid
static const char test_utf_seq_2[] = { 0xD8, 0x00 }; // invalid
static const char test_utf_seq_3[] = { 0x24, 0x00 }; // valid
static const char test_utf_seq_4[] = { 0xC2, 0x24, 0x00}; // invalid
static const char test_utf_seq_5[] = { 0xC2, 0xA2, 0x00}; // valid
static const char test_utf_seq_6[] = { 0xE2, 0x82, 0xAC, 0x00}; // valid
static const char test_utf_seq_7[] = { 0xC2, 0x32, 0x00}; // invalid
static const char test_utf_seq_8[] = { 0xE2, 0x82, 0x32, 0x00}; // invalid
static const char test_utf_seq_9[] = { 0xE2, 0x32, 0x82, 0x00}; // invalid
static const char test_utf_seq_10[] = { 0xF0, 0x9F, 0x98, 0x81, 0x00}; // valid

EXO_TEST(utf8_valid_4, { return is_valid_utf8(test_utf_seq_1); });
EXO_TEST(utf8_valid_5, { return !is_valid_utf8(test_utf_seq_2); });
EXO_TEST(utf8_valid_6, { return is_valid_utf8(test_utf_seq_3); });
EXO_TEST(utf8_valid_7, { return !is_valid_utf8(test_utf_seq_4); });
EXO_TEST(utf8_valid_8, { return is_valid_utf8(test_utf_seq_5); });
EXO_TEST(utf8_valid_9, { return is_valid_utf8(test_utf_seq_6); });
EXO_TEST(utf8_valid_10, { return !is_valid_utf8(test_utf_seq_7); });
EXO_TEST(utf8_valid_11, { return !is_valid_utf8(test_utf_seq_8); });
EXO_TEST(utf8_valid_12, { return !is_valid_utf8(test_utf_seq_9); });
EXO_TEST(utf8_valid_13, { return is_valid_utf8(test_utf_seq_10); });

// Limits of utf-8
static const char test_utf_seq_11[] = { 0x7F, 0x00 }; // valid last 7-bit character
static const char test_utf_seq_12[] = { 0x80, 0x00 }; // invalid truncated string
static const char test_utf_seq_13[] = { 0xBF, 0x00 }; // invalid truncated string
static const char test_utf_seq_14[] = { 0xC0, 0x80, 0x00 }; // invalid out of 2 bytes range
static const char test_utf_seq_15[] = { 0xC1, 0x7F, 0x00 }; // invalid out of 2 bytes range
static const char test_utf_seq_16[] = { 0xC2, 0x00 }; // invalid truncated string
static const char test_utf_seq_17[] = { 0xC2, 0x80, 0x00 }; // valid
static const char test_utf_seq_18[] = { 0xDF, 0xBF, 0x00 }; // valid
static const char test_utf_seq_19[] = { 0xE0, 0x80, 0x80, 0x00 }; // invalid out of 3 bytes range
static const char test_utf_seq_20[] = { 0xE0, 0x9F, 0xBF, 0x00 }; // invalid out of 3 bytes range
static const char test_utf_seq_21[] = { 0xE0, 0x00 }; // invalid truncated string
static const char test_utf_seq_22[] = { 0xE0, 0xA0, 0x00 }; // invalid truncated string
static const char test_utf_seq_23[] = { 0xE0, 0xA0, 0x80, 0x00 }; // valid
static const char test_utf_seq_24[] = { 0xEC, 0x9F, 0xBF, 0x00 }; // valid
static const char test_utf_seq_25[] = { 0xED, 0xA0, 0x80, 0x00 }; // invalid surrogate
static const char test_utf_seq_26[] = { 0xED, 0xBF, 0xBF, 0x00 }; // invalid surrogate
static const char test_utf_seq_27[] = { 0xEF, 0x80, 0x80, 0x00 }; // valid
static const char test_utf_seq_28[] = { 0xEF, 0xBF, 0xBF, 0x00 }; // valid
static const char test_utf_seq_29[] = { 0xF0, 0x80, 0x80, 0x80, 0x00 }; // invalid out of 4 bytes range
static const char test_utf_seq_30[] = { 0xF0, 0x8F, 0xBF, 0xBF, 0x00 }; // invalid out of 4 bytes range
static const char test_utf_seq_31[] = { 0xF0, 0x00 }; // invalid truncated string
static const char test_utf_seq_32[] = { 0xF0, 0x90, 0x00 }; // invalid truncated string
static const char test_utf_seq_33[] = { 0xF0, 0x90, 0x80, 0x00 }; // invalid truncated string
static const char test_utf_seq_34[] = { 0xF0, 0x90, 0x80, 0x80, 0x00 }; // valid
static const char test_utf_seq_35[] = { 0xF4, 0x8F, 0xBF, 0xBF, 0x00 }; // valid
static const char test_utf_seq_36[] = { 0xF4, 0x90, 0x80, 0x80, 0x00 }; // invalid out of 4 bytes range
static const char test_utf_seq_37[] = { 0xFF, 0xBF, 0xBF, 0xBF, 0x00 }; // invalid out of 4 bytes range

EXO_TEST(utf8_valid_14, { return is_valid_utf8(test_utf_seq_11); });
EXO_TEST(utf8_valid_15, { return !is_valid_utf8(test_utf_seq_12); });
EXO_TEST(utf8_valid_16, { return !is_valid_utf8(test_utf_seq_13); });
EXO_TEST(utf8_valid_17, { return !is_valid_utf8(test_utf_seq_14); });
EXO_TEST(utf8_valid_18, { return !is_valid_utf8(test_utf_seq_15); });
EXO_TEST(utf8_valid_19, { return !is_valid_utf8(test_utf_seq_16); });
EXO_TEST(utf8_valid_20, { return is_valid_utf8(test_utf_seq_17); });
EXO_TEST(utf8_valid_21, { return is_valid_utf8(test_utf_seq_18); });
EXO_TEST(utf8_valid_22, { return !is_valid_utf8(test_utf_seq_19); });
EXO_TEST(utf8_valid_23, { return !is_valid_utf8(test_utf_seq_20); });
EXO_TEST(utf8_valid_24, { return !is_valid_utf8(test_utf_seq_21); });
EXO_TEST(utf8_valid_25, { return !is_valid_utf8(test_utf_seq_22); });
EXO_TEST(utf8_valid_26, { return is_valid_utf8(test_utf_seq_23); });
EXO_TEST(utf8_valid_27, { return is_valid_utf8(test_utf_seq_24); });
EXO_TEST(utf8_valid_28, { return !is_valid_utf8(test_utf_seq_25); });
EXO_TEST(utf8_valid_29, { return !is_valid_utf8(test_utf_seq_26); });
EXO_TEST(utf8_valid_30, { return is_valid_utf8(test_utf_seq_27); });
EXO_TEST(utf8_valid_31, { return is_valid_utf8(test_utf_seq_28); });
EXO_TEST(utf8_valid_32, { return !is_valid_utf8(test_utf_seq_29); });
EXO_TEST(utf8_valid_33, { return !is_valid_utf8(test_utf_seq_30); });
EXO_TEST(utf8_valid_34, { return !is_valid_utf8(test_utf_seq_31); });
EXO_TEST(utf8_valid_35, { return !is_valid_utf8(test_utf_seq_32); });
EXO_TEST(utf8_valid_36, { return !is_valid_utf8(test_utf_seq_33); });
EXO_TEST(utf8_valid_37, { return is_valid_utf8(test_utf_seq_34); });
EXO_TEST(utf8_valid_38, { return is_valid_utf8(test_utf_seq_35); });
EXO_TEST(utf8_valid_39, { return !is_valid_utf8(test_utf_seq_36); });
EXO_TEST(utf8_valid_40, { return !is_valid_utf8(test_utf_seq_37); });

static const unsigned char base32_decode_raw[24] = {
	0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77,
	0x88, 0x99, 0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF,
	0x01, 0x23, 0x45, 0x67, 0x89, 0xAB, 0xCD, 0xEF
};

EXO_TEST(base32_roundtrip_1, {
	char enc[40];
	unsigned char dec[24];
	memset(enc, 0, sizeof(enc));
	base32_encode(base32_decode_raw, 24, enc);
	base32_decode(enc, dec, 24);
	return memcmp(dec, base32_decode_raw, 24) == 0;
});

EXO_TEST(base32_decode_len_zero, {
	char enc[40];
	unsigned char dec[8];
	memset(enc, 0, sizeof(enc));
	memset(dec, 0xA5, sizeof(dec));
	base32_encode(base32_decode_raw, 24, enc);
	base32_decode(enc, dec, 0);
	for (size_t k = 0; k < sizeof(dec); k++)
		if (dec[k] != 0xA5) return 0;
	return 1;
});

EXO_TEST(base32_decode_len_one, {
	char enc[40];
	unsigned char dec[8];
	memset(enc, 0, sizeof(enc));
	memset(dec, 0xA5, sizeof(dec));
	base32_encode(base32_decode_raw, 24, enc);
	base32_decode(enc, dec, 1);
	if (dec[0] != base32_decode_raw[0]) return 0;
	for (size_t k = 1; k < sizeof(dec); k++)
		if (dec[k] != 0xA5) return 0;
	return 1;
});

/* parse_duration_seconds: bare seconds and s/m/h/d unit suffixes. */
static int dur_ok(const char* s, int expect)
{
	int v = -1;
	return parse_duration_seconds(s, &v) == 0 && v == expect;
}
static int dur_bad(const char* s)
{
	int v = 0;
	return parse_duration_seconds(s, &v) == -1;
}
EXO_TEST(dur_seconds_bare, { return dur_ok("3600", 3600); });
EXO_TEST(dur_seconds_unit, { return dur_ok("45s", 45); });
EXO_TEST(dur_minutes,      { return dur_ok("30m", 1800); });
EXO_TEST(dur_hours,        { return dur_ok("12h", 43200); });
EXO_TEST(dur_days,         { return dur_ok("7d", 604800); });
EXO_TEST(dur_zero,         { return dur_ok("0", 0); });
EXO_TEST(dur_leading_ws,   { return dur_ok("  60m", 3600); });
EXO_TEST(dur_bad_empty,    { return dur_bad(""); });
EXO_TEST(dur_bad_unit,     { return dur_bad("10y"); });
EXO_TEST(dur_bad_trailing, { return dur_bad("10mm"); });
EXO_TEST(dur_bad_nonnum,   { return dur_bad("abc"); });
EXO_TEST(dur_bad_negative, { return dur_bad("-5"); });

/* uhub_strlcpy: always terminates, never writes past dstsize, and reports the
   source length so the caller can spot a truncation. */
static int slc(const char* src, size_t dstsize, const char* expect, size_t expect_ret)
{
	char buf[16];
	size_t ret;

	memset(buf, 'x', sizeof(buf));
	ret = uhub_strlcpy(buf, src, dstsize);
	if (ret != expect_ret)
		return 0;
	if (strcmp(buf, expect))
		return 0;
	/* Nothing beyond the buffer we were handed may have been touched. */
	for (size_t k = dstsize; k < sizeof(buf); k++)
		if (buf[k] != 'x') return 0;
	return 1;
}

EXO_TEST(strlcpy_fits,       { return slc("abc", 8, "abc", 3); });
EXO_TEST(strlcpy_exact,      { return slc("abc", 4, "abc", 3); });
EXO_TEST(strlcpy_truncates,  { return slc("abcdef", 4, "abc", 6); });
EXO_TEST(strlcpy_empty_src,  { return slc("", 8, "", 0); });
EXO_TEST(strlcpy_one_byte,   { return slc("abc", 1, "", 3); });
EXO_TEST(strlcpy_zero_size,  {
	char buf[4];
	memset(buf, 'x', sizeof(buf));
	return uhub_strlcpy(buf, "abc", 0) == 3 && buf[0] == 'x';
});

/* --- the log verbosity gate ---------------------------------------------- */

/*
 * hub_log_enabled() is what lets a caller skip formatting a message nobody
 * will see -- a hex dump of a chunk of transfer body, in particular. It must
 * agree exactly with what hub_log() would decide to print, which is a strict
 * "level below the threshold".
 */
EXO_TEST(log_enabled_matches_the_threshold, {
	int restore = 4; /* the library default, and what the suite runs at */
	int ok = 1;

	hub_set_log_verbosity(log_info);
	ok = ok && hub_log_enabled(log_user);       /* 3 < 4 */
	ok = ok && !hub_log_enabled(log_info);      /* 4 < 4 is false */
	ok = ok && !hub_log_enabled(log_protocol);

	hub_set_log_verbosity(log_protocol + 1);
	ok = ok && hub_log_enabled(log_protocol);   /* what -t turns on */
	ok = ok && hub_log_enabled(log_fatal);

	hub_set_log_verbosity(0);
	ok = ok && !hub_log_enabled(log_fatal);     /* -q silences everything */

	hub_set_log_verbosity(restore);
	return ok;
});

/* -- file_read_lines ------------------------------------------------------ */

#define FRL_FILE "test_misc_lines.txt"

struct frl_seen
{
	int lines;
	size_t bytes;
	char last[32];
};

static int frl_line(char* line, int count, void* ptr)
{
	struct frl_seen* seen = (struct frl_seen*) ptr;
	(void) count;
	if (!strcmp(line, "stop"))
		return -1;
	seen->lines++;
	seen->bytes += strlen(line);
	snprintf(seen->last, sizeof(seen->last), "%.31s", line);
	return 0;
}

static int frl_read(const char* data, size_t length, struct frl_seen* seen)
{
	FILE* f = fopen(FRL_FILE, "wb");
	int ret;
	memset(seen, 0, sizeof(*seen));
	if (!f)
		return -100;
	fwrite(data, 1, length, f);
	fclose(f);
	ret = file_read_lines(FRL_FILE, seen, frl_line);
	remove(FRL_FILE);
	return ret;
}

EXO_TEST(file_read_lines_small, {
	struct frl_seen seen;
	return frl_read("a\n\nbc", 5, &seen) == 3 && seen.lines == 2 && !strcmp(seen.last, "bc");
});

EXO_TEST(file_read_lines_empty, {
	struct frl_seen seen;
	return frl_read("", 0, &seen) == 0 && seen.lines == 0;
});

EXO_TEST(file_read_lines_missing, {
	struct frl_seen seen;
	remove(FRL_FILE);
	return file_read_lines(FRL_FILE, &seen, frl_line) == -2;
});

/* Every line of a file many times the old 64 KiB, none cut in two. */
EXO_TEST(file_read_lines_large, {
	const int n = 40000;
	struct frl_seen seen;
	char* data = (char*) malloc(n * 11 + 1);
	int i;
	int ok;
	for (i = 0; i < n; i++)
		snprintf(data + i * 11, 12, "line %05d\n", i);
	ok = frl_read(data, n * 11, &seen) > 0
		&& seen.lines == n && seen.bytes == (size_t) n * 10 && !strcmp(seen.last, "line 39999");
	free(data);
	return ok;
});

/* Around the size of the first read, where the buffer has to grow. */
EXO_TEST(file_read_lines_buffer_edges, {
	size_t length;
	char* data = (char*) malloc(2 * MAX_RECV_BUF + 8);
	int ok = 1;
	memset(data, 'x', 2 * MAX_RECV_BUF + 8);
	for (length = MAX_RECV_BUF - 3; length <= MAX_RECV_BUF + 3; length++)
	{
		struct frl_seen seen;
		ok = ok && frl_read(data, length, &seen) == 1 && seen.bytes == length;
		ok = ok && frl_read(data, length + MAX_RECV_BUF, &seen) == 1 && seen.bytes == length + MAX_RECV_BUF;
	}
	free(data);
	return ok;
});

EXO_TEST(file_read_lines_handler_error, {
	struct frl_seen seen;
	return frl_read("a\nstop\nb\n", 9, &seen) == -1 && seen.lines == 1;
});

/* A NUL would end the text early and leave out what follows it. */
EXO_TEST(file_read_lines_nul_refused, {
	struct frl_seen seen;
	return frl_read("a\n\0\nb\n", 6, &seen) == -1 && seen.lines == 0;
});

/* The mode a file is created with, whatever the umask would add to it. */
#define FCP_FILE "test_misc_private.tmp"

static int fcp_mode(mode_t mask)
{
	struct stat st;
	mode_t before = umask(mask);
	file_create_private(FCP_FILE, 0600);
	umask(before);
	return stat(FCP_FILE, &st) == 0 ? (int) (st.st_mode & 0777) : -1;
}

EXO_TEST(file_create_private_new, {
	int ok;
	remove(FCP_FILE);
	ok = fcp_mode(0) == 0600 && !file_is_world_readable(FCP_FILE);
	remove(FCP_FILE);
	return ok;
});

/* A file the administrator has set up is left alone, content and mode. */
EXO_TEST(file_create_private_existing, {
	struct stat st;
	FILE* f;
	int ok;
	remove(FCP_FILE);
	f = fopen(FCP_FILE, "w");
	if (!f)
		return 0;
	fputs("kept", f);
	fclose(f);
	chmod(FCP_FILE, 0644);
	ok = fcp_mode(0) == 0644 && file_is_world_readable(FCP_FILE)
		&& stat(FCP_FILE, &st) == 0 && st.st_size == 4;
	remove(FCP_FILE);
	return ok;
});

/* The names SQLite gives a meaning of its own are not files to create. */
EXO_TEST(file_create_private_not_a_path, {
	struct stat st;
	file_create_private(NULL, 0600);
	file_create_private("", 0600);
	file_create_private(":memory:", 0600);
	file_create_private("file:test_misc_uri.tmp", 0600);
	return stat(":memory:", &st) != 0 && stat("file:test_misc_uri.tmp", &st) != 0;
});

EXO_TEST(misc_rename_replaces, {
	const char* from = "misc_rename_from.tmp";
	const char* to = "misc_rename_to.tmp";
	char buf[8] = { 0 };
	FILE* f;
	int ok;

	f = fopen(to, "w");
	if (!f) return 0;
	fputs("old", f);
	fclose(f);
	f = fopen(from, "w");
	if (!f) return 0;
	fputs("new", f);
	fclose(f);

	ok = uhub_rename(from, to) == 0;
	f = fopen(to, "r");
	ok = f && fgets(buf, sizeof(buf), f) && strcmp(buf, "new") == 0 && ok;
	if (f) fclose(f);
	errno = 0;
	ok = uhub_rename(from, to) == -1 && errno == ENOENT && ok;
	unlink(to);
	return ok;
});
