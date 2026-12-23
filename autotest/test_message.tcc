#include "util/memory.h"
#include "adc/message.h"
#include "core/user.h"
#include "util/credentials.h"
static struct hub_user* g_user = 0;
static const char* test_string1 = "IINF AAfoo BBbar CCwhat\n";
static const char* test_string2 = "BMSG AAAB Hello\\sWorld!\n";
static const char* test_string3 = "BINF AAAB IDAN7ZMSLIEBL53OPTM7WXGSTXUS3XOY6KQS5LBGX NIFriend DEstuff SL3 SS0 SF0 VEQuickDC/0.4.17 US6430 SUADC0,TCP4,UDP4 I4127.0.0.1 HO5 HN1 AW\n";
static const char* test_string4 = "BMSG AAAB\n";
static const char* test_string5 = "BMSG AAAB \n";

static void create_test_user()
{
	if (g_user)
		return;

	g_user = (struct hub_user*) malloc(sizeof(struct hub_user));
	memset(g_user, 0, sizeof(struct hub_user));
	memcpy(g_user->id.nick, "exotic-tester", 13);
	g_user->id.sid = 1;
}

EXO_TEST(adc_message_first, {
	create_test_user();	
	return g_user != 0;
});

EXO_TEST(adc_message_parse_1, {
	struct adc_message* msg = adc_msg_create("IMSG Hello\\sWorld!");
	int ok = msg != NULL;
	adc_msg_free(msg);
	return ok;
});

EXO_TEST(adc_message_parse_2, {
	struct adc_message* msg = adc_msg_create(test_string2);
	int ok = (msg != NULL);
	adc_msg_free(msg);
	return ok;
});

EXO_TEST(adc_message_parse_3, {
	struct adc_message* msg = adc_msg_parse_verify(g_user, "BMSG AAAB Hello\\sWorld!", 23);
	int ok = msg != NULL;
	adc_msg_free(msg);
	return ok;
});

EXO_TEST(adc_message_parse_4, {
	struct adc_message* msg = adc_msg_parse_verify(g_user, "BMSG AAAC Hello\\sWorld!", 23);
	return msg == NULL;
});

/* #131: "AAAA" parses to SID 0, the hub's own. A message claiming it is
   refused in every context that carries a source, whoever sends it. */
static int spoof_hub_refused(const char* line)
{
	struct adc_message* msg = adc_msg_parse_verify(g_user, line, strlen(line));
	adc_msg_free(msg);
	return msg == NULL;
}

EXO_TEST(adc_message_hub_sid_spoof_b, { return spoof_hub_refused("BMSG AAAA Hello\n"); });
EXO_TEST(adc_message_hub_sid_spoof_binf, { return spoof_hub_refused("BINF AAAA NIhub\n"); });
EXO_TEST(adc_message_hub_sid_spoof_d, { return spoof_hub_refused("DMSG AAAA AAAB Hello\n"); });
EXO_TEST(adc_message_hub_sid_spoof_e, { return spoof_hub_refused("EMSG AAAA AAAB Hello\n"); });
EXO_TEST(adc_message_hub_sid_spoof_f, { return spoof_hub_refused("FSCH AAAA +TCP4 ANfoo\n"); });

/* An unrestricted bot may speak for other users, but not for the hub. */
EXO_TEST(adc_message_hub_sid_spoof_unrestricted, {
	enum auth_credentials saved = g_user->credentials;
	int ok;
	g_user->credentials = auth_cred_ubot;
	ok = spoof_hub_refused("BMSG AAAA Hello\n");
	if (ok)
	{
		struct adc_message* other = adc_msg_parse_verify(g_user, "BMSG AAAC Hello\n", 16);
		ok = other != NULL;
		adc_msg_free(other);
	}
	g_user->credentials = saved;
	return ok;
});

/* A user's own SID still goes through in every context. */
EXO_TEST(adc_message_own_sid_all_contexts, {
	const char* lines[] = { "BMSG AAAB Hello\n", "DMSG AAAB AAAC Hello\n",
		"EMSG AAAB AAAC Hello\n", "FSCH AAAB +TCP4 ANfoo\n", NULL };
	int i;
	for (i = 0; lines[i]; i++)
	{
		struct adc_message* msg = adc_msg_parse_verify(g_user, lines[i], strlen(lines[i]));
		if (!msg)
			return 0;
		adc_msg_free(msg);
	}
	return 1;
});

/* Contexts without a source (I, H) have nothing to check. */
EXO_TEST(adc_message_no_source_context, {
	struct adc_message* msg = adc_msg_parse_verify(g_user, "HSUP ADBASE\n", 12);
	int ok = msg != NULL && !adc_msg_has_source(msg);
	adc_msg_free(msg);
	return ok;
});

EXO_TEST(adc_message_parse_5, {
	struct adc_message* msg = adc_msg_parse_verify(g_user, "BMSG AAAB Hello\\sWorld!\n", 24);
	int ok = msg != NULL;
	adc_msg_free(msg);
	return ok;
});

EXO_TEST(adc_message_parse_6, {
	struct adc_message* msg = adc_msg_parse_verify(g_user, "FMSG AAAB +TCP4 Hello\\sWorld!\n", 30);
	int ok = msg != NULL;
	adc_msg_free(msg);
	return ok;
});

EXO_TEST(adc_message_parse_7, {
	struct adc_message* msg = adc_msg_parse_verify(g_user, "FMSG AAAB -TCP4 Hello\\sWorld!\n", 30);
	int ok = msg != NULL;
	adc_msg_free(msg);
	return ok;
});

EXO_TEST(adc_message_parse_8, {
	struct adc_message* msg = adc_msg_parse_verify(g_user, "FMSG AAAB +TCP4+UDP4 Hello\\sWorld!\n", 35);
	int ok = msg != NULL;
	adc_msg_free(msg);
	return ok;
});

EXO_TEST(adc_message_parse_9, {
	struct adc_message* msg = adc_msg_parse_verify(g_user, "FMSG AAAB +TCP4-UDP4 Hello\\sWorld!\n", 35);
	int ok = msg != NULL;
	adc_msg_free(msg);
	return ok;
});

EXO_TEST(adc_message_parse_10, {
	struct adc_message* msg = adc_msg_parse_verify(g_user, "FMSG AAAB -TCP4-UDP4 Hello\\sWorld!\n", 35);
	int ok = msg != NULL;
	adc_msg_free(msg);
	return ok;
});

EXO_TEST(adc_message_parse_11, {
	struct adc_message* msg = adc_msg_parse_verify(g_user, "FMSG AAAB Hello\\sWorld!\n", 24);
	return msg == NULL;
});

EXO_TEST(adc_message_parse_12, {
	struct adc_message* msg = adc_msg_parse_verify(g_user, "FMSG AAAB  Hello\\sWorld!\n", 25);
	return msg == NULL;
});

EXO_TEST(adc_message_parse_13, {
	struct adc_message* msg = adc_msg_parse_verify(g_user, "FMSG AAAB +jalla Hello\\sWorld!\n", 31);
	return msg == NULL;
});

EXO_TEST(adc_message_parse_14, {
	struct adc_message* msg = adc_msg_parse_verify(g_user, "FMSG AAAB +jall Hello\\sWorld!\n", 30);
	int ok = msg != NULL;
	adc_msg_free(msg);
	return ok;
});

EXO_TEST(adc_message_parse_15, {
	struct adc_message* msg = adc_msg_parse_verify(g_user, "FMSG AAAB +TCP4 Hello\\sWorld!\n", 30);
	int ok = msg != NULL;
	adc_msg_free(msg);
	return ok;
});

EXO_TEST(adc_message_parse_16, {
	struct adc_message* msg = adc_msg_parse_verify(g_user, "BMSG AAAB Hello\\sWorld!\n", 24);
	int ok = msg != NULL;
	adc_msg_free(msg);
	return ok;
});

EXO_TEST(adc_message_parse_17, {
	struct adc_message* msg = adc_msg_parse_verify(g_user, "BMSG aaab Hello\\sWorld!\n", 24);
	return msg == NULL;
});

EXO_TEST(adc_message_parse_18, {
	struct adc_message* msg = adc_msg_parse_verify(g_user, "DMSG AAAB AAAC Hello\\sthere!\n", 29);
	int ok = msg != NULL;
	adc_msg_free(msg);
	return ok;
});

EXO_TEST(adc_message_parse_19, {
	struct adc_message* msg = adc_msg_parse_verify(g_user, "DMSG AAAC AAAB Hello\\sthere!\n", 29);
	return msg == NULL;
});

EXO_TEST(adc_message_parse_20, {
	struct adc_message* msg = adc_msg_parse_verify(g_user, "EMSG AAAB AAAC Hello\\sthere!\n", 29);
	int ok = msg != NULL;
	adc_msg_free(msg);
	return ok;
});

EXO_TEST(adc_message_parse_21, {
	struct adc_message* msg = adc_msg_parse_verify(g_user, "EMSG AAAC AAAB Hello\\sthere!\n", 29);
	return msg == NULL;
});

EXO_TEST(adc_message_parse_22, {
	struct adc_message* msg = adc_msg_parse_verify(g_user, "\n", 0);
	return msg == NULL;
});

EXO_TEST(adc_message_parse_23, {
        struct adc_message* msg = adc_msg_parse_verify(g_user, "\r\n", 1);
        return msg == NULL;
});

EXO_TEST(adc_message_parse_24, {
        struct adc_message* msg = adc_msg_parse_verify(g_user, "EMSG AAAC\0AAAB Hello\\sthere!\n", 29);
        return msg == NULL;
});

/* Truncated F-type message ending on a feature cast sign byte must not OOB-read. */
EXO_TEST(adc_message_parse_25, {
        struct adc_message* msg = adc_msg_parse_verify(g_user, "FMSG AAAB +TCP4+", 16);
        return msg == NULL;
});

/* Truncated F-type message with partial 4-byte feature must not OOB-read. */
EXO_TEST(adc_message_parse_26, {
        struct adc_message* msg = adc_msg_parse_verify(g_user, "FMSG AAAB +TCP", 14);
        return msg == NULL;
});

/* A line shorter than a 4-byte prefix+command must not OOB-read on FOURCC. */
EXO_TEST(adc_message_parse_27, {
        struct adc_message* msg = adc_msg_parse_verify(g_user, "EMS", 3);
        return msg == NULL;
});

/*
 * adc_msg_terminate() used to dereference cache[length - 1] without
 * checking length, so calling terminate on a zero-length message read
 * one byte before the heap allocation. Construct one and terminate it.
 */
EXO_TEST(adc_message_terminate_empty, {
        struct adc_message* msg = adc_msg_construct(0, 0);
        if (!msg) return 0;
        adc_msg_terminate(msg);
        int ok = msg->length == 1 && msg->cache[0] == '\n';
        adc_msg_free(msg);
        return ok;
});

/*
 * adc_msg_get_arg_offset() returns -1 for messages whose prefix byte is
 * not in {U,C,I,H,B,F,D,E}. Helpers used to forward that -1 straight
 * into &cmd->cache[arg_offset], reading one or two bytes before the
 * heap allocation. Construct a message with prefix 'Z' (FOURCC
 * 0x5A5A5A5A, "ZZZZ") so adc_msg_get_arg_offset returns -1, and verify
 * that each helper returns cleanly without OOB-reading.
 *
 * NOTE: all four FOURCC bytes are 'Z' on purpose. A FOURCC with trailing
 * zero bytes (e.g. 0x5A000000) would embed NULs in the cache, making
 * length != strlen(cache) and tripping ADC_MSG_ASSERT in debug builds -
 * a state the parser never produces, so it would only be a test artifact.
 */
EXO_TEST(adc_message_unknown_prefix_has_named, {
        struct adc_message* msg = adc_msg_construct(0x5A5A5A5A, 8);
        int ok;
        if (!msg) return 0;
        ok = adc_msg_has_named_argument(msg, "NI") == 0;
        adc_msg_free(msg);
        return ok;
});

EXO_TEST(adc_message_unknown_prefix_get_named, {
        struct adc_message* msg = adc_msg_construct(0x5A5A5A5A, 8);
        char* arg;
        if (!msg) return 0;
        arg = adc_msg_get_named_argument(msg, "NI");
        adc_msg_free(msg);
        if (arg) { hub_free(arg); return 0; }
        return 1;
});

EXO_TEST(adc_message_unknown_prefix_remove_named, {
        struct adc_message* msg = adc_msg_construct(0x5A5A5A5A, 8);
        int ok;
        if (!msg) return 0;
        ok = adc_msg_remove_named_argument(msg, "NI") == 0;
        adc_msg_free(msg);
        return ok;
});

EXO_TEST(adc_message_unknown_prefix_get_argument, {
        struct adc_message* msg = adc_msg_construct(0x5A5A5A5A, 8);
        char* arg;
        if (!msg) return 0;
        arg = adc_msg_get_argument(msg, 0);
        adc_msg_free(msg);
        if (arg) { hub_free(arg); return 0; }
        return 1;
});




EXO_TEST(adc_message_add_arg_1, {
	int ok;
	struct adc_message* msg = adc_msg_create(test_string1);
	adc_msg_add_argument(msg, "XXwtf?");
	ok = strcmp(msg->cache, "IINF AAfoo BBbar CCwhat XXwtf?\n") == 0;
	adc_msg_free(msg);
	return ok;
});

EXO_TEST(adc_message_add_arg_2, {
	int ok;
	struct adc_message* msg = adc_msg_create(test_string1);
	adc_msg_add_named_argument(msg, "XX", "wtf?");
	ok = strcmp(msg->cache, "IINF AAfoo BBbar CCwhat XXwtf?\n") == 0;
	adc_msg_free(msg);
	return ok;
});

EXO_TEST(adc_message_remove_arg_1, {
	int ok;
	struct adc_message* msg = adc_msg_create(test_string1);
	adc_msg_remove_named_argument(msg, "AA");
	ok = strcmp(msg->cache, "IINF BBbar CCwhat\n") == 0;
	adc_msg_free(msg);
	return ok;
});

EXO_TEST(adc_message_remove_arg_2, {
	int ok;
	struct adc_message* msg = adc_msg_create(test_string1);
	adc_msg_remove_named_argument(msg, "BB");
	ok = strcmp(msg->cache, "IINF AAfoo CCwhat\n") == 0;
	adc_msg_free(msg);
	return ok;
});

EXO_TEST(adc_message_remove_arg_3, {
	int ok;
	struct adc_message* msg = adc_msg_create(test_string1);
	adc_msg_remove_named_argument(msg, "CC");
	ok = strcmp(msg->cache, "IINF AAfoo BBbar\n") == 0;
	adc_msg_free(msg);
	return ok;
});

EXO_TEST(adc_message_remove_arg_4, {
	/* this ensures we can remove the last element also */
	int ok;
	struct adc_message* msg = adc_msg_parse_verify(g_user, test_string3, strlen(test_string3));
	adc_msg_remove_named_argument(msg, "AW");
	ok = strcmp(msg->cache, "BINF AAAB IDAN7ZMSLIEBL53OPTM7WXGSTXUS3XOY6KQS5LBGX NIFriend DEstuff SL3 SS0 SF0 VEQuickDC/0.4.17 US6430 SUADC0,TCP4,UDP4 I4127.0.0.1 HO5 HN1\n") == 0;
	adc_msg_free(msg);
	return ok;
});

EXO_TEST(adc_message_replace_arg_1, {
	int ok;
	struct adc_message* msg = adc_msg_create(test_string1);
	adc_msg_remove_named_argument(msg, "AA");
	ok = strcmp(msg->cache, "IINF BBbar CCwhat\n") == 0;
	adc_msg_free(msg);
	return ok;
});

EXO_TEST(adc_message_replace_arg_2, {
	int ok;
	struct adc_message* msg = adc_msg_create(test_string1);
	adc_msg_remove_named_argument(msg, "BB");
	ok = strcmp(msg->cache, "IINF AAfoo CCwhat\n") == 0;
	adc_msg_free(msg);
	return ok;
});

EXO_TEST(adc_message_replace_arg_3, {
	int ok;
	struct adc_message* msg = adc_msg_create(test_string1);
	adc_msg_remove_named_argument(msg, "CC");
	ok = strcmp(msg->cache, "IINF AAfoo BBbar\n") == 0;
	adc_msg_free(msg);
	return ok;
});

EXO_TEST(adc_message_get_arg_1, {
	int ok;
	struct adc_message* msg = adc_msg_create(test_string1);
	char* c = adc_msg_get_argument(msg, 0);
	ok = strcmp(c, "AAfoo") == 0;
	adc_msg_free(msg);
	hub_free(c);
	return ok;
});

EXO_TEST(adc_message_get_arg_2, {
	int ok;
	struct adc_message* msg = adc_msg_create(test_string1);
	char* c = adc_msg_get_argument(msg, 1);
	ok = strcmp(c, "BBbar") == 0;
	adc_msg_free(msg);
	hub_free(c);
	return ok;
});

EXO_TEST(adc_message_get_arg_3, {
	struct adc_message* msg = adc_msg_create(test_string1);
	char* c = adc_msg_get_argument(msg, 2);
	int ok = strcmp(c, "CCwhat") == 0;
	adc_msg_free(msg);
	hub_free(c);
	return ok;
});

EXO_TEST(adc_message_get_arg_4, {
	struct adc_message* msg = adc_msg_create(test_string1);
	char* c = adc_msg_get_argument(msg, 3);
	int ok = c == 0;
	adc_msg_free(msg);
	hub_free(c);
	return ok;
});

EXO_TEST(adc_message_get_named_arg_1, {
	struct adc_message* msg = adc_msg_create(test_string1);
	char* c = adc_msg_get_named_argument(msg, "AA");
	int ok = strcmp(c, "foo") == 0;
	adc_msg_free(msg);
	hub_free(c);
	return ok;
});

EXO_TEST(adc_message_get_named_arg_2, {
	struct adc_message* msg = adc_msg_create(test_string1);
	char* c = adc_msg_get_named_argument(msg, "BB");
	int ok = strcmp(c, "bar") == 0;
	adc_msg_free(msg);
	hub_free(c);
	return ok;
});

EXO_TEST(adc_message_get_named_arg_3, {
	struct adc_message* msg = adc_msg_create(test_string1);
	char* c = adc_msg_get_named_argument(msg, "CC");
	int ok = strcmp(c, "what") == 0;
	adc_msg_free(msg);
	hub_free(c);
	return ok;
});

EXO_TEST(adc_message_get_named_arg_4, {
	struct adc_message* msg = adc_msg_create(test_string1);
	char* c = adc_msg_get_named_argument(msg, "XX");
	int ok = c == 0;
	adc_msg_free(msg);
	hub_free(c);
	return ok;
});

EXO_TEST(adc_message_has_named_arg_1, {
	struct adc_message* msg = adc_msg_create(test_string1);
	int n = adc_msg_has_named_argument(msg, "XX");
	adc_msg_free(msg);
	return n == 0;
});

EXO_TEST(adc_message_has_named_arg_2, {
	struct adc_message* msg = adc_msg_create(test_string1);
	int n = adc_msg_has_named_argument(msg, "BB");
	adc_msg_free(msg);
	return n == 1;
});

EXO_TEST(adc_message_has_named_arg_3, {
	struct adc_message* msg = adc_msg_create(test_string1);
	int n = adc_msg_has_named_argument(msg, "CC");
	adc_msg_free(msg);
	return n == 1;
});

EXO_TEST(adc_message_has_named_arg_4, {
	int n;
	struct adc_message* msg = adc_msg_create(test_string1);
	adc_msg_add_argument(msg, "XXwtf?");
	n = adc_msg_has_named_argument(msg, "XX");
	adc_msg_free(msg);
	return n == 1;
});

EXO_TEST(adc_message_has_named_arg_5, {
	int n;
	struct adc_message* msg = adc_msg_create(test_string1);
	adc_msg_add_argument(msg, "XXone");
	adc_msg_add_argument(msg, "XXtwo");
	n = adc_msg_has_named_argument(msg, "XX");
	adc_msg_free(msg);
	return n == 2;
});

EXO_TEST(adc_message_has_named_arg_6, {
	int n;
	struct adc_message* msg = adc_msg_create(test_string1);
	adc_msg_add_argument(msg, "XXone");
	adc_msg_add_argument(msg, "XXtwo");
	adc_msg_add_argument(msg, "XXthree");
	n = adc_msg_has_named_argument(msg, "XX");
	adc_msg_free(msg);
	return n == 3;
});

EXO_TEST(adc_message_has_named_arg_7, {
	struct adc_message* msg = adc_msg_create(test_string1);
	int n = adc_msg_has_named_argument(msg, "AA");
	adc_msg_free(msg);
	return n == 1;
});

EXO_TEST(adc_message_terminate_1, {
	int ok;
	struct adc_message* msg = adc_msg_create("IINF AAfoo BBbar CCwhat");
	adc_msg_unterminate(msg);
	ok = strcmp(msg->cache, "IINF AAfoo BBbar CCwhat") == 0;
	adc_msg_free(msg);
	return ok;
});

EXO_TEST(adc_message_terminate_2, {
	int ok;
	struct adc_message* msg = adc_msg_create(test_string1);
	adc_msg_unterminate(msg);
	adc_msg_terminate(msg);
	ok = strcmp(msg->cache, "IINF AAfoo BBbar CCwhat\n") == 0;
	adc_msg_free(msg);
	return ok;
});

EXO_TEST(adc_message_terminate_3, {
	int ok;
	struct adc_message* msg = adc_msg_create(test_string1);
	adc_msg_unterminate(msg);
	adc_msg_terminate(msg);
	adc_msg_unterminate(msg);
	ok = strcmp(msg->cache, "IINF AAfoo BBbar CCwhat") == 0;
	adc_msg_free(msg);
	return ok;
});

EXO_TEST(adc_message_terminate_4, {
	int ok;
	struct adc_message* msg = adc_msg_create(test_string1);
	adc_msg_unterminate(msg);
	adc_msg_terminate(msg);
	adc_msg_terminate(msg);
	ok = strcmp(msg->cache, "IINF AAfoo BBbar CCwhat\n") == 0;
	adc_msg_free(msg);
	return ok;
});

EXO_TEST(adc_message_terminate_5, {
	int ok;
	struct adc_message* msg = adc_msg_create(test_string1);
	adc_msg_terminate(msg);
	adc_msg_terminate(msg);
	ok = strcmp(msg->cache, "IINF AAfoo BBbar CCwhat\n") == 0;
	adc_msg_free(msg);
	return ok;
});

EXO_TEST(adc_message_terminate_6, {
	int ok;
	struct adc_message* msg = adc_msg_create(test_string1);
	adc_msg_unterminate(msg);
	adc_msg_unterminate(msg);
	ok = strcmp(msg->cache, "IINF AAfoo BBbar CCwhat") == 0;
	adc_msg_free(msg);
	return ok;
});

EXO_TEST(adc_message_escape_1, {
	int ok;
	char* s = adc_msg_escape(test_string1);
	ok = strcmp(s, "IINF\\sAAfoo\\sBBbar\\sCCwhat\\n") == 0;
	hub_free(s);
	return ok;
});

EXO_TEST(adc_message_escape_2, {
	char* s = adc_msg_escape(test_string1);
	char* s2 = adc_msg_unescape(s);
	int ok = strcmp(s2, test_string1) == 0;
	hub_free(s);
	hub_free(s2);
	return ok;
});

EXO_TEST(adc_message_escape_3, {
	char* s = adc_msg_unescape(test_string1);
	int ok = strcmp(s, test_string1) == 0;
	hub_free(s);
	return ok;
});

EXO_TEST(adc_message_copy_1, {
	struct adc_message* msg1 = adc_msg_create(test_string1);
	struct adc_message* msg2 = adc_msg_copy(msg1);
	int ok = strncmp(msg1->cache, msg2->cache, msg1->length) == 0;
	adc_msg_free(msg1);
	adc_msg_free(msg2);
	return ok;
});

EXO_TEST(adc_message_copy_2, {
	struct adc_message* msg1 = adc_msg_parse_verify(g_user, test_string2, strlen(test_string2));
	struct adc_message* msg2 = adc_msg_copy(msg1);
	int ok = msg1->source == msg2->source;
	adc_msg_free(msg1);
	adc_msg_free(msg2);
	return ok;
});

EXO_TEST(adc_message_copy_3, {
	struct adc_message* msg1 = adc_msg_parse_verify(g_user, test_string2, strlen(test_string2));
	struct adc_message* msg2 = adc_msg_copy(msg1);
	int ok = (	msg1->cmd        == msg2->cmd &&
				msg1->source     == msg2->source &&
				msg1->target     == msg2->target &&
				msg1->length     == msg2->length &&
				msg1->priority   == msg2->priority &&
				msg1->capacity   == msg2->capacity && /* might not be true! */
				strcmp(msg1->cache, msg2->cache) == 0);
	adc_msg_free(msg1);
	adc_msg_free(msg2);
	return ok;
});

EXO_TEST(adc_message_copy_4, {
	struct adc_message* msg1 = adc_msg_parse_verify(g_user, test_string2, strlen(test_string2));
	struct adc_message* msg2 = adc_msg_copy(msg1);
	int ok = msg2->target == 0;
	adc_msg_free(msg1);
	adc_msg_free(msg2);
	return ok;
});


static struct adc_message* updater1 = NULL;
static struct adc_message* updater2 = NULL;
static const char* update_info1 = "BINF AAAB IDABCDEFGHIJKLMNOPQRSTUVWXYZ1234567ABCDEF NItester SL10 SS12817126127 SF4125 HN3 HR0 HO0 VE++\\s0.698 US104857600 DS81911808 SUTCP4,UDP4 I4127.0.0.1\n";
static const char* update_info2 = "BINF AAAB HN34 SF4126 SS12817526127\n";

EXO_TEST(adc_message_update_1, {
	updater1 = adc_msg_parse_verify(g_user, update_info1, strlen(update_info1));
	return updater1 != NULL;
});

EXO_TEST(adc_message_update_2, {
	user_set_info(g_user, updater1);
	return strcmp(g_user->info->cache, updater1->cache) == 0 && g_user->info == updater1;
});

EXO_TEST(adc_message_update_3, {
	updater2 = adc_msg_parse_verify(g_user, update_info2, strlen(update_info2));
	return updater2 != NULL;
});

EXO_TEST(adc_message_update_4, {
	user_update_info(g_user, updater2);
	return strlen(g_user->info->cache) == 159;
});

EXO_TEST(adc_message_update_4_cleanup, {
	adc_msg_free(updater1);
	updater1 = 0;
	adc_msg_free(updater2);
	updater2 = 0;
	adc_msg_free(g_user->info);
	g_user->info = 0;
	return 1;
});


/* user_update_info() must strip fields whose value is unchanged from the
   broadcast message, so repeated identical updates produce no fan-out. */
static struct adc_message* noop_info = NULL;

EXO_TEST(adc_message_noop_setup, {
	const char* base = "BINF AAAB IDABCDEFGHIJKLMNOPQRSTUVWXYZ1234567ABCDEF NItester SS100 SL5 DEhello\n";
	noop_info = adc_msg_parse_verify(g_user, base, strlen(base));
	if (!noop_info)
		return 0;
	user_set_info(g_user, noop_info);
	return g_user->info != NULL;
});

/* Every field repeats the current value -> stripped to empty, no broadcast. */
EXO_TEST(adc_message_noop_all, {
	const char* upd = "BINF AAAB SS100 SL5\n";
	struct adc_message* cmd = adc_msg_parse_verify(g_user, upd, strlen(upd));
	int ok = 0;
	user_update_info(g_user, cmd);
	ok = adc_msg_is_empty(cmd) == 1
		&& adc_msg_has_named_argument(cmd, "SS") == 0
		&& adc_msg_has_named_argument(cmd, "SL") == 0;
	adc_msg_free(cmd);
	return ok;
});

/* Mixed update: the unchanged SS is dropped, the changed SL survives and the
   stored info reflects the new value. */
EXO_TEST(adc_message_noop_mixed, {
	const char* upd = "BINF AAAB SS100 SL9\n";
	struct adc_message* cmd = adc_msg_parse_verify(g_user, upd, strlen(upd));
	char* sl;
	int ok = 0;
	user_update_info(g_user, cmd);
	ok = adc_msg_has_named_argument(cmd, "SS") == 0
		&& adc_msg_has_named_argument(cmd, "SL") == 1;
	sl = adc_msg_get_named_argument(g_user->info, "SL");
	ok = ok && sl && strcmp(sl, "9") == 0;
	hub_free(sl);
	adc_msg_free(cmd);
	return ok;
});

/* A field absent from the stored info is new and must be kept. */
EXO_TEST(adc_message_noop_newfield, {
	const char* upd = "BINF AAAB AW1\n";
	struct adc_message* cmd = adc_msg_parse_verify(g_user, upd, strlen(upd));
	int ok = 0;
	user_update_info(g_user, cmd);
	ok = adc_msg_has_named_argument(cmd, "AW") == 1;
	adc_msg_free(cmd);
	return ok;
});

EXO_TEST(adc_message_noop_cleanup, {
	adc_msg_free(noop_info);
	noop_info = 0;
	adc_msg_free(g_user->info);
	g_user->info = 0;
	return 1;
});


EXO_TEST(adc_message_empty_1, {
	struct adc_message* msg = adc_msg_parse_verify(g_user, test_string2, strlen(test_string2));
	int ok = adc_msg_is_empty(msg) == 0;
	adc_msg_free(msg);
	return ok;
});

EXO_TEST(adc_message_empty_2, {
	struct adc_message* msg = adc_msg_parse_verify(g_user, test_string4, strlen(test_string4));
	int ok = adc_msg_is_empty(msg);
	adc_msg_free(msg);
	return ok;
});

EXO_TEST(adc_message_empty_3, {
	struct adc_message* msg = adc_msg_parse_verify(g_user, test_string5, strlen(test_string5));
	int ok = adc_msg_is_empty(msg) == 0; /* arguably not empty, contains a space */
	adc_msg_free(msg);
	return ok;
});

/* Timestamps: the TS flag holds seconds since the Unix epoch. */
EXO_TEST(adc_message_timestamp_add, {
	struct adc_message* msg = adc_msg_parse_verify(g_user, test_string2, strlen(test_string2));
	int ok = msg && adc_msg_add_timestamp(msg, (time_t) 1234567890) == 0;
	if (ok)
		ok = strcmp(msg->cache, "BMSG AAAB Hello\\sWorld! TS1234567890\n") == 0;
	adc_msg_free(msg);
	return ok;
});

/* A timestamp sent by the client is replaced, not appended to. */
EXO_TEST(adc_message_timestamp_replace, {
	const char* line = "BMSG AAAB Hi TS1\n";
	struct adc_message* msg = adc_msg_parse_verify(g_user, line, strlen(line));
	int ok = msg && adc_msg_add_timestamp(msg, (time_t) 1700000000) == 0;
	if (ok)
		ok = strcmp(msg->cache, "BMSG AAAB Hi TS1700000000\n") == 0;
	adc_msg_free(msg);
	return ok;
});

EXO_TEST(adc_message_timestamp_single, {
	struct adc_message* msg = adc_msg_parse_verify(g_user, test_string2, strlen(test_string2));
	int ok = msg != NULL;
	if (ok)
	{
		adc_msg_add_timestamp(msg, (time_t) 1);
		adc_msg_add_timestamp(msg, (time_t) 2);
		ok = adc_msg_has_named_argument(msg, ADC_MSG_FLAG_TIMESTAMP) == 1;
	}
	adc_msg_free(msg);
	return ok;
});

/* A clock before the epoch relays 0 rather than a negative timestamp. */
EXO_TEST(adc_message_timestamp_negative, {
	struct adc_message* msg = adc_msg_parse_verify(g_user, test_string2, strlen(test_string2));
	int ok = msg && adc_msg_add_timestamp(msg, (time_t) -1) == 0;
	if (ok)
		ok = strcmp(msg->cache, "BMSG AAAB Hello\\sWorld! TS0\n") == 0;
	adc_msg_free(msg);
	return ok;
});

/* The stamped message still parses, and TS reads back as written. */
EXO_TEST(adc_message_timestamp_readback, {
	struct adc_message* msg = adc_msg_parse_verify(g_user, test_string2, strlen(test_string2));
	char* ts = NULL;
	int ok = msg && adc_msg_add_timestamp(msg, (time_t) 1234567890) == 0;
	if (ok)
	{
		ts = adc_msg_get_named_argument(msg, ADC_MSG_FLAG_TIMESTAMP);
		ok = ts && strcmp(ts, "1234567890") == 0;
	}
	hub_free(ts);
	adc_msg_free(msg);
	return ok;
});

/* An F message with n features; whether it is accepted. */
static int feature_cast_accepted(int n)
{
	char line[1024];
	struct adc_message* msg;
	int i;
	int ok;
	strcpy(line, "FMSG AAAB ");
	for (i = 0; i < n; i++)
		strcat(line, (i & 1) ? "-NAT0" : "+TCP4");
	strcat(line, " Hello\n");
	msg = adc_msg_parse_verify(g_user, line, strlen(line));
	ok = msg != NULL;
	if (msg)
	{
		char* text = adc_msg_get_argument(msg, 0);
		ok = text && strcmp(text, "Hello") == 0;
		hub_free(text);
	}
	adc_msg_free(msg);
	return ok;
}

EXO_TEST(adc_message_feature_cast_limit, {
	return feature_cast_accepted(ADC_FEATURE_CAST_MAX)
		&& !feature_cast_accepted(ADC_FEATURE_CAST_MAX + 1)
		&& !feature_cast_accepted(150);
});


/* The text of a MSG is not a flag, whatever it starts with. */
EXO_TEST(adc_message_text_is_not_a_flag, {
	struct adc_message* msg = adc_msg_create("DMSG AAAB AAAC RT1 ME1\n");
	struct adc_message* inf = adc_msg_create("BINF AAAB NIfoo\n");
	char* me = adc_msg_get_named_argument(msg, "ME");
	char* nick = adc_msg_get_named_argument(inf, "NI");
	int ok = !adc_msg_has_named_argument(msg, "RT")
		&& !adc_msg_get_named_argument(msg, "RT")
		&& me && !strcmp(me, "1")
		&& nick && !strcmp(nick, "foo"); /* others start with one */
	hub_free(me);
	hub_free(nick);
	adc_msg_free(msg);
	adc_msg_free(inf);
	return ok;
});

/* -- arguments that clients would read differently ------------------------ */

static int clean_is(const char* line, int unique, const char* keep, const char* expect)
{
	struct adc_message* msg = adc_msg_create(line);
	int ok;
	if (!msg)
		return 0;
	adc_msg_clean_arguments(msg, unique, keep);
	ok = !strcmp(msg->cache, expect) && msg->length == strlen(expect);
	if (!ok)
		fprintf(stderr, "\n    got \"%s\"\n", msg->cache);
	adc_msg_free(msg);
	return ok;
}

EXO_TEST(adc_clean_untouched, { return clean_is("BINF AAAB NIx SUTCP4\n", 1, "", "BINF AAAB NIx SUTCP4\n"); });
EXO_TEST(adc_clean_empty, { return clean_is("BSCH AAAB ANa  ANb \n", 0, "", "BSCH AAAB ANa ANb\n"); });
EXO_TEST(adc_clean_repeats_kept, { return clean_is("BSCH AAAB ANa ANb\n", 0, "", "BSCH AAAB ANa ANb\n"); });
EXO_TEST(adc_clean_duplicate, { return clean_is("BINF AAAB SUTCP4 NIx SUADCS\n", 1, "", "BINF AAAB SUTCP4 NIx\n"); });
EXO_TEST(adc_clean_duplicate_exempt, { return clean_is("BINF AAAB NIa NIb SUx SUy\n", 1, "NIID", "BINF AAAB NIa NIb SUx\n"); });

EXO_TEST(adc_message_last, {
	hub_free(g_user);
	g_user = 0;
	return g_user == 0;
});


