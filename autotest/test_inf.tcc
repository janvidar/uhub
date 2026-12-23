#include "uhub_limits.h"
#include "util/memory.h"
#include "adc/message.h"
#include "adc/sid.h"
#include "network/ipcalc.h"
#include "network/network.h"
#include "core/auth.h"
#include "core/config.h"
#include "core/hbri.h"
#include "core/hub.h"
#include "core/pluginloader.h"
#include "core/usermanager.h"
#include "plugin_api/handle.h"
#include "util/list.h"
#include "testutil_net.h"

#define USER_CID "GNSSMURMD7K466NGZIHU65TP3S3UZSQ6MN5B2RI"
#define USER_PID "3A4545WFVGZLSGUXZLG7OS6ULQUVG3HM2T63I7Y"
#define USER_NICK "Friend"
#define USER_SID "AAAB"

static struct hub_user* inf_user       = 0;
static struct hub_info* inf_hub    = 0;

extern int hub_handle_info_login(struct hub_info* hub, struct hub_user* user, struct adc_message* cmd);
extern int hub_handle_info_common(struct hub_user* user, struct adc_message* cmd);

static void inf_create_hub()
{
	inf_hub = (struct hub_info*) hub_malloc_zero(sizeof(struct hub_info));
	
	inf_hub->users = uman_init(0, 1);
	inf_hub->acl = (struct acl_handle*) hub_malloc_zero(sizeof(struct acl_handle));
	inf_hub->config = (struct hub_config*) hub_malloc_zero(sizeof(struct hub_config));
	
	config_defaults(inf_hub->config);
	acl_initialize(inf_hub->config, inf_hub->acl);
}

static void inf_destroy_hub()
{
	uman_shutdown(inf_hub->users);
	acl_shutdown(inf_hub->acl);
	free_config(inf_hub->config);
	hub_free(inf_hub->acl);
	hub_free(inf_hub->config);
	hub_free(inf_hub);
}


static void inf_create_user()
{
	if (inf_user) return;
	inf_user = (struct hub_user*) hub_malloc_zero(sizeof(struct hub_user));
	inf_user->id.sid = 1;
	inf_user->limits.upload_slots = 1;
}

static void inf_destroy_user()
{
	if (!inf_user) return;
	/* Release the info message that hub_handle_info_login() attached via
	   user_set_info(); a plain hub_free() would leak it. */
	user_set_info(inf_user, 0);
	hub_free(inf_user);
	inf_user = 0;
}

EXO_SETUP({
	if (!test_net_acquire())
		return 0;
	inf_create_hub();
	inf_create_user();
	return (inf_user && inf_hub);
});

EXO_TEARDOWN({
	inf_destroy_user();
	if (inf_hub)
		inf_destroy_hub();
	inf_hub = 0;
	test_net_release();
	return 1;
});

/* Every test starts here: a fresh user, and the hub back on its default
   config, so a test that changes a limit or a flag leaves nothing behind. */
static void inf_reset(void)
{
	inf_destroy_user();
	inf_create_user();
	acl_shutdown(inf_hub->acl);
	free_config(inf_hub->config);
	config_defaults(inf_hub->config);
	acl_initialize(inf_hub->config, inf_hub->acl);
}


/* hub_handle_info_login() takes a reference on the message via user_set_info();
   we free our own reference here, and inf_destroy_user() releases the one held
   by inf_user at teardown. */
#define CHECK_INF(MSG, EXPECT) \
	do { \
		struct adc_message* msg = adc_msg_parse_verify(inf_user, MSG, strlen(MSG)); \
		int ok = hub_handle_info_login(inf_hub, inf_user, msg); \
		adc_msg_free(msg); \
		return ok == EXPECT; \
	} while(0)

EXO_TEST(inf_ok_1,  { inf_reset(); CHECK_INF("BINF AAAB NIFriend IDGNSSMURMD7K466NGZIHU65TP3S3UZSQ6MN5B2RI PD3A4545WFVGZLSGUXZLG7OS6ULQUVG3HM2T63I7Y\n", 0); });

/* ---- what an auth plugin's answer does to the login (issue #130) --------- */

static plugin_st inf_auth_status;
static enum auth_credentials inf_auth_cred;

static plugin_st inf_auth_lookup(struct plugin_handle* plugin, const char* nick, struct auth_info* info)
{
	(void) plugin;
	memset(info, 0, sizeof(*info));
	snprintf(info->nickname, sizeof(info->nickname), "%s", nick);
	info->credentials = inf_auth_cred;
	return inf_auth_status;
}

/* Log USER_NICK in against one auth plugin giving the answer (status, cred). */
static int inf_login_with(plugin_st status, enum auth_credentials cred)
{
	const char* line = "BINF " USER_SID " NI" USER_NICK " ID" USER_CID " PD" USER_PID "\n";
	struct plugin_handle plugin;
	struct uhub_plugins plugins;
	struct adc_message* msg;
	int ret = 999;

	memset(&plugin, 0, sizeof(plugin));
	memset(&plugins, 0, sizeof(plugins));
	plugins.loaded = list_create();
	if (!plugins.loaded)
		return ret;
	plugin.funcs.auth_get_user = inf_auth_lookup;
	list_append(plugins.loaded, &plugin);
	inf_hub->plugins = &plugins;
	inf_auth_status = status;
	inf_auth_cred = cred;
	msg = adc_msg_parse_verify(inf_user, line, strlen(line));
	if (msg)
		ret = hub_handle_info_login(inf_hub, inf_user, msg);
	adc_msg_free(msg);
	inf_hub->plugins = NULL;
	list_clear(plugins.loaded, NULL);
	list_destroy(plugins.loaded);
	return ret;
}

/* A refusal (e.g. an exclusive plugin, for a nick it does not hold) is not
   a guest login. */
EXO_TEST(inf_auth_refused_not_guest, {
	inf_reset();
	return inf_login_with(st_deny, auth_cred_none) == status_msg_hub_registered_users_only;
});

EXO_TEST(inf_auth_unknown_is_guest, {
	inf_reset();
	return inf_login_with(st_default, auth_cred_none) == 0
		&& inf_user->credentials == auth_cred_guest;
});

EXO_TEST(inf_auth_account_challenged, {
	inf_reset();
	return inf_login_with(st_allow, auth_cred_user) == 1
		&& inf_user->credentials == auth_cred_user;
});

/* A guest-level record (mod_guest_passwd) still asks for the password. */
EXO_TEST(inf_auth_guest_record_challenged, {
	inf_reset();
	return inf_login_with(st_allow, auth_cred_guest) == 1
		&& inf_user->credentials == auth_cred_guest;
});

/* auth_proxy slave: the master refused the nick ("none"). */
EXO_TEST(inf_auth_proxy_refused, {
	inf_reset();
	inf_hub->config->auth_proxy = 1;
	inf_user->auth_proxy_resolved = 1;
	inf_user->auth_proxy_cred = auth_cred_none;
	CHECK_INF("BINF " USER_SID " NI" USER_NICK " ID" USER_CID " PD" USER_PID "\n",
		status_msg_hub_registered_users_only);
});

EXO_TEST(inf_auth_proxy_account_challenged, {
	inf_reset();
	inf_hub->config->auth_proxy = 1;
	inf_user->auth_proxy_resolved = 1;
	inf_user->auth_proxy_cred = auth_cred_operator;
	CHECK_INF("BINF " USER_SID " NI" USER_NICK " ID" USER_CID " PD" USER_PID "\n", 1);
});

/* No master reachable: the query was never sent, and the nick may be a
   registered one, so nobody gets in with it. */
EXO_TEST(inf_auth_proxy_no_master_refused, {
	inf_reset();
	inf_hub->config->auth_proxy = 1;
	CHECK_INF("BINF " USER_SID " NI" USER_NICK " ID" USER_CID " PD" USER_PID "\n", status_msg_auth_unavailable);
});

/* A nick the master does not know is a guest. */
EXO_TEST(inf_auth_proxy_guest, {
	inf_reset();
	inf_hub->config->auth_proxy = 1;
	inf_user->auth_proxy_resolved = 1;
	inf_user->auth_proxy_cred = auth_cred_guest;
	CHECK_INF("BINF " USER_SID " NI" USER_NICK " ID" USER_CID " PD" USER_PID "\n", 0);
});

/* check CID abuse */
EXO_TEST(inf_cid_1, { inf_reset(); CHECK_INF("BINF AAAB NIFriend PD3A4545WFVGZLSGUXZLG7OS6ULQUVG3HM2T63I7Y\n", status_msg_inf_error_cid_missing); });
EXO_TEST(inf_cid_2, { inf_reset(); CHECK_INF("BINF AAAB NIFriend IDAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA PD3A4545WFVGZLSGUXZLG7OS6ULQUVG3HM2T63I7Y\n", status_msg_inf_error_cid_invalid); });
EXO_TEST(inf_cid_3, { inf_reset(); CHECK_INF("BINF AAAB NIFriend IDaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa PD3A4545WFVGZLSGUXZLG7OS6ULQUVG3HM2T63I7Y\n", status_msg_inf_error_cid_invalid); });
EXO_TEST(inf_cid_4, { inf_reset(); CHECK_INF("BINF AAAB NIFriend IDGNSSMURMD7K466NGZIHU65TP3S3UZSQ6MN5B2R PD3A4545WFVGZLSGUXZLG7OS6ULQUVG3HM2T63I7Y\n", status_msg_inf_error_cid_invalid); }); /* cid 1 byte short */
EXO_TEST(inf_cid_5, { inf_reset(); CHECK_INF("BINF AAAB NIFriend IDGNSSMURMD7K466NGZIHU65TP3S3UZSQ6MN5B2RX PD3A4545WFVGZLSGUXZLG7OS6ULQUVG3HM2T63I7Y\n", status_msg_inf_error_cid_invalid); }); /* cid 1 byte longer */
EXO_TEST(inf_cid_6, { inf_reset(); CHECK_INF("BINF AAAB NIFriend IDA PD3A4545WFVGZLSGUXZLG7OS6ULQUVG3HM2T63I7Y\n", status_msg_inf_error_cid_invalid); });
EXO_TEST(inf_cid_7, { inf_reset(); CHECK_INF("BINF AAAB NIFriend IDAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA IDGNSSMURMD7K466NGZIHU65TP3S3UZSQ6MN5B2RI PD3A4545WFVGZLSGUXZLG7OS6ULQUVG3HM2T63I7Y\n", status_msg_inf_error_cid_invalid); }); /* multi */
EXO_TEST(inf_cid_8, { inf_reset(); CHECK_INF("BINF AAAB NIFriend IDGNSSMURMD7K466NGZIHU65TP3S3UZSQ6MN5B2RI PD3A4545WFVGZLSGUXZLG7OS6ULQUVG3HM2T63I7Y IDAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA\n", status_msg_inf_error_cid_invalid); });
EXO_TEST(inf_cid_9, { inf_reset(); CHECK_INF("BINF AAAB NIFriend IDGNSSMURMD7K466NGZIHU65TP3S3UZSQ6MN5B2RI PD3A4545WFVGZLSGUXZLG7OS6ULQUVG3HM2T63I7Y IDGNSSMURMD7K466NGZIHU65TP3S3UZSQ6MN5B2RI\n", status_msg_inf_error_cid_invalid); });

/* equivalent to the pid versions */
EXO_TEST(inf_pid_1, { inf_reset(); CHECK_INF("BINF AAAB NIFriend IDGNSSMURMD7K466NGZIHU65TP3S3UZSQ6MN5B2RI\n", status_msg_inf_error_pid_missing); }); /* pid missing */
EXO_TEST(inf_pid_2, { inf_reset(); CHECK_INF("BINF AAAB NIFriend ID3A4545WFVGZLSGUXZLG7OS6ULQUVG3HM2T63I7Y PDAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA\n", status_msg_inf_error_cid_invalid); }); /* variant of inf_cid_2 */
EXO_TEST(inf_pid_3, { inf_reset(); CHECK_INF("BINF AAAB NIFriend IDGNSSMURMD7K466NGZIHU65TP3S3UZSQ6MN5B2RI PDaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\n", status_msg_inf_error_pid_invalid); }); /* pid invalid */
EXO_TEST(inf_pid_4, { inf_reset(); CHECK_INF("BINF AAAB NIFriend IDGNSSMURMD7K466NGZIHU65TP3S3UZSQ6MN5B2RI PD3A4545WFVGZLSGUXZLG7OS6ULQUVG3HM2T63I7\n", status_msg_inf_error_pid_invalid); }); /* pid 1 byte short */
EXO_TEST(inf_pid_5, { inf_reset(); CHECK_INF("BINF AAAB NIFriend IDGNSSMURMD7K466NGZIHU65TP3S3UZSQ6MN5B2RI PD3A4545WFVGZLSGUXZLG7OS6ULQUVG3HM2T63I7YX\n", status_msg_inf_error_pid_invalid); }); /* pid 1 byte longer */
EXO_TEST(inf_pid_6, { inf_reset(); CHECK_INF("BINF AAAB NIFriend IDGNSSMURMD7K466NGZIHU65TP3S3UZSQ6MN5B2RI PDA\n", status_msg_inf_error_pid_invalid); }); /* very short pid */
EXO_TEST(inf_pid_7, { inf_reset(); CHECK_INF("BINF AAAB NIFriend IDGNSSMURMD7K466NGZIHU65TP3S3UZSQ6MN5B2RI PD3A4545WFVGZLSGUXZLG7OS6ULQUVG3HM2T63I7Y PDAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA\n", status_msg_inf_error_pid_invalid); });
EXO_TEST(inf_pid_8, { inf_reset(); CHECK_INF("BINF AAAB NIFriend PDAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA IDGNSSMURMD7K466NGZIHU65TP3S3UZSQ6MN5B2RI PD3A4545WFVGZLSGUXZLG7OS6ULQUVG3HM2T63I7Y\n", status_msg_inf_error_pid_invalid); });
EXO_TEST(inf_pid_9, { inf_reset(); CHECK_INF("BINF AAAB NIFriend IDGNSSMURMD7K466NGZIHU65TP3S3UZSQ6MN5B2RI PD3A4545WFVGZLSGUXZLG7OS6ULQUVG3HM2T63I7Y PD3A4545WFVGZLSGUXZLG7OS6ULQUVG3HM2T63I7Y\n", status_msg_inf_error_pid_invalid); });

/* check nickname abuse */
EXO_TEST(inf_nick_01, { inf_reset(); CHECK_INF("BINF AAAB IDGNSSMURMD7K466NGZIHU65TP3S3UZSQ6MN5B2RI PD3A4545WFVGZLSGUXZLG7OS6ULQUVG3HM2T63I7Y\n", status_msg_inf_error_nick_missing); });
EXO_TEST(inf_nick_02, { inf_reset(); CHECK_INF("BINF AAAB NI IDGNSSMURMD7K466NGZIHU65TP3S3UZSQ6MN5B2RI PD3A4545WFVGZLSGUXZLG7OS6ULQUVG3HM2T63I7Y\n", status_msg_inf_error_nick_short); });
EXO_TEST(inf_nick_03, { inf_reset(); CHECK_INF("BINF AAAB NIa IDGNSSMURMD7K466NGZIHU65TP3S3UZSQ6MN5B2RI PD3A4545WFVGZLSGUXZLG7OS6ULQUVG3HM2T63I7Y\n", status_msg_inf_error_nick_short); });
EXO_TEST(inf_nick_04, { inf_reset(); CHECK_INF("BINF AAAB NIabcdefghijklmnopqrstuvwxyzabcdefghijklmnopqrstuvwxyzabcdefghijklmnopqrstuvwxyz IDGNSSMURMD7K466NGZIHU65TP3S3UZSQ6MN5B2RI PD3A4545WFVGZLSGUXZLG7OS6ULQUVG3HM2T63I7Y\n", status_msg_inf_error_nick_long); });
EXO_TEST(inf_nick_05, { inf_reset(); CHECK_INF("BINF AAAB NI\\sabc IDGNSSMURMD7K466NGZIHU65TP3S3UZSQ6MN5B2RI PD3A4545WFVGZLSGUXZLG7OS6ULQUVG3HM2T63I7Y\n", status_msg_inf_error_nick_spaces); });
EXO_TEST(inf_nick_06, { inf_reset(); CHECK_INF("BINF AAAB NIa\\sc IDGNSSMURMD7K466NGZIHU65TP3S3UZSQ6MN5B2RI PD3A4545WFVGZLSGUXZLG7OS6ULQUVG3HM2T63I7Y\n", 0); });
EXO_TEST(inf_nick_07, { inf_reset(); CHECK_INF("BINF AAAB NIa\tc IDGNSSMURMD7K466NGZIHU65TP3S3UZSQ6MN5B2RI PD3A4545WFVGZLSGUXZLG7OS6ULQUVG3HM2T63I7Y\n", status_msg_inf_error_nick_bad_chars); });
EXO_TEST(inf_nick_08, { inf_reset(); CHECK_INF("BINF AAAB NIa\\nc IDGNSSMURMD7K466NGZIHU65TP3S3UZSQ6MN5B2RI PD3A4545WFVGZLSGUXZLG7OS6ULQUVG3HM2T63I7Y\n", status_msg_inf_error_nick_bad_chars); });
EXO_TEST(inf_nick_09, { inf_reset(); CHECK_INF("BINF AAAB NIabc NIdef IDGNSSMURMD7K466NGZIHU65TP3S3UZSQ6MN5B2RI PD3A4545WFVGZLSGUXZLG7OS6ULQUVG3HM2T63I7Y\n", status_msg_inf_error_nick_multiple); });
EXO_TEST(inf_nick_10, {
	const char* line = "BINF AAAB IDGNSSMURMD7K466NGZIHU65TP3S3UZSQ6MN5B2RI PD3A4545WFVGZLSGUXZLG7OS6ULQUVG3HM2T63I7Y\n";
	int ok;
	char nick[10];
	struct adc_message* msg;

	inf_reset();

	/* Invalid UTF-8 (0xf7 lead byte is out of range), with no ASCII control
	   bytes -- so it is rejected by the UTF-8 check, not the bad-characters
	   check (which now also rejects DEL, 0x7f). */
	nick[0] = 0xf7; nick[1] = 0x80; nick[2] = 0x80; nick[3] = 0x81; nick[4] = 0x98; nick[5] = 0x00;
	msg = adc_msg_parse_verify(inf_user, line, strlen(line));
	
	adc_msg_add_named_argument(msg, "NI", nick);
	ok = hub_handle_info_login(inf_hub, inf_user, msg);
	adc_msg_free(msg);
	if (ok != status_msg_inf_error_nick_not_utf8)
		printf("Expected %d, got %d\n", status_msg_inf_error_nick_not_utf8, ok);
	return ok == status_msg_inf_error_nick_not_utf8;
});

EXO_TEST(inf_nick_11, {
	const char* line = "BINF AAAB IDGNSSMURMD7K466NGZIHU65TP3S3UZSQ6MN5B2RI PD3A4545WFVGZLSGUXZLG7OS6ULQUVG3HM2T63I7Y\n";
	int ok;
	char nick[10];
	struct adc_message* msg;

	inf_reset();

	/* Valid UTF-8 but contains DEL (0x7f): must be rejected as a bad character. */
	nick[0] = 'a'; nick[1] = 'b'; nick[2] = 'c'; nick[3] = 0x7f; nick[4] = 0x00;
	msg = adc_msg_parse_verify(inf_user, line, strlen(line));

	adc_msg_add_named_argument(msg, "NI", nick);
	ok = hub_handle_info_login(inf_hub, inf_user, msg);
	adc_msg_free(msg);
	if (ok != status_msg_inf_error_nick_bad_chars)
		printf("Expected %d, got %d\n", status_msg_inf_error_nick_bad_chars, ok);
	return ok == status_msg_inf_error_nick_bad_chars;
});

/* check limits for slots and share */
EXO_TEST(inf_limits_1, { inf_reset(); inf_hub->config->limit_min_slots = 1; CHECK_INF("BINF AAAB NIFriend IDGNSSMURMD7K466NGZIHU65TP3S3UZSQ6MN5B2RI PD3A4545WFVGZLSGUXZLG7OS6ULQUVG3HM2T63I7Y SL0\n", status_msg_user_slots_low); });
EXO_TEST(inf_limits_2, { inf_reset(); inf_hub->config->limit_max_slots = 5; CHECK_INF("BINF AAAB NIFriend IDGNSSMURMD7K466NGZIHU65TP3S3UZSQ6MN5B2RI PD3A4545WFVGZLSGUXZLG7OS6ULQUVG3HM2T63I7Y SL99\n", status_msg_user_slots_high); });
EXO_TEST(inf_limits_3, { inf_reset(); inf_hub->config->limit_min_share = 100; CHECK_INF("BINF AAAB NIFriend IDGNSSMURMD7K466NGZIHU65TP3S3UZSQ6MN5B2RI PD3A4545WFVGZLSGUXZLG7OS6ULQUVG3HM2T63I7Y SS104857599\n", status_msg_user_share_size_low); });
EXO_TEST(inf_limits_4, { inf_reset(); inf_hub->config->limit_max_share = 500; CHECK_INF("BINF AAAB NIFriend IDGNSSMURMD7K466NGZIHU65TP3S3UZSQ6MN5B2RI PD3A4545WFVGZLSGUXZLG7OS6ULQUVG3HM2T63I7Y SS524288001\n", status_msg_user_share_size_high); });

/* The hub-count limits the inf_limit_hubs tests check against. */
static void inf_hub_limits(void)
{
	inf_hub->config->limit_max_hubs_user = 10;
	inf_hub->config->limit_max_hubs_reg  = 10;
	inf_hub->config->limit_max_hubs_op   = 10;
	inf_hub->config->limit_min_hubs_user = 2;
	inf_hub->config->limit_min_hubs_reg  = 2;
	inf_hub->config->limit_min_hubs_op   = 2;
	inf_hub->config->limit_max_hubs      = 25;
}


EXO_TEST(inf_limit_hubs_1, { inf_reset(); inf_hub_limits(); CHECK_INF("BINF AAAB NIFriend IDGNSSMURMD7K466NGZIHU65TP3S3UZSQ6MN5B2RI PD3A4545WFVGZLSGUXZLG7OS6ULQUVG3HM2T63I7Y HN15\n", status_msg_user_hub_limit_high); });
EXO_TEST(inf_limit_hubs_2, { inf_reset(); inf_hub_limits(); CHECK_INF("BINF AAAB NIFriend IDGNSSMURMD7K466NGZIHU65TP3S3UZSQ6MN5B2RI PD3A4545WFVGZLSGUXZLG7OS6ULQUVG3HM2T63I7Y HN1\n", status_msg_user_hub_limit_low); });
EXO_TEST(inf_limit_hubs_3, { inf_reset(); inf_hub_limits(); CHECK_INF("BINF AAAB NIFriend IDGNSSMURMD7K466NGZIHU65TP3S3UZSQ6MN5B2RI PD3A4545WFVGZLSGUXZLG7OS6ULQUVG3HM2T63I7Y HO15\n", status_msg_user_hub_limit_high); });
EXO_TEST(inf_limit_hubs_4, { inf_reset(); inf_hub_limits(); CHECK_INF("BINF AAAB NIFriend IDGNSSMURMD7K466NGZIHU65TP3S3UZSQ6MN5B2RI PD3A4545WFVGZLSGUXZLG7OS6ULQUVG3HM2T63I7Y HO1\n", status_msg_user_hub_limit_low); });
EXO_TEST(inf_limit_hubs_5, { inf_reset(); inf_hub_limits(); CHECK_INF("BINF AAAB NIFriend IDGNSSMURMD7K466NGZIHU65TP3S3UZSQ6MN5B2RI PD3A4545WFVGZLSGUXZLG7OS6ULQUVG3HM2T63I7Y HR15\n", status_msg_user_hub_limit_high); });
EXO_TEST(inf_limit_hubs_6, { inf_reset(); inf_hub_limits(); CHECK_INF("BINF AAAB NIFriend IDGNSSMURMD7K466NGZIHU65TP3S3UZSQ6MN5B2RI PD3A4545WFVGZLSGUXZLG7OS6ULQUVG3HM2T63I7Y HR1\n", status_msg_user_hub_limit_low); });
EXO_TEST(inf_limit_hubs_7, { inf_reset(); inf_hub_limits(); CHECK_INF("BINF AAAB NIFriend IDGNSSMURMD7K466NGZIHU65TP3S3UZSQ6MN5B2RI PD3A4545WFVGZLSGUXZLG7OS6ULQUVG3HM2T63I7Y HN15 HR15 HO15\n", status_msg_user_hub_limit_high); });


/*
 * ADCS support-cast stripping. ADCS says "I accept encrypted client-to-client
 * connections"; ADC0 is the same claim in the spelling that predates ADCS 1.0.
 * Both are understood, so both must be gated the same way -- gating one and not
 * the other would leave the claim reachable under its other name.
 *
 * inf_user has no connection, which counts as "not confirmed TLS", so
 * hub_handle_info_common() must drop both. EXPECT is the resulting SU value, or
 * NULL when the SU argument is expected to be removed entirely.
 */
static int check_su_strip(const char* line, const char* expect_su)
{
	struct adc_message* msg = adc_msg_parse_verify(inf_user, line, strlen(line));
	char* su;
	int ok;

	if (!msg)
		return 0;

	hub_handle_info_common(inf_user, msg);
	su = adc_msg_get_named_argument(msg, "SU");

	if (expect_su == NULL)
		ok = (su == NULL);
	else
		ok = (su != NULL && strcmp(su, expect_su) == 0);

	if (!ok)
		printf("SU mismatch: got '%s', expected '%s'\n", su ? su : "(null)", expect_su ? expect_su : "(null)");

	hub_free(su);
	adc_msg_free(msg);
	user_clear_feature_cast_support(inf_user);
	return ok;
}

/* Each feature is kept once, and only so many of them: every feature cast is
   matched against the list. */
EXO_TEST(inf_su_list_is_bounded, {
	char line[2048];
	struct adc_message* msg;
	int i;
	int ok;
	inf_reset();
	strcpy(line, "BINF AAAB SUTCP4");
	for (i = 0; i < 100; i++)
		strcat(line, ",TCP4");
	for (i = 0; i < 100; i++)
		snprintf(line + strlen(line), 8, ",ZZ%02d", i);
	strcat(line, "\n");
	msg = adc_msg_parse(line, strlen(line));
	hub_handle_info_common(inf_user, msg);
	adc_msg_free(msg);
	ok = list_size(inf_user->feature_cast) == USER_FEATURE_CAST_MAX
		&& user_have_feature_cast_support(inf_user, "TCP4")
		&& user_have_feature_cast_support(inf_user, "ZZ30")
		&& !user_have_feature_cast_support(inf_user, "ZZ31");
	user_clear_feature_cast_support(inf_user);
	return ok;
});

EXO_TEST(inf_su_adc0_only,  { inf_reset(); return check_su_strip("BINF AAAB SUADC0\n", NULL); });
EXO_TEST(inf_su_adc0_first, { inf_reset(); return check_su_strip("BINF AAAB SUADC0,TCP4,UDP4\n", "TCP4,UDP4"); });
EXO_TEST(inf_su_adc0_mid,   { inf_reset(); return check_su_strip("BINF AAAB SUTCP4,ADC0,UDP4\n", "TCP4,UDP4"); });
EXO_TEST(inf_su_adc0_last,  { inf_reset(); return check_su_strip("BINF AAAB SUTCP4,UDP4,ADC0\n", "TCP4,UDP4"); });
EXO_TEST(inf_su_no_adc0,    { inf_reset(); return check_su_strip("BINF AAAB SUTCP4,UDP4\n", "TCP4,UDP4"); });
/* The modern spelling is gated exactly as the old one is. Both of these
   previously asserted that ADCS survived, which was the bug: an unencrypted
   client could advertise encrypted transfers just by spelling it ADCS. */
EXO_TEST(inf_su_adcs_only,   { inf_reset(); return check_su_strip("BINF AAAB SUADCS\n", NULL); });
EXO_TEST(inf_su_adcs_first,  { inf_reset(); return check_su_strip("BINF AAAB SUADCS,TCP4\n", "TCP4"); });
EXO_TEST(inf_su_adcs_mid,    { inf_reset(); return check_su_strip("BINF AAAB SUTCP4,ADCS,UDP4\n", "TCP4,UDP4"); });
EXO_TEST(inf_su_adcs_last,   { inf_reset(); return check_su_strip("BINF AAAB SUTCP4,ADCS\n", "TCP4"); });
EXO_TEST(inf_su_both_spellings, { inf_reset(); return check_su_strip("BINF AAAB SUADCS,ADC0,TCP4\n", "TCP4"); });
EXO_TEST(inf_su_no_adcs,     { inf_reset(); return check_su_strip("BINF AAAB SUTCP4,UDP4\n", "TCP4,UDP4"); });
EXO_TEST(inf_su_none,       { inf_reset(); return check_su_strip("BINF AAAB NIFriend\n", NULL); }); /* no SU field at all */

/*
 * Run a login INF through hub_handle_info_login() and check the I4/I6 left in
 * the stored INF against 'expect4'/'expect6', where NULL means the flag must be
 * absent entirely.
 */
static int check_network_override(const char* observed, const char* msg_text, const char* expect4, const char* expect6)
{
	struct adc_message* msg;
	char* got4;
	char* got6;
	int ok;

	if (!ip_convert_to_binary(observed, &inf_user->id.addr))
		return 0;

	msg = adc_msg_parse_verify(inf_user, msg_text, strlen(msg_text));
	if (!msg)
		return 0;

	ok = (hub_handle_info_login(inf_hub, inf_user, msg) == 0);
	adc_msg_free(msg);
	if (!ok)
		return 0;

	got4 = adc_msg_get_named_argument(inf_user->info, "I4");
	got6 = adc_msg_get_named_argument(inf_user->info, "I6");

	ok = (expect4 ? (got4 && strcmp(got4, expect4) == 0) : (got4 == NULL))
	  && (expect6 ? (got6 && strcmp(got6, expect6) == 0) : (got6 == NULL));

	if (!ok)
		printf("address mismatch: got I4='%s' I6='%s', expected I4='%s' I6='%s'\n",
			got4 ? got4 : "(null)", got6 ? got6 : "(null)",
			expect4 ? expect4 : "(null)", expect6 ? expect6 : "(null)");

	hub_free(got4);
	hub_free(got6);
	return ok;
}

#define INF_LOGIN(EXTRA) "BINF AAAB NI" USER_NICK " ID" USER_CID " PD" USER_PID " " EXTRA "\n"

/* check that advertised addresses are discarded and replaced */
EXO_TEST(inf_addr_zero_replaced, {
	inf_reset();
	return check_network_override("10.20.30.40", INF_LOGIN("I40.0.0.0"), "10.20.30.40", NULL);
});

EXO_TEST(inf_addr_spoof_discarded, {
	inf_reset();
	return check_network_override("10.20.30.40", INF_LOGIN("I4192.0.2.66"), "10.20.30.40", NULL);
});

EXO_TEST(inf_addr_other_family_dropped, {
	inf_reset();
	return check_network_override("10.20.30.40", INF_LOGIN("I42001:db8::1 I62001:db8::1"), "10.20.30.40", NULL);
});

EXO_TEST(inf_addr_ipv6_replaced, {
	inf_reset();
	if (!net_is_ipv6_supported()) return 1;
	return check_network_override("2001:db8::5", INF_LOGIN("I6:: I40.0.0.0"), NULL, "2001:db8::5");
});

/* With HBRI the second-family address is still discarded; only flag_hbri_want
   is set, and the orphaned UDP port goes with the address. */
EXO_TEST(inf_addr_hbri_still_discarded, {
	int ok;

	inf_reset();

	inf_hub->config->hbri_enable = 1;
	hub_free(inf_hub->config->hbri_address4);
	hub_free(inf_hub->config->hbri_address6);
	inf_hub->config->hbri_address4 = hub_strdup("192.0.2.1");
	inf_hub->config->hbri_address6 = hub_strdup("2001:db8::1");
	user_flag_set(inf_user, feature_hbri);
	user_flag_unset(inf_user, flag_hbri_want);

	ok = check_network_override("10.20.30.40", INF_LOGIN("I40.0.0.0 I62001:db8::99 U612345"), "10.20.30.40", NULL)
	  && user_flag_get(inf_user, flag_hbri_want);

	if (ok)
	{
		char* u6 = adc_msg_get_named_argument(inf_user->info, "U6");
		ok = (u6 == NULL);
		hub_free(u6);
	}

	user_flag_unset(inf_user, feature_hbri);
	inf_hub->config->hbri_enable = 0;
	return ok;
});

EXO_TEST(inf_addr_hbri_not_supported, {
	inf_reset();
	inf_hub->config->hbri_enable = 1;
	user_flag_unset(inf_user, feature_hbri);
	user_flag_unset(inf_user, flag_hbri_want);

	int ok = check_network_override("10.20.30.40", INF_LOGIN("I62001:db8::99"), "10.20.30.40", NULL)
	      && !user_flag_get(inf_user, flag_hbri_want);

	inf_hub->config->hbri_enable = 0;
	return ok;
});

/*
 * HBRI validation. The secondary-family UDP port is stripped at login (its
 * address is unproven then) and must come back once the validation connection
 * proves the address -- otherwise the user ends up reachable but invisible to
 * UDP search results on that family.
 */

static struct hub_user* inf_vuser = 0;

/* Log in over IPv4 advertising an IPv6 address plus 'u6', then register the user
   so hbri_handle_validation() can find it by SID. */
static int inf_hbri_login(const char* u6)
{
	char msg[256];

	/* HBRI needs both of its addresses configured to be enabled at all. */
	inf_hub->config->hbri_enable = 1;
	hub_free(inf_hub->config->hbri_address4);
	hub_free(inf_hub->config->hbri_address6);
	inf_hub->config->hbri_address4 = hub_strdup("192.0.2.1");
	inf_hub->config->hbri_address6 = hub_strdup("2001:db8::1");
	user_flag_set(inf_user, feature_hbri);
	user_flag_unset(inf_user, flag_hbri_want);

	snprintf(msg, sizeof(msg), INF_LOGIN("I40.0.0.0 I62001:db8::99 %s"), u6);

	if (!check_network_override("10.20.30.40", msg, "10.20.30.40", NULL))
		return 0;

	/* hbri_handle_validation() resolves the token's SID prefix through the SID
	   pool, so registering there is enough -- no need to disturb the nick/CID
	   maps, and the user keeps the SID its INF is signed with. */
	user_set_state(inf_user, state_normal);
	return sid_pool_insert(inf_hub->users->sids, inf_user->id.sid, inf_user) == 1;
}

static void inf_hbri_logout(void)
{
	sid_free(inf_hub->users->sids, inf_user->id.sid);
	user_set_state(inf_user, state_protocol);
	user_flag_unset(inf_user, feature_hbri);
	user_flag_unset(inf_user, flag_hbri_want);
	inf_hub->config->hbri_enable = 0;
}

/* Feed an HTCP reply from an IPv6 peer at 'from' into hbri_handle_validation. */
static int inf_hbri_validate(const char* from, const char* extra)
{
	char token[HBRI_TOKEN_LEN + 1];
	char text[256];
	struct adc_message* cmd;
	int ret;

	inf_vuser = (struct hub_user*) hub_malloc_zero(sizeof(struct hub_user));
	if (!ip_convert_to_binary(from, &inf_vuser->id.addr))
		return 0;

	hbri_token_make(inf_hub, inf_user, token);
	snprintf(text, sizeof(text), "HTCP TO%s%s\n", token, extra);

	cmd = adc_msg_parse_verify(inf_vuser, text, strlen(text));
	if (!cmd)
		return 0;

	/* Always returns -1: the validation connection is closed either way. */
	ret = hbri_handle_validation(inf_hub, inf_vuser, cmd);
	adc_msg_free(cmd);
	hub_free(inf_vuser);
	inf_vuser = 0;
	return ret == -1;
}

/* Check the I6/U6 now published in the user's INF. NULL means "must be absent". */
static int inf_hbri_check_info(const char* expect6, const char* expect_u6)
{
	char* got6 = adc_msg_get_named_argument(inf_user->info, "I6");
	char* gotu = adc_msg_get_named_argument(inf_user->info, "U6");
	int ok = (expect6 ? (got6 && strcmp(got6, expect6) == 0) : (got6 == NULL))
	      && (expect_u6 ? (gotu && strcmp(gotu, expect_u6) == 0) : (gotu == NULL));

	if (!ok)
		printf("hbri info mismatch: got I6='%s' U6='%s', expected I6='%s' U6='%s'\n",
			got6 ? got6 : "(null)", gotu ? gotu : "(null)",
			expect6 ? expect6 : "(null)", expect_u6 ? expect_u6 : "(null)");

	hub_free(got6);
	hub_free(gotu);
	return ok;
}

/* HTCP is a validation connection's first command, and nothing else's: sent
   after SUP, or by a logged-in user, it is ignored instead of validating (and
   closing the connection it arrived on). As the first command it still works. */
EXO_TEST(inf_hbri_htcp_only_first_command, {
	char token[HBRI_TOKEN_LEN + 1];
	char text[256];
	struct hub_user* vuser;
	int ok;
	inf_reset();
	ok = inf_hbri_login("U612345");
	hbri_token_make(inf_hub, inf_user, token);
	snprintf(text, sizeof(text), "HTCP TO%s", token);
	vuser = (struct hub_user*) hub_malloc_zero(sizeof(struct hub_user));
	ok = ok && vuser && ip_convert_to_binary("2001:db8::5", &vuser->id.addr);
	if (ok)
	{
		vuser->state = state_identify;      /* sent SUP first */
		ok = hub_handle_message(inf_hub, vuser, text, strlen(text)) == 0
			&& hub_handle_message(inf_hub, inf_user, text, strlen(text)) == 0
			&& inf_hbri_check_info(NULL, NULL);
	}
	if (ok)
	{
		vuser->state = state_protocol;      /* a fresh connection */
		ok = hub_handle_message(inf_hub, vuser, text, strlen(text)) == -1
			&& inf_hbri_check_info("2001:db8::5", "12345");
	}
	hub_free(vuser);
	inf_hbri_logout();
	return ok;
});

/* The reply carries no U6, so the port remembered from the login INF is used.
   This is the regression the whole change is about. */
EXO_TEST(inf_hbri_port_from_login, {
	inf_reset();
	int ok = inf_hbri_login("U612345")
	      && strcmp(inf_user->hbri_udp_port, "12345") == 0
	      && inf_hbri_check_info(NULL, NULL) /* stripped until proven */
	      && inf_hbri_validate("2001:db8::5", "")
	      && inf_hbri_check_info("2001:db8::5", "12345");
	inf_hbri_logout();
	return ok;
});

/* A U6 in the reply wins over the remembered one. */
EXO_TEST(inf_hbri_port_from_reply, {
	inf_reset();
	int ok = inf_hbri_login("U612345")
	      && inf_hbri_validate("2001:db8::5", " U654321")
	      && inf_hbri_check_info("2001:db8::5", "54321");
	inf_hbri_logout();
	return ok;
});

/* A bogus port in the reply must not reach the broadcast INF; fall back. */
EXO_TEST(inf_hbri_port_reply_invalid, {
	inf_reset();
	int ok = inf_hbri_login("U612345")
	      && inf_hbri_validate("2001:db8::5", " U6bogus")
	      && inf_hbri_check_info("2001:db8::5", "12345");
	inf_hbri_logout();
	return ok;
});

/* Nothing to fall back to: the address is still published, just without a port. */
EXO_TEST(inf_hbri_port_absent, {
	inf_reset();
	int ok = inf_hbri_login("")
	      && inf_user->hbri_udp_port[0] == 0
	      && inf_hbri_validate("2001:db8::5", "")
	      && inf_hbri_check_info("2001:db8::5", NULL);
	inf_hbri_logout();
	return ok;
});

/* The address published is the one observed on the validation connection, not
   the one the client claimed in either INF. */
EXO_TEST(inf_hbri_addr_from_connection, {
	inf_reset();
	int ok = inf_hbri_login("U612345")
	      && inf_hbri_validate("2001:db8::5", " I62001:db8::dead")
	      && inf_hbri_check_info("2001:db8::5", "12345");
	inf_hbri_logout();
	return ok;
});

/* A validation answers the outstanding challenge, so a later address change can
   trigger a fresh one rather than leaving a stale address published forever. */
EXO_TEST(inf_hbri_clears_want_flag, {
	inf_reset();
	int ok = inf_hbri_login("U612345")
	      && user_flag_get(inf_user, flag_hbri_want)
	      && inf_hbri_validate("2001:db8::5", "")
	      && !user_flag_get(inf_user, flag_hbri_want);
	inf_hbri_logout();
	return ok;
});

/*
 * hbri_handle_validation() must not edit the INF in place: user_set_info()
 * shares it by refcount and ioq_send_add() queues that same object, so a peer
 * may still be part-way through sending it. Hold a reference across the
 * validation and check the bytes we handed out never changed.
 */
EXO_TEST(inf_hbri_does_not_mutate_shared_info, {
	struct adc_message* held;
	int ok;

	inf_reset();

	if (!inf_hbri_login("U612345"))
	{
		inf_hbri_logout();
		return 0;
	}

	held = adc_msg_incref(inf_user->info);
	ok = inf_hbri_validate("2001:db8::5", "")
	  && inf_user->info != held             /* replaced, not mutated */
	  && strstr(held->cache, " I6") == NULL /* our copy is untouched */
	  && strstr(held->cache, " U6") == NULL
	  && inf_hbri_check_info("2001:db8::5", "12345");

	adc_msg_free(held);
	inf_hbri_logout();
	return ok;
});

/*
 * nat_override + HBRI.
 *
 * nat_override trusts the client's IPv4 claim because the hub cannot observe a
 * useful one: behind the same NAT it only ever sees the client's LAN address.
 * That is a property of IPv4 behind NAT, not of the client, and it does not
 * extend to IPv6 -- there is no NAT there, and HBRI can observe the address on
 * a validation connection. So these users must still be challenged for their
 * secondary family, while the IPv4 claim the option exists to trust is left
 * alone.
 */

static int inf_nat_override_set(const char* csv)
{
	acl_shutdown(inf_hub->acl);
	hub_free(inf_hub->config->nat_override);
	inf_hub->config->nat_override = hub_strdup(csv);
	return acl_initialize(inf_hub->config, inf_hub->acl) == 0;
}

static int inf_nat_hbri_begin(void)
{
	inf_hub->config->hbri_enable = 1;
	hub_free(inf_hub->config->hbri_address4);
	hub_free(inf_hub->config->hbri_address6);
	inf_hub->config->hbri_address4 = hub_strdup("192.0.2.1");
	inf_hub->config->hbri_address6 = hub_strdup("2001:db8::1");
	user_flag_set(inf_user, feature_hbri);
	user_flag_unset(inf_user, flag_hbri_want);
	inf_user->hbri_udp_port[0] = 0;
	return inf_nat_override_set("10.20.30.0/24,2001:db8:1::/64");
}

static void inf_nat_hbri_end(void)
{
	user_flag_unset(inf_user, feature_hbri);
	user_flag_unset(inf_user, flag_hbri_want);
	inf_hub->config->hbri_enable = 0;
	inf_nat_override_set("");
}

/* Log in from inside the NAT range: the claimed IPv4 is kept, the IPv6 address
   is still discarded, but the HBRI intent and the secondary UDP port survive.
   Before the fix check_network() returned before ever reaching that check. */
EXO_TEST(inf_nat_hbri_login_sets_want, {
	inf_reset();
	int ok = inf_nat_hbri_begin()
	  && check_network_override("10.20.30.40",
			INF_LOGIN("I4192.0.2.66 I62001:db8::99 U612345"), "192.0.2.66", NULL)
	  && user_flag_get(inf_user, flag_hbri_want)
	  && strcmp(inf_user->hbri_udp_port, "12345") == 0;
	inf_nat_hbri_end();
	return ok;
});

/* ...and the validation then publishes the observed IPv6 with that port, while
   the trusted IPv4 claim stays exactly as the client stated it. */
EXO_TEST(inf_nat_hbri_validation_publishes_ipv6, {
	inf_reset();
	char* got4;
	int ok = inf_nat_hbri_begin()
	  && check_network_override("10.20.30.40",
			INF_LOGIN("I4192.0.2.66 I62001:db8::99 U612345"), "192.0.2.66", NULL);

	if (ok)
	{
		user_set_state(inf_user, state_normal);
		ok = sid_pool_insert(inf_hub->users->sids, inf_user->id.sid, inf_user) == 1
		  && inf_hbri_validate("2001:db8::5", "")
		  && inf_hbri_check_info("2001:db8::5", "12345");

		got4 = adc_msg_get_named_argument(inf_user->info, "I4");
		ok = ok && got4 && strcmp(got4, "192.0.2.66") == 0;
		hub_free(got4);

		sid_free(inf_hub->users->sids, inf_user->id.sid);
		user_set_state(inf_user, state_protocol);
	}

	inf_nat_hbri_end();
	return ok;
});

/* A nat_override user that reached us over IPv6 must NOT be challenged: there
   the secondary family is the very IPv4 address the option was configured to
   trust, and a validation would replace that claim with the observed one. */
EXO_TEST(inf_nat_hbri_ipv6_primary_not_challenged, {
	int ok;

	inf_reset();
	if (!net_is_ipv6_supported()) return 1;
	ok = inf_nat_hbri_begin()
	  && check_network_override("2001:db8:1::5", INF_LOGIN("I4192.0.2.66"), "192.0.2.66", NULL)
	  && !user_flag_get(inf_user, flag_hbri_want);
	inf_nat_hbri_end();
	return ok;
});

/* HIS0's HT: taken out of every INF before it can be relayed, and kept from the
   login INF only where HIS0 was agreed and the time is one the hub has seen. */
static int inf_history_time(const char* ht, int agreed, int state, time_t* kept)
{
	char line[256];
	struct adc_message* msg;
	int stripped;

	inf_reset();
	user_set_state(inf_user, state);
	if (agreed)
		user_flag_set(inf_user, feature_his0);

	snprintf(line, sizeof(line), "BINF AAAB NIFriend HT%s\n", ht);
	msg = adc_msg_parse_verify(inf_user, line, strlen(line));
	if (!msg)
		return 0;
	hub_handle_info_common(inf_user, msg);
	stripped = !adc_msg_has_named_argument(msg, "HT");
	adc_msg_free(msg);
	*kept = inf_user->history_since;
	return stripped;
}

EXO_TEST(inf_his0_time_is_kept_and_stripped, {
	time_t kept = 0;
	return inf_history_time("1700000000", 1, state_identify, &kept) && kept == 1700000000;
});

EXO_TEST(inf_his0_time_not_agreed_is_stripped_only, {
	time_t kept = 0;
	return inf_history_time("1700000000", 0, state_identify, &kept) && kept == 0;
});

EXO_TEST(inf_his0_time_after_login_is_stripped_only, {
	time_t kept = 0;
	return inf_history_time("1700000000", 1, state_normal, &kept) && kept == 0;
});

EXO_TEST(inf_his0_time_not_a_number_or_future_is_ignored, {
	time_t kept = 0;
	if (!inf_history_time("17x0", 1, state_identify, &kept) || kept)
		return 0;
	if (!inf_history_time("99999999999", 1, state_identify, &kept) || kept)
		return 0;
	return inf_history_time("-5", 1, state_identify, &kept) && kept == 0;
});

EXO_TEST(inf_his0_is_a_known_feature, {
	inf_reset();
	user_support_add(inf_user, FOURCC('H','I','S','0'));
	return user_flag_get(inf_user, feature_his0) != 0;
});

/* ---- updates cannot grow the stored INF without end --------------------- */

/* Whether an update of 'len' bytes in one field fits a user's 'have' byte INF. */
static int inf_update_fits(size_t have, size_t len, int max_recv_buffer)
{
	char* pad = (char*) hub_malloc_zero(65536);
	struct adc_message* info = adc_msg_create("BINF AAAB NIFriend\n");
	struct adc_message* cmd = adc_msg_create("BINF AAAB\n");
	int ok;
	inf_reset();
	inf_hub->config->max_recv_buffer = max_recv_buffer;
	memset(pad, 'x', have);
	adc_msg_add_named_argument(info, "DE", pad);
	memset(pad, 0, 65536);
	memset(pad, 'y', len);
	adc_msg_add_named_argument(cmd, "XX", pad);
	user_set_info(inf_user, info);
	ok = user_info_update_fits(inf_hub, inf_user, cmd);
	adc_msg_free(info);
	adc_msg_free(cmd);
	hub_free(pad);
	return ok;
}

EXO_TEST(inf_update_fits_normal,   { return inf_update_fits(500, 500, 4096) == 1; });
EXO_TEST(inf_update_fits_largest,  { return inf_update_fits(4000, 4000, 4096) == 1; });
EXO_TEST(inf_update_too_large,     { return inf_update_fits(5000, 4000, 4096) == 0; });
EXO_TEST(inf_update_follows_config, { return inf_update_fits(20000, 20000, 32768) == 1; });

/* A second SU is dropped before it is looked at: the hub strips ADCS from the
   first, and other clients might have read the second. */
EXO_TEST(inf_duplicate_su_dropped, {
	const char* line = "BINF AAAB SUTCP4 SUADCS\n";
	struct adc_message* msg;
	int ok;
	inf_reset();
	msg = adc_msg_parse_verify(inf_user, line, strlen(line));
	if (!msg)
		return 0;
	hub_handle_info_common(inf_user, msg);
	ok = !strcmp(msg->cache, "BINF AAAB SUTCP4\n");
	adc_msg_free(msg);
	user_clear_feature_cast_support(inf_user);
	return ok;
});

/* The password challenge differs per connection, even when SID, address and
   time are all the same as for an earlier one. */
EXO_TEST(inf_challenge_differs_per_connection, {
	char first[64];
	inf_reset();
	inf_user->connection_id = 1;
	snprintf(first, sizeof(first), "%s", acl_password_generate_challenge(inf_hub, inf_user));
	inf_user->connection_id = 2;
	return strcmp(first, acl_password_generate_challenge(inf_hub, inf_user)) != 0;
});
