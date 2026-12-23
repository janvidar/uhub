#include "system.h"
#include "util/list.h"
#include "util/memory.h"
#include "adc/message.h"
#include "adc/sid.h"
#include "core/auth.h"
#include "core/commands.h"
#include "core/config.h"
#include "core/hub.h"
#include "core/pluginloader.h"
#include "core/route.h"
#include "core/user.h"
#include "core/usermanager.h"
#include "plugin_api/handle.h"
#include "testutil_net.h"
#include "testutil_user.h"

/*
 * What one user may have the hub pass on to others, and that plugins get their
 * say on every form of it. A policy plugin hooks chat and connection setup; a
 * command that does the same under another name must not get around it.
 *
 * The plugin here is a handle with the hooks filled in and nothing loaded: it
 * counts the calls and answers hp_answer.
 */

static struct hub_info* hp_hub;
static struct hub_user* hp_from;   /* AAAB, a guest */
static struct hub_user* hp_to;     /* AAAC */
static struct plugin_handle hp_plugin;
static plugin_st hp_answer;
static int hp_chat;
static int hp_private;
static int hp_connect;
static int hp_revconnect;
static int hp_logged;

static plugin_st hp_on_chat(struct plugin_handle* p, struct plugin_user* from, const char* message)
{
	(void) p; (void) from; (void) message;
	hp_chat++;
	return hp_answer;
}

static plugin_st hp_on_private(struct plugin_handle* p, struct plugin_user* from, struct plugin_user* to, const char* message)
{
	(void) p; (void) from; (void) to; (void) message;
	hp_private++;
	return hp_answer;
}

static int hp_search;
static plugin_st hp_on_search(struct plugin_handle* p, struct plugin_user* from, const char* data)
{
	(void) p; (void) from; (void) data;
	hp_search++;
	return st_default;
}

static plugin_st hp_on_connect(struct plugin_handle* p, struct plugin_user* from, struct plugin_user* to)
{
	(void) p; (void) from; (void) to;
	hp_connect++;
	return hp_answer;
}

static plugin_st hp_on_revconnect(struct plugin_handle* p, struct plugin_user* from, struct plugin_user* to)
{
	(void) p; (void) from; (void) to;
	hp_revconnect++;
	return hp_answer;
}

static void hp_on_log(struct plugin_handle* p, struct plugin_user* from, const char* message, int flags)
{
	(void) p; (void) from; (void) message; (void) flags;
	hp_logged++;
}

EXO_SETUP({
	if (!test_net_acquire())
		return 0;
	hp_hub = (struct hub_info*) hub_malloc_zero(sizeof(struct hub_info));
	hp_hub->config = (struct hub_config*) hub_malloc_zero(sizeof(struct hub_config));
	config_defaults(hp_hub->config);
	hp_hub->config->chat_timestamps = 0;
	hp_hub->config->flood_ctl_interval = 0;
	hp_hub->acl = (struct acl_handle*) hub_malloc_zero(sizeof(struct acl_handle));
	acl_initialize(hp_hub->config, hp_hub->acl);
	hp_hub->status = hub_status_running;
	hp_hub->users = uman_init(0, 1);
	hp_hub->write_queue = list_create();
	hp_hub->commands = command_initialize(hp_hub);
	hp_hub->plugins = (struct uhub_plugins*) hub_malloc_zero(sizeof(struct uhub_plugins));
	hp_hub->plugins->loaded = list_create();
	hp_plugin.funcs.on_chat_msg = hp_on_chat;
	hp_plugin.funcs.on_search = hp_on_search;
	hp_plugin.funcs.on_private_msg = hp_on_private;
	hp_plugin.funcs.on_p2p_connect = hp_on_connect;
	hp_plugin.funcs.on_p2p_revconnect = hp_on_revconnect;
	hp_plugin.funcs.on_user_chat_message = hp_on_log;
	list_append(hp_hub->plugins->loaded, &hp_plugin);
	hp_from = tu_user_create(hp_hub, string_to_sid("AAAB"), "from", "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAB", auth_cred_guest);
	hp_to = tu_user_create(hp_hub, string_to_sid("AAAC"), "to", "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAC", auth_cred_guest);
	user_set_feature_cast_support(hp_to, "TCP4");
	return sid_pool_insert(hp_hub->users->sids, hp_from->id.sid, hp_from)
		&& sid_pool_insert(hp_hub->users->sids, hp_to->id.sid, hp_to)
		&& uman_add(hp_hub->users, hp_from) == 0 && uman_add(hp_hub->users, hp_to) == 0;
});

EXO_TEARDOWN({
	sid_free(hp_hub->users->sids, hp_from->id.sid);
	sid_free(hp_hub->users->sids, hp_to->id.sid);
	uman_remove(hp_hub->users, hp_from);
	uman_remove(hp_hub->users, hp_to);
	user_clear_feature_cast_support(hp_to);
	tu_user_destroy(hp_from);
	tu_user_destroy(hp_to);
	command_shutdown(hp_hub->commands);
	list_clear(hp_hub->plugins->loaded, NULL);
	list_destroy(hp_hub->plugins->loaded);
	hub_free(hp_hub->plugins);
	list_destroy(hp_hub->write_queue);
	uman_shutdown(hp_hub->users);
	acl_shutdown(hp_hub->acl);
	hub_free(hp_hub->acl);
	free_config(hp_hub->config);
	hub_free(hp_hub->config);
	hub_free(hp_hub);
	test_net_release();
	return 1;
});

/* The sender says 'line' while the plugin answers 'answer'. Returns whether the
   other user was sent anything. */
static int hp_say(plugin_st answer, const char* line)
{
	hp_answer = answer;
	hp_chat = hp_private = hp_connect = hp_revconnect = hp_logged = 0;
	hp_from->state = state_normal;
	user_flag_unset(hp_from, flag_muted);
	tu_queue_clear(hp_from);
	tu_queue_clear(hp_to);
	hub_handle_message(hp_hub, hp_from, line, strlen(line));
	return tu_queue_count(hp_to) > 0;
}

#define HP_FMSG "FMSG AAAB +TCP4 hello"

/* -- chat ---------------------------------------------------------------- */

EXO_TEST(policy_bmsg_allowed, { return hp_say(st_default, "BMSG AAAB hello") && hp_chat == 1 && hp_logged == 1; });
EXO_TEST(policy_fmsg_allowed, { return hp_say(st_default, HP_FMSG) && hp_chat == 1 && hp_logged == 1; });
EXO_TEST(policy_fmsg_denied,  { return !hp_say(st_deny, HP_FMSG) && hp_chat == 1 && hp_logged == 0; });
EXO_TEST(policy_fmsg_excluding_denied, { return !hp_say(st_deny, "FMSG AAAB -ZZZZ hello") && hp_chat == 1; });
EXO_TEST(policy_dmsg_denied,  { return !hp_say(st_deny, "DMSG AAAB AAAC hello") && hp_private == 1; });
EXO_TEST(policy_emsg_denied,  { return !hp_say(st_deny, "EMSG AAAB AAAC hello") && hp_private == 1; });

/* !mute covers feature-cast chat. */
EXO_TEST(policy_fmsg_muted, {
	hp_say(st_default, HP_FMSG);
	tu_queue_clear(hp_to);
	user_flag_set(hp_from, flag_muted);
	hub_handle_message(hp_hub, hp_from, HP_FMSG, strlen(HP_FMSG));
	user_flag_unset(hp_from, flag_muted);
	return tu_queue_count(hp_to) == 0;
});

/* A command is carried out, not shown to the others. */
EXO_TEST(policy_fmsg_command_not_relayed, {
	return !hp_say(st_default, "FMSG AAAB +TCP4 !version") && tu_queue_count(hp_from) > 0;
});

EXO_TEST(policy_fmsg_escaped_command, {
	return hp_say(st_default, "FMSG AAAB +TCP4 !!version")
		&& tu_queue_has(hp_to, "FMSG AAAB +TCP4 !version\n");
});

/* -- connection setup ---------------------------------------------------- */

/* Relayed when no plugin objects, stopped when one does, asked once each. */
static int hp_connect_form(const char* line, const int* counter)
{
	return hp_say(st_default, line) && *counter == 1
		&& !hp_say(st_deny, line) && *counter == 1;
}

EXO_TEST(policy_dctm, { return hp_connect_form("DCTM AAAB AAAC ADC/1.0 1234 tok", &hp_connect); });
EXO_TEST(policy_ectm, { return hp_connect_form("ECTM AAAB AAAC ADC/1.0 1234 tok", &hp_connect); });
EXO_TEST(policy_dnat, { return hp_connect_form("DNAT AAAB AAAC ADC/1.0 1234 tok", &hp_connect); });
EXO_TEST(policy_enat, { return hp_connect_form("ENAT AAAB AAAC ADC/1.0 1234 tok", &hp_connect); });
EXO_TEST(policy_drnt, { return hp_connect_form("DRNT AAAB AAAC ADC/1.0 1234 tok", &hp_connect); });
EXO_TEST(policy_ernt, { return hp_connect_form("ERNT AAAB AAAC ADC/1.0 1234 tok", &hp_connect); });
EXO_TEST(policy_drcm, { return hp_connect_form("DRCM AAAB AAAC ADC/1.0 tok", &hp_revconnect); });
EXO_TEST(policy_ercm, { return hp_connect_form("ERCM AAAB AAAC ADC/1.0 tok", &hp_revconnect); });

/* There is no asking everybody to connect. */
EXO_TEST(policy_no_connect_broadcast, {
	static const char* const verbs[] = { "CTM", "RCM", "NAT", "RNT" };
	char line[64];
	size_t i;
	int ok = 1;
	for (i = 0; i < 4; i++)
	{
		snprintf(line, sizeof(line), "B%s AAAB ADC/1.0 1234 tok", verbs[i]);
		ok = ok && !hp_say(st_default, line);
		snprintf(line, sizeof(line), "F%s AAAB +TCP4 ADC/1.0 1234 tok", verbs[i]);
		ok = ok && !hp_say(st_default, line);
	}
	return ok;
});

/* Before login neither the plugin nor the target hears of it. */
EXO_TEST(policy_connect_needs_login, {
	const char* line = "DNAT AAAB AAAC ADC/1.0 1234 tok";
	hp_say(st_default, "BMSG AAAB hello");
	tu_queue_clear(hp_to);
	hp_from->state = state_identify;
	hub_handle_message(hp_hub, hp_from, line, strlen(line));
	hp_from->state = state_normal;
	return hp_connect == 0 && tu_queue_count(hp_to) == 0;
});

/* -- what only a hub may say --------------------------------------------- */

EXO_TEST(policy_hub_commands_not_relayed, {
	static const char* const verbs[] = { "SID", "SUP", "GPA", "PAS", "TCP", "HIS", "BBD", "BBL", "BBP", "BB0", "INF", "QUI", "CMD" };
	static const char* const contexts[] = { "D%s AAAB AAAC x", "E%s AAAB AAAC x", "F%s AAAB +TCP4 x", "B%s AAAB x" };
	char line[64];
	size_t v;
	size_t c;
	int ok = 1;
	for (v = 0; v < sizeof(verbs) / sizeof(verbs[0]); v++)
	{
		for (c = 0; c < 4; c++)
		{
			if (c == 3 && !strcmp(verbs[v], "INF"))
				continue; /* a user's own BINF */
			snprintf(line, sizeof(line), contexts[c], verbs[v]);
			if (hp_say(st_default, line))
			{
				printf("relayed: %s\n", line);
				ok = 0;
			}
		}
	}
	return ok;
});

/* A status answers one user; it is not a way to address the whole hub. */
EXO_TEST(policy_status_directed, { return hp_say(st_default, "DSTA AAAB AAAC 141 refused TOtok PRADC/1.0"); });
EXO_TEST(policy_status_broadcast, {
	return !hp_say(st_default, "BSTA AAAB 230 banned") && !hp_say(st_default, "FSTA AAAB +TCP4 230 banned");
});

/* Extensions the hub knows nothing of still pass. */
EXO_TEST(policy_unknown_relayed, {
	return hp_say(st_default, "DXYZ AAAB AAAC x") && hp_say(st_default, "EXYZ AAAB AAAC x")
		&& hp_say(st_default, "BXYZ AAAB x") && hp_say(st_default, "FXYZ AAAB +TCP4 x");
});

/* -- before login, and limits -------------------------------------------- */

#define HP_TTH "LWPNACQDBZRYXW3VHJVCJ64QBZNGHOHHHZWCLNQ"

/* A user who has not logged in reaches neither the others nor a plugin. */
static int hp_early(const char* line)
{
	hp_say(st_default, "BMSG AAAB x");
	tu_queue_clear(hp_to);
	hp_chat = hp_private = hp_connect = hp_search = 0;
	hp_from->state = state_identify;
	hub_handle_message(hp_hub, hp_from, line, strlen(line));
	hp_from->state = state_normal;
	return tu_queue_count(hp_to) == 0 && !hp_chat && !hp_private && !hp_connect && !hp_search;
}

EXO_TEST(policy_early_search_refused, { return hp_early("BSCH AAAB ANfoo"); });
EXO_TEST(policy_early_chat_refused,   { return hp_early("BMSG AAAB hello"); });
EXO_TEST(policy_early_ctm_refused,    { return hp_early("DCTM AAAB AAAC ADC/1.0 1234 tok"); });

/* Empty arguments do not go out to the others. */
EXO_TEST(policy_search_empty_argument_removed, {
	return hp_say(st_default, "BSCH AAAB ANfoo  TO1 ") && tu_queue_has(hp_to, "BSCH AAAB ANfoo TO1\n");
});

/* Search results over the limit are dropped, without a word and without
   disconnecting anybody; the window ends when it would have. */
EXO_TEST(policy_result_flood, {
	const char* line = "DRES AAAB AAAC SI1 SL1 FNa TR" HP_TTH;
	int sent = 0;
	int i;
	hp_hub->config->flood_ctl_interval = 60;
	hp_hub->config->flood_ctl_results = 3;
	flood_control_reset(&hp_from->flood_results);
	hp_say(st_default, "BMSG AAAB x");
	tu_queue_clear(hp_from);
	for (i = 0; i < 10; i++)
	{
		tu_queue_clear(hp_to);
		if (hub_handle_message(hp_hub, hp_from, line, strlen(line)) == -1)
			sent = -100;
		sent += (int) tu_queue_count(hp_to);
	}
	hp_hub->config->flood_ctl_interval = 0;
	flood_control_reset(&hp_from->flood_results);
	return sent == 3 && tu_queue_count(hp_from) == 0;
});

/* -- a change of nick (#143) --------------------------------------------- */

/* "Boss" is registered; anybody else is not. */
static plugin_st hp_on_get_user(struct plugin_handle* p, const char* nick, struct auth_info* info)
{
	(void) p;
	if (strcasecmp(nick, "Boss"))
		return st_default;
	snprintf(info->nickname, sizeof(info->nickname), "Boss");
	info->credentials = auth_cred_admin;
	return st_allow;
}

/* Nicks change only where a plugin allows it. */
static plugin_st hp_on_change_nick(struct plugin_handle* p, struct plugin_user* who, const char* nick)
{
	(void) p; (void) who; (void) nick;
	return st_allow;
}

/* Whether the user, called 'from', may become 'to'. */
static int hp_rename(const char* from, const char* to)
{
	char line[128];
	int ok;
	hp_say(st_default, "BMSG AAAB x");
	hp_plugin.funcs.auth_get_user = hp_on_get_user;
	hp_plugin.funcs.on_change_nick = hp_on_change_nick;
	uman_change_nick(hp_hub->users, hp_from, from);
	user_set_info(hp_from, NULL);
	snprintf(line, sizeof(line), "BINF AAAB NI%s\n", from);
	hp_from->info = adc_msg_create(line);
	snprintf(line, sizeof(line), "BINF AAAB NI%s", to);
	tu_queue_clear(hp_to);
	hub_handle_message(hp_hub, hp_from, line, strlen(line));
	ok = !strcmp(hp_from->id.nick, to);
	if (ok != (tu_queue_count(hp_to) > 0))
		ok = -1; /* the others were told something else */
	user_set_info(hp_from, NULL);
	uman_change_nick(hp_hub->users, hp_from, "from");
	hp_plugin.funcs.auth_get_user = NULL;
	hp_plugin.funcs.on_change_nick = NULL;
	return ok;
}

EXO_TEST(policy_rename_free_nick, { return hp_rename("from", "other") == 1; });
EXO_TEST(policy_rename_registered_refused, { return hp_rename("from", "Boss") == 0 && hp_rename("from", "bOSS") == 0; });
EXO_TEST(policy_rename_own_nick_other_case, { return hp_rename("boss", "Boss") == 1; });

EXO_TEST(policy_rename_banned_refused, {
	int ok;
	acl_user_ban_nick(hp_hub->acl, "Troll");
	list_append(hp_hub->acl->users_denied, hub_strdup("Hubmaster"));
	ok = hp_rename("from", "Troll") == 0 && hp_rename("from", "Hubmaster") == 0;
	acl_shutdown(hp_hub->acl);
	acl_initialize(hp_hub->config, hp_hub->acl);
	return ok;
});

/* Only the master knows which nicks are registered. */
EXO_TEST(policy_rename_auth_proxy, {
	int ok;
	hp_hub->config->auth_proxy = 1;
	ok = hp_rename("from", "other") == 0 && hp_rename("from", "FROM") == 1;
	hp_hub->config->auth_proxy = 0;
	return ok;
});
