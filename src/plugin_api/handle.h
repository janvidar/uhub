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

#ifndef HAVE_UHUB_PLUGIN_HANDLE_H
#define HAVE_UHUB_PLUGIN_HANDLE_H

/**
 * This file describes the interface a uhub uses to interact with plugins.
 */

#include "system.h"
#include "util/credentials.h"
#include "network/ipcalc.h"
#include "plugin_api/types.h"
#include "plugin_api/command_api.h"

typedef void (*on_connection_accepted_t)(struct plugin_handle*, struct ip_addr_encap*);
typedef void (*on_connection_refused_t)(struct plugin_handle*, struct ip_addr_encap*);

typedef void (*on_user_login_t)(struct plugin_handle*, struct plugin_user*);
typedef void (*on_user_login_error_t)(struct plugin_handle*, struct plugin_user*, const char* reason);
typedef void (*on_user_logout_t)(struct plugin_handle*, struct plugin_user*, const char* reason);
typedef void (*on_user_nick_change_t)(struct plugin_handle*, struct plugin_user*, const char* new_nick);
typedef void (*on_user_update_error_t)(struct plugin_handle*, struct plugin_user*, const char* reason);
typedef void (*on_user_chat_msg_t)(struct plugin_handle*, struct plugin_user*, const char* message, int flags);

typedef void (*on_hub_started_t)(struct plugin_handle*, struct plugin_hub_info*);
typedef void (*on_hub_reloaded_t)(struct plugin_handle*, struct plugin_hub_info*);
typedef void (*on_hub_shutdown_t)(struct plugin_handle*, struct plugin_hub_info*);
typedef void (*on_hub_error_t)(struct plugin_handle*, struct plugin_hub_info*, const char* message);

typedef plugin_st (*on_check_ip_early_t)(struct plugin_handle*, struct ip_addr_encap*);
typedef plugin_st (*on_check_ip_late_t)(struct plugin_handle*, struct plugin_user*, struct ip_addr_encap*);
typedef plugin_st (*on_validate_nick_t)(struct plugin_handle*, const char* nick);
typedef plugin_st (*on_validate_cid_t)(struct plugin_handle*, const char* cid);
typedef plugin_st (*on_change_nick_t)(struct plugin_handle*, struct plugin_user*, const char* new_nick);

typedef plugin_st (*on_chat_msg_t)(struct plugin_handle*, struct plugin_user* from, const char* message);
typedef plugin_st (*on_private_msg_t)(struct plugin_handle*, struct plugin_user* from, struct plugin_user* to, const char* message);
typedef plugin_st (*on_search_t)(struct plugin_handle*, struct plugin_user* from, const char* data);
typedef plugin_st (*on_search_result_t)(struct plugin_handle*, struct plugin_user* from, struct plugin_user* to, const char* data);
typedef plugin_st (*on_p2p_connect_t)(struct plugin_handle*, struct plugin_user* from, struct plugin_user* to);
typedef plugin_st (*on_p2p_revconnect_t)(struct plugin_handle*, struct plugin_user* from, struct plugin_user* to);

typedef plugin_st (*on_flood_detected_t)(struct plugin_handle*, struct plugin_user* user, enum plugin_flood_type type);

typedef plugin_st (*auth_get_user_t)(struct plugin_handle*, const char* nickname, struct auth_info* info);
typedef plugin_st (*auth_register_user_t)(struct plugin_handle*, struct auth_info* user);
typedef plugin_st (*auth_update_user_t)(struct plugin_handle*, struct auth_info* user);
typedef plugin_st (*auth_delete_user_t)(struct plugin_handle*, struct auth_info* user);
/* Called once per stored account by auth_list_users. Only the nickname and the
   credentials are meaningful to the receiver: the hub clears the password
   before passing a record on to a plugin that asked for the list. */
typedef void (*auth_list_users_callback)(const struct auth_info* user, void* ptr);
/* Enumerate every stored account. Return st_allow once all of them have been
   passed to the callback, st_default for a storage plugin that cannot list. */
typedef plugin_st (*auth_list_users_t)(struct plugin_handle*, auth_list_users_callback callback, void* ptr);

typedef plugin_st (*auth_ban_add_t)(struct plugin_handle*, const struct ban_info* ban);
typedef plugin_st (*auth_ban_del_t)(struct plugin_handle*, const struct ban_info* ban);
/* On st_deny, set *expiry to the ban's absolute expiry time (0 = permanent) so
   the hub can report the correct temporary/permanent status and reconnect time,
   and copy the ban reason (may be "") into reason, a buffer of MAX_BAN_REASON bytes. */
typedef plugin_st (*auth_is_banned_t)(struct plugin_handle*, struct plugin_user* user, time_t* expiry, char* reason);

/**
 * These are callbacks used for the hub to invoke functions in plugins.
 * The marked ones are not being called yet.
 */
struct plugin_funcs
{
	// Log events for connections
	on_connection_accepted_t on_connection_accepted; /* Someone successfully connected to the hub */
	on_connection_refused_t  on_connection_refused;  /* Someone was refused connection to the hub */

	// Log events for users
	on_user_login_t         on_user_login;       /* A user has successfully logged in to the hub */
	on_user_login_error_t   on_user_login_error; /* A user has failed to log in to the hub */
	on_user_logout_t        on_user_logout;      /* A user has logged out of the hub (was previously logged in) */
/* ! */	on_user_nick_change_t   on_user_nick_change; /* A user has changed nickname */
	on_user_update_error_t  on_user_update_error;/* A user has failed to update - nickname, etc. */
	on_user_chat_msg_t      on_user_chat_message;/* A user, here or on a linked hub (PLUGIN_CHAT_LINKED), has sent a public chat message */

	// Log hub events
/* ! */	on_hub_started_t        on_hub_started;      /* Triggered just after plugins are loaded and the hub is started. */
/* ! */	on_hub_reloaded_t       on_hub_reloaded;     /* Triggered immediately after hub configuration is reloaded. */
/* ! */	on_hub_shutdown_t       on_hub_shutdown;     /* Triggered just before the hub is being shut down and before plugins are unloaded. */
/* ! */	on_hub_error_t          on_hub_error;        /* Triggered for log-worthy error messages */

	// Activity events (can be intercepted and refused/accepted by a plugin)
	on_check_ip_early_t     on_check_ip_early;   /* A user has just connected (can be intercepted) */
/* ! */	on_check_ip_late_t      on_check_ip_late;    /* A user has logged in (can be intercepted) */
	on_validate_nick_t      on_validate_nick;    /* Validate a nick at login; st_deny rejects it */
	on_validate_cid_t       on_validate_cid;     /* Validate a CID at login; st_deny rejects it */
/* ! */	on_change_nick_t        on_change_nick;      /* A user wants to change his nick (can be intercepted) */
	on_chat_msg_t           on_chat_msg;         /* A public chat message is about to be sent (can be intercepted) */
	on_private_msg_t        on_private_msg;      /* A public chat message is about to be sent (can be intercepted) */
	on_search_t             on_search;           /* A search is about to be sent (can be intercepted) */
	on_search_result_t      on_search_result;    /* A search result is about to be sent (can be intercepted) */
	on_p2p_connect_t        on_p2p_connect;      /* A user is about to connect to another user (can be intercepted) */
	on_p2p_revconnect_t     on_p2p_revconnect;   /* A user is about to connect to another user (can be intercepted) */
	on_flood_detected_t     on_flood_detected;   /* The hub detected a flood; plugin decides the action (st_default: drop+warn, st_deny: drop quietly, st_allow: let through) */

	// Authentication actions.
	auth_get_user_t         auth_get_user;       /* Get authentication info from plugin */
	auth_register_user_t    auth_register_user;  /* Register user */
	auth_update_user_t      auth_update_user;    /* Update a registered user */
	auth_delete_user_t      auth_delete_user;    /* Delete a registered user */
	auth_list_users_t       auth_list_users;     /* Enumerate the registered users */

	// Ban storage/retention. The hub is the only caller: it persists bans here
	// (write-through from !ban / hub_apply_ban) and asks at login whether a user
	// is banned. If no plugin implements these, bans live only in the hub's
	// in-memory ACL and are lost on restart.
	auth_ban_add_t          auth_ban_add;        /* Persist a ban record (st_allow if stored) */
	auth_ban_del_t          auth_ban_del;        /* Remove a persisted ban record */
	auth_is_banned_t        auth_is_banned;      /* Query if a user matches a persisted ban (st_deny = banned) */

};

struct plugin_command_handle;
struct plugin_command;
struct plugin_command_arg_data;

typedef int (*hfunc_send_message)(struct plugin_handle*, struct plugin_user* user, const char* message);
/* Like send_message, but marks the message as rich text formatted (RTF0's RT1
 * flag) so a supporting client renders it -- including image embeds written as
 * ![description](url). Falls back to a plain message when the hub disallows
 * rich text (chat_rich_text) or the client did not negotiate RTF0, so a caller
 * never has to check either itself. */
typedef int (*hfunc_send_rich_message)(struct plugin_handle*, struct plugin_user* user, const char* message);
/* Returns 1 if a message to `user` may be sent as rich text, ie. the hub allows
 * it and the client negotiated RTF0. Needed when the rich and the plain variant
 * of a message differ in more than the RT flag: send_rich_message() falls back
 * by sending the very same string unformatted, which would expose markdown
 * markup and backslash escapes to a client that cannot render them. */
typedef int (*hfunc_user_supports_rich_text)(struct plugin_handle*, struct plugin_user* user);
typedef int (*hfunc_send_broadcast_message)(struct plugin_handle*, const char* message);
/* Send a hub message to every locally connected, logged-in user whose
 * credentials lie in [low, high]. Returns how many it was sent to. Federated
 * users are left out: their own hub speaks to them. */
typedef int (*hfunc_send_chat)(struct plugin_handle*, enum auth_credentials low, enum auth_credentials high, const char* message);
typedef int (*hfunc_send_status)(struct plugin_handle*, struct plugin_user* to, int code, const char* message);
typedef int (*hfunc_send_user_command)(struct plugin_handle*, struct plugin_user* user, const char* name, int context, const char* command);
typedef int (*hfunc_user_disconnect)(struct plugin_handle*, struct plugin_user* user);
typedef int (*hfunc_ban_user)(struct plugin_handle*, struct plugin_user* user, int seconds, const char* reason);
typedef int (*hfunc_unban)(struct plugin_handle*, const char* target);
/* User-account storage access, routed to whatever auth/storage plugin is loaded.
   A business-logic plugin (e.g. self-registration) uses these instead of talking
   to a specific storage plugin. Return 1 on success, 0 on failure/not-found. */
typedef int (*hfunc_auth_get_user)(struct plugin_handle*, const char* nick, struct auth_info* out);
typedef int (*hfunc_auth_register_user)(struct plugin_handle*, struct auth_info* user);
typedef int (*hfunc_auth_update_user)(struct plugin_handle*, struct auth_info* user);
typedef int (*hfunc_auth_delete_user)(struct plugin_handle*, struct auth_info* user);
/* Pass every stored account to the callback, password cleared. Every storage
   plugin that can enumerate is asked, so with more than one loaded the list is
   their union. Returns the number of accounts, or -1 if no loaded storage
   plugin can enumerate its accounts. */
typedef int (*hfunc_auth_list_users)(struct plugin_handle*, auth_list_users_callback callback, void* ptr);
typedef int (*hfunc_command_add)(struct plugin_handle*, struct plugin_command_handle*);
typedef int (*hfunc_command_del)(struct plugin_handle*, struct plugin_command_handle*);

typedef void (*hfunc_command_foreach_callback)(struct plugin_handle*, const struct plugin_command_info*, void* ptr);
typedef void (*hfunc_command_foreach)(struct plugin_handle*, enum auth_credentials credentials, hfunc_command_foreach_callback callback, void* ptr);

typedef size_t (*hfunc_command_arg_reset)(struct plugin_handle*, struct plugin_command*);
typedef struct plugin_command_arg_data* (*hfunc_command_arg_next)(struct plugin_handle*, struct plugin_command*, enum plugin_command_arg_type);

typedef size_t (*hfunc_get_usercount)(struct plugin_handle*);

/* Per-user plugin storage. Each plugin gets at most one opaque pointer per user,
   keyed by its own handle. set_user_data(plugin, user, NULL, NULL) clears it.
   Setting over an existing value first runs the previous value's cleanup. The
   cleanup (if non-NULL) is guaranteed to run exactly once: when the value is
   replaced/cleared, when the user is destroyed, or when the plugin is unloaded
   while the user is still connected -- so a plugin never has to chase user
   logouts to free per-user state. */
typedef void  (*hfunc_set_user_data)(struct plugin_handle*, struct plugin_user* user, void* data, plugin_user_data_free cleanup);
typedef void* (*hfunc_get_user_data)(struct plugin_handle*, struct plugin_user* user);

/* A stable, non-recycled identifier for a connection. Unlike the SID (recycled
   as users come and go), this is unique for the lifetime of the hub process, so
   it is safe to use as a key for correlating a user across callbacks. */
typedef uint64_t (*hfunc_get_user_connection_id)(struct plugin_handle*, struct plugin_user* user);

/* Property accessors for the opaque struct plugin_user. The string and address
   results point into the hub's own storage: they are valid for the duration of
   the callback only, and must not be modified or freed. Copy anything that has
   to outlive the call. All of these tolerate a NULL user, returning ""/NULL/0
   as appropriate, so a caller can chain them without a guard. */
typedef sid_t (*hfunc_get_user_sid)(struct plugin_handle*, struct plugin_user* user);
typedef const char* (*hfunc_get_user_nick)(struct plugin_handle*, struct plugin_user* user);
typedef const char* (*hfunc_get_user_cid)(struct plugin_handle*, struct plugin_user* user);
typedef const char* (*hfunc_get_user_user_agent)(struct plugin_handle*, struct plugin_user* user);
typedef const struct ip_addr_encap* (*hfunc_get_user_address)(struct plugin_handle*, struct plugin_user* user);
typedef enum auth_credentials (*hfunc_get_user_credentials)(struct plugin_handle*, struct plugin_user* user);

/* The locally connected user with this nick, or NULL. The match falls back to
   ignoring case, as account lookups do, so the account "Boss" finds a user who
   logged in to it as "boss". Federated users are not returned: there is no
   local connection to act on. Valid for the duration of the callback only. */
typedef struct plugin_user* (*hfunc_get_user_by_nick)(struct plugin_handle*, const char* nick);

/* Returns the negotiated TLS protocol version string (e.g. "TLSv1.3") for a
 * user's connection, or NULL if the user is not connected over TLS (plaintext
 * adc://, or a remote user learned over federation with no local socket). */
typedef const char* (*hfunc_get_tls_version)(struct plugin_handle*, struct plugin_user*);

typedef char* (*hfunc_get_hub_name)(struct plugin_handle*);
typedef void  (*hfunc_set_hub_name)(struct plugin_handle*, const char*);
typedef char* (*hfunc_get_hub_description)(struct plugin_handle*);
typedef void  (*hfunc_set_hub_description)(struct plugin_handle*, const char*);

/*
 * HIS0, chat history replay (API 10). A plugin that keeps main chat replays it
 * to a user that agreed to the extension, from its login hook:
 *
 *  - user_supports_history: 1 if the hub announced HIS0 to this user.
 *  - get_user_history_since: the hub time its login INF named as how far it
 *    has read, or 0 where it named none -- a newcomer.
 *  - send_history_line: one replayed line, with when it was said, by whom, and
 *    the PLUGIN_CHAT_* flags it had. Rich text goes out as such only where the
 *    hub allows it and the user negotiated RTF0.
 *  - send_history_end: the IHIS that must end every replay, once per login,
 *    even when there was nothing to send. 'gap' says the history kept did not
 *    reach back to the time the user named.
 *  - get_time: the hub's clock, as it stamps chat (TS) -- called
 *    from on_user_chat_message, the time that line was relayed with.
 *  - get_history_space: the bytes of history that may be queued to the user now
 *    without risking its connection to the send queue limit.
 */
typedef int (*hfunc_user_supports_history)(struct plugin_handle*, struct plugin_user* user);
typedef time_t (*hfunc_get_user_history_since)(struct plugin_handle*, struct plugin_user* user);
typedef int (*hfunc_send_history_line)(struct plugin_handle*, struct plugin_user* user, time_t when, const char* nick, const char* cid, const char* message, int flags);
typedef int (*hfunc_send_history_end)(struct plugin_handle*, struct plugin_user* user, size_t count, int gap);
typedef time_t (*hfunc_get_time)(struct plugin_handle*);
typedef size_t (*hfunc_get_history_space)(struct plugin_handle*, struct plugin_user* user);

/**
 * These are functions created and initialized by the hub and which can be used
 * by plugins to access functionality internal to the hub.
 */
struct plugin_hub_funcs
{
	hfunc_send_message send_message;
	hfunc_send_broadcast_message send_broadcast_message;
	hfunc_send_status send_status_message;
	hfunc_send_user_command send_user_command;
	hfunc_user_disconnect user_disconnect;
	hfunc_ban_user ban_user;      /* Ban a user (cid+nick) cluster-wide, persist, disconnect; seconds=0 is permanent; reason may be NULL */
	hfunc_unban unban;            /* Lift a ban by nick/CID/IP cluster-wide */
	hfunc_auth_get_user auth_get_user;           /* Look up a stored user record via the storage plugin(s) */
	hfunc_auth_register_user auth_register_user; /* Create a stored user record */
	hfunc_auth_update_user auth_update_user;     /* Update a stored user record */
	hfunc_auth_delete_user auth_delete_user;     /* Delete a stored user record */
	hfunc_auth_list_users auth_list_users;       /* Enumerate the stored user records */
	hfunc_command_add command_add;
	hfunc_command_del command_del;
	hfunc_command_foreach command_foreach;
	hfunc_command_arg_reset command_arg_reset;
	hfunc_command_arg_next command_arg_next;
	hfunc_get_usercount get_usercount;
	hfunc_set_user_data set_user_data;
	hfunc_get_user_data get_user_data;
	hfunc_get_user_connection_id get_user_connection_id;
	hfunc_get_user_sid get_user_sid;
	hfunc_get_user_nick get_user_nick;
	hfunc_get_user_cid get_user_cid;
	hfunc_get_user_user_agent get_user_user_agent;
	hfunc_get_user_address get_user_address;
	hfunc_get_user_credentials get_user_credentials;
	hfunc_get_user_by_nick get_user_by_nick;
	hfunc_get_hub_name get_name;
	hfunc_set_hub_name set_name;
	hfunc_get_hub_description get_description;
	hfunc_set_hub_description set_description;
	hfunc_get_tls_version get_tls_version;
	hfunc_send_rich_message send_rich_message;
	hfunc_user_supports_rich_text user_supports_rich_text;
	hfunc_send_chat send_chat;
	hfunc_user_supports_history user_supports_history;
	hfunc_get_user_history_since get_user_history_since;
	hfunc_send_history_line send_history_line;
	hfunc_send_history_end send_history_end;
	hfunc_get_time get_time;
	hfunc_get_history_space get_history_space;
};

struct plugin_handle
{
	struct uhub_plugin* handle;     /* Must NOT be modified by the plugin */
	const char* name;               /* plugin name */
	const char* version;            /* plugin version */
	const char* description;        /* plugin description */
	void* ptr;                      /* Plugin specific data */
	const char* error_msg;          /* Error message for registration error. */
	size_t plugin_api_version;      /* Plugin API version */
	size_t plugin_funcs_size;       /* Size of the plugin funcs */
	struct plugin_funcs funcs;      /* Table of functions that can be implemented by a plugin */
	struct plugin_hub_funcs hub;    /* Table of core hub functions that can be used by a plugin */
};


#define PLUGIN_INITIALIZE(PTR, NAME, VERSION, DESCRIPTION) \
	do { \
		PTR->name = NAME; \
		PTR->version = VERSION; \
		PTR->description = DESCRIPTION; \
		PTR->ptr = NULL; \
		PTR->error_msg = NULL; \
		PTR->plugin_api_version = PLUGIN_API_VERSION; \
		PTR->plugin_funcs_size = sizeof(struct plugin_funcs); \
		memset(&PTR->funcs, 0, sizeof(struct plugin_funcs)); \
	} while (0)

/**
 * Implemented by the plugin.
 *
 * @param handle[out] Sets all information by the plugin
 * @param config A configuration string
 * @return 0 on success, -1 on error.
 */
PLUGIN_API int plugin_register(struct plugin_handle* handle, const char* config);

/**
 * @return 0 on success, -1 on error.
 */
PLUGIN_API int plugin_unregister(struct plugin_handle*);

typedef int (*plugin_register_f)(struct plugin_handle* handle, const char* config);
typedef int (*plugin_unregister_f)(struct plugin_handle*);

#endif /* HAVE_UHUB_PLUGIN_HANDLE_H */
