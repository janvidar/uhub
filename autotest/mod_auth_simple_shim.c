/*
 * uhub - A tiny ADC p2p connection hub
 * Copyright (C) 2007-2026, Jan Vidar Krey
 *
 * Pulls mod_auth_simple into autotest-bin so test_mod_auth_simple.tcc can drive
 * it directly. Renamed for the same reason as mod_chat_history_shim.c: every
 * plugin exports plugin_register() / plugin_unregister().
 */
#define plugin_register   mod_auth_simple_register
#define plugin_unregister mod_auth_simple_unregister
#include "plugins/mod_auth_simple.c"
