/*
 * uhub - A tiny ADC p2p connection hub
 * Copyright (C) 2007-2026, Jan Vidar Krey
 *
 * Pulls mod_no_guest_downloads into autotest-bin so
 * test_mod_no_guest_downloads.tcc can drive it directly. Renamed for the same
 * reason as in mod_auth_simple_shim.c.
 */
#define plugin_register   mod_no_guest_downloads_register
#define plugin_unregister mod_no_guest_downloads_unregister
#include "plugins/mod_no_guest_downloads.c"
