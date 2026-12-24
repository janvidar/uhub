# Backport guidance (downstream / distribution maintainers)

This note maps the advisories to release lines so maintainers shipping an older
uhub (notably **Debian, which ships 0.4.1**) can see exactly what they are
exposed to and what to cherry-pick.

## TL;DR

- The clean fix is to ship **0.6.0 or later** (fixes the RCE and all the parser
  memory-safety bugs), and ideally the latest release: 0.7.0 adds the
  resource-exhaustion mitigations (UHUB-2026-003), and 0.8.1 to 0.8.4 fix the
  issues listed further down.
- **0.4.1 → 0.5.0 is not a security upgrade.** It fixes several DoS bugs but
  *introduces* the user-agent RCE (UHUB-2026-004) and leaves the unauthenticated
  parser OOB reads in place. Do not treat the jump to 0.5.0 as remediation.
- If you must stay on an old base, backport the four 0.6.0 commits listed under
  "Minimum backport set" below.

## Per-release exposure

| Issue | 0.4.1 | 0.5.0 | Fixed in |
|-------|:-----:|:-----:|----------|
| UHUB-2026-001 — unauth `adc_msg_parse()` OOB read (#85) | affected | affected | 0.6.0 |
| UHUB-2026-002 — parser/login memory-safety crashes | affected | affected | 0.6.0 |
| UHUB-2026-004 — user-agent heap write (RCE candidate) | **not affected** | **affected** | 0.6.0 |
| UHUB-2026-003 — resource-exhaustion DoS | affected | affected | 0.7.0 |
| TLS-mismatch assert → hub shutdown (`76ff2a1`) | affected | fixed | 0.5.0 |
| SSL poll infinite loop (`0426cb5`) | affected | fixed | 0.5.0 |
| Timer infinite loop, #198 (`550740f`) | affected | fixed | 0.5.0 |
| Flood-control enforcement (`e2b0757`) | weaker | fixed | 0.5.0 |

Verified by inspecting the 0.4.1 tree directly: the `adc_msg_parse()` F-loop,
`set_feature_cast_supports()`, `adc_msg_terminate()`, `adc_msg_escape_length()`,
`adc_msg_remove_named_argument()`, and the SID pool all carry the same defects
that were only fixed in 0.6.0.

## The 0.4.1-specific twist (UHUB-2026-004)

0.4.1's `check_user_agent()` is the **safe** single-field version:

```c
memcpy(user->id.user_agent, ua, MIN(strlen(ua), MAX_UA_LEN));  /* one bounded copy */
```

The vulnerable two-field (product + version) logic was introduced *during* the
0.4.1 → 0.5.0 cycle by `652ac5f` and then mis-fixed by `1da917e` ("Fix crash due
to negative max copy length"), which moved a parenthesis and turned a guaranteed
crash into an attacker-controlled heap write. Consequences for a backporter:

- **Do not** cherry-pick `652ac5f` / `1da917e` onto a 0.4.1 base in isolation —
  that imports the RCE. If they are pulled in, you **must** also apply the 0.6.0
  fix `7782f7d`.

## Minimum backport set (onto a pre-0.6.0 base)

Cherry-pick these four to clear the RCE and the unauthenticated parser bugs:

| Commit | Advisory | What it fixes |
|--------|----------|---------------|
| `7782f7d` | UHUB-2026-004 | user-agent heap write (RCE candidate) — **only needed if the two-field UA code is present**, i.e. on 0.5.0+ or after backporting `652ac5f`/`1da917e` |
| `fa0f9b5` | UHUB-2026-001 | unauthenticated `adc_msg_parse()` OOB read (#85) |
| `3eb13a3` | UHUB-2026-002 (002-b) | `set_feature_cast_supports()` OOB read |
| see 002 table | UHUB-2026-002 | remaining parser/SID memory-safety fixes (`12b653a`, `4ac65cd`, `061271a`, `438b102`, `d1c1315`, `c533661`, `5e14745`, `4a7bc70`, `fe45404`) |

For DoS-in-depth, also backport the UHUB-2026-003 commits (`d5314a2`,
`283e3ad`, `1471dab`, `ffd6070`), first released in 0.7.0.

A pure 0.4.1 base does **not** need `7782f7d` (its UA code is already safe), but
**does** need everything else in this table.

## Operator mitigations (no rebuild)

Until a fixed package is available:

- Front the hub with a firewall connection-rate / max-connection limit.
- Set a conservative `max_send_buffer`.
- Restrict network reach (allowlist) — the OOB reads and the heap write both
  trigger before authentication, so config-level controls inside uhub cannot
  block them.

## Hub linking (0.7.0 – 0.8.0)

UHUB-2026-005, -006 and -007 are in the hub-to-hub link, which first shipped in
0.7.0. Releases before 0.7.0 have no linking and are not affected.

| Issue | 0.7.x | 0.8.0 | Fixed in |
|-------|:-----:|:-----:|----------|
| UHUB-2026-005 — link auth bypass by reflection (#127) | affected | affected | 0.8.1 |
| UHUB-2026-006 — nick injection via `auth_proxy` (#128) | affected | affected | 0.8.1 |
| UHUB-2026-007 — `!unban` injection / truncated CID (#129) | not affected | affected | 0.8.1 |

All three are fixed by a single commit: `45b0de6` on 0.8.x-stable (the 0.8.1 release), `75f0aaa` on master. Backport from the 0.8.x-stable one; it applies to 0.8.0 as is. It changes the link
handshake, so it must be deployed on every hub and worker of a cluster at the
same time; a patched hub cannot link with an unpatched one. On a 0.7.x base
the `hub_apply_unban()` / `link_broadcast_unban()` hunks have no counterpart
(that code arrived in 0.8.0) and can be dropped.

Operator mitigations without a rebuild: leave `link_secret` empty on hubs that
do not link, set `auth_proxy = 0`, and firewall the hub port to the other
cluster members.

## 0.8.2 (auth_proxy and the write path)

| Issue | 0.6.x | 0.7.x | 0.8.0 – 0.8.1 | Fixed in |
|-------|:-----:|:-----:|:-------------:|----------|
| UHUB-2026-009 — `auth_proxy` pending-login use-after-free | not affected | affected | affected | 0.8.2 |
| UHUB-2026-010 — late `auth_proxy` reply settles the next SID holder | not affected | affected | affected | 0.8.2 |
| UHUB-2026-011 — NULL dereference after a self-inflicted disconnect | affected | affected | affected | 0.8.2 |

Two commits, both on 0.8.x-stable and applying to 0.8.1 as they are:

- `f9cfeb8` (`7d31e16` on master): UHUB-2026-009 and UHUB-2026-011. The
  `netevent.c` hunks are the whole fix for UHUB-2026-011 and stand alone, so
  they are the part to take on a base without linking (0.6.x and older). The
  `hub.c` hunk (remote users) and the `link.c` hunks need 0.7.0 or later.
- `7dcd698` (`d20a976` on master): UHUB-2026-010. It extends the
  `LACQ`/`LVFY` field to `<sid>.<connid>`. The master echoes that field without
  reading it, so a patched slave works with an unpatched master. No
  coordinated cluster upgrade is needed.

Operator mitigations without a rebuild: `auth_proxy = 0` (UHUB-2026-009,
-010); `registered_users_only = yes` narrows UHUB-2026-011 to registered
users.

## 0.8.3 (the hub's own SID and command ranks)

| Issue | 0.4.1 | 0.5.x – 0.6.x | 0.7.x – 0.8.2 | Fixed in |
|-------|:-----:|:-------------:|:-------------:|----------|
| UHUB-2026-012 — messages sent as the hub's SID `AAAA` | affected | affected | affected | 0.8.3 |
| UHUB-2026-013 — `!kick` / `!redirect` / `!ban` ignore rank | `!kick` | `!kick` | all three | 0.8.3 |

Two commits, both on 0.8.x-stable and applying to 0.8.2 as they are:

- `7e2ba38` (`700c4e9` on master): UHUB-2026-012. A small change to
  `adc_msg_parse_verify()` plus a helper, `adc_msg_has_source()`; it applies
  to any base back to 0.5.0. On 0.4.1, which has no unrestricted bots, drop
  the `auth_cred_is_unrestricted()` term.
- `a8ce0f1` (`b6be8ca` on master): UHUB-2026-013. The rank check is
  self-contained; on a base without linking (before 0.7.0) the remote-user
  branch, which reads `origin_link`, goes, and only `!kick` needs the check.

Three more issues reported alongside these are fixed in 0.9.0 only, as their
fixes are larger than a stable release takes: hub-list registration not
verifying the server's certificate (#135; 0.7.0 – 0.8.2), link traffic in
plain text (#133; 0.7.0 – 0.8.2, where links do not use TLS at all), and
mod_users handing out unrestricted bot levels (#132; never in a release).
Without a rebuild: leave `reg_server_url` empty, and run links only over a
network you trust.

## 0.8.4 (resource limits and access checks)

| Issue | 0.4.1 – 0.5.x | 0.6.x | 0.7.x | 0.8.0 – 0.8.3 | Fixed in |
|-------|:-------------:|:-----:|:-----:|:-------------:|----------|
| UHUB-2026-014 — CPU use before login | affected | affected | affected | affected | 0.8.4 |
| UHUB-2026-015 — INF and feature lists | in part | affected | affected | affected | 0.8.4 |
| UHUB-2026-016 — message forms that skip policy | affected | affected | affected | affected | 0.8.4 |
| UHUB-2026-017 — unreadable bans and accounts | affected | affected | affected | affected | 0.8.4 |
| UHUB-2026-018 — change of nick | not affected | not affected | not affected | affected | 0.8.4 |
| UHUB-2026-019 — kqueue overflow | affected | affected | affected | affected | 0.8.4 |
| UHUB-2026-020 — worker socket directory | not affected | not affected | affected | affected | 0.8.4 |
| UHUB-2026-021 — smaller issues | in part | in part | affected | affected | 0.8.4 |

Six commits on 0.8.x-stable, which apply to 0.8.3 in this order. Each covers
more than one advisory:

- `ca4f112`: UHUB-2026-014, -019, and the metrics part of -021
- `96b20c8`: no advisory; linked hubs drop the link on a long chat line
- `3074bb1`: UHUB-2026-020, and the signal part of -021
- `13b3588`: UHUB-2026-015 and -016
- `054088f`: UHUB-2026-017, -018, and the challenge part of -021
- `31720b1`: the chat history and file permission parts of UHUB-2026-021

They were written for 0.8.3, and an older base needs them adapted. Take
UHUB-2026-014 first: it needs no login. No option, plugin API or link protocol
changes, so linked hubs can be upgraded one at a time.

Not fixed in 0.8.4, as with 0.8.3: #133 and #135, see above.

## Exclusive authentication (all releases <= 0.8.0)

UHUB-2026-008 is not specific to linking: the refusal-becomes-guest collapse
in `acl_get_access_info()` and mod_auth_sqlite's ignored `exclusive` flag are
present in every release up to 0.8.0, including 0.4.1. The fix is commit `5ff21d7` on 0.8.x-stable (`c01fe6f` on master); the 0.8.x one is the better base for a backport. On a base without mod_guest_passwd or linking, only the
`set_credentials()` (inf.c), `plugin_auth_get_user()` (plugininvoke.c) and
mod_auth_sqlite `get_user()` hunks apply. Mitigation without a rebuild:
`registered_users_only = yes`.

