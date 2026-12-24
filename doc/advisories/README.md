# uhub security advisories

Remotely-triggerable security issues, indexed by advisory ID.

| ID | Summary | Severity | Affected | Fixed in |
|----|---------|----------|----------|----------|
| [UHUB-2026-001](UHUB-2026-001.md) | Unauthenticated heap OOB read in `adc_msg_parse()` (issue #85) | High | <= 0.5.0 | 0.6.0 |
| [UHUB-2026-002](UHUB-2026-002.md) | Multiple memory-safety crashes in the ADC parser and login path | High | <= 0.5.0 | 0.6.0 |
| [UHUB-2026-003](UHUB-2026-003.md) | Resource-exhaustion DoS (connection flood, send-queue, search amplification) | Medium | <= 0.6.0 | 0.6.1 (pending) |
| [UHUB-2026-004](UHUB-2026-004.md) | Remote heap memory corruption (code-execution candidate) in `check_user_agent()` | Critical | <= 0.5.0 | 0.6.0 |
| [UHUB-2026-005](UHUB-2026-005.md) | Hub-link authentication bypass by challenge reflection (issue #127) | Critical | 0.7.0 – 0.8.0, linking enabled | 0.8.1 |
| [UHUB-2026-006](UHUB-2026-006.md) | Link command injection through a nick on an `auth_proxy` slave (issue #128) | Critical | 0.7.0 – 0.8.0, `auth_proxy` enabled | 0.8.1 |
| [UHUB-2026-007](UHUB-2026-007.md) | Link command injection and ban removal through `!unban` (issue #129) | High | 0.8.0 | 0.8.1 |
| [UHUB-2026-008](UHUB-2026-008.md) | `exclusive` auth mode does not keep unknown nicks out (issue #130) | Medium | <= 0.8.0 | 0.8.1 |
| [UHUB-2026-009](UHUB-2026-009.md) | Use-after-free in the `auth_proxy` slave's pending-login registry | Critical | 0.7.0 – 0.8.1, `auth_proxy` enabled | 0.8.2 |
| [UHUB-2026-010](UHUB-2026-010.md) | `auth_proxy` slave applies a late master reply to the next login on the same SID | Medium | 0.7.0 – 0.8.1, `auth_proxy` enabled | 0.8.2 |
| [UHUB-2026-011](UHUB-2026-011.md) | NULL dereference when a client is disconnected by its own message | Medium | <= 0.8.1 | 0.8.2 |
| [UHUB-2026-012](UHUB-2026-012.md) | Any client can send messages as the hub itself (issue #131) | Medium | <= 0.8.2 | 0.8.3 |
| [UHUB-2026-013](UHUB-2026-013.md) | `!kick`, `!redirect` and `!ban` ignore rank (issue #134) | Low | 0.3.0 – 0.8.2 | 0.8.3 |
| [UHUB-2026-014](UHUB-2026-014.md) | Connections that never log in can take all of the hub's CPU | High | <= 0.8.3 | 0.8.4 |
| [UHUB-2026-015](UHUB-2026-015.md) | Oversized INF and feature lists lock out logins or stall the hub | High | <= 0.8.3 | 0.8.4 |
| [UHUB-2026-016](UHUB-2026-016.md) | Chat and connection policies do not apply to every form of message (issue #137) | Medium | <= 0.8.3 | 0.8.4 |
| [UHUB-2026-017](UHUB-2026-017.md) | Bans and accounts that cannot be read are treated as absent (issue #139) | Medium | <= 0.8.3 | 0.8.4 |
| [UHUB-2026-018](UHUB-2026-018.md) | A change of nick skips the ban and account checks (issue #143) | Medium | 0.8.0 – 0.8.3, with a plugin that allows it | 0.8.4 |
| [UHUB-2026-019](UHUB-2026-019.md) | Heap overflow in the kqueue backend | Medium | <= 0.8.3, BSD and macOS | 0.8.4 |
| [UHUB-2026-020](UHUB-2026-020.md) | Another local user can prepare the worker socket directory | Medium | 0.7.0 – 0.8.3, several workers | 0.8.4 |
| [UHUB-2026-021](UHUB-2026-021.md) | Smaller issues fixed in 0.8.4 | Low | <= 0.8.3 | 0.8.4 |

See [BACKPORT.md](BACKPORT.md) for per-release exposure (incl. Debian's 0.4.1)
and downstream cherry-pick guidance.

CVSS scores and advisory IDs are suggestions pending CVE/GHSA assignment.
