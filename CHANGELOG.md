# Changelog

All notable changes to MCP Gate are documented here.
Format follows [Keep a Changelog](https://keepachangelog.com/).

## [Unreleased]

## [0.2.4] — 2026-12-06

### Security
- Fail-closed agent host and command-set authorization.
- Fresh policy validation before command dispatch.
- Transactional SQLite approval queue with one-shot execution claims.
- No automatic replay after an uncertain execution outcome.
- Legacy queue migration without execution of historical requests.
- Isolated S1-S3 release integration tests.

### Upgrade notes
- Security-related compatibility change: each agent needs explicit allowed hosts and enabled allow command sets. Empty lists deny access; new hosts are not automatically granted.
- Use named agents instead of the legacy global execution key. Its previous compatibility setting no longer enables agent execution through the guarded entry points.
- Before upgrading, quiesce agent requests, resolve pending approvals and make a protected backup. Existing JSON approval records are retained and imported as non-executable history; pending legacy requests must be resubmitted.
- The SQLite approval queue does not guarantee exactly-once remote effects. After a lost connection or crash, reconcile an uncertain operation before any manual retry. Do not replay old queue entries on rollback.

## [0.2.3] — 2026-10-17

### Changed
- **Documentation for 0.2.** README rewritten (what's new, upgrade notes, request lifecycle diagram, new settings);
  `docs/guide.md` now covers 2FA, identity confirmation, Settings → Security, emergency commands, timed agents,
  key restrictions, events, the activity dashboard and Prometheus.
- **New screenshots (EN/RU)** taken on a demo instance with fictitious data; duplicate copies removed.
- The screenshot capture scripts are no longer part of the repository.
- `SECURITY.md`: supported versions are 0.2.x.

## [0.2.2] — 2026-10-13

### Security
- The legacy global API key (bcrypt `mcp_api_key_hash`, requests run as agent `__global__` without host /
  command-set restrictions, grants or IP binding) is **refused by default**. Create a dedicated agent instead.
  **Upgrade:** if a client still uses it, switch on Settings → Security → "Accept the legacy global API key"
  (identity confirmation required; the change is reported as a security event).

## [0.2.1] — 2026-10-13

### Changed
- The container runs as an unprivileged user (uid 10001) instead of root.
  **Upgrade:** `chown -R 10001:10001 ./data` before starting the new image.
- Bind address of the published port is configurable: `MCPGATE_BIND` in `.env` (default `0.0.0.0`; a LAN IP or
  `127.0.0.1` keeps the UI and API off other interfaces).

## [0.2.0] — 2026-10-13

### Added
- **Admin 2FA (TOTP).** Enrollment wizard on first login (QR code), 10 one-time recovery codes, "remember this
  device". Can be switched off in Settings → Security (identity confirmation required); emergency reset
  `docker exec -it mcp-gate python cli.py totp-reset`.
- **Identity confirmation (step-up).** Password + 2FA code, valid N minutes, for creating agents and issuing keys,
  secrets, backup/restore, admin console, SSH keys, notification channels, security settings and the MCP token
  view. The UI asks and retries the action automatically.
- **Settings → Security.** 2FA requirement, session idle / absolute timeouts, remembered-device days, lockout
  policy, confirmation window, HTTPS-only sensitive actions, "End all sessions".
- **Events → notify-gate.** Security and ops events (logins, agent / host / command set / secret changes, key
  issue, SSH keys, console commands, exports, approvals, timed grants, blocked commands, refused agent keys, OAuth)
  are classified in one middleware and delivered through a durable outbox with retries to a notify-gate JSON
  source (`NOTIFY_GATE_URL`, `NOTIFY_GATE_SOURCE`, `NOTIFY_GATE_TOKEN`). Telegram / SMTP as fallback or in
  parallel, flood aggregation, per-event on/off and severity, delivery journal (Notifications page).
- **Activity dashboard.** Hourly commands ok / blocked / error / pending (24 h, 7 d, 30 d), per agent and per
  host, authentication failures, top block reasons and blocked commands; counters survive audit trimming.
- **Prometheus `/metrics`**, restricted by `METRICS_CIDRS`.
- Agent keys: **allowed IP/CIDR** and **key lifetime** per agent; last use (time, IP) on the agent card.
- Client IP in audit entries (`X-Forwarded-For` honoured only from `TRUSTED_PROXIES`).
- `cli.py`: `totp-reset`, `password`, `revoke-sessions`.

### Changed
- **Agent keys are stored as HMAC-SHA256** with a server pepper (`MCPGATE_KEY_PEPPER`) and shown once, when
  issued. Existing keys are migrated on start and keep working; `GET .../reveal-key` returns 410. Creating an
  agent without a key now issues one.
- Admin password hashed with argon2id (a bcrypt hash is accepted once and re-hashed).
- Sessions: signed, idle + absolute timeout, revocation epoch, `SameSite=Strict`; state-changing requests must
  carry a matching `Origin`.
- OAuth consent page requires the 2FA code (when enabled) and locks out repeated failures.
- A refused agent key gets the reason (disabled / grant expired / key expired / IP not allowed).
- Agent keys are checked before the bcrypt global key (no bcrypt on every request).
- Master key (`MCPGATE_MASTER_KEY`) and session key (`MCPGATE_SESSION_KEY`) can be kept in `.env`.
- Dockerfile: `PIP_INDEX_URL` / `PIP_TRUSTED_HOST` build args for private package mirrors.

### Security
- Dashboard, Agents and Command sets pages embedded encrypted agent keys in the HTML.
- Instance settings could switch authentication off (`auth_type`) and exposed the password hash to the browser.
- Config cache corruption: masking the Telegram token in `GET /api/admin/telegram` modified the cached config,
  so notifications were then sent with the masked token.

### Upgrade notes
- All admin sessions end after the upgrade; the first login runs 2FA enrollment.
- Keep `.env` in backups: `MCPGATE_KEY_PEPPER` and `MCPGATE_MASTER_KEY` are needed to verify agent keys and
  decrypt secrets. New dependencies: `pyotp`, `argon2-cffi`, `segno`.

## [0.1.6] — 2026-10-12

### Added
- **Timed (just-in-time) agents.** New agent field `auto_off_min` (0–1440). When it is greater than 0,
  switching the agent on opens a grant for that many minutes; a background task switches the agent off
  when the grant expires. Permanent agents (`0`) behave as before. Every entry point (static agent key,
  OAuth token, `/api/exec`, tool calls) checks `storage.agent_active()`.
- Agents UI: "Auto-off, min" field, countdown badge for live grants, periodic refresh of the list.
- `ops` notification event (grant on / manual off / expired), not subject to cooldown.

### Changed
- A request with the key of a disabled agent or of an expired grant gets **403 with the reason**
  instead of a generic 401.
- Saving a permanent agent clears a stale grant timestamp.

### Security
- **Rotated agent keys stayed valid.** The key cache was not invalidated on key regeneration or edit,
  and cache hits were not checked against the agent's current key.
- **`/ws/audit` required no session.** The HTTP auth middleware does not apply to WebSocket, so the live
  audit stream (including command output) was readable by anyone able to reach the port.
- `GET /api/admin/agents` returned `encrypted_api_key` to the browser; it now returns `has_key` only
  (fixes the "No key" badge shown on every agent).
- A queued command could still run (manual approval or optimistic timeout) after its agent was
  disabled or its grant expired; such requests are now rejected.
- Key reveal and key regeneration are written to the audit log.
- The OAuth "agent not found" page no longer reflects the submitted `agent_id`.

### Fixed
- `server.json` version was stale.

## [0.1.5] — 2026-10-01

### Security
- **Double execution of approved commands** — manual approve (`/api/admin/approve`) and optimistic
  timeout (`tasks.approval_loop`) executed the command, then the waiting MCP handler executed it again.
  Now `executor.run_queued()` is the single executor; the waiter only reads the stored result.
- **`write_sandbox_file` had no authorization** — now requires a whitelist entry `write_sandbox_file`
  (host + agent sets) and honours its approval mode; operator sees full content + sha256.
- **Parameter injection** — every parameter value is `shlex.quote`d; absolute paths reject `..`/`//`
  and a protected list (`/root`, `/proc`, `.ssh`, `/opt/mcp-gate/data`, shadow, sudoers, host keys).
- **Deny-sets were exact-string only (never matched)** — now word-prefix matched per simple command
  of the resolved command line.
- **OAuth** — PKCE S256 enforced; code bound to client_id + redirect_uri; redirect_uri must be
  registered (https or loopback); clients persisted; tokens stored as SHA-256; `?token=` removed;
  constant-time MCP_TOKEN compare; `state` URL-encoded.
- **Output scrubber** — private keys, `*password*/*token*/*secret*/api_key` values, Bearer, JWT,
  URL credentials are redacted in every result.
- `os.umask(0o077)`: files under `/data` are created 0600.

### Fixed
- SSH exec no longer deadlocks on large output; per-host `ssh_timeout` / `max_output_lines` applied.
- Sandbox dir created 0700 and refused if not owned by the SSH user or group/world-writable.
- Approval notifications bypass cooldown; Telegram HTML escaping of commands.
- Approvals UI shows the resolved command and file payload.
- `exec_command` tool description reduced to set ids (was ~10 KB per request).
- `.dockerignore`: `**/*.bak*` (root-only patterns let app/*.bak into the image).

## [0.1.4] — 2026-05-29

### Security
- **Reflected XSS in OAuth authorize page** — `client_id`, `redirect_uri`, `state` and
  `code_challenge` query params were interpolated into the authorization form unescaped.
  Since that page also collects the `MCP_TOKEN`, an injected script could exfiltrate it.
  All reflected values are now HTML-escaped.

### Added
- **Static Bearer auth for first-party clients** — `_require_mcp_auth` now accepts an
  agent's `api_key` directly as a Bearer token (via `storage.verify_agent_key`), bypassing
  the OAuth 2.0 DCR handshake. First-party clients (e.g. OpenWebUI) no longer break after a
  container/host restart, because there is no in-memory DCR client/auth-code state to lose.
  The OAuth DCR flow is unchanged for third-party clients.

### Performance
- **Cached Fernet instance** — the secrets key file was re-read from disk on every
  encrypt/decrypt; `verify_agent_key` does this per agent on every MCP request. The Fernet
  object is now cached and refreshed only when the key file's mtime changes.
- **mtime-cached YAML loaders** — `load_config`, `load_hosts`, `load_agents`,
  `load_command_sets` and `load_secrets` re-read and re-parsed YAML on every call (auth
  middleware, `/health`, per-request authorization). Now served from an mtime-keyed cache
  invalidated on write, eliminating redundant disk reads and parsing on hot paths.

### Fixed
- **SSH pool lock race** — `_get_pool_lock` had a check-then-create TOCTOU window allowing
  two threads to create competing locks for the same host; now guarded with `setdefault`.
- **known_hosts removal ignored port** — the UI "clear fingerprint" action hardcoded port 22;
  it now parses paramiko's `[host]:port` form and sends the real port.
- **`api_auth_status` evaluated auth twice** per request; now computed once.
- **`server.json` version was stale** (0.1.2) and out of sync with the package version.

### Removed
- Dead `_pool_meta` dict in `ssh_client.py` (declared, never used).

## [0.1.3] — 2026-05-15

### Fixed
- **CRITICAL: `get_queue_item` / `update_queue_status` missing from storage** — both
  functions were used by `mcp_transport.py` but never defined, causing `AttributeError`
  on every pending-approval request via MCP transport
- **CRITICAL: `cleanup_expired` set status `"approve"`/`"reject"`** instead of
  `"approved"`/`"rejected"` — mismatch with `mcp_transport.py` status checks meant
  auto-approve and auto-reject on timeout never worked correctly
- **Circular import** — `export_backup()` in `storage.py` did `from main import VERSION`;
  replaced with `from constants import VERSION`
- **MCP approval polling held connection 120 s** — replaced 2 s polling loop in
  `mcp_transport._exec_tool` with `asyncio.wait_for(event.wait(), timeout)`;
  MCP handler now wakes instantly when operator approves/rejects
- **Rate limiting field ignored** — `host.rate_limit` and `agent.rate_limit` were
  stored and displayed but never checked at execution time; now enforced in
  `executor.execute_command()` with sliding 60 s window
- **WebSocket dead-client accumulation** — `ws_broadcast` had no timeout; slow or
  disconnected clients could block the broadcast loop. Added `asyncio.wait_for(timeout=2s)`
  with automatic removal of dead connections
- **SMTP flood on command storms** — Telegram and SMTP shared a single cooldown key;
  SMTP could flood independently. Now each channel has its own cooldown counter
- **Unresolved `{placeholder}` after param substitution** — if template had a
  `{name}` that was not in `params` spec, it passed silently. Now raises `ValueError`

### Added
- **SQLite audit log** — replaced O(N) JSONL full-file reads with indexed SQLite
  (`audit.db`, WAL mode, indexes on ts/host_id/status/source). Automatic one-time
  migration from `audit.jsonl` on first start; old file renamed to `audit.jsonl.bak`
- **SSH connection pool** — reuses paramiko connections per host (TTL 300 s,
  per-host `threading.Lock` for serialised access). Eliminates TCP+SSH handshake
  overhead on every command
- **Command set in-process cache** — `get_command_set()` caches results for 5 s,
  reducing YAML reads on the authorization hot path. Invalidated on write
- **`asyncio.Event`-based approval signalling** — `app_state.create_approval_event(aid)` /
  `signal_approval(aid)` infrastructure; `tasks.approval_loop` and manual approve/reject
  routes both signal the event for instant MCP handler wake-up
- **MCP token management API** — `GET /api/admin/mcp-tokens` (list active OAuth tokens,
  masked), `DELETE /api/admin/mcp-tokens/{hash}` (revoke by SHA-256 prefix),
  `GET /api/admin/mcp-tokens/count`
- **`SECURE_COOKIE` env var** — controls the `Secure` flag on the session cookie.
  Default `0` (no Secure flag) for LAN deployments behind Traefik; set `1` when
  running with direct HTTPS without a TLS-terminating proxy

### Security
- Approval re-authorization now blocks auto-approve if whitelist changed since queuing
- Rate limits enforced at executor level (previously cosmetic UI-only field)

## [0.1.2] — 2026-04-04

### Fixed
- **CRITICAL: Disabled agent still accepted MCP requests** — `_require_mcp_auth()` only
  validated token expiry but did not check `agent.enabled`. Toggling an agent OFF in
  WebUI had no effect on active MCP sessions. Now both `_require_mcp_auth()` and
  `_exec_tool()` verify agent is enabled; disabled agents get HTTP 403 immediately
- **Dashboard "Approvals" card overflow** — pending approvals with long commands or
  many items overflowed the card boundary. Added `max-height` with scroll
- **Host setup script used wrong field name** — `routes_onboarding.py` read
  `h.get("username")` but hosts.yaml stores it as `user`. Always defaulted to
  "mcp-reader" regardless of actual config
- **Duplicate `downloadSetup()` function** in dashboard.html — two identical
  definitions caused the first to be silently overwritten
- **Duplicate `data-i18n` attributes** on dashboard metric labels — cosmetic but
  produced invalid HTML
- **Duplicate Setup button** on host tiles in dashboard
- **Missing SPDX header** in `routes_onboarding.py` — Copyright and GitHub URL
  lines were absent

### Changed
- `.gitignore` — added `*.bak` pattern (previously only `*.bak_*` was covered,
  leaving `*.bak` and `*.bak2` files unignored)
- `.dockerignore` — added `*.bak[0-9]*` pattern and `.github/` exclusion
- README.md — comprehensive rewrite with detailed architecture diagram, all 12+
  screenshots, step-by-step installation guide, Nginx reverse proxy example,
  update instructions, security model explanation

### Security
- Agent disable toggle now immediately blocks all MCP protocol access (OAuth
  tokens are validated against live agent state on every request)

## [0.1.1] — 2026-04-02

### Fixed
- **`$store is not defined` on approval confirm** — Alpine.js `$store` magic property
  is only available in HTML template directives; plain JS callbacks (`resolve()`,
  WebSocket `onmessage`) must use `T()` global helper or `Alpine.store()` directly.
  Replaced all bare `$store.i18n.t()` calls with `T()` in `approvals.html`
- **`GET /api/admin/pending` → 404** — `base.html` fetches this endpoint on every
  page load to initialize the nav badge counter; endpoint was missing.
  Added `GET /api/admin/pending` → `storage.get_pending_approvals()`
- **WebSocket `RuntimeError` spam in logs** — `ws_audit` ping loop raised
  `RuntimeError: Cannot call "send" once a close message has been sent.` when browser
  closed connection without a proper disconnect frame; was not caught by
  `except WebSocketDisconnect`. Changed to `except (WebSocketDisconnect, RuntimeError)`

### Added
- Pending approval toast notification on Dashboard when new approval arrives via WebSocket

## [0.1.0] — 2026-03-29

### Added
- **App-level authentication** — three modes: `basic` (built-in login with bcrypt password + HMAC-signed httpOnly cookie, 7-day sessions, first-time setup wizard), `proxy` (trust X-Forwarded-User from Authentik/Keycloak/etc.), `none` (no auth for homelabs behind VPN). Dedicated login page with appearance/i18n support
- **MCP Protocol transport** — Streamable HTTP (`POST /`) + SSE fallback. Claude.ai, Cursor, Windsurf, Continue, Cline connect natively via standard MCP connector
- **OAuth 2.0 authentication** — Dynamic Client Registration, PKCE S256, Bearer tokens (90-day), per-agent binding
- **Agents management** — create agents for Claude, ChatGPT, Gemini, Cursor, Windsurf, Continue, Cline, Open WebUI, Custom. Per-agent command sets, rate limits, allowed hosts
- **Command Sets** — reusable groups of commands with two types: Allow (whitelist) and Deny (blacklist, highest priority). Authorization formula: `(host_allow ∩ agent_allow) - (host_deny ∪ agent_deny)`
- **Parameterized commands** — variables in commands (`docker logs {container} --tail {lines}`) with regex validation, max_length, default values, shell character blocking
- **Secrets Vault** — Fernet-encrypted storage, `$SECRET{id}` substitution at execution time, output scrubbing, per-host binding
- **Unified exec pipeline** — single `execute_command()` for API, Console, and MCP transport. Auth → params → approval → secrets → SSH → scrub → audit
- **Host Setup Instructions** — three tabs: Quick (user + SSH key), Sudoers (sudo rules from command sets), Full (complete setup). Download .sh button, Deploy Key button (auto-deploy via SSH), Verify sudoers button
- **Host status polling** — live status dots on host cards (grid + list), 30-second refresh
- **Import/Export** — paste JSON or drag-and-drop .json files for hosts, agents, command sets, secrets
- **Audit improvements** — CRUD logging (create/update/delete/toggle/import), quick-filter chips, advanced filters, clickable cells, 24h/7d/clear, JSON/CSV export, WebSocket real-time updates
- **SSH Key Management** — full lifecycle: generate, rotate, deploy to hosts, per-host keys, known_hosts viewer
- **SSH security** — managed known_hosts (TOFU, reject-on-key-change MITM protection), path traversal protection, sanitization, backup export strips key_path
- **Appearance theming** — 6 built-in themes, glassmorphism, custom backgrounds, custom logo
- **Dashboard** — compact stat cards, host/agent tiles with ping status and command set tags, clickable 24h/7d metrics
- **i18n** — English and Russian, full coverage
- **Notifications** — Telegram bot and SMTP email alerts
- **Host/Agent duplication** — one-click clone with auto-generated ID

### Changed
- Modular codebase: split into 14 modules
- VERSION centralized in `constants.py`
- API key encryption: Fernet instead of bcrypt
- Entity ID validation: regex `^[a-z0-9][a-z0-9_-]{0,63}$`

### Fixed
- MCP transport respects approval modes
- Approval loop re-checks authorization before auto-approve

### Security
- Built-in auth system replacing broken basicAuth middleware
- SSH `AutoAddPolicy` replaced with `_ManagedHostKeyPolicy`
- Approval recheck before timeout auto-approve

## [0.0.6] — 2026-03-22

### Added
- Initial public release
- Basic whitelist-only SSH execution
- Web UI with dashboard, hosts, audit log
- 4 approval modes: auto, pessimistic, optimistic, strict
- Rate limiting per host
- Dry run mode
- BasicAuth for admin UI
