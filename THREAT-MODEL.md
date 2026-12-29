# Threat model: Klavidor Agent Access (`klavidor-agent`)
<!-- threat-model-format: 1 -->

## System
Klavidor Agent Access is a privilege-separated credential broker for AI agents consisting of the `klavidor-agentd` Linux daemon (AGPL-3.0, run as `_klavidor-agent` under systemd), the `klavidor-agent` CLI & MCP JSON-RPC 2.0 stdio server (AGPL-3.0), Apache-2.0 Rust crates (`klavidor-agent-policy`, `klavidor-agent-ipc`, `klavidor-agent-client`), TypeScript (`@klavidor/agent`) and Python (`klavidor-agent`) SDKs, and curated presets (`presets/v1/presets.json`). AI agents hold only opaque capability handles over a local `AF_UNIX` `ipc1` socket while `klavidor-agentd` obtains post-quantum-hybrid (`kx1` + `sig2`) phone approvals via Klavidor Server, injects credentials on the wire, enforces `policy1` rules, and scrubs responses.
Deployment: single-host local daemon (`_klavidor-agent`) serving local agent processes over `0600` Unix sockets, connecting outbound over HTTPS to Klavidor Server and approved target APIs (assumed: multi-user host isolation relies on Linux UID separation and optional `bwrap`/sandbox-mounted sockets; `klavidor-agentd` is not exposed directly to the network).
Does not ship to production: `crates/klavidor-agent-testkit/**` (CI test harness), `crates/klavidor-agentd/tests/**`, `sdk/ts/test/**`, `sdk/python/tests/**`, `target/**`, and local `--dev-mock` mode.

## Principals
- P1 Hostile upstream / web content: Remote APIs, redirected CDN hosts, or web pages reached through the broker or clean-room browser. Controls: HTTP responses, headers, compressed/chunked bodies, redirects, DNS replies, TLS certificates, and page/accessibility content. Trusted for: nothing.
- P2 AI agent process: Local (potentially prompt-injected) agent using MCP stdio, CLI, or Rust/TS/Python SDKs over `ipc1`. Controls: `ipc1` frames, `hello` agent slug (when `!sandbox_verified`), HTTP method/URL/headers/body/GraphQL, profile args/cwd, browser actions, reason text, and agent-writable workspace files. Trusted for: nothing.
- P3 Unprivileged co-tenant local OS user: Another UID on the same Linux host. Controls: local Unix socket connection attempts and probes of world-readable paths. Trusted for: nothing.
- P4 Klavidor relay server: Network relay mediating `agent1` encrypted envelopes and DPoP tokens. Controls: HTTP status/headers (`DPoP-Nonce`), token refresh responses, and ordering/replay/omission of encrypted `AgentRelease`, `RunnerControl`, and `ApproverSet` payloads. Trusted for: transport availability only (not plaintext secrets or forged phone signatures).
- P5 Local host operator / root: Deploys `klavidor-agentd`, systemd units, `runner-state.json`, root-owned executables, and sandbox socket mounts. Controls: daemon flags, systemd config, paired state file, and host filesystem. Trusted for: host integrity and initial pairing.
- P6 Enrolled human approver (Klavidor mobile app): Holds vault secrets and `ApproverSet` signing keys. Controls: `AgentRelease` approvals/denials/narrowing, `RunnerControl` commands, `ApproverSet` rotations, and capability manifests. Trusted for: authorizing/narrowing credential releases and policy definitions.

## Assets
- A1 Vault & session credentials: Real API keys, Basic/SigV4/OAuth secrets, minted tokens, and Class A signatures held transiently in `SecretSlab` or injected on outbound requests.
- A2 Runner identity & relay tokens: `runner_sig` (`sig2`), `runner_kx` (`kx1`), Ed25519 DPoP key, OAuth access/refresh tokens, `ApproverSet`, and replay state in `runner-state.json`.
- A3 External API & local execution authority: Scoped REST/GraphQL/body-constrained calls, WYSIWYS one-shot actions, pinned CLI profile execution, clean-room browser sessions, and Git `SSHSIG` signing.
- A4 Host & internal network boundary: `_klavidor-agent` process memory, host filesystem, loopback/RFC1918/link-local/cloud-IMDS endpoints.
- A5 Session isolation & audit integrity: Per-connection handle ownership, per-agent grant scoping, and hash-chained local audit log.

## Wanted
- W1 Credential disclosure to P2/P3 (violating README Invariant 1) via reflected/encoded/compressed HTTP responses, headers, errors, diagnostics, audit logs, profile stdout/stderr, browser snapshots, or stand-in leak traps. Where: S1, S3, S5, S6. Why: Core system invariant is that agents never receive, hold, parse, or log real credentials.
- W2 Policy, WYSIWYS, or phone-narrowing bypass allowing unauthorized hosts, methods, paths, GraphQL mutations, body-constraint violations, or budget/circuit-breaker evasion. Where: S1, S2, S3, S4. Why: Enables a prompt-injected agent to perform unapproved writes or financial/destructive actions. (assumed)
- W3 SSRF, DNS rebinding, redirect credential leakage, or `pinnedLocal` TLS pin bypass reaching forbidden loopback/LAN/IMDS targets or attacker hosts. Where: S2, S3, S5. Why: Exposes internal/metadata services or leaks injected credentials off-origin. (assumed)
- W4 Cryptographic, replay, rollback, or DPoP verification bypass on `agent1` pairing, `ApproverSet`, `AgentRelease`, or `RunnerControl`. Where: S4. Why: Lets P4 forge approvals, replay grants, or roll back approver trust. (assumed)
- W5 Local privilege/sandbox escape, workspace/executable TOCTOU, argument/config-hook injection, or cross-connection handle hijacking. Where: S1, S5, S6. Why: Compromises `_klavidor-agent` isolation or lets one agent hijack/terminate another's sessions. (assumed)
- W6 Resource exhaustion (decompression bombs, unbounded frames/streams, parser/regex DoS) causing OOM or lockup of `klavidor-agentd`. Where: S1, S2, S3, S6. Why: Disrupts all active sessions on the host. (assumed)

## Not wanted
No `Not wanted` exclusions are documented in this repository yet (pending owner review).

## Validation
- V1 Every finding must name the principal (P1–P6), entry point and attacker-controlled input, violated invariant or missing control in source, and concrete impact on an asset (A1–A5).
- V2 Issues confined to `--dev-mock` or `klavidor-agent-testkit` are actionable only if the same root cause reaches production `klavidor-agentd`, `klavidor-agent`, or shipped SDKs.
- V3 Rust unit & hostile/canary integration suite: `CARGO_NET_OFFLINE=true cargo test --workspace` (including `crates/klavidor-agentd/tests/canary_and_hostile.rs`).
- V4 SDK test suites: `cd sdk/ts && npm test` and `cd sdk/python && pytest`.

## Surfaces
### S1 Local `ipc1` Unix Socket Server & Session Lifecycle
- paths: `crates/klavidor-agent-ipc/src/**`, `crates/klavidor-agentd/src/server.rs`, `crates/klavidor-agentd/src/cgroup.rs`, `crates/klavidor-agentd/src/main.rs`, `crates/klavidor-agentd/src/lib.rs`, `systemd/**`
- reached by: P2, P3, P5
- input: Binary `ipc1` frames (`0x01` JSON control requests, `0x02` binary upload chunks), Unix socket peer credentials, CLI flags (`--socket`, `--state`, `--pill-path`).
- invariants:
  - I1 Frame lengths are bounded (`<= 4 MiB` JSON control, `<= 64 KiB` binary chunk data) before allocation and unknown frame types/flags are rejected. Enforced: `crates/klavidor-agent-ipc/src/lib.rs` `read_frame`.
  - I2 Unix socket is locked to `0600`, concurrent connections are capped at 32 (`MAX_CONCURRENT_CONNECTIONS`) and at 8 for one process (`MAX_CONNS_PER_PID`), a sandboxed agent gets a socket of its own bound to its name, and non-sandboxed peers are verified via `SO_PEERCRED`/`SO_PEERPIDFD` liveness and `authorized_uid`. Enforced: `crates/klavidor-agentd/src/server.rs` `AgentRunnerServer::serve_unix`, `AgentRunnerServer::prepare_sandbox_socket`, `AgentRunnerServer::serve_unix_bound`, `AgentRunnerServer::handle_connection`; `crates/klavidor-agentd/src/cgroup.rs` `verify_unix_peer`.
  - I3 Handles, pending async requests, and `stop`/`handle_close` are strictly scoped to `conn_id`; socket EOF cancels/evicts all connection handles, and expired/idle handles are reaped every 5s. Enforced: `crates/klavidor-agentd/src/server.rs` `AgentRunnerServer::handle_http_request`, `AgentRunnerServer::handle_browser_action`, `AgentRunnerServer::handle_request_status`, `AgentRunnerServer::stop_handles_matching`, `AgentRunnerServer::reap_expired_handles`.
  - I4 Per-agent approval gating serializes phone prompts, caps queue depth at 4 (`MAX_AGENT_QUEUE_DEPTH`), pauses 10 minutes on `pause_10m` or 3 denials within 120s, and paces `not_available` replies by `150ms ±20ms`. Enforced: `crates/klavidor-agentd/src/server.rs` `AgentRunnerServer::run_gated_approval`, `AgentRunnerServer::finish_gate_approval`, `AgentRunnerServer::not_available`.
  - I5 `hello` cannot be replayed on a connection, and incoming `http_request`/`http_once` binary body streams are capped at `64 MiB`. Enforced: `crates/klavidor-agentd/src/server.rs` `AgentRunnerServer::dispatch_request`.
- sinks: Handle activation storing `SlabSecret`, approval backend dispatch, WYSIWYS step-up execution, desktop pill file write (`publish_pill_status`).

### S2 Policy Engine (`policy1`) & Curated Presets
- paths: `crates/klavidor-agent-policy/src/**`, `presets/**`
- reached by: P2, P6
- input: Outbound HTTP method, host, raw path, query string, headers, JSON/form/GraphQL request bodies, named profile arguments, and `GrantPolicy`/`NarrowedScope` definitions.
- invariants:
  - I6 Outbound HTTP evaluation is deny-by-default: enforces ASCII host allowlist, rejects `FORBIDDEN_OVERRIDE_HEADERS` and duplicate `Content-Type`/`Content-Encoding`, applies case-insensitive `blocked_paths`, routes `/graphql` (and trailing-slash/subpaths) strictly to GraphQL AST validation, and enforces `max_body_bytes`. Enforced: `crates/klavidor-agent-policy/src/lib.rs` `evaluate_http_request`; `crates/klavidor-agent-policy/src/path.rs` `is_forbidden_override_header`, `path_matches_ci`.
  - I7 Request paths reject non-ASCII, control chars, `\`, `;`, `?`, `#`, `//`, `.`/`..`, percent-encoded traversal/double-encoding (`%2e`, `%2f`, `%5c`, `%25`), and percent-encoded letters, digits and other unreserved characters. Enforced: `crates/klavidor-agent-policy/src/path.rs` `validate_request_path`.
  - I8 Constrained bodies forbid outbound `Content-Encoding` and UTF-8 BOM, reject duplicate JSON keys (post-`\uXXXX` unescaping), lone surrogates, nesting > 64, and duplicate form keys, evaluate exact numeric constraints and 256 KiB-capped regexes, and canonically re-serialize output. Enforced: `crates/klavidor-agent-policy/src/body.rs` `validate_body`, `parse_strict_exact_json`, `validate_form_body`, `compile_rule_regex`.
  - I9 GraphQL evaluation requires `POST`, empty query string, `application/json`, `<= 256 KiB` body, and top-level keys in `{query, operationName, variables}` (blocking APQ `extensions`/batches); parses all operations with `\r`/`\n` comments, blocks subscriptions/introspection/cycles, bounds depth/aliases/nodes, checks underlying root mutation names (not aliases) across fragments, and counts every root mutation toward `write_cost`. Enforced: `crates/klavidor-agent-policy/src/graphql.rs` `validate_graphql_request`, `lex_graphql`, `walk_selection`.
  - I10 SSRF IP validation blocks private/loopback/link-local/CGNAT/`0.0.0.0/8`/ULA/IMDS/IPv6-transition addresses in public mode, and unconditionally blocks loopback/`0.0.0.0/8`/link-local/IMDS/IPv6-transition addresses even under `pinnedLocal` (requiring valid `spki-sha256:`/`cert-sha256:` pins and CIDR match). Enforced: `crates/klavidor-agent-policy/src/ip.rs` `check_resolved_ip`, `forbidden_ip`, `unconditionally_forbidden_even_local`, `validate_tls_pin_format`.
  - I11 Session budgets cap calls, writes, upload/download bytes, and trip a circuit breaker on consecutive errors; phone narrowing strips write methods/mutations on read-only downgrade and caps `max_calls <= 1` on once downgrade. Enforced: `crates/klavidor-agent-policy/src/lib.rs` `BudgetTracker::check_and_charge_request`, `BudgetTracker::charge_download_bytes`, `BudgetTracker::record_error_event`, `NarrowedScope::apply_narrowing_flags`.
- sinks: Policy allow/deny decision, canonical request body bytes, WYSIWYS trigger and summary fields, `argv` construction.

### S3 Outbound HTTP Broker, Scrubber, Stand-In Proxy & Secret Slab
- paths: `crates/klavidor-agentd/src/broker.rs`, `crates/klavidor-agentd/src/scrubber.rs`, `crates/klavidor-agentd/src/proxy.rs`, `crates/klavidor-agentd/src/slab.rs`
- reached by: P1, P2
- input: Evaluated HTTP requests from P2; DNS responses, TLS certificates, HTTP redirect targets, response headers, and compressed/chunked response streams from P1; proxied stand-in requests.
- invariants:
  - I12 Outbound broker enforces `https://`, forbids URL userinfo, restricts port to 443 (or exact `pinnedLocal` host:port), validates all resolved IPs via `check_resolved_ip`, pins `SocketAddr` per pooled client with 60s DNS TTL, disables automatic redirects, and restricts opt-in `followUnauthenticatedRedirects` to non-WYSIWYS `GET`/`HEAD` on allowlisted public `https://`:443 hosts with zero auth headers. Enforced: `crates/klavidor-agentd/src/broker.rs` `HttpBrokerSession::evaluate_only`, `HttpBrokerSession::execute_evaluated`, `HttpBrokerSession::resolve_and_validate`, `build_pinned_client`.
  - I13 Caller hop-by-hop headers, configured auth header, and (for SigV4) `x-amz-*` headers and query parameters are stripped before injecting secrets with `set_sensitive(true)`; `pinnedLocal` verifies `cert-sha256:`/`spki-sha256:` pins in constant time. Enforced: `crates/klavidor-agentd/src/broker.rs` `HttpBrokerSession::execute_evaluated`, `HttpBrokerSession::inject_auth`, `strip_amz_query_params`, `PinnedLocalCertVerifier::verify_server_cert`.
  - I14 Response header names/values and streamed bodies pass through fail-closed Aho-Corasick scrubbing covering raw, hex, URL-encoded, JSON-escaped, and all-3-alignment base64/base64url variants (zeroizing temporary pattern buffers) with `>= max_secret_len * 3 + 16` chunk overlap, after incremental bounded decompression enforcing `max_download_bytes` on both compressed and decompressed bytes and rejecting multi-stage `Content-Encoding`. Enforced: `crates/klavidor-agentd/src/scrubber.rs` `SecretScrubber::from_secrets`, `StreamingScrubber::push_into`, `StreamingDecompressor::new`, `StreamingDecompressor::push`; `crates/klavidor-agentd/src/broker.rs` `HttpBrokerSession::execute_evaluated`.
  - I15 Ephemeral session CAs apply RFC 5280 `NameConstraints`; stand-in substitution enforces exact authority equality (`CONNECT == SNI == :authority == Host == approved`), rejects `TRACE`/`CONNECT`/`Upgrade`/`Trailer`/override/CL.CL/TE.TE/CL.TE/CRLF smuggling, and runs a multi-encoding stand-in leak trap across URL, headers, and body before exact full-header substitution. Enforced: `crates/klavidor-agentd/src/proxy.rs` `EphemeralSessionCa::generate`, `reconstruct_and_substitute`.
- sinks: Outbound authenticated HTTPS requests, `SecretSlab` memory (`mmap`/`mlock`), streamed response bytes returned to P2.

### S4 Remote Klavidor Server Approval, Pairing & Control Plane (`agent1`)
- paths: `crates/klavidor-agentd/src/remote.rs`
- reached by: P4, P5, P6
- input: Persisted `runner-state.json`, relay HTTP responses (`DPoP-Nonce`, token refresh JSON, `release_box` bytes), incoming `ApproverSet` updates, `RunnerControl` boxes, `PhonePairInit` messages, and `CapabilityManifestBody`.
- invariants:
  - I16 `RemoteKlavidorApprover::load` verifies the persisted `ApproverSet` signature and disables HTTP redirects; state persistence writes atomically (`0600`, `sync_all`, `rename`). Enforced: `crates/klavidor-agentd/src/remote.rs` `RemoteKlavidorApprover::load`, `RemoteKlavidorApprover::save_state_file`.
  - I17 Approval requests reject duplicate `request_id`, generate a fresh per-request `kx1` keypair, authenticate via RFC 9449 Ed25519 DPoP (`htu` normalized, `ath`, `DPoP-Nonce`), verify `RELEASE_BOX_LEN`, open/verify `AgentReleaseBody` bound to `request_body_hash` and `approver_set_snapshot`, apply `narrowed_flags`, and unpack secrets directly into `SecretSlab`. Enforced: `crates/klavidor-agentd/src/remote.rs` `RemoteKlavidorApprover::approve`, `DpopSigner::sign_proof`.
  - I18 `ApproverSet` updates require valid hash-chain verification (`verify_next_approver_set`); `RunnerControl` boxes enforce PQ decryption/signature verification, consumed `control_id` deduplication, and per-approver monotonic timestamps before persisting. Enforced: `crates/klavidor-agentd/src/remote.rs` `RemoteKlavidorApprover::apply_approver_set_update`, `RemoteKlavidorApprover::open_control_box`.
  - I19 QR pairing requires clean `https://` `server_origin` (no userinfo), verifies `PhonePairInit` signature, MAC, `server_origin`, and `runner_pk_hash`, and binds `RunnerPairCommit` via `phone_binding_hash`. Enforced: `crates/klavidor-agentd/src/remote.rs` `prepare_qr_pairing`, `verify_phone_init_and_commit`.
- sinks: `SecretSlab` secret insertion, `runner-state.json` disk writes, `ApproverSet` / lease / token state updates.

### S5 Profile Execution, Clean-Room Browser & Class A Validators
- paths: `crates/klavidor-agentd/src/profile_exec.rs`, `crates/klavidor-agentd/src/browser.rs`, `crates/klavidor-agentd/src/class_a.rs`
- reached by: P1, P2, P5
- input: Profile ID, named args, `cwd`, workspace files; browser URLs, actions, CDP method names, raw accessibility nodes; Git commit/tag objects, SSH host keys, mTLS leaf certificates.
- invariants:
  - I20 Profile `argv` rejects undeclared args, enforces typed schemas (256 KiB regex cap; `RelpathInCwd` blocks `/`, `..`, `-`, `\`, control chars), never invokes a shell, and enforces Class C preconditions (`forbid_agent_writable`, `require_root_owned`, `ApprovalMode::Once`). Enforced: `crates/klavidor-agent-policy/src/profile.rs` `AgentProfile::validate_definition`, `AgentProfile::build_argv`, `validate_relpath_in_cwd`.
  - I21 Profile execution canonicalizes `cwd` within `allowed_roots`, scans `cwd` and ancestors raw-byte fail-closed for dangerous `.npmrc`/`.git` hooks, re-verifies snapshotted workspace SHA-256 (`<= 512` files / `64 MiB`, no symlinks) after approval, opens the executable with `O_NOFOLLOW | O_CLOEXEC` (checking root ownership, non-world-writable, optional SHA-256) and execs `/proc/self/fd/<fd>` with `env_clear()`, `0700` ephemeral `HOME`/`TMPDIR`, `process_group(0)`, output capping, secret scrubbing, and timeout teardown. Enforced: `crates/klavidor-agentd/src/profile_exec.rs` `verify_working_dir`, `hash_workspace_tree`, `verify_executable_fd`, `execute_profile`.
  - I22 Clean-room browser guards cap concurrency at 3, restrict `goto`/form actions to `https://`:443 `postLoginHosts` (no userinfo), block premature handover on auth paths, restrict passkeys to exact non-cross-origin `signInHosts`, allowlist safe CDP methods, redact sensitive inputs, cap snapshots (`1,500` nodes / `512 B`), and tag outputs `untrusted_content: true`. Enforced: `crates/klavidor-agentd/src/browser.rs` `CleanRoomManager::try_acquire`, `validate_browser_goto`, `is_ready_for_handover`, `validate_passkey_origin`, `validate_form_action`, `validate_cdp_call`, `sanitize_accessibility_snapshot`.
  - I23 Class A validators restrict Git signing to valid UTF-8 `commit`/`tag` objects in `"git"` `SSHSIG` namespace and compare pinned SSH host keys and mTLS leaf cert SHA-256 digests in constant time. Enforced: `crates/klavidor-agentd/src/class_a.rs` `build_git_sshsig_signing_data`, `verify_pinned_ssh_host_key`, `verify_mtls_peer_cert`.
- sinks: Subprocess `execve` (`/proc/self/fd/<fd>`), workspace filesystem reads, browser navigation/CDP dispatch, Class A signing request digests.

### S6 CLI, MCP Stdio Server & Client SDKs (Rust / TypeScript / Python)
- paths: `crates/klavidor-agent/src/**`, `crates/klavidor-agent-client/src/**`, `sdk/ts/src/**`, `sdk/python/klavidor_agent/**`
- reached by: P1, P2, P5
- input: MCP JSON-RPC 2.0 lines on stdin, CLI flags/arguments, SDK method parameters, `KLAVIDOR_AGENT_SOCK`/`KLAVIDOR_AGENT` env vars, and `ipc1` frames from `klavidor-agentd`.
- invariants:
  - I24 MCP stdio bounds incoming JSON-RPC lines to `4 MiB`, clamps `--mcp-wait-timeout-sec` to `1..=45s`, wraps `page_action` results with an untrusted-content banner, and closes only session-owned handles on EOF. Enforced: `crates/klavidor-agent/src/mcp.rs` `read_bounded_line`, `run_mcp_stdio`, `handle_tool_call`.
  - I25 `klavidor-agent run` requires `bwrap` namespace/mount isolation (`--die-with-parent`, `--new-session`, `--unshare-pid/ipc/uts`, read-only OS mounts) unless `--allow-unsandboxed` is explicitly supplied. Enforced: `crates/klavidor-agent/src/main.rs` `cmd_run`.
  - I26 All three SDK wire decoders enforce `4 MiB` control / `64 KiB` binary chunk limits and reject unknown frame types/flags; Rust socket discovery reads effective UID from `/proc/self/status`. Enforced: `crates/klavidor-agent-client/src/lib.rs` `resolve_socket_path`; `sdk/ts/src/ipc1.ts` `FrameDecoder.push`; `sdk/python/klavidor_agent/ipc1.py` `read_frame_sync`, `read_frame_async`.
- sinks: `bwrap`/child process spawn, `ipc1` Unix socket client calls, MCP stdout responses consumed by LLM context.

## Global invariants
- G1 Zero-secret agent boundary (Invariant 1): Client SDKs link zero crypto/vault crates and expose only `PLACEHOLDER_KEY` and opaque handles; `klavidor-agent-ipc`, `klavidor-agent-policy`, and `klavidor-agent-client` forbid unsafe code. Enforced: `crates/klavidor-agent-ipc/src/lib.rs` `#![forbid(unsafe_code)]`, `crates/klavidor-agent-policy/src/lib.rs` `#![forbid(unsafe_code)]`, `crates/klavidor-agent-client/src/lib.rs` `#![forbid(unsafe_code)]`, `crates/klavidor-agent-client/Cargo.toml`.
- G2 Locked, non-dumpable, wipe-on-fork secret memory: Core dumps are disabled at startup (`PR_SET_DUMPABLE=0`, `RLIMIT_CORE=0`); secrets are stored in `SecretSlab` (`MADV_DONTDUMP`, `MADV_WIPEONFORK`, `mlock` strict by default in remote mode, zeroized on drop without mid-process `munlock`). Enforced: `crates/klavidor-agentd/src/slab.rs` `harden_process_memory`, `SecretSlab::new`, `SlabSecret::drop`; `crates/klavidor-agentd/src/main.rs` `main`.
- G3 Fail-closed 7-day lease enforcement: All credential-backed operations reject requests when `is_lease_expired()` (failing closed if the state lock is poisoned). Enforced: `crates/klavidor-agentd/src/remote.rs` `RemoteKlavidorApprover::is_lease_expired`; `crates/klavidor-agentd/src/server.rs` `AgentRunnerServer::handle_http_open`, `handle_http_once`, `handle_profile_run`, `handle_browser_sign_in`, `handle_git_sign`.
- G4 Tamper-evident, zero-secret local audit log: Session closures and one-shot executions append SHA-256 hash-chained `LocalAuditRecord` entries (capped at 2,000 in memory) containing zero credentials. Enforced: `crates/klavidor-agentd/src/server.rs` `AgentRunnerServer::append_audit`.
