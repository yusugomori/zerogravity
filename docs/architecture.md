# Architecture & Security Model

[README](../README.md) · **Architecture** · [Deployment](deployment.md) · [Design Guidelines](design-guidelines.md)

This document defines the protocol contract, workspace isolation boundaries, authentication model, and crash-recovery semantics for **Zerogravity** across Gemini Web and **Gemini Tasks** (Streamable HTTP MCP client), the scale-to-zero Cloud Run Relay (`crates/relay`), and the `zgy` macOS CLI/TUI (`crates/mac`). For Web UI and TUI presentation rules, see [Design Guidelines](design-guidelines.md); for GCP bootstrap and CI/CD pipelines, see [Deployment & Operations](deployment.md).

## 1. Crate Layout & Data Flow

The macOS client opens zero inbound ports, listeners, or network tunnels, communicating with any configured clean `https://` Cloud Run Relay origin (`--origin`, including custom domains) exclusively over outbound HTTPS polling.

| Crate / Path | Role | Primary Responsibilities |
|---|---|---|
| `crates/protocol` | Shared MCP `2025-11-25` contract | Defines all 9 tool schemas, MCP annotations, canonical JSON serialization, identifier validation, and size limits. |
| `crates/relay` | Cloud Run Relay | Implements Google OIDC, OAuth 2.1, Web UI views, FIFO worker queuing, and Firestore REST v1 persistence (`8` files). |
| `crates/mac` (`zgy`) | macOS CLI and inline TUI | Enforces workspace boundaries, `agy`-style sensitive-file approval escalation, git worktree isolation, session-isolated runners, and SQLite journaling (`12` source files + `build.rs`). |
| `justfile` | Task runner & atomic installer | Builds `--release`, atomically installs `zgy` into `~/.local/bin`, and runs verification suites. |

- **`crates/relay` (`8` source files)**: `main.rs`, `lib.rs`, `oidc.rs`, `auth.rs`, `ui.rs`, `app.rs`, `jobs.rs`, and `store.rs` (Firestore REST v1 client).
- **`crates/mac` (`12` source files + `build.rs`)**: `main.rs`, `lib.rs`, `bridge.rs`, `transport.rs`, `tui.rs`, `composer.rs`, `events.rs`, `workspace.rs`, `files.rs`, `worktree.rs`, `runners.rs`, and `journal.rs`, with `build.rs` embedding the short Git commit revision into `--version`.
- **Atomic Installation (`justfile`)**: `just install` compiles `target/release/zgy` and replaces `~/.local/bin/zgy` via a same-directory temporary file and atomic `mv -f` (`rename(2)`) so running macOS TUI sessions are never interrupted by XNU code-signing vnode invalidation.

## 2. MCP Tool Contract

The Cloud Run Relay implements MCP protocol version `2025-11-25` (`serverInfo`: `name = "zgy"`, `title = "Zerogravity"`, `version = "0.3.0"`) over Streamable HTTP (`/mcp`) with explicit tool `annotations` (`readOnlyHint`, `destructiveHint`, `idempotentHint`, `openWorldHint`). Within a single agent or `worker` lane, tool calls must be issued strictly one by one (never in parallel), polling `get_operation` until `running` or `queued` operations reach a terminal status (`succeeded`, `failed`, `denied`, `expired`, or `unknown`); for `ask_mac` and `probe`, polling continues through `awaiting_approval` until terminal, whereas other tools notify the user in chat with `operation_id` if `awaiting_approval` persists after one `get_operation` check.

| Tool | Session Mode | Purpose |
|---|---|---|
| `current_workspace` | Always | Returns the active Mac, workspace identifier, enabled capabilities, and online status. |
| `list_files` | `project` | Lists non-sensitive workspace UTF-8 text files up to `16 MiB` (including untracked files, dotfiles, and hardlinks; skipping `SKIP_DIRS` during automatic directory scans) in `800`-item pages via `offset` and `next_offset`. |
| `read_file` | `project` | Reads one valid UTF-8 text file up to `768 KiB` (or a `start_line` / `line_count` slice up to `768 KiB` from files up to `16 MiB`) with its SHA-256 digest. |
| `read_files` | `project` | Batch-reads `1` to `256` valid UTF-8 text files (up to `768 KiB` combined text and `900 KB` serialized JSON) with their SHA-256 digests in a single round-trip. |
| `propose_edit` | `project` | Atomically creates (`base_sha256="new"`) or replaces one valid UTF-8 text file up to `768 KiB` when its current digest matches `base_sha256`. |
| `propose_command` | `project` | Executes a non-interactive shell command (up to `32,768` chars, `300s` default / `1`–`600s` timeout, `768 KiB` output) in the verified workspace or worker worktree root. |
| `ask_mac` | `project` | Displays a prompt (up to `32,768` chars) in the Mac TUI and waits for the operator's typed reply (empty or `/done` ends Q&A). |
| `probe` | `probe` / `project` | Requests explicit Mac terminal approval and returns a locally generated `mac-probe-...` verification value. |
| `get_operation` | Always | Waits for and retrieves the terminal outcome of a specific `operation_id` without resubmitting it. |

### Approval Modes & Sensitive File Escalation

- **`Auto mode` (default)**: Automatically executes non-sensitive `list_files`, `read_file`, and `read_files` calls as well as mutating operations within the user's requested scope with `require_approval=false` (requested non-sensitive edits, builds and tests, read-only `git`/`gh` commands, routine local `git add`/`commit`/`branch`/`switch`/`stash`, and explicitly requested `git fetch`/`pull`/`merge`/`push`), while requiring explicit Mac TUI approval (`[y/n/q]`) whenever `require_approval=true` (unrequested destructive or irreversible actions, credential changes, or production infrastructure modifications), whenever `read_file`, `read_files`, or `propose_edit` explicitly targets a protected sensitive file (`agy`-style escalation), and on all `ask_mac` and `probe` calls.
- **`Manual mode` (`--manual`)**: Requires explicit Mac terminal approval for every `propose_edit` and `propose_command` request, prompts interactively at startup to confirm automatic read/list sharing for non-sensitive files and host command availability (`--no-command` disables `propose_command` in either mode), and always requires explicit TUI approval (`[y/n/q]`) for sensitive files.
- **`Probe mode` (`--probe`)**: Pins session capabilities on the target directory to `auto_approve=false`, `auto_read=false`, and `host_command=false`, rejecting all operational tools other than `probe` at both the Relay and the Mac.

## 3. Workspace Boundaries & Process Isolation

When a workspace directory is selected, `zgy` records its canonical path, volume device ID (`st_dev`), and inode (`st_ino`), re-verifying that identity before every file or command operation. Local state (`relay.json`, `workspace.json`, `operations.sqlite3`, `relay.lock`, and `worktrees/`) resides under `~/Library/Application Support/zgy` with `0700` directory permissions.

| Boundary | Limit | Enforcement Scope |
|---|---|---|
| Single file & slice (`TEXT_LIMIT`) | `786,432` bytes (`768 KiB`) | Enforced on `propose_edit`, full-file `read_file`, and `read_file` line-range slices (any valid UTF-8 text without NUL bytes). |
| Large-file slice target (`MAX_READABLE_FILE_BYTES`) | `16,777,216` bytes (`16 MiB`) | Non-sensitive UTF-8 files up to `16 MiB` appear in `list_files`, and any valid UTF-8 file up to `16 MiB` supports `768 KiB` chunked reads via `read_file` (`start_line` / `line_count`). |
| Batch read (`read_files`) | `1`–`256` files / `768 KiB` text | Enforces `READ_FILES_LIMIT = 256`, `786,432` bytes combined text, and a `900 KB` (`900,000`-byte) serialized JSON cap. |
| Directory scan (`list_files`) | `800` per page / depth `16` | Traverses at most `100,000` filesystem entries per scan (`1,024`-byte UTF-8 maximum path length), skipping `SKIP_DIRS` only during `list_files` auto-scans and hiding sensitive files. |
| File eligibility | Any valid UTF-8 text (no NUL bytes) | Supports all extensions, extensionless files, dotfiles, special characters in filenames, and hardlinks; rejects only symlinks and `.git/` internals. |
| Sensitive file protection (`agy`-style) | Hidden in `list_files` / TUI `[y/n/q]` | Hides credential and private-key patterns from `list_files` and escalates explicit `read_file`, `read_files`, or `propose_edit` calls to human Mac TUI approval even in `Auto mode` (`require_approval=false`). |
| Host command (`propose_command`) | `300s` default (`1`–`600s` / `10m`) | Caps command text at `32,768` chars and combined stdout/stderr at `768 KiB` (`786,432` bytes) with `stdin=/dev/null`. |
| Message lengths | `2,000` / `32,768` / `8,000` chars | Caps progress `note` at `2,000` chars, `ask_mac` prompts at `32,768` chars, and operator `user_message` notes at `8,000` chars. |

- **Unrestricted UTF-8 Text Files & Symlink/`.git/` Boundary**: Artificial extension allowlists, filename character regex restrictions, and hardlink rejections are intentionally absent. Any owner-owned regular file containing valid UTF-8 text with zero NUL (`\0`) bytes is eligible across all file tools—including `.github/workflows/*`, `__init__.py`, `[id].tsx`, `Cargo.lock`, `LICENSE`, dotfiles, extensionless files, and hardlinked files. Directories are walked component-by-component via `openat` with `O_NOFOLLOW`, rejecting symbolic links, files not owned by the active UID, group/world-writable directories, and any path inside `.git/`.
- **`SKIP_DIRS` Automatic Scan Pruning (`list_files` Only)**: Automatic directory traversal in `list_files` prunes `SKIP_DIRS`—`.git`, `node_modules`, `target`, `vendor`, `venv`, `.venv`, `__pycache__`, `dist`, `build`, `coverage`, `.next`, `.turbo`, and `.cache`—so generated dependency and build trees never flood listings. Outside `.git/` (which is always blocked), `SKIP_DIRS` applies strictly to `list_files` automatic walks; explicit paths remain directly accessible to `read_file`, `read_files`, and `propose_edit`.
- **`agy`-Style Sensitive File Protection (Approval Escalation)**: Credential and private-key files—`.env`, `.env.*` (excluding safe templates `.env.example`, `.env.sample`, `.env.template`, and `.env.defaults`), `.npmrc`, `.pypirc`, `.netrc`, `.git-credentials`, SSH private keys (`id_rsa`, `id_ed25519`, etc.), and `*.pem` / `*.key` / `*.p12` / `*.pfx`—are automatically hidden from `list_files` output. When an agent explicitly targets any matching path via `read_file`, `read_files`, or `propose_edit`, `zgy` forcibly escalates the operation to interactive Mac TUI human approval (`[y/n/q]`), overriding `Auto mode` and `require_approval=false`.
- **Atomic Writes & TOCTOU Verification**: Creates missing validated parent directories with mode `0755` (without following symlinks) and writes files with mode `0644` (or preserving existing mode bits on edits) via a temporary file, `fsync`, and atomic `renameat` after re-verifying `base_sha256` immediately before replacement to prevent time-of-check to time-of-use (TOCTOU) race overwrites.
- **Host Command Isolation (`propose_command`)**: Pins `cwd` to the verified workspace root (or worker `git worktree`), binds `stdin=/dev/null`, scrubs the environment down to an explicit toolchain allowlist with non-interactive Git/SSH defaults (`BatchMode=yes`, prompts disabled) while preserving `SSH_AUTH_SOCK` and `GNUPGHOME` and stripping cloud authentication tokens and ambient secrets (injecting `ZGY_WORKTREES` on `main` or `ZGY_WORKER` on worker lanes), launches `/bin/bash -c` in a detached POSIX session (`setsid`, severing `/dev/tty`), drains non-blocking stdout/stderr pipes without waiting on background grandchildren, and issues `SIGKILL` to the process group (`killpg`) on exit or timeout.

## 4. Authentication, Authorization & CSP

- **Owner Pinning (Google OIDC)**: The Cloud Run Relay reads `OWNER_EMAIL` from its runtime environment, restricts sign-in to the verified Google account matching `<OWNER_EMAIL>` (case-insensitive), and permanently pins the account's Google `sub` (subject identifier) upon first login.
- **OAuth 2.1 & Callback URI Pinning**: Authenticates the Gemini Web MCP client (`zerogravity`, scope `workspace`) using OAuth 2.1 with PKCE (`3600s` access token TTL, sliding `30d` refresh token TTL) and pins the exact HTTPS `Callback URI` on initial authorization at `/authorize` (or via `/account`), rejecting any subsequent authorization request whose redirect URI differs.
- **Custom HTTPS Relay Origins (`--origin` / `ZGY_ORIGIN`)**: `zgy` requires a clean `https://` relay origin via `--origin <URL>` or `ZGY_ORIGIN` on initial pairing (including custom HTTPS domains, rejecting non-HTTPS schemes, embedded credentials, paths, queries, or fragments) and persists the verified origin in `relay.json` for subsequent `zgy .` launches.
- **Keychain-Only Device Secret**: Stores the paired Mac bearer credential (`device_...`) exclusively in the macOS login Keychain (`dev.zerogravity.zgy.mcp`), while storing only its SHA-256 hash in Firestore.
- **Strict Content Security Policy (CSP)**: Sends `default-src 'none'; form-action 'self'; frame-ancestors 'none'` on all API endpoints, and extends HTML responses (`/authorize`, `/pair/:id`, `/account`) solely with `style-src 'sha256-...'` for the static stylesheet—enforcing zero inline style attributes and zero client-side JavaScript (see [Design Guidelines](design-guidelines.md)).

## 5. Swarm Worker Isolation, Journal Recovery & TTLs

Across all paired Macs, only one active workspace session may exist at a time, backed locally by an exclusive non-blocking `flock` on `relay.lock`.

- **Swarm Worker Lanes & `git worktree` Isolation**: Operations within the same `worker` lane (defaulting to `main`) execute strictly serially, while concurrent calls across up to `16` workers (`MAX_WORKERS = 16`) queue in FIFO order on the Relay. Non-`main` workers automatically run in private `0700` detached `git worktree` checkouts created from `HEAD` under `~/Library/Application Support/zgy/worktrees` and are force-removed and pruned (`git worktree prune`) on session start and exit.
- **At-Most-Once SQLite Journal & Single-Operation `unknown` Isolation**: Every approval decision, start marker, and terminal outcome is persisted in `operations.sqlite3` (`PRAGMA secure_delete=ON`). On transient network failures, the Mac replays the recorded outcome without re-executing the operation. If a crash or interruption leaves an in-flight job without a verified terminal outcome, the Mac finalizes only that specific `operation_id` as `unknown` (preventing blind automatic replay of the ambiguous mutation) rather than locking the entire workspace session—so subsequent `read_file` state checks and follow-up operations continue uninterrupted, just as an unexecuted operator rejection (`denied`) terminates only that operation.
- **Sliding `8h` Workspace Session TTL**: Active long-polling and job execution automatically slide and extend the `8h` workspace session expiration window, allowing unlimited operations in long-running **Gemini Tasks** while expiring idle sessions after `8h` of inactivity.

| Timer / TTL Policy | Duration | Operational Behavior |
|---|---|---|
| OAuth access / refresh token TTL | `1h` (`3600s`) / `30d` (sliding) | Exceeds the maximum `11m` (`660s`) command execution lease while rotating refresh grants on active sessions. |
| Polling heartbeat | `45s` (or while an in-flight `running` / `awaiting_approval` job lease is active) | Keeps Mac online status active across idle polling intervals and in-flight approvals or long-running commands. |
| Operation lifetime | `30m` | End-to-end expiration window for an operation from creation to terminal state. |
| Approval lease | `5m` | Deadline for the operator to approve or deny a leased request in the TUI. |
| Execution report lease | `11m` (`660s`, accommodating `600s` commands) | Deadline for the Mac to report a result once execution enters `running`. |
| Workspace session TTL | `8h` (sliding) | Automatically extends during active polling and job execution; expires after `8h` of inactivity with unlimited operations. |
| Firestore payload TTL | `~1h` | Retention target before job arguments, results, and user notes expire. |
| Firestore audit metadata TTL | `7d` | Retention window for audit records (`delete_at` TTL; Cloud Run request URLs are excluded from default logging). |
