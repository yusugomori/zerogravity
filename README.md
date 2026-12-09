# Zerogravity

**Zero-tunnel local workspace control for Gemini Web.**

![Platform: macOS](https://img.shields.io/badge/Platform-macOS-0f172a?style=flat-square) ![Built with Rust](https://img.shields.io/badge/Built_with-Rust-475569?style=flat-square) [![License: MIT](https://img.shields.io/badge/License-MIT-2563eb?style=flat-square)](LICENSE)

[Quick Start](#quick-start) · [Connecting Gemini Web](#connecting-gemini-web) · [How It Works](#how-it-works) · [TUI Controls](#tui-controls) · [CLI Options](#cli-options) · [Development](#development) · [Security & Documentation](#security--documentation)

**Zerogravity** connects Gemini Web and **Gemini Tasks** directly to local project directories on your Mac through a self-hosted, scale-to-zero Cloud Run Relay and the native `zgy` terminal client. Agents can inspect uncommitted files, apply SHA-256 verified atomic edits, run isolated local commands, and fan out up to 16 parallel Swarm workers in separate `git worktree` checkouts—all over outbound HTTPS with zero inbound ports or tunnels.

```text
● Workspace /Users/alex/src/my-project (main)
● Ready Auto mode · Notes typed below attach to the next tool call (--manual / Ctrl-C to exit)
○ Inspecting crate layout and existing unit tests
● Explored 6 files (src/lib.rs, src/parser.rs, tests/parser.rs, ...)
❯ Keep parser errors non-exhaustive — avoid breaking callers (queued for next tool call)
● Edited 1 file (src/lib.rs) +6 -2
  ⎿  Delivered 1 queued note
● [w1] Ran (cargo test --locked)
  ⎿  test result: ok. 28 passed; 0 failed; 0 ignored

────────────────────────────────────────────────────────────────────────
> Queue note for next tool call
────────────────────────────────────────────────────────────────────────
? for shortcuts                                       auto · Zerogravity
```

## Quick Start

### Prerequisites

- macOS with an interactive user terminal, a Rust toolchain (`cargo`, `rustc`), and [`just`](https://github.com/casey/just) (`brew install just`).
- A deployed Cloud Run Relay (`<YOUR_RELAY_ORIGIN>`) in `<YOUR_GCP_PROJECT_ID>` bound to `<OWNER_EMAIL>` (see [`docs/deployment.md`](docs/deployment.md)).

### Install

Clone the repository and install the native `zgy` release binary atomically into `~/.local/bin` (override the target prefix with `PREFIX=/custom/prefix just install`):

```sh
git clone https://github.com/yusugomori/zerogravity.git
cd zerogravity
just install
```

Ensure `~/.local/bin` is in your `PATH`, and verify the installed revision with `zgy --version`.

### Run

Launch `zgy` inside any project directory. On initial pairing, pass `--origin <YOUR_RELAY_ORIGIN>` (or set `ZGY_ORIGIN`) for your clean `https://` Cloud Run Relay origin or custom domain; `zgy` opens the browser pairing view automatically and enters `project` mode (`Auto mode`) immediately after approval:

```sh
cd ~/src/my-project
zgy --origin <YOUR_RELAY_ORIGIN> .
```

Subsequent sessions reuse the saved relay origin and macOS Keychain credential via `zgy .`.

## Connecting Gemini Web

1. **Register the Custom MCP Server**: In Gemini Web (**Customize → Connected Apps → + Custom**), set the display name to `Zerogravity` and enter `<YOUR_RELAY_ORIGIN>/mcp` (Streamable HTTP), client ID `zerogravity`, scope `workspace`, and the secret fetched via `gcloud secrets versions access latest --secret=zgy-mcp-client-secret --project=<YOUR_GCP_PROJECT_ID>`.
2. **Authorize Connection**: Start the connection from Gemini Web and sign in as `<OWNER_EMAIL>`. On **Authorize Gemini Connection**, click **Register Callback & Authorize** on first setup to permanently pin the Google OAuth callback URI, or **Authorize Connection** on subsequent authorizations.
3. **Pair Mac Device**: Launch `zgy --origin <YOUR_RELAY_ORIGIN> .` (or `zgy --pair --origin <YOUR_RELAY_ORIGIN> .`) to open **Pair Mac Device**. Confirm the 6-digit verification code matches your terminal, click **Approve & Pair Device**, and press `Enter` in the terminal to store the credential in macOS Keychain (`dev.zerogravity.zgy.mcp`).
4. **Run a Gemini Task with `@Zerogravity`**: Start a **Gemini Task** (or standard Gemini Web chat) and invoke `@Zerogravity` to inspect, edit, test, or orchestrate parallel `worker` subagents against your active Mac workspace. Open `<YOUR_RELAY_ORIGIN>/account` (**Relay Account & Devices**) at any time to review active capabilities, end a remote session, remove a paired Mac, or revoke all OAuth tokens.

## How It Works

```mermaid
flowchart LR
    GW["Gemini Web & Gemini Tasks"] -->|"OAuth 2.1 / Streamable HTTP MCP"| CR["Cloud Run Relay"]
    CR <-->|"REST v1 (Short-Lived State)"| FS["Cloud Firestore"]
    MAC["zgy (macOS TUI & Keychain)"] <-->|"Outbound HTTPS Long-Poll"| CR
    MAC -->|"SHA-256 Edits & Process Groups"| WS["Local Workspace & 16 Git Worktrees"]
```

1. **Authenticated MCP Enqueue**: Gemini Web or a **Gemini Task** sends OAuth 2.1 authenticated Streamable HTTP MCP (`2025-11-25`) tool calls to `/mcp` on the scale-to-zero Cloud Run Relay, which verifies owner/callback pinning, validates tool limits, and enqueues each operation into its per-`worker` FIFO lane in Firestore.
2. **Outbound Long-Poll & Isolated Execution**: `zgy` long-polls the Relay over outbound HTTPS using its macOS Keychain bearer credential, re-verifies workspace path/device/inode identity (provisioning detached `git worktree` checkouts for non-`main` Swarm workers), enforces `Auto`, `Manual`, `Probe`, and `agy`-style sensitive-file approval rules, and persists start markers in local SQLite (`operations.sqlite3`).
3. **Idempotent Delivery & Live Steering**: Upon completion, `zgy` records the terminal outcome in SQLite and delivers the response—along with any queued operator notes (`user_message`) typed in the TUI—so `get_operation` resolves deterministically without re-running completed mutations on retry.

## TUI Controls

All deterministic system notices render in English, while agent progress notes (`note`), questions (`ask_mac`), and operator notes pass UTF-8 text through verbatim (`NO_COLOR=1` disables ANSI colors):

| Input | Action |
| :--- | :--- |
| `<note>` + `Enter` | Queue a UTF-8 note while idle to attach as `user_message` on the next completed tool call. |
| `/drop` or `/clear` | Clear all queued notes before they are delivered to the active agent turn. |
| `?` / `Esc` | Toggle or close the inline shortcut bar (`Ctrl-A/E`, `Ctrl-U`, `Ctrl-W`) when the prompt is empty. |
| `y` / `y <note>` | Approve a pending operation and optionally attach an inline note (in-progress drafts restore automatically). |
| `n` / `n <feedback>` / `<text>` | Deny a pending operation with optional feedback while keeping the workspace session active. |
| `q` | Deny the pending operation and end the active workspace session. |
| `<reply>` / `Enter` / `/done` | Reply to an `ask_mac` prompt, or submit an empty line or `/done` to finish (`/quit` exits). |
| `Ctrl-C` / `Ctrl-D` | Close the workspace session cleanly (`Ctrl-D` when input is empty) and prune worker worktrees. |

## CLI Options

```text
zgy [--probe] [--pair] [--origin URL] [--manual] [--no-auto-read] [--allow-command] [--no-command] [--version] [PATH]
```

| Option | Default | Description |
| :--- | :--- | :--- |
| `[PATH]` | `.` | Workspace directory exposed via Zerogravity (`~` is expanded and verified by path, device, and inode). |
| `--manual` | `false` (`Auto mode`) | Require explicit terminal approval for every edit and host command. |
| `--no-auto-read` | Prompt in `--manual` | Skip the `--manual` startup prompt and require approval for file listings and reads. |
| `--allow-command` | Prompt in `--manual` | Enable approved host commands in `--manual` mode without prompting at startup. |
| `--no-command` | `false` | Disable `propose_command` host shell execution for the entire session. |
| `--probe` | `false` (`project`) | Run an opt-in probe-only verification session without exposing workspace files or commands. |
| `--pair` | First run only | Re-run browser device pairing (combine with `--origin <URL>` to switch relay origins). |
| `--origin <URL>` | Saved / `ZGY_ORIGIN` | Clean `https://` relay origin (including custom domains); required on initial pairing or when switching origins with `--pair`. |
| `-V`, `--version` | None | Print the binary version and embedded Git revision, then exit. |
| `-h`, `--help` | None | Print CLI usage information and exit. |

## Development

Run the pure-Rust formatting, lint, and test suites locally without any Terraform or cloud runtime dependency, and install [`prek`](https://github.com/j178/prek) (`brew install prek` or `cargo install --locked prek`) to mirror GitHub Actions CI across `pre-commit` (`cargo fmt` + built-in static checks) and `pre-push` (serialized `cargo clippy` + `cargo test`):

```sh
just setup
just check
just test
```

Run `just hooks` at any time to validate `prek.toml` and execute both hook stages across the entire working tree.

## Security & Documentation

Zerogravity enforces strict local and Relay boundaries across every session (see [`docs/architecture.md`](docs/architecture.md) for complete protocol limits):

| Capability | Scope & Security Boundary |
| :--- | :--- |
| **Identity & HTTPS Transport** | Restricts sign-in to `<OWNER_EMAIL>` (pinned OIDC `sub` and OAuth callback URI); polls any clean `https://` `--origin` (including custom domains) with device secrets in macOS Keychain. |
| **Unrestricted UTF-8 Files** | Lists (`800`/page, depth `16`), line-slices (up to `16 MiB`), and batch-reads (`1`–`256` files, `768 KiB`) any regular UTF-8 text file without NUL bytes; rejects symlinks (`O_NOFOLLOW`) and `.git/` internals. |
| **Atomic Edits & Secret Prompts** | Verifies `base_sha256` before atomic `768 KiB` writes; auto-approves user-requested operations in `Auto mode` (`require_approval=false`), while hiding `.env`, `.npmrc`, `.netrc`, SSH keys, and `*.pem`/`*.key` from `list_files` and forcing Mac TUI `[y/n/q]` approval on sensitive files and unrequested destructive, credential, or production changes. |
| **Isolated Local Commands** | Runs `propose_command` (`300s` default, `1`–`600s` range, `768 KiB` output) with `stdin=/dev/null`, an allowlisted environment (`SSH_AUTH_SOCK` preserved, cloud tokens scrubbed), detached `setsid` session isolation, and process-group `SIGKILL`. |
| **16-Worker Subagent Swarms** | Isolates up to `16` concurrent **Gemini Task** `worker` lanes in detached `git worktree` checkouts with independent per-worker FIFO Relay queues. |
| **SQLite Journal & Sliding TTL** | Prevents duplicate replay via `operations.sqlite3`, isolates unverified crash jobs (`unknown`) to single operations without locking the session, slides the `8h` idle TTL, and expires Firestore payloads in `~1h` (`7d` audit). |

### Reference Guides

| Document | Description |
| :--- | :--- |
| [`docs/architecture.md`](docs/architecture.md) | Zerogravity crate layout, MCP 9-tool contract, unrestricted UTF-8 & `agy`-style secret boundaries, SQLite crash recovery, and 16-worker Swarm worktree isolation. |
| [`docs/deployment.md`](docs/deployment.md) | Scale-to-zero Cloud Run architecture, GCP foundation bootstrap, local Terraform bootstrap and Day-2 delivery, and hardware acceptance tests. |
| [`docs/design-guidelines.md`](docs/design-guidelines.md) | Visual, typographic, CSP, and interaction rules for the Cloud Run Relay Web UI and `zgy` TUI. |
