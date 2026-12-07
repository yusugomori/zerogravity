# Design Guidelines

[README](../README.md) · [Architecture](architecture.md) · [Deployment](deployment.md) · **Design Guidelines**

This document defines the visual, typographic, and interaction rules for **Zerogravity** across the Cloud Run Relay Web UI (`crates/relay`) and the `zgy` macOS CLI/TUI (`crates/mac`). All screens and user-facing messages must follow these rules consistently.

## 1. Core Principles

- **Clarity Over Decoration**: Every element exists to help the operator verify a security boundary (`Client`, `Scope`, `Callback URI`, `Device`, `Verification Code`, active session, or paired devices) or complete a single action. Omit decorative eyebrow subtitles, pill badges around values, and multi-color URL highlighting.
- **Single Light Theme (Web UI)**: Cloud Run Relay HTML pages (`/authorize`, `/pair/:id`, `/account`, and OAuth/session redirects) use a single Light Theme. Do not include dark-mode media queries or theme toggles in Relay HTML responses.
- **Strict CSP Without Inline Styles**: HTML responses enforce `default-src 'none'; style-src 'sha256-<hash>'; form-action 'self'; frame-ancestors 'none'`. Keep all styling in `crates/relay/src/ui.rs` (`APP_CSS`) with zero inline `style="..."` attributes and zero client-side JavaScript.
- **Unified English System Copy & UTF-8 Pass-Through**: Write all deterministic Web UI, CLI, TUI, and error messages in clear, factual English, while passing agent progress notes (`note`), interactive questions (`ask_mac`), and operator replies or queued notes through verbatim in UTF-8 without translation.

## 2. Typography & Hierarchy (Web UI)

- **Font Stacks**:
  - Sans-serif: `-apple-system, BlinkMacSystemFont, "Inter", "Segoe UI", system-ui, sans-serif`
  - Monospace: `ui-monospace, "SFMono-Regular", "SF Mono", Menlo, Consolas, monospace`
- **Hierarchy & Casing**:
  - **Page Title (`h1`)**: `20px`, weight `600`, line-height `1.35`, color `#0f172a`. Every view starts directly with `h1`; never place an eyebrow or kicker subtitle above `h1`.
  - **Card Heading (`h2`)**: `16px`, weight `600`, line-height `1.4`, color `#0f172a` (used on multi-card pages such as `/account`).
  - **Section Title (`.section-title` / `dt`)**: `15px`, weight `600`, line-height `1.4`, color `#1e293b`.
    - Must always be **slightly larger (`15px` vs `14px`)** and **slightly darker (`#1e293b` vs `#475569`)** than body and value text.
    - Use natural **Title Case** (`Client`, `Scope`, `Callback URI`, `Device`, `Verification Code`). Never apply `text-transform: uppercase`.
  - **Body & Field Values (`p`, `.field-value`, `.field-mono`, `dd`)**: `14px` (`13.5px` optical match for monospace), weight `400`, line-height `1.55`, color `#475569`.
  - **Supporting Metadata (`.meta-sub`)**: `13px`, weight `400`, line-height `1.45`, color `#64748b` (used only for secondary subtext such as device IDs).
  - **Verification Code (`.code-digits`)**: `28px`, weight `700`, monospace, `font-variant-numeric: tabular-nums`, letter-spacing `0.16em`, color `#0f172a`, formatted as `123 456`.

## 3. Color Tokens (Light Theme)

| Token | Hex | Purpose |
|---|---|---|
| `--bg-canvas` | `#f6f8fa` | Page background |
| `--bg-card` | `#ffffff` | Card surface |
| `--bg-subtle` | `#f8fafc` | Inset surface (code box and inputs) |
| `--border` | `#e2e8f0` | Card and control border |
| `--border-subtle` | `#eef2f6` | Section divider inside a card |
| `--text-heading` | `#0f172a` | `h1`, `h2`, and 6-digit code |
| `--text-section` | `#1e293b` | `15px` section titles (`dt`) |
| `--text-body` | `#475569` | `14px` body, values, and `Callback URI` |
| `--text-muted` | `#64748b` | `13px` secondary metadata |
| `--accent` | `#2563eb` | Primary submit button (`#1d4ed8` hover) |
| `--warning-bg` | `#fffbeb` | Pinning callout surface |
| `--warning-border` | `#fde68a` | Pinning callout border |
| `--warning-text` | `#92400e` | Pinning callout text |
| `--danger` | `#dc2626` | Destructive action (`#b91c1c` hover) |
| `--danger-bg` | `#fef2f2` | Destructive confirmation surface |
| `--danger-border` | `#fecaca` | Destructive confirmation border |

## 4. Layout & Component Rules

- **Separate Sections Per Field**: Never combine distinct fields into a single compound section (for example, keep `Client`, `Scope`, and `Callback URI` as three separate sections separated by `1px solid var(--border-subtle)` hairlines).
- **No Pill Borders on Values**: Render identifiers (`zerogravity`, `workspace`, hostnames, status strings, and workspace capabilities) as plain text without rounded pill borders (`border-radius: 999px`).
- **Uniform URI Text Color**: Render the entire `Callback URI` in a single uniform color (`--text-body`, `#475569`) with `word-break: break-all`. Do not colorize or bold the scheme/host separately from the path.
- **Widths & Spacing**:
  - Single-action cards (`/authorize`, `/pair/:id`, `post_redirect`): `max-width: 460px`, `24px` card padding, `12px` border radius.
  - Multi-card account console (`/account`): `max-width: 620px`, `16px` vertical gap between cards.
- **Buttons & Destructive Confirmations**:
  - Primary (`btn-primary`): solid `--accent`, white text, full-width on single-action cards.
  - Secondary (`btn-secondary`): white surface, `1px solid var(--border)`, `#1e293b` text.
  - Destructive (`details.danger-confirm`): outline trigger (`Remove…`, `Revoke All Gemini Access…`) expanding an inline confirmation panel with a solid `--danger` submit button (`Confirm Remove`, `Confirm Revoke All`). Keep each POST action in its own `<form method="post">`.

## 5. CLI & TUI Rules (`zgy`)

- **Default Project Mode & Opt-In Probe**: Completing initial or `--pair` device pairing launches `project` mode directly (`Auto mode` unless `--manual` is specified). Reserve `probe` mode strictly for explicit `--probe` invocations.
- **Explicit Queue Semantics**: Idle composer submissions (`> `) attach to the **next** MCP tool call rather than triggering a new turn while Gemini Web is idle. State this accurately in the ready notice, dim placeholder (`Queue note for next tool call`), immediate scrollback echo (`❯ <text> (queued for next tool call)`), `/drop` queue clear command, `Delivered N queued note(s)` activity subline, and exit summary for unsent notes.
- **Responsive Footer**: Maintain `#404868` TrueColor horizontal rules (`238` 256-color fallback), render the right-aligned mode badge as `<mode> · Zerogravity` (`auto`, `manual`, or `probe`), and adapt single-line footer hints across Wide, Medium, and Narrow terminal widths without wrapping.
