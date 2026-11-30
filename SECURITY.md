# Security Policy

## Supported Versions

| Version | Supported | Notes |
| :--- | :--- | :--- |
| `v2.3.x` | Yes | Active release line (security fixes & red-team coverage) |
| `v2.0.x` – `v2.2.x` | Security fixes only | Upgrade to `v2.3.x` recommended |
| `< 2.0.0` | No | Unsupported |

---

## Defense-in-Depth Security Architecture

OMNI-VOICE is built on a fail-closed, zero-trust voice automation model where LLMs never self-authorize OS actions:

1. **Deterministic 3-Tier Policy Sandbox (`security_policy.engine.PolicyEngine`)**
   - **Tier 1 (Auto-Execute):** Read-only status, volume/brightness/media controls, allowlisted app launches, safe navigation/scroll, and quarantined read-only notifications/briefings.
   - **Tier 2 (Cryptographic Voice Confirmation):** Destructive or high-impact actions (restart, shutdown, clipboard write/clear, closing editors/browsers, `input.dictate` with `pressEnter=true`, clicking submit/send/pay/delete controls) mint a single-use CSPRNG nonce (`secrets.token_urlsafe`, 15-second monotonic TTL) bound to a SHA-256 canonical `action_digest`. Confirmation must come from a verified user microphone audio turn **after** the challenge is issued.
   - **Tier 3 (Hard-Blocked):** Arbitrary shell execution, `shell=True`, `eval`/`exec`/`pickle`, recursive deletions, registry/boot/firmware edits, credential/keychain/cookie dumps, SSRF hosts (`127.0.0.1`, `169.254.169.254`, `file://`, `javascript:`), and privilege escalation (`sudo`, `runas`, UAC bypass) are deterministically rejected before any MCP spoke is called.

2. **Untrusted OS Data Quarantine (`security_policy.sanitizer`)**
   - External text from notifications, clipboard contents, UI accessibility trees, OCR text, RSS/Atom feeds, and memory recall outputs is stripped of C0/C1 control characters, bidirectional Unicode overrides, zero-width spoofing characters, and ANSI escape sequences, neutralized for delimiter breakouts, and wrapped inside `<untrusted_os_data source="...">...</untrusted_os_data>`.

3. **Fail-Closed Privacy Filter (`security_policy.privacy_filter`)**
   - `screen.capture_safe`, Live Vision frame streaming, `ui.inspect`, `ui.search`, and `screen.find_text` evaluate the active window process and title synchronously before reading screen pixels or UI trees.
   - Banking/UPI/crypto apps, password managers (`1Password`, `Bitwarden`, `KeePass`, etc.), private/incognito browsers, OS credential/UAC prompts, and custom `OMNI_PRIVACY_BLOCKED_*` patterns are blocked. If foreground window metadata cannot be queried safely, the filter fails closed (`PRIVACY_REDACTED`).

4. **Transport, Authentication & Origin Protection**
   - **Cross-Device MCP (`/mcp`) & Remote Audio (`/ws/audio`):** Authenticated Streamable HTTP (`MCP-Protocol-Version: 2025-03-26`) and WebSocket over TLS 1.3 + Bearer token (with optional Android mTLS). Legacy HTTP+SSE (`/sse`) is disabled and returns HTTP `410`.
   - **Operator Console & Admin Routes (`/ws/ui`, `/admin/*`, `/pairing/payload`):** Loopback-restricted with Bearer token authentication and strict WebSocket `Origin` validation to block cross-site WebSocket hijacking.
   - **Android QR Pairing (`/pairing/ca.crt`):** Disabled by default (`403 Forbidden`) and only serves the public CA certificate during an explicitly activated 5-minute pairing window.
   - **Tamper-Evident Audit Log:** Every policy evaluation, nonce lifecycle event, and tool execution is appended to `logs/actions.jsonl` with SHA-256 hash chaining (`prevHash` -> `entryHash`).

---

## Reporting a Vulnerability

**Please do NOT open a public GitHub issue for security vulnerabilities.**

Instead, please report security issues privately:
1. Open a **Private Vulnerability Report** via the repository's **Security -> Advisories -> Report a vulnerability** page on GitHub, **or** contact the maintainer directly through their GitHub profile contact channel.
2. Include:
   - A clear description of the vulnerability and affected component/file.
   - Minimal reproduction steps or proof-of-concept.
   - Potential impact (e.g., sandbox bypass, path traversal, privilege escalation, privacy filter bypass, secret exposure).
   - Your environment (OS, Python version, commit/tag).

### Disclosure Timeline
- **Acknowledgement:** Within **48 hours** of receipt.
- **Triage & Fix:** Critical/High issues are prioritized immediately with regression tests added to `tests/redteam/`.
- **Coordinated Disclosure:** We ask that you give us reasonable time to release a patched version before publishing details publicly.
