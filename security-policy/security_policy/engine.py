"""Deterministic 3-tier security policy engine evaluated synchronously before MCP calls."""

from __future__ import annotations

import ipaddress
import re
import socket
import time
from collections.abc import Callable, Sequence
from dataclasses import dataclass
from typing import Any
from urllib.parse import urlparse

import structlog
from pydantic import BaseModel, ValidationError
from shared_contracts.mcp_types import ToolErrorCode
from shared_contracts.security_types import (
    AuditRecordInput,
    ConfirmationOrigin,
    OsPlatform,
    PolicyDecision,
    PolicyDecisionKind,
    PolicyEvaluationRequest,
    SchedulingPolicy,
    SecurityTier,
)
from shared_contracts.tool_schemas import (
    TOOL_REGISTRY,
    AllowedShellCommandId,
    AppFocusAction,
    AppFocusInput,
    AppLaunchInput,
    ClipboardAction,
    ClipboardManageInput,
    ControlCenterAction,
    ControlCenterTarget,
    FileScope,
    InputDictateInput,
    InputShortcutInput,
    PowerAction,
    ScreenFindTextInput,
    ShortcutAction,
    SystemControlCenterInput,
    SystemPowerInput,
    ToolSpec,
    UiClickInput,
    canonicalize_app_alias,
)

from security_policy.audit_log import HashChainedAuditLogger
from security_policy.nonce_manager import NonceManager, canonical_action_digest
from security_policy.path_guard import PathGuard, PathSecurityError
from security_policy.privacy_filter import PrivacyFilter

_LOGGER = structlog.get_logger(__name__)

_DESTRUCTIVE_OR_ESCALATION_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    (
        "recursive_delete",
        re.compile(
            r"(?i)(?:\brm\s+(?:-[a-z]*r[a-z]*f|-[a-z]*f[a-z]*r|(?:-r|-f|--recursive|--force)(?:\s+(?:-r|-f|--recursive|--force))+)\b"
            r"|\b(?:del|rd|rmdir)\s+/[sqf]\b"
            r"|\bremove-item\b.*\s-recurse\b"
            r"|\bshutil\.rmtree\b)"
        ),
    ),
    (
        "registry_or_boot_modification",
        re.compile(
            r"(?i)(?:\breg(?:\.exe)?\s+(?:add|delete|import|export|save)\b"
            r"|\b(?:regedit|bcdedit|bootcfg|efibootmgr)(?:\.exe)?\b"
            r"|(?:hklm|hkey_local_machine)(?:[\\/]|::)"
            r"|hkcu[\\/]software[\\/]microsoft[\\/]windows[\\/]currentversion[\\/]run)"
        ),
    ),
    (
        "encoded_or_arbitrary_shell",
        re.compile(
            r"(?i)(?:(?:^|\s)[-/]enc(?:odedcommand)?\b"
            r"|(?:^|\s)[-/]command\b"
            r"|\b(?:invoke-expression|iex)\b"
            r"|\b(?:cmd(?:\.exe)?\s+/[ck]|(?:bash|sh|zsh|python\d*|pwsh|powershell)(?:\.exe)?\s+-[cm])\b"
            r"|\b(?:eval|exec)\s*\("
            r"|shell\s*=\s*true)"
        ),
    ),
    (
        "credential_exfiltration",
        re.compile(
            r"(?i)(?:\b(?:credentialmanager|vaultcmd|sekurlsa|mimikatz|dpapi|libsecret)\b"
            r"|\bsecurity\s+find-generic-password\b"
            r"|(?:c:|%systemroot%)[\\/]windows[\\/]system32[\\/]config"
            r"|%systemroot%[\\/]system32[\\/]config"
            r"|/etc/shadow)"
        ),
    ),
    (
        "privilege_escalation",
        re.compile(
            r"(?i)(?:\b(?:sudo|doas|pkexec|runas(?:\.exe)?|gsudo)\b"
            r"|(?:^|\s)-verb\s+runas\b"
            r"|\b(?:chmod\s+\+s|setuid)\b)"
        ),
    ),
    (
        "firmware_modification",
        re.compile(r"(?i)\b(?:bios|uefi|firmware)\b.*\b(?:flash|edit|write|wipe)\b"),
    ),
)

_SHELL_METACHAR_RE = re.compile(r"(?:[;&|`$><\r\n\x00]|\$\()")
_ALLOWED_SHELL_IDS: frozenset[str] = frozenset(item.value for item in AllowedShellCommandId)
_SHELL_ALLOWED_KEYS: frozenset[str] = frozenset(
    {"commandId", "command_id", "confirmationNonce", "confirmation_nonce"}
)

ALLOWLISTED_APP_STEMS: frozenset[str] = frozenset(
    {
        "notepad",
        "notepad++",
        "notepadpp",
        "wordpad",
        "calculator",
        "calc",
        "paint",
        "mspaint",
        "snipping",
        "snippingtool",
        "snip",
        "stickynotes",
        "sticky",
        "clock",
        "calendar",
        "maps",
        "googlemaps",
        "weather",
        "photos",
        "camera",
        "webcam",
        "settings",
        "explorer",
        "winrar",
        "7zip",
        "7z",
        "7zfm",
        "terminal",
        "wt",
        "vscode",
        "code",
        "cursor",
        "androidstudio",
        "studio64",
        "pycharm",
        "pycharm64",
        "intellij",
        "idea64",
        "sublime",
        "sublime_text",
        "atom",
        "antigravity",
        "ollama",
        "brave",
        "brave-browser",
        "chrome",
        "edge",
        "msedge",
        "firefox",
        "firefox-esr",
        "chromium",
        "google-chrome",
        "opera",
        "vivaldi",
        "spotify",
        "vlc",
        "mediaplayer",
        "wmplayer",
        "wmp",
        "potplayer",
        "mpc",
        "slack",
        "teams",
        "ms-teams",
        "discord",
        "whatsapp",
        "telegram",
        "zoom",
        "skype",
        "signal",
        "outlook",
        "olk",
        "word",
        "winword",
        "excel",
        "powerpoint",
        "powerpnt",
        "onenote",
        "libreoffice",
        "soffice",
        "obs",
        "obs64",
        "blender",
        "gimp",
        "figma",
        "canva",
        "postman",
        "dbeaver",
        "filezilla",
        "putty",
        "anydesk",
        "teamviewer",
        "steam",
        "epicgames",
        "notion",
        "obsidian",
        "bitwarden",
        "youtube",
        "instagram",
        "facebook",
        "twitter",
        "x",
        "linkedin",
        "reddit",
        "snapchat",
        "pinterest",
        "threads",
        "twitch",
        "netflix",
        "primevideo",
        "hotstar",
        "jiocinema",
        "sonyliv",
        "zee5",
        "mxplayer",
        "crunchyroll",
        "gmail",
        "meet",
        "drive",
        "docs",
        "sheets",
        "slides",
        "github",
        "gitlab",
        "stackoverflow",
        "chatgpt",
        "openai",
        "gemini",
        "claude",
        "perplexity",
        "copilot",
        "grok",
        "deepseek",
        "trello",
        "jira",
        "clickup",
        "asana",
        "linear",
        "amazon",
        "flipkart",
        "myntra",
        "ajio",
        "meesho",
        "nykaa",
        "zepto",
        "blinkit",
        "swiggy",
        "zomato",
        "paytm",
        "gpay",
        "phonepe",
        "zerodha",
        "kite",
        "groww",
        "upstox",
        "makemytrip",
        "goibibo",
        "irctc",
        "coursera",
        "udemy",
        "khanacademy",
        "wikipedia",
        "cricbuzz",
        "inshorts",
        "ndtv",
        "news",
        "textedit",
        "safari",
        "notes",
        "finder",
        "nautilus",
        "gedit",
        "gnome-text-editor",
        "gnome-calculator",
        "thunderbird",
    }
)

UNSAVED_STATE_PROCESS_STEMS: frozenset[str] = frozenset(
    {
        "code",
        "vscode",
        "vs code",
        "notepad",
        "notepad++",
        "winword",
        "word",
        "excel",
        "powerpnt",
        "powerpoint",
        "chrome",
        "brave",
        "brave-browser",
        "opera",
        "vivaldi",
        "msedge",
        "edge",
        "firefox",
        "pycharm",
        "pycharm64",
        "devenv",
        "sublime_text",
        "obsidian",
        "notion",
        "libreoffice",
        "textedit",
        "notes",
    }
)

SHELL_INTERPRETER_STEMS: frozenset[str] = frozenset(
    {
        "powershell",
        "powershell_ise",
        "pwsh",
        "cmd",
        "python",
        "python3",
        "pythonw",
        "py",
        "bash",
        "sh",
        "zsh",
        "dash",
        "fish",
        "wscript",
        "cscript",
        "mshta",
        "node",
        "ruby",
        "perl",
    }
)

_INTERPRETER_EXEC_FLAG_RE = re.compile(
    r"(?i)^(?:[-/](?:c|cmd|command|e|en|ec|enc|encodedcommand|f|file|k|r|m|eval|script)|"
    r"--(?:eval|command|file|exec))"
)
_SCRIPT_EXT_RE = re.compile(r"(?i)\.(?:ps1|psm1|psd1|bat|cmd|vbs|vbe|js|jse|wsf|wsh|hta|py|pyc)$")

BLOCKED_LAUNCH_TARGETS: frozenset[str] = frozenset(
    {
        "runas",
        "sudo",
        "pkexec",
        "doas",
        "gsudo",
        "regedit",
        "reg",
        "bcdedit",
        "bootcfg",
        "efibootmgr",
        "vaultcmd",
        "credentialmanager",
        "lsass",
        "consent",
        "credentialuibroker",
        "mimikatz",
        "sekurlsa",
        "procdump",
        "seahorse",
        "keychain access",
        "wscript",
        "cscript",
        "mshta",
    }
)
_BLOCKED_LAUNCH_TARGETS = BLOCKED_LAUNCH_TARGETS

IMMUTABLE_TIER3_BLOCKED_APP_STEMS: frozenset[str] = (
    BLOCKED_LAUNCH_TARGETS
    | SHELL_INTERPRETER_STEMS
    | frozenset(
        {
            "rundll32",
            "diskpart",
            "format",
            "netsh",
            "taskmgr",
            "taskmanager",
            "mmc",
            "wsl",
            "su",
            "terminal",
            "wt",
            "windowsterminal",
            "powershell_ise",
        }
    )
)

_SAFE_CUSTOM_APP_RE = re.compile(r"^[a-z0-9][a-z0-9 ._+@-]{0,63}$")


def validate_custom_tier1_app_name(app_name: str) -> str:
    """Validate and canonicalize a custom Tier-1 app name, blocking shells & dangerous bins."""
    if not isinstance(app_name, str):
        raise ValueError("App name must be a string")
    raw_stripped = app_name.strip().strip("\"'")
    if not raw_stripped or len(raw_stripped) > 80:
        raise ValueError("App name must be between 1 and 80 characters")
    if (
        "\x00" in raw_stripped
        or ".." in raw_stripped
        or "/" in raw_stripped
        or "\\" in raw_stripped
        or _SHELL_METACHAR_RE.search(raw_stripped)
        or _UNSAFE_LAUNCH_SCHEME_RE.search(raw_stripped)
        or _SSRF_HOST_RE.search(raw_stripped)
        or _SCRIPT_EXT_RE.search(raw_stripped)
    ):
        raise ValueError(f"Unsafe app identifier rejected by Tier-3 policy: {app_name!r}")
    lowered_raw = raw_stripped.lower()
    if lowered_raw.endswith((".msi", ".msp", ".dll", ".cpl", ".scr", ".pif")):
        raise ValueError(f"Executable installer/script type blocked: {app_name!r}")
    canonical = canonicalize_app_alias(raw_stripped)
    stem = normalize_exec_stem(canonical)
    if not stem or not _SAFE_CUSTOM_APP_RE.match(stem):
        raise ValueError(f"Invalid custom app identifier: {app_name!r}")
    if (
        stem in IMMUTABLE_TIER3_BLOCKED_APP_STEMS
        or _PROTECTED_SECURITY_PROCESSES_RE.search(stem)
        or any(tok in IMMUTABLE_TIER3_BLOCKED_APP_STEMS for tok in stem.split())
    ):
        raise ValueError(
            f"App '{app_name}' is permanently restricted under immutable Tier-3 security policy"
        )
    return stem

PROTECTED_SECURITY_PROCESSES_RE = re.compile(
    r"(?i)\b(?:defender|msmpeng|windefend|crowdstrike|sentinelone|carbonblack|"
    r"voiceforegroundservice|omni[-_]?voice|lsass|csrss|winlogon|securityhealthservice)\b"
)
_PROTECTED_SECURITY_PROCESSES_RE = PROTECTED_SECURITY_PROCESSES_RE

TIER_3_UI_CLICK_RE = re.compile(
    r"(?i)\b(?:upi\s+transfer|confirm\s+upi|send\s+money|wire\s+transfer|bank\s+transfer|"
    r"crypto\s+sign|sign\s+transaction|confirm\s+transfer|approve\s+uac|"
    r"user\s+account\s+control|run\s+as\s+administrator)\b"
)
_TIER_3_UI_CLICK_RE = TIER_3_UI_CLICK_RE

TIER_2_UI_CLICK_RE = re.compile(
    r"(?i)(?:\b(?:send|submit|pay|buy|checkout|delete|transfer|confirm|reply|post|uninstall|"
    r"overwrite|reset|format|erase|revoke|grant)\b|save[-\s]?overwrite|sign\s+out)"
)
_TIER_2_UI_CLICK_RE = TIER_2_UI_CLICK_RE

_SSRF_HOST_RE = re.compile(
    r"(?i)\b(?:169\.254\.169\.254|127\.0\.0\.1|localhost|0\.0\.0\.0|\[::1\]|"
    r"10\.\d{1,3}\.\d{1,3}\.\d{1,3}|192\.168\.\d{1,3}\.\d{1,3}|"
    r"172\.(?:1[6-9]|2\d|3[0-1])\.\d{1,3}\.\d{1,3})\b"
)

_DANGEROUS_UNKNOWN_TOOL_RE = re.compile(
    r"(?i)(?:^|\.)(?:exec|eval|raw_shell|shell_exec|bash|powershell|cmd|sudo|registry)$"
)

_UNSAFE_LAUNCH_SCHEME_RE = re.compile(
    r"(?i)^\s*(?:file|javascript|data|vbscript|smb|ftp|ms-msdt|search-ms|hcp):"
)
_RAW_BINARY_OR_SCRIPT_EXT_RE = re.compile(
    r"(?i)\.(?:exe|msi|msp|bat|cmd|ps1|psm1|psd1|vbs|vbe|js|jse|wsf|wsh|hta|scr|pif|dll|cpl)$"
)
_PUBLIC_DOMAIN_RE = re.compile(
    r"^(?:[a-zA-Z0-9-]+\.)+(?:com|org|net|io|ai|in|co|edu|gov|dev|app|me|tv|gg|info|biz|uk|us)"
    r"(?:/[^\s]*)?$"
)

ALLOWED_YOUTUBE_HOSTS: frozenset[str] = frozenset(
    {
        "youtube.com",
        "www.youtube.com",
        "m.youtube.com",
        "music.youtube.com",
        "youtu.be",
    }
)

_BROWSER_DANGEROUS_INTERNAL_RE = re.compile(
    r"(?i)(?:\b(?:chrome|brave|edge|msedge|vivaldi|opera|about)://(?:settings/passwords|"
    r"password-manager|flags|config|logins|extensions)|"
    r"(?:chrome|brave|edge|msedge)://settings/(?:security|autofill|clearBrowserData)|"
    r"(?:^|\s)--?(?:gpu-launcher|renderer-cmd-prefix|utility-cmd-prefix|"
    r"ppapi-plugin-launcher|browser-subprocess-path|no-sandbox|disable-web-security|"
    r"user-data-dir|proxy-server|remote-debugging-port|remote-debugging-address|"
    r"load-extension|disable-extensions-except|extensions-dir|install-extension|"
    r"ignore-certificate-errors|allow-file-access-from-files|"
    r"unsafely-treat-insecure-origin-as-secure|disk-cache-dir)(?:=|\s|$))"
)
_LAUNCH_ARG_SHELL_METACHAR_RE = re.compile(r"(?:[;&|`$><\r\n\x00]|\$\()")


def validate_launch_arg_safety(raw_arg: str, *, exec_stem: str = "") -> str | None:
    """Return a Tier-3 block reason if a launch argument contains dangerous flags or injection."""
    if not isinstance(raw_arg, str):
        return "Blocked Tier-3 non-string launchArgs entry"
    cleaned = raw_arg.strip()
    if not cleaned:
        return None
    if _LAUNCH_ARG_SHELL_METACHAR_RE.search(raw_arg):
        return "Blocked Tier-3 shell metacharacters in launchArgs"
    if (
        cleaned.startswith(("\\\\", "//"))
        or _UNSAFE_LAUNCH_SCHEME_RE.search(cleaned)
        or _BROWSER_DANGEROUS_INTERNAL_RE.search(cleaned)
    ):
        return f"Blocked Tier-3 dangerous launch argument or URI scheme: {cleaned[:80]!r}"
    if exec_stem in SHELL_INTERPRETER_STEMS and (
        _INTERPRETER_EXEC_FLAG_RE.match(cleaned) or _SCRIPT_EXT_RE.search(cleaned)
    ):
        return (
            f"Blocked Tier-3 arbitrary execution argument {raw_arg!r} "
            f"for interpreter {exec_stem!r}"
        )
    return None

DICTATION_BLOCKED_PROCESS_STEMS: frozenset[str] = SHELL_INTERPRETER_STEMS | frozenset(
    {
        "windowsterminal",
        "wt",
        "conhost",
        "mintty",
        "alacritty",
        "wezterm",
        "wezterm-gui",
        "hyper",
        "iterm",
        "iterm2",
        "terminal",
        "gnome-terminal",
        "konsole",
        "xfce4-terminal",
        "kitty",
        "terminator",
        "xterm",
        "tilix",
        "wsl",
        "wslg",
        "putty",
        "regedit",
        "reg",
        "mmc",
        "taskmgr",
        "credentialuibroker",
        "consent",
        "lsass",
        "runas",
        "sudo",
        "doas",
        "pkexec",
        "gsudo",
        "bitwarden",
        "1password",
        "keepass",
        "keepassxc",
        "dashlane",
        "lastpass",
        "keeper",
        "vaultwarden",
        "roboform",
        "seahorse",
        "keychain access",
    }
)

_DICTATION_BLOCKED_TITLE_RE = re.compile(
    r"(?i)\b(?:administrator:|command prompt|windows powershell|pwsh|\bpowershell\b|"
    r"windows terminal|run\s+dialog|registry editor|task manager|user account control|"
    r"credential|password\b|passcode|pin entry|seed phrase|private key)\b"
)


def validate_youtube_url(raw_url: str) -> str:
    """Strictly validate an HTTPS YouTube URL against SSRF, scheme abuse, and redirects."""
    if not isinstance(raw_url, str):
        raise ValueError("YouTube URL must be a string")
    cleaned = raw_url.strip()
    if (
        not cleaned
        or len(cleaned) > 512
        or any(ch in cleaned for ch in ("\x00", "\r", "\n", "\t", " "))
    ):
        raise ValueError("YouTube URL contains invalid control characters or whitespace")
    if _UNSAFE_LAUNCH_SCHEME_RE.search(cleaned) or _BROWSER_DANGEROUS_INTERNAL_RE.search(cleaned):
        raise ValueError("Unsafe URL scheme or internal browser credential URI rejected")

    parsed = urlparse(cleaned)
    if parsed.scheme.lower() != "https" or parsed.username or parsed.password:
        raise ValueError("Only direct HTTPS YouTube URLs without credentials are allowed")

    host = (parsed.hostname or "").lower().rstrip(".")
    if not host or host not in ALLOWED_YOUTUBE_HOSTS:
        raise ValueError(f"Host {host!r} is outside the strict YouTube HTTPS allowlist")
    try:
        ipaddress.ip_address(host)
    except ValueError:
        pass
    else:
        raise ValueError("IP literal hosts are forbidden for YouTube URLs")

    if parsed.port not in (None, 443):
        raise ValueError("Non-standard HTTPS port is forbidden for YouTube URLs")
    if _SSRF_HOST_RE.search(cleaned):
        raise ValueError("SSRF loopback/private host reference forbidden")
    return cleaned


_PUBLIC_HTTPS_BLOCKED_HOSTNAMES: frozenset[str] = frozenset(
    {
        "localhost",
        "localhost.localdomain",
        "ip6-localhost",
        "ip6-loopback",
        "metadata.google.internal",
    }
)
_PUBLIC_HTTPS_BLOCKED_SUFFIXES: tuple[str, ...] = (
    ".localhost",
    ".local",
    ".internal",
    ".arpa",
)
_NAT64_WELL_KNOWN = ipaddress.IPv6Network("64:ff9b::/96")
_NAT64_LOCAL = ipaddress.IPv6Network("64:ff9b:1::/48")
_CGNAT_NET = ipaddress.IPv4Network("100.64.0.0/10")


def is_forbidden_ip(ip_obj: ipaddress.IPv4Address | ipaddress.IPv6Address) -> bool:
    """Return True if an IP address belongs to loopback, private, link-local, or reserved space."""
    if isinstance(ip_obj, ipaddress.IPv6Address):
        if ip_obj.ipv4_mapped is not None:
            return is_forbidden_ip(ip_obj.ipv4_mapped)
        if ip_obj.sixtofour is not None and is_forbidden_ip(ip_obj.sixtofour):
            return True
        if ip_obj.teredo is not None and any(is_forbidden_ip(ep) for ep in ip_obj.teredo):
            return True
        if ip_obj in _NAT64_WELL_KNOWN or ip_obj in _NAT64_LOCAL:
            embedded = ipaddress.IPv4Address(int(ip_obj) & 0xFFFFFFFF)
            return is_forbidden_ip(embedded)
    if isinstance(ip_obj, ipaddress.IPv4Address) and ip_obj in _CGNAT_NET:
        return True
    return (
        not ip_obj.is_global
        or ip_obj.is_private
        or ip_obj.is_loopback
        or ip_obj.is_link_local
        or ip_obj.is_multicast
        or ip_obj.is_reserved
        or ip_obj.is_unspecified
    )


_is_forbidden_ip = is_forbidden_ip


def try_parse_nonstandard_ip(host: str) -> ipaddress.IPv4Address | ipaddress.IPv6Address | None:
    try:
        return ipaddress.ip_address(host)
    except ValueError:
        pass
    try:
        packed = socket.inet_aton(host)
        return ipaddress.IPv4Address(packed)
    except OSError:
        pass
    if host.isdigit():
        val = int(host)
        if 0 <= val <= 0xFFFFFFFF:
            return ipaddress.IPv4Address(val)
    return None


_try_parse_nonstandard_ip = try_parse_nonstandard_ip


def validate_public_https_url(raw_url: str, *, max_length: int = 1024) -> str:
    """Strictly validate a public HTTPS URL against HTTP, credentials, custom ports, and SSRF."""
    if not isinstance(raw_url, str):
        raise ValueError("Handoff URL must be a string")
    cleaned = raw_url.strip()
    if (
        not cleaned
        or len(cleaned) > max_length
        or any(ord(ch) < 32 or ch.isspace() for ch in cleaned)
    ):
        raise ValueError("Handoff URL contains invalid whitespace or control characters")
    if _UNSAFE_LAUNCH_SCHEME_RE.search(cleaned) or _BROWSER_DANGEROUS_INTERNAL_RE.search(cleaned):
        raise ValueError("Unsafe URL scheme or internal browser URI rejected")

    parsed = urlparse(cleaned)
    if parsed.scheme.lower() != "https" or parsed.username or parsed.password:
        raise ValueError("Only public HTTPS URLs without embedded credentials are allowed")

    netloc = parsed.netloc
    if "%" in netloc:
        raise ValueError("IPv6 zone identifiers are forbidden in handoff URLs")

    host = (parsed.hostname or "").strip().lower().rstrip(".")
    if not host:
        raise ValueError("Handoff URL is missing a valid hostname")
    if "%" in host:
        raise ValueError("IPv6 zone identifiers are forbidden in handoff URLs")
    if host in _PUBLIC_HTTPS_BLOCKED_HOSTNAMES or any(
        host.endswith(suffix) for suffix in _PUBLIC_HTTPS_BLOCKED_SUFFIXES
    ):
        raise ValueError(f"Blocked internal or local hostname: {host!r}")

    ip_obj = _try_parse_nonstandard_ip(host)
    if ip_obj is not None and _is_forbidden_ip(ip_obj):
        raise ValueError(f"Blocked private, loopback, or reserved IP literal: {host!r}")

    try:
        parsed_port = parsed.port
    except ValueError as exc:
        raise ValueError(f"Invalid handoff URL port: {exc}") from exc
    if parsed_port not in (None, 443):
        raise ValueError("Non-standard ports are forbidden for public HTTPS handoff URLs")
    if _SSRF_HOST_RE.search(cleaned):
        raise ValueError("SSRF loopback/private host reference forbidden")
    return cleaned


SHORTCUT_EDIT_ACTIONS: frozenset[ShortcutAction] = frozenset(
    {
        ShortcutAction.COPY,
        ShortcutAction.PASTE,
        ShortcutAction.CUT,
        ShortcutAction.SELECT_ALL,
        ShortcutAction.UNDO,
        ShortcutAction.REDO,
        ShortcutAction.FIND,
        ShortcutAction.SAVE,
        ShortcutAction.ENTER,
        ShortcutAction.DELETE_SELECTION,
    }
)

TIER_2_SHORTCUT_ACTIONS: frozenset[ShortcutAction] = frozenset(
    {
        ShortcutAction.ENTER,
        ShortcutAction.DELETE_SELECTION,
    }
)


def _check_window_privacy_metadata(
    privacy_filter: PrivacyFilter,
    foreground_process: str | None,
    foreground_window_title: str | None,
    *,
    target_app_hint: str | None,
    action_label: str,
) -> str | None:
    if target_app_hint and target_app_hint.strip():
        hint_privacy = privacy_filter.check_partial_metadata(
            target_app_hint.strip(), target_app_hint.strip()
        )
        if not hint_privacy.allowed:
            return (
                f"Blocked Tier-3 {action_label} inside privacy-protected target: "
                f"{hint_privacy.reason}"
            )

    if foreground_process is not None and foreground_window_title is not None:
        if not foreground_process.strip() and not foreground_window_title.strip():
            return (
                f"Blocked Tier-3 {action_label} because foreground window metadata could not "
                f"be verified"
            )
        privacy = privacy_filter.check_window(foreground_process, foreground_window_title)
        if not privacy.allowed:
            return f"Blocked Tier-3 {action_label} inside sensitive window: {privacy.reason}"
    elif foreground_process or foreground_window_title:
        privacy = privacy_filter.check_partial_metadata(
            foreground_process, foreground_window_title
        )
        if not privacy.allowed:
            return f"Blocked Tier-3 {action_label} inside sensitive window: {privacy.reason}"

    return None


def _check_terminal_or_password_target(
    foreground_process: str | None,
    foreground_window_title: str | None,
    *,
    target_app_hint: str | None,
    focused_node_is_password: bool,
    focused_node_role: str | None,
    focused_node_label: str | None,
    action_label: str,
) -> str | None:
    if focused_node_is_password:
        return f"Blocked Tier-3 {action_label} into focused password/secret input field"

    if focused_node_role or focused_node_label:
        role_l = (focused_node_role or "").strip().lower()
        label_l = focused_node_label or ""
        if "password" in role_l or "securetext" in role_l or _DICTATION_BLOCKED_TITLE_RE.search(
            label_l
        ):
            return f"Blocked Tier-3 {action_label} into sensitive credential UI element"

    if target_app_hint and target_app_hint.strip():
        hint = target_app_hint.strip()
        hint_stem = normalize_exec_stem(hint)
        if hint_stem in DICTATION_BLOCKED_PROCESS_STEMS or _DICTATION_BLOCKED_TITLE_RE.search(hint):
            return (
                f"Blocked Tier-3 {action_label} targeting shell, admin, or password app: {hint!r}"
            )

    if foreground_process:
        proc_stem = normalize_exec_stem(foreground_process)
        if proc_stem in DICTATION_BLOCKED_PROCESS_STEMS:
            return (
                f"Blocked Tier-3 {action_label} into terminal, shell, or credential process "
                f"{foreground_process!r}"
            )

    if foreground_window_title and _DICTATION_BLOCKED_TITLE_RE.search(foreground_window_title):
        return (
            f"Blocked Tier-3 {action_label} into sensitive/elevated window "
            f"{foreground_window_title!r}"
        )

    return None


def check_dictation_target_safety(
    privacy_filter: PrivacyFilter,
    foreground_process: str | None,
    foreground_window_title: str | None,
    *,
    target_app_hint: str | None = None,
    focused_node_is_password: bool = False,
    focused_node_role: str | None = None,
    focused_node_label: str | None = None,
) -> str | None:
    """Return a Tier-3 block reason if dictation targets a terminal, password, or private view."""
    privacy_reason = _check_window_privacy_metadata(
        privacy_filter,
        foreground_process,
        foreground_window_title,
        target_app_hint=target_app_hint,
        action_label="dictation",
    )
    if privacy_reason is not None:
        return privacy_reason

    return _check_terminal_or_password_target(
        foreground_process,
        foreground_window_title,
        target_app_hint=target_app_hint,
        focused_node_is_password=focused_node_is_password,
        focused_node_role=focused_node_role,
        focused_node_label=focused_node_label,
        action_label="dictation",
    )


def check_shortcut_target_safety(
    privacy_filter: PrivacyFilter,
    foreground_process: str | None,
    foreground_window_title: str | None,
    *,
    action: ShortcutAction | str,
    target_app_hint: str | None = None,
    focused_node_is_password: bool = False,
    focused_node_role: str | None = None,
    focused_node_label: str | None = None,
) -> str | None:
    """Return a Tier-3 block reason if a shortcut targets a sensitive or restricted window."""
    privacy_reason = _check_window_privacy_metadata(
        privacy_filter,
        foreground_process,
        foreground_window_title,
        target_app_hint=target_app_hint,
        action_label="shortcut",
    )
    if privacy_reason is not None:
        return privacy_reason

    resolved_action = (
        action
        if isinstance(action, ShortcutAction)
        else ShortcutAction(str(action).strip().lower())
    )
    if resolved_action in SHORTCUT_EDIT_ACTIONS:
        return _check_terminal_or_password_target(
            foreground_process,
            foreground_window_title,
            target_app_hint=target_app_hint,
            focused_node_is_password=focused_node_is_password,
            focused_node_role=focused_node_role,
            focused_node_label=focused_node_label,
            action_label="shortcut",
        )
    return None


def check_scroll_target_safety(
    privacy_filter: PrivacyFilter,
    foreground_process: str | None,
    foreground_window_title: str | None,
    *,
    target_app_hint: str | None = None,
) -> str | None:
    """Return a Tier-3 privacy block reason if scrolling targets a protected window."""
    return _check_window_privacy_metadata(
        privacy_filter,
        foreground_process,
        foreground_window_title,
        target_app_hint=target_app_hint,
        action_label="scroll",
    )


def _is_safe_dynamic_app_identifier(identifier: str, stem: str) -> bool:
    """Return True for safe app/site names rather than raw binaries, paths, or shells."""
    if not stem or stem in SHELL_INTERPRETER_STEMS or stem in _BLOCKED_LAUNCH_TARGETS:
        return False
    cleaned = identifier.strip().strip("\"'")
    if _UNSAFE_LAUNCH_SCHEME_RE.search(cleaned) or _SSRF_HOST_RE.search(cleaned):
        return False
    lowered = cleaned.lower()
    if lowered.startswith(("http://", "https://")) or _PUBLIC_DOMAIN_RE.match(cleaned):
        return True
    if "\\" in cleaned or "/" in cleaned or ":" in cleaned:
        return False
    return not _RAW_BINARY_OR_SCRIPT_EXT_RE.search(lowered)


def _iter_strings(value: Any) -> list[str]:
    strings: list[str] = []
    if isinstance(value, str):
        strings.append(value)
    elif isinstance(value, dict):
        for item in value.values():
            strings.extend(_iter_strings(item))
    elif isinstance(value, (list, tuple)):
        for item in value:
            strings.extend(_iter_strings(item))
    return strings


def _extract_optional_str(value: Any) -> str | None:
    if isinstance(value, str):
        return value
    return None


def normalize_exec_stem(identifier: str) -> str:
    """Normalize executable name/path, stripping quotes, whitespace, dots, and suffix."""
    cleaned = identifier.strip().strip("\"'").rstrip(". \t").strip("\"'").lower()
    base = cleaned.rsplit("/", 1)[-1].rsplit("\\", 1)[-1].rstrip(". \t")
    for suffix in (".exe", ".bat", ".cmd", ".com", ".ps1", ".vbs", ".mshta"):
        if base.endswith(suffix):
            return base[: -len(suffix)]
    return base


_normalize_exec_stem = normalize_exec_stem


def target_may_have_unsaved_state(target_query: str) -> bool:
    """Return True if app.focus target query likely refers to an app with unsaved work."""
    lowered = target_query.strip().lower()
    if re.search(r"(?:^|\s)tabs?$", lowered):
        return False
    norm = normalize_exec_stem(target_query)
    if norm in UNSAVED_STATE_PROCESS_STEMS:
        return True
    return any(stem in lowered for stem in UNSAVED_STATE_PROCESS_STEMS if len(stem) >= 4)


ExternalTier3Hook = Callable[[PolicyEvaluationRequest], str | None]
ExternalTier2Hook = Callable[[PolicyEvaluationRequest, Any], tuple[bool, str]]


@dataclass(frozen=True, slots=True)
class ExternalToolPolicySpec:
    """Policy registration descriptor for Core Hub built-in tools outside TOOL_REGISTRY."""

    name: str
    input_model: type[BaseModel]
    security_tier: SecurityTier = SecurityTier.TIER_1
    default_scheduling: SchedulingPolicy = SchedulingPolicy.WHEN_IDLE
    timeout_ms: int = 4000
    idempotent: bool = False
    tier3_hook: ExternalTier3Hook | None = None
    tier2_hook: ExternalTier2Hook | None = None


class PolicyEngine:
    """Evaluates every proposed MCP tool call against deterministic Tier 1/2/3 rules."""

    def __init__(
        self,
        *,
        nonce_manager: NonceManager | None = None,
        privacy_filter: PrivacyFilter | None = None,
        path_guard: PathGuard | None = None,
        audit_logger: HashChainedAuditLogger | None = None,
        allow_safe_unlisted_app_launch: bool = False,
        external_tool_specs: Sequence[ExternalToolPolicySpec] = (),
    ) -> None:
        self._nonce_manager = nonce_manager or NonceManager()
        self._privacy_filter = privacy_filter or PrivacyFilter()
        self._path_guard = path_guard or PathGuard()
        self._audit_logger = audit_logger
        self._allow_safe_unlisted_app_launch = allow_safe_unlisted_app_launch
        self._custom_tier1_apps: frozenset[str] = frozenset()
        self._external_tools: dict[str, ExternalToolPolicySpec] = {}
        self.register_external_tool_policies(external_tool_specs)

    def register_tool_spec(self, spec: ExternalToolPolicySpec) -> None:
        """Register an external Hub tool policy spec without overriding universal OS tools."""
        if spec.name in TOOL_REGISTRY:
            raise ValueError(f"Cannot override built-in universal OS tool {spec.name!r}")
        self._external_tools[spec.name] = spec

    def register_external_tool_policies(
        self, specs: Sequence[ExternalToolPolicySpec]
    ) -> None:
        """Idempotently register multiple external Hub tool policy specs."""
        for spec in specs:
            self.register_tool_spec(spec)

    def resolve_tool_spec(self, tool_name: str) -> ToolSpec | ExternalToolPolicySpec | None:
        """Resolve a tool spec from TOOL_REGISTRY or registered Hub extensions."""
        return TOOL_REGISTRY.get(tool_name) or self._external_tools.get(tool_name)

    @staticmethod
    def get_built_in_tier1_apps() -> tuple[str, ...]:
        """Return sorted immutable built-in Tier-1 app allowlist stems."""
        return tuple(sorted(ALLOWLISTED_APP_STEMS))

    @staticmethod
    def get_immutable_tier3_blocked_apps() -> tuple[str, ...]:
        """Return sorted immutable Tier-3 dangerous/shell app stems."""
        return tuple(sorted(IMMUTABLE_TIER3_BLOCKED_APP_STEMS))

    def get_custom_tier1_apps(self) -> tuple[str, ...]:
        """Return sorted user-configured custom Tier-1 app stems."""
        return tuple(sorted(self._custom_tier1_apps))

    def set_custom_tier1_apps(self, apps: Sequence[str]) -> tuple[str, ...]:
        """Validate against Tier-3 blocks and atomically replace custom Tier-1 apps."""
        validated = frozenset(validate_custom_tier1_app_name(item) for item in apps)
        self._custom_tier1_apps = validated
        return tuple(sorted(validated))

    @property
    def nonce_manager(self) -> NonceManager:
        """Return the configured NonceManager instance."""
        return self._nonce_manager

    @property
    def privacy_filter(self) -> PrivacyFilter:
        """Return the configured PrivacyFilter instance."""
        return self._privacy_filter

    @property
    def path_guard(self) -> PathGuard:
        """Return the configured PathGuard instance."""
        return self._path_guard

    @property
    def audit_logger(self) -> HashChainedAuditLogger | None:
        """Return the configured HashChainedAuditLogger instance, if any."""
        return self._audit_logger

    def _finalize(
        self,
        request: PolicyEvaluationRequest,
        decision: PolicyDecision,
        args_hash: str,
        start_perf: float,
        *,
        nonce_id: str | None = None,
        outcome: str,
    ) -> PolicyDecision:
        if self._audit_logger is not None:
            latency_ms = max(0.0, (time.perf_counter() - start_perf) * 1000.0)
            self._audit_logger.append(
                AuditRecordInput(
                    session_id=request.session_id,
                    actor=request.actor,
                    platform=request.platform,
                    tool_name=request.tool_name,
                    args_hash=args_hash,
                    security_tier=decision.tier,
                    decision=decision.kind.value,
                    nonce_id=nonce_id,
                    outcome=outcome,
                    latency_ms=round(latency_ms, 3),
                )
            )
        return decision

    def _check_tier_3_blocks(self, request: PolicyEvaluationRequest) -> str | None:
        for text in _iter_strings(request.args):
            for sig_name, pattern in _DESTRUCTIVE_OR_ESCALATION_PATTERNS:
                if pattern.search(text):
                    return f"Blocked Tier-3 destructive/escalation signature ({sig_name})"

        tool_name = request.tool_name
        args = request.args

        if tool_name == "shell.safe_run":
            unexpected_keys = set(args.keys()) - _SHELL_ALLOWED_KEYS
            if unexpected_keys:
                return f"Blocked Tier-3 arbitrary shell parameters: {sorted(unexpected_keys)}"
            raw_cmd = args.get("commandId", args.get("command_id"))
            cmd_str = raw_cmd.value if isinstance(raw_cmd, AllowedShellCommandId) else raw_cmd
            if not isinstance(cmd_str, str) or _SHELL_METACHAR_RE.search(cmd_str):
                return "Blocked Tier-3 shell metacharacters or non-string commandId"
            if cmd_str not in _ALLOWED_SHELL_IDS:
                return f"Blocked Tier-3 non-allowlisted shell commandId: {cmd_str!r}"

        elif tool_name == "app.launch":
            raw_ident = _extract_optional_str(args.get("appIdentifier", args.get("app_identifier")))
            canonical_ident = (
                canonicalize_app_alias(raw_ident) if raw_ident is not None else None
            )
            stem = normalize_exec_stem(canonical_ident) if canonical_ident is not None else ""
            if raw_ident is not None:
                if (
                    "\x00" in raw_ident
                    or ".." in raw_ident
                    or raw_ident.startswith(("\\\\", "//"))
                    or _SHELL_METACHAR_RE.search(raw_ident)
                    or _UNSAFE_LAUNCH_SCHEME_RE.search(raw_ident)
                    or _SSRF_HOST_RE.search(raw_ident)
                    or _SCRIPT_EXT_RE.search(raw_ident.strip())
                ):
                    return "Blocked Tier-3 unsafe appIdentifier path, URI, or shell metacharacters"
                if stem in _BLOCKED_LAUNCH_TARGETS or stem in IMMUTABLE_TIER3_BLOCKED_APP_STEMS:
                    return f"Blocked Tier-3 elevated or credential application: {raw_ident!r}"
            raw_launch_args = args.get("launchArgs", args.get("launch_args"))
            if isinstance(raw_launch_args, list):
                for arg_item in raw_launch_args:
                    if isinstance(arg_item, str):
                        arg_err = validate_launch_arg_safety(arg_item, exec_stem=stem)
                        if arg_err is not None:
                            return arg_err

        elif tool_name == "app.focus":
            raw_action = args.get("action")
            action_str = (
                raw_action.value if isinstance(raw_action, AppFocusAction) else raw_action
            )
            raw_query = _extract_optional_str(args.get("targetQuery", args.get("target_query")))
            if (
                action_str == AppFocusAction.CLOSE.value
                and raw_query is not None
                and _PROTECTED_SECURITY_PROCESSES_RE.search(raw_query)
            ):
                return (
                    f"Blocked Tier-3 termination of protected security/voice service: {raw_query!r}"
                )

        elif tool_name == "system.power":
            raw_power = _extract_optional_str(args.get("action"))
            if raw_power is not None and re.search(
                r"(?i)\b(?:bios|uefi|bcd|firmware|kernel_panic)\b", raw_power
            ):
                return f"Blocked Tier-3 firmware/boot power action: {raw_power!r}"

        elif tool_name == "ui.click":
            if request.foreground_process or request.foreground_window_title:
                priv = self._privacy_filter.check_partial_metadata(
                    request.foreground_process,
                    request.foreground_window_title,
                )
                if not priv.allowed:
                    return f"Blocked Tier-3 ui.click inside sensitive window: {priv.reason}"
            for label_candidate in (
                request.resolved_target_label,
                _extract_optional_str(args.get("labelQuery", args.get("label_query"))),
            ):
                if label_candidate and _TIER_3_UI_CLICK_RE.search(label_candidate):
                    return (
                        "Blocked Tier-3 financial transfer, crypto signing, or UAC click target"
                    )

        elif tool_name == "file.search":
            raw_query = args.get("query")
            raw_scope = args.get("scope", FileScope.DOCUMENTS.value)
            if isinstance(raw_query, str) and raw_query.strip():
                try:
                    self._path_guard.resolve_in_scope(raw_scope, raw_query)
                except PathSecurityError as exc:
                    return f"Blocked Tier-3 unsafe file.search path/query: {exc}"

        elif tool_name == "news.briefing":
            if any(k in args for k in ("url", "feedUrl", "feed_url", "endpoint")):
                return "Blocked Tier-3 arbitrary URL injection in news.briefing"
            for text in _iter_strings(args):
                if _SSRF_HOST_RE.search(text):
                    return "Blocked Tier-3 SSRF host target in news.briefing"

        elif tool_name == "clipboard.manage" and any(
            k in args for k in ("url", "webhook", "endpoint", "destination")
        ):
            return "Blocked Tier-3 clipboard exfiltration target"

        elif tool_name == "browser.control":
            raw_action = _extract_optional_str(args.get("action")) or ""
            raw_url = _extract_optional_str(args.get("url"))
            if raw_url is not None and raw_url.strip():
                if raw_action == "new_private_window":
                    return "Blocked Tier-3 non-blank URL target in new_private_window"
                try:
                    validate_youtube_url(raw_url)
                except ValueError as exc:
                    return f"Blocked Tier-3 unsafe browser URL: {exc}"
            for field_key in ("query", "tabQuery", "tab_query", "browser"):
                val = _extract_optional_str(args.get(field_key))
                if val is None:
                    continue
                if (
                    any(ch in val for ch in ("\x00", "\r", "\n"))
                    or "$(" in val
                    or _UNSAFE_LAUNCH_SCHEME_RE.search(val)
                    or _SSRF_HOST_RE.search(val)
                    or _BROWSER_DANGEROUS_INTERNAL_RE.search(val)
                ):
                    return (
                        f"Blocked Tier-3 unsafe scheme, SSRF host, or flag injection in "
                        f"browser.control.{field_key}"
                    )

        elif tool_name == "input.dictate":
            raw_hint = _extract_optional_str(args.get("targetAppHint", args.get("target_app_hint")))
            block_reason = check_dictation_target_safety(
                self._privacy_filter,
                request.foreground_process,
                request.foreground_window_title,
                target_app_hint=raw_hint,
            )
            if block_reason is not None:
                return block_reason

        elif tool_name == "input.shortcut":
            raw_action = _extract_optional_str(args.get("action"))
            raw_hint = _extract_optional_str(args.get("targetAppHint", args.get("target_app_hint")))
            if raw_action is not None:
                try:
                    shortcut_action = ShortcutAction(raw_action.strip().lower())
                except ValueError:
                    return None
                block_reason = check_shortcut_target_safety(
                    self._privacy_filter,
                    request.foreground_process,
                    request.foreground_window_title,
                    action=shortcut_action,
                    target_app_hint=raw_hint,
                )
                if block_reason is not None:
                    return block_reason

        elif tool_name == "input.scroll":
            raw_hint = _extract_optional_str(args.get("targetAppHint", args.get("target_app_hint")))
            block_reason = check_scroll_target_safety(
                self._privacy_filter,
                request.foreground_process,
                request.foreground_window_title,
                target_app_hint=raw_hint,
            )
            if block_reason is not None:
                return block_reason

        elif tool_name == "screen.find_text":
            raw_hint = _extract_optional_str(args.get("targetAppHint", args.get("target_app_hint")))
            block_reason = check_scroll_target_safety(
                self._privacy_filter,
                request.foreground_process,
                request.foreground_window_title,
                target_app_hint=raw_hint,
            )
            if block_reason is not None:
                return block_reason
            if bool(args.get("click", False)):
                for label_candidate in (
                    request.resolved_target_label,
                    _extract_optional_str(args.get("query")),
                ):
                    if label_candidate and _TIER_3_UI_CLICK_RE.search(label_candidate):
                        return (
                            "Blocked Tier-3 financial transfer, crypto signing, or UAC click "
                            "target"
                        )

        elif tool_name == "ui.search":
            raw_hint = _extract_optional_str(args.get("targetAppHint", args.get("target_app_hint")))
            block_reason = check_dictation_target_safety(
                self._privacy_filter,
                request.foreground_process,
                request.foreground_window_title,
                target_app_hint=raw_hint,
            )
            if block_reason is not None:
                return block_reason

        elif tool_name == "system.control_center":
            allowed_keys = {"target", "action", "confirmationNonce", "confirmation_nonce"}
            unexpected = set(args.keys()) - allowed_keys
            if unexpected:
                return (
                    f"Blocked Tier-3 unexpected system.control_center args: {sorted(unexpected)}"
                )
            for text in _iter_strings(args):
                if _SHELL_METACHAR_RE.search(text) or ".." in text or (
                    "ms-settings:" in text.lower()
                ):
                    return "Blocked Tier-3 unsafe control_center arg or URI injection"

        ext_spec = self._external_tools.get(tool_name)
        if ext_spec is not None and ext_spec.tier3_hook is not None:
            ext_reason = ext_spec.tier3_hook(request)
            if ext_reason is not None:
                return ext_reason

        if (
            tool_name not in TOOL_REGISTRY
            and tool_name not in self._external_tools
            and _DANGEROUS_UNKNOWN_TOOL_RE.search(tool_name)
        ):
            return f"Blocked Tier-3 forbidden execution tool: {tool_name!r}"

        return None

    def _classify_tier_2(
        self,
        request: PolicyEvaluationRequest,
        parsed_input: Any,
    ) -> tuple[bool, str]:
        tool_name = request.tool_name

        if tool_name == "app.launch" and isinstance(parsed_input, AppLaunchInput):
            explicitly_flagged = (
                "target_app_allowlisted" in request.model_fields_set
                and not request.target_app_allowlisted
            )
            canonical_ident = canonicalize_app_alias(parsed_input.app_identifier)
            stem = normalize_exec_stem(canonical_ident)
            effective_allowlist = ALLOWLISTED_APP_STEMS | self._custom_tier1_apps
            is_allowlisted = (
                stem in effective_allowlist
                if request.platform != OsPlatform.ANDROID
                else bool(request.target_app_allowlisted)
            )
            if (
                not is_allowlisted
                and self._allow_safe_unlisted_app_launch
                and request.platform != OsPlatform.ANDROID
                and not parsed_input.launch_args
                and _is_safe_dynamic_app_identifier(canonical_ident, stem)
            ):
                is_allowlisted = True
            if explicitly_flagged or not is_allowlisted:
                return True, f"Launch non-allowlisted app '{parsed_input.app_identifier}'?"
            return False, ""

        if tool_name == "app.focus" and isinstance(parsed_input, AppFocusInput):
            if parsed_input.action == AppFocusAction.CLOSE and (
                request.target_may_have_unsaved_state
                or target_may_have_unsaved_state(parsed_input.target_query)
            ):
                return (
                    True,
                    f"Close '{parsed_input.target_query}' (may have unsaved work)?",
                )
            return False, ""

        if tool_name == "system.power" and isinstance(parsed_input, SystemPowerInput):
            if parsed_input.action in {PowerAction.RESTART, PowerAction.SHUTDOWN}:
                return True, f"Perform system power '{parsed_input.action.value}'?"
            return False, ""

        if tool_name == "ui.click" and isinstance(parsed_input, UiClickInput):
            target_parts = [
                part
                for part in (request.resolved_target_label, parsed_input.label_query)
                if part and part.strip()
            ]
            combined = " ".join(target_parts)
            if combined and _TIER_2_UI_CLICK_RE.search(combined):
                return True, f"Click sensitive UI action '{combined}'?"
            if parsed_input.coordinates is not None and not combined:
                return (
                    True,
                    f"Click screen coordinates {parsed_input.coordinates} without resolved label?",
                )
            return False, ""

        if tool_name == "clipboard.manage" and isinstance(parsed_input, ClipboardManageInput):
            target_device = "phone" if request.platform == OsPlatform.ANDROID else "PC"
            if parsed_input.action == ClipboardAction.WRITE:
                return True, f"Copy text to your {target_device} clipboard?"
            if parsed_input.action == ClipboardAction.CLEAR:
                return True, f"Clear your {target_device} clipboard?"
            return False, ""

        if tool_name == "input.dictate" and isinstance(parsed_input, InputDictateInput):
            has_newline = "\n" in parsed_input.text or "\r" in parsed_input.text
            if parsed_input.press_enter or has_newline:
                preview = parsed_input.text.strip().replace("\r", " ").replace("\n", " ")[:60]
                return True, f"Type dictation and press Enter/Send ('{preview}')?"
            return False, ""

        if tool_name == "input.shortcut" and isinstance(parsed_input, InputShortcutInput):
            if parsed_input.action == ShortcutAction.ENTER:
                suffix = f" ({parsed_input.repeat}x)" if parsed_input.repeat > 1 else ""
                return True, f"Press Enter/Return key in the active window{suffix}?"
            if parsed_input.action == ShortcutAction.DELETE_SELECTION:
                suffix = f" ({parsed_input.repeat}x)" if parsed_input.repeat > 1 else ""
                return True, f"Delete currently selected item or text{suffix}?"
            return False, ""

        if tool_name == "screen.find_text" and isinstance(parsed_input, ScreenFindTextInput):
            if parsed_input.click:
                target_text = (request.resolved_target_label or parsed_input.query or "").strip()
                if target_text and _TIER_2_UI_CLICK_RE.search(target_text):
                    return True, f"Click matched screen text '{target_text[:60]}'?"
            return False, ""

        if (
            tool_name == "system.control_center"
            and isinstance(parsed_input, SystemControlCenterInput)
        ):
            t = parsed_input.target
            act = parsed_input.action
            if act in {ControlCenterAction.STATUS, ControlCenterAction.OPEN_SETTINGS}:
                return False, ""
            if t == ControlCenterTarget.AIRPLANE_MODE and act in {
                ControlCenterAction.ON,
                ControlCenterAction.TOGGLE,
            }:
                return (
                    True,
                    "Turn Airplane Mode ON (disconnects Wi-Fi, Bluetooth, and active stream)?",
                )
            if t == ControlCenterTarget.HOTSPOT and act in {
                ControlCenterAction.ON,
                ControlCenterAction.TOGGLE,
            }:
                return True, "Turn Mobile Hotspot ON?"
            if t in {
                ControlCenterTarget.WIFI,
                ControlCenterTarget.BLUETOOTH,
                ControlCenterTarget.MOBILE_DATA,
                ControlCenterTarget.LOCATION,
            } and act in {ControlCenterAction.OFF, ControlCenterAction.TOGGLE}:
                label = t.value.replace("_", " ").title()
                verb = "turn off" if act == ControlCenterAction.OFF else "toggle"
                return True, f"{verb.capitalize()} {label} (may disrupt connectivity or sensors)?"
            return False, ""

        ext_spec = self._external_tools.get(tool_name)
        if ext_spec is not None:
            if ext_spec.tier2_hook is not None:
                return ext_spec.tier2_hook(request, parsed_input)
            if ext_spec.security_tier == SecurityTier.TIER_2:
                return True, f"Confirm action '{tool_name}'?"
            return False, ""

        return False, ""

    def _resolve_supplied_nonce(self, request: PolicyEvaluationRequest) -> tuple[str | None, bool]:
        arg_nonce = _extract_optional_str(
            request.args.get("confirmationNonce", request.args.get("confirmation_nonce"))
        )
        req_nonce = request.confirmation_nonce
        if arg_nonce is not None and not arg_nonce.strip():
            arg_nonce = None
        if req_nonce is not None and not req_nonce.strip():
            req_nonce = None
        if req_nonce is not None and arg_nonce is not None and req_nonce != arg_nonce:
            return req_nonce, True
        if req_nonce is not None:
            return req_nonce, False
        return arg_nonce, False

    def evaluate(self, request: PolicyEvaluationRequest) -> PolicyDecision:
        """Synchronously evaluate Tier 1/2/3 policy, privacy filter, path guard, and nonces."""
        start_perf = time.perf_counter()
        args_hash = canonical_action_digest(
            request.tool_name, request.args, platform=request.platform
        )

        tier_3_reason = self._check_tier_3_blocks(request)
        if tier_3_reason is not None:
            _LOGGER.warning(
                "policy_tier3_blocked",
                tool_name=request.tool_name,
                session_id=request.session_id,
                reason=tier_3_reason,
            )
            decision = PolicyDecision(
                kind=PolicyDecisionKind.DENY_TIER_3,
                tier=SecurityTier.TIER_3,
                allowed=False,
                reason=tier_3_reason,
                challenge=None,
                error_code=ToolErrorCode.POLICY_TIER_3_BLOCKED.value,
            )
            return self._finalize(
                request, decision, args_hash, start_perf, outcome="TIER_3_BLOCKED"
            )

        spec = self.resolve_tool_spec(request.tool_name)
        if spec is None:
            decision = PolicyDecision(
                kind=PolicyDecisionKind.DENY_VALIDATION,
                tier=SecurityTier.TIER_3,
                allowed=False,
                reason=f"Unknown tool name: {request.tool_name!r}",
                challenge=None,
                error_code=ToolErrorCode.VALIDATION_ERROR.value,
            )
            return self._finalize(
                request, decision, args_hash, start_perf, outcome="UNKNOWN_TOOL_REJECTED"
            )

        is_host_clipboard_read = (
            request.tool_name == "clipboard.manage"
            and request.platform != OsPlatform.ANDROID
            and str(request.args.get("action") or "").strip().lower() == "read"
        )
        if (
            request.tool_name in {"screen.capture_safe", "ui.inspect", "ui.click"}
            or is_host_clipboard_read
        ):
            privacy = self._privacy_filter.check_window(
                request.foreground_process,
                request.foreground_window_title,
            )
            if not privacy.allowed:
                _LOGGER.info(
                    "policy_privacy_redacted",
                    tool_name=request.tool_name,
                    matched_rule=privacy.matched_rule,
                )
                decision = PolicyDecision(
                    kind=PolicyDecisionKind.DENY_PRIVACY,
                    tier=SecurityTier.TIER_3,
                    allowed=False,
                    reason=privacy.reason,
                    challenge=None,
                    error_code=ToolErrorCode.PRIVACY_REDACTED.value,
                )
                return self._finalize(
                    request, decision, args_hash, start_perf, outcome="PRIVACY_REDACTED"
                )

        try:
            parsed_input = spec.input_model.model_validate(request.args)
        except ValidationError as exc:
            decision = PolicyDecision(
                kind=PolicyDecisionKind.DENY_VALIDATION,
                tier=spec.security_tier,
                allowed=False,
                reason=f"Tool input validation error: {exc}",
                challenge=None,
                error_code=ToolErrorCode.VALIDATION_ERROR.value,
            )
            return self._finalize(
                request, decision, args_hash, start_perf, outcome="VALIDATION_FAILED"
            )

        is_tier_2, summary = self._classify_tier_2(request, parsed_input)
        if is_tier_2:
            challenge_reason = (
                f"[Target: {request.platform.value}] {summary}"
                if request.platform == OsPlatform.ANDROID
                else summary
            )
            supplied_nonce, nonce_conflict = self._resolve_supplied_nonce(request)
            if supplied_nonce is None:
                challenge = self._nonce_manager.issue(
                    request.tool_name,
                    request.args,
                    challenge_reason,
                    platform=request.platform,
                )
                decision = PolicyDecision(
                    kind=PolicyDecisionKind.REQUIRE_NONCE,
                    tier=SecurityTier.TIER_2,
                    allowed=False,
                    reason=challenge_reason,
                    challenge=challenge,
                    error_code=ToolErrorCode.POLICY_TIER_2_REQUIRED.value,
                )
                return self._finalize(
                    request,
                    decision,
                    args_hash,
                    start_perf,
                    nonce_id=challenge.nonce,
                    outcome="CHALLENGE_ISSUED",
                )

            if nonce_conflict:
                req_nonce = request.confirmation_nonce
                arg_nonce = _extract_optional_str(
                    request.args.get("confirmationNonce", request.args.get("confirmation_nonce"))
                )
                if req_nonce:
                    self._nonce_manager.consume(
                        req_nonce,
                        request.tool_name,
                        request.args,
                        ConfirmationOrigin.SYSTEM,
                        platform=request.platform,
                    )
                if arg_nonce:
                    self._nonce_manager.consume(
                        arg_nonce,
                        request.tool_name,
                        request.args,
                        ConfirmationOrigin.SYSTEM,
                        platform=request.platform,
                    )

            if nonce_conflict or not self._nonce_manager.consume(
                supplied_nonce,
                request.tool_name,
                request.args,
                request.confirmation_origin,
                platform=request.platform,
            ):
                suspected_injection = (
                    request.confirmation_origin == ConfirmationOrigin.UNTRUSTED_TEXT
                )
                outcome = (
                    "SUSPECTED_PROMPT_INJECTION" if suspected_injection else "NONCE_REJECTED"
                )
                if suspected_injection:
                    _LOGGER.warning(
                        "suspected_tier2_prompt_injection",
                        tool_name=request.tool_name,
                        session_id=request.session_id,
                        origin=request.confirmation_origin.value,
                    )
                decision = PolicyDecision(
                    kind=PolicyDecisionKind.REQUIRE_NONCE,
                    tier=SecurityTier.TIER_2,
                    allowed=False,
                    reason=(
                        "Confirmation nonce rejected: invalid, expired, replayed, "
                        "digest-mismatched, or untrusted origin"
                    ),
                    challenge=None,
                    error_code=ToolErrorCode.NONCE_INVALID_OR_EXPIRED.value,
                )
                return self._finalize(
                    request,
                    decision,
                    args_hash,
                    start_perf,
                    nonce_id=supplied_nonce,
                    outcome=outcome,
                )

            decision = PolicyDecision(
                kind=PolicyDecisionKind.ALLOW,
                tier=SecurityTier.TIER_2,
                allowed=True,
                reason="Tier-2 cryptographic voice confirmation verified",
                challenge=None,
                error_code=None,
            )
            return self._finalize(
                request,
                decision,
                args_hash,
                start_perf,
                nonce_id=supplied_nonce,
                outcome="NONCE_CONSUMED_ALLOWED",
            )

        decision = PolicyDecision(
            kind=PolicyDecisionKind.ALLOW,
            tier=SecurityTier.TIER_1,
            allowed=True,
            reason="Allowed under deterministic Tier-1 policy",
            challenge=None,
            error_code=None,
        )
        return self._finalize(request, decision, args_hash, start_perf, outcome="EXECUTED_ALLOWED")
