"""Contract-parity, manifest, security, and zero-stub tests for Android companion spoke."""

from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any

import defusedxml.ElementTree as DefusedET
import pytest

REPO_ROOT = Path(__file__).resolve().parents[2]
SCHEMAS_PATH = REPO_ROOT / "SCHEMAS.json"
ANDROID_ROOT = REPO_ROOT / "mcp-adapters" / "android"
SPOKE_SRC = ANDROID_ROOT / "app" / "src" / "main" / "kotlin" / "com" / "omnivoice" / "spoke"
SPOKE_TEST = ANDROID_ROOT / "app" / "src" / "test" / "kotlin" / "com" / "omnivoice" / "spoke"
MANIFEST_PATH = ANDROID_ROOT / "app" / "src" / "main" / "AndroidManifest.xml"
ACCESSIBILITY_XML_PATH = (
    ANDROID_ROOT / "app" / "src" / "main" / "res" / "xml" / "omni_accessibility_config.xml"
)
NETWORK_SECURITY_XML_PATH = (
    ANDROID_ROOT / "app" / "src" / "main" / "res" / "xml" / "network_security_config.xml"
)

ANDROID_NS = "{http://schemas.android.com/apk/res/android}"

REQUIRED_FILES: tuple[Path, ...] = (
    ANDROID_ROOT / "settings.gradle.kts",
    ANDROID_ROOT / "build.gradle.kts",
    ANDROID_ROOT / "gradle.properties",
    ANDROID_ROOT / "app" / "build.gradle.kts",
    MANIFEST_PATH,
    ACCESSIBILITY_XML_PATH,
    NETWORK_SECURITY_XML_PATH,
    SPOKE_SRC / "VoiceForegroundService.kt",
    SPOKE_SRC / "OmniAccessibilityService.kt",
    SPOKE_SRC / "OmniNotificationListener.kt",
    SPOKE_SRC / "AudioStreamEngine.kt",
    SPOKE_SRC / "WakeWordBridge.kt",
    SPOKE_SRC / "McpStreamableHttpClient.kt",
    SPOKE_SRC / "HubAudioWebSocketClient.kt",
    SPOKE_SRC / "MainActivity.kt",
    SPOKE_SRC / "ToolRegistry.kt",
    SPOKE_TEST / "ToolParityTest.kt",
    ANDROID_ROOT / "gradlew",
    ANDROID_ROOT / "gradlew.bat",
    ANDROID_ROOT / "gradle" / "wrapper" / "gradle-wrapper.properties",
)


def _load_schemas() -> dict[str, Any]:
    return json.loads(SCHEMAS_PATH.read_text(encoding="utf-8"))  # type: ignore[no-any-return]


def _extract_balanced_call(text: str, marker: str, start_idx: int) -> tuple[str, int]:
    """Extract balanced parenthesized body starting at marker."""
    idx = text.find(marker, start_idx)
    if idx == -1:
        raise ValueError(f"Marker {marker!r} not found")
    open_paren = text.find("(", idx)
    depth = 0
    in_string = False
    escaped = False
    for pos in range(open_paren, len(text)):
        ch = text[pos]
        if in_string:
            if escaped:
                escaped = False
            elif ch == "\\":
                escaped = True
            elif ch == '"':
                in_string = False
            continue
        if ch == '"':
            in_string = True
        elif ch == "(":
            depth += 1
        elif ch == ")":
            depth -= 1
            if depth == 0:
                return text[open_paren + 1 : pos], pos + 1
    raise ValueError(f"Unbalanced parentheses for {marker!r}")


def _extract_string_list(block: str, field_name: str) -> list[str]:
    match = re.search(rf"\b{re.escape(field_name)}\s*=\s*listOf\s*\((.*?)\)", block, re.DOTALL)
    if not match:
        return []
    return re.findall(r'"([^"]+)"', match.group(1))


def _parse_android_tool_specs(tool_registry_src: str) -> dict[str, dict[str, Any]]:
    """Parse declarative ToolSpec entries from ToolRegistry.kt."""
    specs: dict[str, dict[str, Any]] = {}
    registry_marker = "val TOOL_SPECS"
    idx = tool_registry_src.find(registry_marker)
    assert idx != -1, "ToolRegistry.kt must declare `val TOOL_SPECS`"

    cursor = idx
    while True:
        next_spec = tool_registry_src.find("ToolSpec(", cursor)
        if next_spec == -1:
            break
        body, cursor = _extract_balanced_call(tool_registry_src, "ToolSpec(", next_spec)

        name_m = re.search(r'\bname\s*=\s*"([^"]+)"', body)
        tier_m = re.search(r"\bsecurityTier\s*=\s*SecurityTier\.(TIER_[123])", body)
        sched_m = re.search(
            r"\bdefaultScheduling\s*=\s*SchedulingPolicy\.(INTERRUPT|WHEN_IDLE|SILENT)",
            body,
        )
        timeout_m = re.search(r"\btimeoutMs\s*=\s*(\d+)", body)
        idemp_m = re.search(r"\bidempotent\s*=\s*(true|false)", body)
        non_block_m = re.search(r"\bnonBlocking\s*=\s*(true|false)", body)

        assert name_m is not None, f"Missing name in ToolSpec: {body[:120]}"
        assert tier_m is not None, f"Missing securityTier in ToolSpec {name_m.group(1)}"
        assert sched_m is not None, f"Missing defaultScheduling in ToolSpec {name_m.group(1)}"
        assert timeout_m is not None, f"Missing timeoutMs in ToolSpec {name_m.group(1)}"
        assert idemp_m is not None, f"Missing idempotent in ToolSpec {name_m.group(1)}"
        assert non_block_m is not None, f"Missing nonBlocking in ToolSpec {name_m.group(1)}"

        params: dict[str, dict[str, Any]] = {}
        param_cursor = 0
        while True:
            p_idx = body.find("ToolParamSpec(", param_cursor)
            if p_idx == -1:
                break
            p_body, param_cursor = _extract_balanced_call(body, "ToolParamSpec(", p_idx)
            p_name_m = re.search(r'\bname\s*=\s*"([^"]+)"', p_body)
            p_req_m = re.search(r"\brequired\s*=\s*(true|false)", p_body)
            assert p_name_m is not None, f"Missing param name in {name_m.group(1)}"
            assert p_req_m is not None, f"Missing required flag for param {p_name_m.group(1)}"
            enum_vals = _extract_string_list(p_body, "enumValues")
            params[p_name_m.group(1)] = {
                "required": p_req_m.group(1) == "true",
                "enumValues": enum_vals,
            }

        output_required = _extract_string_list(body, "requiredOutputFields")
        output_fields = _extract_string_list(body, "outputFields")

        specs[name_m.group(1)] = {
            "securityTier": tier_m.group(1),
            "defaultScheduling": sched_m.group(1),
            "timeoutMs": int(timeout_m.group(1)),
            "idempotent": idemp_m.group(1) == "true",
            "nonBlocking": non_block_m.group(1) == "true",
            "params": params,
            "requiredOutputFields": output_required,
            "outputFields": output_fields,
        }

    return specs


def test_required_android_project_files_exist() -> None:
    missing = [str(p.relative_to(REPO_ROOT)) for p in REQUIRED_FILES if not p.is_file()]
    assert missing == [], f"Missing required Android spoke files: {missing}"


def test_gradle_targets_android_14_plus_sdk35_and_dependencies() -> None:
    app_gradle = (ANDROID_ROOT / "app" / "build.gradle.kts").read_text(encoding="utf-8")
    root_gradle = (ANDROID_ROOT / "build.gradle.kts").read_text(encoding="utf-8")
    settings_gradle = (ANDROID_ROOT / "settings.gradle.kts").read_text(encoding="utf-8")

    assert 'include(":app")' in settings_gradle
    assert "compileSdk = 35" in app_gradle
    assert "targetSdk = 35" in app_gradle
    assert "minSdk = 29" in app_gradle
    assert 'namespace = "com.omnivoice.spoke"' in app_gradle
    assert "kotlinx-coroutines" in app_gradle
    assert "okhttp" in app_gradle
    assert "kotlinx-serialization-json" in app_gradle
    assert "kotlin.plugin.serialization" in root_gradle or "serialization" in app_gradle


def test_android_manifest_permissions_services_and_security_configs() -> None:
    manifest_root = DefusedET.fromstring(MANIFEST_PATH.read_text(encoding="utf-8"))

    declared_permissions = {
        elem.attrib.get(f"{ANDROID_NS}name")
        for elem in manifest_root.findall("uses-permission")
    }
    required_permissions = {
        "android.permission.FOREGROUND_SERVICE",
        "android.permission.FOREGROUND_SERVICE_MICROPHONE",
        "android.permission.RECORD_AUDIO",
        "android.permission.INTERNET",
        "android.permission.POST_NOTIFICATIONS",
        "android.permission.WAKE_LOCK",
    }
    assert required_permissions.issubset(declared_permissions)

    has_query_all = "android.permission.QUERY_ALL_PACKAGES" in declared_permissions
    queries_elem = manifest_root.find("queries")
    has_launcher_queries = False
    if queries_elem is not None:
        for intent_elem in queries_elem.findall("intent"):
            actions = {
                a.attrib.get(f"{ANDROID_NS}name") for a in intent_elem.findall("action")
            }
            cats = {
                c.attrib.get(f"{ANDROID_NS}name") for c in intent_elem.findall("category")
            }
            if (
                "android.intent.action.MAIN" in actions
                and "android.intent.category.LAUNCHER" in cats
            ):
                has_launcher_queries = True
                break
    assert has_query_all or has_launcher_queries, (
        "AndroidManifest.xml must declare either <queries> MAIN/LAUNCHER intent visibility "
        "or QUERY_ALL_PACKAGES for app discovery"
    )

    application = manifest_root.find("application")
    assert application is not None
    assert (
        application.attrib.get(f"{ANDROID_NS}networkSecurityConfig")
        == "@xml/network_security_config"
    )
    assert application.attrib.get(f"{ANDROID_NS}usesCleartextTraffic") == "false"

    services = {
        svc.attrib.get(f"{ANDROID_NS}name"): svc
        for svc in application.findall("service")
    }

    fg_service = services.get(".VoiceForegroundService")
    if fg_service is None:
        fg_service = services.get("com.omnivoice.spoke.VoiceForegroundService")
    assert fg_service is not None, (
        "VoiceForegroundService must be registered in AndroidManifest.xml"
    )
    assert fg_service.attrib.get(f"{ANDROID_NS}foregroundServiceType") == "microphone"

    a11y_service = services.get(".OmniAccessibilityService")
    if a11y_service is None:
        a11y_service = services.get("com.omnivoice.spoke.OmniAccessibilityService")
    assert a11y_service is not None, "OmniAccessibilityService must be registered"
    assert (
        a11y_service.attrib.get(f"{ANDROID_NS}permission")
        == "android.permission.BIND_ACCESSIBILITY_SERVICE"
    )
    a11y_meta = a11y_service.find("meta-data")
    assert a11y_meta is not None
    assert a11y_meta.attrib.get(f"{ANDROID_NS}resource") == "@xml/omni_accessibility_config"

    notif_service = services.get(".OmniNotificationListener")
    if notif_service is None:
        notif_service = services.get("com.omnivoice.spoke.OmniNotificationListener")
    assert notif_service is not None, "OmniNotificationListener must be registered"
    assert (
        notif_service.attrib.get(f"{ANDROID_NS}permission")
        == "android.permission.BIND_NOTIFICATION_LISTENER_SERVICE"
    )

    net_cfg = DefusedET.fromstring(NETWORK_SECURITY_XML_PATH.read_text(encoding="utf-8"))
    base_cfg = net_cfg.find("base-config")
    assert base_cfg is not None
    assert base_cfg.attrib.get("cleartextTrafficPermitted") == "false"
    assert 'cleartextTrafficPermitted="true"' not in NETWORK_SECURITY_XML_PATH.read_text(
        encoding="utf-8"
    )

    a11y_cfg = DefusedET.fromstring(ACCESSIBILITY_XML_PATH.read_text(encoding="utf-8"))
    assert a11y_cfg.attrib.get(f"{ANDROID_NS}canRetrieveWindowContent") == "true"


def test_tool_registry_100_percent_parity_with_schemas_json() -> None:
    canonical = _load_schemas()
    canonical_tools: dict[str, dict[str, Any]] = {t["name"]: t for t in canonical["tools"]}
    registry_src = (SPOKE_SRC / "ToolRegistry.kt").read_text(encoding="utf-8")
    android_specs = _parse_android_tool_specs(registry_src)

    assert set(android_specs.keys()) == set(canonical_tools.keys())
    assert len(android_specs) == 21

    for tool_name, c_tool in canonical_tools.items():
        a_tool = android_specs[tool_name]
        assert a_tool["securityTier"] == c_tool["securityTier"], tool_name
        assert a_tool["defaultScheduling"] == c_tool["defaultScheduling"], tool_name
        assert a_tool["timeoutMs"] == c_tool["timeoutMs"], tool_name
        assert a_tool["idempotent"] == c_tool["idempotent"], tool_name
        assert a_tool["nonBlocking"] == c_tool["nonBlocking"], tool_name

        c_input = c_tool["inputSchema"]
        c_props: dict[str, Any] = c_input["properties"]
        c_required = set(c_input.get("required", []))
        a_params: dict[str, dict[str, Any]] = a_tool["params"]

        assert set(a_params.keys()) == set(c_props.keys()), f"{tool_name} param names mismatch"
        a_required = {p_name for p_name, p_meta in a_params.items() if p_meta["required"]}
        assert a_required == c_required, f"{tool_name} required params mismatch"

        for param_name, prop_schema in c_props.items():
            if "enum" in prop_schema:
                expected_enum = [v for v in prop_schema["enum"] if v is not None]
                assert a_params[param_name]["enumValues"] == expected_enum, (
                    f"{tool_name}.{param_name} enum mismatch"
                )

        c_output = c_tool["outputSchema"]
        assert set(a_tool["requiredOutputFields"]) == set(c_output.get("required", [])), (
            f"{tool_name} output required mismatch"
        )
        assert set(a_tool["outputFields"]) == set(c_output["properties"].keys()), (
            f"{tool_name} output fields mismatch"
        )

    expected_error_codes = set(canonical["$defs"]["ToolError"]["properties"]["code"]["enum"])
    for err_code in expected_error_codes:
        assert err_code in registry_src, f"Missing canonical ToolErrorCode: {err_code}"

    assert '"android"' in registry_src or "OsPlatform.ANDROID" in registry_src


def test_streamable_http_client_headers_session_handling_and_zero_legacy_sse() -> None:
    client_src = (SPOKE_SRC / "McpStreamableHttpClient.kt").read_text(encoding="utf-8")

    assert "/mcp" in client_src
    assert "Authorization" in client_src
    assert "Bearer " in client_src
    assert "Content-Type" in client_src
    assert "application/json" in client_src
    assert "Accept" in client_src
    assert "application/json, text/event-stream" in client_src
    assert "MCP-Protocol-Version" in client_src
    assert "2025-03-26" in client_src
    assert "Mcp-Session-Id" in client_src
    assert "404" in client_src
    assert "TLS_1_3" in client_src

    for kt_file in list(SPOKE_SRC.glob("*.kt")) + list(SPOKE_TEST.glob("*.kt")):
        content = kt_file.read_text(encoding="utf-8")
        assert '"/sse"' not in content
        assert "'/sse'" not in content
        assert "http://" not in content


def test_audio_wire_spec_foreground_service_and_security_hygiene() -> None:
    audio_src = (SPOKE_SRC / "AudioStreamEngine.kt").read_text(encoding="utf-8")
    wake_src = (SPOKE_SRC / "WakeWordBridge.kt").read_text(encoding="utf-8")
    fg_src = (SPOKE_SRC / "VoiceForegroundService.kt").read_text(encoding="utf-8")
    a11y_src = (SPOKE_SRC / "OmniAccessibilityService.kt").read_text(encoding="utf-8")
    notif_src = (SPOKE_SRC / "OmniNotificationListener.kt").read_text(encoding="utf-8")

    assert "16000" in audio_src
    assert "640" in audio_src
    assert "20" in audio_src
    assert "24000" in audio_src
    assert "AudioRecord" in audio_src
    assert "AudioTrack" in audio_src
    assert "release()" in audio_src

    assert "go to sleep" in wake_src.lower()
    assert "standby" in wake_src.lower()
    assert "stop listening" in wake_src.lower()

    assert "ServiceCompat.startForeground" in fg_src
    assert "FOREGROUND_SERVICE_TYPE_MICROPHONE" in fg_src
    assert "SupervisorJob" in fg_src
    assert "Dispatchers.IO" in fg_src
    assert "onDestroy" in fg_src

    assert "[REDACTED_PASSWORD]" in a11y_src
    assert "isPassword" in a11y_src
    assert "GLOBAL_ACTION_LOCK_SCREEN" in a11y_src

    assert "<untrusted_os_data" in notif_src
    assert "[TAG_STRIPPED]" in notif_src


def test_zero_stubs_and_zero_banned_models_across_android_spoke() -> None:
    canonical = _load_schemas()
    banned_models = canonical["geminiLiveIntegration"]["bannedModels"]
    stub_pattern = re.compile(r"\b(TODO|FIXME|XXX|HACK|NotImplementedError)\b|TODO\(")

    excluded_dirs = {"build", ".gradle", ".idea"}
    all_files = [
        p
        for p in ANDROID_ROOT.rglob("*")
        if p.is_file()
        and p.suffix in {".kt", ".kts", ".xml", ".properties"}
        and not any(part in excluded_dirs for part in p.relative_to(ANDROID_ROOT).parts)
    ]
    assert len(all_files) >= 15

    for file_path in all_files:
        content = file_path.read_text(encoding="utf-8")
        assert not stub_pattern.search(content), f"Stub marker found in {file_path}"
        for banned in banned_models:
            assert banned not in content, f"Banned model {banned} found in {file_path}"


@pytest.mark.parametrize("tool_name", [t["name"] for t in _load_schemas()["tools"]])
def test_tool_dispatch_mentions_every_universal_tool(tool_name: str) -> None:
    registry_src = (SPOKE_SRC / "ToolRegistry.kt").read_text(encoding="utf-8")
    assert f'"{tool_name}"' in registry_src


def test_ui_click_resolves_and_enforces_tier3_tier2_before_click_execution() -> None:
    a11y_src = (SPOKE_SRC / "OmniAccessibilityService.kt").read_text(encoding="utf-8")
    registry_src = (SPOKE_SRC / "ToolRegistry.kt").read_text(encoding="utf-8")
    kotlin_test_src = (SPOKE_TEST / "ToolParityTest.kt").read_text(encoding="utf-8")

    assert "fun isTier3ClickLabel" in a11y_src
    assert "fun resolveClickTarget" in a11y_src
    assert "fun executeResolvedClick" in a11y_src

    assert "fun resolveUiClick" in registry_src
    assert "fun performUiClick" in registry_src

    dispatch_idx = registry_src.find("fun dispatch(")
    assert dispatch_idx != -1
    dispatch_body = registry_src[dispatch_idx:]
    resolve_pos = dispatch_body.find("resolveUiClick(")
    tier3_pos = dispatch_body.find("isTier3ClickLabel(")
    tier2_pos = dispatch_body.find("isTier2ClickLabel(")
    perform_pos = dispatch_body.find("performUiClick(")

    assert -1 not in {resolve_pos, tier3_pos, tier2_pos, perform_pos}, (
        "ToolRegistry.dispatch must resolve ui.click target, enforce Tier-3/Tier-2 gates, "
        "and only then call performUiClick"
    )
    assert resolve_pos < perform_pos
    assert tier3_pos < perform_pos
    assert tier2_pos < perform_pos

    assert "clickInvocations" in kotlin_test_src
    assert "POLICY_TIER_3_BLOCKED" in kotlin_test_src
    assert "Confirm UPI Transfer" in kotlin_test_src or "upi" in kotlin_test_src.lower()


def test_pcm_ring_buffer_avoids_lazy_set_and_uses_atomic_cas() -> None:
    audio_src = (SPOKE_SRC / "AudioStreamEngine.kt").read_text(encoding="utf-8")
    kotlin_test_src = (SPOKE_TEST / "ToolParityTest.kt").read_text(encoding="utf-8")

    assert ".lazySet(" not in audio_src
    assert "compareAndSet(" in audio_src
    assert "flushEpoch" in audio_src
    assert (
        "availableToRead() <= 4096" in kotlin_test_src
        or "readPosNeverRegresses" in kotlin_test_src
    )


def test_main_activity_launcher_and_encrypted_config_present() -> None:
    manifest_root = DefusedET.fromstring(MANIFEST_PATH.read_text(encoding="utf-8"))
    application = manifest_root.find("application")
    assert application is not None

    activities = application.findall("activity")
    launcher_found = False
    for act in activities:
        name = act.attrib.get(f"{ANDROID_NS}name")
        if name in {".MainActivity", "com.omnivoice.spoke.MainActivity"}:
            for intent_filter in act.findall("intent-filter"):
                actions = {
                    a.attrib.get(f"{ANDROID_NS}name")
                    for a in intent_filter.findall("action")
                }
                cats = {
                    c.attrib.get(f"{ANDROID_NS}name")
                    for c in intent_filter.findall("category")
                }
                if (
                    "android.intent.action.MAIN" in actions
                    and "android.intent.category.LAUNCHER" in cats
                ):
                    launcher_found = True
    assert launcher_found is True, "MainActivity with MAIN/LAUNCHER intent-filter required"

    main_src = (SPOKE_SRC / "MainActivity.kt").read_text(encoding="utf-8")
    assert "EncryptedSharedPreferences" in main_src
    assert "VoiceForegroundService" in main_src
    assert "ACTION_ACCESSIBILITY_SETTINGS" in main_src
    assert "ACTION_NOTIFICATION_LISTENER_SETTINGS" in main_src
    assert "RECORD_AUDIO" in main_src
    assert "BATTERY" in main_src


def test_android_ws_audio_client_and_gradle_wrapper_present() -> None:
    ws_src = (SPOKE_SRC / "HubAudioWebSocketClient.kt").read_text(encoding="utf-8")
    fg_src = (SPOKE_SRC / "VoiceForegroundService.kt").read_text(encoding="utf-8")

    assert "/ws/audio" in ws_src
    assert "wss://" in ws_src
    assert "Authorization" in ws_src or "HEADER_AUTHORIZATION" in ws_src
    assert "barge_in" in ws_src
    assert "enqueuePlayback" in ws_src or "onDownlinkPcm" in ws_src
    assert "HubAudioWebSocketClient" in fg_src
    assert "sendUplinkPcm" in fg_src or "sendFrame" in fg_src

    wrapper_props = (
        ANDROID_ROOT / "gradle" / "wrapper" / "gradle-wrapper.properties"
    ).read_text(encoding="utf-8")
    assert "distributionUrl=" in wrapper_props
    assert "gradle-" in wrapper_props
    assert (ANDROID_ROOT / "gradlew").is_file()
    assert (ANDROID_ROOT / "gradlew.bat").is_file()


def test_android_10_second_pairing_json_ca_pinning_and_health_ping_wired() -> None:
    main_src = (SPOKE_SRC / "MainActivity.kt").read_text(encoding="utf-8")
    mcp_src = (SPOKE_SRC / "McpStreamableHttpClient.kt").read_text(encoding="utf-8")
    fg_src = (SPOKE_SRC / "VoiceForegroundService.kt").read_text(encoding="utf-8")

    assert "parseAndValidatePairingPayload" in main_src
    assert "fetchAndVerifyDevCaPem" in main_src
    assert "pingHealth" in main_src
    assert "com.google.zxing.client.android.SCAN" not in main_src
    assert "QrScannerActivity" in main_src
    assert "LanHubDiscoveryManager" in main_src
    assert "/pairing/ca.crt" in main_src and "/pairing/ca.crt" in mcp_src
    assert "X509TrustManager" in mcp_src
    assert "certSha256Hex" in mcp_src
    assert "EXTRA_PAIRED_CA_PEM" in fg_src
    assert "EXTRA_CA_SHA256" in fg_src


def test_android_builtin_qr_scanner_and_lan_discovery_contracts() -> None:
    qr_src = (SPOKE_SRC / "QrScannerActivity.kt").read_text(encoding="utf-8")
    disc_src = (SPOKE_SRC / "LanHubDiscoveryManager.kt").read_text(encoding="utf-8")
    manifest_src = (ANDROID_ROOT / "app" / "src" / "main" / "AndroidManifest.xml").read_text(
        encoding="utf-8"
    )
    gradle_src = (ANDROID_ROOT / "app" / "build.gradle.kts").read_text(encoding="utf-8")
    main_src = (SPOKE_SRC / "MainActivity.kt").read_text(encoding="utf-8")
    fg_src = (SPOKE_SRC / "VoiceForegroundService.kt").read_text(encoding="utf-8")

    # Built-in offline CameraX + ML Kit QR scanner
    assert "android.permission.CAMERA" in manifest_src
    assert "android.permission.ACCESS_WIFI_STATE" in manifest_src
    assert "android.permission.CHANGE_WIFI_MULTICAST_STATE" in manifest_src
    assert ".QrScannerActivity" in manifest_src
    assert "androidx.camera:camera-core" in gradle_src
    assert "androidx.camera:camera-camera2" in gradle_src
    assert "androidx.camera:camera-lifecycle" in gradle_src
    assert "androidx.camera:camera-view" in gradle_src
    assert "com.google.mlkit:barcode-scanning" in gradle_src

    assert "PreviewView" in qr_src
    assert "ImageAnalysis" in qr_src
    assert "BarcodeScanning.getClient" in qr_src
    assert "FORMAT_QR_CODE" in qr_src
    assert "Manifest.permission.CAMERA" in qr_src

    # Native Android NsdManager + pinned /health subnet discovery (never transmits Bearer token)
    assert "NsdManager" in disc_src
    assert "_omnivoice._tcp." in disc_src
    assert "registerServiceInfoCallback" in disc_src
    assert "resolveService" in disc_src
    assert "discoverMatchingHub" in disc_src
    assert "pingHealth" in disc_src
    assert "Authorization" not in disc_src

    assert "LanHubDiscoveryManager" in main_src
    assert "LanHubDiscoveryManager" in fg_src
    assert "discoverMatchingHub" in fg_src


def test_android_in_app_ota_updater_and_signing_contracts() -> None:
    updater_src = (SPOKE_SRC / "AppUpdateManager.kt").read_text(encoding="utf-8")
    main_src = (SPOKE_SRC / "MainActivity.kt").read_text(encoding="utf-8")
    gradle_src = (ANDROID_ROOT / "app" / "build.gradle.kts").read_text(encoding="utf-8")
    file_paths_xml = (
        ANDROID_ROOT / "app" / "src" / "main" / "res" / "xml" / "file_paths.xml"
    ).read_text(encoding="utf-8")
    manifest_root = DefusedET.fromstring(MANIFEST_PATH.read_text(encoding="utf-8"))
    release_yml = (REPO_ROOT / ".github" / "workflows" / "release.yml").read_text(encoding="utf-8")

    declared_permissions = {
        elem.attrib.get(f"{ANDROID_NS}name")
        for elem in manifest_root.findall("uses-permission")
    }
    assert "android.permission.REQUEST_INSTALL_PACKAGES" in declared_permissions

    application = manifest_root.find("application")
    assert application is not None
    providers = application.findall("provider")
    fp = next(
        (
            p
            for p in providers
            if p.attrib.get(f"{ANDROID_NS}name") == "androidx.core.content.FileProvider"
        ),
        None,
    )
    assert fp is not None, "AndroidManifest.xml must declare androidx.core.content.FileProvider"
    assert fp.attrib.get(f"{ANDROID_NS}authorities") == "${applicationId}.fileprovider"
    assert fp.attrib.get(f"{ANDROID_NS}exported") == "false"
    assert fp.attrib.get(f"{ANDROID_NS}grantUriPermissions") == "true"

    paths_root = DefusedET.fromstring(file_paths_xml)
    cache_paths = paths_root.findall("cache-path")
    assert any(cp.attrib.get("path") == "updates/" for cp in cache_paths)

    assert "buildConfig = true" in gradle_src
    assert "OMNI_VERSION_NAME" in gradle_src
    assert "OMNI_VERSION_CODE" in gradle_src
    assert "signingConfigs" in gradle_src

    # Updater must enforce HTTPS GitHub host allowlist, verified redirects, SHA-256 & cert pinning
    assert "followRedirects(false)" in updater_src
    assert "api.github.com" in updater_src
    assert "objects.githubusercontent.com" in updater_src
    assert "SHA-256" in updater_src
    assert "GET_SIGNING_CERTIFICATES" in updater_src
    assert "FileProvider.getUriForFile" in updater_src
    assert "ACTION_MANAGE_UNKNOWN_APP_SOURCES" in main_src or (
        "ACTION_MANAGE_UNKNOWN_APP_SOURCES" in updater_src
    )
    assert "AppUpdateManager" in main_src
    assert "OMNI_VERSION_NAME" in release_yml
    assert "assembleRelease" in release_yml


def test_android_tls_pinning_streamable_http_sse_and_envelope_parity() -> None:
    mcp_src = (SPOKE_SRC / "McpStreamableHttpClient.kt").read_text(encoding="utf-8")

    # F-01: tools/call response must emit canonical MCP content + structuredContent + isError
    assert '"toolResult"' not in mcp_src
    assert '"structuredContent"' in mcp_src
    assert '"isError"' in mcp_src

    # F-02: GET /mcp server-initiated SSE request stream must exist
    assert "fun startServerRequestStream(" in mcp_src
    assert "text/event-stream" in mcp_src

    # F-03: Custom CA pinning must not mix in systemTm fallback; SHA-256 without PEM fails closed
    assert "combinedTm" not in mcp_src
    assert "expectedSha256Fingerprint" in mcp_src
    assert "CA certificate PEM required" in mcp_src or "require(trimmedPem.isNotEmpty())" in mcp_src

    # F-04: Bootstrap dev CA fetch must verify cert signature chain and reject multi-cert smuggling
    assert "certs.singleOrNull()" in mcp_src or "certificates.size == 1" in mcp_src
    assert ".verify(" in mcp_src


def test_android_audio_fg_service_and_ws_resilience() -> None:
    fg_src = (SPOKE_SRC / "VoiceForegroundService.kt").read_text(encoding="utf-8")
    audio_src = (SPOKE_SRC / "AudioStreamEngine.kt").read_text(encoding="utf-8")
    ws_src = (SPOKE_SRC / "HubAudioWebSocketClient.kt").read_text(encoding="utf-8")
    wake_src = (SPOKE_SRC / "WakeWordBridge.kt").read_text(encoding="utf-8")

    # F-05: Uplink gate must not unconditionally stream idle mic just because WS is connected
    assert (
        "wakeWordBridge.isListeningActive() || audioWsClient?.isConnected() == true"
        not in fg_src
    )
    assert "shouldStreamUplinkFrame(" in fg_src

    # F-14, F-15, F-16, F-17: Lifecycle, CoroutineExceptionHandler, SecurityException, off-main TLS
    assert "CoroutineExceptionHandler" in fg_src
    assert "serverRequestStreamJob" in fg_src
    assert "SecurityException" in fg_src
    assert "RECORD_AUDIO" in fg_src

    # F-06: Playback lock + DEAD_OBJECT recovery + join before release
    assert "playbackLock" in audio_src
    assert "ERROR_DEAD_OBJECT" in audio_src

    # F-07: WebSocket serialized connect + backoff reconnect + ping keepalive + control callback
    assert "connecting.compareAndSet(" in ws_src
    assert "sendPing(" in ws_src or "pingInterval" in ws_src
    assert "onControlMessage" in ws_src

    # F-18: WakeWord idle timeout / sleep transition
    assert "IDLE_TIMEOUT" in wake_src or "inactivityTimeoutMs" in wake_src


def test_android_registry_a11y_notifications_security_and_manifest_hardening() -> None:
    reg_src = (SPOKE_SRC / "ToolRegistry.kt").read_text(encoding="utf-8")
    a11y_src = (SPOKE_SRC / "OmniAccessibilityService.kt").read_text(encoding="utf-8")
    notif_src = (SPOKE_SRC / "OmniNotificationListener.kt").read_text(encoding="utf-8")
    main_src = (SPOKE_SRC / "MainActivity.kt").read_text(encoding="utf-8")
    manifest_src = MANIFEST_PATH.read_text(encoding="utf-8")
    wrapper_props = (
        ANDROID_ROOT / "gradle" / "wrapper" / "gradle-wrapper.properties"
    ).read_text(encoding="utf-8")
    kotlin_test_src = (SPOKE_TEST / "ToolParityTest.kt").read_text(encoding="utf-8")

    # Monotonic nonce TTL, atomic capture cooldown + timeout handling, SSRF + XXE protection
    assert "System.nanoTime()" in reg_src
    assert "compareAndSet(" in reg_src
    assert "ToolErrorCode.TIMEOUT" in reg_src
    assert "followRedirects(false)" in reg_src
    assert "followSslRedirects(false)" in reg_src
    assert "XmlPullParser" in reg_src
    assert "FEATURE_PROCESS_DOCDECL" in reg_src or "disallow-doctype-decl" in reg_src
    for sensitive in ("id_rsa", "id_ed25519", "ntds.dit", ".pem", ".p12"):
        assert sensitive in reg_src
    assert "minLength" in reg_src and "maxLength" in reg_src

    # Accessibility sanitization, node bound >= 1000, consistent node_ id fallback
    assert "stripControlAndAnsi" in a11y_src
    assert "250" not in a11y_src
    assert "node_" in a11y_src

    # Stable notification ID keyed by sbn.key without postTime churn
    assert "sbn.key" in notif_src

    # MainActivity password mask, EncryptedPrefs recovery, WindowInsets, no token in Intent extras
    assert "TYPE_TEXT_VARIATION_PASSWORD" in main_src
    assert "WindowInsetsCompat" in main_src
    assert "putExtra(VoiceForegroundService.EXTRA_BEARER_TOKEN" not in main_src
    assert "ACTION_MANAGE_WRITE_SETTINGS" in main_src
    assert "POST_NOTIFICATIONS" in main_src

    # Manifest WRITE_SETTINGS & verified Gradle wrapper SHA-256
    assert "android.permission.WRITE_SETTINGS" in manifest_src
    assert (
        "distributionSha256Sum=d725d707bfabd4dfdc958c624003b3c80accc03f7037b5122c4b1d0ef15cecab"
        in wrapper_props
    )

    # Kotlin unit test coverage expanded for structuredContent & schema validation
    assert "structuredContent" in kotlin_test_src
    assert "isError" in kotlin_test_src


def test_android_launcher_icon_and_aec_voice_communication_routing() -> None:
    import struct

    audio_src = (SPOKE_SRC / "AudioStreamEngine.kt").read_text(encoding="utf-8")
    fg_src = (SPOKE_SRC / "VoiceForegroundService.kt").read_text(encoding="utf-8")
    assert "AudioAttributes.USAGE_VOICE_COMMUNICATION" in audio_src
    assert "AudioAttributes.USAGE_ASSISTANT" not in audio_src
    assert "R.drawable.ic_stat_omni_voice" in fg_src

    manifest_root = DefusedET.fromstring(MANIFEST_PATH.read_text(encoding="utf-8"))
    application = manifest_root.find("application")
    assert application is not None
    assert application.attrib.get(f"{ANDROID_NS}icon") == "@mipmap/ic_launcher"
    assert application.attrib.get(f"{ANDROID_NS}roundIcon") == "@mipmap/ic_launcher_round"

    res_dir = ANDROID_ROOT / "app" / "src" / "main" / "res"
    xml_resources = (
        res_dir / "mipmap-anydpi-v26" / "ic_launcher.xml",
        res_dir / "mipmap-anydpi-v26" / "ic_launcher_round.xml",
        res_dir / "drawable" / "ic_launcher_background.xml",
        res_dir / "drawable" / "ic_launcher_foreground.xml",
        res_dir / "drawable" / "ic_launcher_monochrome.xml",
        res_dir / "drawable" / "ic_stat_omni_voice.xml",
    )
    for xml_path in xml_resources:
        assert xml_path.is_file(), f"Missing Android vector/adaptive XML: {xml_path}"
        DefusedET.fromstring(xml_path.read_text(encoding="utf-8"))

    expected_sizes = {
        "mipmap-mdpi": 48,
        "mipmap-hdpi": 72,
        "mipmap-xhdpi": 96,
        "mipmap-xxhdpi": 144,
        "mipmap-xxxhdpi": 192,
    }
    for density, expected_px in expected_sizes.items():
        for name in ("ic_launcher.png", "ic_launcher_round.png"):
            png_path = res_dir / density / name
            assert png_path.is_file(), f"Missing launcher mipmap: {png_path}"
            raw = png_path.read_bytes()
            assert raw[:8] == b"\x89PNG\r\n\x1a\n"
            width, height = struct.unpack(">II", raw[16:24])
            assert (width, height) == (expected_px, expected_px)



