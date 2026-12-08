"""TDD & Red-Team regression suite for Operator Console self-service settings and hot-reload."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest
from core_hub.app import create_app
from core_hub.config import HubSettings
from core_hub.console import OPERATOR_CONSOLE_HTML, render_operator_console_html
from core_hub.memory_store import (
    AsyncSQLiteMemoryStore,
    CustomPrivacyRuleRecord,
    CustomRssFeedRecord,
)
from core_hub.orchestrator import OmniOrchestrator
from fastapi.testclient import TestClient
from security_policy.engine import (
    IMMUTABLE_TIER3_BLOCKED_APP_STEMS,
    PolicyEngine,
    validate_custom_tier1_app_name,
)
from security_policy.privacy_filter import (
    PrivacyFilter,
    PrivacyRuleKind,
    validate_custom_privacy_rule,
)
from shared_contracts.mcp_types import ToolErrorCode
from shared_contracts.security_types import (
    OsPlatform,
    PolicyDecisionKind,
    PolicyEvaluationRequest,
)
from workers.news_briefing import (
    DEFAULT_FEEDS,
    NewsBriefingWorker,
    SpokeSecuritySync,
    SsrfBlockedError,
    build_open_meteo_weather_url,
    validate_custom_rss_feed_url,
)


def _eval_launch(engine: PolicyEngine, app_ident: str) -> Any:
    return engine.evaluate(
        PolicyEvaluationRequest(
            toolName="app.launch",
            args={"appIdentifier": app_ident},
            platform=OsPlatform.WINDOWS,
            sessionId="sess_settings_test",
            actor="gemini-3.8-live",
            foregroundProcess="explorer.exe",
            foregroundWindowTitle="Desktop",
        )
    )


async def test_sqlite_operator_settings_persist_and_reload_on_orchestrator_start(
    tmp_path: Path,
) -> None:
    """Saved settings in SQLite WAL persist across close and auto-load on Orchestrator start."""
    db_path = tmp_path / "omni.db"
    audit_path = tmp_path / "actions.jsonl"

    store = AsyncSQLiteMemoryStore(db_path)
    await store.initialize()
    await store.update_weather_settings(
        city="Delhi, India",
        latitude=28.6139,
        longitude=77.2090,
        units="fahrenheit",
    )
    await store.set_custom_rss_feeds(
        [
            CustomRssFeedRecord(
                id="hn_top",
                name="Hacker News",
                url="https://news.ycombinator.com/rss",
                category="tech",
                enabled=True,
            )
        ]
    )
    await store.set_custom_tier1_apps(["figma_desktop"])
    await store.set_custom_privacy_rules(
        [CustomPrivacyRuleRecord(id="rule_1", pattern="SecretNotes", kind="process")]
    )
    snap_before = await store.get_operator_settings()
    assert snap_before.weather is not None
    assert snap_before.weather.city == "Delhi, India"
    assert snap_before.weather.units == "fahrenheit"
    assert len(snap_before.rss_feeds) == 1
    assert snap_before.custom_tier1_apps == ["figma_desktop"]
    assert len(snap_before.custom_privacy_rules) == 1
    await store.close()

    # Boot fresh orchestrator with strict allowlist mode against the same DB
    settings = HubSettings(
        sqlite_db_path=db_path,
        audit_log_path=audit_path,
        local_only_mode=True,
        allow_safe_unlisted_app_launch=False,
    )
    orch = OmniOrchestrator(settings=settings)
    await orch.start(connect_live=False, probe_keys_on_start=False)
    try:
        assert _eval_launch(orch.policy_engine, "figma_desktop").kind == PolicyDecisionKind.ALLOW
        priv = orch.policy_engine.privacy_filter.check_window("SecretNotes.exe", "Drafts")
        assert priv.allowed is False
        # Immutable built-in rules remain untouched
        assert (
            orch.policy_engine.privacy_filter.check_window("Bitwarden.exe", "Vault").allowed
            is False
        )
    finally:
        await orch.close()


async def test_news_briefing_hot_reload_and_sqlite_cross_process_sync(tmp_path: Path) -> None:
    """Hot-reload updates weather/RSS URLs immediately and invalidates stale briefing cache."""
    db_path = tmp_path / "hub.db"
    cache_db = tmp_path / "cache.db"
    fetched_urls: list[str] = []

    async def _fake_fetcher(url: str) -> str:
        fetched_urls.append(url)
        if "open-meteo" in url:
            temp_val = 89.6 if "temperature_unit=fahrenheit" in url else 32.0
            return json.dumps(
                {
                    "current_weather": {
                        "temperature": temp_val,
                        "windspeed": 10.5,
                        "weathercode": 0,
                    }
                }
            )
        return (
            '<?xml version="1.0" encoding="UTF-8"?>'
            "<rss version='2.0'><channel><item>"
            f"<title>Headline from {url}</title>"
            "</item></channel></rss>"
        )

    worker = NewsBriefingWorker(
        db_path=cache_db,
        ttl_seconds=600,
        http_fetcher=_fake_fetcher,
    )
    await worker.initialize()
    try:
        out1 = await worker.get_briefing(max_items=5)
        assert out1.cache_hit is False
        assert "32.0 C" in (out1.weather_summary or "")
        assert any(feed.url in fetched_urls for feed in DEFAULT_FEEDS)

        # Second call hits cache before settings change
        fetched_urls.clear()
        out2 = await worker.get_briefing(max_items=5)
        assert out2.cache_hit is True
        assert fetched_urls == []

        # Live hot-reload changes weather + custom feeds and forces cache miss
        worker.apply_runtime_settings(
            city="Delhi, India",
            latitude=28.6139,
            longitude=77.2090,
            units="fahrenheit",
            rss_feeds=[("custom-tech", "tech", "https://example.com/custom.xml")],
        )
        out3 = await worker.get_briefing(max_items=5)
        assert out3.cache_hit is False
        assert "Delhi, India" in (out3.weather_summary or "")
        assert "89.6 F" in (out3.weather_summary or "")
        assert "https://example.com/custom.xml" in fetched_urls
        assert not any(feed.url in fetched_urls for feed in DEFAULT_FEEDS)
        assert any("latitude=28.6139" in u and "longitude=77.209" in u for u in fetched_urls)

        # Simulate spoke subprocess reading operator_settings from Hub SQLite WAL
        store = AsyncSQLiteMemoryStore(db_path)
        await store.initialize()
        await store.update_weather_settings(
            city="Tokyo, Japan",
            latitude=35.6762,
            longitude=139.6503,
            units="celsius",
        )
        await store.set_custom_rss_feeds(
            [
                CustomRssFeedRecord(
                    id="tokyo_feed",
                    name="Tokyo News",
                    url="https://example.com/tokyo.xml",
                    category="world",
                    enabled=True,
                )
            ]
        )
        await store.close()

        spoke_worker = NewsBriefingWorker(
            db_path=tmp_path / "spoke_cache.db",
            settings_db_path=db_path,
            ttl_seconds=600,
            http_fetcher=_fake_fetcher,
        )
        fetched_urls.clear()
        await spoke_worker.initialize()
        try:
            out_spoke = await spoke_worker.get_briefing(max_items=5)
            assert "Tokyo, Japan" in (out_spoke.weather_summary or "")
            assert "https://example.com/tokyo.xml" in fetched_urls
        finally:
            await spoke_worker.close()
    finally:
        await worker.close()


def test_security_tier3_shells_cannot_be_allowlisted_and_stay_blocked() -> None:
    """Tier-3 dangerous binaries/shells are never allowed in custom allowlist and stay blocked."""
    engine = PolicyEngine(allow_safe_unlisted_app_launch=False)
    for bad_ident in (
        "powershell.exe",
        "powershell",
        "cmd.exe",
        "cmd",
        "pwsh",
        "regedit",
        "regedit.exe",
        "bcdedit",
        "wscript",
        "cscript",
        "mshta",
        "rundll32",
        "diskpart",
        "format",
        "netsh",
        "taskmgr",
        "mmc",
        "wsl",
        "bash",
        "sh",
        "sudo",
        "su",
        "runas",
        "vaultcmd",
        "; whoami",
        "notepad && calc",
        r"..\..\Windows\System32\calc.exe",
        "file:///C:/Windows/notepad.exe",
    ):
        with pytest.raises(ValueError):
            validate_custom_tier1_app_name(bad_ident)
        with pytest.raises(ValueError):
            engine.set_custom_tier1_apps([bad_ident])

    # Every immutable Tier-3 stem MUST still evaluate as DENY_TIER_3 on PolicyEngine
    for blocked_cmd in ("powershell.exe", "cmd.exe", "regedit", "pwsh", "; whoami", "sudo"):
        dec = _eval_launch(engine, blocked_cmd)
        assert dec.kind == PolicyDecisionKind.DENY_TIER_3, f"Expected DENY_TIER_3 for {blocked_cmd}"
        assert dec.error_code == ToolErrorCode.POLICY_TIER_3_BLOCKED.value

    # Safe unlisted app moves REQUIRE_NONCE -> ALLOW when allowlisted, then reverts when cleared
    assert _eval_launch(engine, "krita").kind == PolicyDecisionKind.REQUIRE_NONCE
    engine.set_custom_tier1_apps(["krita"])
    assert _eval_launch(engine, "krita").kind == PolicyDecisionKind.ALLOW
    engine.set_custom_tier1_apps([])
    assert _eval_launch(engine, "krita").kind == PolicyDecisionKind.REQUIRE_NONCE
    assert "powershell" in IMMUTABLE_TIER3_BLOCKED_APP_STEMS


def test_security_ssrf_and_https_only_rss_and_additive_privacy_validation() -> None:
    """Custom RSS rejects non-HTTPS and SSRF URLs; custom privacy stays strictly additive."""
    for bad_url in (
        "http://example.com/rss.xml",
        "file:///etc/passwd",
        "http://127.0.0.1:8765/health",
        "https://127.0.0.1/rss.xml",
        "https://169.254.169.254/latest/meta-data/",
        "https://10.0.0.1/feed.xml",
        "https://192.168.1.10/feed.xml",
        "https://100.64.0.1/cgnat.xml",
        "https://localhost/feed.xml",
        "https://user:pass@example.com/feed.xml",
        "javascript:alert(1)",
        "data:text/xml,<rss/>",
        "ftp://example.com/feed.xml",
    ):
        with pytest.raises(SsrfBlockedError):
            validate_custom_rss_feed_url(bad_url)

    assert validate_custom_rss_feed_url("https://feeds.bbci.co.uk/news/world/rss.xml").startswith(
        "https://"
    )

    # Privacy overly broad pattern rejection
    bad_privacy_cases: tuple[tuple[str, PrivacyRuleKind], ...] = (
        ("*", "title"),
        (".*", "title"),
        ("", "process"),
        ("a", "title"),
        ("ab", "domain"),
    )
    for bad_pat, kind in bad_privacy_cases:
        with pytest.raises(ValueError):
            validate_custom_privacy_rule(bad_pat, kind)

    pf = PrivacyFilter()
    pf.set_custom_privacy_rules(
        [
            ("SecretNotes", "process"),
            ("Internal Payroll", "title"),
            ("bankofbaroda.in", "domain"),
        ]
    )
    assert pf.check_window("SecretNotes.exe", "Main").allowed is False
    assert pf.check_window("notepad.exe", "Q3 Internal Payroll Sheet").allowed is False
    assert pf.check_window("brave.exe", "bankofbaroda.in - Brave").allowed is False
    # Clearing custom rules NEVER weakens built-in defaults
    pf.set_custom_privacy_rules([])
    assert pf.check_window("Bitwarden.exe", "Vault").allowed is False
    assert pf.check_window("chrome.exe", "Chase Online Banking").allowed is False
    assert pf.check_window("msedge.exe", "InPrivate - Microsoft Edge").allowed is False
    assert pf.check_window("SecretNotes.exe", "Main").allowed is True


def test_api_settings_crud_security_and_geocode_resilience(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """FastAPI /api/settings/* endpoints enforce strict validation, SSRF, Tier-3 & CSRF guards."""
    cfg = HubSettings(
        sqlite_db_path=tmp_path / "api_hub.db",
        audit_log_path=tmp_path / "actions.jsonl",
        local_only_mode=True,
        auto_register_host_spoke=False,
        auto_connect_live=False,
        enable_desktop_audio=False,
        enable_background_triage=False,
        enable_hotkeys=False,
        allow_safe_unlisted_app_launch=False,
    )
    app = create_app(cfg, probe_keys_on_start=False)

    with TestClient(app) as client:
        # 1. GET initial settings + locked defaults
        r0 = client.get("/api/settings")
        assert r0.status_code == 200
        body0 = r0.json()
        assert body0["weather"]["city"]
        assert isinstance(body0["rss"]["defaultFeeds"], list)
        assert "immutableTier3Blocked" in body0["lockedDefaults"]
        assert "lockedPrivacyDefaults" in body0["lockedDefaults"]
        assert "powershell" in body0["lockedDefaults"]["immutableTier3Blocked"]

        # 2. Cross-origin CSRF rejection
        r_csrf = client.put(
            "/api/settings/weather",
            json={"city": "Evil", "latitude": 1.0, "longitude": 1.0, "units": "celsius"},
            headers={"Origin": "https://evil.example"},
        )
        assert r_csrf.status_code == 403

        # 3. PUT valid weather + invalid lat rejection
        r_bad_lat = client.put(
            "/api/settings/weather",
            json={"city": "Mars", "latitude": 120.0, "longitude": 0.0, "units": "celsius"},
        )
        assert r_bad_lat.status_code == 422

        r_w = client.put(
            "/api/settings/weather",
            json={
                "city": "Delhi, India",
                "latitude": 28.6139,
                "longitude": 77.2090,
                "units": "celsius",
            },
        )
        assert r_w.status_code == 200
        assert r_w.json()["weather"]["city"] == "Delhi, India"

        # 4. Geocode graceful offline fallback when external lookup raises TimeoutError
        async def _fail_fetch(_url: str) -> str:
            raise TimeoutError("simulated offline")

        monkeypatch.setattr("core_hub.app._geocode_fetch_json", _fail_fetch)
        r_geo_off = client.get("/api/settings/weather/geocode?q=Delhi")
        assert r_geo_off.status_code == 200
        assert r_geo_off.json()["results"] == []
        assert r_geo_off.json()["offlineFallback"] is True

        # 4b. Query normalization ('San Francisco (Default)', 'London, UK') & Nominatim fallback
        seen_urls: list[str] = []

        async def _smart_geo_fetch(url: str) -> str:
            seen_urls.append(url)
            if "geocoding-api.open-meteo.com" in url:
                if "San%20Francisco" in url:
                    return (
                        '{"results":[{"name":"San Francisco","admin1":"California",'
                        '"country":"United States","latitude":37.7749,"longitude":-122.4194}]}'
                    )
                if "name=London&" in url:
                    return (
                        '{"results":['
                        '{"name":"London","admin1":"Ontario","country":"Canada",'
                        '"country_code":"CA","latitude":42.9834,"longitude":-81.233},'
                        '{"name":"London","admin1":"England","country":"United Kingdom",'
                        '"country_code":"GB","latitude":51.5085,"longitude":-0.1257}]}'
                    )
                return '{"generationtime_ms":0.1}'
            if "nominatim.openstreetmap.org/search" in url:
                return (
                    '[{"name":"Bhiwadi","lat":"28.2096","lon":"76.8492",'
                    '"address":{"city":"Bhiwadi","state":"Rajasthan","country":"India"}}]'
                )
            if "nominatim.openstreetmap.org/reverse" in url:
                return (
                    '{"name":"New Delhi","address":{"city":"New Delhi",'
                    '"state":"Delhi","country":"India"}}'
                )
            if "ipwho.is" in url:
                return (
                    '{"ip":"203.0.113.99","success":true,"city":"Jaipur",'
                    '"region":"Rajasthan","country":"India",'
                    '"latitude":26.9124,"longitude":75.7873}'
                )
            raise TimeoutError("unexpected url")

        monkeypatch.setattr("core_hub.app._geocode_fetch_json", _smart_geo_fetch)
        r_def = client.get("/api/settings/weather/geocode?q=San%20Francisco%20(Default)")
        assert r_def.status_code == 200
        assert r_def.json()["results"][0]["name"] == "San Francisco"

        r_uk = client.get("/api/settings/weather/geocode?q=London%2C%20UK")
        assert r_uk.status_code == 200
        assert r_uk.json()["results"][0]["country"] == "United Kingdom"

        r_nom = client.get("/api/settings/weather/geocode?q=Bhiwadi")
        assert r_nom.status_code == 200
        assert r_nom.json()["results"][0]["name"] == "Bhiwadi"

        r_rev = client.get("/api/settings/weather/reverse?lat=28.6139&lon=77.209")
        assert r_rev.status_code == 200
        assert r_rev.json()["city"] == "New Delhi"
        assert client.get("/api/settings/weather/reverse?lat=999&lon=0").status_code == 422

        r_det = client.get("/api/settings/weather/detect")
        assert r_det.status_code == 200
        det_body = r_det.json()
        assert det_body["detected"] is True
        assert det_body["city"] == "Jaipur"
        assert "ip" not in det_body
        assert client.get(
            "/api/settings/weather/detect",
            headers={"Sec-Fetch-Site": "cross-site"},
        ).status_code == 403

        # 5. RSS HTTPS add + SSRF reject + delete
        r_bad_rss = client.post(
            "/api/settings/rss",
            json={"name": "Local", "url": "http://127.0.0.1:8765/health", "category": "tech"},
        )
        assert r_bad_rss.status_code in {400, 422}

        r_rss = client.post(
            "/api/settings/rss",
            json={
                "name": "Tech Feed",
                "url": "https://feeds.arstechnica.com/arstechnica/index",
                "category": "tech",
            },
        )
        assert r_rss.status_code == 200
        feed_id = r_rss.json()["rss"]["customFeeds"][0]["id"]
        assert client.delete(f"/api/settings/rss/{feed_id}").status_code == 200

        # 6. Tier-1 Allowlist add + Tier-3 reject + delete
        for bad_app in ("powershell.exe", "cmd.exe", "regedit", "pwsh", "; whoami"):
            r_bad_app = client.post("/api/settings/allowlist", json={"appName": bad_app})
            assert r_bad_app.status_code in {400, 422}, f"Expected reject for {bad_app}"

        r_app_ok = client.post("/api/settings/allowlist", json={"appName": "Krita"})
        assert r_app_ok.status_code == 200
        assert "krita" in r_app_ok.json()["allowlist"]["customApps"]
        assert client.delete("/api/settings/allowlist/krita").status_code == 200

        # 7. Privacy additive rules add + overly broad reject + delete
        r_bad_priv = client.post(
            "/api/settings/privacy", json={"pattern": "*", "kind": "title"}
        )
        assert r_bad_priv.status_code == 422

        r_priv_ok = client.post(
            "/api/settings/privacy", json={"pattern": "SecretNotes", "kind": "process"}
        )
        assert r_priv_ok.status_code == 200
        rule_id = r_priv_ok.json()["privacy"]["customRules"][0]["id"]
        assert client.delete(f"/api/settings/privacy/{rule_id}").status_code == 200

        # 8. Reset weather section cleanly
        r_rst = client.post("/api/settings/reset", json={"section": "weather"})
        assert r_rst.status_code == 200


def test_console_ui_has_settings_panel_and_zero_innerhtml() -> None:
    """Operator Console includes Settings & Policies UI with zero innerHTML (CSP safe)."""
    rendered = render_operator_console_html("2.5.0")
    assert "innerHTML" not in OPERATOR_CONSOLE_HTML
    assert "settings-panel" in rendered
    assert "tab-weather" in rendered
    assert "tab-rss" in rendered
    assert "tab-allowlist" in rendered
    assert "tab-privacy" in rendered
    assert "/api/settings/weather" in rendered
    url = build_open_meteo_weather_url(28.6139, 77.2090, "fahrenheit")
    assert "temperature_unit=fahrenheit" in url


def test_console_ui_ux_writing_standards() -> None:
    """Operator Console copy avoids jargon, device-specific 'Click', and vague buttons."""
    rendered = render_operator_console_html("2.5.0")
    lower = rendered.lower()
    # No device-specific pointer instructions in UI copy or JS feedback
    assert "click pair android" not in lower
    assert "click save weather" not in lower
    assert "then click refresh" not in lower
    # No leaked internal CLI flags or backend-jargon status strings in UI copy
    assert "-bindhost" not in lower
    assert "-enabletls" not in lower
    assert "sqlite hot-reload" not in lower
    assert "portaudio unconfigured" not in lower
    assert "wasapi loop live" not in lower
    assert "0 bidi models" not in lower
    assert "updated feed state cleanly" not in lower
    assert "saved default audio devices cleanly" not in lower
    # Active imperative buttons and plain-language headings preserved
    assert "Live Voice Console" in rendered
    assert "Changes Apply Live" in rendered
    assert "Approve Action" in rendered
    assert "Cancel Action" in rendered
    assert "Pair Android Phone" in rendered
    assert "Delete Item" in rendered
    assert "Delete Feed" in rendered
    assert "Delete Rule" in rendered
    assert "Delete Key" in rendered
    assert "Select City" in rendered
    assert "Wake Standby" in rendered
    assert "Offline Mode" in rendered
    assert "Cloud Ready" in rendered


async def test_spoke_security_sync_reloads_allowlist_and_privacy_from_sqlite(
    tmp_path: Path,
) -> None:
    """SpokeSecuritySync mirrors SQLite Tier-1 allowlist and privacy rules across processes."""
    db_path = tmp_path / "spoke_sync.db"
    store = AsyncSQLiteMemoryStore(db_path)
    await store.initialize()
    await store.set_custom_tier1_apps(["krita"])
    await store.set_custom_privacy_rules(
        [CustomPrivacyRuleRecord(id="p1", pattern="SecretNotes", kind="process")]
    )
    await store.close()

    pf = PrivacyFilter()
    captured_apps: list[list[str]] = []
    syncer = SpokeSecuritySync(db_path)
    await syncer.sync(privacy_filter=pf, on_custom_apps=captured_apps.append)

    assert captured_apps == [["krita"]]
    assert pf.check_window("SecretNotes.exe", "Drafts").allowed is False
    assert pf.check_window("Bitwarden.exe", "Vault").allowed is False
