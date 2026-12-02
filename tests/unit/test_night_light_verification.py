"""TDD unit & MCP integration tests for M2 Night Light read-after-write & UIA fixes."""

from __future__ import annotations

import gc
import importlib
import types
from pathlib import Path
from typing import Any

import pytest
from omni_mcp_windows import control_center
from omni_mcp_windows.control_center import (
    QuickSettingsOutcome,
    WindowsControlCenterController,
    _default_night_light_reader,
    _default_quick_settings_sync,
    _read_uia_toggle_state,
)
from omni_mcp_windows.server import WindowsMcpServer
from omni_mcp_windows.uia_control import WindowsToolError
from shared_contracts import (
    ControlCenterAction,
    ControlCenterTarget,
    ControlToggleState,
    SystemControlCenterInput,
    ToolErrorCode,
)

REPO_ROOT = Path(__file__).resolve().parents[2]


class _FakeClock:
    def __init__(self, initial: float = 100.0) -> None:
        self.now = initial

    def monotonic(self) -> float:
        return self.now

    def sleep(self, seconds: float) -> None:
        self.now += seconds


class _FakeTogglePattern:
    def __init__(
        self,
        initial_state: int = 0,
        *,
        next_state_on_toggle: int | None = None,
        require_no_args: bool = False,
    ) -> None:
        self.ToggleState = initial_state
        self._next_state = next_state_on_toggle
        self._require_no_args = require_no_args
        self.toggle_calls = 0

    def Toggle(self, **kwargs: Any) -> bool:
        if self._require_no_args and kwargs:
            raise TypeError("Toggle() takes no keyword arguments")
        self.toggle_calls += 1
        if self._next_state is not None:
            self.ToggleState = self._next_state
        else:
            self.ToggleState = 1 if self.ToggleState == 0 else 0
        return True


class _FakeInvokePattern:
    def __init__(self) -> None:
        self.invoke_calls = 0

    def Invoke(self, **kwargs: Any) -> bool:
        self.invoke_calls += 1
        return True


class _FakeRect:
    def __init__(self, left: int, top: int, right: int, bottom: int) -> None:
        self.left = left
        self.top = top
        self.right = right
        self.bottom = bottom

    def width(self) -> int:
        return max(0, self.right - self.left)

    def height(self) -> int:
        return max(0, self.bottom - self.top)


class _FakeControl:
    def __init__(
        self,
        name: str = "",
        *,
        control_type: str = "ButtonControl",
        children: list[_FakeControl] | None = None,
        toggle_pattern: _FakeTogglePattern | None = None,
        pattern_via_get_pattern_only: _FakeTogglePattern | None = None,
        invoke_pattern: _FakeInvokePattern | None = None,
        is_enabled: bool = True,
        is_focusable: bool = True,
        bounds: _FakeRect | tuple[int, int, int, int] | None = None,
    ) -> None:
        self.Name = name
        self.ControlTypeName = control_type
        self._children = list(children or [])
        self._toggle_pattern = toggle_pattern
        self._pattern_via_get_pattern_only = pattern_via_get_pattern_only
        self._invoke_pattern = invoke_pattern
        self.IsEnabled = is_enabled
        self.IsKeyboardFocusable = is_focusable
        self.BoundingRectangle = bounds if bounds is not None else _FakeRect(0, 0, 0, 0)
        self.click_calls: list[dict[str, Any]] = []
        self.get_children_hook: Any = None
        self.click_hook: Any = None

    def GetChildren(self) -> list[_FakeControl]:
        if callable(self.get_children_hook):
            return list(self.get_children_hook())
        return list(self._children)

    def GetTogglePattern(self) -> _FakeTogglePattern | None:
        return self._toggle_pattern

    def GetPattern(self, pattern_id: Any) -> Any:
        if pattern_id == 10015:
            return self._toggle_pattern or self._pattern_via_get_pattern_only
        if pattern_id == 10000:
            return self._invoke_pattern
        return None

    def GetInvokePattern(self) -> _FakeInvokePattern | None:
        return self._invoke_pattern

    def Click(self, **kwargs: Any) -> None:
        if callable(self.click_hook):
            self.click_hook(**kwargs)
        self.click_calls.append(kwargs)


def _make_fake_uia(root: _FakeControl) -> tuple[Any, dict[str, Any]]:
    log_state: dict[str, Any] = {
        "file_path": "@AutomationLog.txt",
        "set_log_file_calls": [],
    }

    class _FakeLogger:
        FilePath: str = "@AutomationLog.txt"

        @classmethod
        def SetLogFile(cls, path: str) -> None:
            log_state["set_log_file_calls"].append(path)
            cls.FilePath = path
            log_state["file_path"] = path

        @classmethod
        def Write(cls, msg: str) -> None:
            if cls.FilePath:
                Path(cls.FilePath).write_text(msg, encoding="utf-8")

    mod: Any = types.ModuleType("uiautomation")
    mod.Logger = _FakeLogger
    mod.PatternId = types.SimpleNamespace(
        TogglePattern=10015,
        InvokePattern=10000,
    )
    mod.GetRootControl = lambda: root
    return mod, log_state


class _NoopContextManager:
    def __enter__(self) -> None:
        return None

    def __exit__(self, *_args: Any) -> None:
        return None


# ---------------------------------------------------------------------------
# Group A: @AutomationLog.txt suppression & repository hygiene
# ---------------------------------------------------------------------------


def test_quick_settings_suppresses_automation_log_file(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr(control_center.sys, "platform", "win32")

    pat = _FakeTogglePattern(initial_state=1, next_state_on_toggle=0)
    tile = _FakeControl(
        "Night light",
        toggle_pattern=pat,
        bounds=_FakeRect(0, 0, 0, 0),
    )
    panel = _FakeControl("Quick settings", children=[tile])
    root = _FakeControl("Desktop", children=[panel])
    fake_uia, log_state = _make_fake_uia(root)

    def _logging_click(**_kwargs: Any) -> None:
        fake_uia.Logger.Write("Can not move cursor")

    tile.click_hook = _logging_click

    real_import = importlib.import_module

    def _fake_import(name: str, package: str | None = None) -> Any:
        if name == "uiautomation":
            return fake_uia
        return real_import(name, package)

    monkeypatch.setattr(control_center.importlib, "import_module", _fake_import)
    monkeypatch.setattr(control_center, "com_thread_scope", _NoopContextManager)
    monkeypatch.setattr(control_center, "send_shortcut_steps_win32", lambda _steps: None)
    clk = _FakeClock()
    monkeypatch.setattr(control_center.time, "monotonic", clk.monotonic)
    monkeypatch.setattr(control_center.time, "sleep", clk.sleep)

    res = _default_quick_settings_sync(ControlCenterTarget.NIGHT_LIGHT, ControlCenterAction.OFF)
    assert res.ok is True
    assert res.state == ControlToggleState.OFF
    assert "" in log_state["set_log_file_calls"]
    assert log_state["file_path"] == ""
    assert not (tmp_path / "@AutomationLog.txt").exists()
    assert not (REPO_ROOT / "@AutomationLog.txt").exists()


# ---------------------------------------------------------------------------
# Group B: CloudStore _default_night_light_reader Registry Parsing
# ---------------------------------------------------------------------------


def _patch_winreg(
    monkeypatch: pytest.MonkeyPatch, raw_value: Any, *, exc: BaseException | None = None
) -> None:
    monkeypatch.setattr(control_center.sys, "platform", "win32")

    class _FakeKey:
        def __enter__(self) -> _FakeKey:
            return self

        def __exit__(self, *_args: Any) -> None:
            return None

    fake_winreg: Any = types.ModuleType("winreg")
    fake_winreg.HKEY_CURRENT_USER = object()
    fake_winreg.KEY_READ = 0x20019

    def _open_key(*_args: Any) -> _FakeKey:
        if exc is not None:
            raise exc
        return _FakeKey()

    fake_winreg.OpenKey = _open_key
    fake_winreg.QueryValueEx = lambda _k, _v: (raw_value, 3)

    real_import = importlib.import_module

    def _fake_import(name: str, package: str | None = None) -> Any:
        if name == "winreg":
            return fake_winreg
        return real_import(name, package)

    monkeypatch.setattr(control_center.importlib, "import_module", _fake_import)


def test_night_light_reader_19_byte_on_and_off(monkeypatch: pytest.MonkeyPatch) -> None:
    on_19 = bytearray(19)
    on_19[18] = 0x15
    _patch_winreg(monkeypatch, bytes(on_19))
    assert _default_night_light_reader() == ControlToggleState.ON

    off_19 = bytearray(19)
    off_19[18] = 0x13
    _patch_winreg(monkeypatch, bytes(off_19))
    assert _default_night_light_reader() == ControlToggleState.OFF


def test_night_light_reader_gt_25_bytes_on_and_off(monkeypatch: pytest.MonkeyPatch) -> None:
    on_43 = bytearray(43)
    on_43[18] = 0x15
    on_43[19:23] = b"\x43\x42\x01\x00"
    on_43[23:25] = b"\x10\x00"
    _patch_winreg(monkeypatch, bytes(on_43))
    assert _default_night_light_reader() == ControlToggleState.ON

    off_41 = bytes.fromhex(
        "434201000a0201002a06daa9bcd8062a2b0e1343420100d00a02c614c4a9c8a4b9b8e0ee0100000000"
    )
    assert len(off_41) == 41
    _patch_winreg(monkeypatch, off_41)
    assert _default_night_light_reader() == ControlToggleState.OFF


def test_night_light_reader_win11_marker_at_bytes_23_25(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    shifted_on = bytearray(42)
    shifted_on[18] = 0x14
    shifted_on[19:23] = b"\x43\x42\x01\x00"
    shifted_on[23:25] = b"\x10\x00"
    _patch_winreg(monkeypatch, bytes(shifted_on))
    assert _default_night_light_reader() == ControlToggleState.ON

    shifted_off = bytearray(42)
    shifted_off[18] = 0x14
    shifted_off[19:23] = b"\x43\x42\x01\x00"
    shifted_off[23:25] = b"\xd0\x0a"
    _patch_winreg(monkeypatch, bytes(shifted_off))
    assert _default_night_light_reader() == ControlToggleState.OFF


def test_night_light_reader_short_invalid_or_missing_registry(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    short_18 = bytearray(18)
    short_18[17] = 0x15
    _patch_winreg(monkeypatch, bytes(short_18))
    assert _default_night_light_reader() == ControlToggleState.UNKNOWN

    _patch_winreg(monkeypatch, "not-bytes")
    assert _default_night_light_reader() == ControlToggleState.UNKNOWN

    _patch_winreg(monkeypatch, None, exc=FileNotFoundError("missing key"))
    assert _default_night_light_reader() == ControlToggleState.UNKNOWN


# ---------------------------------------------------------------------------
# Group C: _default_quick_settings_sync UIA polling, descendant resolution & COM
# ---------------------------------------------------------------------------


def _setup_qs_env(
    monkeypatch: pytest.MonkeyPatch,
    root: _FakeControl,
    *,
    shortcuts: list[Any] | None = None,
) -> tuple[_FakeClock, list[Any]]:
    monkeypatch.setattr(control_center.sys, "platform", "win32")
    fake_uia, _ = _make_fake_uia(root)
    real_import = importlib.import_module

    def _fake_import(name: str, package: str | None = None) -> Any:
        if name == "uiautomation":
            return fake_uia
        return real_import(name, package)

    recorded_shortcuts: list[Any] = shortcuts if shortcuts is not None else []
    monkeypatch.setattr(control_center.importlib, "import_module", _fake_import)
    monkeypatch.setattr(control_center, "com_thread_scope", _NoopContextManager)
    monkeypatch.setattr(
        control_center, "send_shortcut_steps_win32", lambda steps: recorded_shortcuts.append(steps)
    )
    clk = _FakeClock()
    monkeypatch.setattr(control_center.time, "monotonic", clk.monotonic)
    monkeypatch.setattr(control_center.time, "sleep", clk.sleep)
    return clk, recorded_shortcuts


def test_quick_settings_polls_until_panel_and_toggle_enabled_focusable(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    pat = _FakeTogglePattern(initial_state=0, next_state_on_toggle=1, require_no_args=True)
    tile = _FakeControl(
        "Night light",
        toggle_pattern=pat,
        is_enabled=False,
        is_focusable=False,
    )
    panel = _FakeControl("Quick settings", children=[tile])
    root = _FakeControl("Desktop", children=[])
    clk, shortcuts = _setup_qs_env(monkeypatch, root)

    def _progressive_root_children() -> list[_FakeControl]:
        elapsed = clk.now - 100.0
        if elapsed >= 0.18:
            return [panel]
        return []

    def _progressive_panel_children() -> list[_FakeControl]:
        elapsed = clk.now - 100.0
        if elapsed >= 0.30:
            tile.IsEnabled = True
            tile.IsKeyboardFocusable = True
        return [tile]

    root.get_children_hook = _progressive_root_children
    panel.get_children_hook = _progressive_panel_children

    res = _default_quick_settings_sync(ControlCenterTarget.NIGHT_LIGHT, ControlCenterAction.ON)
    assert res.ok is True
    assert res.state == ControlToggleState.ON
    assert res.changed is True
    assert pat.toggle_calls == 1
    assert len(shortcuts) == 2  # Win+A + Escape

    # Timeout case when panel never opens -> Escape must NOT be pressed
    never_root = _FakeControl("Desktop", children=[])
    _, never_shortcuts = _setup_qs_env(monkeypatch, never_root)
    timeout_res = _default_quick_settings_sync(
        ControlCenterTarget.NIGHT_LIGHT, ControlCenterAction.ON
    )
    assert timeout_res.ok is False
    assert timeout_res.changed is False
    assert len(never_shortcuts) == 1  # Only Win+A, no stray Escape when panel is None


def test_quick_settings_skips_win_a_when_panel_already_open(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    pat = _FakeTogglePattern(initial_state=0, next_state_on_toggle=1)
    tile = _FakeControl("Night light", toggle_pattern=pat)
    panel = _FakeControl("Quick settings", children=[tile])
    root = _FakeControl("Desktop", children=[panel])
    _, shortcuts = _setup_qs_env(monkeypatch, root)

    res = _default_quick_settings_sync(ControlCenterTarget.NIGHT_LIGHT, ControlCenterAction.ON)
    assert res.ok is True
    assert res.state == ControlToggleState.ON
    # Only Escape sent to close panel; Win+A was NOT sent because panel was already open
    assert len(shortcuts) == 1


def test_quick_settings_resolves_descendant_toggle_inside_listitem_and_prefers_toggle_pattern(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    pat = _FakeTogglePattern(initial_state=0, next_state_on_toggle=1)
    inner_btn = _FakeControl(
        "Night light toggle",
        control_type="ButtonControl",
        pattern_via_get_pattern_only=pat,
        is_enabled=True,
        is_focusable=True,
        bounds=_FakeRect(50, 50, 120, 90),
    )
    outer_item = _FakeControl(
        "Night light",
        control_type="ListItemControl",
        children=[inner_btn],
        toggle_pattern=None,
        is_enabled=True,
        is_focusable=True,
        bounds=_FakeRect(0, 0, 0, 0),
    )
    # Put 140 dummy siblings before Night light to confirm BFS reaches past old 120-node limit
    filler = [_FakeControl(f"Tile {i}", control_type="ListItemControl") for i in range(140)]
    panel = _FakeControl("Quick settings", children=[*filler, outer_item])
    root = _FakeControl("Desktop", children=[panel])
    _setup_qs_env(monkeypatch, root)

    res = _default_quick_settings_sync(ControlCenterTarget.NIGHT_LIGHT, ControlCenterAction.ON)
    assert res.ok is True
    assert res.state == ControlToggleState.ON
    assert res.changed is True
    assert outer_item.click_calls == []
    assert inner_btn.click_calls == []
    assert pat.toggle_calls == 1


def test_quick_settings_click_fallback_only_when_toggle_pattern_absent_and_nonzero_bounds(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    # Non-zero bounds without TogglePattern -> Click called once, then fails honestly because
    # toggle state remains UNKNOWN (never coerced to desired).
    clickable_tile = _FakeControl(
        "Night light",
        toggle_pattern=None,
        bounds=_FakeRect(100, 200, 180, 260),
    )
    panel = _FakeControl("Quick settings", children=[clickable_tile])
    root = _FakeControl("Desktop", children=[panel])
    _setup_qs_env(monkeypatch, root)

    res_clickable = _default_quick_settings_sync(
        ControlCenterTarget.NIGHT_LIGHT, ControlCenterAction.ON
    )
    assert clickable_tile.click_calls == [{"simulateMove": False}]
    assert res_clickable.ok is False
    assert res_clickable.state == ControlToggleState.UNKNOWN

    # Zero bounds without TogglePattern -> Click is NEVER called; invokes InvokePattern if present
    inv_pat = _FakeInvokePattern()
    zero_with_invoke = _FakeControl(
        "Night light",
        toggle_pattern=None,
        invoke_pattern=inv_pat,
        bounds=_FakeRect(0, 0, 0, 0),
    )
    root_inv = _FakeControl(
        "Desktop", children=[_FakeControl("Quick settings", children=[zero_with_invoke])]
    )
    _setup_qs_env(monkeypatch, root_inv)

    res_inv = _default_quick_settings_sync(
        ControlCenterTarget.NIGHT_LIGHT, ControlCenterAction.ON
    )
    assert zero_with_invoke.click_calls == []
    assert inv_pat.invoke_calls == 1
    assert res_inv.ok is False

    # Zero bounds without TogglePattern or InvokePattern -> neither Click nor Invoke called
    zero_tile = _FakeControl(
        "Night light",
        toggle_pattern=None,
        bounds=_FakeRect(0, 0, 0, 0),
    )
    panel_zero = _FakeControl("Quick settings", children=[zero_tile])
    root_zero = _FakeControl("Desktop", children=[panel_zero])
    _setup_qs_env(monkeypatch, root_zero)

    res_zero = _default_quick_settings_sync(
        ControlCenterTarget.NIGHT_LIGHT, ControlCenterAction.ON
    )
    assert zero_tile.click_calls == []
    assert res_zero.ok is False


def test_quick_settings_never_coerces_unknown_or_unchanged_state_to_ok(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    # Case 1: post-toggle UIA returns UNKNOWN -> ok=False, state=UNKNOWN
    pat_unknown = _FakeTogglePattern(initial_state=0, next_state_on_toggle=-1)
    tile_unknown = _FakeControl("Night light", toggle_pattern=pat_unknown)
    root_unknown = _FakeControl(
        "Desktop", children=[_FakeControl("Quick settings", children=[tile_unknown])]
    )
    _setup_qs_env(monkeypatch, root_unknown)

    res_unknown = _default_quick_settings_sync(
        ControlCenterTarget.NIGHT_LIGHT, ControlCenterAction.ON
    )
    assert res_unknown.ok is False
    assert res_unknown.changed is False
    assert res_unknown.state == ControlToggleState.UNKNOWN
    assert _read_uia_toggle_state(tile_unknown) == ControlToggleState.UNKNOWN

    # Case 2: before=OFF, action=ON, post-toggle stays OFF -> ok=False, state=OFF
    pat_stuck = _FakeTogglePattern(initial_state=0, next_state_on_toggle=0)
    tile_stuck = _FakeControl("Night light", toggle_pattern=pat_stuck)
    root_stuck = _FakeControl(
        "Desktop", children=[_FakeControl("Quick settings", children=[tile_stuck])]
    )
    _setup_qs_env(monkeypatch, root_stuck)

    res_stuck = _default_quick_settings_sync(
        ControlCenterTarget.NIGHT_LIGHT, ControlCenterAction.ON
    )
    assert res_stuck.ok is False
    assert res_stuck.changed is False
    assert res_stuck.state == ControlToggleState.OFF


def test_quick_settings_com_cleanup_uses_gen0_only_and_deletes_refs(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    collect_args: list[tuple[Any, ...]] = []
    orig_collect = gc.collect

    def _spy_collect(*args: Any) -> int:
        collect_args.append(args)
        return orig_collect(*args)

    monkeypatch.setattr(control_center.gc, "collect", _spy_collect)

    pat = _FakeTogglePattern(initial_state=0, next_state_on_toggle=1)
    tile = _FakeControl("Night light", toggle_pattern=pat)
    root = _FakeControl("Desktop", children=[_FakeControl("Quick settings", children=[tile])])
    _setup_qs_env(monkeypatch, root)

    res = _default_quick_settings_sync(ControlCenterTarget.NIGHT_LIGHT, ControlCenterAction.ON)
    assert res.ok is True
    assert collect_args == [(0,)]

    # Exception path also uses gc.collect(0) only
    collect_args.clear()
    bad_root = _FakeControl("Desktop", children=[])

    def _boom() -> list[_FakeControl]:
        raise RuntimeError("com exploded")

    bad_root.get_children_hook = _boom
    _setup_qs_env(monkeypatch, bad_root)
    with pytest.raises(RuntimeError, match="com exploded"):
        _default_quick_settings_sync(ControlCenterTarget.NIGHT_LIGHT, ControlCenterAction.ON)
    assert collect_args == [(0,)]


# ---------------------------------------------------------------------------
# Group D: WindowsControlCenterController.execute & WindowsMcpServer verification
# ---------------------------------------------------------------------------


async def test_night_light_reads_initial_state_before_toggle_and_is_idempotent() -> None:
    qs_calls: list[tuple[ControlCenterTarget, ControlCenterAction]] = []
    state = {"nl": ControlToggleState.ON}

    async def _qs(
        target: ControlCenterTarget, action: ControlCenterAction
    ) -> QuickSettingsOutcome:
        qs_calls.append((target, action))
        if action == ControlCenterAction.TOGGLE:
            state["nl"] = (
                ControlToggleState.OFF
                if state["nl"] == ControlToggleState.ON
                else ControlToggleState.ON
            )
        elif action == ControlCenterAction.ON:
            state["nl"] = ControlToggleState.ON
        elif action == ControlCenterAction.OFF:
            state["nl"] = ControlToggleState.OFF
        return QuickSettingsOutcome(
            ok=True,
            state=state["nl"],
            changed=True,
            already_in_state=False,
            detail="toggled",
        )

    ctrl = WindowsControlCenterController(
        platform_name="win32",
        night_light_reader=lambda: state["nl"],
        quick_settings_executor=_qs,
    )
    out_noop = await ctrl.execute(
        SystemControlCenterInput(
            target=ControlCenterTarget.NIGHT_LIGHT,
            action=ControlCenterAction.ON,
        )
    )
    assert out_noop.executed is True
    assert out_noop.already_in_state is True
    assert out_noop.changed is False
    assert out_noop.state == ControlToggleState.ON
    assert qs_calls == []

    state["nl"] = ControlToggleState.OFF
    out_toggle = await ctrl.execute(
        SystemControlCenterInput(
            target=ControlCenterTarget.NIGHT_LIGHT, action=ControlCenterAction.TOGGLE
        )
    )
    assert out_toggle.executed is True
    assert out_toggle.changed is True
    assert out_toggle.state == ControlToggleState.ON
    assert qs_calls == [(ControlCenterTarget.NIGHT_LIGHT, ControlCenterAction.TOGGLE)]


async def test_night_light_read_after_write_polls_brief_cloudstore_lag_and_retries_once() -> None:
    # Subcase 1: CloudStore lags by 2 reads (~0.12s) after UIA succeeds -> succeeds in 1 QS call
    lag_reads = {"count": 0}
    lag_qs_calls = {"count": 0}

    def _laggy_reader() -> ControlToggleState:
        lag_reads["count"] += 1
        if lag_reads["count"] <= 3:
            return ControlToggleState.OFF
        return ControlToggleState.ON

    async def _lag_qs(
        _target: ControlCenterTarget, _action: ControlCenterAction
    ) -> QuickSettingsOutcome:
        lag_qs_calls["count"] += 1
        return QuickSettingsOutcome(
            ok=True,
            state=ControlToggleState.ON,
            changed=True,
            already_in_state=False,
            detail="clicked",
        )

    import omni_mcp_windows.control_center as cc_mod
    import pytest

    with pytest.MonkeyPatch.context() as mp:
        mp.setattr(cc_mod, "_default_night_light_reader", _laggy_reader)
        lag_ctrl = WindowsControlCenterController(
            platform_name="win32",
            quick_settings_executor=_lag_qs,
        )
        lag_res = await lag_ctrl.execute(
            SystemControlCenterInput(
                target=ControlCenterTarget.NIGHT_LIGHT, action=ControlCenterAction.ON
            )
        )
    assert lag_qs_calls["count"] == 1
    assert lag_res.state == ControlToggleState.ON

    # Subcase 2: First attempt fails CloudStore check, retry flips it -> 2 QS calls
    state = {"nl": ControlToggleState.OFF, "calls": 0}

    async def _flaky_qs(
        target: ControlCenterTarget, action: ControlCenterAction
    ) -> QuickSettingsOutcome:
        state["calls"] = int(state["calls"]) + 1
        if state["calls"] >= 2:
            state["nl"] = ControlToggleState.ON
        return QuickSettingsOutcome(
            ok=True,
            state=ControlToggleState.ON,
            changed=True,
            already_in_state=False,
            detail="clicked",
        )

    ctrl = WindowsControlCenterController(
        platform_name="win32",
        night_light_reader=lambda: state["nl"],
        quick_settings_executor=_flaky_qs,
    )
    res = await ctrl.execute(
        SystemControlCenterInput(
            target=ControlCenterTarget.NIGHT_LIGHT,
            action=ControlCenterAction.ON,
        )
    )
    assert state["calls"] == 2
    assert res.executed is True
    assert res.changed is True
    assert res.state == ControlToggleState.ON


async def test_night_light_read_after_write_exhaustion_raises_windows_tool_error_and_mcp_ok_false(
) -> None:
    calls = {"count": 0}

    async def _lying_qs(
        target: ControlCenterTarget, action: ControlCenterAction
    ) -> QuickSettingsOutcome:
        calls["count"] += 1
        return QuickSettingsOutcome(
            ok=True,
            state=ControlToggleState.ON,
            changed=True,
            already_in_state=False,
            detail="claimed ON without changing CloudStore",
        )

    ctrl = WindowsControlCenterController(
        platform_name="win32",
        night_light_reader=lambda: ControlToggleState.OFF,
        quick_settings_executor=_lying_qs,
    )
    with pytest.raises(WindowsToolError) as exc_info:
        await ctrl.execute(
            SystemControlCenterInput(
                target=ControlCenterTarget.NIGHT_LIGHT, action=ControlCenterAction.ON
            )
        )
    assert exc_info.value.retryable is False
    assert exc_info.value.code == ToolErrorCode.INTERNAL_ERROR
    assert calls["count"] == 2  # Initial attempt + max 1 bounded retry

    # Verify WindowsMcpServer maps this failure to ToolResultEnvelope(ok=False)
    calls["count"] = 0
    srv = WindowsMcpServer(control_center_controller=ctrl)
    env = await srv.call_tool("system.control_center", {"target": "night_light", "action": "on"})
    assert env.ok is False
    assert env.error is not None
    assert env.error.retryable is False
    assert calls["count"] == 2

    # When CloudStore returns UNKNOWN, rely strictly on qs_res.ok and qs_res.state == desired
    unknown_calls = {"count": 0}

    async def _unknown_qs(
        _target: ControlCenterTarget, _action: ControlCenterAction
    ) -> QuickSettingsOutcome:
        unknown_calls["count"] += 1
        return QuickSettingsOutcome(
            ok=True,
            state=ControlToggleState.UNKNOWN,
            changed=False,
            already_in_state=False,
            detail="state unknown",
        )

    ctrl_unknown = WindowsControlCenterController(
        platform_name="win32",
        night_light_reader=lambda: ControlToggleState.UNKNOWN,
        quick_settings_executor=_unknown_qs,
    )
    with pytest.raises(WindowsToolError) as unknown_err:
        await ctrl_unknown.execute(
            SystemControlCenterInput(
                target=ControlCenterTarget.NIGHT_LIGHT, action=ControlCenterAction.ON
            )
        )
    assert unknown_err.value.retryable is False
    assert unknown_calls["count"] == 2


async def test_night_light_and_dark_theme_strictly_separated() -> None:
    dark_reads = {"count": 0}
    nl_reads = {"count": 0}
    qs_targets: list[ControlCenterTarget] = []

    def _dark_reader() -> ControlToggleState:
        dark_reads["count"] += 1
        return ControlToggleState.OFF

    state = {"nl": ControlToggleState.OFF}

    def _nl_reader() -> ControlToggleState:
        nl_reads["count"] += 1
        return state["nl"]

    async def _qs(
        target: ControlCenterTarget, action: ControlCenterAction
    ) -> QuickSettingsOutcome:
        qs_targets.append(target)
        state["nl"] = ControlToggleState.ON
        return QuickSettingsOutcome(
            ok=True,
            state=ControlToggleState.ON,
            changed=True,
            already_in_state=False,
            detail="on",
        )

    ctrl = WindowsControlCenterController(
        platform_name="win32",
        night_light_reader=_nl_reader,
        dark_theme_reader=_dark_reader,
        quick_settings_executor=_qs,
    )

    nl_res = await ctrl.execute(
        SystemControlCenterInput(
            target=ControlCenterTarget.NIGHT_LIGHT,
            action=ControlCenterAction.ON,
        )
    )
    assert nl_res.state == ControlToggleState.ON
    assert dark_reads["count"] == 0
    assert qs_targets == [ControlCenterTarget.NIGHT_LIGHT]

    dark_status = await ctrl.execute(
        SystemControlCenterInput(
            target=ControlCenterTarget.DARK_THEME, action=ControlCenterAction.STATUS
        )
    )
    assert dark_status.state == ControlToggleState.OFF
    assert dark_reads["count"] == 1

    with pytest.raises(WindowsToolError) as dark_err:
        await ctrl.execute(
            SystemControlCenterInput(
                target=ControlCenterTarget.DARK_THEME, action=ControlCenterAction.ON
            )
        )
    assert dark_err.value.code == ToolErrorCode.UNSUPPORTED_ON_PLATFORM
    assert qs_targets == [ControlCenterTarget.NIGHT_LIGHT]
