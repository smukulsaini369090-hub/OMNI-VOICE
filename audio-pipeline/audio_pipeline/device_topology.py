"""Cross-platform audio endpoint classification, Core Audio enumeration, and hot-plug monitor."""

from __future__ import annotations

import asyncio
import contextlib
import gc
import inspect
import sys
import threading
import time
from collections.abc import Awaitable, Callable, Iterator, Sequence
from contextlib import contextmanager
from dataclasses import dataclass
from enum import StrEnum
from typing import Any, Final, Literal

import structlog

from audio_pipeline.wire_spec import (
    PORTAUDIO_LOCK,
    hostapi_priority,
    names_match_or_truncated,
)

try:
    import sounddevice as _sd
except Exception:
    _sd = None

sd: Any = _sd

_LOGGER = structlog.get_logger(__name__)

_PKEY_FORM_FACTOR: Final[str] = "{1DA5D803-D492-4EDD-8C23-E0C0FFEE7F0E} 0"
_PKEY_ENUMERATOR: Final[str] = "{A45C254E-DF1C-4EFD-8020-67D146A850E0} 24"
_PKEY_INSTANCE_ID: Final[str] = "{B3F8FA53-0004-438E-9003-51A46E139BFC} 2"

_PSEUDO_DEVICE_TOKENS: Final[tuple[str, ...]] = (
    "microsoft sound mapper",
    "primary sound driver",
    "primary sound capture driver",
    "stereo mix",
    "pc speaker",
)
_HFP_TOKENS: Final[tuple[str, ...]] = (
    "hands-free",
    "handsfree",
    "hf audio",
    "hfp",
    "ag audio",
    "sco",
)
_BT_TOKENS: Final[tuple[str, ...]] = (
    "bluetooth",
    "tws",
    "airpods",
    "earbuds",
    "buds",
    "wireless",
)
_WIRED_TOKENS: Final[tuple[str, ...]] = (
    "usb",
    "realtek",
    "high definition",
    "hd audio",
    "conexant",
    "amd",
    "intel",
    "synaptics",
    "senary",
    "built-in",
    "internal",
    "3.5mm",
    "jack",
    "aux",
    "wired",
    "analog",
    "line out",
)
_BUILT_IN_TOKENS: Final[tuple[str, ...]] = (
    "realtek",
    "amd",
    "intel",
    "built-in",
    "internal",
    "macbook",
    "conexant",
    "synaptics",
    "senary",
    "high definition audio",
)
_EXTERNAL_TOKENS: Final[tuple[str, ...]] = (
    "usb",
    "bluetooth",
    "hdmi",
    "displayport",
    "nvidia",
    "airpods",
    "tws",
    "buds",
)


_VIRTUAL_OR_MONITOR_TOKENS: Final[tuple[str, ...]] = (
    "hdmi",
    "displayport",
    "dp audio",
    "nvidia high definition",
    "vb-cable",
    "vb-audio",
    "voicemeeter",
    "virtual audio",
    "virtual cable",
    "cable input",
    "cable output",
    "null sink",
    "obs virtual",
    "stereo mix",
)
_USB_AUDIO_TOKENS: Final[tuple[str, ...]] = (
    "usb",
    "yeti",
    "fifine",
    "hyperx",
    "maono",
    "rode",
    "blue snowball",
    "shure mv",
    "elgato wave",
    "webcam",
    "scarlett",
    "focusrite",
    "behringer",
    "umc",
    "usb-c dac",
    "usb dac",
    "dac audio",
)
_HEADPHONE_WORD_TOKENS: Final[tuple[str, ...]] = (
    "headphone",
    "headset",
    "earphone",
    "earbud",
    "earbuds",
)


class EndpointKind(StrEnum):
    """Normalized physical/transport audio endpoint classification."""

    SPEAKER = "speaker"
    WIRED_HEADPHONE = "wired_headphone"
    HEADPHONE_WIRED = "wired_headphone"
    HEADPHONE_USB = "wired_headphone"
    BLUETOOTH_A2DP = "bluetooth_a2dp"
    HEADPHONE_BT_A2DP = "bluetooth_a2dp"
    BLUETOOTH_HFP = "bluetooth_hfp"
    HEADPHONE_BT_HFP = "bluetooth_hfp"


class PeripheralClass(StrEnum):
    """High-level plug-and-play peripheral category for auto-routing policy."""

    USB_HEADSET = "usb_headset"
    USB_MICROPHONE = "usb_microphone"
    USB_SPEAKER_OR_DAC = "usb_speaker_or_dac"
    WIRED_HEADSET_OR_HEADPHONES = "wired_headset_or_headphones"
    BLUETOOTH_HEADSET = "bluetooth_headset"
    INTERNAL_BUILTIN = "internal_builtin"
    VIRTUAL_OR_MONITOR = "virtual_or_monitor"


def classify_peripheral(
    name: str,
    *,
    direction: Literal["output", "input"] = "output",
    form_factor: int | None = None,
    enumerator: str | None = None,
    instance_id: str | None = None,
    has_matching_peer: bool = False,
) -> PeripheralClass:
    """Classify an audio endpoint into a plug-and-play peripheral category."""
    low = name.strip().lower()
    enum_low = (enumerator or "").strip().lower()
    inst_low = (instance_id or "").strip().lower()

    if any(tok in low for tok in _VIRTUAL_OR_MONITOR_TOKENS):
        return PeripheralClass.VIRTUAL_OR_MONITOR

    is_explicit_usb = (
        "usbaudio" in enum_low
        or "usb" in enum_low
        or "usb" in inst_low
        or "usb" in low
    )
    is_usb = is_explicit_usb or any(tok in low for tok in _USB_AUDIO_TOKENS)
    is_bluetooth = (
        "bthenum" in enum_low
        or "bthhfenum" in enum_low
        or "bthenum" in inst_low
        or "bthhfenum" in inst_low
        or "bthhfpaudio" in inst_low
        or "0000110b" in inst_low
        or any(tok in low for tok in _HFP_TOKENS)
        or (not is_explicit_usb and any(tok in low for tok in _BT_TOKENS))
    )
    if is_bluetooth:
        return PeripheralClass.BLUETOOTH_HEADSET

    has_headphone_word = any(tok in low for tok in _HEADPHONE_WORD_TOKENS) or form_factor in {3, 5}
    if is_usb:
        if has_matching_peer or has_headphone_word:
            return PeripheralClass.USB_HEADSET
        if direction == "input":
            return PeripheralClass.USB_MICROPHONE
        return PeripheralClass.USB_SPEAKER_OR_DAC

    if has_headphone_word:
        return PeripheralClass.WIRED_HEADSET_OR_HEADPHONES

    if _is_built_in_name(name, enumerator=enumerator, instance_id=instance_id):
        return PeripheralClass.INTERNAL_BUILTIN

    if direction == "input" and any(tok in low for tok in ("mic", "microphone")):
        return PeripheralClass.INTERNAL_BUILTIN

    return PeripheralClass.INTERNAL_BUILTIN


def _compute_container_key(name: str) -> str:
    low = name.strip().lower()
    for prefix in ("headphones (", "headphone (", "headset (", "speakers (", "speaker ("):
        if low.startswith(prefix):
            low = low[len(prefix) :]
            if low.endswith(")"):
                low = low[:-1]
            break
    for suffix in ("hands-free", "handsfree", "hf audio", "ag audio", "stereo", "hfp", "a2dp"):
        low = low.replace(suffix, " ")
    return " ".join(low.split())


def _is_built_in_name(
    name: str,
    *,
    enumerator: str | None = None,
    instance_id: str | None = None,
) -> bool:
    low = name.strip().lower()
    enum_low = (enumerator or "").strip().lower()
    inst_low = (instance_id or "").strip().lower()
    if any(tok in low for tok in _EXTERNAL_TOKENS):
        return False
    if any(tok in enum_low for tok in ("bthenum", "bthhfenum", "usbaudio")):
        return False
    if any(tok in inst_low for tok in ("bthenum", "bthhfenum", "usb")):
        return False
    if enum_low in {"hdaudio", "acp"}:
        return True
    return any(tok in low for tok in _BUILT_IN_TOKENS)


@dataclass(frozen=True, slots=True)
class AudioEndpointInfo:
    """Metadata describing an active audio input or output endpoint."""

    endpoint_id: str = ""
    name: str = ""
    kind: EndpointKind = EndpointKind.SPEAKER
    direction: Literal["output", "input"] = "output"
    is_default: bool = False
    is_built_in: bool = False
    hostapi: str | None = None
    form_factor: int | None = None
    enumerator: str | None = None
    container_key: str = ""
    portaudio_index: int | None = None
    peripheral_class: PeripheralClass = PeripheralClass.INTERNAL_BUILTIN

    def __init__(
        self,
        endpoint_id: str = "",
        name: str = "",
        kind: EndpointKind = EndpointKind.SPEAKER,
        direction: Literal["output", "input"] = "output",
        is_default: bool = False,
        is_built_in: bool | None = None,
        hostapi: str | None = None,
        form_factor: int | None = None,
        enumerator: str | None = None,
        container_key: str = "",
        portaudio_index: int | None = None,
        peripheral_class: PeripheralClass | None = None,
        *,
        endpoint_key: str | None = None,
        device_name: str | None = None,
    ) -> None:
        resolved_name = name or (device_name or "")
        resolved_id = endpoint_id or (endpoint_key or "")
        resolved_built_in = (
            _is_built_in_name(resolved_name, enumerator=enumerator)
            if is_built_in is None
            else bool(is_built_in)
        )
        resolved_container = container_key or _compute_container_key(resolved_name)
        resolved_pclass = (
            classify_peripheral(
                resolved_name,
                direction=direction,
                form_factor=form_factor,
                enumerator=enumerator,
            )
            if peripheral_class is None
            else peripheral_class
        )
        object.__setattr__(self, "endpoint_id", resolved_id)
        object.__setattr__(self, "name", resolved_name)
        object.__setattr__(self, "kind", kind)
        object.__setattr__(self, "direction", direction)
        object.__setattr__(self, "is_default", bool(is_default))
        object.__setattr__(self, "is_built_in", resolved_built_in)
        object.__setattr__(self, "hostapi", hostapi)
        object.__setattr__(self, "form_factor", form_factor)
        object.__setattr__(self, "enumerator", enumerator)
        object.__setattr__(self, "container_key", resolved_container)
        object.__setattr__(self, "portaudio_index", portaudio_index)
        object.__setattr__(self, "peripheral_class", resolved_pclass)

    @property
    def is_headphone(self) -> bool:
        """Return True when this endpoint represents wired or Bluetooth headphones/headsets."""
        return self.kind in {
            EndpointKind.WIRED_HEADPHONE,
            EndpointKind.BLUETOOTH_A2DP,
            EndpointKind.BLUETOOTH_HFP,
        }

    @property
    def is_hotplug_peripheral(self) -> bool:
        """Return True for external real peripherals eligible for plug-and-play switching."""
        return self.peripheral_class in {
            PeripheralClass.USB_HEADSET,
            PeripheralClass.USB_MICROPHONE,
            PeripheralClass.USB_SPEAKER_OR_DAC,
            PeripheralClass.WIRED_HEADSET_OR_HEADPHONES,
            PeripheralClass.BLUETOOTH_HEADSET,
        }

    @property
    def device_name(self) -> str:
        """Alias for ``name`` expected by topology/orchestrator consumers."""
        return self.name

    @property
    def endpoint_key(self) -> str:
        """Stable unique key identifying this endpoint instance."""
        return self.endpoint_id or f"{self.direction}:{self.name.strip().lower()}"


@dataclass(frozen=True, slots=True)
class TopologyEvent:
    """Debounced audio endpoint connection, disconnection, or OS-default change event."""

    event_type: Literal[
        "connected",
        "disconnected",
        "default_changed",
        "plugged",
        "unplugged",
    ]
    endpoint: AudioEndpointInfo
    active_endpoints: tuple[AudioEndpointInfo, ...] = ()
    timestamp_monotonic: float = 0.0
    recommended_output: AudioEndpointInfo | None = None
    recommended_input_name: str | None = None
    previous_endpoint: AudioEndpointInfo | None = None
    peripheral_class: str = ""
    recommended_input: AudioEndpointInfo | None = None
    paired_endpoints: tuple[AudioEndpointInfo, ...] = ()


@contextmanager
def com_thread_scope() -> Iterator[None]:
    """Initialize MTA COM inside Windows worker threads and collect COM refs before teardown."""
    if sys.platform != "win32":
        yield
        return
    try:
        import comtypes
    except ImportError:
        yield
        return

    initialized = False
    try:
        coinit_mta = int(getattr(comtypes, "COINIT_MULTITHREADED", 0x0))
        coinit_fn = getattr(comtypes, "CoInitializeEx", None)
        if callable(coinit_fn):
            coinit_fn(coinit_mta)
            initialized = True
    except OSError:
        initialized = False
    except Exception as exc:
        if getattr(exc, "hresult", None) != -2147417850:  # RPC_E_CHANGED_MODE
            _LOGGER.debug("device_topology.com_init_notice", error=str(exc))
        initialized = False
    try:
        yield
    finally:
        if initialized:
            gc.collect(0)
            couninit_fn = getattr(comtypes, "CoUninitialize", None)
            if callable(couninit_fn):
                couninit_fn()


def classify_endpoint(
    name: str,
    *,
    form_factor: int | None = None,
    enumerator: str | None = None,
    instance_id: str | None = None,
    direction: Literal["output", "input"] = "output",
) -> EndpointKind:
    """Classify an audio endpoint as speaker, wired headphone, BT A2DP, or BT HFP."""
    _ = direction
    low = name.strip().lower()
    enum_low = (enumerator or "").strip().lower()
    inst_low = (instance_id or "").strip().lower()

    if "bthhfenum" in enum_low or "bthhfpaudio" in inst_low or "bthhfenum" in inst_low:
        return EndpointKind.BLUETOOTH_HFP
    if any(tok in low for tok in _HFP_TOKENS):
        return EndpointKind.BLUETOOTH_HFP

    is_bt_transport = (
        "bthenum" in enum_low
        or "bthenum" in inst_low
        or "0000110b" in inst_low
        or any(tok in low for tok in _BT_TOKENS)
    )
    is_wired_transport = (
        enum_low in {"hdaudio", "acp", "usbaudio"}
        or "usb" in inst_low
        or "hdaudio" in inst_low
        or any(tok in low for tok in _WIRED_TOKENS)
    )

    if is_bt_transport and not is_wired_transport:
        if form_factor == 5 or low.startswith("headset ("):
            return EndpointKind.BLUETOOTH_HFP
        return EndpointKind.BLUETOOTH_A2DP

    has_headphone_word = any(
        tok in low for tok in ("headphone", "headset", "earphone", "earbud", "earbuds")
    )
    if form_factor in {3, 5} or has_headphone_word:
        if is_wired_transport:
            return EndpointKind.WIRED_HEADPHONE
        if low.startswith("headset ("):
            return EndpointKind.BLUETOOTH_HFP
        if low.startswith("headphones ("):
            return EndpointKind.BLUETOOTH_A2DP
        return EndpointKind.WIRED_HEADPHONE

    return EndpointKind.SPEAKER


def _is_pseudo_device(name: str) -> bool:
    low = name.strip().lower()
    return not low or any(tok in low for tok in _PSEUDO_DEVICE_TOKENS)


def _enumerate_windows_core_audio(
    *,
    direction: Literal["output", "input", "all"],
) -> tuple[AudioEndpointInfo, ...]:
    if sys.platform != "win32":
        return ()

    from pycaw.pycaw import DEVICE_STATE, AudioUtilities, EDataFlow

    flows: list[tuple[Literal["output", "input"], int]] = []
    if direction in {"output", "all"}:
        flows.append(("output", int(EDataFlow.eRender.value)))
    if direction in {"input", "all"}:
        flows.append(("input", int(EDataFlow.eCapture.value)))

    active_mask = int(DEVICE_STATE.ACTIVE.value)
    results: list[AudioEndpointInfo] = []

    with com_thread_scope():
        enumerator: Any = AudioUtilities.GetDeviceEnumerator()
        try:
            for dir_label, flow_val in flows:
                default_id: str | None = None
                default_dev: Any = None
                try:
                    default_dev = enumerator.GetDefaultAudioEndpoint(flow_val, 0)
                    if default_dev is not None:
                        default_id = str(default_dev.GetId() or "")
                except Exception:
                    default_id = None
                finally:
                    if default_dev is not None:
                        del default_dev

                collection: Any = enumerator.EnumAudioEndpoints(flow_val, active_mask)
                try:
                    count = int(collection.GetCount())
                    for idx in range(count):
                        raw_dev: Any = collection.Item(idx)
                        wrapped: Any = None
                        try:
                            wrapped = AudioUtilities.CreateDevice(raw_dev)
                            ep_id = str(getattr(wrapped, "id", "") or "")
                            friendly = str(getattr(wrapped, "FriendlyName", "") or "").strip()
                            if not friendly or _is_pseudo_device(friendly):
                                continue
                            props_obj = getattr(wrapped, "properties", None)
                            props: dict[str, Any] = (
                                props_obj if isinstance(props_obj, dict) else {}
                            )
                            raw_ff = props.get(_PKEY_FORM_FACTOR)
                            form_factor = int(raw_ff) if isinstance(raw_ff, int) else None
                            raw_enum = props.get(_PKEY_ENUMERATOR)
                            enum_str = str(raw_enum) if raw_enum is not None else None
                            raw_inst = props.get(_PKEY_INSTANCE_ID)
                            inst_str = str(raw_inst) if raw_inst is not None else None
                            kind = classify_endpoint(
                                friendly,
                                form_factor=form_factor,
                                enumerator=enum_str,
                                instance_id=inst_str,
                                direction=dir_label,
                            )
                            built_in = _is_built_in_name(
                                friendly,
                                enumerator=enum_str,
                                instance_id=inst_str,
                            )
                            results.append(
                                AudioEndpointInfo(
                                    endpoint_id=ep_id or f"{dir_label}:{friendly.lower()}",
                                    name=friendly,
                                    kind=kind,
                                    direction=dir_label,
                                    is_default=bool(default_id and ep_id == default_id),
                                    is_built_in=built_in,
                                    hostapi="Windows WASAPI",
                                    form_factor=form_factor,
                                    enumerator=enum_str,
                                )
                            )
                        finally:
                            if wrapped is not None:
                                del wrapped
                            del raw_dev
                finally:
                    del collection
        finally:
            del enumerator
            gc.collect(0)

    return tuple(results)


def _entry_hostapi_name(dev: dict[str, Any], hostapis: list[Any]) -> str | None:
    idx = dev.get("hostapi")
    if isinstance(idx, int) and 0 <= idx < len(hostapis) and isinstance(hostapis[idx], dict):
        return str(hostapis[idx].get("name", ""))
    return None


_UNSET_SOUNDDEVICE: Any = object()


def _enumerate_portaudio_endpoints(
    *,
    direction: Literal["output", "input", "all"],
    sounddevice_mod: Any = _UNSET_SOUNDDEVICE,
) -> tuple[AudioEndpointInfo, ...]:
    active_sd = sd if sounddevice_mod is _UNSET_SOUNDDEVICE else sounddevice_mod
    if active_sd is None:
        return ()
    try:
        with PORTAUDIO_LOCK:
            raw_devices = active_sd.query_devices()
            devices = list(raw_devices) if raw_devices is not None else []
            hostapis: list[Any] = []
            with contextlib.suppress(Exception):
                raw_apis = active_sd.query_hostapis()
                hostapis = list(raw_apis) if raw_apis is not None else []
            default_pair = getattr(getattr(active_sd, "default", None), "device", None)
    except Exception:
        return ()

    default_in_idx: int | None = None
    default_out_idx: int | None = None
    if isinstance(default_pair, (list, tuple)) and len(default_pair) >= 2:
        if isinstance(default_pair[0], int):
            default_in_idx = default_pair[0]
        if isinstance(default_pair[1], int):
            default_out_idx = default_pair[1]

    dirs: list[tuple[Literal["output", "input"], str, int | None]] = []
    if direction in {"output", "all"}:
        dirs.append(("output", "max_output_channels", default_out_idx))
    if direction in {"input", "all"}:
        dirs.append(("input", "max_input_channels", default_in_idx))

    results: list[AudioEndpointInfo] = []
    for dir_label, channel_key, default_idx in dirs:
        default_name: str | None = None
        if (
            default_idx is not None
            and 0 <= default_idx < len(devices)
            and isinstance(devices[default_idx], dict)
        ):
            default_name = str(devices[default_idx].get("name", "")).strip() or None

        ranked: list[tuple[int, int, int, str, str | None]] = []
        for idx, dev in enumerate(devices):
            if not isinstance(dev, dict) or int(dev.get(channel_key, 0)) <= 0:
                continue
            name = str(dev.get("name", "")).strip()
            if _is_pseudo_device(name):
                continue
            api_name = _entry_hostapi_name(dev, hostapis)
            ranked.append(
                (hostapi_priority(api_name or ""), -len(name), idx, name, api_name)
            )
        ranked.sort()

        chosen_names: list[str] = []
        for _prio, _neg_len, idx, name, api_name in ranked:
            if any(names_match_or_truncated(existing, name) for existing in chosen_names):
                continue
            chosen_names.append(name)
            is_def = bool(default_name and names_match_or_truncated(name, default_name))
            results.append(
                AudioEndpointInfo(
                    endpoint_id=f"{dir_label}:{name.lower()}",
                    name=name,
                    kind=classify_endpoint(name, direction=dir_label),
                    direction=dir_label,
                    is_default=is_def,
                    is_built_in=_is_built_in_name(name),
                    hostapi=api_name,
                    portaudio_index=idx,
                )
            )
    return tuple(results)


def enumerate_active_endpoints(
    *,
    direction: Literal["output", "input", "all"] = "output",
    use_core_audio: bool | None = None,
    platform_name: str | None = None,
    sounddevice_mod: Any = _UNSET_SOUNDDEVICE,
) -> list[AudioEndpointInfo]:
    """Enumerate active audio endpoints via Windows Core Audio with PortAudio fallback."""
    plat = sys.platform if platform_name is None else platform_name.strip().lower()
    should_use_core = (plat == "win32") if use_core_audio is None else bool(use_core_audio)
    if should_use_core and plat == "win32":
        try:
            core_endpoints = _enumerate_windows_core_audio(direction=direction)
            if core_endpoints:
                return list(core_endpoints)
        except Exception as exc:
            _LOGGER.debug("device_topology.core_audio_fallback", error=str(exc))
    return list(
        _enumerate_portaudio_endpoints(
            direction=direction,
            sounddevice_mod=sounddevice_mod,
        )
    )


def select_preferred_speaker(
    endpoints: Sequence[AudioEndpointInfo],
) -> AudioEndpointInfo | None:
    """Select the safest built-in speaker endpoint from active endpoints."""
    speakers = [
        (0 if ep.is_built_in else 1, 0 if ep.is_default else 1, idx, ep)
        for idx, ep in enumerate(endpoints)
        if ep.direction == "output" and ep.kind == EndpointKind.SPEAKER
    ]
    if not speakers:
        return None
    speakers.sort(key=lambda item: (item[0], item[1], item[2]))
    return speakers[0][3]


def select_preferred_headphone(
    endpoints: Sequence[AudioEndpointInfo],
    *,
    protect_audio_quality: bool = True,
    protect_bt_quality: bool | None = None,
) -> AudioEndpointInfo | None:
    """Select the highest-quality headphone endpoint, avoiding Bluetooth HFP when protected."""
    protect = (
        protect_audio_quality if protect_bt_quality is None else bool(protect_bt_quality)
    )
    candidates: list[tuple[int, int, int, int, AudioEndpointInfo]] = []
    for idx, ep in enumerate(endpoints):
        if ep.direction != "output" or not ep.is_headphone:
            continue
        if protect and ep.kind == EndpointKind.BLUETOOTH_HFP:
            continue
        if protect:
            quality_rank = 0
            transport_rank = 0 if ep.kind == EndpointKind.BLUETOOTH_A2DP else 1
        else:
            quality_rank = 0
            transport_rank = 1 if ep.kind == EndpointKind.BLUETOOTH_HFP else 0
        default_rank = 0 if ep.is_default else 1
        candidates.append((quality_rank, default_rank, transport_rank, idx, ep))
    if not candidates:
        return None
    candidates.sort(key=lambda item: (item[0], item[1], item[2], item[3]))
    return candidates[0][4]


def select_preferred_input_for_output(
    input_endpoints: Sequence[AudioEndpointInfo],
    output_endpoint: AudioEndpointInfo | None,
    *,
    protect_audio_quality: bool = True,
    current_input_name: str | None = None,
) -> AudioEndpointInfo | None:
    """Select a capture mic that preserves Bluetooth A2DP stereo output quality."""
    inputs = [ep for ep in input_endpoints if ep.direction == "input"]
    if not inputs:
        return None

    avoid_hfp = protect_audio_quality and (
        output_endpoint is None or output_endpoint.kind == EndpointKind.BLUETOOTH_A2DP
    )
    filtered = (
        [ep for ep in inputs if ep.kind != EndpointKind.BLUETOOTH_HFP]
        if avoid_hfp
        else inputs
    )
    pool = filtered or inputs

    scored: list[tuple[int, int, int, int, AudioEndpointInfo]] = []
    for idx, ep in enumerate(pool):
        matches_current = (
            0
            if (current_input_name and names_match_or_truncated(ep.name, current_input_name))
            else 1
        )
        scored.append(
            (
                matches_current,
                0 if ep.is_built_in else 1,
                0 if ep.is_default else 1,
                idx,
                ep,
            )
        )
    scored.sort(key=lambda item: (item[0], item[1], item[2], item[3]))
    return scored[0][4]


class TopologyMonitor:
    """Debounced audio topology monitor detecting headphone hot-plug, unplug, and default shifts."""

    def __init__(
        self,
        *,
        enumerate_fn: Callable[[], Sequence[AudioEndpointInfo]] | None = None,
        enumerate_inputs_fn: Callable[[], Sequence[AudioEndpointInfo]] | None = None,
        on_event: Callable[[TopologyEvent], Awaitable[Any] | Any] | None = None,
        poll_interval_s: float = 0.4,
        debounce_s: float = 1.2,
        protect_audio_quality: bool = True,
        protect_bt_quality: bool | None = None,
        clock_fn: Callable[[], float] = time.monotonic,
        clock: Callable[[], float] | None = None,
    ) -> None:
        self._enumerate_fn: Callable[[], Sequence[AudioEndpointInfo]] = (
            enumerate_fn or (lambda: enumerate_active_endpoints(direction="output"))
        )
        self._enumerate_inputs_fn: Callable[[], Sequence[AudioEndpointInfo]] | None = (
            enumerate_inputs_fn
        )
        self._on_event = on_event
        self._poll_interval_s = max(0.05, float(poll_interval_s))
        self._debounce_s = max(0.0, float(debounce_s))
        self._protect_audio_quality = (
            bool(protect_audio_quality)
            if protect_bt_quality is None
            else bool(protect_bt_quality)
        )
        self._clock_fn = clock if clock is not None else clock_fn

        self._lock = threading.Lock()
        self._initialized = False
        self._known_outputs: dict[str, AudioEndpointInfo] = {}
        self._known_inputs: dict[str, AudioEndpointInfo] = {}
        self._pending_connects: dict[str, tuple[float, AudioEndpointInfo]] = {}
        self._pending_input_connects: dict[str, tuple[float, AudioEndpointInfo]] = {}
        self._active_endpoints: tuple[AudioEndpointInfo, ...] = ()
        self._last_default_key: str | None = None
        self._running = False
        self._task: asyncio.Task[None] | None = None

    @staticmethod
    def _select_fallback_input(
        inputs: Sequence[AudioEndpointInfo],
        *,
        protect_audio_quality: bool = True,
    ) -> AudioEndpointInfo | None:
        return select_preferred_input_for_output(
            inputs,
            None,
            protect_audio_quality=protect_audio_quality,
        )

    @staticmethod
    def _select_preferred_peripheral(
        outputs: Sequence[AudioEndpointInfo],
        inputs: Sequence[AudioEndpointInfo],
        *,
        protect_audio_quality: bool = True,
    ) -> tuple[AudioEndpointInfo | None, AudioEndpointInfo | None, str]:
        out_keys = {ep.container_key for ep in outputs if ep.container_key}
        in_keys = {ep.container_key for ep in inputs if ep.container_key}
        paired_keys = out_keys & in_keys

        # Prioritize USB / wired headsets and Bluetooth A2DP over standalone speakers/mics.
        if outputs:
            hp_out = select_preferred_headphone(
                outputs,
                protect_audio_quality=protect_audio_quality,
            )
            if hp_out is not None:
                is_paired = hp_out.container_key in paired_keys
                pclass = classify_peripheral(
                    hp_out.name,
                    direction="output",
                    form_factor=hp_out.form_factor,
                    enumerator=hp_out.enumerator,
                    has_matching_peer=is_paired,
                )
                matched_in = next(
                    (
                        ep
                        for ep in inputs
                        if ep.container_key == hp_out.container_key
                        and (not protect_audio_quality or ep.kind != EndpointKind.BLUETOOTH_HFP)
                    ),
                    None,
                )
                if (
                    matched_in is None
                    and is_paired
                    and (not protect_audio_quality or hp_out.kind != EndpointKind.BLUETOOTH_A2DP)
                ):
                    matched_in = next(
                        (ep for ep in inputs if ep.container_key == hp_out.container_key),
                        None,
                    )
                return hp_out, matched_in, pclass.value

            usb_spks = [
                ep
                for ep in outputs
                if ep.peripheral_class == PeripheralClass.USB_SPEAKER_OR_DAC
            ]
            if usb_spks:
                chosen_spk = usb_spks[0]
                matched_in = next(
                    (ep for ep in inputs if ep.container_key == chosen_spk.container_key),
                    None,
                )
                if matched_in is not None:
                    return chosen_spk, matched_in, PeripheralClass.USB_HEADSET.value
                return chosen_spk, None, PeripheralClass.USB_SPEAKER_OR_DAC.value

        if inputs:
            usb_mics = [
                ep
                for ep in inputs
                if ep.peripheral_class
                in {PeripheralClass.USB_MICROPHONE, PeripheralClass.USB_HEADSET}
            ]
            if usb_mics:
                return None, usb_mics[0], PeripheralClass.USB_MICROPHONE.value
            non_hfp = [ep for ep in inputs if ep.kind != EndpointKind.BLUETOOTH_HFP]
            if non_hfp:
                return None, non_hfp[0], non_hfp[0].peripheral_class.value
            if not protect_audio_quality:
                return None, inputs[0], inputs[0].peripheral_class.value

        return None, None, ""

    @property
    def active_endpoints(self) -> tuple[AudioEndpointInfo, ...]:
        """Return the most recently observed active audio output endpoints."""
        with self._lock:
            return self._active_endpoints

    @property
    def running(self) -> bool:
        """Return True while the background polling task is active."""
        return self._running

    def set_on_event(
        self,
        callback: Callable[[TopologyEvent], Awaitable[Any] | Any] | None,
    ) -> None:
        """Attach or replace the topology event callback."""
        self._on_event = callback

    def poll_once(self, now_monotonic: float | None = None) -> list[TopologyEvent]:
        """Poll active endpoints once, debouncing arrivals and emitting unplug events promptly."""
        now = self._clock_fn() if now_monotonic is None else float(now_monotonic)
        current_list = tuple(self._enumerate_fn())
        current_map = {ep.endpoint_key: ep for ep in current_list}
        current_inputs: tuple[AudioEndpointInfo, ...] = ()
        current_input_map: dict[str, AudioEndpointInfo] = {}
        if self._enumerate_inputs_fn is not None:
            with contextlib.suppress(Exception):
                current_inputs = tuple(self._enumerate_inputs_fn())
                current_input_map = {ep.endpoint_key: ep for ep in current_inputs}

        events: list[TopologyEvent] = []
        pending_out_batch: list[AudioEndpointInfo] = []
        pending_in_batch: list[AudioEndpointInfo] = []

        with self._lock:
            self._active_endpoints = current_list
            if not self._initialized:
                self._initialized = True
                self._known_outputs = dict(current_map)
                self._known_inputs = dict(current_input_map)
                self._last_default_key = next(
                    (ep.endpoint_key for ep in current_list if ep.is_default),
                    None,
                )
                return []

            for pending_key in list(self._pending_connects.keys()):
                if pending_key not in current_map:
                    self._pending_connects.pop(pending_key, None)
            for pending_in_key in list(self._pending_input_connects.keys()):
                if pending_in_key not in current_input_map:
                    self._pending_input_connects.pop(pending_in_key, None)

            for known_key in list(self._known_outputs.keys()):
                if known_key not in current_map:
                    removed = self._known_outputs.pop(known_key)
                    events.append(
                        TopologyEvent(
                            event_type="disconnected",
                            endpoint=removed,
                            active_endpoints=current_list,
                            timestamp_monotonic=now,
                            recommended_output=select_preferred_speaker(current_list),
                            recommended_input=self._select_fallback_input(
                                current_inputs,
                                protect_audio_quality=self._protect_audio_quality,
                            ),
                            peripheral_class=removed.peripheral_class.value,
                        )
                    )

            for known_in_key in list(self._known_inputs.keys()):
                if known_in_key not in current_input_map:
                    removed_in = self._known_inputs.pop(known_in_key)
                    fallback_in = self._select_fallback_input(
                        current_inputs,
                        protect_audio_quality=self._protect_audio_quality,
                    )
                    if removed_in.is_hotplug_peripheral:
                        events.append(
                            TopologyEvent(
                                event_type="disconnected",
                                endpoint=removed_in,
                                active_endpoints=current_list,
                                timestamp_monotonic=now,
                                recommended_output=select_preferred_speaker(current_list),
                                recommended_input=fallback_in,
                                recommended_input_name=(
                                    fallback_in.name if fallback_in is not None else None
                                ),
                                peripheral_class=removed_in.peripheral_class.value,
                            )
                        )

            for key, ep in current_map.items():
                if key not in self._known_outputs:
                    if ep.is_headphone or ep.is_hotplug_peripheral:
                        if key in self._pending_connects:
                            first_seen, _prev_ep = self._pending_connects[key]
                            self._pending_connects[key] = (first_seen, ep)
                        else:
                            self._pending_connects[key] = (now, ep)
                    else:
                        self._known_outputs[key] = ep
                else:
                    self._known_outputs[key] = ep

            for key, in_ep in current_input_map.items():
                if key not in self._known_inputs:
                    if in_ep.is_hotplug_peripheral:
                        if key in self._pending_input_connects:
                            first_seen, _prev_in = self._pending_input_connects[key]
                            self._pending_input_connects[key] = (first_seen, in_ep)
                        else:
                            self._pending_input_connects[key] = (now, in_ep)
                    else:
                        self._known_inputs[key] = in_ep
                else:
                    self._known_inputs[key] = in_ep

            out_ready = bool(self._pending_connects) and any(
                (now - first_seen) >= self._debounce_s
                for first_seen, _ep in self._pending_connects.values()
            )
            in_ready = bool(self._pending_input_connects) and any(
                (now - first_seen) >= self._debounce_s
                for first_seen, _ep in self._pending_input_connects.values()
            )
            if out_ready or in_ready:
                pending_out_batch = [ep for _first, ep in self._pending_connects.values()]
                pending_in_batch = [ep for _first, ep in self._pending_input_connects.values()]
                self._pending_connects.clear()
                self._pending_input_connects.clear()
                for ep in pending_out_batch:
                    self._known_outputs[ep.endpoint_key] = ep
                for in_ep in pending_in_batch:
                    self._known_inputs[in_ep.endpoint_key] = in_ep

            new_default_key = next(
                (ep.endpoint_key for ep in current_list if ep.is_default),
                None,
            )
            default_shifted = new_default_key != self._last_default_key
            self._last_default_key = new_default_key
            has_pending_connects = bool(self._pending_connects or self._pending_input_connects)

        if pending_out_batch or pending_in_batch:
            chosen_out, chosen_in, pclass = self._select_preferred_peripheral(
                pending_out_batch,
                pending_in_batch,
                protect_audio_quality=self._protect_audio_quality,
            )
            primary_ep = chosen_out or chosen_in
            if primary_ep is not None:
                rec_input_ep = chosen_in
                if rec_input_ep is None and chosen_out is not None and current_inputs:
                    rec_input_ep = select_preferred_input_for_output(
                        current_inputs,
                        chosen_out,
                        protect_audio_quality=self._protect_audio_quality,
                    )
                events.append(
                    TopologyEvent(
                        event_type="connected",
                        endpoint=primary_ep,
                        active_endpoints=current_list,
                        timestamp_monotonic=now,
                        recommended_output=chosen_out,
                        recommended_input=rec_input_ep,
                        recommended_input_name=(
                            rec_input_ep.name if rec_input_ep is not None else None
                        ),
                        peripheral_class=pclass,
                        paired_endpoints=tuple(pending_out_batch + pending_in_batch),
                    )
                )
        elif (
            default_shifted
            and not events
            and not has_pending_connects
            and new_default_key is not None
        ):
            def_ep = current_map.get(new_default_key)
            if def_ep is not None:
                events.append(
                    TopologyEvent(
                        event_type="default_changed",
                        endpoint=def_ep,
                        active_endpoints=current_list,
                        timestamp_monotonic=now,
                        recommended_output=select_preferred_speaker(current_list),
                    )
                )

        return events

    async def _emit_event(self, event: TopologyEvent) -> None:
        cb = self._on_event
        if cb is None:
            return
        try:
            maybe = cb(event)
            if inspect.isawaitable(maybe):
                await maybe
        except Exception as exc:
            _LOGGER.debug("device_topology.event_callback_failed", error=str(exc))

    async def _poll_loop(self) -> None:
        try:
            initial_events = await asyncio.to_thread(self.poll_once)
        except Exception as exc:
            _LOGGER.debug("device_topology.initial_poll_failed", error=str(exc))
            initial_events = []
        for ev in initial_events:
            if not self._running:
                break
            await self._emit_event(ev)
        while self._running:
            await asyncio.sleep(self._poll_interval_s)
            if not self._running:
                break
            try:
                events = await asyncio.to_thread(self.poll_once)
            except Exception as exc:
                _LOGGER.debug("device_topology.poll_failed", error=str(exc))
                continue
            for ev in events:
                if not self._running:
                    break
                await self._emit_event(ev)

    async def start(self) -> None:
        """Start background audio endpoint polling."""
        if self._running:
            return
        self._running = True
        self._task = asyncio.create_task(self._poll_loop())

    async def stop(self) -> None:
        """Stop background audio endpoint polling cleanly."""
        self._running = False
        task = self._task
        self._task = None
        if task is not None and task is not asyncio.current_task():
            task.cancel()
            with contextlib.suppress(BaseException):
                await task
