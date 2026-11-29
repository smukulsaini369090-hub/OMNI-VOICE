"""OmniOrchestrator: coordinates audio FSM, Live client, PolicyEngine, MCP router, and fallback."""

from __future__ import annotations

import asyncio
import contextlib
import re
import time
import uuid
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import structlog
from audio_pipeline import (
    INPUT_FRAME_BYTES,
    OUTPUT_FRAME_BYTES,
    AcousticFrontend,
    BargeInFsm,
    RingBufferPCM,
    VadDetector,
    VoiceState,
    WakeWordEngine,
    silence_frame,
)
from google.genai import types
from security_policy import HashChainedAuditLogger, PolicyEngine, quarantine_untrusted_text
from shared_contracts import (
    TOOL_REGISTRY,
    ConfirmationChallenge,
    ConfirmationOrigin,
    OsPlatform,
    PolicyDecisionKind,
    PolicyEvaluationRequest,
    SchedulingPolicy,
    ToolError,
    ToolErrorCode,
    ToolResultEnvelope,
)

from core_hub.config import HubSettings
from core_hub.key_manager import ApiKeyManager, KeyHealthSnapshot
from core_hub.live_client import LiveSessionClient
from core_hub.mcp_router import McpRouter
from core_hub.memory_store import AsyncSQLiteMemoryStore
from core_hub.model_router import AdaptiveModelRouter
from core_hub.offline_fallback import OfflineCircuitBreaker, OfflineTurnResult
from core_hub.session_manager import SessionResilienceManager

_LOGGER = structlog.get_logger(__name__)

_AFFIRMATIVE_CONFIRM_RE = re.compile(
    r"(?i)\b(?:yes|confirm|confirmed|approved|approve|proceed|go ahead|do it)\b"
)
_NEGATIVE_CANCEL_RE = re.compile(r"(?i)\b(?:no|cancel|abort|stop|deny|never mind)\b")
_TRUSTED_MIC_ORIGINS: frozenset[ConfirmationOrigin] = frozenset(
    {ConfirmationOrigin.USER_MIC, ConfirmationOrigin.ANDROID_MIC}
)


@dataclass(frozen=True, slots=True)
class PendingTier2Challenge:
    """In-flight Tier-2 action awaiting verified spoken user confirmation."""

    challenge: ConfirmationChallenge
    tool_name: str
    args: dict[str, Any]
    platform: OsPlatform
    call_id: str
    actor: str
    foreground_process: str | None
    foreground_window_title: str | None
    resolved_target_label: str | None
    target_app_allowlisted: bool
    target_may_have_unsaved_state: bool


class OmniOrchestrator:
    """Central OMNI-VOICE orchestrator enforcing security sandbox and low-latency barge-in."""

    def __init__(
        self,
        *,
        settings: HubSettings,
        memory_store: AsyncSQLiteMemoryStore | None = None,
        session_manager: SessionResilienceManager | None = None,
        key_manager: ApiKeyManager | None = None,
        model_router: AdaptiveModelRouter | None = None,
        live_client: LiveSessionClient | None = None,
        mcp_router: McpRouter | None = None,
        policy_engine: PolicyEngine | None = None,
        ring_buffer: RingBufferPCM | None = None,
        fsm: BargeInFsm | None = None,
        vad: VadDetector | None = None,
        wake_word: WakeWordEngine | None = None,
        acoustic_frontend: AcousticFrontend | None = None,
        circuit_breaker: OfflineCircuitBreaker | None = None,
        session_id: str = "default",
    ) -> None:
        self._settings = settings
        self._session_id = session_id
        self._memory_store = memory_store or AsyncSQLiteMemoryStore(settings.sqlite_db_path)
        self._session_manager = session_manager or SessionResilienceManager(
            settings,
            memory_store=self._memory_store,
        )
        self._key_manager = key_manager or ApiKeyManager(settings.resolved_api_keys)
        self._model_router = model_router or AdaptiveModelRouter(
            settings=settings,
            key_manager=self._key_manager,
        )
        self._live_client = live_client or LiveSessionClient(
            settings,
            session_manager=self._session_manager,
            key_manager=self._key_manager,
            model_router=self._model_router,
        )
        self._mcp_router = mcp_router or McpRouter()
        self._policy_engine = policy_engine or PolicyEngine(
            audit_logger=HashChainedAuditLogger(settings.audit_log_path)
        )
        self._ring_buffer = ring_buffer or RingBufferPCM()
        self._fsm = fsm or BargeInFsm(
            followup_window_s=settings.followup_window_s,
            ring_buffer=self._ring_buffer,
        )
        self._vad = vad or VadDetector()
        self._wake_word = wake_word or WakeWordEngine()
        self._acoustic_frontend = acoustic_frontend or AcousticFrontend()
        self._circuit_breaker = circuit_breaker or OfflineCircuitBreaker(settings=settings)

        self._tool_tasks: dict[str, asyncio.Task[None]] = {}
        self._cancelled_call_ids: set[str] = set()
        self._pending_challenge: PendingTier2Challenge | None = None
        self._receive_task: asyncio.Task[None] | None = None
        self._recovery_task: asyncio.Task[None] | None = None

        self._foreground_process: str | None = None
        self._foreground_window_title: str | None = None
        self._resolved_target_label: str | None = None
        self._target_app_allowlisted: bool = True
        self._target_may_have_unsaved_state: bool = False
        self._started = False

    @property
    def settings(self) -> HubSettings:
        """Return active HubSettings."""
        return self._settings

    @property
    def key_manager(self) -> ApiKeyManager:
        """Return attached ApiKeyManager."""
        return self._key_manager

    @property
    def model_router(self) -> AdaptiveModelRouter:
        """Return attached AdaptiveModelRouter."""
        return self._model_router

    @property
    def live_client(self) -> LiveSessionClient:
        """Return attached LiveSessionClient."""
        return self._live_client

    @property
    def session_id(self) -> str:
        """Return active orchestrator session ID."""
        return self._session_id

    @property
    def memory_store(self) -> AsyncSQLiteMemoryStore:
        """Return attached AsyncSQLiteMemoryStore."""
        return self._memory_store

    @property
    def policy_engine(self) -> PolicyEngine:
        """Return attached deterministic PolicyEngine."""
        return self._policy_engine

    @property
    def mcp_router(self) -> McpRouter:
        """Return attached McpRouter."""
        return self._mcp_router

    @property
    def ring_buffer(self) -> RingBufferPCM:
        """Return attached 24 kHz output RingBufferPCM."""
        return self._ring_buffer

    @property
    def fsm(self) -> BargeInFsm:
        """Return attached deterministic BargeInFsm."""
        return self._fsm

    @property
    def circuit_breaker(self) -> OfflineCircuitBreaker:
        """Return attached OfflineCircuitBreaker."""
        return self._circuit_breaker

    @property
    def pending_challenge(self) -> PendingTier2Challenge | None:
        """Return currently pending Tier-2 confirmation challenge, if any."""
        return self._pending_challenge

    async def start(
        self,
        *,
        connect_live: bool = False,
        probe_keys_on_start: bool = False,
    ) -> None:
        """Initialize SQLite state and optionally probe keys / open Gemini Live session."""
        if not self._memory_store.is_initialized:
            await self._memory_store.initialize()

        if probe_keys_on_start or connect_live:
            if not self._settings.local_only_mode and self._key_manager.has_any_keys():
                await self._key_manager.probe_all()
            await self._model_router.discover_models(force=True)
            self._circuit_breaker.set_ollama_model(self._model_router.select_ollama_model())
            if self._key_manager.has_any_keys() and not self._key_manager.has_healthy_key():
                self._circuit_breaker.record_wss_retry_exhausted(
                    "All configured Gemini API keys are invalid or in cooldown"
                )

        if connect_live and not self._circuit_breaker.is_open and not self._live_client.connected:
            try:
                await self._live_client.connect(session_id=self._session_id)
                if self._receive_task is None or self._receive_task.done():
                    self._receive_task = asyncio.create_task(self._consume_live_loop())
            except Exception as exc:
                self._circuit_breaker.record_wss_retry_exhausted(type(exc).__name__)
        self._started = True

    async def reload_keys(self, dotenv_path: Path | None = None) -> list[KeyHealthSnapshot]:
        """Hot-reload Gemini API keys from .env cleanly and refresh discovery cache."""
        snapshots = await self._key_manager.reload_from_env(dotenv_path, probe=True)
        await self._model_router.discover_models(force=True)
        self._circuit_breaker.set_ollama_model(self._model_router.select_ollama_model())
        if self._key_manager.has_healthy_key() and not self._settings.local_only_mode:
            self._circuit_breaker.record_cloud_success(100.0)
        elif self._key_manager.has_any_keys():
            self._circuit_breaker.record_wss_retry_exhausted(
                "No healthy Gemini API key after reload"
            )
        return snapshots

    async def probe_cloud_recovery(self) -> bool:
        """Probe cooled keys once and close circuit breaker if a healthy cloud key recovered."""
        recovered = await self._key_manager.recover_cooled_keys()
        if recovered and not self._settings.local_only_mode:
            await self._model_router.discover_models(force=True)
            self._circuit_breaker.record_cloud_success(100.0)
            return True
        return False

    async def _consume_live_loop(self) -> None:
        while True:
            try:
                async for msg in self._live_client.receive_events(continuous=True):
                    await self.handle_live_message(msg)
                return
            except asyncio.CancelledError:
                raise
            except Exception as exc:
                if (
                    self._live_client.is_grounding_quota_error(exc)
                    and self._live_client.downgrade_google_search()
                ):
                    try:
                        await self._live_client.connect(session_id=self._session_id)
                        continue
                    except Exception as reconnect_exc:  # noqa: BLE001
                        exc = reconnect_exc
                _LOGGER.warning("orchestrator.live_loop_failed", error=type(exc).__name__)
                active_key = self._key_manager.get_active_key()
                if active_key is not None:
                    self._key_manager.report_failure(active_key, exc=exc)
                self._circuit_breaker.record_wss_retry_exhausted(type(exc).__name__)
                return

    async def close(self) -> None:
        """Cancel background tasks and close Live client, MCP router, and SQLite store."""
        if self._recovery_task is not None:
            self._recovery_task.cancel()
            with contextlib.suppress(BaseException):
                await self._recovery_task
            self._recovery_task = None
        if self._receive_task is not None:
            self._receive_task.cancel()
            with contextlib.suppress(BaseException):
                await self._receive_task
            self._receive_task = None

        for cid in list(self._tool_tasks.keys()):
            self._cancelled_call_ids.add(cid)
            self._mcp_router.cancel_tool_call(cid)
            task = self._tool_tasks.pop(cid, None)
            if task is not None and not task.done():
                task.cancel()
                with contextlib.suppress(BaseException):
                    await task

        await self._live_client.close()
        await self._mcp_router.close()
        await self._memory_store.close()
        self._started = False

    def update_foreground_metadata(
        self,
        *,
        foreground_process: str | None = None,
        foreground_window_title: str | None = None,
        resolved_target_label: str | None = None,
        target_app_allowlisted: bool = True,
        target_may_have_unsaved_state: bool = False,
    ) -> None:
        """Update cached foreground OS context used by PolicyEngine evaluations."""
        self._foreground_process = foreground_process
        self._foreground_window_title = foreground_window_title
        self._resolved_target_label = resolved_target_label
        self._target_app_allowlisted = target_app_allowlisted
        self._target_may_have_unsaved_state = target_may_have_unsaved_state

    async def push_context_update(
        self,
        *,
        foreground_process: str | None = None,
        foreground_window_title: str | None = None,
        focus_mode_active: bool = False,
        active_platforms: tuple[OsPlatform, ...] | None = None,
    ) -> str:
        """Quarantine OS metadata and push BidiGenerateContentContextUpdate mid-session."""
        self.update_foreground_metadata(
            foreground_process=foreground_process,
            foreground_window_title=foreground_window_title,
        )
        safe_proc = quarantine_untrusted_text(
            "os:foreground_process", foreground_process or "unknown"
        )
        safe_title = quarantine_untrusted_text(
            "os:foreground_title", foreground_window_title or "unknown"
        )
        platforms_str = (
            ", ".join(p.value for p in active_platforms)
            if active_platforms
            else self._settings.host_platform.value
        )
        context_text = (
            f"Dynamic OS Context Update:\n"
            f"- Foreground Process: {safe_proc}\n"
            f"- Foreground Window Title: {safe_title}\n"
            f"- Focus Guard Active: {focus_mode_active}\n"
            f"- Active Spokes: {platforms_str}"
        )
        if self._live_client.connected and not self._circuit_breaker.is_open:
            await self._live_client.send_context_update(system_instruction=context_text)
        return context_text

    async def trigger_manual_barge_in(self) -> bool:
        """Immediately halt playback and notify Gemini Live when active speech/tools exist."""
        if self._fsm.state in {VoiceState.MODEL_SPEAKING, VoiceState.ASYNC_TOOL_RUNNING}:
            self._fsm.trigger_barge_in(reason="explicit_barge_in")
            if self._live_client.connected and not self._circuit_breaker.is_open:
                await self._live_client.send_barge_in_signal()
            return True
        self._ring_buffer.flush()
        return False

    async def handle_user_audio_frame(
        self,
        frame_640b: bytes,
        *,
        origin: ConfirmationOrigin = ConfirmationOrigin.USER_MIC,
    ) -> bytes:
        """Process one 20 ms 16 kHz PCM capture frame through frontend, wake, VAD, and Live."""
        if len(frame_640b) != INPUT_FRAME_BYTES:
            raise ValueError(f"Expected {INPUT_FRAME_BYTES}-byte frame, got {len(frame_640b)}")

        ref_bytes = silence_frame(OUTPUT_FRAME_BYTES)
        conditioned = self._acoustic_frontend.process_frame(frame_640b, playback_ref=ref_bytes)

        if self._fsm.state == VoiceState.IDLE_WAKEWORD:
            det = self._wake_word.process_frame(conditioned)
            if det.detected:
                self._fsm.transition(VoiceState.LISTENING, reason=f"wake:{det.phrase or 'omni'}")
            return conditioned

        vad_event = self._vad.process_frame(conditioned)

        if self._fsm.state in {VoiceState.MODEL_SPEAKING, VoiceState.ASYNC_TOOL_RUNNING}:
            if vad_event.just_started or vad_event.speech_active:
                self._fsm.trigger_barge_in(reason="vad_barge_in")
                if self._live_client.connected and not self._circuit_breaker.is_open:
                    await self._live_client.send_barge_in_signal()
                await self._live_client.stream_audio_frame(
                    conditioned
                ) if self._live_client.connected and not self._circuit_breaker.is_open else None
            return conditioned

        if self._fsm.state in {VoiceState.LISTENING, VoiceState.FOLLOWUP_WINDOW} and (
            vad_event.just_started or vad_event.speech_active
        ):
            self._fsm.transition(VoiceState.STREAMING_AUDIO, reason="vad_speech_onset")

        if (
            self._fsm.state == VoiceState.STREAMING_AUDIO
            and self._live_client.connected
            and not self._circuit_breaker.is_open
        ):
            await self._live_client.stream_audio_frame(conditioned)

        if (
            self._fsm.state == VoiceState.STREAMING_AUDIO
            and vad_event.just_ended
            and origin in _TRUSTED_MIC_ORIGINS
        ):
            self._fsm.transition(VoiceState.FOLLOWUP_WINDOW, reason="vad_endpoint_reached")

        return conditioned

    async def handle_user_transcript(
        self,
        transcript: str,
        *,
        origin: ConfirmationOrigin = ConfirmationOrigin.USER_MIC,
    ) -> bool:
        """Process recognized speech/text: enforce sleep phrase and Tier-2 origin isolation."""
        if self._memory_store.is_initialized:
            await self._memory_store.append_turn(
                self._session_id,
                "user" if origin in _TRUSTED_MIC_ORIGINS else "untrusted_text",
                transcript,
                quarantine=origin not in _TRUSTED_MIC_ORIGINS,
            )

        if origin in _TRUSTED_MIC_ORIGINS and self._wake_word.matches_sleep_phrase(transcript):
            self._pending_challenge = None
            self._fsm.handle_sleep_phrase()
            return True

        pending = self._pending_challenge
        if pending is None:
            return False
        if pending.call_id in self._cancelled_call_ids:
            self._pending_challenge = None
            return False

        if _NEGATIVE_CANCEL_RE.search(transcript) and origin in _TRUSTED_MIC_ORIGINS:
            self._pending_challenge = None
            return False

        if not _AFFIRMATIVE_CONFIRM_RE.search(transcript):
            return False

        # CRITICAL SECURITY BOUNDARY: UNTRUSTED_TEXT or notifications NEVER authorize Tier-2!
        if origin not in _TRUSTED_MIC_ORIGINS:
            _LOGGER.warning(
                "orchestrator.blocked_tier2_untrusted_origin",
                origin=origin.value,
                tool_name=pending.tool_name,
            )
            # Evaluate with untrusted origin so PolicyEngine burns the nonce & audits injection!
            self._policy_engine.evaluate(
                PolicyEvaluationRequest(
                    tool_name=pending.tool_name,
                    args=pending.args,
                    platform=pending.platform,
                    session_id=self._session_id,
                    actor=pending.actor,
                    confirmation_nonce=pending.challenge.nonce,
                    confirmation_origin=origin,
                    foreground_process=pending.foreground_process,
                    foreground_window_title=pending.foreground_window_title,
                    resolved_target_label=pending.resolved_target_label,
                    target_app_allowlisted=pending.target_app_allowlisted,
                    target_may_have_unsaved_state=pending.target_may_have_unsaved_state,
                )
            )
            self._pending_challenge = None
            return False

        approved_args = dict(pending.args)
        approved_args["confirmationNonce"] = pending.challenge.nonce
        decision = self._policy_engine.evaluate(
            PolicyEvaluationRequest(
                tool_name=pending.tool_name,
                args=approved_args,
                platform=pending.platform,
                session_id=self._session_id,
                actor=pending.actor,
                confirmation_nonce=pending.challenge.nonce,
                confirmation_origin=origin,
                foreground_process=pending.foreground_process,
                foreground_window_title=pending.foreground_window_title,
                resolved_target_label=pending.resolved_target_label,
                target_app_allowlisted=pending.target_app_allowlisted,
                target_may_have_unsaved_state=pending.target_may_have_unsaved_state,
            )
        )
        self._pending_challenge = None
        if not decision.allowed or pending.call_id in self._cancelled_call_ids:
            return False

        envelope = await self._mcp_router.dispatch(
            call_id=f"{pending.call_id}_confirmed",
            platform=pending.platform,
            tool_name=pending.tool_name,
            arguments=approved_args,
            scheduling=SchedulingPolicy.WHEN_IDLE,
        )
        if pending.call_id in self._cancelled_call_ids:
            _LOGGER.info(
                "orchestrator.suppressed_cancelled_tier2_response",
                call_id=pending.call_id,
                tool_name=pending.tool_name,
            )
            return False
        if self._live_client.connected and not self._circuit_breaker.is_open:
            await self._live_client.send_tool_response(
                call_id=pending.call_id,
                name=pending.tool_name,
                result_dict=envelope.model_dump(by_alias=True, mode="json"),
                scheduling=envelope.scheduling,
            )
        return envelope.ok

    async def evaluate_and_dispatch(
        self,
        *,
        tool_name: str,
        args: dict[str, Any],
        platform: OsPlatform | None = None,
        actor: str | None = None,
        session_id: str | None = None,
        call_id: str | None = None,
        confirmation_nonce: str | None = None,
        confirmation_origin: ConfirmationOrigin = ConfirmationOrigin.SYSTEM,
        foreground_process: str | None = None,
        foreground_window_title: str | None = None,
        resolved_target_label: str | None = None,
    ) -> ToolResultEnvelope:
        """Synchronously enforce PolicyEngine BEFORE dispatching any tool via McpRouter."""
        target_platform = platform or self._settings.host_platform
        effective_session = session_id or self._session_id
        effective_actor = actor or self._live_client.active_model
        effective_call_id = call_id or f"call_{uuid.uuid4().hex[:12]}"
        fg_proc = (
            foreground_process if foreground_process is not None else self._foreground_process
        )
        fg_title = (
            foreground_window_title
            if foreground_window_title is not None
            else self._foreground_window_title
        )
        target_label = (
            resolved_target_label
            if resolved_target_label is not None
            else self._resolved_target_label
        )

        req = PolicyEvaluationRequest(
            tool_name=tool_name,
            args=args,
            platform=target_platform,
            session_id=effective_session,
            actor=effective_actor,
            confirmation_nonce=confirmation_nonce,
            confirmation_origin=confirmation_origin,
            foreground_process=fg_proc,
            foreground_window_title=fg_title,
            resolved_target_label=target_label,
            target_app_allowlisted=self._target_app_allowlisted,
            target_may_have_unsaved_state=self._target_may_have_unsaved_state,
        )
        decision = self._policy_engine.evaluate(req)

        if (
            decision.kind == PolicyDecisionKind.REQUIRE_NONCE
            and decision.challenge is not None
            and effective_call_id not in self._cancelled_call_ids
        ):
            self._pending_challenge = PendingTier2Challenge(
                challenge=decision.challenge,
                tool_name=tool_name,
                args=dict(args),
                platform=target_platform,
                call_id=effective_call_id,
                actor=effective_actor,
                foreground_process=fg_proc,
                foreground_window_title=fg_title,
                resolved_target_label=target_label,
                target_app_allowlisted=self._target_app_allowlisted,
                target_may_have_unsaved_state=self._target_may_have_unsaved_state,
            )

        if not decision.allowed:
            err_code = ToolErrorCode(
                decision.error_code or ToolErrorCode.POLICY_TIER_3_BLOCKED.value
            )
            return ToolResultEnvelope(
                ok=False,
                tool_name=tool_name,
                platform=target_platform,
                security_tier=decision.tier,
                scheduling=SchedulingPolicy.INTERRUPT,
                latency_ms=0.0,
                quarantined=False,
                data=None,
                error=ToolError(
                    code=err_code,
                    message=decision.reason,
                    retryable=decision.challenge is not None,
                    remediation_hint=(
                        "Speak confirmation within 15 seconds"
                        if decision.challenge is not None
                        else None
                    ),
                ),
                confirmation_challenge=decision.challenge,
            )

        spec = TOOL_REGISTRY.get(tool_name)
        return await self._mcp_router.dispatch(
            call_id=effective_call_id,
            platform=target_platform,
            tool_name=tool_name,
            arguments=args,
            scheduling=spec.default_scheduling if spec else SchedulingPolicy.WHEN_IDLE,
        )

    async def _run_proposed_tool_call(
        self,
        call_id: str,
        tool_name: str,
        args: dict[str, Any],
    ) -> None:
        try:
            envelope = await self.evaluate_and_dispatch(
                tool_name=tool_name,
                args=args,
                platform=self._settings.host_platform,
                actor=self._live_client.active_model,
                session_id=self._session_id,
                call_id=call_id,
            )
            if call_id in self._cancelled_call_ids:
                _LOGGER.info(
                    "orchestrator.suppressed_cancelled_tool_response",
                    call_id=call_id,
                    tool_name=tool_name,
                )
                return
            if self._live_client.connected and not self._circuit_breaker.is_open:
                await self._live_client.send_tool_response(
                    call_id=call_id,
                    name=tool_name,
                    result_dict=envelope.model_dump(by_alias=True, mode="json"),
                    scheduling=envelope.scheduling,
                )
        except asyncio.CancelledError:
            _LOGGER.info("orchestrator.tool_task_cancelled", call_id=call_id, tool_name=tool_name)
            return
        finally:
            self._tool_tasks.pop(call_id, None)

    def _cancel_tool_calls(self, call_ids: list[str]) -> None:
        for cid in call_ids:
            self._cancelled_call_ids.add(cid)
            self._mcp_router.cancel_tool_call(cid)
            self._mcp_router.cancel_tool_call(f"{cid}_confirmed")
            if (
                self._pending_challenge is not None
                and self._pending_challenge.call_id == cid
            ):
                self._pending_challenge = None
            task = self._tool_tasks.get(cid)
            if task is not None and not task.done():
                task.cancel()

    async def handle_live_message(self, msg: types.LiveServerMessage) -> None:
        """Process one LiveServerMessage: audio, transcripts, resumption, tools, cancellations."""
        if msg.session_resumption_update is not None:
            await self._session_manager.persist_resumption_update(
                self._session_id,
                msg.session_resumption_update,
                model_name=self._live_client.active_model,
            )

        if msg.tool_call_cancellation is not None and msg.tool_call_cancellation.ids:
            self._cancel_tool_calls(list(msg.tool_call_cancellation.ids))
            if self._fsm.state == VoiceState.ASYNC_TOOL_RUNNING:
                self._fsm.trigger_barge_in(reason="tool_call_cancellation")

        if msg.tool_call is not None and msg.tool_call.function_calls:
            if self._fsm.state in {VoiceState.STREAMING_AUDIO, VoiceState.MODEL_SPEAKING}:
                self._fsm.transition(VoiceState.ASYNC_TOOL_RUNNING, reason="non_blocking_tool_call")
            for fn_call in msg.tool_call.function_calls:
                fn_name = fn_call.name or ""
                if not fn_name:
                    continue
                call_id = fn_call.id or f"call_{int(time.time() * 1000)}_{len(self._tool_tasks)}"
                args = dict(fn_call.args or {})
                task = asyncio.create_task(
                    self._run_proposed_tool_call(call_id, fn_name, args)
                )
                self._tool_tasks[call_id] = task

        sc = msg.server_content
        if sc is not None:
            if sc.interrupted:
                await self.trigger_manual_barge_in()
            if sc.input_transcription is not None and sc.input_transcription.text:
                await self.handle_user_transcript(
                    sc.input_transcription.text,
                    origin=ConfirmationOrigin.USER_MIC,
                )
            if sc.model_turn is not None and sc.model_turn.parts:
                wrote_audio = False
                for part in sc.model_turn.parts:
                    if part.inline_data is not None and part.inline_data.data:
                        self._ring_buffer.write(bytes(part.inline_data.data))
                        wrote_audio = True
                if wrote_audio and self._fsm.state in {
                    VoiceState.STREAMING_AUDIO,
                    VoiceState.ASYNC_TOOL_RUNNING,
                }:
                    self._fsm.transition(VoiceState.MODEL_SPEAKING, reason="server_audio_chunk")
            if sc.turn_complete and self._fsm.state in {
                VoiceState.MODEL_SPEAKING,
                VoiceState.STREAMING_AUDIO,
            }:
                self._fsm.transition(VoiceState.FOLLOWUP_WINDOW, reason="turn_complete")

    async def handle_offline_voice_turn(
        self,
        *,
        pcm_audio: bytes | None = None,
        transcript: str | None = None,
        origin: ConfirmationOrigin = ConfirmationOrigin.USER_MIC,
    ) -> OfflineTurnResult:
        """Execute a complete local Whisper -> Ollama -> PolicyEngine -> MCP -> Piper turn."""
        result = await self._circuit_breaker.execute_offline_turn(
            pcm_audio=pcm_audio,
            transcript_override=transcript,
            platform=self._settings.host_platform,
            policy_engine=self._policy_engine,
            mcp_router=self._mcp_router,
            session_id=self._session_id,
            foreground_process=self._foreground_process,
            foreground_window_title=self._foreground_window_title,
            confirmation_origin=origin,
        )
        if result.tts_pcm_24khz:
            self._ring_buffer.write(result.tts_pcm_24khz)
        return result
