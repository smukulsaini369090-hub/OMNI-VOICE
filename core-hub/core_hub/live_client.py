"""Async google-genai Live API client wrapper for gemini-3.8-live models."""

from __future__ import annotations

import asyncio
import contextlib
from collections.abc import AsyncIterator, Callable
from contextlib import AbstractAsyncContextManager
from typing import Any, Protocol, cast, runtime_checkable

import structlog
from audio_pipeline.wire_spec import INPUT_MIME_TYPE, validate_input_frame
from google import genai
from google.genai import types
from shared_contracts.security_types import BANNED_LIVE_MODELS, SchedulingPolicy

from core_hub.config import HubSettings, validate_live_model_id
from core_hub.key_manager import ApiKeyManager, build_genai_client, mask_api_key
from core_hub.model_router import AdaptiveModelRouter
from core_hub.session_manager import SessionResilienceManager

_LOGGER = structlog.get_logger(__name__)


@runtime_checkable
class LiveAsyncSessionProtocol(Protocol):
    """Protocol matching verified google.genai.live.AsyncSession methods."""

    async def send_context_update(
        self,
        *,
        system_instruction: Any = None,
        tools: Any = None,
    ) -> None: ...

    async def send_tool_response(self, *, function_responses: Any) -> None: ...

    async def send_realtime_input(
        self,
        *,
        audio: Any = None,
        video: Any = None,
        text: Any = None,
        activity_start: Any = None,
        activity_end: Any = None,
        audio_stream_end: Any = None,
    ) -> None: ...

    async def send_client_content(
        self,
        *,
        turns: Any = None,
        turn_complete: bool = True,
    ) -> None: ...

    def receive(self) -> AsyncIterator[types.LiveServerMessage]: ...

    async def close(self) -> None: ...


SessionConnectorFactory = Callable[
    [str, types.LiveConnectConfig],
    AbstractAsyncContextManager[LiveAsyncSessionProtocol],
]


def _to_sdk_scheduling(
    scheduling: SchedulingPolicy | types.FunctionResponseScheduling,
) -> types.FunctionResponseScheduling:
    if isinstance(scheduling, types.FunctionResponseScheduling):
        return scheduling
    mapping = {
        SchedulingPolicy.INTERRUPT: types.FunctionResponseScheduling.INTERRUPT,
        SchedulingPolicy.WHEN_IDLE: types.FunctionResponseScheduling.WHEN_IDLE,
        SchedulingPolicy.SILENT: types.FunctionResponseScheduling.SILENT,
    }
    return mapping[scheduling]


class LiveSessionClient:
    """Native bidirectional Speech-to-Speech client around google-genai AsyncSession."""

    def __init__(
        self,
        settings: HubSettings,
        *,
        session_manager: SessionResilienceManager | None = None,
        key_manager: ApiKeyManager | None = None,
        model_router: AdaptiveModelRouter | None = None,
        genai_client: genai.Client | None = None,
        connector_factory: SessionConnectorFactory | None = None,
    ) -> None:
        self._settings = settings
        self._session_manager = session_manager or SessionResilienceManager(settings)
        self._key_manager = key_manager
        self._model_router = model_router
        self._genai_client = genai_client
        self._owns_genai_client = genai_client is None
        self._client_for_key: str | None = None
        self._connector_factory = connector_factory

        self._active_model: str = validate_live_model_id(settings.primary_model)
        self._session_id: str = "default"
        self._extended_thinking: bool = False
        self._google_search_enabled: bool = True
        self._last_extra_tools: list[types.Tool] | None = None
        self._session: LiveAsyncSessionProtocol | None = None
        self._exit_stack: contextlib.AsyncExitStack | None = None
        self._connect_lock = asyncio.Lock()

    @property
    def active_model(self) -> str:
        """Return currently selected/active Gemini Live model identifier."""
        return self._active_model

    @property
    def connected(self) -> bool:
        """Return True when an active Live AsyncSession is open."""
        return self._session is not None

    @property
    def session_id(self) -> str:
        """Return current logical session identifier."""
        return self._session_id

    def _resolve_active_api_key(self) -> str | None:
        if self._key_manager is not None:
            return self._key_manager.get_active_key()
        return self._settings.gemini_api_key

    async def _close_owned_genai_client(self) -> None:
        if not self._owns_genai_client or self._genai_client is None:
            return
        client = self._genai_client
        self._genai_client = None
        self._client_for_key = None
        aio_obj = getattr(client, "aio", None)
        if aio_obj is not None and hasattr(aio_obj, "aclose"):
            with contextlib.suppress(Exception):
                await asyncio.wait_for(aio_obj.aclose(), timeout=1.0)
        if hasattr(client, "close"):
            with contextlib.suppress(Exception):
                client.close()

    async def _get_or_create_genai_client_async(self, api_key: str | None = None) -> genai.Client:
        selected = api_key if api_key is not None else self._resolve_active_api_key()
        if not self._owns_genai_client and self._genai_client is not None:
            return self._genai_client
        if selected is None:
            await self._close_owned_genai_client()
            raise RuntimeError("No healthy Gemini API key available to create Live client")
        if self._genai_client is not None and self._client_for_key == selected:
            return self._genai_client
        await self._close_owned_genai_client()
        self._genai_client = build_genai_client(selected)
        self._client_for_key = selected
        return self._genai_client

    def _get_or_create_genai_client(self, api_key: str | None = None) -> genai.Client:
        selected = api_key if api_key is not None else self._resolve_active_api_key()
        if not self._owns_genai_client and self._genai_client is not None:
            return self._genai_client
        if selected is None:
            raise RuntimeError("No healthy Gemini API key available to create Live client")
        if self._genai_client is not None and self._client_for_key == selected:
            return self._genai_client
        self._genai_client = build_genai_client(selected)
        self._client_for_key = selected
        return self._genai_client

    @staticmethod
    def is_grounding_quota_error(exc: BaseException) -> bool:
        """Return True if an exception indicates Live 1011/Search-grounding quota rejection."""
        upper = str(exc).upper()
        if "RESOURCE_EXHAUSTED" in upper or getattr(exc, "code", None) == 429:
            return False
        if getattr(exc, "code", None) == 1011:
            return True
        if "1011" in upper and ("QUOTA" in upper or "GOOGLE_SEARCH" in upper or "NONE" in upper):
            return True
        return "GOOGLE_SEARCH" in upper and ("UNSUPPORTED" in upper or "QUOTA" in upper)

    def downgrade_google_search(self) -> bool:
        """Disable GoogleSearch grounding after 1011 quota rejection; return True if flipped."""
        if not self._google_search_enabled:
            return False
        self._google_search_enabled = False
        _LOGGER.warning("live_client.grounding_downgraded_for_quota")
        return True

    @staticmethod
    def is_session_expired_error(exc: BaseException) -> bool:
        """Return True if Gemini Live rejected an expired/unknown session resumption handle."""
        upper = str(exc).upper()
        code = getattr(exc, "code", None)
        if code == 1008 and any(
            tok in upper
            for tok in ("SESSION", "NOT FOUND", "EXPIRED", "RESUMPTION", "HANDLE")
        ):
            return True
        return "SESSION NOT FOUND OR EXPIRED" in upper or (
            "1008" in upper
            and (
                "BIDIGENERATECONTENT SESSION NOT FOUND" in upper
                or "REQUESTED ENTITY WAS NOT FOUND" in upper
                or "HANDLE" in upper
            )
        )

    @staticmethod
    def _is_model_not_found_error(exc: BaseException, status_code: int | None) -> bool:
        upper = str(exc).upper()
        if getattr(exc, "code", None) == 1008:
            return False
        return (
            status_code == 404
            or "MODEL_NOT_FOUND" in upper
            or ("NOT FOUND" in upper and "SESSION" not in upper and "ENTITY" not in upper)
        )

    @staticmethod
    def _is_key_or_quota_error(exc: BaseException, status_code: int | None) -> bool:
        if status_code in (401, 403, 429):
            return True
        upper = str(exc).upper()
        return any(
            tok in upper
            for tok in (
                "API_KEY_INVALID",
                "API KEY NOT VALID",
                "ACCESS_TOKEN_TYPE_UNSUPPORTED",
                "PERMISSION_DENIED",
                "UNAUTHENTICATED",
                "RESOURCE_EXHAUSTED",
                "RATE_LIMIT",
                "QUOTA",
            )
        )

    @staticmethod
    def _is_non_retryable_connect_error(exc: BaseException) -> bool:
        status_code = getattr(exc, "code", None)
        if not isinstance(status_code, int):
            status_code = getattr(exc, "status_code", None)
        if status_code in (400, 401, 403, 404, 429, 1008, 1011):
            return True
        upper = str(exc).upper()
        return any(
            tok in upper
            for tok in (
                "API_KEY_INVALID",
                "MODEL_NOT_FOUND",
                "RESOURCE_EXHAUSTED",
                "PERMISSION_DENIED",
                "UNAUTHENTICATED",
            )
        )

    def _validate_runtime_model(self, model: str) -> str:
        cleaned = model.strip()
        if cleaned in BANNED_LIVE_MODELS:
            return validate_live_model_id(cleaned)
        if self._model_router is not None and self._model_router.is_runtime_allowed(cleaned):
            return cleaned
        return validate_live_model_id(cleaned)

    async def _open_connector_async(
        self,
        model: str,
        config: types.LiveConnectConfig,
        *,
        api_key: str | None = None,
    ) -> AbstractAsyncContextManager[LiveAsyncSessionProtocol]:
        validated_model = self._validate_runtime_model(model)
        if self._connector_factory is not None:
            return self._connector_factory(validated_model, config)
        client = await self._get_or_create_genai_client_async(api_key=api_key)
        return client.aio.live.connect(model=validated_model, config=config)

    def _require_session(self) -> LiveAsyncSessionProtocol:
        if self._session is None:
            raise RuntimeError("LiveSessionClient is not connected; call connect() first")
        return self._session

    async def connect(
        self,
        *,
        session_id: str = "default",
        extended_thinking: bool = False,
        system_instruction: str | None = None,
        extra_tools: list[types.Tool] | None = None,
    ) -> None:
        """Open stateful WSS Live session with adaptive model routing & multi-key failover."""
        async with self._connect_lock:
            await self._close_locked()
            self._last_extra_tools = list(extra_tools) if extra_tools is not None else None
            max_attempts = 5 if (self._key_manager or self._model_router) else 2
            last_exc: Exception | None = None
            cleared_resumption = False

            for _attempt in range(max_attempts):
                if self._model_router is not None:
                    selection = await self._model_router.select_best_model(
                        complex_workflow=extended_thinking
                    )
                    if selection.is_offline_ollama:
                        raise RuntimeError(
                            f"Cloud Live unavailable ({selection.reason}); offline fallback active"
                        )
                    target_model = self._validate_runtime_model(selection.model_id)
                else:
                    target_model = validate_live_model_id(
                        self._settings.escalation_model
                        if extended_thinking
                        else self._settings.primary_model
                    )

                active_key = self._resolve_active_api_key()
                supports_think = (
                    self._model_router.supports_thinking(target_model)
                    if self._model_router is not None
                    else (extended_thinking or "extended-thinking" in target_model.lower())
                )
                config = await self._session_manager.build_live_config_for_session(
                    session_id,
                    system_instruction=system_instruction,
                    extended_thinking=extended_thinking,
                    include_thinking_config=supports_think,
                    include_google_search=self._google_search_enabled,
                    extra_tools=self._last_extra_tools,
                    target_model=target_model,
                )

                async def _attempt_connect(
                    _model: str = target_model,
                    _cfg: types.LiveConnectConfig = config,
                    _key: str | None = active_key,
                ) -> LiveAsyncSessionProtocol:
                    stack = contextlib.AsyncExitStack()
                    try:
                        cm = await self._open_connector_async(_model, _cfg, api_key=_key)
                        sess = await stack.enter_async_context(cm)
                    except Exception:
                        await stack.aclose()
                        raise
                    self._exit_stack = stack
                    return sess

                try:
                    session = await self._session_manager.execute_with_reconnect(
                        _attempt_connect,
                        should_retry=lambda err: (
                            not self.is_grounding_quota_error(err)
                            and not self.is_session_expired_error(err)
                            and not self._is_non_retryable_connect_error(err)
                        ),
                    )
                except Exception as exc:
                    last_exc = exc
                    if not cleared_resumption and self.is_session_expired_error(exc):
                        cleared_resumption = True
                        _LOGGER.warning("live_client.clearing_expired_resumption_handle")
                        await self._session_manager.clear_resumption_handle(session_id)
                        continue
                    if (
                        self.is_grounding_quota_error(exc)
                        and self.downgrade_google_search()
                    ):
                        continue
                    status_code = getattr(exc, "code", None)
                    if not isinstance(status_code, int):
                        status_code = getattr(exc, "status_code", None)
                    err_str = f"{type(exc).__name__}: {exc}"
                    is_model_404 = self._is_model_not_found_error(exc, status_code)
                    is_key_err = self._is_key_or_quota_error(exc, status_code)

                    if is_model_404:
                        if self._model_router is not None:
                            self._model_router.record_turn_outcome(
                                target_model,
                                status_code=404,
                                error=err_str,
                            )
                        # Rotate among healthy keys without putting current key on cooldown
                        if self._key_manager is not None:
                            self._key_manager.advance_active_key()
                        continue

                    if is_key_err and self._key_manager is not None and active_key is not None:
                        fail_outcome = self._key_manager.report_failure(
                            active_key,
                            status_code=status_code if isinstance(status_code, int) else None,
                            exc=exc,
                        )
                        if fail_outcome.all_keys_exhausted:
                            if self._model_router is not None:
                                self._model_router.record_turn_outcome(
                                    target_model,
                                    status_code=status_code
                                    if isinstance(status_code, int)
                                    else None,
                                    error=err_str,
                                )
                            if self._model_router is None:
                                raise
                        continue

                    if self._model_router is not None:
                        self._model_router.record_turn_outcome(
                            target_model,
                            status_code=status_code if isinstance(status_code, int) else None,
                            error=err_str,
                        )
                    if self._key_manager is not None and active_key is not None:
                        fail_outcome = self._key_manager.report_failure(
                            active_key,
                            status_code=status_code if isinstance(status_code, int) else None,
                            exc=exc,
                        )
                        if fail_outcome.all_keys_exhausted and self._model_router is None:
                            raise
                        continue
                    if self._model_router is not None:
                        continue
                    raise

                if self._key_manager is not None and active_key is not None:
                    self._key_manager.report_success(active_key)
                if self._model_router is not None:
                    self._model_router.record_turn_outcome(target_model)

                self._session = session
                self._session_id = session_id
                self._active_model = target_model
                self._extended_thinking = extended_thinking
                _LOGGER.info(
                    "live_client.connected",
                    session_id=session_id,
                    model=target_model,
                    key=mask_api_key(active_key) if active_key else "env_or_factory",
                )
                return

            if last_exc is not None:
                raise last_exc
            raise RuntimeError("Unable to open Live session with configured keys and models")

    async def _close_locked(self) -> None:
        self._session = None
        if self._exit_stack is not None:
            stack = self._exit_stack
            self._exit_stack = None
            with contextlib.suppress(TimeoutError, BaseException):
                await asyncio.wait_for(stack.aclose(), timeout=0.6)

    async def close(self) -> None:
        """Close the active Live session and owned HTTP clients cleanly."""
        async with self._connect_lock:
            await self._close_locked()
            await self._close_owned_genai_client()

    async def stream_audio_frame(self, frame_640b: bytes) -> None:
        """Stream one deterministic 20 ms 16 kHz mono PCM frame (640 bytes) to Gemini Live."""
        validate_input_frame(frame_640b)
        session = self._require_session()
        await session.send_realtime_input(
            audio=types.Blob(data=frame_640b, mime_type=INPUT_MIME_TYPE)
        )

    async def stream_vision_jpeg(self, jpeg_bytes: bytes) -> bool:
        """Stream an active-window privacy-cleared JPEG frame to Gemini Live."""
        if not jpeg_bytes:
            raise ValueError("jpeg_bytes must not be empty")
        session = self._require_session()
        blob = types.Blob(data=jpeg_bytes, mime_type="image/jpeg")
        try:
            await session.send_realtime_input(video=blob)
            return True
        except TypeError:
            await cast(Any, session).send_realtime_input(media=blob)
            return True

    async def send_context_update(
        self,
        *,
        system_instruction: str | None = None,
        tools: list[types.Tool] | None = None,
    ) -> None:
        """Send BidiGenerateContentContextUpdate mid-session without reconnecting."""
        session = self._require_session()
        await session.send_context_update(
            system_instruction=system_instruction,
            tools=tools,
        )

    async def send_tool_response(
        self,
        call_id: str,
        name: str,
        result_dict: dict[str, Any],
        scheduling: SchedulingPolicy | types.FunctionResponseScheduling = (
            SchedulingPolicy.WHEN_IDLE
        ),
        *,
        parts: list[types.FunctionResponsePart] | None = None,
    ) -> None:
        """Send a non-blocking FunctionResponse with explicit scheduling semantics."""
        session = self._require_session()
        fn_response = types.FunctionResponse(
            id=call_id,
            name=name,
            response=result_dict,
            scheduling=_to_sdk_scheduling(scheduling),
            parts=parts,
        )
        await session.send_tool_response(function_responses=[fn_response])

    async def send_barge_in_signal(self) -> None:
        """Signal user speech interruption immediately over the Live realtime stream."""
        session = self._require_session()
        await session.send_realtime_input(activity_start=types.ActivityStart())

    async def send_text_turn(self, text: str, *, turn_complete: bool = True) -> None:
        """Send a discrete client text turn to the active Live session."""
        session = self._require_session()
        content = types.Content(role="user", parts=[types.Part(text=text)])
        await session.send_client_content(turns=content, turn_complete=turn_complete)

    async def switch_model_for_complexity(
        self,
        extended_thinking: bool,
        *,
        system_instruction: str | None = None,
    ) -> str:
        """Switch cleanly to fast/thinking Live model while preserving extra_tools."""
        if self._model_router is not None:
            decision = await self._model_router.select_best_model(
                complex_workflow=extended_thinking
            )
            target_model = (
                self._validate_runtime_model(decision.model_id)
                if not decision.is_offline_ollama
                else validate_live_model_id(
                    self._settings.escalation_model
                    if extended_thinking
                    else self._settings.primary_model
                )
            )
        else:
            target_model = validate_live_model_id(
                self._settings.escalation_model
                if extended_thinking
                else self._settings.primary_model
            )
        if self.connected and self._active_model == target_model:
            return target_model
        await self.connect(
            session_id=self._session_id,
            extended_thinking=extended_thinking,
            system_instruction=system_instruction,
            extra_tools=self._last_extra_tools,
        )
        return self._active_model

    async def receive_events(
        self,
        *,
        continuous: bool = False,
    ) -> AsyncIterator[types.LiveServerMessage]:
        """Yield LiveServerMessage frames while persisting SessionResumptionUpdates."""
        session = self._require_session()
        try:
            while True:
                yielded = False
                async for msg in session.receive():
                    yielded = True
                    if msg.session_resumption_update is not None:
                        await self._session_manager.persist_resumption_update(
                            self._session_id,
                            msg.session_resumption_update,
                            model_name=self._active_model,
                        )
                    yield msg
                if not continuous or not yielded or self._session is not session:
                    break
        finally:
            if continuous and self._session is session:
                async with self._connect_lock:
                    if self._session is session:
                        await self._close_locked()
