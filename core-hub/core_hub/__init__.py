"""OMNI-VOICE Core Hub: FastAPI hub, Gemini Live client, MCP router, and fallback."""

from core_hub.app import create_app
from core_hub.config import (
    HubSettings,
    VoiceMode,
    detect_host_platform,
    load_clean_env,
    validate_live_model_id,
)
from core_hub.key_manager import (
    ApiKeyManager,
    FailoverOutcome,
    KeyHealthSnapshot,
    KeyHealthState,
    KeyProbeOutcome,
    build_genai_client,
    mask_api_key,
)
from core_hub.live_client import LiveAsyncSessionProtocol, LiveSessionClient
from core_hub.mcp_router import (
    LocalInProcessTransport,
    McpRouter,
    McpSpokeTransport,
    ReverseMcpSessionTransport,
    StdioMcpSpokeClient,
    StreamableHttpMcpClient,
)
from core_hub.memory_store import (
    AsyncSQLiteMemoryStore,
    EphemeralTokenRecord,
    SessionResumptionRecord,
    TurnRecord,
)
from core_hub.model_router import (
    AdaptiveModelRouter,
    ModelCapability,
    ModelHealthSnapshot,
    ModelSelectionDecision,
)
from core_hub.offline_fallback import (
    CircuitState,
    FasterWhisperSttBackend,
    KokoroOnnxTtsBackend,
    LocalLlmBackend,
    OfflineCircuitBreaker,
    OfflineLlmDecision,
    OfflineTurnResult,
    OllamaLlmBackend,
    PiperTtsBackend,
    SherpaOnnxSttBackend,
    SherpaOnnxTtsBackend,
    SttBackend,
    TtsBackend,
    UnifiedOfflineSttBackend,
    UnifiedOfflineTtsBackend,
)
from core_hub.orchestrator import OmniOrchestrator, PendingTier2Challenge
from core_hub.session_manager import RttHealthSnapshot, SessionResilienceManager
from core_hub.version import get_app_version, resolve_app_version

__all__ = [
    "AdaptiveModelRouter",
    "ApiKeyManager",
    "AsyncSQLiteMemoryStore",
    "CircuitState",
    "EphemeralTokenRecord",
    "FailoverOutcome",
    "FasterWhisperSttBackend",
    "HubSettings",
    "KeyHealthSnapshot",
    "KeyHealthState",
    "KeyProbeOutcome",
    "KokoroOnnxTtsBackend",
    "LiveAsyncSessionProtocol",
    "LiveSessionClient",
    "LocalInProcessTransport",
    "LocalLlmBackend",
    "McpRouter",
    "McpSpokeTransport",
    "ModelCapability",
    "ModelHealthSnapshot",
    "ModelSelectionDecision",
    "OfflineCircuitBreaker",
    "OfflineLlmDecision",
    "OfflineTurnResult",
    "OllamaLlmBackend",
    "OmniOrchestrator",
    "PendingTier2Challenge",
    "PiperTtsBackend",
    "ReverseMcpSessionTransport",
    "RttHealthSnapshot",
    "SessionResilienceManager",
    "SessionResumptionRecord",
    "SherpaOnnxSttBackend",
    "SherpaOnnxTtsBackend",
    "StdioMcpSpokeClient",
    "StreamableHttpMcpClient",
    "SttBackend",
    "TtsBackend",
    "TurnRecord",
    "UnifiedOfflineSttBackend",
    "UnifiedOfflineTtsBackend",
    "VoiceMode",
    "build_genai_client",
    "create_app",
    "detect_host_platform",
    "get_app_version",
    "load_clean_env",
    "mask_api_key",
    "resolve_app_version",
    "validate_live_model_id",
]
