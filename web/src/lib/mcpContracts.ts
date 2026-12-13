import { z } from "zod";

export const MCP_PROTOCOL_VERSION = "2025-03-26" as const;

export const SecurityTierSchema = z.enum(["TIER_1", "TIER_2", "TIER_3"]);
export type SecurityTier = z.infer<typeof SecurityTierSchema>;

export const SchedulingPolicySchema = z.enum(["INTERRUPT", "WHEN_IDLE", "SILENT"]);
export type SchedulingPolicy = z.infer<typeof SchedulingPolicySchema>;

export const OsPlatformSchema = z.enum(["windows", "android", "macos", "linux"]);
export type OsPlatform = z.infer<typeof OsPlatformSchema>;

export const ToolErrorCodeSchema = z.enum([
  "VALIDATION_ERROR",
  "PERMISSION_REQUIRED",
  "PRIVACY_REDACTED",
  "POLICY_TIER_2_REQUIRED",
  "POLICY_TIER_3_BLOCKED",
  "NONCE_INVALID_OR_EXPIRED",
  "TARGET_NOT_FOUND",
  "TIMEOUT",
  "UNSUPPORTED_ON_PLATFORM",
  "INTERNAL_ERROR",
]);
export type ToolErrorCode = z.infer<typeof ToolErrorCodeSchema>;

export const ToolErrorSchema = z
  .object({
    code: ToolErrorCodeSchema,
    message: z.string().max(1000),
    retryable: z.boolean(),
    remediationHint: z.string().max(512).nullable().optional(),
  })
  .strict();
export type ToolError = z.infer<typeof ToolErrorSchema>;

export const ConfirmationChallengeSchema = z
  .object({
    nonce: z.string().min(16).max(128),
    actionDigest: z.string().regex(/^[a-f0-9]{64}$/),
    toolName: z.string().min(1),
    summary: z.string().max(512),
    expiresAtEpochMs: z.number().int().min(0),
    ttlSeconds: z.literal(15),
  })
  .strict();
export type ConfirmationChallenge = z.infer<typeof ConfirmationChallengeSchema>;

export const ToolResultEnvelopeSchema = z
  .object({
    ok: z.boolean(),
    toolName: z.string().min(1),
    platform: OsPlatformSchema,
    securityTier: SecurityTierSchema,
    scheduling: SchedulingPolicySchema,
    latencyMs: z.number().min(0),
    quarantined: z.boolean(),
    data: z.record(z.string(), z.unknown()).nullable().optional(),
    error: ToolErrorSchema.nullable().optional(),
    confirmationChallenge: ConfirmationChallengeSchema.nullable().optional(),
  })
  .strict();
export type ToolResultEnvelope = z.infer<typeof ToolResultEnvelopeSchema>;

export const JsonRpcRequestSchema = z
  .object({
    jsonrpc: z.literal("2.0"),
    id: z.union([z.string(), z.number().int()]),
    method: z.string().min(1).max(128),
    params: z.record(z.string(), z.unknown()),
  })
  .strict();

export const McpStreamableHttpHeadersSchema = z
  .object({
    Authorization: z.string().regex(/^Bearer .+/),
    "Content-Type": z.literal("application/json"),
    Accept: z.enum(["application/json, text/event-stream", "application/json"]),
    "MCP-Protocol-Version": z.literal(MCP_PROTOCOL_VERSION),
    "Mcp-Session-Id": z.string().min(8).max(128).optional(),
  })
  .strict();

export const CanonicalToolSpecSchema = z
  .object({
    name: z.string().min(1),
    description: z.string().min(1),
    securityTier: SecurityTierSchema,
    conditionalTierRules: z.string().optional(),
    nonBlocking: z.boolean(),
    defaultScheduling: SchedulingPolicySchema,
    timeoutMs: z.number().int().positive(),
    idempotent: z.boolean(),
    inputSchema: z.record(z.string(), z.unknown()),
    outputSchema: z.record(z.string(), z.unknown()),
  })
  .passthrough();

export const SchemasDocumentSchema = z
  .object({
    version: z.string().min(1),
    mcpProtocolVersion: z.literal(MCP_PROTOCOL_VERSION),
    transports: z.object({
      local: z.object({
        type: z.literal("stdio"),
        framing: z.literal("newline-delimited-json-rpc-2.0"),
        stderrForLogs: z.literal(true),
      }),
      remote: z.object({
        type: z.literal("streamable_http"),
        endpoint: z.literal("/mcp"),
        requiredHeaders: z.array(z.string()),
        sessionHeader: z.literal("Mcp-Session-Id"),
        tlsMinVersion: z.literal("1.3"),
        legacySseBanned: z.literal(true),
      }),
    }),
    geminiLiveIntegration: z.object({
      defaultFunctionBehavior: z.literal("NON_BLOCKING"),
      schedulingPolicies: z.array(SchedulingPolicySchema).min(3),
      allowedModels: z.array(z.string().min(1)).min(1),
      bannedModels: z.array(z.string().min(1)).min(1),
    }),
    tools: z.array(CanonicalToolSpecSchema).length(21),
  })
  .passthrough();

export const HubHealthPayloadSchema = z
  .object({
    fsmState: z.string().optional(),
    localOnly: z.boolean().optional(),
    activeModel: z.string().optional(),
  })
  .passthrough();
export type HubHealthPayload = z.infer<typeof HubHealthPayloadSchema>;
