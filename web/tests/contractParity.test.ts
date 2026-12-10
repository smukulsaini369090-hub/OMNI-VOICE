import { readFileSync } from "node:fs";
import { resolve } from "node:path";
import { describe, expect, it } from "vitest";
import {
  OS_SPOKES,
  RELEASE_LINKS,
  ROUTINE_SCENARIOS,
  SECURITY_EXAMPLES,
} from "../src/data/omniData";
import {
  ConfirmationChallengeSchema,
  MCP_PROTOCOL_VERSION,
  McpStreamableHttpHeadersSchema,
  SchemasDocumentSchema,
  ToolResultEnvelopeSchema,
} from "../src/lib/mcpContracts";

function loadCanonicalSchemas(): unknown {
  const schemasPath = resolve(process.cwd(), "..", "SCHEMAS.json");
  return JSON.parse(readFileSync(schemasPath, "utf-8")) as unknown;
}

describe("SCHEMAS.json <-> TypeScript Zod contract parity", () => {
  it("validates all 21 canonical MCP 2025-03-26 tools and transport guards", () => {
    const raw = loadCanonicalSchemas();
    const parsed = SchemasDocumentSchema.parse(raw);

    expect(parsed.mcpProtocolVersion).toBe(MCP_PROTOCOL_VERSION);
    expect(parsed.tools).toHaveLength(21);
    expect(parsed.transports.remote.endpoint).toBe("/mcp");
    expect(parsed.transports.remote.legacySseBanned).toBe(true);

    const allowedSet = new Set(parsed.geminiLiveIntegration.allowedModels);
    for (const banned of parsed.geminiLiveIntegration.bannedModels) {
      expect(allowedSet.has(banned)).toBe(false);
    }

    const toolNames = new Set(parsed.tools.map((t) => t.name));
    expect(toolNames.size).toBe(21);
    for (const example of SECURITY_EXAMPLES) {
      const invokedTool = example.command.split("(")[0];
      expect(toolNames.has(invokedTool)).toBe(true);
    }
    for (const scenario of ROUTINE_SCENARIOS) {
      for (const step of scenario.steps) {
        expect(toolNames.has(step.toolName)).toBe(true);
      }
    }
    const pkgJson = JSON.parse(readFileSync(resolve(process.cwd(), "package.json"), "utf-8")) as {
      version: string;
    };
    expect(parsed.version).toBe("1.0.0");
    expect(OS_SPOKES.map((s) => s.id)).toEqual(["windows", "android", "macos", "linux"]);
    expect(RELEASE_LINKS.version).toBe(pkgJson.version);
  });

  it("enforces strict ToolResultEnvelope, ConfirmationChallenge, and HTTP headers", () => {
    const challenge = ConfirmationChallengeSchema.parse({
      nonce: "abcd1234efgh5678",
      actionDigest: "a".repeat(64),
      toolName: "system.power",
      summary: "Lock workstation",
      expiresAtEpochMs: 1_765_000_000_000,
      ttlSeconds: 15,
    });
    const envelope = ToolResultEnvelopeSchema.parse({
      ok: false,
      toolName: "system.power",
      platform: "windows",
      securityTier: "TIER_2",
      scheduling: "INTERRUPT",
      latencyMs: 1.25,
      quarantined: false,
      data: null,
      error: {
        code: "POLICY_TIER_2_REQUIRED",
        message: "Voice confirmation required",
        retryable: true,
        remediationHint: "Speak confirmation word",
      },
      confirmationChallenge: challenge,
    });
    expect(envelope.ok).toBe(false);
    expect(envelope.error?.code).toBe("POLICY_TIER_2_REQUIRED");

    const badProtocol = McpStreamableHttpHeadersSchema.safeParse({
      Authorization: "Bearer secret-token",
      "Content-Type": "application/json",
      Accept: "application/json, text/event-stream",
      "MCP-Protocol-Version": "2024-11-05",
    });
    expect(badProtocol.success).toBe(false);
  });
});
