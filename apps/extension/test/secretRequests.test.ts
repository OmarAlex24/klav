import { afterEach, describe, expect, it } from "vitest";
import type { SecretRequestCard, SecretRequestSandbox } from "../src/shared/protocol";
import { fromSandbox, fulfillInput, secretRequestHeader, suggester } from "../src/ui/secretRequests";
import { useLocale } from "./setup";

const own: SecretRequestCard = {
  id: "sr1",
  status: "pending",
  agent_id: "a1",
  agent: "claude-code",
  mode: "create",
  reason: "the tests need it",
  created_at: 0,
  expires_at: 900_000,
  proposal_digest: "00",
  proposal: {
    v: 1,
    mode: "create",
    kind: "api_key",
    title: "OpenAI",
    field: "api_key",
    proxy_proposal: {
      profile: "openai",
      upstream: "api.openai.com",
      header: "Authorization",
      prefix: "Bearer ",
      methods: ["GET", "POST"],
      path_prefixes: ["/v1/"],
    },
  } as unknown as SecretRequestCard["proposal"],
};

/** The sandbox as klavd's verified log shows it. */
const sandbox: SecretRequestSandbox = {
  sandbox_id: "ad1e2f3a-4b5c-4d6e-7f8a-9b0c1d2e3f4a",
  label: "chat-123",
  issuer_id: "a41c9e07-58b2-4d36-9e1f-0c7b3a5d2e84",
  issuer: "t3code",
  status: "active",
  live: true,
  expires_at: 9_000_000,
};

/** A credential proxy raised it for its sandbox (ADR 0053 §3.3). */
const sandboxed: SecretRequestCard = {
  ...own,
  agent: "proxy-fly",
  sandbox_id: sandbox.sandbox_id,
  sandbox,
  proxy_profile_taken: true,
  proxy_profile_suggested: "openai-2",
  proxy_issuers_keeping: ["t3code"],
  attach_available: true,
};

afterEach(() => {
  useLocale("en");
});

describe("secret requests from a sandbox (ADR 0053 §3.3)", () => {
  it("name the sandbox and its issuer, according to the proxy", () => {
    expect(fromSandbox(sandboxed)).toBe(true);
    expect(secretRequestHeader(sandboxed)).toBe("“chat-123” (a sandbox started by t3code, according to the proxy) asks for a secret");
    expect(suggester(sandboxed)).toBe("the agent in the sandbox");
  });

  it("fall back to the issuer's ID, then to the proxy, never naming the proxy as the asker", () => {
    const noName = { ...sandboxed, sandbox: { ...sandbox, issuer: null } };
    expect(secretRequestHeader(noName)).toBe("“chat-123” (a sandbox started by issuer a41c9e07, according to the proxy) asks for a secret");
    const unseen = { ...sandboxed, sandbox: null };
    expect(secretRequestHeader(unseen)).toBe("A sandbox of proxy-fly asks for a secret");
  });

  it("show the label as one clean line", () => {
    const tricky = { ...sandboxed, sandbox: { ...sandbox, label: "chat\u202E-1\n23" } };
    expect(secretRequestHeader(tricky)).toBe("“chat-1 23” (a sandbox started by t3code, according to the proxy) asks for a secret");
  });

  it("speak Spanish natively", () => {
    useLocale("es");
    expect(secretRequestHeader(sandboxed)).toBe("«chat-123» (un sandbox que inició t3code, según el proxy) te pide un secreto");
    expect(suggester(sandboxed)).toBe("el agente del sandbox");
  });

  it("keep an agent's own request as it was", () => {
    expect(fromSandbox(own)).toBe(false);
    expect(secretRequestHeader(own)).toBe("claude-code asks for a secret");
    expect(suggester(own)).toBe("claude-code");
  });

  it("never grant the proxy nor attach from the extension, whatever the card offers", () => {
    const input = fulfillInput(sandboxed, "sk-test", { title: "OpenAI", vault: "v", project: "p", urls: [] });
    expect(input).toEqual({ digest: "00", secret: "sk-test", grant_proxy: false, title: "OpenAI", vault: "v", project: "p" });
    expect(Object.keys(input)).not.toContain("attach_sandbox");
    expect(Object.keys(input)).not.toContain("proxy_profile");
    const update = fulfillInput({ ...sandboxed, mode: "update" }, "sk-test", { title: "ignored" });
    expect(update).toEqual({ digest: "00", secret: "sk-test", grant_proxy: false });
  });
});
