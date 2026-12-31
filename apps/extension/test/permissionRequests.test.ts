// @vitest-environment jsdom
import { afterEach, describe, expect, it, vi } from "vitest";
import type { SecretRequestCard } from "../src/shared/protocol";
import { asksPermissions, pendingPermissionRequest, permissionLines } from "../src/ui/permissionRequests";
import { useLocale } from "./setup";

const daemon = vi.hoisted(() => vi.fn());
vi.mock("../src/shared/messages", () => ({ daemon }));

const card: SecretRequestCard = {
  id: "pr1",
  status: "pending",
  agent_id: "a1",
  agent: "claude-code",
  mode: "create",
  reason: "run Atlas's migrations",
  created_at: 0,
  expires_at: 3_600_000,
  proposal_digest: "ab",
  proposal_error: "this asks for permissions, not for a secret: update Klav on this device to decide it",
  permission_proposal: {
    projects: [{ project: "Atlas" }, { vault: "Work", project: "Infra" }],
    permissions: [
      { permission: "reveal", effect: "ask" },
      { permission: "update", effect: "allow" },
    ],
    fill_sites: ["staging.example.com"],
    any_hour: true,
    extend_days: 30,
  },
  permissions: { projects: [{ wanted: "Atlas", project: { id: "p1", name: "Personal/Atlas" } }, { wanted: "Work/Infra" }] },
};

afterEach(() => {
  useLocale("en");
  daemon.mockReset();
});

describe("permission requests (ADR 0067)", () => {
  it("say everything the agent asks for, with the person's name for each project", () => {
    expect(asksPermissions(card)).toBe(true);
    expect(asksPermissions({ ...card, permission_proposal: null })).toBe(false);
    expect(permissionLines(card)).toEqual([
      "Project Personal/Atlas",
      "Project Work/Infra",
      "See values, asking you each time",
      "Edit items, without asking you",
      "Fill on staging.example.com",
      "Use Klav at any hour",
      "30 more days",
    ]);
  });

  it("speak Spanish natively", () => {
    useLocale("es");
    expect(permissionLines(card).slice(2, 4)).toEqual(["Ver valores, preguntándote cada vez", "Editar elementos, sin preguntarte"]);
  });

  it("can only be denied here, and never show the text for older apps", async () => {
    daemon.mockResolvedValue({ ...card, status: "denied" });
    const done = vi.fn();
    const { el } = pendingPermissionRequest(card, done);
    expect(el.textContent).toContain("claude-code wants more access");
    expect(el.textContent).toContain("run Atlas's migrations");
    expect(el.textContent).not.toContain("update Klav");
    const buttons = [...el.querySelectorAll("button")];
    expect(buttons.map((b) => b.textContent)).toEqual(["Deny"]);
    buttons[0]?.click();
    await vi.waitFor(() => {
      expect(done).toHaveBeenCalled();
    });
    expect(daemon).toHaveBeenCalledWith({ op: "deny_secret_request", request: "pr1", digest: "ab" });
  });
});
