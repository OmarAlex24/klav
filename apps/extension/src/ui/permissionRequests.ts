/**
 * An agent's permission request in the popup (ADR 0067): who asks, what for
 * and why, and «Deny». Approving lets an agent do more for good, and needs
 * the whole card (what it has now, which project), so it is only on the
 * iPhone, the Mac and the terminal: the native host refuses it from here.
 */
import { band, ditherCanvas } from "../shared/dither";
import { type MessageKey, t } from "../shared/i18n";
import { daemon } from "../shared/messages";
import { DaemonError, type SecretRequestCard } from "../shared/protocol";
import { h } from "./dom";
import type { ShownSecretRequest } from "./secretRequests";
import { errorText } from "./strings";

/** Whether the card asks for permissions and not for a secret. */
export function asksPermissions(card: SecretRequestCard): boolean {
  return Boolean(card.permission_proposal);
}

const TITLES: Partial<Record<string, MessageKey>> = {
  list: "pr_list",
  fill: "pr_fill",
  inject: "pr_inject",
  totp: "pr_totp",
  reveal: "pr_reveal",
  create: "pr_create",
  update: "pr_update",
  delete: "pr_delete",
};

/** What the agent asks for, one line each, in the order the apps show it. */
export function permissionLines(card: SecretRequestCard): string[] {
  const asked = card.permission_proposal;
  if (!asked) return [];
  const known = card.permissions?.projects ?? [];
  const lines = (asked.projects ?? []).map((p, i) => {
    // The person's own name for it, when there is one.
    const name = known[i]?.project?.name ?? [p.vault, p.project].filter(Boolean).join("/");
    return t("pr_project", name);
  });
  for (const p of asked.permissions ?? []) {
    const title = TITLES[p.permission];
    lines.push(t(p.effect === "allow" ? "pr_allow" : "pr_ask", title ? t(title) : p.permission));
  }
  if (asked.fill_sites?.length) lines.push(t("pr_sites", asked.fill_sites.join(", ")));
  if (asked.any_hour) lines.push(t("pr_hours"));
  if (asked.extend_days) lines.push(t("pr_days", String(asked.extend_days)));
  return lines;
}

export function pendingPermissionRequest(card: SecretRequestCard, done: () => void): ShownSecretRequest {
  const message = h("div", {});
  const deny = h("button", { class: "btn", type: "button" }, t("deny"));
  deny.addEventListener("click", () => {
    deny.disabled = true;
    message.replaceChildren();
    daemon<SecretRequestCard>({ op: "deny_secret_request", request: card.id, digest: card.proposal_digest }).then(done, (e: unknown) => {
      const error = e instanceof DaemonError ? e : new DaemonError("internal", String(e));
      deny.disabled = false;
      message.replaceChildren(h("p", { class: "notice", role: "alert" }, errorText(error.code, error.message)));
    });
  });

  const stripe = ditherCanvas(document, band(), { palette: "blue", pixel: 2 });
  const el = h(
    "li",
    { class: "approval cross" },
    h("div", { class: "approval-band" }, stripe.canvas),
    h(
      "div",
      { class: "approval-body" },
      h("p", { class: "agent-mark" }, t("pr_agent_asks", card.agent)),
      h("p", { class: "approval-reason" }, t("quote", card.reason)),
      h("ul", { class: "perms" }, ...permissionLines(card).map((line) => h("li", { class: "perm" }, line))),
      h("p", { class: "sub" }, t("pr_where")),
      message,
      h("div", { class: "approval-actions" }, deny),
    ),
  );
  return {
    el,
    paint: () => {
      stripe.repaint();
    },
  };
}
