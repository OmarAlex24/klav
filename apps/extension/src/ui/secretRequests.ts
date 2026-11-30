/**
 * Agent secret request cards in the popup (ADR 0046).
 *
 * The person types or pastes the secret into a hidden field right here and
 * Klav encrypts and saves it E2E via `klavd` — the value never reaches the
 * agent or server in clear text, and the input is cleared on save, deny, or
 * pagehide.
 *
 * Security invariants enforced on the card:
 * - T234: agent-suggested `login` URLs stay unchecked by default.
 * - T235: `setup_url` is never auto-opened and shows its full host + warning
 *   (plus a punycode/IDN alert when applicable).
 * - T239: the browser extension never grants `klav-proxy` access (`grant_proxy`
 *   is always `false`; the card informs the person if a proxy proposal was
 *   attached).
 * - From a sandbox (ADR 0053 §3.3): the "From a sandbox" badge, and the
 *   sandbox's label and issuer from klavd's verified log, "according to the
 *   proxy" (risk 123). The extension still never grants a proxy, never
 *   attaches a profile to the sandbox and has no quick actions: those are on
 *   the Mac, the iPhone and the CLI (ADR 0053 Consequences).
 */
import { band, ditherCanvas } from "../shared/dither";
import { t } from "../shared/i18n";
import { daemon } from "../shared/messages";
import {
  DaemonError,
  type FulfillSecretRequestInput,
  type FulfillSecretResult,
  type ProjectSummary,
  type SecretRequestCard,
} from "../shared/protocol";
import { h } from "./dom";
import { errorText } from "./strings";

export interface ShownSecretRequest {
  el: HTMLElement;
  paint: () => void;
}

/** One line of the issuer's text: no control or invisible characters (bidi marks included), cut short. */
function line(text: string, max = 64): string {
  const flat = text.replace(/[\r\n]+/g, " ").replace(/[\p{Cc}\p{Cf}]/gu, "");
  return flat.length > max ? `${flat.slice(0, max - 1)}…` : flat;
}

/** A credential proxy raised it for one of its sandboxes (ADR 0053 §3.3). */
export function fromSandbox(card: SecretRequestCard): boolean {
  return Boolean(card.sandbox_id);
}

/** The card's first line: the sandbox by its verified label and issuer, or the agent. */
export function secretRequestHeader(card: SecretRequestCard): string {
  if (!fromSandbox(card)) return t("sr_agent_asks", card.agent);
  const sandbox = card.sandbox;
  const label = sandbox ? line(sandbox.label) : "";
  if (!sandbox || !label) return t("sr_sandbox_asks_unknown", card.agent);
  const issuer = sandbox.issuer ? line(sandbox.issuer) : "";
  if (issuer) return t("sr_sandbox_asks", label, issuer);
  return sandbox.issuer_id
    ? t("sr_sandbox_asks", label, t("sr_sandbox_issuer_id", sandbox.issuer_id.slice(0, 8)))
    : t("sr_sandbox_asks_no_issuer", label);
}

/** Who suggested a link or a site: on a sandbox card, the agent in it, never the proxy. */
export function suggester(card: SecretRequestCard): string {
  return fromSandbox(card) ? t("sr_sandbox_agent") : card.agent;
}

/** What the extension sends to fulfill: never a proxy grant, never an attach (T239, ADR 0053). */
export function fulfillInput(
  card: SecretRequestCard,
  secret: string,
  chosen: { title?: string; vault?: string; project?: string; urls?: string[] } = {},
): FulfillSecretRequestInput {
  const input: FulfillSecretRequestInput = { digest: card.proposal_digest, secret, grant_proxy: false };
  if (card.mode === "create") {
    if (chosen.title) input.title = chosen.title;
    if (chosen.vault) input.vault = chosen.vault;
    if (chosen.project) input.project = chosen.project;
    if (chosen.urls && chosen.urls.length > 0) input.urls = chosen.urls;
  }
  return input;
}

export function pendingSecretRequest(card: SecretRequestCard, done: () => void): ShownSecretRequest {
  const proposal = card.proposal ?? null;
  const message = h("div", {});
  const actions = h("div", { class: "approval-actions" });

  const secretInput = h("input", {
    class: "input",
    type: "password",
    autocomplete: "off",
    spellcheck: false,
    placeholder: proposal?.placeholder ?? "",
  });

  const wipeInput = (): void => {
    secretInput.value = "";
  };
  addEventListener("pagehide", wipeInput, { once: true });

  const titleInput =
    card.mode === "create"
      ? h("input", {
          class: "input",
          type: "text",
          autocomplete: "off",
          value: proposal?.title ?? "",
        })
      : null;

  const projectSelect = card.mode === "create" ? h("select", { class: "input" }) : null;
  if (projectSelect && proposal) {
    const granted = new Set((card.agent_projects ?? []).map(([v, p]) => `${v}/${p}`));
    void daemon<ProjectSummary[]>({ op: "projects" })
      .then((projects) => {
        projectSelect.replaceChildren();
        for (const p of projects) {
          const isShared = granted.has(`${p.vault_id}/${p.id}`);
          // A proxy has no projects: a sandbox card doesn't say "not shared" on every one.
          const label = fromSandbox(card)
            ? `${p.vault} / ${p.name}`
            : isShared
              ? t("sr_project_shared", `${p.vault} / ${p.name}`, card.agent)
              : t("sr_project_not_shared", `${p.vault} / ${p.name}`, card.agent);
          const opt = h("option", { value: `${p.vault_id}::${p.id}` }, label);
          if (proposal.vault_id === p.vault_id && proposal.project_id === p.id) {
            opt.selected = true;
          }
          projectSelect.append(opt);
        }
      })
      .catch(() => {});
  }

  // T234: agent-suggested `login` URLs stay unchecked by default.
  const urlBoxes: { url: string; box: HTMLInputElement }[] = [];
  const suggestedUrls = card.mode === "create" && proposal?.kind === "login" ? (proposal.urls ?? []) : [];
  const urlList =
    suggestedUrls.length > 0
      ? h(
          "div",
          { class: "sr-urls" },
          h("p", { class: "sub" }, t("sr_urls_heading", suggester(card))),
          h(
            "ul",
            { class: "perms" },
            ...suggestedUrls.map((url) => {
              const box = h("input", { type: "checkbox", class: "check" });
              box.checked = false;
              urlBoxes.push({ url, box });
              return h("li", { class: "perm" }, h("label", { class: "perm-line" }, box, h("span", { class: "perm-name" }, url)));
            }),
          ),
        )
      : null;

  const setBusy = (busy: boolean): void => {
    for (const b of actions.querySelectorAll("button")) b.disabled = busy;
    secretInput.disabled = busy;
    if (titleInput) titleInput.disabled = busy;
    if (projectSelect) projectSelect.disabled = busy;
  };

  const showError = (e: unknown): void => {
    const error = e instanceof DaemonError ? e : new DaemonError("internal", String(e));
    message.replaceChildren(h("p", { class: "notice", role: "alert" }, errorText(error.code, error.message)));
  };

  const canSave = !card.proposal_error && proposal !== null && (card.mode === "create" || Boolean(card.target_reference));
  const save = h("button", { class: "btn btn-primary", type: "button", disabled: !canSave }, t("sr_save"));
  const deny = h("button", { class: "btn", type: "button" }, t("deny"));

  save.addEventListener("click", () => {
    const value = secretInput.value;
    if (!value) {
      message.replaceChildren(h("p", { class: "notice", role: "alert" }, t("sr_secret_empty")));
      secretInput.focus();
      return;
    }
    const [vaultId, projectId] = projectSelect?.value ? projectSelect.value.split("::") : [];
    const input = fulfillInput(card, value, {
      title: titleInput?.value.trim() || undefined,
      vault: vaultId || undefined,
      project: projectId || undefined,
      urls: urlBoxes.filter((u) => u.box.checked).map((u) => u.url),
    });
    setBusy(true);
    message.replaceChildren();
    daemon<FulfillSecretResult>({
      op: "fulfill_secret_request",
      request: card.id,
      input,
    }).then(
      () => {
        wipeInput();
        done();
      },
      (e: unknown) => {
        setBusy(false);
        showError(e);
      },
    );
  });

  deny.addEventListener("click", () => {
    setBusy(true);
    message.replaceChildren();
    daemon<SecretRequestCard>({
      op: "deny_secret_request",
      request: card.id,
      digest: card.proposal_digest,
    }).then(
      () => {
        wipeInput();
        done();
      },
      (e: unknown) => {
        setBusy(false);
        showError(e);
      },
    );
  });

  actions.append(save, deny);

  const heading =
    card.mode === "update"
      ? h("p", { class: "approval-what" }, t("sr_update_title", proposal?.field ?? "secret", card.target_title ?? card.target_reference ?? "?"))
      : h("p", { class: "approval-what" }, t("sr_create_title", proposal?.kind ?? "api_key"));

  const setup = card.setup_url;
  const setupBlock = setup
    ? h(
        "div",
        { class: "sr-setup" },
        h("p", { class: "sub" }, t("sr_setup_warning", suggester(card), setup.host)),
        setup.has_punycode ? h("p", { class: "notice", role: "alert" }, t("sr_setup_punycode")) : null,
        h("a", { class: "link", href: setup.url, target: "_blank", rel: "noopener noreferrer" }, t("sr_setup_open", setup.host)),
      )
    : null;

  const proxy = proposal?.proxy_proposal;
  const sandboxed = fromSandbox(card);
  const proxyNote = proxy
    ? h(
        "p",
        { class: "sub" },
        sandboxed ? t("sr_sandbox_proxy_note", proxy.profile, proxy.upstream) : t("sr_proxy_note", proxy.profile, proxy.upstream),
      )
    : null;
  const takenNote =
    proxy && sandboxed && card.proxy_profile_taken && card.proxy_profile_suggested
      ? h("p", { class: "sub" }, t("sr_sandbox_proxy_taken", proxy.profile, card.proxy_profile_suggested))
      : null;
  const endedNote =
    sandboxed && card.sandbox && !card.sandbox.live ? h("p", { class: "notice", role: "alert" }, t("sr_sandbox_ended")) : null;

  const stripe = ditherCanvas(document, band(), { palette: "blue", pixel: 2 });
  const el = h(
    "li",
    { class: "approval cross" },
    h("div", { class: "approval-band" }, stripe.canvas),
    h(
      "div",
      { class: "approval-body" },
      sandboxed ? h("p", { class: "tag" }, t("sr_sandbox_badge")) : null,
      h("p", { class: "agent-mark" }, secretRequestHeader(card)),
      heading,
      card.mode === "update" && card.target_reference ? h("p", { class: "sub" }, card.target_reference) : null,
      card.mode === "update" && !card.target_reference ? h("p", { class: "notice", role: "alert" }, t("sr_target_missing")) : null,
      card.mode === "update" ? h("p", { class: "sub" }, t("sr_update_history")) : null,
      h("p", { class: "approval-reason" }, sandboxed ? t("sr_sandbox_reason", card.reason) : t("quote", card.reason)),
      card.proposal_error ? h("p", { class: "notice", role: "alert" }, card.proposal_error) : null,
      endedNote,
      titleInput ? h("label", { class: "field" }, h("span", { class: "label" }, t("sr_title_label")), titleInput) : null,
      projectSelect ? h("label", { class: "field" }, h("span", { class: "label" }, t("sr_project_label")), projectSelect) : null,
      urlList,
      setupBlock,
      proxyNote,
      takenNote,
      canSave
        ? h("label", { class: "field" }, h("span", { class: "label" }, t("sr_secret_label", proposal.field)), secretInput)
        : null,
      message,
      actions,
    ),
  );

  return {
    el,
    paint: () => {
      stripe.repaint();
    },
  };
}
