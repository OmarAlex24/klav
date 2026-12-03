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
 * - ADR 0054 §3: a proposed `env_link` shows as its own toggle with the
 *   environment and variable editable. T314: a protected environment starts
 *   unchecked behind a warning; an unprotected one starts checked only in
 *   the project the link was proposed for, and changing the destination
 *   recomputes it. klavd asks for presence before linking.
 */
import { band, ditherCanvas } from "../shared/dither";
import { t, tNodes } from "../shared/i18n";
import { daemon } from "../shared/messages";
import {
  DaemonError,
  type DaemonStatus,
  type EnvironmentDetail,
  type EnvLinkProposal,
  type FulfillSecretRequestInput,
  type FulfillSecretResult,
  type ItemView,
  type ProjectSummary,
  type SecretRequestCard,
} from "../shared/protocol";
import { h } from "./dom";
import { ENVIRONMENT_NAME, protectedByDefault, VARIABLE_NAME } from "./environments";
import { icon } from "./kit";
import { presence } from "./presence";
import { errorText, kindName } from "./strings";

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

/**
 * What the extension sends to fulfill: never a proxy grant, never an attach
 * (T239, ADR 0053), and an `env_link` only when the person left it on and
 * never for a sandbox (T315).
 */
export function fulfillInput(
  card: SecretRequestCard,
  secret: string,
  chosen: { title?: string; vault?: string; project?: string; urls?: string[]; envLink?: EnvLinkProposal } = {},
): FulfillSecretRequestInput {
  const input: FulfillSecretRequestInput = { digest: card.proposal_digest, secret, grant_proxy: false };
  if (card.mode === "create") {
    if (chosen.title) input.title = chosen.title;
    if (chosen.vault) input.vault = chosen.vault;
    if (chosen.project) input.project = chosen.project;
    if (chosen.urls && chosen.urls.length > 0) input.urls = chosen.urls;
  }
  if (chosen.envLink && !fromSandbox(card)) input.env_link = { environment: chosen.envLink.environment, variable: chosen.envLink.variable };
  return input;
}

/** Where a link would land: whether that environment exists and is protected. */
export interface EnvTarget {
  exists: boolean;
  protected: boolean;
}

/**
 * Whether the link starts on (T314): never into a protected environment,
 * and only in the project the link was proposed for.
 */
export function envLinkDefault(target: EnvTarget, sameProject: boolean): boolean {
  return !target.protected && sameProject;
}

/**
 * `environment` in `project` as klavd sees it. One that does not exist yet
 * is protected by its name (`production`, `prod`); an answer klavd can't give
 * counts as protected (fail closed).
 */
export async function envTarget(project: string | undefined, environment: string): Promise<EnvTarget> {
  if (!project) return { exists: false, protected: true };
  try {
    const detail = await daemon<EnvironmentDetail | null>({ op: "environment", project, name: environment });
    return detail ? { exists: true, protected: detail.environment.protected } : { exists: false, protected: protectedByDefault(environment) };
  } catch {
    return { exists: false, protected: true };
  }
}

interface EnvLinkBlock {
  el: HTMLElement;
  /** What to send: undefined when the person turned it off. Throws a message for a bad name. */
  value: () => EnvLinkProposal | undefined;
  /** The destination changed (`key` is `vault::project`, `project` its ID). */
  destination: (key: string | undefined, project: string | undefined) => void;
  setBusy: (busy: boolean) => void;
}

/**
 * The proposed link (ADR 0054 §3): «Also link as VARIABLE in environment»,
 * a toggle and both names editable. `start` is the destination the card
 * opens on (`vault::project`), where klavd resolved `card.env_link`.
 */
function envLinkBlock(card: SecretRequestCard, start: string | undefined): EnvLinkBlock | null {
  const link = card.env_link;
  if (!link || fromSandbox(card)) return null;
  // Where `card.env_link` is klavd's own answer: the proposed project, or the update target's.
  const resolved = start;
  let key = start;
  let project = start?.split("::")[1];
  let target: EnvTarget = { exists: link.exists, protected: link.protected };
  let asked = 0;

  const box = h("input", { type: "checkbox", class: "check", name: "env_link" });
  box.checked = envLinkDefault(target, true);
  const environment = h("input", { class: "input", type: "text", name: "env_environment", autocomplete: "off", spellcheck: false, value: link.environment });
  const variable = h("input", { class: "input", type: "text", name: "env_variable", autocomplete: "off", spellcheck: false, value: link.variable });
  const heading = h("span", {});
  const state = h("p", { class: "sub" });
  const warning = h("p", { class: "env-protected sr-env-warning", role: "alert" }, icon("lock"), h("span", {}, t("sr_env_protected_warning")));

  const draw = (): void => {
    const name = (text: string): HTMLElement => h("strong", { class: "mono" }, text);
    heading.replaceChildren(...tNodes("sr_env_link", name(variable.value.trim() || link.variable), name(environment.value.trim() || link.environment)));
    warning.hidden = !target.protected;
    state.textContent = key !== start ? t("sr_env_other_project") : target.exists ? t("sr_env_exists") : t("sr_env_new");
  };

  /**
   * Looks the environment up again where the item goes, off and protected
   * until klavd answers (fail closed); `on` decides the toggle from the
   * answer. A later lookup wins.
   */
  const recompute = (on: (found: EnvTarget) => boolean): void => {
    const mine = ++asked;
    const name = environment.value.trim();
    target = { exists: false, protected: true };
    box.checked = false;
    draw();
    const lookup =
      key === resolved && name === link.environment
        ? Promise.resolve({ exists: link.exists, protected: link.protected })
        : ENVIRONMENT_NAME.test(name)
          ? envTarget(project, name)
          : Promise.resolve({ exists: false, protected: true });
    void lookup.then((found) => {
      if (mine !== asked) return;
      target = found;
      box.checked = on(found);
      draw();
    });
  };

  environment.addEventListener("change", () => {
    // Another environment: a protected one turns the link off, any other keeps the person's choice.
    const was = box.checked;
    recompute((found) => was && !found.protected);
  });
  variable.addEventListener("input", draw);

  // Update mode has no picker: the link lands in the target item's project.
  if (card.mode === "update" && card.target_item_id) {
    void daemon<ItemView>({ op: "view", query: card.target_item_id, reveal: false }).then(
      (item) => {
        project = item.project_id;
      },
      () => undefined,
    );
  }
  draw();

  const el = h(
    "div",
    { class: "sr-env" },
    h("label", { class: "perm-line sr-env-toggle" }, box, heading),
    warning,
    h("label", { class: "field" }, h("span", { class: "label" }, t("sr_env_environment")), environment),
    h("label", { class: "field" }, h("span", { class: "label" }, t("sr_env_variable")), variable),
    state,
  );

  return {
    el,
    value: () => {
      if (!box.checked) return undefined;
      const env = environment.value.trim();
      const name = variable.value.trim();
      if (!ENVIRONMENT_NAME.test(env)) {
        environment.focus();
        throw new Error(t("env_bad_name"));
      }
      if (!VARIABLE_NAME.test(name)) {
        variable.focus();
        throw new Error(t("env_bad_variable"));
      }
      return { environment: env, variable: name };
    },
    destination: (next, nextProject) => {
      // The card opened without a destination: the first one shown is where it starts.
      if (key === undefined && start === undefined) start = next;
      else if (next === key) return;
      key = next;
      project = nextProject;
      recompute((found) => envLinkDefault(found, key === start));
    },
    setBusy: (busy) => {
      box.disabled = busy;
      environment.disabled = busy;
      variable.disabled = busy;
    },
  };
}

export function pendingSecretRequest(card: SecretRequestCard, status: DaemonStatus, done: () => void): ShownSecretRequest {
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
  const proposedProject = proposal?.vault_id && proposal.project_id ? `${proposal.vault_id}::${proposal.project_id}` : undefined;
  const envLink = envLinkBlock(card, proposedProject);
  const projectOf = (key: string | undefined): string | undefined => key?.split("::")[1] || undefined;
  projectSelect?.addEventListener("change", () => {
    envLink?.destination(projectSelect.value || undefined, projectOf(projectSelect.value));
  });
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
        envLink?.destination(projectSelect.value || undefined, projectOf(projectSelect.value));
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
    envLink?.setBusy(busy);
  };

  const showError = (e: unknown): void => {
    const error = e instanceof DaemonError ? e : new DaemonError("internal", String(e));
    message.replaceChildren(h("p", { class: "notice", role: "alert" }, errorText(error.code, error.message)));
  };

  const touchId = status.touch_id.available && status.touch_id.enrolled && !status.touch_id.password_required;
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
    let link: EnvLinkProposal | undefined;
    try {
      link = envLink?.value();
    } catch (e) {
      message.replaceChildren(h("p", { class: "notice", role: "alert" }, e instanceof Error ? e.message : String(e)));
      return;
    }
    const [vaultId, projectId] = projectSelect?.value ? projectSelect.value.split("::") : [];
    const input = fulfillInput(card, value, {
      title: titleInput?.value.trim() || undefined,
      vault: vaultId || undefined,
      project: projectId || undefined,
      urls: urlBoxes.filter((u) => u.box.checked).map((u) => u.url),
      envLink: link,
    });
    const send = (password?: string): void => {
      setBusy(true);
      message.replaceChildren();
      daemon<FulfillSecretResult>({
        op: "fulfill_secret_request",
        request: card.id,
        input,
        ...(password ? { password } : {}),
      }).then(
        () => {
          wipeInput();
          done();
        },
        (e: unknown) => {
          if (password !== undefined) actions.replaceChildren(save, deny);
          setBusy(false);
          showError(e);
        },
      );
    };
    // Linking into an environment asks for presence (ADR 0054 §3): Touch ID
    // from klavd, or the master password here when this Mac has none.
    if (input.env_link) presence(actions, touchId, send, [deny]);
    else send();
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
      : h("p", { class: "approval-what" }, t("sr_create_title", kindName(proposal?.kind ?? "api_key")));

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
      envLink?.el,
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
