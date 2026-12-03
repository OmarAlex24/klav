// @vitest-environment jsdom
// Database items (ADR 0054, layer 5): their own tab, kind and field names in
// both languages, never a page fill (T313), and a secret request's proposed
// environment link: checked by default only for an unprotected environment
// in the proposed project, off behind a warning for a protected one (T314),
// and sent only while it is on.
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { agentFill, bestScope } from "../src/content/agent";
import { fieldsOf, scopeOf } from "../src/content/detect";
import { fillFields } from "../src/content/fill";
import type { DaemonStatus, FillValue, ItemKind, ItemSummary, Request, SecretRequestCard } from "../src/shared/protocol";
import { FILTERS, filterLabel, isFilter, ofKind, tabs } from "../src/ui/filters";
import { kindIcon } from "../src/ui/kit";
import { envLinkDefault, fulfillInput, pendingSecretRequest } from "../src/ui/secretRequests";
import { fieldName, kindName } from "../src/ui/strings";
import { t } from "../src/shared/i18n";
import { useLocale } from "./setup";

/** What the popup would send to klavd, and what klavd answers. */
const sent: Request[] = [];
let reply: (request: Request) => unknown = () => null;
vi.mock("../src/shared/messages", () => ({
  daemon: (request: Request): Promise<unknown> => {
    sent.push(request);
    try {
      return Promise.resolve(reply(request));
    } catch (e) {
      return Promise.reject(e instanceof Error ? e : new Error(String(e)));
    }
  },
}));

afterEach(() => {
  useLocale("en");
  sent.length = 0;
  reply = () => null;
  document.body.replaceChildren();
});

let next = 0;
function item(kind: ItemKind): ItemSummary {
  const n = String(next++);
  return {
    id: `id-${n}`,
    reference: `klav://Personal/General/${kind}-${n}`,
    vault_id: "v",
    vault: "Personal",
    project_id: "p",
    project: "General",
    kind,
    title: `${kind} ${n}`,
    urls: [],
    tags: [],
    version: 1,
    updated_at: 0,
    trashed: false,
  };
}

describe("database items in the vault", () => {
  it("get their own tab, after API keys", () => {
    expect(FILTERS.indexOf("database")).toBe(FILTERS.indexOf("api_key") + 1);
    expect(isFilter("database")).toBe(true);
    const vault = [item("login"), item("database"), item("database"), item("api_key")];
    expect(tabs(vault, 0, "all")).toEqual([
      { filter: "all", count: 4 },
      { filter: "login", count: 1 },
      { filter: "api_key", count: 1 },
      { filter: "database", count: 2 },
    ]);
    expect(ofKind(vault, "database").map((i) => i.kind)).toEqual(["database", "database"]);
    expect(kindIcon("database").querySelector("path")?.getAttribute("d")).toBeTruthy();
  });

  it("are named in English and Spanish", () => {
    expect(t(filterLabel("database"))).toBe("Databases");
    expect(kindName("database")).toBe("Database");
    expect(kindName("database", true)).toBe("database");
    expect(fieldName({ name: "url", label: "Connection URL" })).toBe("Connection URL");
    expect(fieldName({ name: "ssl_mode", label: "SSL mode" })).toBe("SSL mode");
    useLocale("es");
    expect(t(filterLabel("database"))).toBe("Bases de datos");
    expect(kindName("database")).toBe("Base de datos");
    expect(fieldName({ name: "url", label: "Connection URL" })).toBe("URL de conexión");
    expect(fieldName({ name: "engine", label: "Engine" })).toBe("Motor");
    expect(fieldName({ name: "port", label: "Port" })).toBe("Puerto");
    expect(fieldName({ name: "database", label: "Database" })).toBe("Base de datos");
    expect(fieldName({ name: "ssl_mode", label: "SSL mode" })).toBe("Modo SSL");
  });
});

describe("a database item never fills a page (T313)", () => {
  const values: FillValue[] = [
    { name: "username", kind: "username", value: "app" },
    { name: "password", kind: "password", value: "MARKER-db-pw" },
    { name: "url", kind: "concealed", value: "postgres://app:MARKER-db-pw@db.internal:5432/app" },
  ];

  beforeEach(() => {
    const parsed = new DOMParser().parseFromString(
      `<form id=login action=/session>
        <input id=user name=username autocomplete=username>
        <input id=pass name=password type=password>
        <button>Sign in</button>
      </form>`,
      "text/html",
    );
    document.body.replaceChildren(...[...parsed.body.childNodes].map((n) => document.importNode(n, true)));
  });

  const always = (): boolean => true;
  const value = (id: string): string => (document.getElementById(id) as HTMLInputElement).value;

  it("finds no form for it, and types nothing into a login form", () => {
    expect(bestScope(document, "database", always)).toBeUndefined();
    const fields = fieldsOf(scopeOf(document.getElementById("pass") as Element));
    expect(fields.length).toBeGreaterThan(0);
    expect(fillFields("database", values, fields, always)).toEqual([]);
    expect(value("user")).toBe("");
    expect(value("pass")).toBe("");
  });

  it("not even when an agent names the fields", () => {
    const out = agentFill(document, "database", values, [
      { field: "username", selector: "#user" },
      { field: "password", selector: "#pass" },
    ], always);
    expect(out.filled).toEqual([]);
    expect(value("user")).toBe("");
    expect(value("pass")).toBe("");
  });
});

const status = { logged_in: true, unlocked: true, touch_id: { available: true, enrolled: true } } as DaemonStatus;

function databaseCard(over: Partial<SecretRequestCard> = {}, link: { protected: boolean; environment?: string } = { protected: false }): SecretRequestCard {
  const environment = link.environment ?? (link.protected ? "production" : "development");
  return {
    id: "sr-db",
    status: "pending",
    agent_id: "a1",
    agent: "claude-code",
    mode: "create",
    reason: "the app needs its database",
    created_at: 0,
    expires_at: 900_000,
    proposal_digest: "d1",
    proposal: {
      v: 1,
      mode: "create",
      kind: "database",
      title: "App database",
      vault_id: "v1",
      project_id: "p1",
      field: "url",
      env_link: { environment, variable: "DATABASE_URL" },
    },
    env_link: { environment, variable: "DATABASE_URL", exists: true, protected: link.protected },
    agent_projects: [["v1", "p1"]],
    ...over,
  };
}

const projects = [
  { id: "p1", vault_id: "v1", vault: "Personal", name: "app" },
  { id: "p2", vault_id: "v1", vault: "Personal", name: "other" },
];

const settle = async (): Promise<void> => {
  for (let i = 0; i < 4; i++) await new Promise((r) => setTimeout(r, 0));
};

function mount(card: SecretRequestCard): { root: HTMLElement; done: () => number } {
  let finished = 0;
  const shown = pendingSecretRequest(card, status, () => finished++);
  document.body.append(shown.el);
  return { root: shown.el, done: () => finished };
}

const toggle = (root: HTMLElement): HTMLInputElement | null => root.querySelector<HTMLInputElement>('input[name="env_link"]');
const warning = (root: HTMLElement): HTMLElement | null => root.querySelector<HTMLElement>(".sr-env-warning");
const fulfilled = (): Extract<Request, { op: "fulfill_secret_request" }> | undefined =>
  sent.find((r): r is Extract<Request, { op: "fulfill_secret_request" }> => r.op === "fulfill_secret_request");

async function save(root: HTMLElement, secret = "postgres://app:MARKER@db/app"): Promise<void> {
  const input = root.querySelector<HTMLInputElement>('input[type="password"]');
  if (!input) throw new Error("no secret field");
  input.value = secret;
  [...root.querySelectorAll("button")].find((b) => b.textContent === t("sr_save"))?.click();
  await settle();
}

describe("a database secret request with an environment link (ADR 0054 §3)", () => {
  beforeEach(() => {
    reply = (r) => (r.op === "projects" ? projects : r.op === "fulfill_secret_request" ? { card: {}, item: {}, in_grant: true } : null);
  });

  it("names the kind, and links an unprotected environment by default", async () => {
    const { root, done } = mount(databaseCard());
    await settle();
    expect(root.querySelector(".approval-what")?.textContent).toBe("Save a new item (Database)");
    expect(toggle(root)?.checked).toBe(true);
    expect(warning(root)?.hidden).toBe(true);
    expect(root.textContent).toContain("Also link as DATABASE_URL in development");
    await save(root);
    expect(fulfilled()?.input).toEqual({
      digest: "d1",
      secret: "postgres://app:MARKER@db/app",
      grant_proxy: false,
      title: "App database",
      vault: "v1",
      project: "p1",
      env_link: { environment: "development", variable: "DATABASE_URL" },
    });
    expect(done()).toBe(1);
  });

  it("leaves a protected environment off, behind a warning (T314)", async () => {
    const { root } = mount(databaseCard({}, { protected: true }));
    await settle();
    expect(toggle(root)?.checked).toBe(false);
    expect(warning(root)?.hidden).toBe(false);
    expect(warning(root)?.textContent).toContain("Protected environment");
    await save(root);
    expect(fulfilled()?.input.env_link).toBeUndefined();
  });

  it("sends the names the person edited, and nothing once turned off", async () => {
    const { root } = mount(databaseCard());
    await settle();
    const variable = root.querySelector<HTMLInputElement>('input[name="env_variable"]');
    if (!variable) throw new Error("no variable field");
    variable.value = "PG_URL";
    variable.dispatchEvent(new Event("input"));
    expect(root.textContent).toContain("Also link as PG_URL in development");
    await save(root);
    expect(fulfilled()?.input.env_link).toEqual({ environment: "development", variable: "PG_URL" });

    sent.length = 0;
    const again = mount(databaseCard({ id: "sr-db-2" }));
    await settle();
    const box = toggle(again.root);
    if (!box) throw new Error("no toggle");
    box.checked = false;
    await save(again.root);
    expect(fulfilled()?.input.env_link).toBeUndefined();
  });

  it("turns off and looks up again when the destination project changes", async () => {
    reply = (r) =>
      r.op === "projects"
        ? projects
        : r.op === "environment"
          ? { environment: { id: "e2", vault_id: "v1", vault: "Personal", project_id: r.project, project: "other", name: r.name, variables: 0, protected: false, updated_at: 0 }, variables: [] }
          : null;
    const { root } = mount(databaseCard());
    await settle();
    const select = root.querySelector("select");
    if (!select) throw new Error("no project picker");
    select.value = "v1::p2";
    select.dispatchEvent(new Event("change"));
    await settle();
    expect(sent).toContainEqual({ op: "environment", project: "p2", name: "development" });
    expect(toggle(root)?.checked).toBe(false);
    expect(root.textContent).toContain(t("sr_env_other_project"));
    // Back to the proposed project: on again, by klavd's own answer.
    select.value = "v1::p1";
    select.dispatchEvent(new Event("change"));
    await settle();
    expect(toggle(root)?.checked).toBe(true);
  });

  it("turns the link off when the person types a protected environment", async () => {
    reply = (r) => (r.op === "projects" ? projects : null);
    const { root } = mount(databaseCard({}, { protected: false, environment: "development" }));
    await settle();
    const env = root.querySelector<HTMLInputElement>('input[name="env_environment"]');
    if (!env) throw new Error("no environment field");
    env.value = "production";
    env.dispatchEvent(new Event("change"));
    await settle();
    expect(toggle(root)?.checked).toBe(false);
    expect(warning(root)?.hidden).toBe(false);
  });

  it("asks for the master password before linking without Touch ID", async () => {
    let finished = 0;
    const noTouch = { ...status, touch_id: { available: false, enrolled: false } } as DaemonStatus;
    const shown = pendingSecretRequest(databaseCard(), noTouch, () => finished++);
    document.body.append(shown.el);
    await settle();
    await save(shown.el);
    expect(fulfilled()).toBeUndefined();
    const password = shown.el.querySelector<HTMLInputElement>(".approval-password input");
    if (!password) throw new Error("no password form");
    password.value = "MARKER-master";
    shown.el.querySelector("form")?.dispatchEvent(new Event("submit", { cancelable: true }));
    await settle();
    expect(fulfilled()?.password).toBe("MARKER-master");
    expect(fulfilled()?.input.env_link).toEqual({ environment: "development", variable: "DATABASE_URL" });
    expect(finished).toBe(1);
  });

  it("shows no link on a sandbox's card and never sends one (T315)", async () => {
    const sandboxed = databaseCard({ sandbox_id: "s1", agent: "proxy-fly" });
    const { root } = mount(sandboxed);
    await settle();
    expect(toggle(root)).toBeNull();
    expect(fulfillInput(sandboxed, "x", { envLink: { environment: "development", variable: "DATABASE_URL" } }).env_link).toBeUndefined();
  });

  it("speaks Spanish natively", async () => {
    useLocale("es");
    const { root } = mount(databaseCard({}, { protected: true }));
    await settle();
    expect(root.querySelector(".approval-what")?.textContent).toBe("Guardar elemento nuevo (Base de datos)");
    expect(root.textContent).toContain("Vincular también como DATABASE_URL en production");
    expect(warning(root)?.textContent).toContain("Entorno protegido");
  });
});

describe("envLinkDefault", () => {
  it("is on only for an unprotected environment in the proposed project", () => {
    expect(envLinkDefault({ exists: true, protected: false }, true)).toBe(true);
    expect(envLinkDefault({ exists: false, protected: false }, true)).toBe(true);
    expect(envLinkDefault({ exists: true, protected: true }, true)).toBe(false);
    expect(envLinkDefault({ exists: true, protected: false }, false)).toBe(false);
  });
});
