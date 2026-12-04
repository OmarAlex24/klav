// @vitest-environment jsdom
// What the popup and the import page say when this browser can't reach
// klavd (`host_missing`): the Mac app first, then the command for Linux or
// a terminal, and restarting the browser last.
import { afterEach, describe, expect, it } from "vitest";
import { DEV_CHROMIUM_ID } from "../src/shared/ext";
import { hostSetup } from "../src/ui/kit";
import { useLocale } from "./setup";

const runtime = { id: "aoabckikmlcaffgipfcaoeccgclbpbph" };
Object.assign((globalThis as unknown as { chrome: Record<string, unknown> }).chrome, { runtime });

const lines = (el: HTMLElement): string[] => [...el.children].map((c) => c.textContent);

afterEach(() => {
  useLocale("en");
  runtime.id = "aoabckikmlcaffgipfcaoeccgclbpbph";
});

describe("hostSetup", () => {
  it("puts the Mac app first and the command below it", () => {
    expect(lines(hostSetup())).toEqual([
      "On Mac: open the Klav app → This Mac → Browsers, select this browser, and click “Connect the browsers”.",
      "Don’t have Klav yet? Install it from klav.dev first.",
      "On Linux or from a terminal:",
      "klav extension install-host",
      "Then quit and reopen the browser.",
    ]);
  });

  it("links klav.dev in a new tab", () => {
    const link = hostSetup().querySelector("a");
    expect(link?.textContent).toBe("klav.dev");
    expect(link?.getAttribute("href")).toBe("https://klav.dev/");
    expect(link?.getAttribute("target")).toBe("_blank");
    expect(link?.getAttribute("rel")).toBe("noopener noreferrer");
  });

  it("tells the development build to turn on «Development extension» or use --dev", () => {
    runtime.id = DEV_CHROMIUM_ID;
    const [mac, , , command] = lines(hostSetup());
    expect(mac).toBe(
      "On Mac: open the Klav app → This Mac → Browsers, turn on “Development extension” under “Advanced options”, select this browser, and click “Connect the browsers”.",
    );
    expect(command).toBe("klav extension install-host --dev");
  });

  it("speaks Spanish with the Mac app's own names", () => {
    useLocale("es");
    expect(lines(hostSetup())).toEqual([
      "En Mac: abre la app de Klav → Este Mac → Navegadores, marca este navegador y pulsa «Conectar los navegadores».",
      "¿Aún no tienes Klav? Instálalo primero desde klav.dev.",
      "En Linux o desde la terminal:",
      "klav extension install-host",
      "Después cierra y vuelve a abrir el navegador.",
    ]);
    runtime.id = DEV_CHROMIUM_ID;
    expect(lines(hostSetup())[0]).toBe(
      "En Mac: abre la app de Klav → Este Mac → Navegadores, activa «Extensión de desarrollo» en «Opciones avanzadas», marca este navegador y pulsa «Conectar los navegadores».",
    );
  });
});
