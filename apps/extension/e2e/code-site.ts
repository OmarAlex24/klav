/**
 * A sign-in code page like app.northflank.com's: a single-page app with no
 * form, whose code box is a plain `<input type="text">` with no label (the
 * question is a heading and a paragraph), or six one-character text boxes
 * (`/2fa-split`). Its own script shows what it saw typed, as a framework
 * would. It listens on 127.0.0.1 under any `*.localhost` name.
 */
import { createServer, type Server } from "node:http";

const page = (body: string): string => `<!doctype html>
<html lang="en"><head><meta charset="utf-8"><title>Two-factor authentication</title>
<style>
  body { font: 15px/1.5 system-ui, sans-serif; margin: 0; background: #0f1720; color: #e6edf3; }
  header { display: flex; align-items: center; justify-content: space-between; padding: 14px 24px; border-bottom: 1px solid #23303d; }
  header input { width: 200px; padding: 6px 10px; border-radius: 6px; border: 1px solid #2e3d4c; background: #15202b; color: inherit; font: inherit; }
  .brand { font-weight: 700; letter-spacing: .02em; }
  main { max-width: 380px; margin: 64px auto; background: #15202b; padding: 28px 32px 32px; border-radius: 10px; border: 1px solid #23303d; }
  h1 { font-size: 20px; margin: 0 0 6px; }
  p { margin: 0 0 18px; color: #9fb0c0; }
  .field input { width: 100%; box-sizing: border-box; font: 18px/1.4 ui-monospace, monospace; letter-spacing: .2em; padding: 9px 11px; border: 1px solid #2e3d4c; border-radius: 6px; background: #0f1720; color: inherit; }
  .boxes { display: flex; gap: 8px; }
  .boxes input { width: 42px; height: 48px; text-align: center; font: 20px ui-monospace, monospace; border: 1px solid #2e3d4c; border-radius: 6px; background: #0f1720; color: inherit; }
  button { margin-top: 20px; width: 100%; font: inherit; font-weight: 600; padding: 10px; border: 0; border-radius: 6px; background: #3b82f6; color: #fff; }
  a { display: block; margin-top: 14px; color: #7fb0ff; font-size: 14px; }
  output { display: block; margin-top: 10px; font-size: 12px; color: #6b7d8f; }
</style></head><body>
<header><span class="brand">Northflank</span><input type="search" placeholder="Search docs" aria-label="Search docs"></header>
<main><div class="card">
  <h1>Two-factor authentication</h1>
  <p>Enter the 6-digit code from your authenticator app.</p>
  ${body}
  <button type="button">Verify</button>
  <a href="#recovery">Use a recovery code</a>
</div></main>
</body></html>`;

const SINGLE = page(`<div class="field"><input id="code" type="text" autocomplete="off" autofocus></div>
  <output id="seen"></output>
  <script>
    const box = document.getElementById("code");
    box.addEventListener("input", () => { document.getElementById("seen").textContent = box.value; });
  </script>`);

const SPLIT = page(`<div class="boxes">${[1, 2, 3, 4, 5, 6].map((n) => `<div><input id="d${String(n)}" type="text" maxlength="1"${n === 1 ? " autofocus" : ""}></div>`).join("")}</div>`);

export interface CodeSite {
  /** `http://<host>:<port>`, for any `*.localhost` name. */
  origin(host: string): string;
  url(host: string, path: string): string;
  close(): Promise<void>;
}

export async function startCodeSite(): Promise<CodeSite> {
  const pages: Record<string, string> = { "/2fa": SINGLE, "/2fa-split": SPLIT };
  const server: Server = createServer((req, res) => {
    const html = pages[new URL(req.url ?? "/", "http://x").pathname];
    res.writeHead(html ? 200 : 404, { "content-type": "text/html; charset=utf-8" });
    res.end(html ?? "not found");
  });
  await new Promise<void>((done) => server.listen(0, "127.0.0.1", done));
  const address = server.address();
  const port = typeof address === "object" && address ? address.port : 0;
  const origin = (host: string): string => `http://${host}:${String(port)}`;
  return {
    origin,
    url: (host, path) => `${origin(host)}${path}`,
    close: () =>
      new Promise((done) => {
        server.closeAllConnections();
        server.close(() => {
          done();
        });
      }),
  };
}
