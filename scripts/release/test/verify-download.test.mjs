// Live tests of scripts/release/verify-download.sh and sign-checksums.sh,
// including the exact docs/vectores/bridge.json release-checksums vector.
import assert from "node:assert/strict";
import { execFileSync, spawnSync } from "node:child_process";
import { createHash, createPrivateKey, sign } from "node:crypto";
import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { after, describe, test } from "node:test";
import { fileURLToPath } from "node:url";

const ROOT = join(dirname(fileURLToPath(import.meta.url)), "..", "..", "..");
const TARGET = join(ROOT, "target");
mkdirSync(TARGET, { recursive: true });
const dir = mkdtempSync(join(TARGET, "verify-download-test-"));
after(() => rmSync(dir, { recursive: true, force: true }));

const vector = JSON.parse(readFileSync(join(ROOT, "docs/vectores/bridge.json"), "utf8")).cases.find((c) => c.name === "release-checksums");
const SCRIPT = join(ROOT, "scripts/release/verify-download.sh");
const SIGNER = join(ROOT, "scripts/release/sign-checksums.sh");
const KEY = vector.release_public_key;
const tag = vector.release_tag;

const messageFor = (sums, tagText = tag) => {
  const label = Buffer.from("klav/v1/sig/release-checksums");
  const tb = Buffer.from(tagText);
  const digest = createHash("sha256").update(sums).digest();
  const len = (n) => { const b = Buffer.alloc(4); b.writeUInt32BE(n); return b; };
  return Buffer.concat([len(label.length), label, len(tb.length), tb, len(32), digest]);
};
const privateKey = () => createPrivateKey({
  key: Buffer.concat([Buffer.from("302e020100300506032b657004220420", "hex"), Buffer.from(vector.release_key_seed, "hex")]),
  format: "der",
  type: "pkcs8",
});
const signSums = (sumsPath, sigPath, tagText = tag) => writeFileSync(sigPath, sign(null, messageFor(readFileSync(sumsPath), tagText), privateKey()));
const run = (args) => spawnSync(SCRIPT, args, { encoding: "utf8" });

function fixture() {
  const d = mkdtempSync(join(dir, "case-"));
  const file = join(d, "klav-forward-linux-x86_64.tar.gz");
  writeFileSync(file, "fake release tarball\n");
  const sums = join(d, "SHA256SUMS");
  writeFileSync(sums, `${createHash("sha256").update(readFileSync(file)).digest("hex")}  klav-forward-linux-x86_64.tar.gz\n`);
  const sig = join(d, "SHA256SUMS.sig");
  signSums(sums, sig);
  const args = (extra = {}) => ["--tag", extra.tag ?? tag, "--min-version", extra.min ?? "0.17.0", "--file", extra.file ?? file, "--checksums", extra.sums ?? sums, "--sig", extra.sig ?? sig, "--release-key", extra.key ?? KEY];
  return { d, file, sums, sig, args };
}

describe("verify-download.sh", () => {
  test("the shell verifier pins the production release authority keys byte for byte", () => {
    const text = readFileSync(SCRIPT, "utf8");
    for (const key of [
      "a8aa68a51a5d6cee7b2c2789cea049ac1c6a2f80d98d1416ddc49fcf074abc45",
      "b25c2385c2179b8fd404e12b513ab512aa2048ec14b4b03bfb62d08c0e189e88",
    ]) assert.ok(text.includes(key), key);
  });

  test("the exact bridge vector: tuple bytes and Ed25519 signature", () => {
    const sums = join(dir, "vector-SHA256SUMS");
    const sig = join(dir, "vector-SHA256SUMS.sig");
    writeFileSync(sums, vector.sha256sums);
    writeFileSync(sig, Buffer.from(vector.signature, "hex"));
    const out = execFileSync("bash", ["-c", `source ${JSON.stringify(SCRIPT)}; build_message ${JSON.stringify(join(dir, "vector-message"))} ${tag} ${JSON.stringify(sums)}; xxd -p -c 1000 ${JSON.stringify(join(dir, "vector-message"))}; verify_signature ${JSON.stringify(join(dir, "vector-message"))} ${JSON.stringify(sig)} ${KEY}`], { encoding: "utf8" });
    assert.equal(out.trim(), vector.message);
    // And the offline signer reproduces the vector byte for byte.
    const pem = join(dir, "vector-key.pem");
    writeFileSync(pem, privateKey().export({ format: "pem", type: "pkcs8" }));
    const signed = join(dir, "vector-signed.sig");
    execFileSync(SIGNER, ["--tag", tag, "--checksums", sums, "--key-file", pem, "--release-key", KEY, "--out", signed], { stdio: "ignore" });
    assert.equal(readFileSync(signed).toString("hex"), vector.signature);
    const piped = join(dir, "vector-piped.sig");
    execFileSync("bash", ["-c", `cat ${JSON.stringify(pem)} | ${JSON.stringify(SIGNER)} --tag ${tag} --checksums ${JSON.stringify(sums)} --key-file - --release-key ${KEY} --out ${JSON.stringify(piped)}`], { stdio: "ignore" });
    assert.equal(readFileSync(piped).toString("hex"), vector.signature);
  });

  test("accepts a real signed fixture and rejects tampering, rollback and the wrong tag", () => {
    const f = fixture();
    const ok = run(f.args());
    assert.equal(ok.status, 0, ok.stderr);
    assert.match(ok.stdout, /^verified klav-forward-linux-x86_64\.tar\.gz for v0\.17\.0/);

    writeFileSync(f.file, "tampered\n");
    assert.notEqual(run(f.args()).status, 0);
    writeFileSync(f.file, "fake release tarball\n");

    const badSig = join(f.d, "bad.sig");
    const sigBytes = Buffer.from(readFileSync(f.sig));
    sigBytes[0] ^= 1;
    writeFileSync(badSig, sigBytes);
    assert.notEqual(run(f.args({ sig: badSig })).status, 0);
    assert.notEqual(run(f.args({ min: "0.18.0" })).status, 0);
    assert.notEqual(run(f.args({ tag: "v0.16.0" })).status, 0);
    const wrongName = join(f.d, "wrong-name.tar.gz");
    writeFileSync(wrongName, "fake release tarball\n");
    assert.notEqual(run(f.args({ file: wrongName })).status, 0);
    const duplicate = `${readFileSync(f.sums, "utf8")}00${readFileSync(f.sums, "utf8")}`;
    writeFileSync(f.sums, duplicate);
    signSums(f.sums, f.sig);
    assert.notEqual(run(f.args()).status, 0);
    assert.ok(existsSync(f.sig));
  });

  test("orders prereleases as strict semver", () => {
    const out = execFileSync("bash", ["-c", `source ${JSON.stringify(SCRIPT)}; semver_cmp 1.0.0-beta.2 1.0.0-beta.11; semver_cmp 1.0.0-alpha 1.0.0; semver_cmp 1.0.0 1.0.0-alpha; semver_cmp 999999999999999999999.0.0 1000000000000000000000.0.0`], { encoding: "utf8" }).trim().split("\n");
    assert.deepEqual(out, ["-1", "-1", "1", "-1"]);
  });
});
