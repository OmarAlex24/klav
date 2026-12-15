// Live tests of scripts/release/verify-download.sh and sign-checksums.sh,
// including the exact docs/vectores/bridge.json release-checksums vector.
import assert from "node:assert/strict";
import { execFileSync, spawnSync } from "node:child_process";
import { createHash, createPrivateKey, sign } from "node:crypto";
import { chmodSync, copyFileSync, existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, symlinkSync, writeFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { after, describe, test } from "node:test";
import { fileURLToPath } from "node:url";

const ROOT = join(dirname(fileURLToPath(import.meta.url)), "..", "..", "..");
const TARGET = join(ROOT, "target");
mkdirSync(TARGET, { recursive: true });
const dir = mkdtempSync(join(TARGET, "verify-download-test-"));
after(() => rmSync(dir, { recursive: true, force: true }));

const vector = JSON.parse(readFileSync(join(ROOT, "docs/vectores/bridge.json"), "utf8")).cases.find((c) => c.name === "release-checksums");
const corpus = JSON.parse(readFileSync(join(ROOT, "scripts/release/test/verify-download-negative-corpus.json"), "utf8"));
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

// Production execution has no key override. Tests source the script, replace
// the key array afterwards, and call main themselves, exactly as a test-only
// seam; the shipped script's own CLI stays pinned-only.
const HARNESS = join(dir, "run-verify.sh");
writeFileSync(HARNESS, `source "$1"
shift
RELEASE_AUTHORITY_KEYS=("$1")
shift
main "$@"
`);
const COMPARATOR_HARNESS = join(dir, "run-verify-comparator.sh");
writeFileSync(COMPARATOR_HARNESS, `source "$1"
shift
RELEASE_AUTHORITY_KEYS=("$1")
shift
mode=$1
shift
semver_cmp() {
  if [ "$mode" = empty ]; then
    :
  elif [ "$mode" = status ]; then
    return 2
  else
    printf '%s\\n' "$mode"
  fi
}
main "$@"
`);
const run = (args) => spawnSync("bash", [HARNESS, SCRIPT, KEY, ...args], { encoding: "utf8" });
const runComparator = (args, mode) => spawnSync("bash", [COMPARATOR_HARNESS, SCRIPT, KEY, mode, ...args], { encoding: "utf8" });
const runDirect = (args, env = process.env) => spawnSync(SCRIPT, args, { encoding: "utf8", env });

function fixture() {
  const d = mkdtempSync(join(dir, "case-"));
  const file = join(d, "klav-forward-linux-x86_64.tar.gz");
  writeFileSync(file, "fake release tarball\n");
  const sums = join(d, "SHA256SUMS");
  writeFileSync(sums, `${createHash("sha256").update(readFileSync(file)).digest("hex")}  klav-forward-linux-x86_64.tar.gz\n`);
  const sig = join(d, "SHA256SUMS.sig");
  signSums(sums, sig);
  const args = (extra = {}) => ["--tag", extra.tag ?? tag, "--min-version", extra.min ?? "0.17.0", "--file", extra.file ?? file, "--checksums", extra.sums ?? sums, "--sig", extra.sig ?? sig];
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
    const message = join(dir, "vector-message");
    const out = execFileSync("bash", ["-c", `source ${JSON.stringify(SCRIPT)}; build_message ${JSON.stringify(message)} ${tag} ${JSON.stringify(sums)}; od -An -v -tx1 ${JSON.stringify(message)} | tr -d ' \\n'; verify_signature ${JSON.stringify(message)} ${JSON.stringify(sig)} ${KEY}`], { encoding: "utf8" });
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

  test("production execution has no release-key override and trusts only the pinned keys", () => {
    const f = fixture();
    const pinned = runDirect(f.args());
    assert.notEqual(pinned.status, 0);
    assert.match(pinned.stderr, /with a pinned release authority key/);
    assert.doesNotMatch(pinned.stderr + pinned.stdout, /UNPINNED TEST KEY/);
    const text = readFileSync(SCRIPT, "utf8");
    assert.doesNotMatch(text, /--release-key/);
    const overridden = runDirect([...f.args(), "--release-key", KEY]);
    assert.notEqual(overridden.status, 0);
    assert.match(overridden.stderr, /usage:/);
  });

  test("the shared negative checksum corpus fails after a valid signature", () => {
    for (const c of corpus.checksums) {
      const f = fixture();
      writeFileSync(f.sums, Buffer.from(c.hex, "hex"));
      signSums(f.sums, f.sig);
      const out = run(f.args());
      assert.notEqual(out.status, 0, `${c.name} unexpectedly accepted`);
    }
  });

  test("the shared negative tag and minimum corpus fails even when the signature matches", () => {
    for (const c of corpus.tags) {
      const f = fixture();
      signSums(f.sums, f.sig, c.tag);
      const out = run(f.args({ tag: c.tag }));
      assert.notEqual(out.status, 0, `${c.name} unexpectedly accepted`);
    }
    for (const c of corpus.min_versions) {
      const f = fixture();
      const out = run(f.args({ min: c.min }));
      assert.notEqual(out.status, 0, `${c.name} unexpectedly accepted`);
    }
  });

  test("missing option values are explicit in both release shell tools", () => {
    for (const c of corpus.arguments) {
      const out = runDirect(c.argv);
      assert.notEqual(out.status, 0, c.name);
      assert.match(out.stderr, /needs a value/, `${c.name}: ${out.stderr}`);
    }
    const signer = spawnSync(SIGNER, ["--tag"], { encoding: "utf8" });
    assert.notEqual(signer.status, 0);
    assert.match(signer.stderr, /--tag needs a value/);
  });

  test("a backslash in the tarball's path does not change its hash", () => {
    const f = fixture();
    const weird = join(f.d, "back\\slash");
    mkdirSync(weird);
    const file = join(weird, "klav-forward-linux-x86_64.tar.gz");
    copyFileSync(f.file, file);
    const out = run(f.args({ file }));
    assert.equal(out.status, 0, out.stderr);
  });

  test("the rollback comparison fails closed unless it is exactly 0 or 1", () => {
    const f = fixture();
    assert.equal(runComparator(f.args(), "0").status, 0);
    for (const mode of ["-1", "empty", "bogus", "2", "status"]) {
      const out = runComparator(f.args(), mode);
      assert.notEqual(out.status, 0, `comparator ${mode} unexpectedly accepted`);
    }
  });

  test("sign-checksums uses the same strict tag grammar and a clear malformed-key error", () => {
    const f = fixture();
    const pem = join(dir, "strict-key.pem");
    writeFileSync(pem, privateKey().export({ format: "pem", type: "pkcs8" }));
    for (const c of corpus.tags) {
      const out = spawnSync(SIGNER, ["--tag", c.tag, "--checksums", f.sums, "--key-file", pem, "--release-key", KEY, "--out", join(f.d, "x.sig")], { encoding: "utf8" });
      assert.notEqual(out.status, 0, `${c.name} unexpectedly signed`);
    }
    const malformed = spawnSync(SIGNER, ["--tag", tag, "--checksums", f.sums, "--key-file", pem, "--release-key", "abc"], { encoding: "utf8" });
    assert.notEqual(malformed.status, 0);
    assert.match(malformed.stderr, /--release-key is malformed: expected exactly 64 lowercase hexadecimal characters/);
  });

  test("OpenSSL 1.x is an explicit tool error, not a signature failure", () => {
    const fakebin = mkdtempSync(join(dir, "fake-openssl-"));
    const fake = join(fakebin, "openssl");
    writeFileSync(fake, "#!/usr/bin/env bash\nif [ \"${1-}\" = version ]; then echo 'OpenSSL 1.1.1w  11 Sep 2023'; exit 0; fi\nexit 99\n");
    chmodSync(fake, 0o755);
    const env = { ...process.env, PATH: `${fakebin}:${process.env.PATH}` };
    const f = fixture();
    const verify = runDirect(f.args(), env);
    assert.notEqual(verify.status, 0);
    assert.match(verify.stderr, /OpenSSL 3 or later is required/);
    assert.doesNotMatch(verify.stderr, /does not verify/);
    const pem = join(dir, "openssl-version-key.pem");
    writeFileSync(pem, privateKey().export({ format: "pem", type: "pkcs8" }));
    const signOut = spawnSync(SIGNER, ["--tag", tag, "--checksums", f.sums, "--key-file", pem, "--release-key", KEY], { encoding: "utf8", env });
    assert.notEqual(signOut.status, 0);
    assert.match(signOut.stderr, /OpenSSL 3 or later is required/);
  });

  test("shasum is the fallback when sha256sum is absent", () => {
    const tools = join(dir, "no-sha256sum-bin");
    mkdirSync(tools);
    for (const tool of ["env", "bash", "openssl", "od", "tr", "awk", "tail", "wc", "mktemp", "shasum", "rm", "mv"]) {
      const path = execFileSync("bash", ["-c", 'type -P "$1"', "bash", tool], { encoding: "utf8" }).trim();
      symlinkSync(path, join(tools, tool));
    }
    const f = fixture();
    const out = spawnSync("bash", [HARNESS, SCRIPT, KEY, ...f.args()], { encoding: "utf8", env: { ...process.env, PATH: tools } });
    assert.equal(out.status, 0, out.stderr);
  });

  test("orders prereleases as strict semver", () => {
    const out = execFileSync("bash", ["-c", `source ${JSON.stringify(SCRIPT)}; semver_cmp 1.0.0-beta.2 1.0.0-beta.11; semver_cmp 1.0.0-alpha 1.0.0; semver_cmp 1.0.0 1.0.0-alpha; semver_cmp 999999999999999999999.0.0 1000000000000000000000.0.0`], { encoding: "utf8" }).trim().split("\n");
    assert.deepEqual(out, ["-1", "-1", "1", "-1"]);
  });
});
