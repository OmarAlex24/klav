// The production release-authority pins must be byte-for-byte identical in
// every shipped verifier and image.
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { test } from "node:test";
import { fileURLToPath } from "node:url";

import { RELEASE_AUTHORITY_KEYS } from "../kit.mjs";

const ROOT = join(dirname(fileURLToPath(import.meta.url)), "..", "..", "..");
const read = (path) => readFileSync(join(ROOT, path), "utf8");

function coreKeys() {
  const text = read("crates/klav-core/src/crypto/release.rs");
  const block = text.match(/pub const RELEASE_AUTHORITY_KEYS: &\[\[u8; 32\]\] = &\[(.*?)\n\];/s);
  assert.ok(block, "RELEASE_AUTHORITY_KEYS block not found");
  return [...block[1].matchAll(/\[((?:\s*0x[0-9a-f]{2},){32}\s*)\]/g)].map((m) =>
    [...m[1].matchAll(/0x([0-9a-f]{2})/g)].map((b) => b[1]).join("")
  );
}

function shellKeys() {
  const block = read("scripts/release/verify-download.sh").match(/RELEASE_AUTHORITY_KEYS=\(\n(.*?)\n\)/s);
  assert.ok(block, "shell RELEASE_AUTHORITY_KEYS block not found");
  return [...block[1].matchAll(/\b[0-9a-f]{64}\b/g)].map((m) => m[0]);
}

function enclaveKeys() {
  const text = read("deploy/nitro/Dockerfile.enclave");
  const line = text.match(/^ENV KLAV_ENCLAVE_RELEASE_KEYS="([0-9a-f,]+)"$/m);
  assert.ok(line, "KLAV_ENCLAVE_RELEASE_KEYS not found");
  return line[1].split(",");
}

test("klav-core, kit.mjs, verify-download.sh and the enclave pin the same release keys", () => {
  assert.deepEqual(coreKeys(), RELEASE_AUTHORITY_KEYS);
  assert.deepEqual(shellKeys(), RELEASE_AUTHORITY_KEYS);
  assert.deepEqual(enclaveKeys(), RELEASE_AUTHORITY_KEYS);
});
