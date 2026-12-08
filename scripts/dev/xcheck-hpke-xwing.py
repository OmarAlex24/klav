#!/usr/bin/env python3
"""Independent cross-check of docs/vectores/hpke-xwing.json (ADR 0057 §7).

`hpke`'s own known-answer tests pair X-Wing with TurboSHAKE128, not with
Klav's HKDF-SHA256, so the v2 suite's vectors are checked here with code
that shares nothing with the Rust side:

- ML-KEM-768 from kyber-py (pure Python, FIPS 203), passed by path;
- X25519 written out from RFC 7748 below;
- X-Wing's key expansion and combiner from draft-connolly-cfrg-xwing-kem;
- RFC 9180's key schedule with the standard library's HMAC-SHA256;
- ChaCha20-Poly1305 and Ed25519 from `cryptography` (OpenSSL).

It recomputes every identity, public key, encapsulation, shared secret,
key, nonce and blob in the file from its inputs, byte for byte, and checks
that the low-order X25519 shares really give an all-zero X25519 secret.

Not part of any build. Usage, with kyber-py unpacked in its own directory:

    python3 -m pip download --no-deps kyber-py==1.2.0 -d <dl>
    python3 -I -m zipfile -e <dl>/kyber_py-1.2.0-py3-none-any.whl <kyber>
    python3 -I scripts/dev/xcheck-hpke-xwing.py --kyber <kyber> \
        docs/vectores/hpke-xwing.json [--xwing-kat <x-wing>/tests/test-vectors.json]

`--xwing-kat` first checks this X-Wing against the draft's own vectors
(the `x-wing` crate ships them in `tests/test-vectors.json`).
"""

import argparse
import hashlib
import hmac
import json
import sys

# --------------------------------------------------------------- X25519 --

P = 2**255 - 19
A24 = 121665


def _decode_scalar(k: bytes) -> int:
    b = bytearray(k)
    b[0] &= 248
    b[31] &= 127
    b[31] |= 64
    return int.from_bytes(b, "little")


def _decode_u(u: bytes) -> int:
    b = bytearray(u)
    b[31] &= 127
    return int.from_bytes(b, "little") % P


def x25519(k: bytes, u: bytes) -> bytes:
    """RFC 7748 §5, Montgomery ladder; never refuses an all-zero output."""
    k_int, x1 = _decode_scalar(k), _decode_u(u)
    x2, z2, x3, z3, swap = 1, 0, x1, 1, 0
    for t in reversed(range(255)):
        bit = (k_int >> t) & 1
        swap ^= bit
        if swap:
            x2, x3, z2, z3 = x3, x2, z3, z2
        swap = bit
        a, b = (x2 + z2) % P, (x2 - z2) % P
        aa, bb = a * a % P, b * b % P
        e = (aa - bb) % P
        c, d = (x3 + z3) % P, (x3 - z3) % P
        da, cb = d * a % P, c * b % P
        x3 = (da + cb) ** 2 % P
        z3 = x1 * (da - cb) ** 2 % P
        x2 = aa * bb % P
        z2 = e * (aa + A24 * e) % P
    if swap:
        x2, z2 = x3, z3
    return (x2 * pow(z2, P - 2, P) % P).to_bytes(32, "little")


BASE = (9).to_bytes(32, "little")

# --------------------------------------------------------------- X-Wing --

XWING_LABEL = b"\\.//^\\"


def xwing_expand(sk: bytes, ml_kem):
    expanded = hashlib.shake_256(sk).digest(96)
    pk_m, dk_m = ml_kem._keygen_internal(expanded[0:32], expanded[32:64])
    sk_x = expanded[64:96]
    return pk_m, dk_m, sk_x, x25519(sk_x, BASE)


def xwing_public_key(sk: bytes, ml_kem) -> bytes:
    pk_m, _, _, pk_x = xwing_expand(sk, ml_kem)
    return pk_m + pk_x


def combiner(ss_m: bytes, ss_x: bytes, ct_x: bytes, pk_x: bytes) -> bytes:
    return hashlib.sha3_256(ss_m + ss_x + ct_x + pk_x + XWING_LABEL).digest()


def xwing_encaps(pk: bytes, eseed: bytes, ml_kem):
    pk_m, pk_x = pk[:1184], pk[1184:]
    ek_x = eseed[32:64]
    ct_x = x25519(ek_x, BASE)
    ss_x = x25519(ek_x, pk_x)
    ss_m, ct_m = ml_kem._encaps_internal(pk_m, eseed[0:32])
    return ct_m + ct_x, combiner(ss_m, ss_x, ct_x, pk_x)


def xwing_decaps(sk: bytes, ct: bytes, ml_kem):
    """`(shared secret, ss_X)`: the caller decides about an all-zero ss_X."""
    _, dk_m, sk_x, pk_x = xwing_expand(sk, ml_kem)
    ct_m, ct_x = ct[:1088], ct[1088:]
    ss_m = ml_kem.decaps(dk_m, ct_m)
    ss_x = x25519(sk_x, ct_x)
    return combiner(ss_m, ss_x, ct_x, pk_x), ss_x


# --------------------------------------------- RFC 5869 / RFC 9180 / Klav --


def hkdf_extract(salt: bytes, ikm: bytes) -> bytes:
    return hmac.new(salt, ikm, hashlib.sha256).digest()


def hkdf_expand(prk: bytes, info: bytes, length: int) -> bytes:
    out, block, counter = b"", b"", 1
    while len(out) < length:
        block = hmac.new(prk, block + info + bytes([counter]), hashlib.sha256).digest()
        out += block
        counter += 1
    return out[:length]


SUITE_ID = b"HPKE" + (0x647A).to_bytes(2, "big") + (1).to_bytes(2, "big") + (3).to_bytes(2, "big")


def labeled_extract(salt: bytes, label: bytes, ikm: bytes) -> bytes:
    return hkdf_extract(salt, b"HPKE-v1" + SUITE_ID + label + ikm)


def labeled_expand(prk: bytes, label: bytes, info: bytes, length: int) -> bytes:
    return hkdf_expand(
        prk, length.to_bytes(2, "big") + b"HPKE-v1" + SUITE_ID + label + info, length
    )


def key_schedule_base(shared_secret: bytes, info: bytes):
    context = (
        b"\x00"
        + labeled_extract(b"", b"psk_id_hash", b"")
        + labeled_extract(b"", b"info_hash", info)
    )
    secret = labeled_extract(shared_secret, b"secret", b"")
    return (
        labeled_expand(secret, b"key", context, 32),
        labeled_expand(secret, b"base_nonce", context, 12),
    )


def lp(field: bytes) -> bytes:
    return len(field).to_bytes(4, "big") + field


def tuple_(label: str, *fields: bytes) -> bytes:
    return lp(label.encode()) + b"".join(lp(f) for f in fields)


def clamp(k: bytes) -> bytes:
    b = bytearray(k)
    b[0] &= 248
    b[31] &= 127
    b[31] |= 64
    return bytes(b)


def kem_seed(x25519_seed: bytes, ed25519_seed: bytes) -> bytes:
    """Spec §17.3: HKDF-SHA256(∅, x25519_sk ‖ ed25519_seed, tuple(label))."""
    ikm = clamp(x25519_seed) + ed25519_seed
    prk = hkdf_extract(b"\x00" * 32, ikm)
    return hkdf_expand(prk, tuple_("klav/v2/identity/kem-seed"), 32)


def fingerprint_v2(xwing_pk: bytes, ed25519_pk: bytes) -> bytes:
    return hashlib.sha256(tuple_("klav/v2/identity/fingerprint", xwing_pk, ed25519_pk)).digest()


# ----------------------------------------------------------------- check --


class Checker:
    def __init__(self, ml_kem, aead, ed25519):
        self.ml_kem, self.aead, self.ed25519 = ml_kem, aead, ed25519
        self.checks = 0

    def eq(self, what, got, want):
        if got != want:
            sys.exit(f"MISMATCH {what}:\n  got  {got.hex() if isinstance(got, bytes) else got}\n  want {want.hex() if isinstance(want, bytes) else want}")
        self.checks += 1

    def identity(self, case, prefix):
        x, ed = bytes.fromhex(case[f"{prefix}_x25519_seed"]), bytes.fromhex(case[f"{prefix}_ed25519_seed"])
        seed = kem_seed(x, ed)
        ed_pk = self.ed25519.from_private_bytes(ed).public_key().public_bytes_raw()
        pk = xwing_public_key(seed, self.ml_kem)
        return seed, pk, ed_pk

    def seal(self, what, pk, eseed, info, header, plaintext, blob):
        """Rebuilds `header ‖ enc ‖ ct` and checks it against `blob`."""
        enc, ss = xwing_encaps(pk, eseed, self.ml_kem)
        key, nonce = key_schedule_base(ss, info)
        rebuilt = header + enc + self.aead(key).encrypt(nonce, plaintext, header)
        self.eq(f"{what} blob", rebuilt, blob)
        return ss, key, nonce

    def run(self, vectors):
        cases = {c["name"]: c for c in vectors["cases"]}
        h = bytes.fromhex

        c = cases["identity"]
        seed, pk, ed_pk = self.identity(c, "account")
        self.eq("identity kem_seed", seed, h(c["kem_seed"]))
        self.eq("identity xwing_public_key", pk, h(c["xwing_public_key"]))
        v2 = b"\x02\x05" + pk + ed_pk
        self.eq("identity public_identity_v2", v2, h(c["public_identity_v2"]))
        self.eq("identity fingerprint_v2", fingerprint_v2(pk, ed_pk), h(c["fingerprint_v2"]))
        x_pk = x25519(h(c["account_x25519_seed"]), BASE)
        v1 = b"\x01\x05" + x_pk + ed_pk
        self.eq("identity public_identity_v1", v1, h(c["public_identity_v1"]))
        message = tuple_("klav/v2/sig/identity", h(c["subject_id"]), v1, v2)
        self.eq("identity cross_signature_message", message, h(c["cross_signature_message"]))
        self.ed25519.from_private_bytes(h(c["account_ed25519_seed"])).public_key().verify(
            h(c["cross_signature"]), message
        )
        self.checks += 1

        for name in ("suite-base-empty-aad", "suite-base"):
            c = cases[name]
            seed = h(c["recipient_seed"])
            pk = xwing_public_key(seed, self.ml_kem)
            self.eq(f"{name} recipient_public_key", pk, h(c["recipient_public_key"]))
            enc, ss = xwing_encaps(pk, h(c["encapsulation_randomness"]), self.ml_kem)
            self.eq(f"{name} enc", enc, h(c["enc"]))
            self.eq(f"{name} shared_secret", ss, h(c["shared_secret"]))
            self.eq(f"{name} decaps", xwing_decaps(seed, enc, self.ml_kem)[0], ss)
            key, nonce = key_schedule_base(ss, h(c["info"]))
            self.eq(f"{name} key", key, h(c["key"]))
            self.eq(f"{name} base_nonce", nonce, h(c["base_nonce"]))
            ct = self.aead(key).encrypt(nonce, h(c["plaintext"]), h(c["aad"]))
            self.eq(f"{name} ciphertext", ct, h(c["ciphertext"]))

        c = cases["non-contributory"]
        seed, pk, ed_pk = self.identity(c, "recipient")
        info = tuple_(
            "klav/v2/share/project-key",
            h(c["account_id"]), h(c["vault_id"]), h(c["project_id"]), fingerprint_v2(pk, ed_pk),
        )
        self.eq("non-contributory info", info, h(c["info"]))
        header = b"\x02\x21"
        self.seal("non-contributory honest", pk, h(c["encapsulation_randomness"]), info, header, h(c["key"]), h(c["honest_blob"]))
        for r in c["results"]:
            blob = h(r["blob"])
            enc = blob[2:1122]
            self.eq("non-contributory share", enc[1088:], h(r["point"]))
            ss, ss_x = xwing_decaps(seed, enc, self.ml_kem)
            self.eq("non-contributory X25519 secret is all zeros", ss_x, b"\x00" * 32)
            self.eq("non-contributory shared secret if accepted", ss, h(r["shared_secret_if_accepted"]))
            key, nonce = key_schedule_base(ss, info)
            self.eq("non-contributory blob", header + enc + self.aead(key).encrypt(nonce, h(c["key"]), header), blob)
            self.eq("non-contributory refused", (r["decap"], r["open"]), ("decap_error", "decryption"))

        for name, kind, label, fields in (
            ("shared-project-key", 0x21, "klav/v2/share/project-key", ("account_id", "vault_id", "project_id")),
            ("shared-item-key", 0x23, "klav/v2/share/item-key", ("account_id", "vault_id", "project_id", "item_id")),
        ):
            c = cases[name]
            seed, pk, ed_pk = self.identity(c, "recipient")
            info = tuple_(label, *(h(c[f]) for f in fields), fingerprint_v2(pk, ed_pk))
            self.eq(f"{name} info", info, h(c["info"]))
            self.eq(f"{name} length", len(h(c["blob"])), 1170)
            self.cross(name, c, pk, info, bytes([2, kind]), h(c["key"]))

        c = cases["link-payload"]
        pk = xwing_public_key(h(c["recipient_seed"]), self.ml_kem)
        self.eq("link-payload pk_n", pk, h(c["pk_n"]))
        offer = h(c["offer"])
        commitment = hashlib.sha256(tuple_("klav/v2/link/pk", pk)).digest()
        self.eq("link-payload offer", offer[:3] + offer[19:51], b"\x02\x08A" + commitment)
        info = tuple_("klav/v2/link/payload", offer[3:19], hashlib.sha256(offer).digest(), pk)
        self.eq("link-payload info", info, h(c["info"]))
        plaintext = h(c["plaintext"])
        payload = json.loads(plaintext)
        self.eq("link-payload plaintext fields", (payload["email"], payload["server"]), (c["email"], c["server"]))
        self.cross("link-payload", c, pk, info, b"\x02\x22", plaintext)

        c = cases["secret-request"]
        seed, pk, ed_pk = self.identity(c, "recipient")
        info = tuple_(
            "klav/v2/agent/secret-request",
            h(c["account_id"]), h(c["agent_id"]), h(c["request_id"]), fingerprint_v2(pk, ed_pk),
        )
        self.eq("secret-request info", info, h(c["info"]))
        self.cross("secret-request", c, pk, info, b"\x02\x25", c["plaintext"].encode())

        c = cases["enclave-handoff"]
        pk = xwing_public_key(h(c["joiner_seed"]), self.ml_kem)
        self.eq("enclave-handoff xwing_ek", pk, h(c["xwing_ek"]))
        commitment = b"\x02\x28" + hashlib.sha256(tuple_("klav/v2/proxy/handoff-key", pk)).digest()
        self.eq("enclave-handoff commitment", commitment, h(c["commitment"]))
        info = tuple_(
            "klav/v2/proxy/enclave-handoff",
            h(c["holder_pcr0"]), h(c["joiner_pcr0"]), h(c["holder_document_nonce"]), h(c["joiner_document_nonce"]),
        )
        self.eq("enclave-handoff info", info, h(c["info"]))
        self.cross("enclave-handoff", c, pk, info, b"\x02\x28", h(c["hosted_seed"]) + c["state"].encode())

        c = cases["pg-statement"]
        seed, pk, ed_pk = self.identity(c, "recipient")
        info = tuple_(
            "klav/v2/proxy/pg-statement-seal",
            h(c["account_id"]), h(c["agent_id"]), h(c["item_id"]), fingerprint_v2(pk, ed_pk),
        )
        self.eq("pg-statement info", info, h(c["info"]))
        self.cross("pg-statement", c, pk, info, b"\x02\x29", h(c["plaintext"]))

    def cross(self, name, c, pk, info, header, plaintext):
        h = bytes.fromhex
        blob = h(c["blob"])
        self.eq(f"{name} header", blob[:2], header)
        self.eq(f"{name} length", len(blob), 2 + 1120 + len(plaintext) + 16)
        ss, key, nonce = self.seal(name, pk, h(c["encapsulation_randomness"]), info, header, plaintext, blob)
        self.eq(f"{name} shared_secret", ss, h(c["cross_check"]["shared_secret"]))
        self.eq(f"{name} key", key, h(c["cross_check"]["key"]))
        self.eq(f"{name} base_nonce", nonce, h(c["cross_check"]["base_nonce"]))


def main():
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("vectors")
    parser.add_argument("--kyber", required=True, help="directory with the kyber_py package")
    parser.add_argument("--xwing-kat", help="the X-Wing draft's test-vectors.json")
    args = parser.parse_args()
    sys.path.insert(0, args.kyber)
    from kyber_py.ml_kem import ML_KEM_768
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    from cryptography.hazmat.primitives.ciphers.aead import ChaCha20Poly1305

    checker = Checker(ML_KEM_768, ChaCha20Poly1305, Ed25519PrivateKey)
    if args.xwing_kat:
        with open(args.xwing_kat) as f:
            for i, kat in enumerate(json.load(f)):
                h = bytes.fromhex
                checker.eq(f"KAT {i} pk", xwing_public_key(h(kat["seed"]), ML_KEM_768), h(kat["pk"]))
                ct, ss = xwing_encaps(h(kat["pk"]), h(kat["eseed"]), ML_KEM_768)
                checker.eq(f"KAT {i} ct", ct, h(kat["ct"]))
                checker.eq(f"KAT {i} ss", ss, h(kat["ss"]))
                checker.eq(f"KAT {i} decaps", xwing_decaps(h(kat["seed"]), ct, ML_KEM_768)[0], ss)
        print(f"X-Wing draft KATs: ok ({checker.checks} checks)")
    with open(args.vectors) as f:
        vectors = json.load(f)
    before = checker.checks
    checker.run(vectors)
    print(f"{args.vectors}: ok ({checker.checks - before} checks)")


if __name__ == "__main__":
    main()
