#!/usr/bin/env bash
# Offline release-authority signer for SHA256SUMS (ADR 0058 §5.2). The key
# may come from a fifo (--key-file -) and is never printed. The output is the
# raw 64-byte Ed25519 signature users download as SHA256SUMS.sig.
set -euo pipefail
die() { printf 'sign-checksums: %s\n' "$*" >&2; exit 1; }
tag='' sums='' keyfile='' out='' wantkey=''
while [ $# -gt 0 ]; do
  case $1 in
    --tag) tag=${2-}; shift 2;;
    --checksums) sums=${2-}; shift 2;;
    --key-file) keyfile=${2-}; shift 2;;
    --out) out=${2-}; shift 2;;
    --release-key) wantkey=${2-}; shift 2;;
    *) die 'usage: sign-checksums.sh --tag vX.Y.Z --checksums SHA256SUMS --key-file KEY.pem|- --release-key HEX [--out SHA256SUMS.sig]';;
  esac
done
[ -n "$tag" ] && [ -n "$sums" ] && [ -n "$keyfile" ] && [ -n "$wantkey" ] || die 'missing --tag, --checksums, --key-file or --release-key'
[[ $wantkey =~ ^[0-9a-f]{64}$ ]] || die '--release-key must be the expected public key in lowercase hex'
[ -f "$sums" ] || die "no checksum file at $sums"
[[ $tag =~ ^v[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z.]+)?$ ]] || die '--tag must look like v0.17.0 or v0.17.0-beta.1'
command -v openssl >/dev/null || die 'openssl is required (OpenSSL 3+)'
command -v xxd >/dev/null || die 'xxd is required'
[ -z "$out" ] && out=$sums.sig

tmp=$(mktemp -d); trap 'rm -rf "$tmp"' EXIT
keyinput=$keyfile
if [ "$keyfile" = - ]; then
  keyinput=/dev/stdin
elif [ ! -f "$keyfile" ]; then
  die "no key file at $keyfile"
fi
printf '302a300506032b6570032100%s' "$wantkey" | xxd -r -p >"$tmp/pub.der"
label='klav/v1/sig/release-checksums'
digest=$(sha256sum "$sums" | awk '{print $1}')
labelhex=$(printf '%s' "$label" | xxd -p -c 256)
taghex=$(printf '%s' "$tag" | xxd -p -c 256)
{
  printf '%08x%s' "${#label}" "$labelhex"
  printf '%08x%s' "${#tag}" "$taghex"
  printf '%08x%s' 32 "$digest"
} | xxd -r -p >"$tmp/message"
openssl pkeyutl -sign -rawin -inkey "$keyinput" -in "$tmp/message" -out "$tmp/sig" || die 'openssl could not sign with the key: nothing written'
[ "$(wc -c <"$tmp/sig" | tr -d ' ')" = 64 ] || die 'the signature is not 64 bytes'
openssl pkeyutl -verify -rawin -pubin -keyform DER -inkey "$tmp/pub.der" -sigfile "$tmp/sig" -in "$tmp/message" >/dev/null 2>&1 || die 'the new signature did not verify'
mv -- "$tmp/sig" "$out"
printf 'wrote %s (raw 64-byte Ed25519 signature over the release checksums of %s)\n' "$out" "$tag"
