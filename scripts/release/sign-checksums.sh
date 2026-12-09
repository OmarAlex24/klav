#!/usr/bin/env bash
# Offline release-authority signer for SHA256SUMS (ADR 0058 §5.2). The key
# may come from a fifo (--key-file -, or the path klav inject --fifo serves)
# and is never printed. The output is the raw 64-byte Ed25519 signature users
# download as SHA256SUMS.sig. Needs bash, OpenSSL 3+ and standard Unix tools.
set -euo pipefail
export LC_ALL=C

die() { printf 'sign-checksums: %s\n' "$*" >&2; exit 1; }
usage() { die 'usage: sign-checksums.sh --tag vX.Y.Z --checksums SHA256SUMS --key-file KEY.pem|- --release-key HEX [--out SHA256SUMS.sig]'; }

MAX_RELEASE_TAG=64
# The same strict-semver grammar as verify-download.sh and klav-core: no
# leading zeroes, no empty prerelease identifiers and no trailing dot.
SEMVER_ID_RE='(0|[1-9][0-9]*|[0-9A-Za-z]*[A-Za-z][0-9A-Za-z]*)'
SEMVER_STRICT_RE="^(0|[1-9][0-9]*)\\.(0|[1-9][0-9]*)\\.(0|[1-9][0-9]*)(-${SEMVER_ID_RE}(\\.${SEMVER_ID_RE})*)?$"

semver_ok() {
  local v=$1
  [ ${#v} -le 64 ] || return 1
  [[ $v =~ $SEMVER_STRICT_RE ]]
}

need_tools() {
  local tool openssl_version
  for tool in openssl od tr awk wc mktemp; do
    command -v "$tool" >/dev/null 2>&1 || die "$tool is required"
  done
  if ! command -v sha256sum >/dev/null 2>&1 && ! command -v shasum >/dev/null 2>&1; then
    die 'sha256sum or shasum is required'
  fi
  openssl_version=$(openssl version 2>/dev/null) || openssl_version=''
  if [[ ! $openssl_version =~ ^OpenSSL\ ([0-9]+)\. ]] || (( BASH_REMATCH[1] < 3 )); then
    die "OpenSSL 3 or later is required (found ${openssl_version:-none}); on macOS use Homebrew OpenSSL first in PATH"
  fi
}

# stdin mode matters: when a path contains a backslash, sha256sum's escaped
# output starts with a backslash and would look like a different digest.
sha256_file() {
  if command -v sha256sum >/dev/null 2>&1; then
    sha256sum <"$1" | awk '{print $1}'
  else
    shasum -a 256 <"$1" | awk '{print $1}'
  fi
}

hex_u32() { printf '%08x' "$1"; }

# hex_to_bin HEX writes the binary bytes, without depending on xxd.
hex_to_bin() {
  local hex=$1 i
  [[ $hex =~ ^([0-9a-fA-F]{2})*$ ]] || return 1
  for ((i=0; i<${#hex}; i+=2)); do
    printf '%b' "\\x${hex:i:2}"
  done
}

tag='' sums='' keyfile='' out='' wantkey=''
while [ $# -gt 0 ]; do
  case $1 in
    --tag|--checksums|--key-file|--out|--release-key)
      if [ $# -lt 2 ] || [[ ${2-} == --* ]]; then die "$1 needs a value"; fi
      ;;
  esac
  case $1 in
    --tag) tag=$2; shift 2;;
    --checksums) sums=$2; shift 2;;
    --key-file) keyfile=$2; shift 2;;
    --out) out=$2; shift 2;;
    --release-key) wantkey=$2; shift 2;;
    *) usage;;
  esac
done
[ -n "$tag" ] && [ -n "$sums" ] && [ -n "$keyfile" ] && [ -n "$wantkey" ] || die 'missing --tag, --checksums, --key-file or --release-key'
[[ $wantkey =~ ^[0-9a-f]{64}$ ]] || die '--release-key is malformed: expected exactly 64 lowercase hexadecimal characters of the release authority public key'
[ -f "$sums" ] || die "no checksum file at $sums"
[[ $tag == v* ]] || die '--tag must be a release tag such as v0.17.0'
[ ${#tag} -le "$MAX_RELEASE_TAG" ] || die "--tag must be at most $MAX_RELEASE_TAG bytes, including its leading v"
semver_ok "${tag#v}" || die '--tag must be strict semver after its v: no leading zeroes, empty identifiers or trailing dots'
need_tools
[ -z "$out" ] && out=$sums.sig

tmp=$(mktemp -d); trap 'rm -rf "$tmp"' EXIT
keyinput=$keyfile
if [ "$keyfile" = - ]; then
  keyinput=/dev/stdin
elif [ ! -e "$keyfile" ]; then
  die "no key file or fifo at $keyfile"
fi
hex_to_bin "302a300506032b6570032100${wantkey}" >"$tmp/pub.der"
label='klav/v1/sig/release-checksums'
digest=$(sha256_file "$sums") || die "could not hash $sums"
{
  hex_to_bin "$(hex_u32 ${#label})"
  printf '%s' "$label"
  hex_to_bin "$(hex_u32 ${#tag})"
  printf '%s' "$tag"
  hex_to_bin "$(hex_u32 32)"
  hex_to_bin "$digest"
} >"$tmp/message"
openssl pkeyutl -sign -rawin -inkey "$keyinput" -in "$tmp/message" -out "$tmp/sig" || die 'openssl could not sign with the key: nothing written'
[ "$(wc -c <"$tmp/sig" | awk '{print $1}')" = 64 ] || die 'the signature is not 64 bytes'
openssl pkeyutl -verify -rawin -pubin -keyform DER -inkey "$tmp/pub.der" -sigfile "$tmp/sig" -in "$tmp/message" >/dev/null 2>&1 || die 'the key is not the release authority key named by --release-key: nothing written'
mv "$tmp/sig" "$out"
printf 'wrote %s (raw 64-byte Ed25519 signature over the release checksums of %s)\n' "$out" "$tag"
