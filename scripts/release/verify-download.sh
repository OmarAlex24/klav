#!/usr/bin/env bash
# Verify one Klav release tarball in a clean Linux sandbox, without klav
# installed (ADR 0058 §5.2). The signed bytes are
# tuple("klav/v1/sig/release-checksums", tag, SHA-256(SHA256SUMS)).
# The pinned keys are klav_core::crypto::release::RELEASE_AUTHORITY_KEYS,
# byte for byte. This file can also be sourced by its tests: then only its
# functions are loaded and main does not run.
if (( BASH_VERSINFO[0] < 4 || (BASH_VERSINFO[0] == 4 && BASH_VERSINFO[1] < 4) )); then
  printf 'verify-download: bash 4.4 or later is required (this is bash %s)\n' "${BASH_VERSION:-unknown}" >&2
  exit 1
fi
set -euo pipefail
export LC_ALL=C

RELEASE_AUTHORITY_KEYS=(
  a8aa68a51a5d6cee7b2c2789cea049ac1c6a2f80d98d1416ddc49fcf074abc45
  b25c2385c2179b8fd404e12b513ab512aa2048ec14b4b03bfb62d08c0e189e88
)
KLAV_RELEASE_LABEL='klav/v1/sig/release-checksums'
MAX_RELEASE_TAG=64
# A prerelease identifier is either a decimal number without a leading zero,
# or ASCII letters and digits with at least one letter. The release grammar
# admits no hyphen inside the suffix, so strict semver here is exact.
SEMVER_ID_RE='(0|[1-9][0-9]*|[0-9A-Za-z]*[A-Za-z][0-9A-Za-z]*)'
SEMVER_STRICT_RE="^(0|[1-9][0-9]*)\\.(0|[1-9][0-9]*)\\.(0|[1-9][0-9]*)(-${SEMVER_ID_RE}(\\.${SEMVER_ID_RE})*)?$"

die() { printf 'verify-download: %s\n' "$*" >&2; exit 1; }
usage() { die "usage: $0 --tag vX.Y.Z --min-version X.Y.Z --file TARBALL --checksums SHA256SUMS --sig SHA256SUMS.sig"; }

need_tools() {
  local tool openssl_version
  for tool in openssl od tr awk tail wc mktemp; do
    command -v "$tool" >/dev/null 2>&1 || die "$tool is required"
  done
  if ! command -v sha256sum >/dev/null 2>&1 && ! command -v shasum >/dev/null 2>&1; then
    die 'sha256sum or shasum is required'
  fi
  openssl_version=$(openssl version 2>/dev/null) || openssl_version=''
  if [[ ! $openssl_version =~ ^OpenSSL\ ([0-9]+)\. ]] || (( BASH_REMATCH[1] < 3 )); then
    die "OpenSSL 3 or later is required (found ${openssl_version:-none})"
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

# hex_to_bin HEX writes the binary bytes. od + printf keep this script free of
# an xxd dependency; the input is internally generated or validated hex.
hex_to_bin() {
  local hex=$1 i
  [[ $hex =~ ^([0-9a-fA-F]{2})*$ ]] || return 1
  for ((i=0; i<${#hex}; i+=2)); do
    printf '%b' "\\x${hex:i:2}"
  done
}

# Writes the exact tuple message in binary to $1.
build_message() {
  local out=$1 tag=$2 sums=$3 digest_hex
  digest_hex=$(sha256_file "$sums") || return 1
  {
    hex_to_bin "$(hex_u32 ${#KLAV_RELEASE_LABEL})"
    printf '%s' "$KLAV_RELEASE_LABEL"
    hex_to_bin "$(hex_u32 ${#tag})"
    printf '%s' "$tag"
    hex_to_bin "$(hex_u32 32)"
    hex_to_bin "$digest_hex"
  } >"$out"
}

# verify_signature MESSAGE SIG KEY_HEX [KEY_HEX...]
verify_signature() {
  local message=$1 sig=$2 tmp key rc=1
  shift 2
  [ "$(wc -c <"$sig" | awk '{print $1}')" = 64 ] || return 1
  [ $# -gt 0 ] || return 1
  tmp=$(mktemp -d); trap 'rm -rf "$tmp"' RETURN
  for key in "$@"; do
    [[ $key =~ ^[0-9a-f]{64}$ ]] || continue
    hex_to_bin "302a300506032b6570032100${key}" >"$tmp/key.der"
    if openssl pkeyutl -verify -rawin -pubin -keyform DER -inkey "$tmp/key.der" -sigfile "$sig" -in "$message" >/dev/null 2>&1; then
      rc=0; break
    fi
  done
  rm -rf "$tmp"; trap - RETURN
  return "$rc"
}

semver_parts() {
  local v=$1 core pre i id IFS=.
  [ ${#v} -le 64 ] || return 1
  [[ $v =~ $SEMVER_STRICT_RE ]] || return 1
  core=${v%%-*}; pre=''
  [[ $v == *-* ]] && pre=${v#*-}
  read -r SEMVER_MAJOR SEMVER_MINOR SEMVER_PATCH <<<"$core"
  SEMVER_PRE=$pre
  SEMVER_IDS=()
  if [ -n "$pre" ]; then
    IFS=. read -ra SEMVER_IDS <<<"$pre"
    [ ${#SEMVER_IDS[@]} -gt 0 ] || return 1
    for ((i=0; i<${#SEMVER_IDS[@]}; i++)); do
      id=${SEMVER_IDS[i]}
      [ -n "$id" ] || return 1
      [[ $id =~ ^[0-9A-Za-z]+$ ]] || return 1
      if [[ $id =~ ^[0-9]+$ ]] && [[ $id =~ ^0[0-9]+$ ]]; then return 1; fi
    done
  fi
}

# num_cmp A B compares decimal numbers without leading zeros as strings, so
# a very long identifier cannot overflow the shell's signed integers.
num_cmp() {
  local a=$1 b=$2
  [ "${#a}" -lt "${#b}" ] && { echo -1; return; }
  [ "${#a}" -gt "${#b}" ] && { echo 1; return; }
  [[ $a < $b ]] && { echo -1; return; }
  [[ $a != $b ]] && { echo 1; return; }
  echo 0
}

# semver_cmp A B prints -1, 0 or 1. A and B omit the release tag's leading v.
semver_cmp() {
  local amaj amin apat bmaj bmin bpat i max left right ln rn pair
  semver_parts "$1" || return 2; amaj=$SEMVER_MAJOR; amin=$SEMVER_MINOR; apat=$SEMVER_PATCH
  local apre=$SEMVER_PRE
  local -a aids=()
  for ((i=0; i<${#SEMVER_IDS[@]}; i++)); do aids+=("${SEMVER_IDS[i]}"); done
  semver_parts "$2" || return 2; bmaj=$SEMVER_MAJOR; bmin=$SEMVER_MINOR; bpat=$SEMVER_PATCH
  local bpre=$SEMVER_PRE
  local -a bids=()
  for ((i=0; i<${#SEMVER_IDS[@]}; i++)); do bids+=("${SEMVER_IDS[i]}"); done
  for pair in "$amaj $bmaj" "$amin $bmin" "$apat $bpat"; do
    set -- $pair
    case $(num_cmp "$1" "$2") in
      -1) echo -1; return;;
      1) echo 1; return;;
    esac
  done
  if [ -z "$apre" ] && [ -z "$bpre" ]; then echo 0; return; fi
  [ -z "$apre" ] && { echo 1; return; }
  [ -z "$bpre" ] && { echo -1; return; }
  max=$(( ${#aids[@]} > ${#bids[@]} ? ${#aids[@]} : ${#bids[@]} ))
  for ((i=0; i<max; i++)); do
    left=${aids[i]-}; right=${bids[i]-}
    [ -z "$left" ] && { echo -1; return; }
    [ -z "$right" ] && { echo 1; return; }
    ln=1; rn=1
    [[ $left =~ ^[0-9]+$ ]] || ln=0
    [[ $right =~ ^[0-9]+$ ]] || rn=0
    if [ "$ln$rn" = 11 ]; then
      case $(num_cmp "$left" "$right") in
        -1) echo -1; return;;
        1) echo 1; return;;
      esac
    elif [ "$ln$rn" = 10 ]; then echo -1; return
    elif [ "$ln$rn" = 01 ]; then echo 1; return
    elif [[ $left < $right ]]; then echo -1; return
    elif [[ $left != $right ]]; then echo 1; return
    fi
  done
  echo 0
}

main() {
  need_tools
  local tag='' min='' file='' sums='' sig=''
  while [ $# -gt 0 ]; do
    case $1 in
      --tag|--min-version|--file|--checksums|--sig)
        if [ $# -lt 2 ] || [[ ${2-} == --* ]]; then die "$1 needs a value"; fi
        ;;
    esac
    case $1 in
      --tag) tag=$2; shift 2;;
      --min-version) min=$2; shift 2;;
      --file) file=$2; shift 2;;
      --checksums) sums=$2; shift 2;;
      --sig) sig=$2; shift 2;;
      *) usage;;
    esac
  done
  [ -n "$tag" ] && [ -n "$min" ] && [ -n "$file" ] && [ -n "$sums" ] && [ -n "$sig" ] || usage
  [[ $tag == v* ]] || die '--tag must be a release tag such as v0.17.0'
  [ ${#tag} -le "$MAX_RELEASE_TAG" ] || die "--tag must be at most $MAX_RELEASE_TAG bytes, including its leading v"
  local bare=${tag#v}
  semver_parts "$bare" || die '--tag must be strict semver after its v: no leading zeroes, empty identifiers or trailing dots'
  semver_parts "$min" || die '--min-version must be strict semver without the leading v'
  local cmp_out
  cmp_out=$(semver_cmp "$bare" "$min") || die "could not compare $tag with minimum $min: refusing the download"
  case $cmp_out in
    0|1) ;;
    -1) die "rollback refused: $tag is older than minimum $min";;
    *) die "could not compare $tag with minimum $min: refusing the download";;
  esac
  [ ${#RELEASE_AUTHORITY_KEYS[@]} -gt 0 ] || die 'no pinned release authority key is compiled into this verifier'
  [ -f "$file" ] && [ -f "$sums" ] && [ -f "$sig" ] || die 'file, checksums and sig must all exist'
  [ "$(wc -c <"$sig" | awk '{print $1}')" = 64 ] || die 'SHA256SUMS.sig is not exactly one raw 64-byte Ed25519 signature'
  local tmp message base expected actual line sum name bytes stripped_bytes
  VERIFY_DOWNLOAD_TMP=$(mktemp -d); trap 'rm -rf "$VERIFY_DOWNLOAD_TMP"' EXIT
  tmp=$VERIFY_DOWNLOAD_TMP
  message=$tmp/message
  build_message "$message" "$tag" "$sums"
  verify_signature "$message" "$sig" "${RELEASE_AUTHORITY_KEYS[@]}" || die 'SHA256SUMS.sig does not verify for this tag with a pinned release authority key'
  [ -s "$sums" ] || die 'SHA256SUMS is empty'
  [ "$(tail -c 1 "$sums" | od -An -v -tx1 | tr -d ' \n')" = 0a ] || die 'SHA256SUMS is not newline-terminated'
  bytes=$(wc -c <"$sums" | awk '{print $1}')
  stripped_bytes=$(tr -d '\0' <"$sums" | wc -c | awk '{print $1}')
  [ "$bytes" = "$stripped_bytes" ] || die 'SHA256SUMS contains a NUL byte'
  base=${file##*/}; expected=''
  local sumline_re='^([0-9a-f]{64})  ([A-Za-z0-9._-]+)$'
  local -A seen=()
  while IFS= read -r line; do
    [[ $line =~ $sumline_re ]] || die "unreadable line in SHA256SUMS: $line"
    sum=${BASH_REMATCH[1]}; name=${BASH_REMATCH[2]}
    [[ -v "seen[$name]" ]] && die "SHA256SUMS lists $name twice"
    seen[$name]=1
    if [ "$name" = "$base" ]; then
      [ -z "$expected" ] || die "SHA256SUMS lists $base twice"
      expected=$sum
    fi
  done <"$sums"
  [ -n "$expected" ] || die "SHA256SUMS has no entry for $base"
  actual=$(sha256_file "$file") || die "could not hash $base"
  [ "$actual" = "$expected" ] || die "$base does not match its signed SHA-256"
  rm -rf "$tmp"; trap - EXIT
  printf 'verified %s for %s (minimum %s, sha256 %s)\n' "$base" "$tag" "$min" "$actual"
}

if [[ ${BASH_SOURCE[0]} == "$0" ]]; then main "$@"; fi
