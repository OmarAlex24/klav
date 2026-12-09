#!/usr/bin/env bash
# Verify one Klav release tarball in a clean Linux sandbox, without klav
# installed (ADR 0058 §5.2). The signed bytes are
# tuple("klav/v1/sig/release-checksums", tag, SHA-256(SHA256SUMS)).
# The pinned keys are klav_core::crypto::release::RELEASE_AUTHORITY_KEYS,
# byte for byte. This file can also be sourced by its tests: then only its
# functions are loaded and main does not run.
set -euo pipefail
LC_ALL=C

KLAV_RELEASE_AUTHORITY_KEYS=(
  a8aa68a51a5d6cee7b2c2789cea049ac1c6a2f80d98d1416ddc49fcf074abc45
  b25c2385c2179b8fd404e12b513ab512aa2048ec14b4b03bfb62d08c0e189e88
)
KLAV_RELEASE_LABEL='klav/v1/sig/release-checksums'

die() { printf 'verify-download: %s\n' "$*" >&2; exit 1; }
usage() { die "usage: $0 --tag vX.Y.Z --min-version X.Y.Z --file TARBALL --checksums SHA256SUMS --sig SHA256SUMS.sig [--release-key HEX]"; }

need_tools() {
  command -v openssl >/dev/null || die 'openssl is required (OpenSSL 3+)'
  command -v xxd >/dev/null || die 'xxd is required'
  command -v sha256sum >/dev/null || die 'sha256sum is required'
}

hex_u32() { printf '%08x' "$1"; }
hex_bytes() { printf '%s' "$1" | xxd -p -c 65536; }

# Writes the exact tuple message in binary to $1.
build_message() {
  local out=$1 tag=$2 sums=$3 digest_hex label_hex tag_hex
  digest_hex=$(sha256sum "$sums" | awk '{print $1}')
  label_hex=$(hex_bytes "$KLAV_RELEASE_LABEL")
  tag_hex=$(hex_bytes "$tag")
  {
    hex_u32 ${#KLAV_RELEASE_LABEL}; printf '%s' "$label_hex"
    hex_u32 ${#tag}; printf '%s' "$tag_hex"
    hex_u32 32; printf '%s' "$digest_hex"
  } | xxd -r -p >"$out"
}

# verify_signature MESSAGE SIG KEY_HEX [KEY_HEX...]
verify_signature() {
  local message=$1 sig=$2 tmp key rc=1
  shift 2
  [ "$(wc -c <"$sig" | tr -d ' ')" = 64 ] || return 1
  tmp=$(mktemp -d); trap 'rm -rf "$tmp"' RETURN
  for key in "$@"; do
    [[ $key =~ ^[0-9a-f]{64}$ ]] || continue
    printf '302a300506032b6570032100%s' "$key" | xxd -r -p >"$tmp/key.der"
    if openssl pkeyutl -verify -rawin -pubin -keyform DER -inkey "$tmp/key.der" -sigfile "$sig" -in "$message" >/dev/null 2>&1; then
      rc=0; break
    fi
  done
  rm -rf "$tmp"; trap - RETURN
  return "$rc"
}

semver_parts() {
  local v=$1 core pre IFS=.
  [[ $v =~ ^(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)(-([0-9A-Za-z.]+))?$ ]] || return 1
  core=${v%%-*}; pre=''
  [[ $v == *-* ]] && pre=${v#*-}
  read -r SEMVER_MAJOR SEMVER_MINOR SEMVER_PATCH <<<"$core"
  SEMVER_PRE=$pre
  local id
  if [ -n "$pre" ]; then
    IFS=. read -ra SEMVER_IDS <<<"$pre"
    for id in "${SEMVER_IDS[@]}"; do
      [ -n "$id" ] || return 1
      [[ $id =~ ^[0-9A-Za-z]+$ ]] || return 1
      if [[ $id =~ ^[0-9]+$ ]] && [[ $id =~ ^0[0-9]+$ ]]; then return 1; fi
    done
  else
    SEMVER_IDS=()
  fi
  IFS=$' \t\n'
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
  local amaj amin apat bmaj bmin bpat i max left right ln rn
  semver_parts "$1" || return 2; amaj=$SEMVER_MAJOR; amin=$SEMVER_MINOR; apat=$SEMVER_PATCH
  local apre=$SEMVER_PRE; local -a aids=("${SEMVER_IDS[@]}")
  semver_parts "$2" || return 2; bmaj=$SEMVER_MAJOR; bmin=$SEMVER_MINOR; bpat=$SEMVER_PATCH
  local bpre=$SEMVER_PRE; local -a bids=("${SEMVER_IDS[@]}")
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
  local tag='' min='' file='' sums='' sig='' keys=()
  while [ $# -gt 0 ]; do
    case $1 in
      --tag) tag=${2-}; shift 2;;
      --min-version) min=${2-}; shift 2;;
      --file) file=${2-}; shift 2;;
      --checksums) sums=${2-}; shift 2;;
      --sig) sig=${2-}; shift 2;;
      --release-key) keys+=("${2-}"); shift 2;;
      *) usage;;
    esac
  done
  [ -n "$tag" ] && [ -n "$min" ] && [ -n "$file" ] && [ -n "$sums" ] && [ -n "$sig" ] || usage
  [[ $tag == v* ]] || die '--tag must be a release tag such as v0.17.0'
  local bare=${tag#v}
  semver_parts "$bare" || die '--tag must be strict semver after its v'
  semver_parts "$min" || die '--min-version must be strict semver without the leading v'
  [ "$(semver_cmp "$bare" "$min")" != -1 ] || die "rollback refused: $tag is older than minimum $min"
  [ ${#keys[@]} -gt 0 ] || keys=("${KLAV_RELEASE_AUTHORITY_KEYS[@]}")
  [ -f "$file" ] && [ -f "$sums" ] && [ -f "$sig" ] || die 'file, checksums and sig must all exist'
  [ "$(wc -c <"$sig" | tr -d ' ')" = 64 ] || die 'SHA256SUMS.sig is not exactly one raw 64-byte Ed25519 signature'
  local tmp message base expected actual line sum name
  VERIFY_DOWNLOAD_TMP=$(mktemp -d); trap 'rm -rf "$VERIFY_DOWNLOAD_TMP"' EXIT
  tmp=$VERIFY_DOWNLOAD_TMP
  message=$tmp/message
  build_message "$message" "$tag" "$sums"
  verify_signature "$message" "$sig" "${keys[@]}" || die 'SHA256SUMS.sig does not verify for this tag with a pinned release authority key'
  [ -s "$sums" ] || die 'SHA256SUMS is empty'
  [[ $(tail -c 1 "$sums" | xxd -p) == 0a ]] || die 'SHA256SUMS is not newline-terminated'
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
  actual=$(sha256sum "$file" | awk '{print $1}')
  [ "$actual" = "$expected" ] || die "$base does not match its signed SHA-256"
  printf 'verified %s for %s (minimum %s, sha256 %s)\n' "$base" "$tag" "$min" "$actual"
}

if [[ ${BASH_SOURCE[0]} == "$0" ]]; then main "$@"; fi
