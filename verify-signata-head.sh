#!/usr/bin/env bash
#
# Verifies a signed chain head against the key introduced in the log itself.
#
# The hash chain that verify-signata-log.py checks protects every entry
# *except* the newest one -- nothing links forward into it yet. Signata can
# close that gap by signing the newest entry with a key generated inside a
# Secure Enclave, which never leaves it. This script checks that signature.
#
# Usage:
#   ./verify-signata-head.sh <log-file>
#   cat log.jsonl | ./verify-signata-head.sh -
#
# It reads the whole log, finds the newest `chainHeadSigned` entry -- the
# current head -- and the `signingKeyIntroduced` entry whose keyID matches
# it, among those at or before the head's own position in the file. A
# signature that only verifies against a key introduced *later* in the file
# is treated as a failure, not a pass: that key was not the one in force
# when the head was signed.
#
# Exit codes:
#   0  the signature verifies against the key in force at that position
#   1  it does not -- the log was read fine, but the signature is invalid,
#      the key it names is not one this log introduces, or it was only
#      introduced later
#   2  the input or the environment could not be read (not a verdict)
#
# See docs/event-log-format.md#chain-head-anchoring for the full format.

set -u

die() { printf '%s\n' "$1" >&2; exit "${2:-2}"; }

# ---------------------------------------------------------------------------
# ECDSA P-256 needs OpenSSL 3. macOS ships LibreSSL as /usr/bin/openssl, and
# while LibreSSL does understand P-256, pinning the same OpenSSL-3 dependency
# verify-signata-license.sh already carries keeps this repository down to one
# documented exception instead of two subtly different ones.
# ---------------------------------------------------------------------------
find_openssl() {
    local candidate
    for candidate in \
        "${OPENSSL:-}" \
        "$(command -v openssl 2>/dev/null || true)" \
        /opt/homebrew/opt/openssl@3/bin/openssl \
        /usr/local/opt/openssl@3/bin/openssl \
        /opt/homebrew/bin/openssl
    do
        [ -n "$candidate" ] && [ -x "$candidate" ] || continue
        "$candidate" version 2>/dev/null | grep -q '^OpenSSL 3' || continue
        printf '%s' "$candidate"
        return 0
    done
    return 1
}

OPENSSL_BIN="$(find_openssl)" || die "This needs OpenSSL 3, which macOS does not ship.

macOS provides LibreSSL. Install OpenSSL:

    brew install openssl@3

Then run this again. If you have it somewhere unusual, point at it directly:

    OPENSSL=/path/to/openssl ./verify-signata-head.sh <log-file>"

# --- tiny JSON field readers ------------------------------------------------
#
# Not a JSON parser. Every log line here is written by Signata with sorted
# keys, no embedded newlines, and no member of `detail` ever contains a `"`
# -- digests, signatures, key IDs and seq are all hex or decimal digits. That
# is what makes reading one field with sed safe without a real parser.

json_string_field() {
    sed -n "s/.*\"$2\"[[:space:]]*:[[:space:]]*\"\([^\"]*\)\".*/\1/p" <<<"$1"
}

json_number_field() {
    sed -n "s/.*\"$2\"[[:space:]]*:[[:space:]]*\([0-9][0-9]*\).*/\1/p" <<<"$1"
}

# The `detail` object as its own substring, so field lookups above never
# accidentally match a same-named top-level member. Safe because `detail`
# never nests another object -- every member of it is a plain string.
detail_of() {
    grep -o '"detail":{[^}]*}' <<<"$1"
}

# Even-length hex, nothing else. Checked explicitly rather than judged by
# whether xxd produced output: xxd -r -p silently emits nothing for garbage
# input rather than failing, and a PEM built around empty bytes is still a
# non-empty *file* once its header and footer lines are added -- an emptiness
# check on the file would never catch it.
is_hex() {
    [ -n "$1" ] && [ $(( ${#1} % 2 )) -eq 0 ] && [[ "$1" =~ ^[0-9a-fA-F]*$ ]]
}

# A raw SPKI DER (X.509 SubjectPublicKeyInfo), hex-encoded, wrapped as PEM.
# This is already the encoding both `openssl ec -pubout -outform DER` and
# CryptoKit's `derRepresentation` produce for a P-256 key, so no header needs
# reconstructing the way the license verifier has to for a raw Ed25519 key.
pem_from_spki_der() {
    local der_hex="$1"
    {
        printf -- '-----BEGIN PUBLIC KEY-----\n'
        printf '%s' "$der_hex" | xxd -r -p 2>/dev/null | base64 | tr -d '\n' | fold -w 64
        printf -- '\n-----END PUBLIC KEY-----\n'
    }
}

# --- arguments ---------------------------------------------------------------

[ "$#" -ge 1 ] || die "Usage: $(basename "$0") <log-file|->"
input="$1"

if [ "$input" = "-" ]; then
    log="$(cat)"
elif [ -f "$input" ]; then
    log="$(cat "$input")" || die "Could not read log: $input"
else
    die "Could not read log: \"$input\" is not a readable file."
fi

# --- find the head -----------------------------------------------------------
#
# "The head" is the newest chainHeadSigned entry in the file -- the last one
# that appears, not the one with the highest detail.coversSeq. A log can only
# ever have one current head; earlier signed heads are history, not the thing
# a reader holding this file right now needs verified.
head_line="$(grep '"kind":"chainHeadSigned"' <<<"$log" | tail -1)"

[ -n "$head_line" ] || die "Could not verify: no chainHeadSigned entry found in this log."

head_seq="$(json_number_field "$head_line" seq)"
head_detail="$(detail_of "$head_line")"
head_covers_seq="$(json_string_field "$head_detail" coversSeq)"
head_digest="$(json_string_field "$head_detail" digest)"
head_signature="$(json_string_field "$head_detail" signature)"
head_keyid="$(json_string_field "$head_detail" keyID)"

if [ -z "$head_seq" ] || [ -z "$head_covers_seq" ] || [ -z "$head_digest" ] || \
   [ -z "$head_signature" ] || [ -z "$head_keyid" ]; then
    printf 'INVALID: the chainHeadSigned entry is missing a required field (coversSeq, digest, signature or keyID).\n'
    exit 1
fi

# --- find the key in force at that position -----------------------------------
#
# Every signingKeyIntroduced entry whose keyID matches the head's, at or
# before the head's own seq -- then the newest of those. A match introduced
# later in the file does not count: it was not the key in force when this
# head was signed, whatever order the file happens to be in today.
best_intro_seq=""
best_intro_pubkey=""

while IFS= read -r intro_line; do
    [ -n "$intro_line" ] || continue

    intro_seq="$(json_number_field "$intro_line" seq)"
    [ -n "$intro_seq" ] || continue
    [ "$intro_seq" -le "$head_seq" ] || continue

    intro_detail="$(detail_of "$intro_line")"
    intro_keyid="$(json_string_field "$intro_detail" keyID)"
    [ "$intro_keyid" = "$head_keyid" ] || continue

    if [ -z "$best_intro_seq" ] || [ "$intro_seq" -gt "$best_intro_seq" ]; then
        best_intro_seq="$intro_seq"
        best_intro_pubkey="$(json_string_field "$intro_detail" publicKey)"
    fi
done <<<"$(grep '"kind":"signingKeyIntroduced"' <<<"$log")"

if [ -z "$best_intro_pubkey" ]; then
    printf 'INVALID: entry %s names keyID %s, which no signingKeyIntroduced entry at or before that position introduces.\n' \
        "$head_seq" "$head_keyid"
    printf '\nEither this key was never introduced in this log, or it was introduced\n'
    printf 'later than the head that claims to be signed by it -- neither counts as\n'
    printf 'the key in force at the time.\n'
    exit 1
fi

# --- verify --------------------------------------------------------------------
#
# Every failure below is one of three different things, and the message says
# which: the input is not even hex, the input is hex but not valid DER (so it
# could never have been produced by a real key or a real signature, whatever
# it claims), or the input is well-formed and the cryptographic check itself
# failed. Folding the first two into "the signature does not verify" would
# blame the wrong thing -- that message is reserved for the case where
# nothing about the input is structurally wrong.

if ! is_hex "$best_intro_pubkey"; then
    printf 'INVALID: the signingKeyIntroduced entry at entry %s has a malformed key (not valid hex).\n' "$best_intro_seq"
    exit 1
fi
if ! is_hex "$head_signature"; then
    printf 'INVALID: the signature at entry %s is not valid hex.\n' "$head_seq"
    exit 1
fi

workdir="$(mktemp -d)" || die "Could not create a temporary directory"
trap 'rm -rf "$workdir"' EXIT

pem_from_spki_der "$best_intro_pubkey" > "$workdir/key.pem"
printf '%s' "$head_signature" | xxd -r -p > "$workdir/signature.der" 2>/dev/null

# The key and signature are each valid hex, but hex alone doesn't mean the
# bytes it decodes to are a well-formed DER structure. Check each on its own,
# before ever reaching the actual cryptographic verification below, so a
# malformed key is never reported as "the signature does not verify" -- it
# never got that far.
if ! "$OPENSSL_BIN" pkey -pubin -in "$workdir/key.pem" -noout >/dev/null 2>&1; then
    printf 'INVALID: the signingKeyIntroduced entry at entry %s names a key that is valid hex but not valid DER (no public key could be parsed from it).\n' "$best_intro_seq"
    exit 1
fi
if ! "$OPENSSL_BIN" asn1parse -in "$workdir/signature.der" -inform DER >/dev/null 2>&1; then
    printf 'INVALID: the signature at entry %s is valid hex but not valid DER (it could not be parsed as an ECDSA signature).\n' "$head_seq"
    exit 1
fi

# The exact bytes docs/event-log-format.md#the-signing-payload specifies:
# literal concatenation, never a re-encoding of either value.
printf 'signata-chain-head:v1:%s:%s' "$head_covers_seq" "$head_digest" > "$workdir/payload"

if ! "$OPENSSL_BIN" dgst -sha256 -verify "$workdir/key.pem" \
        -signature "$workdir/signature.der" "$workdir/payload" >/dev/null 2>&1; then
    printf 'INVALID: the signature does not verify against the key in force at entry %s (keyID %s).\n' \
        "$head_seq" "$head_keyid"
    printf '\nEither the head was altered after signing, or it never covered entry %s.\n' "$head_covers_seq"
    printf 'A signature is bound to one seq and does not verify if lifted to another.\n'
    exit 1
fi

printf 'VALID: the chain head is signed by the key introduced at entry %s.\n' "$best_intro_seq"
printf '  covers:  entry %s (digest %s)\n' "$head_covers_seq" "$head_digest"
printf '  keyID:   %s\n' "$head_keyid"
printf '\nThis proves entry %s had this digest at the time of signing, under a key\n' "$head_covers_seq"
printf 'that cannot be exported. It does not prove anything about entries Signata\n'
printf 'has not yet signed, and it is not a chain-integrity check -- run\n'
printf 'verify-signata-log.py for that.\n'
