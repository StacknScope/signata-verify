#!/usr/bin/env bash
#
# Checks the head verifier against the sample heads and asserts the exact
# output docs/event-log-format.md documents. Same reasoning as
# test-license-samples.sh: a document that quotes output nobody checks goes
# stale silently.
#
# Usage: ./test-head-samples.sh

set -u
cd "$(dirname "$0")"

VERIFY="./verify-signata-head.sh"
failures=0

check() {
    local label="$1" want_code="$2" want_line="$3"; shift 3

    local output code first_line
    output="$("$@" 2>&1)"
    code=$?
    first_line="$(printf '%s\n' "$output" | head -1)"

    if [ "$code" != "$want_code" ]; then
        echo "FAIL $label: exit code $code, expected $want_code"
        failures=$((failures + 1))
        return
    fi

    if [ "$first_line" != "$want_line" ]; then
        echo "FAIL $label: output did not match"
        echo "  expected: $want_line"
        echo "  actual:   $first_line"
        failures=$((failures + 1))
        return
    fi

    echo "ok   $label -> $first_line"
}

check "valid" 0 \
    "VALID: the chain head is signed by the key introduced at entry 1." \
    $VERIFY samples/head-valid.txt

# The same signature and digest, relabelled as covering a different seq. The
# signing payload binds the position into the signed bytes for exactly this
# reason: a valid signature must not be liftable to a different entry.
check "moved" 1 \
    "INVALID: the signature does not verify against the key in force at entry 51 (keyID 5412aae8c09494a1)." \
    $VERIFY samples/head-moved.txt

# The signature and digest are genuine, but the entry names a keyID no
# signingKeyIntroduced entry in the log introduces. The tool never falls
# back to "close enough" -- it refuses before it would even reach OpenSSL.
check "wrong key" 1 \
    'INVALID: entry 51 names keyID b7401bf3fb724353, which no signingKeyIntroduced entry at or before that position introduces.' \
    $VERIFY samples/head-wrong-key.txt

# Reading from stdin, same as the license verifier supports.
check "stdin" 0 \
    "VALID: the chain head is signed by the key introduced at entry 1." \
    sh -c "cat samples/head-valid.txt | $VERIFY -"

# Ways an input can be structurally malformed rather than just failing to
# verify, found in review and previously checked only by hand. Each must name
# the real problem -- not-hex, or hex-but-not-DER -- rather than falling
# through to "the signature does not verify," which is reserved for
# well-formed input that genuinely fails the cryptographic check.
check "malformed key (not hex)" 1 \
    "INVALID: the signingKeyIntroduced entry at entry 1 has a malformed key (not valid hex)." \
    $VERIFY samples/head-malformed-key-hex.txt

check "malformed signature (not hex)" 1 \
    "INVALID: the signature at entry 51 is not valid hex." \
    $VERIFY samples/head-malformed-signature-hex.txt

# Valid hex, but the bytes it decodes to are not a valid DER-encoded SPKI
# public key. Before this fix this fell all the way through to the generic
# "the signature does not verify" message, blaming the signature for a
# problem that was actually in the key.
check "key is hex but not DER" 1 \
    "INVALID: the signingKeyIntroduced entry at entry 1 names a key that is valid hex but not valid DER (no public key could be parsed from it)." \
    $VERIFY samples/head-invalid-der-key.txt

# The symmetric case: the key is genuine, but the signature is valid hex and
# not valid DER. Same underlying defect as the key case above, on the other
# input -- both used to fall through to the same generic verify-failure
# message before this fix, and only the key case had a sample. This is the
# key case's sibling, checked for the first time.
check "signature is hex but not DER" 1 \
    "INVALID: the signature at entry 51 is valid hex but not valid DER (it could not be parsed as an ECDSA signature)." \
    $VERIFY samples/head-invalid-der-signature.txt

# A log with no chainHeadSigned entry at all is not a verdict about a forged
# head -- there is nothing here to verify, one way or the other. Exit 2,
# matching the "could not read" family rather than "INVALID".
check "no head in log" 2 \
    "Could not verify: no chainHeadSigned entry found in this log." \
    $VERIFY samples/intact.jsonl

# A path that does not exist is a read failure, not a verdict about a head.
check "missing file" 2 \
    'Could not read log: "samples/does-not-exist.txt" is not a readable file.' \
    $VERIFY samples/does-not-exist.txt

if [ "$failures" != 0 ]; then
    echo
    echo "$failures check(s) failed"
    exit 1
fi

echo
echo "All checks passed."
