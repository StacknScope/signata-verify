#!/usr/bin/env bash
#
# Checks the license verifier against the sample licenses and asserts the exact
# output docs/license-format.md documents. Same reasoning as test-samples.sh: a
# document that quotes output nobody checks goes stale silently.
#
# Usage: ./test-license-samples.sh

set -u
cd "$(dirname "$0")"

VERIFY="./verify-signata-license.sh"
SAMPLE_KEY="samples/sample-key.pub.pem"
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
    "VALID: the signature verifies against the key you supplied." \
    $VERIFY samples/license-valid.txt --key "$SAMPLE_KEY"

check "tampered" 1 \
    "INVALID: the signature does not verify against the key you supplied." \
    $VERIFY samples/license-tampered.txt --key "$SAMPLE_KEY"

check "wrong key" 1 \
    "INVALID: the signature does not verify against the key you supplied." \
    $VERIFY samples/license-wrong-key.txt --key "$SAMPLE_KEY"

check "wrong product" 1 \
    'INVALID: correctly signed, but for "signata-trial" rather than "signata-lifetime".' \
    $VERIFY samples/license-wrong-product.txt --key "$SAMPLE_KEY"

# The case that matters most: a sample license is *not* a real one. If this
# ever passes, the production keys in the script have been replaced with the
# sample key, and every one of these checks becomes theatre.
check "sample is not signed by Signata" 1 \
    "INVALID: the signature does not verify against the active and reserve Signata keys." \
    $VERIFY samples/license-valid.txt

# Structural rejection of content that really was read: a verdict, exit 1.
check "not three parts" 1 \
    "Not a license: expected three dot-separated parts." \
    sh -c "printf 'abc.def' | $VERIFY -"

# An argument that is neither a file nor a token: not a verdict, exit 2.
check "ambiguous argument" 2 \
    'Could not read license: "abc.def" is neither a readable file nor a three-part token.' \
    $VERIFY "abc.def"

# A raw base64url key is accepted as well as a PEM file, because that is the
# form the keys are published in and the form someone will paste.
check "raw base64url key" 0 \
    "VALID: the signature verifies against the key you supplied." \
    $VERIFY samples/license-valid.txt --key "$(cat samples/sample-key.pub.txt)"

# Reading from stdin, for the copy-paste-out-of-an-email case.
check "stdin" 0 \
    "VALID: the signature verifies against the key you supplied." \
    sh -c "cat samples/license-valid.txt | $VERIFY - --key '$SAMPLE_KEY'"

# A token wrapped across lines, as every email client will deliver it.
check "wrapped token" 0 \
    "VALID: the signature verifies against the key you supplied." \
    sh -c "fold -w 40 samples/license-valid.txt | $VERIFY - --key '$SAMPLE_KEY'"

# The published keys must be the ones actually compiled into the app. This
# pins the values; the app's own release gate pins that they are non-empty.
for key in \
    "Pfu6FfYgGe_NM-ek3ZXVCSmEbVfw6CSD-S0sOWkDRHk" \
    "RsDjzuyMiaKumkHQ8vsJqOipS1UezfOJ4eX1JCBljz0"
do
    if grep -q "$key" "$VERIFY" && grep -q "$key" docs/license-format.md; then
        echo "ok   published key present in both script and spec"
    else
        echo "FAIL key $key is missing from the script or the specification"
        failures=$((failures + 1))
    fi
done

# A path that does not exist is a read failure, not a verdict about a license.
# Exit 2, matching the log verifier. Getting this wrong is how a typo comes
# back as "INVALID" and someone concludes their license is forged.
check "missing file" 2 \
    'Could not read license: "samples/does-not-exist.txt" is neither a readable file nor a three-part token.' \
    $VERIFY samples/does-not-exist.txt

if [ "$failures" != 0 ]; then
    echo
    echo "$failures check(s) failed"
    exit 1
fi

echo
echo "All checks passed."
