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
    'INVALID: correctly signed, but for "signata-trial", which is not a Signata license.' \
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

# Company licenses. The fields are what a customer reads to see what they
# bought, so every line the document quotes is pinned, not just the verdict.
check "company" 0 \
    "VALID: the signature verifies against the key you supplied." \
    $VERIFY samples/license-company.txt --key "$SAMPLE_KEY"

want_fields='  product:       signata-enterprise
  organization:  Example Corp
  contact:       it@example.com
  seats:         250
  issued:        2027-01-01T12:00:00.000Z
  updates until: 2027-12-31T23:59:59.000Z
  term ends:     2027-12-31T23:59:59.000Z'
if [ "$($VERIFY samples/license-company.txt --key "$SAMPLE_KEY" | sed -n 2,8p)" = "$want_fields" ]; then
    echo "ok   company fields are printed as documented"
else
    echo "FAIL company fields are not printed as documented"
    failures=$((failures + 1))
fi

check "company sample is not signed by Signata" 1 \
    "INVALID: the signature does not verify against the active and reserve Signata keys." \
    $VERIFY samples/license-company.txt

# The refusals below are minted here with the published sample key rather than
# kept as files, so each differs from a good license in one visible way.
openssl3=""
for candidate in "${OPENSSL:-}" "$(command -v openssl)" /opt/homebrew/opt/openssl@3/bin/openssl \
    /usr/local/opt/openssl@3/bin/openssl /opt/homebrew/bin/openssl
do
    if "$candidate" version 2>/dev/null | grep -q '^OpenSSL 3'; then openssl3="$candidate"; break; fi
done
workdir="$(mktemp -d)"
trap 'rm -rf "$workdir"' EXIT

b64url() { base64 | tr -d '\n=' | tr '+/' '-_'; }

mint() {
    local signed
    signed="$(printf '%s' '{"alg":"EdDSA","typ":"SIGNATA-LICENSE","v":1}' | b64url).$(printf '%s' "$1" | b64url)"
    printf '%s' "$signed" > "$workdir/content"
    "$openssl3" pkeyutl -sign -inkey samples/sample-key.private.pem -rawin \
        -in "$workdir/content" -out "$workdir/signature" || return 1
    printf '%s.%s' "$signed" "$(b64url < "$workdir/signature")"
}

company() {
    # company <organization JSON> <seats JSON> <termEndsAt JSON>; "-" omits it.
    local payload='{"product":"signata-enterprise","email":"it@example.com","issuedAt":"2026-01-01T12:00:00.000Z","updatesUntil":"2026-12-31T23:59:59.000Z"'
    [ "$1" = "-" ] || payload="$payload,\"organization\":$1"
    [ "$2" = "-" ] || payload="$payload,\"seats\":$2"
    [ "$3" = "-" ] || payload="$payload,\"termEndsAt\":$3"
    mint "$payload}"
}

NAME='"Example Corp"' TERM_END='"2099-12-31T23:59:59.000Z"'
NO_NAME="INVALID: a company license, but it names no organization."
NO_SEATS="INVALID: a company license, but its seat count is not a whole number above zero."
NO_TERM='INVALID: signed, but "termEndsAt" is not an ISO 8601 date.'

refuses() { check "$1" 1 "$2" $VERIFY "$(company "$3" "$4" "$5")" --key "$SAMPLE_KEY"; }

refuses "no organization"     "$NO_NAME"  -            250   "$TERM_END"
refuses "blank organization"  "$NO_NAME"  '" \n "'     250   "$TERM_END"
refuses "no seats"            "$NO_SEATS" "$NAME"      -     "$TERM_END"
refuses "zero seats"          "$NO_SEATS" "$NAME"      0     "$TERM_END"
refuses "negative seats"      "$NO_SEATS" "$NAME"      -5    "$TERM_END"
refuses "fractional seats"    "$NO_SEATS" "$NAME"      2.5   "$TERM_END"
refuses "seats as text"       "$NO_SEATS" "$NAME"      '"9"' "$TERM_END"
refuses "no term"             "$NO_TERM"  "$NAME"      250   -
refuses "term is not a date"  "$NO_TERM"  "$NAME"      250   '"soon"'

# check_line <label> <token> <yes|no> <text that must or must not appear>
check_line() {
    local found=no
    $VERIFY "$2" --key "$SAMPLE_KEY" 2>&1 | grep -qF -- "$4" && found=yes
    if [ "$found" = "$3" ]; then
        echo "ok   $1"
    else
        echo "FAIL $1"
        failures=$((failures + 1))
    fi
}

ended="$(company "$NAME" 250 '"2026-01-31T23:59:59.000Z"')"
running="$(company "$NAME" 250 "$TERM_END")"
check "an ended term is still a genuine license" 0 \
    "VALID: the signature verifies against the key you supplied." \
    $VERIFY "$ended" --key "$SAMPLE_KEY"
check_line "an ended term is said to have ended"       "$ended"   yes "This term has ended."
check_line "a running term is not said to have ended"  "$running" no  "This term has ended."
check_line "a company license is not called permanent" "$running" no  "does not expire"
check_line "a personal license is still permanent" \
    "$(cat samples/license-valid.txt)" yes "A license like this one does not expire."

# A name may contain quotes, and may spell out something that looks like a
# field. Neither may change what is reported.
tricky="$(company '"The \"seats\":1 Co"' 250 "$TERM_END")"
check_line "a quoted name is printed whole"       "$tricky" yes '  organization:  The "seats":1 Co'
check_line "a name cannot pose as another field"  "$tricky" yes '  seats:         250'

# A personal license ignores company fields, as the app does.
check "personal license with a stray seat count" 0 \
    "VALID: the signature verifies against the key you supplied." \
    $VERIFY "$(mint '{"product":"signata-lifetime","email":"a@example.com","issuedAt":"2026-01-01T12:00:00Z","updatesUntil":"2027-01-01T12:00:00Z","seats":0}')" --key "$SAMPLE_KEY"

check "personal license without a date" 1 \
    'INVALID: signed, but "issuedAt" is not an ISO 8601 date.' \
    $VERIFY "$(mint '{"product":"signata-lifetime","email":"a@example.com","updatesUntil":"2027-01-01T12:00:00Z"}')" --key "$SAMPLE_KEY"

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
