#!/usr/bin/env bash
#
# Verifies a Signata license token against the public keys compiled into every
# shipped copy of the app.
#
# Signata activates offline: the app checks a signature and never asks a server
# whether you paid. That is a claim about behaviour, and this is how you check
# it without trusting the app to grade its own work.
#
# Usage:
#   ./verify-signata-license.sh <file>
#   ./verify-signata-license.sh <file> --key <base64url-or-pem-file>
#   cat license.txt | ./verify-signata-license.sh -
#
# Exit codes:
#   0  the signature is valid and the payload is a Signata license
#   1  it is not
#   2  the input or the environment could not be read (not a verdict)

set -u

# ---------------------------------------------------------------------------
# The production keys.
#
# These are public by construction: both are compiled into every copy of
# Signata that has ever shipped, and anyone can read them out of the binary.
# Publishing them here changes nothing about their secrecy and everything about
# whether the offline-activation claim can be checked.
#
# The reserve exists because a compiled-in key cannot be rotated quickly. If
# the active key ever leaks, licenses get signed with the reserve instead, and
# existing installs keep working without anyone having to update first.
# ---------------------------------------------------------------------------
readonly ACTIVE_KEY="Pfu6FfYgGe_NM-ek3ZXVCSmEbVfw6CSD-S0sOWkDRHk"
readonly RESERVE_KEY="RsDjzuyMiaKumkHQ8vsJqOipS1UezfOJ4eX1JCBljz0"

readonly EXPECTED_TYP="SIGNATA-LICENSE"
readonly EXPECTED_ALG="EdDSA"
readonly PERSONAL_PRODUCT="signata-lifetime"
readonly COMPANY_PRODUCT="signata-enterprise"

die() { printf '%s\n' "$1" >&2; exit "${2:-2}"; }

# ---------------------------------------------------------------------------
# Ed25519 needs OpenSSL 3. macOS ships LibreSSL as /usr/bin/openssl, and
# LibreSSL does not implement Ed25519 at all -- it answers "Algorithm ED25519
# not found" rather than failing the verification, which would otherwise look
# like a bad license.
#
# This is the one place this repository cannot honour its own no-dependencies
# rule. Signature verification is not arithmetic anyone should hand-roll in a
# shell script, and a wrong answer here is worse than an inconvenient one.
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

macOS provides LibreSSL, which has no Ed25519 support at all. Install OpenSSL:

    brew install openssl@3

Then run this again. If you have it somewhere unusual, point at it directly:

    OPENSSL=/path/to/openssl ./verify-signata-license.sh <file>"

# base64url -> binary, on stdout. Repads, and translates the two substituted
# characters back. base64url is used throughout the token because a raw
# base64 '+' or '/' would not survive being pasted into a URL.
b64url_decode() {
    local value="$1"
    local remainder=$((${#value} % 4))
    case "$remainder" in
        2) value="${value}==" ;;
        3) value="${value}=" ;;
        1) return 1 ;;
    esac
    printf '%s' "$value" | tr '\-_' '+/' | base64 -d 2>/dev/null
}

# A raw 32-byte Ed25519 key is turned into a PEM by prefixing the fixed 12-byte
# SPKI DER header. It is fixed because the algorithm identifier is the only
# thing it encodes, and for Ed25519 that never varies.
pem_from_raw_key() {
    local raw_b64url="$1" der
    der="$(printf '%s' "302a300506032b6570032100")$(
        b64url_decode "$raw_b64url" | xxd -p | tr -d '\n'
    )"
    {
        printf -- '-----BEGIN PUBLIC KEY-----\n'
        printf '%s' "$der" | xxd -r -p | base64 | tr -d '\n' | fold -w 64
        printf -- '\n-----END PUBLIC KEY-----\n'
    }
}

json_string_field() {
    # Reads one top-level string value. Deliberately not a JSON parser: the
    # payload has already been proven to be bytes we signed by the time this
    # runs, so this only has to read our own output, not defend against input.
    #
    # A quote inside a value is always escaped, so a company name that spells
    # out another field cannot be mistaken for that field.
    sed -nE "s/.*\"$2\"[[:space:]]*:[[:space:]]*\"(([^\"\\\\]|\\\\.)*)\".*/\1/p" <<<"$1"
}

json_number_field() {
    sed -n "s/.*\"$2\"[[:space:]]*:[[:space:]]*\([0-9][0-9]*\).*/\1/p" <<<"$1"
}

# --- arguments -------------------------------------------------------------

[ "$#" -ge 1 ] || die "Usage: $(basename "$0") <file|-> [--key <base64url|file.pem>]"

input="$1"; shift
custom_key=""

while [ "$#" -gt 0 ]; do
    case "$1" in
        --key) [ "$#" -ge 2 ] || die "--key needs a value"; custom_key="$2"; shift 2 ;;
        *) die "Unknown option: $1" ;;
    esac
done

if [ "$input" = "-" ]; then
    token="$(cat)"
elif [ -f "$input" ]; then
    token="$(cat "$input")" || die "Could not read license: $input"
elif printf '%s' "$input" | grep -Eq '^[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+$'; then
    # Accepting the token itself keeps a paste from needing a temporary file.
    token="$input"
else
    # Neither branch matched, and which one was intended is genuinely
    # ambiguous -- "licens.txt" is as likely a mistyped path as a mangled
    # paste. Both possibilities are named rather than guessed at.
    #
    # Exit 2, "could not read", not exit 1, "invalid". A typo must never come
    # back as a verdict that someone's license is forged. Content that really
    # was read and really is malformed still exits 1, below.
    die "Could not read license: \"$input\" is neither a readable file nor a three-part token."
fi

# Strip whitespace and newlines wherever they came from -- a token copied out
# of an email arrives wrapped more often than not.
token="$(printf '%s' "$token" | tr -d '[:space:]')"
[ -n "$token" ] || die "Could not read license: the input is empty"

# --- split -----------------------------------------------------------------

IFS='.' read -r part_header part_payload part_signature extra <<<"$token"

if [ -z "${part_header:-}" ] || [ -z "${part_payload:-}" ] || \
   [ -z "${part_signature:-}" ] || [ -n "${extra:-}" ]; then
    printf 'Not a license: expected three dot-separated parts.\n'
    exit 1
fi

workdir="$(mktemp -d)" || die "Could not create a temporary directory"
trap 'rm -rf "$workdir"' EXIT

# The signature covers this exact text, as received. Reconstructing it from
# decoded JSON would hash bytes the service never signed -- key order and
# spacing would have to match byte for byte, and any difference would look
# identical to tampering.
printf '%s.%s' "$part_header" "$part_payload" > "$workdir/signed-content"

b64url_decode "$part_signature" > "$workdir/signature.bin" \
    || die "Not a license: the signature is not valid base64url" 1
[ -s "$workdir/signature.bin" ] || { printf 'Not a license: the signature is empty.\n'; exit 1; }

# --- verify ----------------------------------------------------------------

verify_against() {
    local key_material="$1" pem_path="$workdir/key.pem"

    if [ -f "$key_material" ]; then
        cp "$key_material" "$pem_path"
    else
        pem_from_raw_key "$key_material" > "$pem_path" 2>/dev/null || return 1
    fi

    "$OPENSSL_BIN" pkeyutl -verify -pubin -inkey "$pem_path" \
        -rawin -in "$workdir/signed-content" \
        -sigfile "$workdir/signature.bin" >/dev/null 2>&1
}

if [ -n "$custom_key" ]; then
    keys_tried="the key you supplied"
    if verify_against "$custom_key"; then matched="supplied"; else matched=""; fi
else
    keys_tried="the active and reserve Signata keys"
    matched=""
    if verify_against "$ACTIVE_KEY"; then
        matched="active"
    elif verify_against "$RESERVE_KEY"; then
        matched="reserve"
    fi
fi

if [ -z "$matched" ]; then
    printf 'INVALID: the signature does not verify against %s.\n' "$keys_tried"
    if [ -n "$custom_key" ]; then
        printf '\nThe token was altered after signing, or it was signed by a different key.\n'
    else
        printf '\nThe token was altered after signing, or it was not signed by Signata.\n'
    fi
    exit 1
fi

# --- the payload, now that it is proven to be ours -------------------------

header_json="$(b64url_decode "$part_header")" || { printf 'INVALID: the header is not valid base64url.\n'; exit 1; }
payload_json="$(b64url_decode "$part_payload")" || { printf 'INVALID: the payload is not valid base64url.\n'; exit 1; }

alg="$(json_string_field "$header_json" alg)"
typ="$(json_string_field "$header_json" typ)"
version="$(json_number_field "$header_json" v)"

if [ "$alg" != "$EXPECTED_ALG" ] || [ "$typ" != "$EXPECTED_TYP" ] || [ "$version" != "1" ]; then
    printf 'INVALID: signed by Signata, but the header is not a v1 license.\n'
    printf '  got: alg=%s typ=%s v=%s\n' "${alg:-?}" "${typ:-?}" "${version:-?}"
    exit 1
fi

# The whole value, whatever it is, so that 2.5 is refused rather than read as 2.
json_raw_field() {
    sed -nE "s/.*\"$2\"[[:space:]]*:[[:space:]]*([^,}[:space:]]+).*/\1/p" <<<"$1"
}

require_date() {
    local pattern='^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}(\.[0-9]+)?(Z|[+-][0-9]{2}:?[0-9]{2})$'
    [[ "$2" =~ $pattern ]] && return
    printf 'INVALID: signed, but "%s" is not an ISO 8601 date.\n' "$1"
    exit 1
}

product="$(json_string_field "$payload_json" product)"
email="$(json_string_field "$payload_json" email)"
issued_at="$(json_string_field "$payload_json" issuedAt)"
updates_until="$(json_string_field "$payload_json" updatesUntil)"

# A product we do not sell is refused rather than read as a grant. The app does
# the same thing, and it is the difference between an unknown token being
# ignored and an unknown token being honoured.
if [ "$product" != "$PERSONAL_PRODUCT" ] && [ "$product" != "$COMPANY_PRODUCT" ]; then
    printf 'INVALID: correctly signed, but for "%s", which is not a Signata license.\n' \
        "${product:-<missing>}"
    exit 1
fi

[ -n "$email" ] || { printf 'INVALID: signed, but carries no licensee.\n'; exit 1; }
require_date issuedAt "$issued_at"
require_date updatesUntil "$updates_until"

if [ "$product" = "$COMPANY_PRODUCT" ]; then
    organization="$(json_string_field "$payload_json" organization)"
    seats="$(json_raw_field "$payload_json" seats)"
    term_ends_at="$(json_string_field "$payload_json" termEndsAt)"

    if [ -z "$(sed -E 's/\\[nrt]|[[:space:]]//g' <<<"$organization")" ]; then
        printf 'INVALID: a company license, but it names no organization.\n'
        exit 1
    fi
    if ! [[ "$seats" =~ ^[1-9][0-9]*$ ]]; then
        printf 'INVALID: a company license, but its seat count is not a whole number above zero.\n'
        exit 1
    fi
    require_date termEndsAt "$term_ends_at"
fi

# Deliberately not "signed by Signata" when the key came from the command line.
# The script has no way to know whose key that was, and claiming otherwise
# would be the tool overstating exactly what it exists to check.
if [ "$matched" = "supplied" ]; then
    printf 'VALID: the signature verifies against the key you supplied.\n'
else
    printf 'VALID: signed by Signata'
    [ "$matched" = "reserve" ] && printf ' (reserve key)'
    printf '\n'
fi
printf '  product:       %s\n' "$product"
if [ "$product" = "$COMPANY_PRODUCT" ]; then
    printf '  organization:  %s\n' "$(sed -E 's/\\(["\\])/\1/g' <<<"$organization")"
    printf '  contact:       %s\n' "$email"
    printf '  seats:         %s\n' "$seats"
else
    printf '  licensee:      %s\n' "$email"
fi
printf '  issued:        %s\n' "$issued_at"
printf '  updates until: %s\n' "$updates_until"

if [ "$product" = "$PERSONAL_PRODUCT" ]; then
    printf '\nA license like this one does not expire. "updates until" is the date after\n'
    printf 'which new versions stop being included; the copy you have keeps working.\n'
    exit 0
fi

printf '  term ends:     %s\n\n' "$term_ends_at"

# An ended term is reported, not refused: the signature and the fields are as
# genuine as they ever were. Two UTC timestamps in this form sort as text; one
# written with an offset does not, so for that the date is left to the reader.
if [[ "$term_ends_at" == *Z && "$term_ends_at" < "$(date -u +%Y-%m-%dT%H:%M:%S)" ]]; then
    printf 'This term has ended. '
fi
printf 'Signata keeps monitoring for 30 days after the term ends,\n'
printf 'then stops until the license is renewed. The log stays readable.\n'
