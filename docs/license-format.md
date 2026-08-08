# Signata license format

**Status:** canonical. This document and the app's implementation are the two
halves of one contract; if they ever disagree, that is a bug in whichever one
you can prove wrong.

Signata is activated by a signed token. The app checks a signature against a
public key compiled into the binary and grants or refuses on that basis alone.
It makes no network request while doing so — not at activation, not at launch,
not ever.

That is a claim about behaviour, and this document exists so it can be checked
rather than believed.

---

## The shape

A license is three base64url segments joined by dots, in the same arrangement a
JWT uses:

```
<header>.<payload>.<signature>
```

Whole example, wrapped here for reading — the real thing is one line:

```
eyJhbGciOiJFZERTQSIsInR5cCI6IlNJR05BVEEtTElDRU5TRSIsInYiOjF9
.eyJwcm9kdWN0Ijoic2lnbmF0YS1saWZldGltZSIsImVtYWlsIjoicmV2aWV3ZXJAZXhhbX
BsZS5jb20iLCJpc3N1ZWRBdCI6IjIwMjYtMDgtMDhUMTI6MDA6MDAuMDAwWiIsInVwZGF0Z
XNVbnRpbCI6IjIwMjctMDgtMDhUMTI6MDA6MDAuMDAwWiJ9
.1xNpk6vO1sfx973absp2VjgQ3jkozgAnb-yzXIyb1bsFlDn1UXf-r3eHgCcSq3rrSU4s2F
nxpCkdRQaoiqsMCQ
```

**base64url, unpadded.** Standard base64 with `+` replaced by `-`, `/` replaced
by `_`, and every `=` removed. The token travels in a `signata://activate?...`
URL, and a raw `+` or `/` would not survive that.

This is *not* a JWT and should not be handed to a JWT library. It shares the
encoding and nothing else: there is no `kid`, no `exp`, no `nbf`, and no
algorithm negotiation. `alg` is a fixed string that is checked for equality,
never dispatched on — a token asking to be verified with `"alg":"none"` is
refused like any other unrecognised header, because nothing reads that field to
decide what to do.

### Header

```json
{"alg":"EdDSA","typ":"SIGNATA-LICENSE","v":1}
```

All three fields are checked for exact equality. `v` is a JSON number, not a
string.

### Payload

```json
{
  "product": "signata-lifetime",
  "email": "reviewer@example.com",
  "issuedAt": "2026-08-08T12:00:00.000Z",
  "updatesUntil": "2027-08-08T12:00:00.000Z"
}
```

| Field | Type | Meaning |
|---|---|---|
| `product` | string | Always `signata-lifetime`. Any other value is refused. |
| `email` | string | The licensee. Must be non-empty. Appears in exports. |
| `issuedAt` | string | ISO 8601 UTC, when the license was signed. |
| `updatesUntil` | string | ISO 8601 UTC, the end of the included-updates year. |

The four keys are serialized in exactly this order. The order is fixed at the
signing site rather than left to whatever the calling code's object happened to
look like, because the signature covers these exact bytes.

Timestamps are accepted both with and without fractional seconds. The service
writes them with; a hand-signed token that omits them still verifies.

**A license does not expire.** There is no expiry field and nothing checks the
clock. `updatesUntil` records the date after which new versions stop being
included; the copy you already have keeps working indefinitely, and so does the
license that activated it. An app that could turn itself off on a date has a
kill switch, and this one does not.

### Signature

Ed25519 (RFC 8032) over the ASCII bytes of `<header>.<payload>` — the first two
segments and the dot between them, **exactly as they appear in the token**.

The signature is checked against the received text, before any JSON is decoded
and without ever re-encoding it. This matters for the same reason it matters in
[the log format](event-log-format.md): re-serializing first would compare a
signature against bytes that were never signed, and any disagreement about key
order or number formatting between two implementations would make valid tokens
fail. Worse, a re-encoding step is somewhere a rejected payload could be turned
into an accepted one.

---

## The public keys

Both are published here in raw base64url form, 32 bytes each.

| | |
|---|---|
| **Active** | `Pfu6FfYgGe_NM-ek3ZXVCSmEbVfw6CSD-S0sOWkDRHk` |
| **Reserve** | `RsDjzuyMiaKumkHQ8vsJqOipS1UezfOJ4eX1JCBljz0` |

Publishing them gives nothing away. They are compiled into every copy of
Signata that has ever shipped and can be read out of any binary in a few
seconds; the only thing publishing changes is whether you have to extract them
yourself before you can check anything.

A token is valid if it verifies against **either**. The reserve exists because a
key compiled into a shipped binary cannot be rotated on demand: if the active
key's private half ever leaked, new licenses would be signed with the reserve
and every existing install would keep activating them without needing to update
first. The reserve's private half has never been on the license service.

The app also accepts either key written as full SPKI DER instead of the raw 32
bytes, so that whichever form gets pasted into the build configuration works
rather than failing at release time.

---

## Verifying one

### With the script here

```bash
./verify-signata-license.sh /path/to/license.txt
```

```
VALID: signed by Signata
  product:       signata-lifetime
  licensee:      you@example.com
  issued:        2026-08-08T12:00:00.000Z
  updates until: 2027-08-08T12:00:00.000Z
```

It also reads a token on stdin (`-`), accepts one pasted as an argument, and
takes `--key` to check against a key you name instead of the published pair.

**This one needs OpenSSL 3**, which macOS does not ship. macOS provides
LibreSSL, which has no Ed25519 support at all and reports `Algorithm ED25519
not found` rather than failing verification — a distinction worth knowing,
because the second would look like a bad license.

```bash
brew install openssl@3
```

This is the one place this repository breaks its own no-dependencies rule, and
it is a deliberate trade. The log verifier is pure-stdlib Python because SHA-256
is in every standard library on earth. Ed25519 is not, and the alternative was
several dozen lines of hand-rolled modular arithmetic that no reader could
casually audit, sitting in a repository whose entire purpose is being auditable.
A dependency you can install in one command is the smaller cost.

### By hand

Nothing here requires the script. Split the token, decode the signature, and
verify with any Ed25519 implementation:

```bash
TOKEN="$(tr -d '[:space:]' < license.txt)"
printf '%s.%s' "${TOKEN%%.*}" "$(cut -d. -f2 <<<"$TOKEN")" > signed-content
cut -d. -f3 <<<"$TOKEN" | tr '\-_' '+/' | base64 -d > signature.bin
```

Then, with the public key as a PEM (the raw 32 bytes prefixed with Ed25519's
fixed 12-byte SPKI header, `302a300506032b6570032100`):

```bash
openssl pkeyutl -verify -pubin -inkey license-public.pem \
    -rawin -in signed-content -sigfile signature.bin
```

### Verification algorithm

```
split token on "." into header, payload, signature
if not exactly 3 parts, or any part is empty  -> reject

signed_content := bytes of (header + "." + payload)
signature_bytes := base64url_decode(signature)

if not ed25519_verify(signature_bytes, signed_content, active_key)
   and not ed25519_verify(signature_bytes, signed_content, reserve_key)
   -> reject                                     # signature first, always

header_json  := json_decode(base64url_decode(header))
payload_json := json_decode(base64url_decode(payload))

if header_json.alg != "EdDSA"           -> reject
if header_json.typ != "SIGNATA-LICENSE" -> reject
if header_json.v   != 1                 -> reject
if payload_json.product != "signata-lifetime" -> reject
if payload_json.email is missing or empty     -> reject
if issuedAt or updatesUntil is not ISO 8601   -> reject

accept
```

**The signature check comes before the JSON is decoded**, and that ordering is
part of the specification rather than an implementation detail. Decoding first
would mean parsing attacker-controlled JSON before anything has established that
it came from us.

---

## Sample licenses

Four are in [`samples/`](../samples/), along with the keypair that signed them.

| File | What it is |
|---|---|
| `license-valid.txt` | Verifies against the sample key. |
| `license-tampered.txt` | The same license with `email` rewritten, signature untouched. |
| `license-wrong-product.txt` | Perfectly signed, for `signata-trial`. Refused, not honoured. |
| `license-wrong-key.txt` | Correctly signed, by a key nobody should trust. |
| `sample-key.pub.pem` / `.txt` | The sample public key, PEM and raw base64url. |
| `sample-key.private.pem` | **The sample private key.** Published on purpose. |

The private key is published so you can mint your own test tokens and satisfy
yourself that the failures above fail for the reason claimed rather than because
the files were built to fail. It signs nothing real: tokens made with it are
refused by Signata, and `test-license-samples.sh` asserts exactly that, so if
the production keys were ever swapped for this one the tests would say so.

```bash
./test-license-samples.sh
```

---

## What this does not prove

**A valid license does not mean the copy of Signata you are running is
honest.** Verification here tells you a token was signed by the key that signs
Signata licenses. It says nothing about the binary on your disk. If you do not
trust the app, checking its license does not help you; read
[the main README](../README.md#what-this-does-not-prove) for where that line
actually sits.

**It does not prove a purchase.** A signed token says the license service
signed it. Whether money changed hands is between the buyer and Stripe, and no
part of that is recorded in the token.

**Anyone holding the token can activate.** There is no device binding, no
activation count, and no online check — that is what "activates offline" means,
and it is a deliberate choice rather than an oversight. A license is shareable
in exactly the way a paper key is. The trade is that no customer's software can
be switched off by a server, including by us.

**The trial is not covered by any of this.** The 14-day trial has no token. Its
start date lives in the Keychain, where the owner of the machine can reach it.
Signata's own README says so plainly, and the same reasoning applies: a product
claiming tamper-evidence has no business being coy about its own mechanics.
