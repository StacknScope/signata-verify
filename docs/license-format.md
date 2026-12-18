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

There are two kinds of license, told apart by `product`. A **personal** license
is `signata-lifetime`:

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
| `product` | string | `signata-lifetime`, or `signata-enterprise` for a company license. Any other value is refused. |
| `email` | string | The licensee, or a company's contact address. Must be non-empty. On a personal license, appears in exports. |
| `issuedAt` | string | ISO 8601 UTC, when the license was signed. |
| `updatesUntil` | string | ISO 8601 UTC, the end of included updates: a year on a personal license, the end of the term on a company one. |

A **company** license is `signata-enterprise`. One token covers every Mac the
company runs, and it carries the same four fields plus three more:

```json
{
  "product": "signata-enterprise",
  "email": "it@example.com",
  "issuedAt": "2027-01-01T12:00:00.000Z",
  "updatesUntil": "2027-12-31T23:59:59.000Z",
  "organization": "Example Corp",
  "seats": 250,
  "termEndsAt": "2027-12-31T23:59:59.000Z"
}
```

| Field | Type | Meaning |
|---|---|---|
| `organization` | string | The company. Must not be blank. Appears in exports in place of the email. |
| `seats` | number | How many Macs the license was issued for. A whole number above zero. Shown, not enforced. |
| `termEndsAt` | string | ISO 8601 UTC, the end of the paid term. |

All three are required. A `signata-enterprise` token missing any of them is
refused, because without a term it would be a permanent license for a whole
company, issued by accident. On a `signata-lifetime` token they are ignored.

Signata 1.4.1 and earlier know only the personal license and refuse a company
one.

The keys are serialized in exactly the order shown. The order is fixed at the
signing site rather than left to whatever the calling code's object happened to
look like, because the signature covers these exact bytes.

Timestamps are accepted both with and without fractional seconds. The service
writes them with; a hand-signed token that omits them still verifies.

**A personal license does not expire.** It has no expiry field and nothing
checks the clock. `updatesUntil` records the date after which new versions stop
being included; the copy you already have keeps working indefinitely, and so
does the license that activated it.

**A company license does.** It is sold for a term. Monitoring continues for 30
days after `termEndsAt`, so a late renewal does not switch off a fleet, and then
Signata disarms and stops recording until it has a license that is still good.
The log already on the Mac stays there and can still be read, exported and
verified. A personal license on the same Mac takes over if there is one.

That date is in the signed token from the day it is issued, where the customer
can read it. The Mac compares it with its own clock. No server is asked, and there
is no mechanism for ending a term early.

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

A company license prints its own fields:

```
VALID: signed by Signata
  product:       signata-enterprise
  organization:  Example Corp
  contact:       it@example.com
  seats:         250
  issued:        2027-01-01T12:00:00.000Z
  updates until: 2027-12-31T23:59:59.000Z
  term ends:     2027-12-31T23:59:59.000Z
```

If the term is over, the script says so and still answers `VALID`, because the
license is as genuine as it ever was.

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
printf '%s==' "$(cut -d. -f3 <<<"$TOKEN" | tr '\-_' '+/')" | base64 -d > signature.bin
```

The `==` restores the padding a 64-byte signature always needs. Without it, the
`base64` that macOS ships drops the last byte and a good license fails to
verify.

Then, with the public key as a PEM (the raw 32 bytes prefixed with Ed25519's
fixed 12-byte SPKI header, `302a300506032b6570032100`):

```bash
openssl pkeyutl -verify -pubin -inkey license-public.pem \
    -rawin -in signed-content -sigfile signature.bin
```

To read the fields, decode the payload:

```bash
python3 -c 'import base64, sys
p = sys.argv[1].split(".")[1]
print(base64.urlsafe_b64decode(p + "=" * (-len(p) % 4)).decode())' "$TOKEN"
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
if payload_json.product is neither "signata-lifetime"
                        nor "signata-enterprise"  -> reject
if payload_json.email is missing or empty         -> reject
if issuedAt or updatesUntil is not ISO 8601       -> reject

if payload_json.product == "signata-enterprise":
    if organization is missing or blank           -> reject
    if seats is not a whole number above zero     -> reject
    if termEndsAt is not ISO 8601                 -> reject

accept
```

Accepting a token and honouring it today are separate steps. A company license
whose term ended more than 30 days ago is still a genuine license; it no longer
permits monitoring.

**The signature check comes before the JSON is decoded**, and that ordering is
part of the specification rather than an implementation detail. Decoding first
would mean parsing attacker-controlled JSON before anything has established that
it came from us.

---

## Sample licenses

Five are in [`samples/`](../samples/), along with the keypair that signed them.

| File | What it is |
|---|---|
| `license-valid.txt` | Verifies against the sample key. |
| `license-company.txt` | A company license. Verifies against the sample key. |
| `license-tampered.txt` | `license-valid.txt` with `email` rewritten, signature untouched. |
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

**It does not prove a purchase.** A signed token says we signed it. Whether
money changed hands is between the buyer and us, and the token carries no
payment details.

**It does not count Macs.** `seats` is how many the license was issued for.
Signata shows the number and does not enforce it, because one Mac working
offline cannot count the others.

**Anyone holding the token can activate.** There is no device binding, no
activation count, and no online check — that is what "activates offline" means,
and it is a deliberate choice rather than an oversight. A license is shareable
in exactly the way a paper key is. The trade is that no customer's software can
be switched off by a server, including by us. A company license ends on the date
it was signed with, and no server can bring that date forward.

**The trial is not covered by any of this.** The 14-day trial has no token. Its
start date lives in the Keychain, where the owner of the machine can reach it.
Signata's own README says so plainly, and the same reasoning applies: a product
claiming tamper-evidence has no business being coy about its own mechanics.
