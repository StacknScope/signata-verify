# Signata Event Log Format

**Version 2.1. Status: stable as of 2026-08-09.**

Version 2 is additive over version 1, and version 2.1 is additive over
version 2: each names further `kind` values and optional fields, and none of
them change anything about `seq`, `prev`, or how a line is hashed. A verifier
written against version 1 verifies a version 2.1 log correctly and reports
the same verdict about its integrity. See [Versioning](#versioning).

This document specifies Signata's tamper-evident event log completely enough
to implement an independent verifier. A reference implementation ships in
[`verify-signata-log.py`](../verify-signata-log.py) and depends only on the
Python standard library.

> A tamper-evidence claim that can only be checked by the program making the
> claim is not a claim anyone should accept. That is why this document and the
> standalone verifier exist.

## Location

```
~/Library/Containers/com.stacknscope.Signata/Data/Library/Application Support/Signata/security-events.jsonl
```

Unsandboxed builds use `~/Library/Application Support/Signata/` directly.

## File shape

JSON Lines: one JSON object per line, UTF-8, `\n`-separated. Blank lines are
ignored. The file is append-only in normal operation; Signata never rewrites
an existing line.

## Entry fields

| Field | Type | Required | Meaning |
| --- | --- | --- | --- |
| `id` | UUID string | yes | Unique event identifier |
| `occurredAt` | ISO-8601 string | yes | When the event happened |
| `kind` | string | yes | Event kind (see below) |
| `summary` | string | yes | Human-readable description |
| `context` | object | yes | Machine context; all members optional |
| `evidenceIDs` | array of UUID strings | yes | Linked evidence items |
| `seq` | integer | chained entries only | Position in the chain, starting at 1 |
| `prev` | 64-char lowercase hex | chained entries only | SHA-256 of the previous line |
| `detail` | object | no | Structured payload for the entries below; absent otherwise |

`context` members, all optional: `batteryPercent` (integer), `wifiSSID`
(string), `machineName` (string), `userName` (string), `wakeReason` (string).

A verifier must tolerate unknown fields and unknown `kind` values. Only `seq`
and `prev` matter for integrity.

## Event kinds

**What happened to the Mac.** These describe the machine, and are the entries
version 1 of this document specified:

`didWake`, `willSleep`, `screenLocked`, `screenUnlocked`, `usbAttached`,
`usbDetached`, `volumeMounted`, `volumeUnmounted`, `displayAdded`,
`displayRemoved`, `audioOutputChanged`.

**What happened to Signata.** Added in version 2. Signata records its own
state changes into the same chain, so that switching the app off leaves an
entry rather than merely leaving a gap:

| `kind` | Meaning |
| --- | --- |
| `armed` | Protection was turned on |
| `disarmed` | Protection was turned off |
| `settingChanged` | A named setting changed value |
| `sessionStarted` | Signata began running |
| `sessionEnded` | Signata stopped running, gracefully |
| `entitlementChanged` | The licence state changed — a trial ended, a licence was activated |
| `logReadFailed` | This log existed at launch but could not be read |

`logReadFailed` deserves a word, because its absence would be the misleading
case. A failed read and an empty log look identical to a program asking "what
history is there?" — nothing comes back either way. Without this entry, "I
cannot read your history" and "you have no history" would render the same. It
is written before anything else at launch, and its `detail.outcome` is
`unreadable`.

**What happened to the chain itself.** Added in version 2.1. Signata can sign
the newest entry in its own chain, closing part of the gap described in
[What the chain does and does not prove](#what-the-chain-does-and-does-not-prove):

| `kind` | Meaning |
| --- | --- |
| `signingKeyIntroduced` | The public key Signata will sign chain heads with was recorded |
| `chainHeadSigned` | The chain head — the newest entry at the time — was signed |

Both are ordinary chained entries, with an ordinary `seq` and `prev` like any
other. Full mechanics, including the exact bytes a signature covers, are in
[Chain-head anchoring](#chain-head-anchoring) below.

**A verifier that does not recognise a kind must still verify the chain.**
These are ordinary chained entries with ordinary `seq` and `prev` fields. A
reader that has never heard of `entitlementChanged` still hashes the line and
checks the link, and should report the chain intact if it is. Treating an
unknown kind as a defect would mean every verifier breaks the day Signata
records something new, which is the opposite of what publishing this format
is for.

## The `detail` object

`detail` carries the structured payload for the entries above. Every member is
optional and every member is a string.

| Field | Meaning | Values |
| --- | --- | --- |
| `setting` | Stable identifier for the setting that changed | the twelve identifiers below |
| `from` | Previous value | `on`, `off`, or a number as a string |
| `to` | New value | `on`, `off`, a number as a string, `reconfigured`, or one of `trial`/`licensed`/`expired` |
| `cause` | What caused a state change | `user`, `schedule`, `sleep`, `entitlement`, `remote` |
| `sessionID` | Ties a session start to its end | opaque string, unique per run |
| `outcome` | Result of an attempted action | `clean`, `unclean`, `unknown`, `unreadable` |
| `digest` | SHA-256 of the chain entry a signed head covers | 64-character lowercase hex |
| `signature` | The signature over the signing payload (see below) | DER-encoded ECDSA, lowercase hex |
| `keyID` | Identifies the signing key involved — names it, is not it | 16-character lowercase hex |
| `coversSeq` | The `seq` of the chain entry a signed head's signature covers | decimal string |
| `publicKey` | The public key a `signingKeyIntroduced` entry records | DER-encoded (X.509 SubjectPublicKeyInfo), lowercase hex |

Two rules a verifier can rely on:

**`detail` is absent on entries that do not use it.** Every kind that predates
version 2 is written without it, and the canonical bytes of those entries are
unchanged from version 1. That is what keeps this change additive: an
`audioOutputChanged` line written by Signata 2.0 is byte-identical to one
written by Signata 1.x.

**Absent fields are omitted, never `null`.** A `detail` object contains only
the members that have a value. `{"cause":"user"}` is what an `armed` entry
carries; it does not carry `"setting":null`. Do not distinguish absent from
null, because null never appears.

The values above are the ones Signata writes today, and they are deliberately
plain strings rather than a closed set. This payload gets read by independent
tools years after it is written, and a token a future reader has not seen
should read as an unfamiliar value, not as a parse failure. Treat any list
here as open.

### `setting` identifiers

A closed set in the application, so it can be given in full rather than by
example — an implementer has nowhere else to enumerate it from. A
`settingChanged` entry carries one of:

| Group | Identifiers |
| --- | --- |
| Triggers | `trigger.wakeSleep`, `trigger.lockUnlock`, `trigger.usb`, `trigger.volume`, `trigger.display`, `trigger.audioOutput` |
| Evidence capture | `evidence.camera`, `evidence.screenshot` |
| Evidence limits | `evidence.retentionDays`, `evidence.storageCapMB` |
| Delivery channels | `delivery.telegram`, `delivery.webhook` |

Trigger, evidence-capture and delivery-channel settings move between `on` and
`off`. The two evidence limits are numbers written as strings.

### `to: "reconfigured"`, and the missing `from`

A `settingChanged` on a `delivery.*` identifier may carry `to` as the literal
`reconfigured` with **no `from` at all**. It is the one entry in this format
that deliberately records less than it knows, and the reason belongs here
rather than in a reader's guesswork.

For most webhook services the URL *is* the credential — anyone holding it can
post as you — which is already why Signata keeps it in the Keychain rather
than in preferences. Writing the old and new values into an append-only log
that users are encouraged to export and hand to other people would put a
secret somewhere it can never be taken back out of.

So the entry records **that** a delivery channel's configuration changed, and
deliberately nothing about what it changed to. There is no `from` because
there is no before-value it would be safe to write.

This is narrower than it may look. Turning a channel off is an ordinary
`on` → `off` change with both values present, because switching a channel off
does not touch its stored credentials. Only reconfiguration is redacted.

### `to` on `entitlementChanged`

`entitlementChanged` carries `to` as one of `trial`, `licensed` or `expired`,
and `cause` as `entitlement` — attributed to the licence rather than to a
person, because nobody chose it and a reader must not infer that anyone did.

### `coversSeq` and `publicKey`

`chainHeadSigned` and `signingKeyIntroduced` do not have a genuine
"previous"/"new" pair to record, so unlike every other kind in this section
they do not use `from`/`to` at all. Each carries a dedicated field instead:

- `chainHeadSigned` carries `coversSeq` — the `seq` of the chain entry the
  signature covers, as a decimal string. Deliberately not named `seq`: a
  `chainHeadSigned` entry already has its own `seq`, the entry's own position
  in the chain, and the signature covers a *different* position, usually the
  one immediately before it. Calling the detail field `seq` would leave a
  reader unable to tell, from the field name alone, which position is meant.
- `signingKeyIntroduced` carries `publicKey` — the introduced key itself,
  DER-encoded, lowercase hex.

An earlier draft of this format reused `from` and `to` for these two values,
the same way `to: "reconfigured"` above deliberately omits `from`. That was a
mistake worth naming rather than quietly correcting: the security-critical
part of this format is the wrong place to make a reader disambiguate a reused
field name from context, especially a reader who cannot ask a follow-up
question. `coversSeq` and `publicKey` are additive, optional fields, present
only on the one kind each of them belongs to.

### Reserved `outcome` values

`accepted` and `refused` are reserved for the result of an attempted action
and are **not written by any released version**. They are named so that a
future entry using them is not mistaken for something else. A verifier should
not expect to encounter them today.

## Sessions

`sessionStarted` and `sessionEnded` pair through `detail.sessionID`. A start
carries an identifier for the run; the matching end carries the same
identifier and closes it.

**A start with no matching end means the run was terminated without warning,
and a verifier should say so.** A graceful quit gets to write its own
`sessionEnded`. A force quit, a kernel panic and a power cut do not — nothing
is executing to write anything. So a log whose last session was never closed
is a log of a run that was cut short.

That is a finding about the recording, not about the chain. **It must not
change the exit code**, and a verifier must not report it as a break: the
whole point of the observation is to make a force quit visible, and a force
quit that reads as tampering tells the reader the opposite of the truth.

**A log can carry more than one unclosed session, and that is not itself a
finding.** A session's start is never revisited once the file moves on — the
next launch gets a new `sessionID`, not the old one — so every ungraceful
stop leaves a permanent gap behind. Crashes, force quits and power cuts do
this in the field, and in Signata's own development so does every test run
that launches and kills the app. A log that has been through several of those
can carry a count of unclosed sessions with no relationship to whether
anything is wrong with the file.

A verifier should therefore report on two different things, and keep them
visually separate:

- **The headline: is the log's *final* session open?** This is the one
  question worth a sentence, because it is the one still-open session a
  reader holding this file right now can act on — the run the log actually
  ended on. It names no identifier: the point is what happened, not which
  UUID it happened to.
- **The count: how many *earlier* sessions never closed?** Real information,
  reported as a number rather than dropped — but a number, not a list. A log
  that has passed through ninety crash-and-relaunch cycles should not turn a
  chain-integrity report into ninety lines of UUIDs; the one that matters is
  the last one, and burying it defeats the report.

**These two are independent, and a verifier must not gate one on the other.**
A log whose final session closed gracefully can still have force quits behind
it, and that history does not stop being true because the file happens to end
tidily. Reporting the count only when the headline fires hides it on precisely
the logs where it is the only thing left to say.

Signata itself makes the same observation from the other side. It writes a
marker at launch and clears it at graceful termination, so a marker still
present at the next launch means the previous run ended uncleanly — recorded
as `outcome: unclean` on the next `sessionStarted`, along with the last `seq`
that run reached in `from`.

This is the honest limit of any in-process design: a program that is not
executing cannot record its own death. An attacker who force-quits Signata
and never lets it run again leaves a log ending in an open session, and that
open session is the whole of the evidence.

## The chain

Each chained entry carries `seq`, incrementing by exactly 1, and `prev`, the
SHA-256 of the **previous line's literal UTF-8 bytes** as stored — not a
re-encoding of the parsed value.

The first chained entry uses the genesis sentinel:

```
prev = "0000000000000000000000000000000000000000000000000000000000000000"
```

**Hash the bytes, not a re-serialization.** Any re-encoding would have to agree
with the writer byte-for-byte, and a disagreement would be indistinguishable
from tampering. Hashing stored bytes removes that failure mode entirely, and is
what makes an independent implementation practical: a verifier does not need to
reproduce Swift's `JSONEncoder` output.

Signata writes with sorted keys and an ISO-8601 date strategy so its output
is reproducible, but **verification does not depend on that**. A chain authored
with different whitespace or key formatting verifies correctly, provided each
`prev` matches the bytes actually stored. The test suite pins this with a
fixture authored by the Python tool and verified by the in-app implementation.

## Pre-chain history

Entries written before chaining was introduced have no `seq` or `prev`. They
are valid history and are never rewritten — having the application retroactively
hash its own past evidence is precisely the operation this format exists to
detect.

A verifier must therefore accept unchained entries **before** the chain begins,
and reject them **after** it begins: an unchained line following a chained one
means an entry was inserted or the log was edited.

## Verification algorithm

```
pre_chain = 0; chained = 0
previous_seq = null; previous_line = null

for each non-blank line:
    parse seq and prev
    if seq or prev is absent:
        if previous_seq is null: pre_chain += 1; continue
        else: BROKEN at previous_seq + 1

    if previous_seq is null:
        if prev != GENESIS: BROKEN at seq
    else:
        if seq != previous_seq + 1: MISSING between previous_seq and seq
        if prev != sha256_hex(previous_line): BROKEN at seq

    previous_seq = seq; previous_line = line; chained += 1
```

Outcomes: `intact`, `pre-chain only`, `broken at N`, `entries missing between
N and M`, `empty`.

Session pairing runs afterwards, over the same entries, and only when the
chain verified. It reports, it does not judge:

```
open = []
latest_started = null
for each parsed entry, in order:
    if kind == "sessionStarted":
        open.append(detail.sessionID)
        latest_started = detail.sessionID
    if kind == "sessionEnded" and detail.sessionID is not null and detail.sessionID in open: remove it

final_open = open is non-empty and open[-1] == latest_started

if final_open:
    note that the log ended while Signata was still running (no identifier)

earlier = len(open) - (1 if final_open else 0)
if earlier > 0:
    note the count of earlier sessions that never closed
```

### Head-key provenance, checked without cryptography

`verify-signata-log.py` runs one further check, also only once the hash
chain has verified, and it needs no cryptography at all — it is bookkeeping
over the log's own structure:

```
introduced = {}
for each parsed entry, in order:
    if kind == "signingKeyIntroduced" and detail.keyID is a string:
        introduced.add(detail.keyID)
    if kind == "chainHeadSigned":
        if detail.keyID not in introduced: BROKEN — names a key never introduced earlier in this log
```

This is deliberately narrow. It cannot tell you a signature is genuine —
that needs `verify-signata-head.sh`, described in
[Chain-head anchoring](#chain-head-anchoring) below — and it does not check
that `detail.digest` correctly names the entry at `detail.coversSeq`. What it
does check is whether a `chainHeadSigned` entry's `keyID` corresponds to any
`signingKeyIntroduced` entry earlier in the same file. That is worth having
on its own: the newest entry in a log is otherwise unprotected by the hash
chain — nothing links to it yet — so an attacker editing it to claim a
different signing key changes no hash link at all. This check is one of the
few things here that still notices that specific edit, with no OpenSSL and
no key material required. A clean result from it means "this log is not
naming a signing key it never recorded introducing," nothing stronger.

A verifier that predates version 2.1, or one that chooses not to implement
this check, still verifies the hash chain of a log containing these entries
correctly — this is an additional check on top of chain integrity, not a
part of it, and a verifier that skips it is not thereby getting chain
verification wrong.

## Chain-head anchoring

Version 2.1 adds a second, narrower layer on top of the hash chain: signing
the newest entry itself, rather than only linking forward from it.

### `signingKeyIntroduced`

Before Signata signs anything, it writes one of these, carrying the public
key it will sign with:

- `detail.publicKey` — the public key, DER-encoded (X.509
  SubjectPublicKeyInfo, ECDSA P-256 — the same encoding `openssl ec -pubout
  -outform DER` and CryptoKit's `P256.Signing.PublicKey.derRepresentation`
  both produce), lowercase hex.
- `detail.keyID` — the first 16 lowercase hex characters of the SHA-256
  digest of those DER bytes. It names the key; it is not key material, and
  nothing about it lets a reader recover the key.

The key is generated inside, and never leaves, a Secure Enclave. This entry
is the only place a verifier — or Signata itself, on a later run — can read
the public key from; there is nowhere else it is published.

### `chainHeadSigned`

Written once a head is signed. Carries:

- `detail.coversSeq` — the `seq` of the chain entry the signature covers, as
  a decimal string. This is *not* the `seq` of the `chainHeadSigned` entry
  itself: this entry's own `seq` and the `seq` it covers are two different
  numbers, and `coversSeq` says which one this field is.

  **The gap between them is not always one.** Ordinarily
  `chainHeadSigned`'s own `seq` is `coversSeq + 1` — the next chain position
  after whatever it signed. But the *first* time a key signs anything, a
  `signingKeyIntroduced` entry (below) is written immediately before the
  signature, in the same operation, carrying the public key a verifier needs.
  That entry sits between the covered entry and the signature, so for a
  first signature `chainHeadSigned`'s own `seq` is `coversSeq + 2`, not
  `coversSeq + 1`. A verifier must locate the signed entry by `coversSeq`
  itself, never by assuming a fixed offset from the `chainHeadSigned` entry's
  own position.
- `detail.digest` — the SHA-256 of that entry's stored line, lowercase hex.
  This is the same value a verifier already computes while checking the
  hash chain: it is exactly what the *next* entry's `prev` would be,
  computed one entry earlier than that next entry exists.

  Worked example, the same way [the `prev` example above](#the-chain) hashes
  a stored line by hand. This prints the fingerprint of the first line of
  `samples/intact.jsonl`:

  ```bash
  head -1 samples/intact.jsonl | tr -d '\n' | shasum -a 256
  ```

  A `chainHeadSigned` entry with `coversSeq: "1"` covering that log would
  carry exactly this value, unquoted, as its `digest` — the identical
  computation, over the identical bytes, that a verifier already performs
  while walking the hash chain.
- `detail.signature` — the signature, DER-encoded ECDSA, lowercase hex.
- `detail.keyID` — which introduced key produced it.

### The signing payload

The signature covers this exact byte string, with `$SEQ` standing for the
decimal `seq` from `detail.coversSeq` and `$DIGEST` for the 64-character
lowercase-hex value of `detail.digest`:

```
signata-chain-head:v1:$SEQ:$DIGEST
```

Built by literal concatenation — `"signata-chain-head:v1:" + seq + ":" +
digest` — never by re-encoding either value through JSON or anything else.

The position is inside the signed content on purpose: signing the digest
alone would produce a signature that stays valid if lifted onto a different
`seq`, which is a forgery this format would otherwise not see. The `:`
delimiters are unambiguous by construction rather than by convention: a
decimal `seq` can never itself contain `:`, so no `(seq, digest)` pair can
be mistaken for a different one, regardless of what characters `digest`
happens to contain.

### Verifying a signature

This needs ECDSA P-256, which the Python standard library does not provide,
so it is a separate tool: [`verify-signata-head.sh`](../verify-signata-head.sh),
which shells out to OpenSSL 3 the same way
[`verify-signata-license.sh`](../verify-signata-license.sh) does, and for
the same reason.

```bash
./verify-signata-head.sh security-events.jsonl
```

It finds the newest `chainHeadSigned` entry in the log, then the key to
check it against: the `signingKeyIntroduced` entry whose `detail.keyID`
matches the head's `detail.keyID`, among those at or before the head's own
`seq` in the file, preferring the newest such match. It rebuilds that key's
SPKI PEM from the hex DER in `detail.publicKey`, reconstructs the signing
payload from `detail.coversSeq` and `detail.digest`, and checks the
signature in `detail.signature` against it with OpenSSL.

It also distinguishes, in what it reports, between the key or signature
being **absent**, being **hex but not valid DER**, and the signature simply
**not verifying**. The first two are structural problems with the input —
something is malformed independently of any cryptography — and are reported
as such rather than folded into "the signature does not verify," which is
reserved for the case where the input is well-formed and the check itself
fails.

**A signature that verifies against a key introduced later in the file is a
failure, not a pass.** That key was not the one in force when the head was
signed, whatever order the file happens to be in today. Accepting it would
let an attacker who has since introduced a key of their own retroactively
"verify" a head they forged, which defeats the entire point of binding the
signature to a specific key in the first place.

If no `signingKeyIntroduced` entry matches, at or before that position, the
head cannot be verified, and the tool says so — it does not fall back to
treating some other key as good enough.

### What this does and does not close

**The rest of the chain needs nothing new.** `chainHeadSigned` and
`signingKeyIntroduced` are ordinary chained entries — same `seq`, same
`prev`, hashed the same way as any other entry. `verify-signata-log.py`
verifies a log containing them with no changes and no added dependency, and
it does not check the signature itself: it was never able to, and remains
exactly as capable as it was before this section existed.

**It closes part of "edits to the newest entry," not all of it.** A verified
head signature proves that whichever entry it covers had the digest it
claims, at the time of signing, under the key it names. It says nothing
about any entry Signata has not yet signed — including, ordinarily, the
entry that is newest *right now* — and a log that was never signed, or one
whose signed entries were stripped back out, is exactly as unprotected here
as it always was.

**It does not close a wholesale rebuild.** An attacker with full control of
the file can introduce their own key with their own `signingKeyIntroduced`
entry and sign their own forged head with it; nothing inside the file
distinguishes that from a genuine key introduction, because the file is the
only place either kind of key is recorded. What signing buys is narrower:
it makes it impossible to *silently* swap out the key for an already-signed
head — see [Head-key provenance](#head-key-provenance-checked-without-cryptography)
above for the one non-cryptographic check this format offers on that
front — and it means an attacker cannot forge a signature under the *real*
key at all, because that key never leaves the Enclave it was generated in.

**The off-machine-published head is a different, unrelated artifact.**
Signata can also publish a one-line summary of the current head —
`Signata chain head — seq N — digest — timestamp` — to a delivery channel
the user already has configured, so a copy exists somewhere this file
cannot be edited from. That line carries no signature and no key material by
design, so that a channel used for alerts does not also leak event content.
Nothing here or in `verify-signata-head.sh` checks it against anything; it
is a human-readable receipt, not an input to this tool.

## What the chain does and does not prove

**Detects:** editing any entry other than the newest, deleting entries,
reordering entries, truncation followed by forged appends, and any entry whose
`prev` does not match its predecessor.

**Does not detect:**

- **Edits to the newest entry.** Nothing links to it yet, and the hash chain
  alone still cannot see an edit here — that has not changed. Version 2.1
  adds a narrower defense against it, a chain head signed on-device with a
  key that cannot be exported; see
  [Chain-head anchoring](#chain-head-anchoring). It only covers what was
  actually signed, so a chain that was never signed, or one whose signed
  entries were later stripped back out, is back to exactly this limitation.
- **A wholesale rebuild.** An attacker who understands this format can delete
  the log and construct a fresh valid chain. Detecting that requires an anchor
  the attacker cannot rewrite — a published chain head or a Secure Enclave
  signature.
- **Anything after disk removal.** If the drive leaves the machine, no
  on-device artifact helps.

The chain raises the cost of casual editing, accidental corruption, and
selective deletion. It is not a defense against a determined, resourced
adversary, and it should never be described as one.

## Using the reference verifier

```bash
./verify-signata-log.py ~/Library/Containers/com.stacknscope.Signata/Data/Library/Application\ Support/Signata/security-events.jsonl
```

Exit codes: `0` intact or pre-chain only, `1` broken, entries missing, or a
`chainHeadSigned` entry names a key never introduced earlier in the log, `2`
log unreadable. An unterminated session is exit `0` with an extra line.

Sample logs that exercise the intact, tampered, missing-entry,
unterminated-session, multiple-unterminated-session and unintroduced-key
paths are in [`samples/`](../samples), and the [README](../README.md) walks
through running them.

Checking a signed head's cryptography is a separate tool,
[`verify-signata-head.sh`](../verify-signata-head.sh); see
[Chain-head anchoring](#chain-head-anchoring).

## Versioning

Changes that alter how `prev` is computed, or the meaning of `seq`, require a
new version of this document and a verifier that handles both. Adding optional
fields does not, because verifiers ignore unknown fields.

**Version 2.1 (2026-08-09).** Added `chainHeadSigned` and
`signingKeyIntroduced`, and the `digest`, `signature`, `keyID`, `coversSeq`
and `publicKey` detail fields they use. No release of this document was
tagged with `chainHeadSigned` or `signingKeyIntroduced` reusing `from`/`to`
the way earlier kinds do — that shape was corrected, in place, before any
release shipped it, which is why this is recorded as one version-2.1 entry
rather than a 2.1 and a 2.2. Nothing about `seq`, `prev`, hashing or the chain
verification algorithm changed, and no previously specified entry's bytes
changed. A verifier written against version 2 or version 1 reads a version
2.1 log and reports the same verdict about its integrity; it simply does not
name the two new kinds. `verify-signata-log.py` additionally performs the
non-cryptographic head-key-provenance check described above; a verifier that
does not implement that check still verifies the chain itself correctly —
see [Head-key provenance](#head-key-provenance-checked-without-cryptography).
Verifying the signature itself needs ECDSA P-256, which the Python standard
library does not have, so that part ships as a separate tool,
[`verify-signata-head.sh`](../verify-signata-head.sh).

**Version 2 (2026-08-08).** Added the seven configuration and lifecycle kinds,
and the optional `detail` object. Nothing about `seq`, `prev`, hashing or the
verification algorithm changed, and no previously specified entry's bytes
changed. A version 1 verifier reads a version 2 log and reports the same
verdict about its integrity; it simply does not name the new kinds or notice
an open session. The repository's own test suite pins that property against
`samples/open-session.jsonl`.

**Version 1 (2026-08-02).** The chained format and the eleven system event
kinds.
