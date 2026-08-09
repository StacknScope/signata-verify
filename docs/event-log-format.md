# Signata Event Log Format

**Version 2. Status: stable as of 2026-08-08.**

Version 2 is additive over version 1: it names further `kind` values and one
optional field, and changes nothing about `seq`, `prev`, or how a line is
hashed. A verifier written against version 1 verifies a version 2 log
correctly and reports the same verdict about its integrity. See
[Versioning](#versioning).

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
| `to` | New value | `on`, `off`, a number as a string, `reconfigured`, or one of `trial`, `licensed`, `expired` |
| `cause` | What caused a state change | `user`, `schedule`, `sleep`, `entitlement`, `remote` |
| `sessionID` | Ties a session start to its end | opaque string, unique per run |
| `outcome` | Result of an attempted action | `clean`, `unclean`, `unknown`, `unreadable` |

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

## What the chain does and does not prove

**Detects:** editing any entry other than the newest, deleting entries,
reordering entries, truncation followed by forged appends, and any entry whose
`prev` does not match its predecessor.

**Does not detect:**

- **Edits to the newest entry.** Nothing links to it yet. Closing this requires
  a signed or off-machine-published chain head; both are planned, neither has
  shipped.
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

Exit codes: `0` intact or pre-chain only, `1` broken or entries missing, `2`
log unreadable. An unterminated session is exit `0` with an extra line.

Sample logs that exercise the intact, tampered, missing-entry,
unterminated-session and multiple-unterminated-session paths are in
[`samples/`](../samples), and the [README](../README.md) walks through
running them.

## Versioning

Changes that alter how `prev` is computed, or the meaning of `seq`, require a
new version of this document and a verifier that handles both. Adding optional
fields does not, because verifiers ignore unknown fields.

**Version 2 (2026-08-08).** Added the seven configuration and lifecycle kinds,
and the optional `detail` object. Nothing about `seq`, `prev`, hashing or the
verification algorithm changed, and no previously specified entry's bytes
changed. A version 1 verifier reads a version 2 log and reports the same
verdict about its integrity; it simply does not name the new kinds or notice
an open session. The repository's own test suite pins that property against
`samples/open-session.jsonl`.

**Version 1 (2026-08-02).** The chained format and the eleven system event
kinds.
