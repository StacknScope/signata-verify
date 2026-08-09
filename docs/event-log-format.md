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
| `setting` | Stable identifier for the setting that changed | e.g. `trigger.usb`, `evidence.camera`, `evidence.retentionDays`, `delivery.telegram` |
| `from` | Previous value | e.g. `on`, `off`, a number as a string |
| `to` | New value, in the same vocabulary as `from` | as above |
| `cause` | What caused a state change | `user`, `schedule`, `sleep`, `entitlement`, `remote` |
| `sessionID` | Ties a session start to its end | opaque string, unique per run |
| `outcome` | Result of an attempted action | `accepted`, `refused`, `clean`, `unclean`, `unknown`, `unreadable` |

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
for each parsed entry, in order:
    if kind == "sessionStarted": open.append(detail.sessionID)
    if kind == "sessionEnded" and detail.sessionID in open: remove it

if open is non-empty: note that the log ended while Signata was still running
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

Sample logs that exercise the intact, tampered, missing-entry and
unterminated-session paths are in [`samples/`](../samples), and the
[README](../README.md) walks through running them.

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
