# Signata Event Log Format

**Version 1. Status: stable as of 2026-08-02.**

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

`context` members, all optional: `batteryPercent` (integer), `wifiSSID`
(string), `machineName` (string), `userName` (string), `wakeReason` (string).

`kind` is one of: `didWake`, `willSleep`, `screenLocked`, `screenUnlocked`,
`usbAttached`, `usbDetached`, `volumeMounted`, `volumeUnmounted`,
`displayAdded`, `displayRemoved`, `audioOutputChanged`.

A verifier must tolerate unknown fields and unknown `kind` values. Only `seq`
and `prev` matter for integrity.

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
log unreadable.

Sample logs that exercise the intact, tampered, and missing-entry paths are in
[`samples/`](../samples), and the [README](../README.md) walks through running
them.

## Versioning

Changes that alter how `prev` is computed, or the meaning of `seq`, require a
new version of this document and a verifier that handles both. Adding optional
fields does not, because verifiers ignore unknown fields.
