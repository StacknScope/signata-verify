# signata-verify

The published format specifications and standalone verifiers for [Signata](https://signata.app)'s tamper-evident event log and its offline licenses.

Signata records what physically happened to a Mac while nobody was watching: wake, sleep, screen lock, USB devices, mounted volumes. It also records what happened to itself — when it started, when it stopped, when protection was armed or a setting changed — so switching it off leaves an entry rather than a gap. Every entry is hash-linked to the one before it, so editing or deleting history is detectable.

This repository is how you check that claim without taking our word for it.

> A tamper-evidence claim that can only be checked by the program making the claim is not a claim anyone should accept.

The verifier here never loads a line of Signata's code. It reads a log file, does arithmetic, and tells you whether the numbers agree. It's a bit over a hundred lines, so you can read the whole thing in a couple of minutes, and if you'd rather not trust our Python either, the [format specification](docs/event-log-format.md) has everything you need to write your own.

![The verifier run against three sample logs: one intact, one edited, one with entries deleted](docs/verifier-output.svg)

Those are the three sample logs in this repository, checked by the verifier in this repository. You can reproduce all of it in about a minute.

---

## What you need

Python 3.6 or newer. Nothing else: no `pip install`, no dependencies, no network access.

Recent versions of macOS don't include Python out of the box. To find out where you stand:

```bash
python3 --version
```

If macOS pops up a dialog offering to install developer tools, click **Install** and let it finish, then run the command again. If you'd rather not, [python.org](https://www.python.org/downloads/) has an installer. Anything that prints `Python 3.6.0` or higher is fine.

**Invoke the verifier as `python3 verify-signata-log.py`, never as `./verify-signata-log.py`.** Every example below does. The script carries a `#!/usr/bin/env python3` line, and on macOS that resolves to Apple's developer-tools shim, which exits `1` with completely empty output when no interpreter has been selected. To anything reading the exit status, that is indistinguishable from this tool reporting a broken chain — the one confusion a verification tool must never cause. Naming the interpreter yourself removes it, and gives you the rule that makes the exit status trustworthy: **a real run of this script always prints something**, so a non-zero exit with no output at all did not come from the script.

---

## Try it

Grab a copy:

```bash
git clone https://github.com/StacknScope/signata-verify.git
```

```bash
cd signata-verify
```

Now check a log that hasn't been touched:

```bash
python3 verify-signata-log.py samples/intact.jsonl
```

```
Chain intact: 10 entries verified (1-10)
Note: the newest entry is not covered by any later link, so an edit to it is not detectable here.
```

✅ That's a clean result. Ten entries, every link matching.

Now the same log, with one entry quietly edited:

```bash
python3 verify-signata-log.py samples/tampered.jsonl
```

```
Chain broken at entry 5: does not follow from entry 4
```

❌ Caught. And the third sample, where entries were deleted rather than edited:

```bash
python3 verify-signata-log.py samples/truncated.jsonl
```

```
Entries missing between 3 and 8
```

❌ Also caught, and it names the gap.

Nobody told the verifier which file was the good one.

---

## What's actually in those samples

All three are versions of the same night. A laptop is locked at 23:14 and goes to sleep. At 02:41 it wakes up, a USB mass storage device is attached, a volume mounts, and three minutes later both are gone. At 07:31 the owner comes back and unlocks it.

| # | Time (UTC) | Event |
|---|---|---|
| 1 | 23:14:07 | Screen locked |
| 2 | 23:14:52 | System will sleep |
| 3 | **02:41:18** | **System woke from sleep** (lid opened) |
| 4 | **02:41:44** | **USB attached: USB Mass Storage Device** |
| 5 | **02:41:51** | **Volume mounted: /Volumes/NO NAME** |
| 6 | **02:44:33** | **Volume unmounted: /Volumes/NO NAME** |
| 7 | **02:44:39** | **USB detached: USB Mass Storage Device** |
| 8 | 02:45:02 | System will sleep |
| 9 | 07:31:15 | System woke from sleep (lid opened) |
| 10 | 07:31:22 | Screen unlocked |

Entries 3 through 7 are the part somebody would want gone. So the two broken samples are the two obvious ways to try:

- **`tampered.jsonl`** rewrites entry 4 to say `USB attached: Apple Keyboard` instead. The timeline still reads plausibly: someone plugged in a keyboard at 2:41am. Everything else in the file, including every hash, is byte-for-byte identical to `intact.jsonl`.
- **`truncated.jsonl`** takes the blunter approach and deletes entries 4 through 7 outright.

Both fail. The rest of this README explains why.

**These are synthetic files.** The machine name, user name, network, UUIDs and timestamps were all made up for this repository. Nothing here came from a real log, because samples curated by the vendor wouldn't teach you anything.

---

## What Signata records about itself

A log of what happened to a Mac has an obvious hole in it: the periods when the thing doing the recording wasn't running, or wasn't armed. A gap in a timeline is ambiguous. Nothing happened, or nothing was watching?

So Signata writes its own state changes into the same chain, under these kinds:

| `kind` | Meaning |
|---|---|
| `sessionStarted` | Signata began running |
| `sessionEnded` | Signata stopped running, gracefully |
| `armed` | Protection was turned on |
| `disarmed` | Protection was turned off |
| `settingChanged` | A named setting changed value |
| `entitlementChanged` | The licence state changed |
| `logReadFailed` | The log existed at launch but couldn't be read |

They're ordinary entries, hashed and linked like every other one. Most carry a `detail` object with the specifics — which setting, from what to what, what caused it, which session. The [format specification](docs/event-log-format.md#the-detail-object) lists every field, and the values Signata writes today. Those value lists are open sets on purpose: a token a future reader hasn't seen should look like an unfamiliar value, not a parse failure.

Some entries are a deliberate omission rather than a recording. Reconfiguring a delivery channel — or changing the allowlist, the schedule, or alert routing — writes `to: "reconfigured"` and **no before-value at all**. For a delivery channel, that's because for most webhook services the URL is the credential, and recording it would drop a secret into an append-only file that people are encouraged to export and hand to others. For the three rule surfaces the reason is a different one: a rule set is not a single value, and writing one into a before-value would either flatten it into an unreadable string or reopen a list of identifiers this format keeps closed. [The specification explains both](docs/event-log-format.md#to-reconfigured-and-the-missing-from) rather than leaving you to wonder why some entries are thinner than the rest.

That last kind is worth a sentence. If Signata can't read its own log at launch, it says so in the log rather than carrying on quietly. "I couldn't read your history" and "you have no history" would otherwise look identical, and one of them is a great deal more interesting than the other.

### A log that ends mid-session

`sessionStarted` and `sessionEnded` pair up by session ID. A start with no matching end means the run never got to write its own ending.

Which is precisely the case worth catching. Quitting normally writes a `sessionEnded`. A force quit, a kernel panic and a yanked power cable write nothing at all — there's no code running to write it. So a log whose last session was never closed is a log of a run that was cut short.

The fourth sample is exactly that:

```bash
python3 verify-signata-log.py samples/open-session.jsonl
```

```
Chain intact: 10 entries verified (1-10)
Note: the log ended while Signata was still running. The final session was started and never closed, so that run was terminated without the chance to record its own end -- a force quit, a crash, or a power cut. The chain itself is unaffected.
Note: the newest entry is not covered by any later link, so an edit to it is not detectable here.
```

✅ Exit code `0`, and that is deliberate. The chain is intact; every link matches. An open session is a finding about the recording, not about the file's integrity, and if the verifier returned `1` here then every force quit would look like tampering — which would tell you the opposite of the truth in exactly the situation where being told the truth matters.

It's also an honest limit rather than a clever detection. A program that isn't executing can't record its own death. Someone who force-quits Signata and never lets it run again leaves a log ending in an open session, and that open session is all the evidence there is.

Notice the note names no session. It reports on the **final** session only — the run the log actually ended on — because that is the one still-open session a reader holding this file can act on. A real log can accumulate many more of these over time: any run that stops without a graceful quit leaves one behind, and nothing later in the file ever closes it. Crashes and force quits do this in the field; in Signata's own development, so does every test run that launches and kills the app. `samples/crash-loop.jsonl` is three sessions in a row, none of them closed:

```bash
python3 verify-signata-log.py samples/crash-loop.jsonl
```

```
Chain intact: 7 entries verified (1-7)
Note: the log ended while Signata was still running. The final session was started and never closed, so that run was terminated without the chance to record its own end -- a force quit, a crash, or a power cut. The chain itself is unaffected.
Note: 2 earlier runs ended without recording their own end -- a force quit, a crash, or a power cut each time.
Note: the newest entry is not covered by any later link, so an edit to it is not detectable here.
```

Same headline, plus a count. Not a list of two more UUIDs nobody asked for — a real log can carry dozens of these, and burying the one finding that matters under a wall of historical identifiers would be worse than not reporting them at all.

The two notes are independent, which matters more than it sounds. A log can end on a perfectly graceful quit and still have force quits behind it, and `samples/closed-session.jsonl` is exactly that: the same crash loop, followed by a clean shutdown.

```bash
python3 verify-signata-log.py samples/closed-session.jsonl
```

```
Chain intact: 8 entries verified (1-8)
Note: 2 earlier runs ended without recording their own end -- a force quit, a crash, or a power cut each time.
Note: the newest entry is not covered by any later link, so an edit to it is not detectable here.
```

No headline, because this log did not end mid-run — saying otherwise would be a plain false statement about the file in front of you. But the two earlier force quits are still reported, because they still happened. An earlier version of the verifier got this backwards in both directions in turn: it announced that *every* log with any unclosed session in its past had ended mid-run, and then, once that was fixed, said nothing at all about a history of force quits whenever the file ended tidily. A tool whose value rests on not inventing findings has to be equally careful about not withholding them.

**And this is the whole of the change.** None of it altered `seq`, `prev`, or how a line is hashed, and no previously specified entry's bytes changed. A verifier written against version 1 of the specification reads `samples/open-session.jsonl` and reports `Chain intact: 10 entries verified (1-10)`, same as this one — it just doesn't name the new kinds or mention the open session. That property is checked, not asserted.

### When someone had to authenticate first

Signata has an optional setting, off by default, that asks for Touch ID, an Apple Watch, or the login password before protection stops or before what it records changes. Every time it asks, the answer goes into the chain:

| `kind` | Meaning |
|---|---|
| `authorizationChallenged` | Authentication was demanded before a protected action, and this is how it ended |

`detail.setting` says which action was guarded — `disarm`, `quit`, `changeTrigger`, `changeEvidence`, or `disableRequirement` — and `detail.outcome` says how it went: `granted`, `refused`, `unavailable`, or `requested` for a prompt whose answer never arrived. Nothing about the credential itself is recorded. Not the method, not the number of attempts, not a hash of anything.

The refusals are the reason this exists. *"Someone tried to stop Signata at 03:14 and could not"* is an intrusion attempt with a timestamp, written down precisely because it failed.

Two cautions, both at more length in [the specification](docs/event-log-format.md#authorization-challenges). `refused` means a person was there and did not get in; a screen that locked mid-prompt is `unavailable`, not `refused`, because manufacturing an intrusion signal out of the machine's own housekeeping would make the useful token worthless. And these entries are written best-effort: **the absence of one is not evidence that nobody was challenged.**

None of this changes the chain. They are ordinary entries with ordinary `seq` and `prev`, and `verify-signata-log.py` needed no change to read a log full of them.

---

## How the chain works

A SHA-256 hash is a fingerprint of a piece of text. Feed it a line of the log and you get back 64 characters. The useful properties: the same text always produces the same fingerprint, and changing anything at all, even one character or one space, produces a completely different one. You can't work backwards from a fingerprint to the text, and you can't find a different line that yields the same fingerprint.

Every entry in a Signata log carries two extra fields:

- **`seq`**: its position, counting up by exactly one
- **`prev`**: the fingerprint of the entire line before it

Which means each line vouches for its predecessor. Line 5 contains the fingerprint of line 4; line 4 contains the fingerprint of line 3, all the way back to the first entry, which points at a genesis value of sixty-four zeros.

Verification just walks the file and recomputes. For each line, hash it and check that the next line's `prev` matches. If every link matches, nothing in the file has changed since it was written.

Try it by hand. This prints the fingerprint of the first line of the intact log:

```bash
head -1 samples/intact.jsonl | tr -d '\n' | shasum -a 256
```

Compare that against the `prev` field of the second line:

```bash
sed -n 2p samples/intact.jsonl | python3 -c "import json,sys; print(json.load(sys.stdin)['prev'])"
```

Same 64 characters. That's the entire mechanism.

### Why the break is reported at entry 5, not entry 4

This trips people up, and it's worth understanding, because the number the verifier prints is not quite the number of the entry that was edited.

![Entry 4 is edited, but its own prev field still matches entry 3. Entry 5 stores the hash of the original entry 4, so the mismatch surfaces at entry 5](docs/chain-break.svg)

The edit in `tampered.jsonl` is to entry 4. But nothing inside entry 4 describes entry 4. Its own `prev` field is a fingerprint of entry *3*, and that's still perfectly correct. The line that notices is entry **5**, which carries a fingerprint of what entry 4 used to be. Recompute the fingerprint of entry 4 as it now stands, and it doesn't match what entry 5 remembers.

So when you see `Chain broken at entry 5`, read it as: *entry 5 disagrees with entry 4, and one of the two has been altered.* The damage is at the boundary. Look at both.

### Hashing bytes, not meaning

The verifier hashes each line exactly as it is stored on disk, rather than parsing the JSON and re-encoding it.

That sounds like a detail, but it's the decision that makes this repository possible at all. If verification depended on re-encoding, an independent implementation would have to reproduce Swift's JSON output byte for byte: the same key ordering, the same date format, the same spacing. Any tiny disagreement between the two encoders would look exactly like tampering, and you'd have no way to tell a real alteration from a formatting quirk.

Hashing stored bytes removes that problem completely. A chain written with different spacing or different key ordering still verifies, as long as each `prev` matches the bytes that are actually there. Signata's own test suite pins this with a fixture written by this Python tool and verified by the app's Swift implementation, in both directions.

---

## Verify your own log

### If you have Signata

Open the timeline window, click **Export**, and choose **Verifiable log (.jsonl)**. Save it somewhere you can find it, like your Desktop.

That export is a verbatim byte-for-byte copy of the log, never a re-encoding and never filtered by whatever you happen to be looking at on screen. It has to be, because a filtered subset would have gaps in `seq`, and the verifier would correctly report those as missing entries.

Then point the verifier at it:

```bash
python3 verify-signata-log.py ~/Desktop/security-events.jsonl
```

### Straight from disk

You don't need the app to be running, or even installed. The log is a plain text file:

```bash
python3 verify-signata-log.py ~/Library/Containers/com.stacknscope.Signata/Data/Library/Application\ Support/Signata/security-events.jsonl
```

Unsandboxed builds keep it at `~/Library/Application Support/Signata/` instead.

### Someone handed you a log

Same command, any path. This is the case the repository is really for. You've been given a file and an assertion about it, and you'd like to check the assertion.

```bash
python3 verify-signata-log.py /path/to/whatever-you-were-given.jsonl
```

Worth being precise about what a clean result means here: it tells you the file is internally consistent and hasn't been edited since it was written. It does **not** tell you the file came from any particular Mac, or that it wasn't constructed from scratch. See [the limits](#what-this-does-not-prove).

---

## Every verdict

| Output | Exit | Meaning |
|---|---|---|
| ✅ `Chain intact: N entries verified (A-B)` | `0` | Every link matches. Nothing has been edited, deleted or reordered. |
| ✅ `Chain not started: N entries predate tamper-evident logging` | `0` | An old log, written before chaining existed. Valid history, but unprotected. |
| ✅ `No events` | `0` | The file is empty or blank. |
| ❌ `Chain broken at entry N: does not follow from entry N-1` | `1` | Entry N-1's contents changed after entry N was written. |
| ❌ `Chain broken at entry N: first chained entry does not start from genesis` | `1` | The chain doesn't begin at the beginning; entries were removed from the front. |
| ❌ `Chain broken at entry N: unchained entry after the chain started` | `1` | A line with no `seq`/`prev` turned up mid-chain. Something was inserted. |
| ❌ `Entries missing between N and M` | `1` | `seq` skips. Entries were deleted from the middle. |
| ⚠️ `Could not read log: ...` | `2` | Wrong path, or the file isn't readable. Not a verdict about integrity. |
| ⚠️ `verify-signata-log.py: refusing to run -- ...` | `3` | The script was started by something it can't identify as a Python interpreter, so it declined to produce a verdict at all. Never a verdict about a log. [Why this exists](#what-you-need). |

One further line accompanies a clean result rather than replacing it:

| Output | Exit | Meaning |
|---|---|---|
| ⚠️ `Note: the log ended while Signata was still running...` | unchanged | The log's final session was started and never closed. That run was cut short. [Details above](#a-log-that-ends-mid-session). |
| ⚠️ `Note: 1 earlier run ended without recording its own end...` | unchanged | Exactly one earlier session in this log was never closed. Shown whether or not the note above it fires — a log can end cleanly and still have one force quit in its history. |
| ⚠️ `Note: N earlier runs ended without recording their own end...` | unchanged | More than one earlier session in this log was never closed. Same condition as the singular form above, plural count. |

Exit codes make this scriptable, so you can check a log in a pipeline without reading the output:

```bash
python3 verify-signata-log.py samples/intact.jsonl > /dev/null && echo "OK" || echo "PROBLEM"
```

### About "pre-chain" entries

Logs written before hash chaining shipped have no `seq` or `prev`. Those entries are still real history and Signata does not go back and hash them.

That's deliberate, and the reasoning matters: having an application retroactively hash its own past evidence is precisely the operation this format exists to detect. A log that rewrites itself is not evidence.

So a verifier accepts unchained entries *before* the chain begins and rejects them *after* it begins. An unchained line following a chained one means the log was edited.

---

## What this does not prove

Every integrity mechanism has edges. Here are this one's, stated plainly rather than buried.

**Edits to the newest entry are not detectable by the hash chain alone.** The chain protects an entry by way of the entry that follows it, so the most recent line, which nothing points to yet, is unprotected. The verifier says so in its own output every time it succeeds. [Signing the chain head](#signing-the-chain-head) narrows this gap for whatever Signata has actually signed; it does not remove it.

**A wholesale rebuild is not detectable.** Someone who understands this format can delete the log and construct a fresh, internally consistent chain from nothing. Catching that requires an anchor outside the attacker's reach: a published chain head, or a signature from hardware they can't extract keys from. On-device hashing alone can't do it.

**Nothing survives losing the disk.** If the drive leaves the machine, no artifact stored on that drive helps you.

**A valid chain doesn't authenticate origin.** Verification confirms internal consistency. It does not establish which Mac produced the file or who was sitting at it.

**A bundle is a snapshot, not an inventory.** It contains the log and the evidence files that were present when it was made. Evidence the log records as deleted is listed with no file; evidence captured before digests existed is listed as such. Nothing here establishes that a capture that is not listed did not happen.

What the chain does buy you is real, and worth being accurate about: casual editing, accidental corruption, selective deletion and reordering all become detectable, and the cost of a convincing forgery goes up substantially. That's the claim. It is not a defense against a determined, well-resourced adversary, and it shouldn't be described as one.

---

## Signing the chain head

The gap just above — the newest entry has nothing pointing at it yet — has one narrower defense planned. It would sign that entry with a key generated inside a Secure Enclave, which never leaves it: not to a backup, not to iCloud, not to anywhere an attacker who has the log could also reach the key.

> **Signata signs, on one occasion only, and does not publish.** A release signs the chain head when the user disarms by hand — never on a timer, at quit, or on an involuntary disarm — and only if the person authenticates at that moment, because the key sits in the Secure Enclave behind a presence check; a declined or unanswered prompt leaves the disarm done and no signature written, on purpose. The first hand disarm on a Mac also writes its one `signingKeyIntroduced`. **A log with no signature entries is a normal log** — nothing has hand-disarmed that Mac since this shipped — and a verifier must not report their absence as tampering. Publishing a head off the machine is still not built, so every signature here is one the same machine could have produced later; [what the chain doesn't prove](#what-this-does-not-prove) still governs everything after the most recently signed entry.

Signing writes two more kinds into the same chain:

| `kind` | Meaning |
|---|---|
| `signingKeyIntroduced` | The public key Signata will sign with, recorded once |
| `chainHeadSigned` | The chain head — the newest entry, at the time — signed with it |

They're ordinary chained entries — same `seq`, same `prev` — so `verify-signata-log.py` reads a log containing them with no changes at all. It does check one further thing about them, with no cryptography: that a `chainHeadSigned` entry's `keyID` was actually introduced earlier in the same log. That is bookkeeping, not a signature check, and it's the one sample here that fails differently from the others:

```bash
python3 verify-signata-log.py samples/head-key-not-introduced.jsonl
```

```
Chain intact (1-2), but entry 2 (chainHeadSigned) names keyID 'deadbeefdeadbeef', which no earlier signingKeyIntroduced entry in this log introduces.
```

❌ Exit `1`. The hash links are all fine — nothing about `prev` disagrees with anything. What's wrong is that this entry claims a key that this log never recorded introducing, which is exactly the kind of edit the newest entry is otherwise defenseless against.

Actually checking the signature needs ECDSA P-256, which the Python standard library doesn't have, so that's a second, separate tool:

```bash
./verify-signata-head.sh samples/head-valid.txt
```

```
VALID: the chain head is signed by the key introduced at entry 1.
  covers:  entry 50 (digest c8f9a2d4b6e13570a9c4d8f2b7e6013584a9c2f7b0e4d81963a5c7e2f8b04d19)
  keyID:   5412aae8c09494a1
```

And the property that matters most: a signature is bound to the position it covers, not just the content, so a genuine signature can't be relabelled onto a different entry.

```bash
./verify-signata-head.sh samples/head-moved.txt
```

```
INVALID: the signature does not verify against the key in force at entry 51 (keyID 5412aae8c09494a1).
```

❌ Same signature, same digest, claimed for a different `seq`. It doesn't verify, because the position is signed along with the digest — see [the signing payload](docs/event-log-format.md#the-signing-payload) for exactly how.

The third failure is a key that's simply never in the log at all:

```bash
./verify-signata-head.sh samples/head-wrong-key.txt
```

```
INVALID: entry 51 names keyID b7401bf3fb724353, which no signingKeyIntroduced entry at or before that position introduces.
```

**This needs OpenSSL 3**, same as the license verifier, and for the same reason — `brew install openssl@3` if `openssl version` doesn't already say `OpenSSL 3`.

Full mechanics — the exact signing payload, why the key is looked up by position and not just by name, and what this does and does not close — are in [`docs/event-log-format.md#chain-head-anchoring`](docs/event-log-format.md#chain-head-anchoring).

---

## Export bundles

Signata can hand you the whole thing as a folder: the event log, the evidence files it records, a manifest naming what's there, and a plain-text note. It's called an export bundle, and there's a fourth checker for it.

```bash
python3 verify-signata-bundle.py path/to/signata-export-2026-08-22T14-22-01Z
```

```
Bundle checked: signata-export/1
  log      Chain intact: 11 entries verified (1-11)
  head     signed at entry 8; 3 entries after it are chain-linked only (checked against the key this bundle introduces)
  evidence 2 files re-hashed and matching the log; 1 recorded deleted
  manifest agrees with the log
```

It does four things in a fixed order, and the order is the point: it walks the chain on the log's own bytes, checks the signed head if there is one it can check, re-hashes every evidence file and compares each one to the digest **the chain** recorded for it, and only then reads the manifest — against everything it already worked out without it. Nothing signs the manifest. It's an index, so it's checked last, and a manifest that disagrees with the log is a finding against the manifest.

Two of those deserve spelling out, because neither is what you'd write first. The manifest is checked **in both directions**: every row against the chain, and every item the chain records against the rows. A manifest that omits a capture the log recorded reads as a clean bundle to anything that only walks the manifest — and the index those rows come from isn't chained or locked, so losing one is an accident as much as an attack. And the signed head's own digest is recomputed from the entry it names, in this bundle's copy of the log. Neither `verify-signata-log.py` nor `verify-signata-head.sh` does that — the format document says so about the first and the second only ever sees two values, never the line — so a genuine signature stays valid over a log rewritten underneath it. A bundle is the first place both are in the same room.

A bundle can carry a contiguous slice of the log rather than all of it. That case has a trap in it worth knowing about: `verify-signata-log.py` requires a log's first entry to start from genesis, so run on a slice it reports a perfectly good export as broken. It is right to, for a whole log. The bundle checker walks a slice with that one rule relaxed and says which values it could not check. [`docs/export-bundle-format.md`](docs/export-bundle-format.md#slices) spells out all three ways a legitimate slice can be made to look like tampering, and what a checker does about each.

**A bundle you have merely looked at still verifies.** `.DS_Store`, AppleDouble `._` sidecars and a `__MACOSX/` folder are ignored by name wherever they turn up — Finder and unzipping put them there, not somebody editing your evidence — and the checker lists which ones it ignored rather than passing over them in silence. Everything else the format doesn't name is a finding, at the top level and inside `evidence/` alike, so a second checker reading the same folder reaches the same verdict as this one. [`docs/export-bundle-format.md`](docs/export-bundle-format.md#what-a-checker-ignores-and-what-it-refuses) states the whole policy in one place.

Four sample bundles are here — clean, one altered evidence byte, a slice, and one carrying a pre-2.6 photo that has no digest and never will — and [`test-bundle-samples.sh`](test-bundle-samples.sh) pins the exact output of all four. It also builds thirty-three more in a scratch directory, each one a bundle that got past an earlier draft of the checker, and pins what closes it.

---

## Writing your own verifier

Please do. A second implementation is worth more to you than our first one.

[`docs/event-log-format.md`](docs/event-log-format.md) specifies the format completely: every field, the exact chaining rule, and the verification algorithm in pseudocode. It's short. The whole thing fits on two screens.

If you build one and it disagrees with this tool on any input, that's a bug worth hearing about. [Open an issue](https://github.com/StacknScope/signata-verify/issues) with the log that produced the disagreement. Either our verifier is wrong or the specification is unclear, and both are our problem to fix.

---

## The other claim: offline activation

Signata is paid software, and it activates **offline**. You paste in a license, the app checks a signature against a key compiled into the binary, and that is the whole transaction. No server is asked whether you paid — not at activation, not at launch, not ever.

That is a second claim that shouldn't rest on trusting us, so it gets the same treatment as the first.

```bash
./verify-signata-license.sh ~/Downloads/signata.signatalicense
```

```
VALID: signed by Signata
  product:       signata-lifetime
  licensee:      you@example.com
  issued:        2026-08-08T12:00:00.000Z
  updates until: 2027-08-08T12:00:00.000Z
```

A license bought by a company also shows the organization, the seat count and the date its term ends.

Both public keys Signata will accept are published in [`docs/license-format.md`](docs/license-format.md), along with the exact envelope, the verification algorithm, and five sample licenses — a personal one and a company one that verify, one altered after signing, one signed for a different product, one signed by a key nobody should trust. The private key that signed the samples is published too, so you can mint your own and satisfy yourself the failures fail for the reason claimed.

**This one needs OpenSSL 3** (`brew install openssl@3`). macOS ships LibreSSL, which has no Ed25519 at all. That is the one place this repository breaks its own no-dependencies rule, and [the specification explains why](docs/license-format.md#with-the-script-here) rather than hiding it.

Worth stating plainly, since it cuts against our own interests: there is no device binding, no activation count, and no online check. A license is shareable in exactly the way a paper key is. That is the cost of the offline guarantee, and the benefit is that nobody's software can be switched off by a server, including by us.

---

## Opening sealed evidence

An organization can have its Macs send it photographs and screenshots, sealed on
the Mac to a key only the organization holds. StacknScope stores them and cannot
open them.

The dashboard opens them in the browser. If you would rather not trust a page we
serve with your recovery file, download the sealed image there, disconnect from
the network, and open it with [`open-signata-evidence.html`](open-signata-evidence.html).
It is one file, and the browser blocks it from making any request.

## Files here

| Path | What it is |
|---|---|
| [`CHANGELOG.md`](CHANGELOG.md) | What changed in these tools, and when. The formats version separately. |
| [`verify-signata-log.py`](verify-signata-log.py) | The log verifier. Standard library only. |
| [`docs/event-log-format.md`](docs/event-log-format.md) | The log format specification. Canonical. |
| [`verify-signata-bundle.py`](verify-signata-bundle.py) | The export bundle checker. Standard library only. Calls the two above it. |
| [`docs/export-bundle-format.md`](docs/export-bundle-format.md) | The export bundle format specification. Canonical. |
| [`samples/intact.jsonl`](samples/intact.jsonl) | A clean ten-entry log. |
| [`samples/tampered.jsonl`](samples/tampered.jsonl) | The same log with entry 4 edited. |
| [`samples/truncated.jsonl`](samples/truncated.jsonl) | The same log with entries 4 to 7 deleted. |
| [`samples/open-session.jsonl`](samples/open-session.jsonl) | An intact log that ends while Signata was still running. |
| [`samples/crash-loop.jsonl`](samples/crash-loop.jsonl) | An intact log with three sessions in a row, none of them closed. |
| [`samples/closed-session.jsonl`](samples/closed-session.jsonl) | The same crash loop, ending in a clean shutdown. Reports the history, not the ending. |
| [`samples/one-earlier.jsonl`](samples/one-earlier.jsonl) | A closed final session with exactly one abandoned run behind it — the singular count, on its own. |
| [`samples/remote-commands.jsonl`](samples/remote-commands.jsonl) | An intact log carrying format 2.5 `remoteCommand` entries — a kind this verifier has never heard of, and verifies anyway. |
| [`samples/launch-armed.jsonl`](samples/launch-armed.jsonl) | An intact log of a Mac that arms whenever Signata starts — format 2.7's `launch` cause. |
| [`samples/organization.jsonl`](samples/organization.jsonl) | An intact log of a Mac armed and configured from its organization's dashboard — format 2.8's `organization` cause. |
| [`samples/evidence-uploaded.jsonl`](samples/evidence-uploaded.jsonl) | An intact log of a Mac that sends its organization sealed copies of photographs — format 2.9's `evidenceUploaded`. |
| [`open-signata-evidence.html`](open-signata-evidence.html) | Opens a sealed photograph or screenshot in a browser, offline. |
| [`docs/evidence-format.md`](docs/evidence-format.md) | The sealed evidence and recovery file formats. Canonical. |
| [`samples/evidence.sealed`](samples/evidence.sealed), [`samples/evidence-key.json`](samples/evidence-key.json) | A sealed sample, and the key that opens it. |
| [`samples/head-key-not-introduced.jsonl`](samples/head-key-not-introduced.jsonl) | An intact chain whose `chainHeadSigned` entry names a key nothing ever introduced. |
| [`verify-signata-head.sh`](verify-signata-head.sh) | The chain-head signature verifier. Needs OpenSSL 3. |
| [`samples/head-valid.txt`](samples/head-valid.txt) | A chain head, signed by a key the same excerpt introduces. |
| [`samples/head-moved.txt`](samples/head-moved.txt) | The same signature, relabelled as covering a different `seq`. |
| [`samples/head-wrong-key.txt`](samples/head-wrong-key.txt) | A head naming a `keyID` that excerpt never introduces. |
| [`samples/head-malformed-key-hex.txt`](samples/head-malformed-key-hex.txt) | An introduced key that is not valid hex at all. |
| [`samples/head-malformed-signature-hex.txt`](samples/head-malformed-signature-hex.txt) | A signature that is not valid hex at all. |
| [`samples/head-invalid-der-key.txt`](samples/head-invalid-der-key.txt) | An introduced key that is valid hex but not valid DER. |
| [`samples/head-invalid-der-signature.txt`](samples/head-invalid-der-signature.txt) | A signature that is valid hex but not valid DER. |
| [`samples/bundle-clean/`](samples/bundle-clean/) | A whole-log export bundle with a signed head that verifies, two evidence files and one item the log records as deleted. |
| [`samples/bundle-altered/`](samples/bundle-altered/) | The same bundle with one byte of one evidence file changed. |
| [`samples/bundle-sliced/`](samples/bundle-sliced/) | A contiguous range of the same log, cut so the head signature is orphaned. Verifies, and says why the head was not checked. |
| [`samples/bundle-unchained/`](samples/bundle-unchained/) | The same bundle plus a pre-2.6 photo: a file with no digest anywhere and no chain entry. The ordinary shape of a Mac that has run a 1.4-era build. |
| [`verify-signata-license.sh`](verify-signata-license.sh) | The license verifier. Needs OpenSSL 3. |
| [`docs/license-format.md`](docs/license-format.md) | The license format specification. Canonical. |
| [`samples/license-*.txt`](samples/) | Five licenses: personal, company, tampered, wrong product, wrong key. |
| [`samples/sample-key.*`](samples/) | The throwaway keypair those were signed with, both halves. |
| [`samples/bundle-key.*`](samples/) | The throwaway P-256 keypair the sample bundles' chain head was signed with, both halves. |

Every push runs all four verifiers against all of the samples and checks they produce the exact output printed above, so this README can't quietly drift out of step with the tools.

---

## License

MIT. See [LICENSE](LICENSE).

The verifier and specification are deliberately permissive. Copy them, fork them, ship your own version. The point of publishing them is that the tamper-evidence claim shouldn't rest on trusting us, and that only works if you're free to build the alternative.

Signata itself is a separate, commercial macOS app. This license covers this repository.
