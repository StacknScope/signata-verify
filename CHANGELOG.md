# Changelog

Changes to the verifiers in this repository.

The log and licence **formats** version separately, in
[`docs/event-log-format.md`](docs/event-log-format.md#versioning) and
[`docs/license-format.md`](docs/license-format.md). A change here alters what
a tool *prints*; a change there alters what a log or licence *is*. Nothing in
this file has ever changed the second kind.

Exit codes have changed exactly once, in the 2026-08-22 entry below, which
added `3`: the tool refusing to run at all. The rest are as they have always
been. `0` for an intact chain, a pre-chain-only log, or an empty log
(`No events`); `1` for a broken chain, missing entries, or — as of version
2.1 — a `chainHeadSigned` entry naming a key this log never introduces; `2`
when the log can't be read, and also when the tool is invoked with the wrong
number of arguments (it prints its own usage and exits `2` without ever
opening a file — a different reason for the same code, not an inconsistency);
`3` when it refuses to run, which is never a verdict about a log. Session
state has never affected any of them and does not now.

`verify-signata-bundle.py`, added on 2026-08-22, uses the same four
codes for the same four things — a finding is `1`, an unreadable bundle is `2`,
and a refusal to run is `3` — so a caller that already reads one of these
tools reads all of them the same way.

## 2026-12-18 — format 2.9, and opening sealed evidence

**No existing tool changed.** [`docs/event-log-format.md`](docs/event-log-format.md)
moves to 2.9 and gains the kind `evidenceUploaded` and the `settingChanged`
identifier `organization.evidenceUpload`, for a Mac that sends its organization
sealed copies of photographs and screenshots. `samples/evidence-uploaded.jsonl`
carries them and the unmodified verifier reports the chain intact.

**`open-signata-evidence.html` is new.** It opens one of those copies in a browser,
offline, with the organization's recovery file. The format is in
[`docs/evidence-format.md`](docs/evidence-format.md).

## 2026-12-18 — format 2.8: an organization's dashboard

**No tool changed.** [`docs/event-log-format.md`](docs/event-log-format.md)
moves to 2.8 and gains the `cause` token `organization`, for a Mac armed or
configured from its organization's dashboard, and the `settingChanged`
identifiers `setting.armAtLaunch` and `organization.reporting`.
`samples/organization.jsonl` carries them and the unmodified verifier reports
the chain intact.

## 2026-12-17 — company licenses

`verify-signata-license.sh` accepts `signata-enterprise`, which the license
format now specifies, and prints its organization, contact, seats and term. It
refuses one with any of those missing or malformed. An ended term is reported
and is still `VALID`, exit `0`.

Two things changed for other licenses. The message for an unknown product now
reads `INVALID: correctly signed, but for "…", which is not a Signata license.`
And `issuedAt` and `updatesUntil` must be ISO 8601 dates, which the format always
required and the script never checked. Exit codes are unchanged, and so is the
output for a valid personal license apart from its closing sentence.

`samples/license-company.txt` is new. The steps for checking a license by hand
were also corrected: on macOS they rejected good licenses.

## 2026-12-17 — format 2.7: arming at launch

**No tool changed.** [`docs/event-log-format.md`](docs/event-log-format.md)
moves to 2.7 and gains one `cause` token, `launch`, for a Mac its organization
has set to arm whenever Signata starts. `samples/launch-armed.jsonl` carries it
and the unmodified verifier reports the chain intact.

The sample also shows an `armed` entry written just before its own run's
`sessionStarted`. That order was always possible with scheduled arming and is
now documented.

## 2026-08-22 — export bundles: a new format document and a new tool

**No existing tool changed.** `verify-signata-log.py`, `verify-signata-head.sh`
and `verify-signata-license.sh` are byte-identical to the entries below, and so
is every sample published before this one. That is the claim this whole
addition rests on, so it was checked against the source rather than repeated by
rote: `verify-signata-bundle.py` imports `verify-signata-log.py` and reports
what it returns, and shells out to `verify-signata-head.sh` and reports what it
prints. It carries no cryptography of its own. `test-bundle-samples.sh` pins
that layering directly — it compares the bundle checker's `log` line against
`verify-signata-log.py`'s own first line for the same file, and fails if they
ever differ.

**It does carry a second chain walk, for slices only, and says so.** Stating
it the other way would have been the easier sentence and it would have been
false. A slice cannot go through `verify-signata-log.py` at all — see below —
so the bundle checker walks one itself, using that file's own `sha256_hex` and
`GENESIS_PREV` rather than copies of them. Two of the published walk's rules
are relaxed, both named in the format document; two of its reports are absent,
also named there (pre-chain entries, which a slice cannot legitimately hold,
and session pairing, which a cut can falsify). A whole-log bundle gets the
published verdict entire, every line of it.

**No log format changed either.** Nothing in an export bundle is a new `kind`,
a new `detail` member, or a new rule about `seq` or `prev`.
[`docs/event-log-format.md`](docs/event-log-format.md) stays at 2.6. **A bundle
is a container for a 2.6 log, not a revision of one**, and there is deliberately
no chain entry recording that an export happened — a reader of this changelog
looking for a 2.7 will not find one, and nothing is missing.

### Added — the format: `signata-export/1`

[`docs/export-bundle-format.md`](docs/export-bundle-format.md) specifies the
bundle completely enough to write an independent checker: the four files, the
manifest's members, the six evidence standings, and the order the four checks
run in. That order is the part worth reading if nothing else is: **nothing signs
the manifest and nothing chains it**, so the manifest is an index and is checked
last, against the log, the head and the re-hashed files — all three derived
without believing a word of it.

### Added — the tool: `verify-signata-bundle.py`

Standard library only, like the log verifier, and standalone for the same
reason. Four sample bundles come with it: `samples/bundle-clean/`, which
verifies; `samples/bundle-altered/`, one evidence byte changed, which exits `1`
and names the file; `samples/bundle-sliced/`, a contiguous range, which
verifies and reports what it could not check; and `samples/bundle-unchained/`,
carrying a pre-2.6 photo that has no digest and never will, which verifies and
says there was nothing to compare it against.

**Two checks in it exist because nothing else in this repository performs
them.** The manifest is checked in both directions — every row against the
chain, *and* every item the chain records against the rows, so a bundle that
quietly drops a recorded capture is a finding rather than a clean verdict. And
the signed head's `detail.digest` is recomputed from the entry at
`detail.coversSeq` in the bundle's own log: `verify-signata-head.sh` only ever
holds those two values and never opens the line they name, and
`docs/event-log-format.md` states outright that the log verifier does not check
the correspondence either. A bundle is the first artefact that holds the
signature and the bytes at once.

**A bundle that has been opened in Finder still verifies.** `.DS_Store`,
AppleDouble `._` sidecars and a `__MACOSX/` directory are ignored by name at
every level — the bundle's own folder and `evidence/` alike — and named in a
notice rather than passed over in silence. A recipient who did nothing but look
at a folder before checking it must not be told it had been tampered with.
**Every other entry the format does not name is a finding, at both levels**, so
two independent checkers reading the same bytes reach the same verdict rather
than each drawing its own line; `docs/export-bundle-format.md` states the whole
policy in one section, and the checker reads the top level to enforce it.

### The slice, and the trap in it

A bundle may carry a contiguous `seq` range rather than a whole log, and there
are three ways a legitimate range export can be made to look like tampering.
Two of them are properties of tools in this repository, behaving correctly:

- **`verify-signata-log.py` requires the first chained entry to start from
  genesis**, and exits `1` on any slice that does not begin at `seq` 1. That is
  the right rule for a whole log. A bundle checker that shelled out to it and
  passed the exit code along would report an unaltered bundle as broken, which
  is why `verify-signata-bundle.py` walks a slice itself, with that one rule
  relaxed and the unchecked value named in its output. Everything else about
  the walk — including the hashing, which is the log verifier's own function —
  is unchanged.
- **`verify-signata-head.sh` is `keyID`-scoped**, so a slice that cut away the
  `signingKeyIntroduced` entry gets `INVALID` for a signature nobody touched.
  The manifest states that condition as
  `chainHead.headSignatureIsOrphanedByTheSlice`, and the checker skips the head
  check and says why rather than reporting a failure. Given a log that does
  introduce the key, `--key-source` finds the entry by the `keyID` the manifest
  names and completes the check; the output says which of the two paths it took.

The third is not a tool's behaviour but a claim: `statedSourceFirstSeq` and
`statedSourceLastSeq` say what the full log's ends were at the moment of
slicing, and nothing inside a slice can check them. They are reported as stated.

### One thing this deliberately does not do

**It does not verify that the bundle came from anywhere.** No chain entry
records an export, so a bundle has no provenance visible from the inside, and
two bundles made from the same machine an hour apart are indistinguishable on
the chain's evidence. `docs/export-bundle-format.md` states that under *What a
verified bundle proves, and what it does not*, beside the other two: the
manifest is unsigned, and a range export's omitted entries are unknown to the
verifier.

## 2026-08-22 — the verifier refuses to run rather than exit silently

**One tool changed**: `verify-signata-log.py`. **No format changed.** This is
about how the verifier is invoked and what it does when it cannot vouch for
where it is running; nothing about any log, any entry or any verdict moves.
The format revision published the same day is the entry below it.

**The trap, stated as it was found.** The script carries
`#!/usr/bin/env python3`. On macOS that resolves to Apple's developer-tools
shim, and when no interpreter has been selected the shim **exits `1` with
completely empty output**. So a caller that runs `./verify-signata-log.py
some.jsonl` and reads the exit status sees a non-zero exit and no output —
which is exactly what a genuine "this log does not verify" looks like. In a
tool whose entire job is telling a true verdict from a false one, that is the
worst direction for an ambiguity to point, and it is why this is a change
rather than a note.

**What changed.**

- **The README says to invoke it as `python3 verify-signata-log.py`**, in the
  section about what you need, with the reason. Every example in it already
  did; the instruction was the part that was missing.
- **The script says the same thing beside its own shebang**, so the next
  reader of the file meets the warning where the trap is rather than in
  another document.
- **The script refuses to run, with a new exit code `3` and a message on
  stderr**, when it cannot identify the interpreter running it.

**And what it cannot close, said plainly.** The shim case is not detectable
from inside the file, because in that case nothing in the file has run. The
exit-3 check is narrower than that: it catches a host that cannot name its own
executable, which is not a Python this tool should produce a verdict from. What
the change actually makes true for a caller is the rule rather than the check:
**every exit this script produces prints something first**, on stdout or on
stderr, so a non-zero exit with no output at all is never this script's
verdict. There is no interpreter-version guard, deliberately: the file's own
syntax requires Python 3.6, so an older interpreter fails at parse time,
loudly, before any guard could run.

`./test-samples.sh` is unchanged and passes unchanged — it has always named
`python3` itself, through `PYTHON="${PYTHON:-python3}"`.

### Unaffected

Every verdict, every message, and exit codes `0`, `1` and `2`. No log's result
changes, and no log's exit code changes. `verify-signata-head.sh` and
`verify-signata-license.sh` are untouched.

## 2026-08-22 — format 2.6: surroundings, evidence digests, capture runs

**This format revision changes no tool.** Nothing in it needs a line of
`verify-signata-log.py` or `verify-signata-head.sh`, and neither gets one for
it. The one tool change shipping the same day is recorded in this file's other
2026-08-22 entry: it is about how the verifier is *invoked*, not about
anything in a log, and it would have been made whether or not this revision
existed.

The reason no tool changed, stated against the source rather than by rote:
`verify-signata-log.py` reads exactly two `detail` members — `detail.sessionID`,
to pair `sessionStarted` with `sessionEnded`, and `detail.keyID`, for the
head-key provenance check version 2.1 added — and reaches both only after a
`kind` test. It reads **no other `detail` member on any kind**, so every member
this version adds is invisible to it, and every kind this version adds is an
unrecognised kind it already handles correctly by verifying the line and
ignoring what it means. None of the three additions carries cryptographic
material or a cross-entry invariant, so there is nothing new for a verifier to
check — unlike version 2.1's head-key provenance, which did need code.

**That is demonstrated, not asserted.** Three new samples —
[`samples/bluetooth-and-power.jsonl`](samples/bluetooth-and-power.jsonl),
[`samples/evidence-entries.jsonl`](samples/evidence-entries.jsonl) and
[`samples/interval-capture.jsonl`](samples/interval-capture.jsonl), of
seven, seven and nine entries — carry the new entries of one addition each. Run
through the unmodified verifier each reports `Chain intact` and exits `0`, and
`./test-samples.sh` now pins all three. If any of those checks ever needs a
code change to pass, the additive-over-2.5 claim below is false.

**Three additions in one revision rather than three.** They were specified
together because they are one release's vocabulary, and publishing a spec three
times for one reader is three chances to publish it twice. Nothing about them
interacts except that a capture run's captures write the evidence entries.

### Added — the format: Bluetooth pairing and the power adapter

Two signals a person standing at the Mac produces and a remote attacker does
not, in four kinds that carry no `detail` at all: **`bluetoothPaired`**,
**`bluetoothUnpaired`**, **`powerAdapterAttached`** and
**`powerAdapterDetached`**.

Both halves come with the sentence a reader would otherwise get wrong.
**A pairing is not a connection** — Signata does not record connections or
reconnections at all, so headphones returning to range produce nothing, and the
absence of these entries is evidence only that no bond was created or removed
while Signata was running. **The adapter entries describe the power source, not
the battery** — a battery draining across any number of percentage points
produces no entry; only a change of the providing source does. Pairing state is
read by polling rather than by notification, so a pairing created and removed
between two readings leaves no entry, and pairings that change while Signata is
not running are invisible: the paired set is re-baselined at launch.

### Added — the format: `evidenceCaptured` and `evidenceDeleted`

Evidence Mode's camera photographs and screenshots are fingerprinted as they
are written, and the fingerprint goes into the chain:

- **`evidenceCaptured`**, carrying `detail.evidenceID` (which item),
  `detail.evidenceKind` (`cameraPhoto` or `screenshot`),
  `detail.evidenceDigest` (SHA-256 of the file's bytes as written) and, when an
  event triggered the capture, `detail.eventID`. No image, no thumbnail, no file
  name, no path and nothing about what the capture shows.
- **`evidenceDeleted`**, carrying `detail.evidenceID` and `detail.cause` — one
  of `retention`, `cap` or `user`, the first two of which are new `cause`
  tokens.

**`evidenceDigest` is deliberately not `digest`.** This format already has a
`digest` member and it means the SHA-256 of a *chain entry* a signed head
covers. One hashes a line in this file, the other a photograph that is not in
this file at all, and where being wrong about which bytes were hashed is the
whole of the mistake, a field name should not need `kind` to disambiguate it.

**`eventID` is absent when nothing triggered the capture, and its absence names
no producer.** An eventless capture is ordinarily an interval capture, but a
capture taken by hand from Signata's own developer menu is eventless too, and
nothing recorded anywhere distinguishes the two. The link also runs backwards
by necessity rather than by preference: a triggering event's entry is sealed and
hashed before the capture it triggers is dispatched, and this format never
rewrites a line, so the capture's entry names the event and not the other way
round.

### Added — the format: `intervalCaptureStarted` and `intervalCaptureStopped`

Evidence Mode can photograph on a fixed interval while armed, under its own
opt-in. Each capture run is bracketed rather than each capture recorded — at the
one-minute cadence a per-capture entry would be 1,440 entries a day, and a log
an auditor has to read through is worth less than one they can use.

- **`intervalCaptureStarted`**, carrying `detail.captureRunID` and
  `detail.cadenceSeconds` — the interval in seconds, as a string, so a reader
  can tell a fifteen-minute run from a one-minute one without reconstructing
  settings history.
- **`intervalCaptureStopped`**, carrying `detail.captureRunID` and nothing
  else. It does not say why the run stopped: publishing a token for each reason
  would mean publishing a closed set ahead of an application that does not write
  one, and the reason ordinarily sits beside it as a `disarmed`,
  `settingChanged` or `sessionEnded` entry.
- **Two `settingChanged` identifiers** — `evidence.intervalCapture`, `on`/`off`,
  and `evidence.intervalCaptureCadence`, a number of seconds written as a
  string. The closed set goes from twenty-two to twenty-four.

**`captureRunID` is deliberately not `runID`**, because this format already
uses *run* for a run of the Signata process — that is what `detail.sessionID`
identifies. A capture run and a Signata session are different spans, and a
capture run outlives the session that starts it: the cadence is on disk and the
next armed launch continues the same run rather than starting a new one, so a
start and its stop can sit either side of a session boundary. That is why the
pairing needs an identifier rather than a position.

### Added — the rule: a digest in the log is a claim, not a verification

The load-bearing part of this version, and it is version 2.5's rule pointed at
a third claim. A verifier **must not** treat an `evidenceCaptured` entry as
evidence that the file it names was ever captured, must not let one suppress or
soften any finding, and no entry of either new kind may change an exit code.

The claim and the thing it claims about live in the same file. This log is
append-only and anyone who can write it can append an `evidenceCaptured` entry
naming any digest they like, for a file that never existed; nothing about the
entry re-performs the hashing, and a reader holding only the log cannot
re-perform it either, because the bytes it fingerprints are not in here. What
the digest is worth is narrower and real: given the file **and** the log, a
reader can hash the file and see whether the two still agree, and an attacker
who alters an evidence file without also rewriting this log leaves them
disagreeing.

**Nothing may ever backfill one**, which is the same rule this repository
already states about pre-chain entries: having an application retroactively
hash its own past evidence is precisely the operation this format exists to
detect. Evidence captured before 2.6 has no `evidenceCaptured` entry and never
will. It is unchained evidence, not failed evidence.

### Added — the rule: two more places absence is not evidence

Both new feature sections carry the best-effort rule this format states for
`sessionEnded`, `authorizationChallenged` and `remoteCommand`, because DEF-07 is
open and no chain write is guaranteed. The absence of an `evidenceCaptured`
entry is no evidence that no capture happened; the absence of a capture-run
entry is no evidence that no capture occurred. A run whose start entry was
dropped looks exactly like a run that never began, while its captures' own
entries may have landed perfectly well — captures belonging to no run is a
shape a verifier must not report as a defect.

Stated with it, because a reader will go looking: **skipped captures are not in
this log at all.** They go to a plain `camera-skips.json` beside the evidence,
which **is not tamper-evident** and must never be read as though it were. A
six-hour clamshell run at the one-minute cadence is 360 skips, none of which
are in the chain.

### Unaffected

`seq`, `prev`, how a line is hashed, the chain verification algorithm, the
session-pairing walk, exit codes, and every field and kind that predates this
entry. A verifier written against version 1 verifies a 2.6 log and reaches the
same verdict about its integrity — which is checked against three samples
rather than argued.

This lands **before** the Signata build that writes these entries ships, which
is the order the project's D6 rule requires. Nothing shipping today writes any
of the eight new kinds; a log that does not contain them is not missing
anything.

## 2026-08-14 — format 2.5: remote command entries

**No tool changed.** `verify-signata-log.py`, `verify-signata-head.sh` and
every pre-existing sample are byte-identical to the entry below.

The reason, stated precisely rather than by rote, because the shorthand this
change was planned against was wrong in a way worth recording. It is *not*
true that the verifier never reads `detail`. It reads exactly two members of
it: `detail.sessionID`, to pair `sessionStarted` with `sessionEnded`, and
`detail.keyID`, for the head-key provenance check version 2.1 added. Both are
reached only after a `kind` test. What is true — and is what this version
actually rests on — is that it reads **no other `detail` member on any kind**,
so `detail.command` and `detail.refusalReason` are invisible to it, a new
`outcome` token is invisible to it, and `remoteCommand` is an unrecognised
kind it already handles correctly by verifying the line and ignoring what it
means. The addition carries no cryptographic material and no cross-entry
invariant, so there is nothing new for a verifier to check — unlike version
2.1's head-key provenance, which did need code.

**That is demonstrated, not asserted.** A new sample,
[`samples/remote-commands.jsonl`](samples/remote-commands.jsonl), carries five
entries including an accepted and a refused `remoteCommand`. Run through the
unmodified verifier it reports `Chain intact: 5 entries verified (1-5)` and
exits `0`, the same first line as every other intact sample, and
`./test-samples.sh` now pins it. If that check ever needs a code change to
pass, the format document's additive-over-2.4 claim is false.
**A reader who sees the format document jump from 2.4 to 2.5 does not need to
re-run anything**, and no log's verdict changes.

This lands **before** the Signata build that writes these entries ships, which
is the order the project's D6 rule requires: the public specification and
verifier describe a log-format change before a release carries it, not on the
same day. Nothing shipping today writes a `remoteCommand` entry; a log that
does not contain one is not missing anything.

### Added — the format: `remoteCommand`

Signata can optionally accept `arm` and `disarm` commands from the owner's own
messaging channel, under a second factor that never travels that channel.
Every command that parses as one is recorded, accepted or refused alike:

- **`remoteCommand`**, a new kind, carrying `detail.command` (`arm` or
  `disarm`), `detail.outcome` (`accepted` or `refused`) and, on a refusal,
  `detail.refusalReason` — one of nine tokens: `channelDisabled`, `notPaired`,
  `noCode`, `invalidCode`, `expiredCode`, `replayedCode`, `notEntitled`,
  `authenticationRequired`, `disarmNotEnabled`. Nothing about the credential
  is ever recorded: not the secret, not the code, not the channel's token, not
  the sender.
- **Three `settingChanged` identifiers** — `setting.remoteCommands` and
  `setting.remoteDisarm`, both `on`/`off`, and `remote.pairing`, which carries
  `to: "reconfigured"` with no `from`. The closed set goes from nineteen to
  twenty-two. `remote.pairing` redacts for the credential reason `delivery.*`
  redacts for, applied to the sharpest case there is: what it changed to is
  the second factor itself, and an append-only log users are encouraged to
  export is the last place it could safely go.

**The second factor's limit is published with it, not left to be discovered.**
The code travels in the chat, so someone holding the channel's credential can
read a fresh code and re-send it with a different verb. That is a live race
rather than a forgery, and the replay watermark narrows it without closing it:
whichever command is validated second is refused as `replayedCode`, so the
relay only wins by beating the owner's own message. The compensation is that a
lost race is not silent — a `replayedCode` refusal on a command the owner
knows they sent, next to an `accepted` entry for a verb they did not, is the
fingerprint of it. Recorded here because a claim that possession of the
channel confers *nothing* would be too strong, and this repository has
already spent a version undoing one sentence that overstated.

The refusals are the point, and the order the checks run in is part of the
specification because of it. Authentication is decided before authorization,
so a forged disarm aimed at a Mac where remote disarm was never enabled
records `invalidCode` rather than `disarmNotEnabled` — otherwise every forgery
aimed at a correctly configured Mac would be filed as a configuration note,
and the most valuable line the feature can produce would be overwritten by the
good news that the attack could not have worked anyway.

### Added — the rule: these entries record, they must not authorise

The most important part of this version, and the reason it is a rule in the
specification rather than a note. It is version 2.3's rule pointed at a
different claim. A verifier **must not** treat a `remoteCommand` entry with
`outcome: accepted` as evidence that a command was authorised, must not let
one suppress or soften any finding — including a refusal recorded elsewhere in
the same log — and no `remoteCommand` entry of either outcome may change an
exit code.

The claim and the thing it claims about live in the same file. Authority over
a command is decided inside a process holding a secret that never enters this
log, and the entry is that process's report of a decision already made;
nothing about the entry re-performs the check, and no reader can, because the
code, the secret and the time step are all deliberately absent. So an attacker
who never obtained the channel and never sent a command can still append
`{"command":"disarm","outcome":"accepted"}` to a log they can write. A
verifier that read that as authorisation would be forgeable by one line. Worse
in the other direction: one that let an acceptance resolve or downgrade a
nearby refusal could be made to bury a genuine intrusion signal under a line
the attacker wrote themselves. **A run of refusals followed by an acceptance
is not a resolved incident.**

The test it gives for anyone unsure where the line falls is version 2.3's: a
log with the `accepted` entry and a log without it must produce the same
verdict and the same exit code.

Stated alongside it, because it is the same discipline: `accepted` is not
proof the machine armed. It is proof the command was authorised. The entry is
written before the protection state is touched, so an accepted `arm` on an
already-armed Mac is followed by no `armed` entry at all, and a verifier must
not expect the pair.

### Fixed — `accepted` was described as reserved and never written

[Reserved `outcome` values](docs/event-log-format.md#reserved-outcome-values)
said `accepted` *"is reserved for the result of an attempted action and is
**not written by any version of Signata**."* Version 2.5 writes it, on
`remoteCommand` entries. It is the one token in that section that was reserved
in advance and later claimed by exactly the kind of entry it was reserved for,
which is the reservation working rather than failing.

Corrected in place rather than deleted, exactly as `refused` was when version
2.2 made the same sentence false about that token. A reader who checked the
document before 2.5 and remembers "`accepted` never appears" needs to see that
the rule changed, not merely find the claim gone — and this one is worth more
than the usual courtesy, because a verifier author who took the old sentence
at face value meets the token on the one kind whose entries the rule above
says to be most careful with. `refused` now appears on a second kind as well,
and that sentence is extended rather than rewritten. Nothing in that section
is reserved-and-unwritten any more; it is kept rather than emptied, because
both corrections are the record of a claim this document had to withdraw.

### Unaffected

`seq`, `prev`, how a line is hashed, the chain verification algorithm, the
session-pairing walk, exit codes, and every field and kind that predates this
entry. A verifier written against version 1 verifies a 2.5 log and reaches the
same verdict about its integrity — which is now checked against a sample
rather than argued.

## 2026-08-11 — format 2.4: three `rules.*` setting identifiers

**No tool changed.** `verify-signata-log.py` has never read `detail.setting`.

`settingChanged` gains `rules.allowlist`, `rules.schedule` and
`rules.alertRouting`, taking the closed set from sixteen identifiers to
nineteen. Each carries `to: "reconfigured"` and no `from`, because a rule set
is not a scalar and the identifier set has to stay closed to stay enumerable.

The paragraph describing `to: "reconfigured"` said it was the one entry in the
format that deliberately records less than it knows. That is no longer true,
and it is corrected in place rather than left to contradict the table above
it — an enumeration a reader is invited to treat as complete is worse wrong
than one presented by example.

This lands **before** the Signata build that writes these entries ships, which
is the order the project's D6 rule requires.

## 2026-08-11 — format 2.3: `logWriteFailed`, `incomplete`, and a correction

**No tool changed.** Same as the entry below, and for a reason worth spelling
out rather than repeating by rote: `verify-signata-log.py` has never read
`detail.outcome` at all. It pairs sessions by `detail.sessionID` and keys off
`kind`, so a new `outcome` token is invisible to it, and `logWriteFailed` is
an unrecognised kind it already handles correctly by verifying the line and
ignoring what it means. Neither addition carries cryptographic material or a
cross-entry invariant, so there is nothing new for a verifier to check —
unlike version 2.1's head-key provenance, which did need code.
`verify-signata-log.py`, `verify-signata-head.sh` and every sample are
byte-identical to the entry below, and `./test-samples.sh` passes unchanged.
**A reader who sees the format document jump from 2.2 to 2.3 does not need to
re-run anything**, and no log's verdict changes.

This lands **before** the Signata build that writes these entries ships, which
is the order the project's D6 rule requires: the public specification and
verifier describe a log-format change before a release carries it, not on the
same day. Nothing shipping today writes `logWriteFailed` or `incomplete`; a
log that does not contain them is not missing anything.

### Added — the format: `logWriteFailed` and `incomplete`

Signata's appends to its own log can fail, and when one does, the entry is
gone. Until now the file had no way to say so about itself, because an entry
reporting that the log could not be written cannot be written to the log that
just refused a write. Version 2.3 adds vocabulary for saying it at the **next
launch** instead:

- **`logWriteFailed`**, a new kind, naming the earlier run whose writes
  failed, how many failed, when the first and last of them did, and the kind
  of the last one, in `detail.sessionID`, `detail.failureCount`,
  `detail.firstFailureAt`, `detail.lastFailureAt` and
  `detail.lastFailureKind`. Its `detail.outcome` is `unwritable`.
- **`incomplete`**, a new `sessionStarted` `detail.outcome`, for the case
  where the previous run's `sessionEnded` write was attempted and reported
  failure — so the missing end entry has a known cause and is not, on its
  own, evidence of a force quit. It carries `detail.from` exactly as `unclean`
  does.

Both are needed, and
[Failed writes](docs/event-log-format.md#failed-writes) says why neither is
enough alone. In short: the token can only ever describe the sign-off, so a
dropped `authorizationChallenged` entry — the loss this matters most for —
would leave no trace under a token-only design; and the kind alone would leave
the next `sessionStarted` still claiming `unclean`, which is the wrong claim
this is meant to stop the log from making.

`logWriteFailed` is deliberately not a reuse of `chainWriteFailed`, an
internal Signata notion by a similar name that appears in its diagnostics and
alerts and never in the log. One rule keeps them apart, and it is in the
specification: `chainWriteFailed` is never in the log; `logWriteFailed` is
only ever in the log.

### Added — the rule: these entries explain, they must not excuse

The most important part of this version, and the reason it is a rule in the
specification rather than a note. A verifier **must not** let a
`logWriteFailed` entry or an `incomplete` outcome suppress or soften the
still-open-session finding, and neither may change an exit code.

The claim and the thing it claims about live in the same file. An attacker who
force-quits Signata creates the gap, and can then append a `logWriteFailed`
entry naming the session they interrupted to supply its innocent explanation.
A verifier that accepted an open session because the log said a write had
failed would be forgeable by one line, in exactly the case the finding exists
to catch. So the explanation sits next to the finding for a reader to weigh,
and never retires it. The specification states this in those terms, on the
assumption that a well-meaning implementer would otherwise get it backwards
and build the friendly version.

The test it gives for anyone unsure where the line falls: a log with the
explanation and a log without it must produce the same verdict and the same
exit code.

### Fixed — the session-marker description has been wrong since version 2.1

`docs/event-log-format.md` said Signata *"writes a marker at launch and clears
it at graceful termination, so a marker still present at the next launch means
the previous run ended uncleanly."* It was written for version 2 on
2026-08-08, when that was true, and **stopped being true the next day**:
clearing the marker made a clean verdict unreachable — with no marker, the
next launch concluded there had been no previous run, so every graceful quit
reported as `unknown`, indistinguishable from a first-ever launch. Signata
stopped clearing it to fix that, and this sentence has described the replaced
mechanism through versions 2.1 and 2.2.

What is true: the marker means "a run started", not "a run is still going",
and the verdict comes from looking it up among the `sessionEnded` identifiers
in the log — the same pairing the document already asks a verifier to perform.
[Sessions](docs/event-log-format.md#sessions) now says so, and gives the order
in which Signata decides between `clean`, `unclean`, `unknown` and
`unreadable`.

Corrected in place rather than deleted, in this file's usual way. **No
verifier is affected** — a verifier reads only the log and never sees the
marker, so no verdict any tool has ever printed was wrong because of this. An
*implementer* reading the old sentence was affected: it says to test the
marker's presence, which would confuse a clean quit and a force quit for each
other. That is what makes it worth a correction rather than a silent edit.

### Also narrowed — "nothing inside the file records that anything is missing"

The best-effort paragraph under
[Challenge entries are best effort](docs/event-log-format.md#challenge-entries-are-best-effort)
said that flatly, and it is now too strong: a `logWriteFailed` entry can
record it, at a later launch. Narrowed, not retired. The entry needs a launch
that can write, and needs the failure to have been remembered by a process
that may not have survived to remember it, so the conclusion it supported is
unchanged — the absence of an entry still proves nothing from the file alone.
And when one does land it records that an entry of that kind was lost, never
what it would have said.

### Unaffected

`seq`, `prev`, how a line is hashed, the chain verification algorithm, the
session-pairing walk, exit codes, and every field and kind that predates this
entry. A verifier written against version 1 verifies a 2.3 log and reaches the
same verdict about its integrity.

## 2026-08-10 — format 2.2: `authorizationChallenged`, and three corrections

**No tool changed.** This entry exists anyway, against this file's own scope,
because a reader who sees the format document jump from 2.1 to 2.2 is
entitled to know whether they need to re-run anything. They do not:
`verify-signata-log.py`, `verify-signata-head.sh` and every sample are
byte-identical to the entry below. `authorizationChallenged` adds no
cryptographic material and no cross-entry invariant, so there is nothing new
for a verifier to check — unlike version 2.1's head-key provenance, which did
need code.

This lands **before** the Signata build that writes these entries ships, which
is the order the project's D6 rule requires: the public specification and
verifier describe a log-format change before a release carries it, not on the
same day.

### Added — the format: `authorizationChallenged`

Signata 2.0 adds an optional, off-by-default requirement that the device
owner authenticate before protection stops or before what Signata records
changes. Each challenge is written to the chain. See
[Authorization challenges](docs/event-log-format.md#authorization-challenges)
for the full definition: two `detail` members and nothing else, five
protected-action tokens in `setting`, four outcome tokens in `outcome`, the
`quit`-only `requested`/outcome pair, and the reasons `refused` and
`unavailable` are kept apart.

### Fixed — the `setting` identifier table was incomplete and said it was not

`docs/event-log-format.md` listed twelve `settingChanged` identifiers and
described the set as closed and given in full. The application writes
sixteen. `evidence.screenshotMode`, `setting.autoArmOnSleep` and
`setting.alertOnMaintenanceWake` have been missing since version 2;
`setting.requiresAuthorizationToStop` arrives with the feature above. All
four are now listed, with the two `setting.*` entries that are not cosmetic
called out.

An enumeration a reader is invited to treat as complete is worse wrong than
one presented by example, because it converts an omission into a
contradiction: an implementer who met `setting.autoArmOnSleep` against the
old table had to decide whether their parser or the specification was broken.

### Fixed — `refused` was documented as reserved and never written

It now appears on `authorizationChallenged`. The reserved-values section says
so explicitly, and says that the rule changed, rather than quietly dropping
the token: a reader who checked this document before 2.0 and remembers
"`refused` never appears" needs to see the correction, not find the claim
gone. `accepted` remains reserved and unwritten.

### Fixed — chain-head anchoring read as though Signata already does it

It does not. The signing and publishing mechanism is built and reviewed on
the application's side and **deliberately not connected**: no release creates
a Secure Enclave key, signs a head, or publishes one. Version 2.1 specified
the format ahead of the application on purpose, which is D6 working, but the
prose did not say so anywhere a reader would meet it.

Both `docs/event-log-format.md` and `README.md` now carry the statement at the
head of their chain-head sections, and the version-2.1 entry in the kinds
table is marked as not yet written by any release. Someone who goes looking
for `chainHeadSigned` in their own log and does not find it should not
conclude that anything is wrong — and until it ships, *What this does not
prove* is the whole of the story about the newest entry.

## 2026-08-09 — amendment: `coversSeq`/`publicKey`, head-verifier precision, a bookkeeping guard

Amends the entry below, which is itself still unreleased — no tag has ever
shipped `chainHeadSigned` or `signingKeyIntroduced` in the shape being
changed here, so this is one version-2.1 entry corrected in place, not a
version break. The rule this follows: the specification and verifier
describe a format change before any build ships it, so a shape that no
release ever carried can still be corrected in place rather than versioned
as a break. Had a release already carried the old shape, this would be a
new version instead; see
[Versioning](docs/event-log-format.md#versioning) for how the format
document itself records that distinction.

### Changed — the format: dedicated fields instead of a reused `from`/`to`

`chainHeadSigned` and `signingKeyIntroduced` previously reused the same
`detail.from`/`detail.to` fields that `settingChanged` and friends use for
genuine previous/new values — documented, but with an explicit exception
carved out on every reader who reached those two kinds. Two independent
reviewers flagged the same thing: the security-critical part of this format
is the wrong place to make a reader disambiguate a reused field name from
context, in a document whose reader cannot ask a follow-up question.

- `chainHeadSigned` now carries `detail.coversSeq` where it carried
  `detail.from`. Named `coversSeq` rather than `seq` on purpose: this entry
  already has its own `seq`, and the signature covers a different one —
  calling the detail field `seq` would have reintroduced exactly the
  ambiguity this change removes.
- `signingKeyIntroduced` now carries `detail.publicKey` where it carried
  `detail.to`.
- `verify-signata-head.sh` reads the new field names. `verify-signata-log.py`
  needed no change here — it never inspected either field, only `keyID`.
- `samples/head-valid.txt`, `samples/head-moved.txt`,
  `samples/head-wrong-key.txt` and `samples/head-key-not-introduced.jsonl`
  are updated to the new field names. No other sample carries either kind.

**No other use of `from`/`to` changed.** `settingChanged`,
`entitlementChanged` and every other kind that genuinely records a
previous/new value pair are untouched — this was narrowly the two chain-head
kinds that had no such pair to record in the first place.

### Fixed — `verify-signata-head.sh` blamed the wrong thing on malformed DER

Reported in the same review. A key or signature that is valid hex but does
not decode to a valid DER structure was reaching the OpenSSL verify call
uncaught, failing there, and being reported as `the signature does not
verify against the key in force...` — true of the exit code, wrong about the
cause. The tool now checks each independently, before verification is
attempted, and names the actual problem:

```
INVALID: the signingKeyIntroduced entry at entry 1 names a key that is valid hex but not valid DER (no public key could be parsed from it).
INVALID: the signature at entry 51 is valid hex but not valid DER (it could not be parsed as an ECDSA signature).
```

Exit code is unchanged in every case: `1`, same as before. This is precision
of message, not a verdict change.

Also newly covered by `test-head-samples.sh`, previously checked by hand
only: malformed-hex key, malformed-hex signature, and valid-hex/invalid-DER
for each of the key and the signature — both sides of that last pair share
the same underlying defect, so both are pinned rather than leaving one
sibling untested. `samples/head-malformed-key-hex.txt`,
`samples/head-malformed-signature-hex.txt`,
`samples/head-invalid-der-key.txt` and
`samples/head-invalid-der-signature.txt` exercise the four.

### Fixed — a theoretical gap in `verify-signata-log.py`'s key-provenance walk

`broken_head_key_reference()` walked every parsed record, not only chained
ones. Harmless today — Signata cannot produce a pre-chain `chainHeadSigned`
or `signingKeyIntroduced` entry — but a hand-built or future log could carry
one before the chain starts, and nothing stopped it from being read as
though "earlier in the file" meant "earlier in the chain." A one-line guard
now considers a record only once it has both `seq` and `prev`.

### Added — a worked example for `detail.digest`

The `prev`/hash-chain section has always shown its arithmetic by hand
(`head -1 samples/intact.jsonl | tr -d '\n' | shasum -a 256`).
`detail.digest`, which is computed exactly the same way over the entry a
signed head covers, did not. It now does, in
[the `chainHeadSigned` section](docs/event-log-format.md#chainheadsigned).

### Unaffected

`seq`, `prev`, how a line is hashed, the chain verification algorithm, and
every field and kind that predates this entry. All 8 pre-existing sample
logs verify identically before and after this amendment — same exit codes,
same wording, checked by running both the pre-amendment and post-amendment
`verify-signata-log.py` against every one of them and `diff`-ing stdout and
exit codes.

## 2026-08-09 — chain-head anchoring; no tagged release yet

The log format itself gained two kinds and three detail fields; that change
is versioned in
[`docs/event-log-format.md#versioning`](docs/event-log-format.md#versioning)
as version 2.1, not here. What follows is what changed about the tools.

### Added

- **`verify-signata-head.sh`.** A signed chain head binds a digest to the
  position it covers, so a genuine signature can't be relabelled onto a
  different entry, and it's checked against the key a `signingKeyIntroduced`
  entry actually recorded — a match introduced later in the log does not
  count. Needs OpenSSL 3, same dependency and same reason as
  `verify-signata-license.sh`: the standard library has no ECDSA P-256, and
  a wrong answer here is worse than an inconvenient one.
- `samples/head-valid.txt`, `samples/head-moved.txt`,
  `samples/head-wrong-key.txt`, `test-head-samples.sh`, and a `verify-heads`
  CI job mirroring `verify-licenses`.
- **A new check in `verify-signata-log.py`, with no cryptography at all:** a
  `chainHeadSigned` entry's `keyID` must have been introduced earlier in the
  same log by a `signingKeyIntroduced` entry. This is bookkeeping over the
  log's own structure, not a signature check — it cannot tell you a
  signature is genuine — but the newest entry in a log has no hash link
  protecting it either way, so this is one of the few things that still
  notices an edit to *which key* it claims. A log that fails this now exits
  `1`, same as a broken hash link, with a message that says plainly the
  chain itself is fine and names what isn't:
  `samples/head-key-not-introduced.jsonl` exercises it, and
  `verify-signata-log.py` does not need OpenSSL to run this check —
  verifying the signature itself still does, in the separate tool above.

### Unaffected, and worth stating rather than assuming

A log with none of these entries — every sample that predates this change,
and every 1.x or 2.0 log — verifies identically to before: same exit codes,
same wording, same caveat about the newest entry. `verify-signata-log.py`
run against `samples/intact.jsonl` from before this change and after it
produces byte-identical output.

## 2026-08-09 (`35d7e3c`–`141bfb5`) — no tagged release yet; `v1.0.0` predates both fixes below

### Fixed — the session notes described the wrong thing, twice

Both fixes are to `verify-signata-log.py`, and both change output you may
have seen before. Neither changes an exit code, and no log needs re-checking:
every verdict about chain integrity was correct throughout.

**A log ending in a cleanly closed session was reported as ending mid-run.**
The verifier accumulated every session ever left open across the whole log
and printed "the log ended while Signata was still running" if any remained.
One force quit anywhere in a log's history made that note fire permanently,
and it named every historical session — 91 identifiers on a real log whose
newest entry was a graceful shutdown. The note now fires only when the log's
*final* session is open, and names none of them.

**Then the count of earlier force quits went missing whenever the log ended
closed.** The first fix suppressed the historical count along with the false
headline, so a log ending in a graceful quit with ninety force quits behind
it reported none of them. The headline and the count are now independent: the
headline is about how the file ends, the count is about its history, and a
tidy ending does not make the history untrue.

**The count line's wording changed too, in the same commits, and that is
easy to miss if you only read the paragraphs above.** Before:

```
Note: 1 earlier run also ended without recording an end.
Note: N earlier runs also ended without recording an end.
```

After:

```
Note: 1 earlier run ended without recording its own end -- a force quit, a crash, or a power cut.
Note: N earlier runs ended without recording their own end -- a force quit, a crash, or a power cut each time.
```

Two ways this breaks silently, and both are worth checking for before you
upgrade a pinned copy of this tool: a pipeline that greps the old sentence
verbatim stops matching and will not tell you it stopped; a pipeline that
counts output lines to detect a log with abandoned runs behind it will now
see one more line than before on a log that ends closed, because that is
exactly the line the second fix above stopped suppressing.

### Added

- `samples/crash-loop.jsonl` — three sessions in a row, none closed.
- `samples/closed-session.jsonl` — the same crash loop followed by a clean
  shutdown. The shape that separates the two notes, and the one no sample
  covered while the defects above were live.
- `samples/one-earlier.jsonl` — a closed final session with exactly one
  abandoned run behind it. The singular wording above (`1 earlier run...`)
  had no sample exercising it until this one.

## 2026-08-08 — `e7deff3`

Initial publication of `verify-signata-license.sh`, with the licence format
specification and the sample licences it is checked against.

## 2026-08-07 — `b935530` (tagged `v1.0.0` at `cf32bbf`)

Initial publication of `verify-signata-log.py`, with the log format
specification and the sample logs it is checked against.
