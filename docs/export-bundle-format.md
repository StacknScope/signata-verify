# Signata Export Bundle Format

**Version `signata-export/1`. Status: stable as of 2026-08-22.**

A Signata export bundle is a folder. It holds one machine's tamper-evident
event log, the evidence files that log records, and a manifest naming what is
there. This document specifies it completely enough to write an independent
checker, and [`verify-signata-bundle.py`](../verify-signata-bundle.py) beside
it is one.

It builds on [the event log format](event-log-format.md), version 2.7, and
does not change it. A bundle embeds a 2.6 or 2.7 log verbatim; nothing here alters
what a log *is*, and no `kind` was added for the export. A verifier written
against the log format alone verifies a bundle's log correctly, on its own,
today — with the one exception this document is careful about, which is a
bundle carrying a slice rather than a whole log. See [Slices](#slices).

> A tamper-evidence claim that can only be checked by the program making the
> claim is not a claim anyone should accept. That is why this document and the
> standalone checker exist, and it is why the checker's first act is to walk
> the chain rather than to read the manifest.

## What a bundle is, and what it is not

A bundle is **a snapshot of one Mac's log and evidence directory at the moment
it was exported**. It is not a complete record of everything that happened on
that machine, and no part of it should be read as one. Three specific reasons,
each of which the bundle states about itself:

- **A line can fail to reach the log and Signata does not retry it.** Signata's
  own published limitations say so, and this format inherits the consequence
  without softening it: *the absence of an entry is not evidence that nothing
  happened*. A clean verdict from the tool below means every line that is here
  is unaltered relative to the line before it. It does not mean every line that
  should exist does.
- **Evidence is present, or recorded deleted, or unchained.** Those are counted
  separately in the manifest and are never added together. The number of items
  for which a capture entry survives is not the number of captures.
- **A valid chain does not authenticate origin.** As
  [the repository's own statement](../README.md#what-this-does-not-prove) has
  it, verification confirms internal consistency; it does not establish which
  Mac produced the file or who was sitting at it.

## Layout

```
signata-export-2026-08-22T14-22-01Z/
  manifest.json          what this is, when, and what it contains
  security-events.jsonl  the log, verbatim bytes
  evidence/              the files, named by the identifier the log keys on
  README.txt             plain text: what this is, and the one command to run
```

The folder's own name is `signata-export-` followed by the export instant, ISO
8601 with the `:` characters replaced by `-` so the name is legal on every
filesystem. **A checker derives nothing from it.** A bundle that has been
renamed, or unpacked into a directory of another name, is not thereby
different; every fact a checker uses is inside the folder. The samples in this
repository are named `bundle-clean`, `bundle-altered`, `bundle-sliced` and
`bundle-unchained` for exactly that reason.

**Those four entries are the whole of what this format names**, and what a
checker does about anything else it finds beside them — the three names it
ignores wherever they sit, and the finding everything else is — is
[What a checker ignores, and what it refuses](#what-a-checker-ignores-and-what-it-refuses)
below.

**`evidence/` may be absent, or present and empty, exactly when no row carries
a file.** A bundle whose every recorded item was deleted before the export has
nothing to put there, and a bundle that carries no evidence at all is a normal
bundle, not a damaged one. **A checker treats an absent directory as an empty
one**: the same verdict, the same counts, and no notice for the difference,
because the difference is a fact about a filesystem rather than about a bundle.
The reference exporter writes an empty `evidence/`; an archiver that drops empty
directories hands the recipient the other shape, and a checker that told those
two apart would be reporting a zip tool's habit as a fact about a bundle.
What is not legal is the other half — a row naming a file with no folder to
hold it is a row naming a file that is not in the bundle, and that is a finding
like any other.

**A bundle is a folder of regular files, and a checker must not follow a link
out of it.** That sentence is what makes the one above it true. A symbolic link
sitting at exactly the path the layout rule predicts, pointing at content
outside the folder, hashes clean and agrees with the chain and the manifest —
about a file that is not in the bundle. It also breaks the only property a
snapshot has: the same folder, with no byte in it changed, gives a different
verdict once the target outside it changes, and nothing in the folder would
tell a recipient why a re-verification years later disagreed with the first
one. **Any entry under `evidence/` that is not a regular file is a finding**,
named as what it is, and so is any path that resolves outside the bundle.

**That is a rule about the folder, not about one subfolder of it.** The three
named files at the top level are held to it too, and `evidence/` must be a
directory rather than a link to one: a symbolic link at `manifest.json` is the
same door over the file that indexes everything else, and a link at `evidence/`
moves every hashed file out of the bundle at once.

**One name, one file.** A hard link passes every test that catches a symbolic
one: POSIX has no separate file type for it, and `realpath` resolves it to
itself because, unlike a symbolic link, it names no target. What distinguishes
it is that the inode carries more than one name, and the consequence for a
bundle is the one just described, only narrower — the other name must be on the
same volume, and the edit must be made in place rather than by replacing the
file, and then this folder's verdict changes with nothing in this folder
changed. **An entry with a link count above one is a finding**, under
`evidence/` and at the top level alike.
Signata's own exporter cannot produce one: it copies each evidence file from
its source to the archive path and every write is atomic, so each file in a
bundle it wrote is a fresh inode with exactly one name.

**There is no separate chain-head file.** The signed head lives in
`security-events.jsonl`, as a `chainHeadSigned` entry, which is where
[`verify-signata-head.sh`](../verify-signata-head.sh) already looks for it. A
second copy beside the log would be data no tool reads, with no rule for which
wins if the two disagreed.

**`security-events.jsonl` is byte-for-byte.** Never re-encoded, never filtered.
Its bytes hash to `manifest.json`'s `log.sha256` and to nothing else. A bundle
whose log was rebuilt by re-encoding parsed entries — even to the same fields,
even with the same key order — is a bundle whose chain may not verify, because
[the chain hashes stored bytes and not meaning](../README.md#hashing-bytes-not-meaning).

**Every line of it is an entry.** A blank or whitespace-only line anywhere in a
bundle's log is a finding, and the file's own final newline is not a line.

This is the one place where a bundle's log is held to a stricter rule than the
same bytes would be on their own, and it is worth saying why rather than
leaving a reader to notice the difference.
[`verify-signata-log.py`](../verify-signata-log.py) filters blank lines out
before it walks, and for a log sitting on a recipient's disk that is right: a
stray newline is not evidence of anything, and refusing to give a verdict over
one would help nobody. A bundle is a different object. It was written in one
go, by a writer whose own slicer refuses a source containing a line it cannot
read, and every byte of it is covered by `log.sha256`. A blank line in one is
therefore not a stray newline; it is a line the chain walk will not see, inside
a file that says every line in it is chained. **A checker applies this to a
whole-log bundle as well as a sliced one**, even though the whole-log walk is
the published verifier's own and would forgive it.

### Where an evidence file sits, and why the rule is normative

**Evidence files are named `evidence/<evidenceID>.<ext>`**, where `<evidenceID>`
is the UUID string the log's `detail.evidenceID` carries for that item, written
as Foundation emits it — uppercase, hyphenated — and compared byte for byte.
`<ext>` is the extension the file carried on the machine it came from. **An
item whose file has no usable extension is filed as `evidence/<evidenceID>`,
with no extension and no trailing dot.** That case is rare and it is not an
error: it must not be confused with a file that could not be read, which is a
different thing with its own standing below.

The file's name on the machine it came from is deliberately not carried: those
names are timestamps at whole-second resolution, and two captures in one second
share one.

**This is a rule a checker enforces, not a convention it assumes.** A manifest
row's `file`, where present, must be exactly `evidence/` followed by that row's
own `evidenceID`, optionally followed by `.` and an extension. Nothing else is
a legal value: not a path with `..` in it, not an absolute path, not a
subdirectory, and **not another item's file**. Two rows that name each other's
files leave every digest matching the chain while a reader browsing `evidence/`
attributes each photograph to the wrong recorded capture; a row naming
`../something` is hashed from outside the bundle altogether. Both are findings.

**The spelling is exact.** A row's `file` is compared byte for byte to the name
the directory actually holds, not merely resolved through it. Most Macs run a
case-insensitive filesystem, on which a row naming `.png` opens an entry
spelled `.PNG` and this section's "must be exactly" quietly stops being true; a
bundle that verifies on one filesystem and fails on another is not a bundle
anyone can rely on, so the difference is a finding wherever it is noticed.

Every file in `evidence/` must belong to some row, matched on the identifier
its name begins with. A file nobody accounts for is a finding, and so is a file
sitting under an identifier whose row says there is no file — with the one
exception the next section names, which is the same exception the top level
gets.

## What a checker ignores, and what it refuses

A bundle is a folder, and a folder somebody has opened is a folder an operating
system has written to. Finder leaves a `.DS_Store` in every directory it
displays. Copying to a filesystem with no resource forks and no extended
attributes — a mail attachment, a memory stick, somebody else's zip — leaves an
AppleDouble `._name` beside each file that had them, and an unpacker gathers
those into a `__MACOSX/` directory. None of it is the recipient's doing, and
none of it is prevented by asking a recipient not to look at a bundle before
checking it.

**Three names are ignored, and the same three at every level** — beside
`manifest.json` and inside `evidence/` alike:

| Ignored | What writes it |
| --- | --- |
| `.DS_Store` | Finder, in any folder it has displayed |
| any name beginning `._` | an AppleDouble sidecar, carrying a resource fork or extended attributes across a filesystem that has neither |
| `__MACOSX/`, and everything inside it | an unpacker, collecting those sidecars |

They are matched **by name and by nothing else** — not by type, not by content
— because nothing about them is read. An ignored entry contributes to no
digest, no count and no verdict, so what it holds cannot change one: the rules
above about links and link counts exist to stop a door out of the folder from
being *hashed*, and nothing hashes these.

**A checker names the entries it ignored.** Ignoring is not the same as failing
to notice, and a recipient reading a clean verdict is entitled to know the
folder held something the verdict does not cover.

**For an ignored directory it says how much is inside, and whether anything in
there is named like real evidence** — `__MACOSX/ holds 3 entries, 1 of them
named like evidence/<evidenceID>.png`. Listing a name is not reading a file:
nothing inside an ignored directory is opened, hashed, counted or compared, and
that is the residual this section publishes rather than closes. **An ignored
name is a place bytes can sit that no digest in this bundle covers.** A folder
called `__MACOSX/` holding a file named for an item the manifest rows is
ignored exactly like an empty one, and the difference between those two would
be invisible to a recipient if the notice did not say it — so it says it. The
mitigation available is transparency and nothing else, which is the same
footing [`unreadableAtExport`](#what-a-verified-bundle-proves-and-what-it-does-not)
is published on.

**Every other entry this document does not name is a finding, at both levels.**
At the top level that is anything beside the four in *Layout*; inside
`evidence/` it is the rule stated just above, that every file belongs to some
row. One rule at both levels, on purpose. A checker that refused
`evidence/notes.txt` and passed a top-level `notes.txt` would be reporting the
difference between two directories rather than anything about the bundle — and
a single Finder session, opening the folder and then opening `evidence/`,
writes debris into both. **A checker reads the top level**; a checker that only
ever opens the four paths it expects has not checked what a person is looking
at.

This rule reads the folder and nothing else, so a checker may apply it whenever
it likes: the normative order below governs the four checks, and this is not
one of them.

**The three ignored names are the whole list for `signata-export/1`.** A fourth
name changes what two independent checkers must agree about on identical bytes,
which is the one thing this section exists to fix, so it is a change of
identifier and not an addition a revision may make quietly.

## `manifest.json`

One JSON object, keys sorted, optional members **omitted rather than null** —
the same discipline the event log uses for an absent `eventID`. Pretty-printed
with two-space indentation and a space on each side of the `:` separating a key
from its value, which is what Foundation's encoder emits; a checker parses JSON
and must not depend on any of that, but the samples here carry those exact
bytes so a second implementation can be pinned against them.

The file ends without a trailing newline.

| Member | Meaning |
| --- | --- |
| `bundleFormat` | `"signata-export/1"`. A checker that does not recognise the value must refuse rather than guess. |
| `generator` | What wrote the bundle, e.g. `"Signata 2.0.0"`. Informational. |
| `exportedAt` | When, ISO 8601 with a `Z` offset. **A claim; nothing in the bundle checks it.** |
| `log` | An object: `file`, `sha256`, `byteCount`, `firstSeq`, `lastSeq`, `entryCount`, and `range` when the bundle is a slice. |
| `chainHead` | An object, **omitted entirely when the log has no signed head**: `coversSeq`, `digest`, `keyID`, `entriesAfterSignedHead`, `keyIntroductionIsInThisBundle`, `headSignatureIsOrphanedByTheSlice`. |
| `evidence` | An array of rows, sorted by `evidenceID`. |
| `counts` | Five integers: `filesIncluded`, `recordedDeleted`, `withoutCaptureEntry`, `unreadableAtExport`, `unchained`. |
| `statement` | The plain-text sentence describing what this bundle is. Duplicated in `README.txt` on purpose: a manifest read by a machine and a note read by a person should not be able to disagree. |

### `log`

`firstSeq` and `lastSeq` are the ends of what is in *this file*. `entryCount`
is how many lines are in it, and `byteCount` how many bytes. `sha256` is over
those bytes, whole, including the final newline.

**`range` is present when, and only when, the bundle is a slice** — that is,
when what was exported is narrower than the log it was cut from. A whole-log
export omits it, even though the writer knows the source's ends: for a whole
log they are `firstSeq` and `lastSeq`, and a member that only ever restated two
other members would invite a checker to treat every bundle as a slice. When
`range` is present it carries `firstSeq`, `lastSeq`, `statedSourceFirstSeq` and
`statedSourceLastSeq`. See [Slices](#slices).

### `chainHead`

| Member | Meaning |
| --- | --- |
| `coversSeq` | The `seq` the signature covers, **as a number**. The log carries the same value as a decimal string in `detail.coversSeq`; a checker comparing the two converts, and this document states the difference rather than leaving it to be discovered. A `detail.coversSeq` that is not a decimal number is a finding, not a zero. |
| `digest` | The signed entry's stored-line SHA-256, lowercase hex — `detail.digest`, unchanged. |
| `keyID` | The 16-character lowercase hex key identifier — `detail.keyID`, unchanged. **It names the key; it is not the key**, and a signature cannot be checked from it alone. |
| `entriesAfterSignedHead` | `log.lastSeq - chainHead.coversSeq`. The entries in this bundle that the signature does not cover, which are protected by the hash chain and by nothing else. This number is the stated cost of signing the head once rather than on every write. |
| `keyIntroductionIsInThisBundle` | Whether this bundle's own log carries a `signingKeyIntroduced` entry. **Derived by scanning the log's content**, never by inverting the member below. |
| `headSignatureIsOrphanedByTheSlice` | Whether a `chainHeadSigned` entry survived a cut that removed the `signingKeyIntroduced` entry it names. A fact about *the cut*. |

**The two flags are independent and neither is the other's negation.** A
whole-log export is never orphaned — nothing was cut, so nothing can be
orphaned *by the cut* — and that says nothing at all about whether a key
introduction was ever looked for or found. A whole-log export of a log that
has a signed head and no introduction reports `keyIntroductionIsInThisBundle`
`false` and `headSignatureIsOrphanedByTheSlice` `false`, and both are true
statements about different things. A checker reads the first to decide whether
it can run the head check at all, and the second to decide whether to say
*why* it is skipping.

**Both are derived from the bundle's content and compared to what the manifest
states, in both directions.** A flag set falsely and a flag cleared falsely are
the same error, and only one of them is caught by a checker that trusts the
manifest when it is modest. `headSignatureIsOrphanedByTheSlice` is true exactly
when the bundle is a slice, carries a `chainHeadSigned` entry, and carries no
`signingKeyIntroduced` entry; anything else in the manifest is a finding.

**One caveat, stated because a reader of this document alone cannot see it.**
`keyIntroductionIsInThisBundle` is a match on `kind` and not on `keyID`: it
reports that *some* `signingKeyIntroduced` entry is in the bundle, not
necessarily one naming the key the head's signature does.
[`verify-signata-head.sh`](../verify-signata-head.sh) is `keyID`-scoped and
always has been. The two agree while a machine introduces exactly one signing
key per install, which is what Signata does today, and they part company the
day key rotation exists. A checker built from this document alone cannot
detect that day arriving. **A revision of this format that admits key rotation
must revisit this member**, and until then a checker that finds
`keyIntroductionIsInThisBundle` `true` and the head check failing on a missing
key should report the head check's own message, which is `keyID`-scoped and
therefore right.

### `evidence` rows

| Member | Meaning |
| --- | --- |
| `evidenceID` | UUID string. The same value the log's `detail.evidenceID` carries. **At most one row per identifier**: two rows for one item inflate every count they touch and leave a reader no rule for which to believe. |
| `evidenceKind` | `cameraPhoto` or `screenshot`. |
| `file` | Archive-relative path, bound by [the layout rule](#where-an-evidence-file-sits-and-why-the-rule-is-normative). **Omitted when no file is present**, and optional on `unchained` — see below. |
| `sha256` | SHA-256 of the file's bytes as they are in this bundle, lowercase hex. Present with `file`. The same quantity the log calls `detail.evidenceDigest`; the two are compared. |
| `byteCount` | Integer. Present with `file`. |
| `capturedAtSeq` | The `seq` of the `evidenceCaptured` entry this row's digest came from. On `fileWithChainEntry` only. A checker compares it to the entry it finds. |
| `eventID` | The event the capture was produced for, as the chain entry's `detail.eventID` carries it. **Present only when that entry has one, and the key is omitted otherwise.** An eventless capture — a developer-menu capture, an interval capture — names no producer, and nothing recorded anywhere distinguishes the two, so a writer never substitutes one and a checker treats an `eventID` on a row whose chain entry has none as a finding. |
| `standing` | One of `fileWithChainEntry`, `fileWithoutChainEntry`, `recordedDeleted`, `unreadableAtExport`, `absentUnexplained`, `unchained`. |
| `cause` | On `recordedDeleted` only — `retention`, `cap` or `user`, as the log's `detail.cause` carries. |

The six standings, and what each obliges a checker to do:

| `standing` | What it says | What a checker does |
| --- | --- | --- |
| `fileWithChainEntry` | A file is here and the chain carries its capture entry. | Re-hash the file; compare to **the chain's** `detail.evidenceDigest`. A disagreement is a finding, and so is a row with this standing for which the chain carries no capture entry, or a capture entry with no digest. |
| `fileWithoutChainEntry` | A file is here and the chain carries no capture entry for it. | Re-hash the file and report it. There is nothing in the chain to compare it against, and saying so is the whole of the honest answer. **A row claiming this while the chain *does* carry a digest for the item is a finding** — a comparison was available and the manifest said there was none. |
| `recordedDeleted` | No file, and the chain records a deletion. | Confirm the log carries an `evidenceDeleted` entry for the item and that `cause` matches. **A file present for this item is a finding**: the log says it was deleted and here it is, and a reader is owed an explanation neither the manifest nor the chain gives. |
| `unreadableAtExport` | No file: a read was attempted at export and it failed. | Report it as stated. **Never a finding about the file.** A row claiming it while the chain records a deletion *is* a finding against the manifest — see below. |
| `absentUnexplained` | No file, and the chain says nothing about why. | Report it as a notice, and treat a chain that *does* record a deletion for the item as a finding against the manifest. |
| `unchained` | Captured before digests existed. The item has no digest and never will. | Re-hash the file if one is here and report it with nothing to compare it against. **A row claiming this while the chain carries an `evidenceDigest` for the item is a finding**: the bundle's own log disproves the row. |

#### `unchained` is an ordinary photo, and it usually has a file

An item captured before format 2.6 has no digest recorded anywhere and never
will — *nothing may ever backfill one*. What it very often does have is its
file, sitting on the disk like any other, and the exporter copies it like any
other. **A bundle that carries an `unchained` item's file is the ordinary case,
not an anomaly**, and a checker that treated the file's presence as an error
would report the most unremarkable bundle in the world as a finding.

Both spellings are legal and a checker accepts both:

- **The row omits `file`, and the file is in `evidence/` under the item's
  identifier.** This is what the reference exporter writes today: it decides
  which members a row carries from the standing, and `unchained` is not one of
  the two standings that consult a chain entry. A checker locates the file by
  the layout rule.
- **The row names `file`, `sha256` and `byteCount`.** Equally correct, and what
  a writer that reported every file it copied would produce.

Either way the file is re-hashed and reported. There is no chain digest to
compare it to, which is exactly what "captured before digests existed" means.

#### `unreadableAtExport`

A file the index names that could not be read when this bundle was made — a
permissions problem, a mid-file I/O error, anything short of "the bytes hashed
clean." **It is not a finding.**

It is *not* "the file is missing" — that is `recordedDeleted`, or rarely
`absentUnexplained`, depending on what the chain says — and it is *not*
evidence of tampering. It is a statement about what this export run could open,
rendered for a reader as **"could not be read when the bundle was made."**

Nothing in a bundle can confirm or contradict it, and that is by design; a
checker says so rather than passing over it in silence. There is one thing it
*can* check: the reference exporter consults a recorded deletion **before** it
asks whether a read failed, so a row claiming `unreadableAtExport` for an item
the log records deleting cannot have come from that exporter. That is a finding
against the manifest, not about the file. The same consult-by-id rule governs
tokens an exporter cannot read: a recorded deletion whose `cause` token
postdates the exporter still excludes the item from `absentUnexplained`,
because the deletion is keyed by the item id, not by the exporter's ability to
name its cause. An exporter meeting an unreadable token writes fewer named
rows, never wrong ones. The consequence of the rest being
uncheckable is stated under
[what a verified bundle does not prove](#what-a-verified-bundle-proves-and-what-it-does-not).

`absentUnexplained` is checked only after this standing. It is not reachable
through the reference exporter's own contract today — every item that exporter
processes is either hashed or named here — so a checker should expect to see it
rarely if at all against a bundle Signata produced, and should not read its
rarity as a defect in either the export or the checker.

#### Why `sha256` here and `evidenceDigest` there

The log has a `detail.digest` member meaning something else entirely — the hash
of a *chain entry* a signed head covers — so it needed a qualified name. A
manifest has no such collision and no chain entries at all, and `sha256` names
exactly the command a recipient runs. The rows state that the two members hold
the same quantity.

### `counts`

Five integers, each defined here so an independent checker and this
repository's own samples cannot disagree about what they mean:

| Member | What it counts |
| --- | --- |
| `filesIncluded` | **Evidence files in the bundle.** One per row whose file is present — `fileWithChainEntry`, `fileWithoutChainEntry`, and `unchained` when it has one. It answers "how many files am I holding", which is the question its name asks. |
| `recordedDeleted` | Rows whose standing is `recordedDeleted`. |
| `withoutCaptureEntry` | Rows whose standing is `fileWithoutChainEntry`. |
| `unreadableAtExport` | Rows whose standing is `unreadableAtExport`. |
| `unchained` | Rows whose standing is `unchained`, with a file or without. |

**They are never summed.** The number of items for which a capture entry
survives is not the number of captures, and
`filesIncluded + recordedDeleted + withoutCaptureEntry + unreadableAtExport +
unchained` appears nowhere in the manifest, in `README.txt`, or in the
checker's output. The last four count standings and are disjoint from each
other; `filesIncluded` counts files and deliberately overlaps two of them,
which is why no total over the five would mean anything.

`absentUnexplained` has no count of its own. The five that are counted are the
five that are not findings about the evidence, and a checker that reached a
sixth would be reporting rather than tallying.

## The manifest is an index, not an authority

**Nothing signs the manifest and nothing chains it.** No chain entry records
that an export happened; a bundle leaves no trace in the log it contains. Its
authority comes from the log beside it, which is hash-chained and — where a
signature is present — anchored to a key the log introduces.

A checker therefore works in this order, and **the order is normative**:

1. **The log**, with [`verify-signata-log.py`](../verify-signata-log.py), on
   its own bytes.
2. **The head**, if a `chainHeadSigned` entry is present. Two separate checks,
   and a bundle needs both:
   - the signature, with [`verify-signata-head.sh`](../verify-signata-head.sh),
     when the `signingKeyIntroduced` entry it names is in the same file;
   - **the signed digest against this bundle's own bytes** — see below.
3. **The evidence files**, re-hashed and compared to **the log's**
   `detail.evidenceDigest` — never to the manifest's `sha256`, and never to any
   value carried outside the chain.
4. **The manifest**, compared to everything derived in 1–3, **in both
   directions** — see below.

The order is not a style preference. Steps 1 to 3 use nothing the manifest
says; step 4 is where the manifest is first believed, and by then there is
something to check it against. A checker that read `evidence[].sha256` in step
3 would compare a file to a number that travels beside it, which is a check
that passes on a bundle where both were changed together.

### Step 2's second half: the signature has to anchor these bytes

`detail.digest` is the SHA-256 of the stored line at `detail.coversSeq`.
**A checker recomputes it from the line and compares.**

This is the one rule in this document that no other tool in this repository
performs, and it is not redundant with either of them.
[`verify-signata-head.sh`](../verify-signata-head.sh) signs and checks
`coversSeq` and `digest` as a pair of values; it never opens the entry they
name. [`verify-signata-log.py`](../verify-signata-log.py) walks the chain and
[says outright](event-log-format.md#chainheadsigned) that it does not check
that `detail.digest` correctly names the entry at `detail.coversSeq`. Between
them, a genuine signature — raised by a real Secure Enclave key, verifying
perfectly — stays valid over a log that was rewritten below the head and
re-chained afterwards. A bundle is the first artefact that holds the signature
and the bytes at the same time, so it is the first place the comparison can be
made, and this format requires it.

When the covered entry is not in the bundle — possible on a slice cut after it
— the comparison cannot be made. A checker says so and does not treat the
absence as either a pass or a failure.

### Step 4's second half: the chain is enumerated too

**Every item the chain records must be accounted for by a row.** A checker that
only ever walks the manifest asking the chain about each row enforces "a
manifest that disagrees with the log is a finding" in one direction: it catches
a row that lies and misses a row that is not there. An `evidenceCaptured` entry
whose item has no manifest row is a finding.

This is not only an adversary's move. The rows come from an evidence index that
is not chained, not locked, and does not deduplicate; losing one row produces
exactly this bundle by accident, and a bundle that quietly drops a recorded
capture is worse than one that fails loudly.

The one exception, and it is a real one: an item the chain records **capturing
and then deleting** may legitimately have no row at all, because the index the
rows come from need not keep an entry for a file that is gone. That is reported
as a note, not a finding — the chain explains the absence, which is the whole
test.

## Slices

A bundle may carry a contiguous `seq` range rather than the whole log.
`log.range` then carries `firstSeq`, `lastSeq`, `statedSourceFirstSeq` and
`statedSourceLastSeq`.

**A slice is contiguous or it is not a slice.** A filtered export — entries
picked by kind, by date, by anything — would verify as tampered, because the
chain links every line to the one before it. Offering an export that verifies
as tampered would be actively harmful, so this format has no way to express
one.

### The first thing a checker must get right

**A checker seeing `log.range` must not report the entries before `firstSeq` as
missing.** Reporting a legitimate slice as tampering is the failure this
section exists to avoid, and there are three distinct ways to commit it. The
first two are properties of the published tools and are correct behaviour for
those tools; the third is a claim a checker might mistake for a fact.

**One — the genesis rule.** `verify-signata-log.py` requires the first chained
entry's `prev` to be sixty-four zeros, and reports
`Chain broken at entry N: first chained entry does not start from genesis`
otherwise. That is the right rule for a whole log and it is false of every
slice that does not begin at `seq` 1. **The published log verifier therefore
exits `1` on a perfectly good range export**, and a bundle checker that simply
shells out to it and passes the exit code along would report an unaltered
bundle as broken. A bundle checker walks a slice with exactly one relaxation
here: **when the slice really does begin later**, the first entry's `prev` is
carried as a value the bundle cannot check — it is the fingerprint of a line
that was cut away — and is reported as stated, never as verified.

**Declaring a range buys no exemption from the rule.** `log.range.firstSeq`
must equal the first `seq` actually in the log, and `statedSourceFirstSeq` may
not be greater than it. When the bundle's log begins at `seq` 1, the genesis
rule applies unchanged, whatever `range` says: otherwise adding four members to
a manifest would switch off the check that a log starts where it claims to.

Every other rule of the walk is unchanged: `seq` runs by one, and every `prev`
after the first is the SHA-256 of the line before it.

**Two — the head-key provenance check.** `verify-signata-log.py` also reports a
`chainHeadSigned` entry naming a key that no earlier `signingKeyIntroduced`
entry in the same file introduces. A slice that begins after the introduction
has exactly that shape while being entirely unaltered. A bundle checker defers
that question to the head step, which knows about
`keyIntroductionIsInThisBundle`, and does not raise it during the walk. (On a
slice the genesis rule above fires first and masks this one; a checker that
relaxed only the genesis rule would meet it immediately.)

**Three — the stated source ends.** `statedSourceFirstSeq` and
`statedSourceLastSeq` are the full log's own ends at the moment of slicing.
**They are claims.** Nothing inside a slice can establish what the log outside
it held, and a checker reports them as stated rather than as checked. They are
useful — they tell a reader how much was left out — and they are not evidence.

**Two things about them are not claims, and both are findings.** A source log
cannot have begun *after* this slice's own first entry, and cannot have ended
*before* this slice's own last one — those entries are in the bundle and their
`seq` values were chain-verified a moment earlier, so a manifest asserting
otherwise is refuted by bytes it ships alongside the assertion. Formally:
`statedSourceFirstSeq <= log.range.firstSeq` and
`statedSourceLastSeq >= log.range.lastSeq`.

**Those two bounds are the whole of what a checker may say about the stated
source range.** Everything else it carries — how much preceded the slice, how
much followed it, whether the source ended where the writer says — is a claim
with nothing in the bundle behind it, and a checker that ranked one such number
as more plausible than another would be inventing evidence. Declaring a range
does not buy an exemption from a check the bundle's own content can reach; it
also does not turn an unreachable one into a result.

**What a slice's verdict is missing, stated rather than left to be inferred.**
A slice-aware walk is a second walk, and a reader is entitled to know what it
does not do. Besides the two relaxations above it does not accept pre-chain
(`seq`-less) entries, because a slice is cut from chained entries by
construction; and it does not report session pairing, because a cut can
separate a `sessionStarted` from its `sessionEnded` and the resulting note
would be an artefact of the cut rather than a fact about the machine. A
whole-log bundle gets `verify-signata-log.py`'s verdict entire, session notes
and unprotected-newest-entry caveat included.

### A slice may orphan a signature

If `chainHeadSigned` survives the cut and the `signingKeyIntroduced` entry it
names does not, [`verify-signata-head.sh`](../verify-signata-head.sh) reports:

```
INVALID: entry 9 names keyID eeed3a91477a59ee, which no signingKeyIntroduced entry at or before that position introduces.
```

— correctly, for a whole log, and wrongly for a slice.
`chainHead.headSignatureIsOrphanedByTheSlice` is `true` in that case, and a
checker **skips the head check and says why** rather than reporting a signature
failure nobody caused. `samples/bundle-sliced/` is exactly this bundle, and the
checker's line for it is:

```
  head     not checked -- orphaned head signature: this bundle begins after
           the entry that introduced the signing key (keyID
           eeed3a91477a59ee), so the head signature cannot be checked from the
           bundle alone. Not a finding: the cut did this, not an edit.
```

**The manifest names the key, and that is what the recipient can act on.** A
`keyID` is not key material and no signature can be checked against it alone.
What it is good for is finding the right `signingKeyIntroduced` entry in a log
the recipient already holds — the full log this slice came from, or an excerpt
of it. A checker that is given such a log may look up the entry by the stated
`keyID`, use it as the key for the head check, and **must say which of the two
paths it took**; the reference implementation takes a `--key-source` argument
for that and reports:

```
  head     signed at entry 8; 3 entries after it are chain-linked only
           (orphaned by the slice; checked against the key introduced in
           <path>, found by the keyID the manifest states)
```

That lookup is a lookup and nothing more. The chain was already walked, on the
bundle's own bytes, before any of it; nothing brought in from outside the
bundle took part in that walk, and a checker that let it would have turned a
convenience into a hole.

**A key source that turns out to be the wrong file is a fact about that file.**
If the head does not verify against a key that came from outside the bundle,
that is not a finding about the bundle: nothing here vouches for that key, and
an operator who reached for the wrong log has learned something about their own
filing, not about the evidence. A checker reports it as such, names the file it
was given, and leaves the bundle's verdict where the bundle's own contents put
it.

### The sentence a bundle owes a person

**A bundle that sets the orphan flag says so in `README.txt`, in plain words:**

> This bundle begins after the entry that introduced the signing key, so the
> head signature cannot be checked from the bundle alone; the manifest names
> the key.

This is a requirement on the writer, not the checker — a checker derives the
orphan condition from the bundle's own content and does not need the sentence
to behave correctly. But a human opening the folder without running anything
should not be left to wonder why the head looks unverifiable. A checker that
notices the sentence missing reports it as a note about the writer, driven by
**what it derived** and not by the flag the writer stated: a writer that
cleared the flag would otherwise escape the sentence as well.

## What a clean verdict means, in the words a checker must use

A checker's clean output says what was compared. It does not say "verified",
"authentic" or "complete", and it does not say what any of it proves. On
`samples/bundle-clean/` the reference implementation prints:

```
Bundle checked: signata-export/1
  log      Chain intact: 11 entries verified (1-11)
  head     signed at entry 8; 3 entries after it are chain-linked only (checked against the key this bundle introduces, and its digest against this bundle's own entry 8)
  evidence 2 files re-hashed; 2 matching the log; 1 recorded deleted
  manifest agrees with the log
Note: the newest entry is not covered by any later link, so an edit to it is not detectable here.
Note: this says what was compared. It does not say the bundle is complete -- a line can fail to reach a Signata log with nothing retrying it, so an entry that is not here is not a statement that nothing happened.
```

The `evidence` line leads with how many files were re-hashed and then names
each standing separately. Nothing adds them:

```
  evidence 3 files re-hashed; 2 matching the log; 1 recorded deleted; 1 captured before digests existed (nothing to compare)
```

The `log` line is `verify-signata-log.py`'s own first line, for a whole log,
unchanged — and every further line of that verdict is carried too, which is how
a bundle's reader learns that a log ended while Signata was still running.
[`test-bundle-samples.sh`](../test-bundle-samples.sh) pins the layering claim:
if the two ever differ, the bundle checker has grown a second chain
implementation for the case that does not need one.

### Exit codes

Matching the two existing tools, with one addition they already carry:

| Code | Meaning |
| --- | --- |
| `0` | Everything the tool compared agreed. |
| `1` | A finding — the chain, an evidence file, or the manifest disagrees with something else in the bundle. |
| `2` | The bundle or the environment could not be read. **Never a verdict.** An unrecognised `bundleFormat` is this code: it governs how everything else is read, so guessing at it is guessing at all of it. |
| `3` | The tool refused to run because it cannot identify the interpreter running it. A refusal, never a verdict. |

**Invoke it as `python3 verify-signata-bundle.py <bundle>`, not as
`./verify-signata-bundle.py <bundle>`**, for the reason
[`verify-signata-log.py`](../verify-signata-log.py) states at the top of its
own file: on macOS the `env` shebang can resolve to a developer-tools shim that
exits `1` with no output, which is indistinguishable from a finding to anything
reading the exit status.

## `README.txt`

Plain text, written for a recipient who may open the folder years later and may
not be technical. It names the public repository, the checker and the one
command to run, and it states what the bundle does not establish in the same
breath — a bundle that reads as more authoritative than it is would be worse
than no bundle.

`manifest.json`'s `statement` appears in it verbatim, as the first thing after
the title block and **above the list of what the folder holds**. A checker
compares the two and reports a disagreement, and reports a `statement` that has
been pushed below the contents heading: the file a machine reads and the note a
person reads must not be able to say different things, and the sentence is
worth nothing to a reader who meets it last.

## Samples

| Path | What it is |
| --- | --- |
| [`samples/bundle-clean/`](../samples/bundle-clean/) | A whole-log bundle: eleven entries, a signed head that verifies, two evidence files present and one item the log records as deleted. Exits `0`. |
| [`samples/bundle-altered/`](../samples/bundle-altered/) | The same bundle with one byte of one evidence file changed. Exits `1`, naming the file. Its manifest still carries the original `sha256`, so a checker comparing the file to the manifest instead of to the chain would find nothing wrong. |
| [`samples/bundle-sliced/`](../samples/bundle-sliced/) | Entries 6–11 of the same log: a contiguous range whose cut removed the `signingKeyIntroduced` entry. Exits `0`, reporting a stated slice and a named orphaned head signature. |
| [`samples/bundle-unchained/`](../samples/bundle-unchained/) | The clean bundle plus a pre-2.6 evidence item: a file on disk, no digest anywhere, no chain entry, and a row that names no file. Exits `0`. This is the ordinary shape of any Mac that has ever run a 1.4-era build. |

All four were built by hand from one source log, and how is recorded so the
result can be checked rather than believed:

- The source log's eleven entries were written as JSON with sorted keys and
  compact separators, exactly as Signata writes them, and each `prev` was
  computed as the SHA-256 of the previous stored line — the same computation
  `shasum -a 256` performs on that line with its newline stripped.
- The evidence files are ASCII placeholders, not real images. Nothing in this
  format and nothing in the checker reads their content; they exist to be
  hashed. Their real SHA-256 values were computed first and written into the
  `evidenceCaptured` entries' `detail.evidenceDigest`, and the chain was
  recomputed after that, so the samples' digests are true rather than
  plausible. The `unchained` item's file has no digest anywhere, which is the
  point of it.
- The signed head covers entry 8. Its `detail.digest` is the SHA-256 of entry
  8's stored line, and its `detail.signature` is a real ECDSA P-256 signature
  over `signata-chain-head:v1:8:<digest>`, produced with a throwaway key
  generated for these samples. `verify-signata-head.sh` reports it `VALID`.
- Every manifest number — `log.byteCount`, `log.sha256`, each `sha256` and
  `byteCount`, `entriesAfterSignedHead`, and all five counts — was computed
  from the bytes that are in the folder, then checked by running the checker,
  which derives every one of them independently and reports a disagreement.

[`test-bundle-samples.sh`](../test-bundle-samples.sh) pins all four, and builds
a further seventeen bundles in a scratch directory from these four — each one a
shape that defeated a draft of this checker — and pins the exit code and the
message that now closes it.

## What a verified bundle proves, and what it does not

Every integrity mechanism has edges. Here are this one's, stated plainly rather
than buried. All of [the log format's limitations](../README.md#what-this-does-not-prove)
apply unchanged — a bundle inherits every one of them, because a bundle
contains a log. These are the ones a bundle adds.

**No chain entry records the export.** Signata writes nothing to the log when a
bundle is made. There is no `exported` entry, no `bundleDigest`, and no trace
inside the chain that this bundle — or any other — was ever produced. Two
bundles made from the same machine an hour apart are indistinguishable from
each other on the chain's evidence. That is a deliberate choice, and its cost
lands here: **the bundle cannot show its own provenance from the inside.**

**The manifest is unsigned.** Nothing authenticates it. It is an index, and a
clean verdict means it agrees with the log and the files — not that whoever
wrote it was Signata. A manifest and a log that were altered together, by
someone who understood this format, would be caught by the chain and not by the
manifest; a manifest altered alone is caught by the checker, which is the case
the fourth step exists for.

**A range export's omitted entries are unknown to the verifier.** A slice is
verified as a slice. What was cut away leaves no checkable trace: the entries
before `firstSeq` are not merely absent, they are unaccounted for.
`statedSourceFirstSeq` and `statedSourceLastSeq` say how much was left out and
they are the writer's word for it. A recipient who needs the whole log must ask
for the whole log; no property of a slice can be traded for it.

**`unreadableAtExport` is the one standing nothing here can check.** Its
meaning — "the exporting Mac could not open this file" — is a fact about a
machine at a moment, and no bundle can carry evidence of it. The consequence is
worth naming rather than leaving for someone to find: a writer that wanted to
omit a file the log records could label it this way, and a checker would report
the omission as stated and exit clean. That is the price of not calling every
genuine permissions error tampering, and this format pays it deliberately. The
checker says, on every such row, that nothing in the bundle confirmed or
contradicted it.

**A clean bundle is a snapshot, not an inventory.** It contains the log and the
evidence files that were present when it was made. Evidence the log records as
deleted is listed with no file; evidence captured before digests existed is
listed as such; a file the export run could not open is listed as that.
**Nothing here establishes that a capture which is not listed did not happen.**

What a verified bundle does buy is real and worth being accurate about: every
line in it follows from the line before it, every evidence file in it still has
the fingerprint the chain recorded at capture, every item the chain records is
accounted for, the manifest describes exactly what is in the folder, and —
where a signed head is present and checkable — one named entry demonstrably had
its digest at the time it was signed, under a key that cannot be exported from
the Mac that holds it, **and still has that digest in this copy**. That is the
claim. It is not a defense against a determined, well-resourced adversary, and
it should never be described as one.

## Versioning

The identifier is `signata-export/1`. **A checker that does not recognise the
value refuses rather than guessing**, and reports that it refused rather than
reporting a verdict.

A future revision that only adds optional manifest members, or names further
`standing` values, keeps `signata-export/1` and says so here. **A checker must
tolerate what it does not know and must not fail on it**, and this document is
specific about what that means, because the two halves are easy to publish in
contradiction:

- **An unknown `bundleFormat` is a refusal** — exit `2`, no verdict. That
  member governs how every other member is read.
- **An unknown `standing` is a notice** — reported, not checked, and the bundle
  keeps its verdict. The row's file, if it names one, is still bound by the
  layout rule and still counted in `filesIncluded`: tolerating a standing this
  tool cannot interpret must not make a file in the folder disappear from the
  count.
- **An unknown member on a row or on the manifest is ignored.**

A revision that changes what an existing member means, changes the layout, or
changes the order of the four checks takes a new identifier. **Adding a name to
the ignored list is a layout change** by that rule, and
[What a checker ignores, and what it refuses](#what-a-checker-ignores-and-what-it-refuses)
says so where a reader of that section will meet it: two checkers drawing that
line in different places disagree about identical bytes, which is exactly what
an identifier is for.

**Key rotation is the known revision-forcing change.** The caveat under
`keyIntroductionIsInThisBundle` above says why: the member is a `kind` match
and not a `keyID` match, and a machine that introduces more than one signing
key makes those two different questions. Nothing in `signata-export/1` can be
patched to cover it.
