#!/usr/bin/env python3
#
# Invoke this as `python3 verify-signata-bundle.py <bundle>`, not as
# `./verify-signata-bundle.py <bundle>`.
#
# Same reason verify-signata-log.py carries the same note: on macOS
# /usr/bin/env python3 resolves to Apple's developer-tools shim, which exits 1
# with completely empty output when no interpreter has been selected -- which
# is exactly what a genuine finding looks like to anything reading the exit
# status. Naming the interpreter at the call site is the only thing that closes
# that, because when the shim answers, nothing in this file has run.
"""Check a Signata export bundle.

Standalone by design: standard library only, and it never loads Signata code.
A tamper-evidence claim that can only be checked by the program making the
claim is not a claim anyone should accept.

Usage:
    verify-signata-bundle.py <path-to-bundle-directory> [--key-source <log>]

Exit codes:
    0  everything this tool compared agreed
    1  a finding -- the chain, an evidence file, or the manifest disagrees
    2  the bundle or the environment could not be read (never a verdict)
    3  this file refused to run, because it cannot identify the interpreter
       running it -- a refusal, never a verdict about a bundle

What this checks, and in what order. The order is normative and it is in
docs/export-bundle-format.md for the same reason it is here: nothing signs
the manifest and nothing chains it, so the manifest is an index and is
checked last, against everything derived without it.

    1. the log, on its own bytes
    2. the signed head: its signature, and -- separately -- that its
       detail.digest really is the SHA-256 of the line at detail.coversSeq
       in this bundle's own log
    3. the evidence files, re-hashed and compared to the digest **the chain**
       records -- never to the manifest's own sha256
    4. the manifest, against 1-3, **in both directions**: every row is checked
       against the chain, and every item the chain records is checked for a row

That last clause is the half a first draft of this tool did not have. A
manifest that omits an item the log records reads as a clean bundle if you
only ever walk the manifest, and the manifest's rows come from an unchained,
unlocked index that can lose one by accident.

Before any of the four, the folder itself. This tool lists the bundle's own
directory as well as evidence/, ignores `.DS_Store`, `._*` and `__MACOSX/` by
name wherever they sit -- and says which it ignored -- and refuses every other
entry this format does not name, at both levels. See ignored_as_os_debris():
the split it replaces let one Finder session turn an untouched bundle into a
finding.

The log walk is verify-signata-log.py's, imported from the file beside this
one rather than restated. A bundle carrying a contiguous `seq` slice is the
one case that cannot use it unchanged, and the checks that walk then does not
run are named in walk_slice()'s docstring and in the format document. It is a
second walk and this file says so; what it is not is a second set of rules.

`--key-source` exists for one narrow case, described in the format document
under "A slice may orphan a signature": a slice that begins after the entry
introducing the signing key carries a head this bundle alone cannot check.
The manifest names the key by `keyID`. Given a log that does introduce that
key, this tool will find that entry by the stated `keyID` and complete the
head check. That is a key lookup and nothing more: the chain was already
walked, above, on the bundle's own bytes, and a key source that turns out to
be the wrong file is reported as a fact about the file, never as a finding
about the bundle.
"""

import hashlib
import importlib.util
import json
import os
import pathlib
import stat
import subprocess
import sys
import tempfile

BUNDLE_FORMAT = "signata-export/1"

LOG_FILENAME = "security-events.jsonl"
MANIFEST_FILENAME = "manifest.json"
README_FILENAME = "README.txt"
EVIDENCE_DIRNAME = "evidence"

# The four entries this format names, at the bundle's own top level.
TOP_LEVEL_ENTRIES = (
    MANIFEST_FILENAME,
    LOG_FILENAME,
    README_FILENAME,
    EVIDENCE_DIRNAME,
)

# What an operating system writes into a folder somebody merely looked at.
# Matched by name, at every level, and ignored -- see ignored_as_os_debris().
DEBRIS_NAMES = (".DS_Store", "__MACOSX")
DEBRIS_PREFIX = "._"

# Distinct from 1 (a finding) and from 2 (something could not be read) because
# a refusal to run is neither. Same three-way split verify-signata-log.py uses.
EXIT_CLEAN = 0
EXIT_FINDING = 1
EXIT_UNREADABLE = 2
EXIT_NO_INTERPRETER = 3

# Standings whose row may name a file in the bundle.
#
# `unchained` is in this list, and that is the correction that matters most in
# it. A pre-2.6 evidence item is an ordinary photo that is still on the disk
# and has no digest recorded anywhere; the exporter copies it like any other,
# and a checker that treated its presence as an error would report the most
# ordinary bundle in the world as a finding. It is re-hashed like any other
# file and reported with nothing to compare it against, which is exactly what
# "captured before digests existed" means.
STANDINGS_WITH_FILE = ("fileWithChainEntry", "fileWithoutChainEntry", "unchained")
# Standings that mean no file: nothing may be here for them.
STANDINGS_WITHOUT_FILE = ("recordedDeleted", "unreadableAtExport", "absentUnexplained")
KNOWN_STANDINGS = STANDINGS_WITH_FILE + STANDINGS_WITHOUT_FILE


class Unreadable(Exception):
    """The bundle or the environment could not be read. Never a verdict."""


class Finding(Exception):
    """Something compared here disagrees with something else here."""


def as_json(value):
    """A value as JSON writes it, for messages that quote a manifest member.

    `True` is not what is in the file and a recipient greps for what is in the
    file.
    """
    return json.dumps(value)


def interpreter_refusal():
    """Why this file must not run where it finds itself, or None if it may.

    Narrow on purpose, and identical to verify-signata-log.py's: sys.executable
    is empty or absent when Python cannot name the program it is running as,
    and a tool whose whole job is to be checkable should not produce a verdict
    from a place it cannot name. It does not catch the macOS shim in the
    comment at the top of this file, and nothing in this file can -- when the
    shim answers, no code here has run. The rule that covers that case is a
    rule about output: every exit this file produces prints something first, so
    a silent non-zero exit is never this tool's verdict.
    """
    if not getattr(sys, "executable", None):
        return (
            "the interpreter running this file cannot name its own "
            "executable, so this is not a Python this tool can vouch for"
        )
    return None


# ---------------------------------------------------------------------------
# The log
# ---------------------------------------------------------------------------

def load_log_verifier(script_dir):
    """verify-signata-log.py, imported from beside this file.

    Imported rather than restated. The hyphens in the filename mean it cannot
    be reached with a plain `import`, which is the only reason this is not one
    line. If it is missing, this tool cannot check a chain at all and says so
    rather than substituting a walk of its own that nobody has reviewed.
    """
    path = script_dir / "verify-signata-log.py"
    if not path.is_file():
        raise Unreadable(
            f"{path.name} is not beside this tool, and this tool does not "
            "carry its own copy of the chain walk"
        )
    spec = importlib.util.spec_from_file_location("verify_signata_log", path)
    if spec is None or spec.loader is None:
        raise Unreadable(f"{path.name} could not be loaded as a Python module")
    module = importlib.util.module_from_spec(spec)
    try:
        spec.loader.exec_module(module)
    except Exception as error:                       # pragma: no cover
        raise Unreadable(f"{path.name} could not be loaded: {error}") from error
    for name in ("verify", "sha256_hex", "GENESIS_PREV"):
        if not hasattr(module, name):
            raise Unreadable(
                f"{path.name} has no {name}; this tool was written against a "
                "different version of it"
            )
    return module


def refuse_blank_lines(lines):
    """No line of the bundle's log is blank, or this is a finding.

    `verify-signata-log.py` filters blank lines out before it walks, and for a
    whole log on a recipient's disk that is the right forgiving thing to do: a
    stray newline is not evidence of anything and refusing to give a verdict
    over it would help nobody. A bundle is a different object. It was written
    in one go by a program whose own slicer refuses a source containing a blank
    line, and every byte of it is covered by a digest in the manifest, so a
    blank line in one is not a stray newline -- it is a line the chain walk
    will not see, in a file that claims every line in it is chained.

    Applied to both paths, because the whole-log path delegates to the
    published walk and inherits its forgiveness. **This is the one place where
    a bundle's log is held to a stricter rule than the same bytes would be on
    their own**, and the format says so rather than leaving a reader to find it.

    A single empty element at the end is the file's final newline, not a line.
    """
    end = len(lines) - 1 if lines and lines[-1] == "" else len(lines)
    for index in range(end):
        if not lines[index].strip():
            raise Finding(
                f"line {index + 1} of {LOG_FILENAME} is blank; every line of a "
                "bundle's log is an entry, and a line the chain walk does not "
                "see is a line nothing in this bundle has read"
            )


def parse_lines(lines):
    """Every non-blank line as a record, in file order. `{}` for a bad line."""
    records = []
    for line in lines:
        if not line.strip():
            continue
        try:
            record = json.loads(line)
        except json.JSONDecodeError:
            record = {}
        records.append(record if isinstance(record, dict) else {})
    return records


def walk_slice(log, lines, expect_genesis):
    """The chain walk for a bundle that carries a contiguous `seq` range.

    verify-signata-log.py cannot be used unchanged here, and the reason is not
    a defect in it. Two of its rules are right for a whole log and wrong for a
    slice, and this walk relaxes exactly those two and no others:

    * **Genesis.** It requires the first chained entry's `prev` to be sixty-four
      zeros. That is false of every slice that does not begin at `seq` 1, and
      a legitimate range export reported as "does not start from genesis" is
      exactly the tampered-looking bundle the format forbids us to produce.
      Relaxed **only when the slice really does begin later**: `expect_genesis`
      is true when the first entry's own `seq` is 1, and then the published
      rule applies here unchanged, against the published `GENESIS_PREV`.
      Declaring a range does not buy an exemption from it.
    * **Head-key provenance.** verify-signata-log.py reports a `chainHeadSigned`
      entry naming a key no earlier `signingKeyIntroduced` entry in the same
      file introduces. A slice that begins after the introduction has exactly
      that shape while being entirely unaltered, so the question is deferred to
      the head step, which knows about `keyIntroductionIsInThisBundle`.

    **Two things this walk does not do that verify() does**, stated because a
    reader is entitled to know what a slice's verdict is missing rather than to
    infer it: it does not accept pre-chain (unchained, `seq`-less) entries,
    because a slice is cut from chained entries by construction and a `seq`-less
    line in one is a line that does not belong; and it does not report session
    pairing, because a slice can cut a `sessionStarted` from its `sessionEnded`
    and the resulting note would be an artefact of the cut.

    Everything else is the published walk, and the hashing is literally its
    function rather than a copy of it: `seq` runs by one, and every `prev`
    after the first is `sha256_hex` of the line before it.
    """
    entries = [line for line in lines if line.strip()]
    if not entries:
        raise Finding("the bundle's log is empty")

    first_seq = None
    previous_seq = None
    previous_line = None
    carried_prev = None

    for line in entries:
        record = parse_lines([line])[0]
        seq = record.get("seq")
        prev = record.get("prev")

        if seq is None or prev is None:
            raise Finding(
                "the bundle states a slice, and a slice holds chained entries "
                "only; an entry with no seq or no prev is in it"
            )

        if previous_seq is None:
            first_seq = seq
            carried_prev = prev
            if expect_genesis and prev != log.GENESIS_PREV:
                raise Finding(
                    f"chain broken at entry {seq}: this bundle's log begins at "
                    "seq 1 and its first entry does not start from genesis; "
                    "declaring a range does not exempt it from that rule"
                )
        else:
            if seq != previous_seq + 1:
                raise Finding(f"entries missing between {previous_seq} and {seq}")
            if prev != log.sha256_hex(previous_line):
                raise Finding(
                    f"chain broken at entry {seq}: does not follow from "
                    f"entry {previous_seq}"
                )

        previous_seq = seq
        previous_line = line

    return {
        "first_seq": first_seq,
        "last_seq": previous_seq,
        "count": len(entries),
        "carried_prev": carried_prev,
        "notes": [],
    }


def walk_whole(log, lines):
    """The published walk, unchanged, and every line of what it said."""
    code, verdict = log.verify(lines)
    spoken = verdict.split("\n")
    if code != 0:
        # The published wording, in the published casing. A recipient greps for
        # `chainHeadSigned` and `signingKeyIntroduced`, and this is the one tool
        # whose claim is that it reports the log verifier's own words.
        raise Finding(spoken[0].rstrip("."))

    records = parse_lines(lines)
    seqs = [r.get("seq") for r in records if isinstance(r.get("seq"), int)]
    return {
        "first_seq": min(seqs) if seqs else None,
        "last_seq": max(seqs) if seqs else None,
        "count": len([line for line in lines if line.strip()]),
        "carried_prev": None,
        "verdict": spoken[0],
        # Session pairing and the unprotected-newest-entry caveat. Carried
        # rather than dropped: "the log ended while Signata was still running"
        # is a finding about the recording, and a bundle is where a recipient
        # is least able to learn it any other way.
        "notes": [
            line[len("Note: "):] if line.startswith("Note: ") else line
            for line in spoken[1:] if line.strip()
        ],
    }


# ---------------------------------------------------------------------------
# What the chain says
# ---------------------------------------------------------------------------

def detail_of(record):
    detail = record.get("detail")
    return detail if isinstance(detail, dict) else {}


def chain_evidence(records):
    """What the log says about each evidence item, keyed by evidenceID.

    Read from the chain and from nothing else. Every comparison this tool makes
    about an evidence file is against a value that came from here, and this
    mapping is also what the manifest is enumerated *against* -- not merely
    what each manifest row is looked up in.
    """
    captured, deleted = {}, {}
    for record in records:
        detail = detail_of(record)
        item = detail.get("evidenceID")
        if not isinstance(item, str):
            continue
        if record.get("kind") == "evidenceCaptured":
            captured[item] = {
                "digest": detail.get("evidenceDigest"),
                "kind": detail.get("evidenceKind"),
                "seq": record.get("seq"),
                "eventID": detail.get("eventID"),
            }
        elif record.get("kind") == "evidenceDeleted":
            deleted[item] = {"cause": detail.get("cause"), "seq": record.get("seq")}
    return captured, deleted


def line_at_seq(lines, seq):
    """The stored line whose `seq` is `seq`, or None.

    Bytes, not a re-encoding: what is returned is the line as it sits in the
    file, because that is the only thing whose SHA-256 means anything.
    """
    for line in lines:
        if not line.strip():
            continue
        try:
            record = json.loads(line)
        except json.JSONDecodeError:
            continue
        if isinstance(record, dict) and record.get("seq") == seq:
            return line
    return None


def newest_signed_head(records):
    """The newest `chainHeadSigned` entry in the bundle's log, or None."""
    found = None
    for record in records:
        if record.get("kind") == "chainHeadSigned":
            found = record
    return found


def introduces_a_key(records):
    """Whether this bundle's own log carries a `signingKeyIntroduced` entry.

    Content, not inference. The manifest states the same thing in
    `chainHead.keyIntroductionIsInThisBundle` and this tool checks it against
    this rather than believing it -- the whole reason the member is derived
    from a scan of the log's content and not from the orphan flag's negation.
    """
    return any(r.get("kind") == "signingKeyIntroduced" for r in records)


def sha256_of_file(path):
    digest = hashlib.sha256()
    with open(path, "rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


# ---------------------------------------------------------------------------
# Where a file may sit
# ---------------------------------------------------------------------------

def check_archive_path(item, stated):
    """The row's `file`, confirmed to be this item's own path inside the bundle.

    The format says evidence files **are** named `evidence/<evidenceID>` with
    the source file's extension if it had one. Until this is enforced, `file`
    is an unbound string: two rows can name each other's files with every
    digest still matching the chain, and a reader browsing `evidence/`
    attributes each photograph to the wrong recorded capture. A row can also
    name `../something` and be hashed from outside the bundle altogether.

    Returns the path, relative to the bundle root, or raises.
    """
    if not isinstance(stated, str) or not stated:
        raise Finding(f"evidence row {item} names no file where one is required")
    if "\\" in stated or stated.startswith("/"):
        raise Finding(
            f"evidence row {item} names {stated!r}, which is not a path inside "
            "this bundle"
        )
    parts = stated.split("/")
    if len(parts) != 2 or parts[0] != EVIDENCE_DIRNAME or parts[1] in ("", ".", ".."):
        raise Finding(
            f"evidence row {item} names {stated!r}; this format names evidence "
            f"files {EVIDENCE_DIRNAME}/<evidenceID> with the source file's "
            "extension, and nothing else"
        )
    name = parts[1]
    stem = name.split(".", 1)[0]
    if stem != item:
        raise Finding(
            f"evidence row {item} names {stated!r}, which is not that item's "
            "own path; a file named for one item and rowed under another "
            "attributes it to the wrong recorded capture"
        )
    return stated


def ignored_as_os_debris(relative):
    """Is this entry one of the names this format ignores, wherever it sits?

    The one rule, and both levels call it: the bundle's own directory and
    `evidence/`. What it replaces is an accident -- an earlier draft never
    listed the top level at all, so a `.DS_Store` there was silently fine
    while the same file one directory down was "in the bundle and no manifest
    row accounts for it", which is what this tool says about a planted file.
    One Finder session writes both: open the bundle, open `evidence/`. A
    recipient who did nothing but look at a bundle before checking it was
    told it had been tampered with, and the answer differed between two
    subfolders of the same folder on the same Mac.

    Three names, and nothing else. `.DS_Store` is what Finder leaves in a
    folder it has displayed. `._name` is an AppleDouble sidecar, which is how
    a resource fork and extended attributes survive a copy to a filesystem
    that has neither -- a mail attachment, a USB stick, somebody else's zip.
    `__MACOSX/` is the directory an unpacker creates to hold those sidecars,
    and everything inside it goes with it.

    Matched on the name alone -- not the type, not the content -- because
    nothing here is read. An ignored entry contributes to no digest, no count
    and no verdict, so what it holds cannot change one; the type checks that
    guard `evidence/` exist to stop a door out of the folder from being
    hashed, and nothing hashes these. **Every other unnamed entry is a
    finding, at both levels**, so that two checkers reading the same folder
    return the same verdict rather than each drawing its own line.

    Every component is tested, not just the last, so that the contents of an
    ignored directory are ignored with it.
    """
    return any(
        part in DEBRIS_NAMES or part.startswith(DEBRIS_PREFIX)
        for part in pathlib.PurePosixPath(relative).parts
    )


def as_entry(path, relative):
    """The name as a person reading the output sees it in Finder.

    A directory carries its trailing slash, so `__MACOSX/` in a notice is not
    mistaken for a file and `evidence/` is not mistaken for one either.
    """
    if path.is_dir() and not path.is_symlink():
        return relative + "/"
    return relative


def ignored_directory_sentence(label, path, rowed):
    """What an ignored directory holds, said without reading any of it.

    An earlier round named an ignored subtree once, at its top -- `__MACOSX/`
    in the notice, and nothing about what was in it. A file inside it named
    for a real `evidenceID` was then exactly as visible as an empty folder,
    which is the one thing a notice whose whole purpose is that nobody is
    surprised by these entries must not do.

    Listing names is not reading bytes. Nothing inside is opened, hashed,
    counted or compared -- `os.walk` is given the directory and never follows
    a link out of it -- and the sentence this returns says so where a reader
    meets it. `rowed` maps an evidenceID to the file its row names, so an
    entry impersonating one can be named as what it impersonates.
    """
    errors = []
    count = 0
    impersonating = []
    for _, dirnames, filenames in os.walk(path, onerror=errors.append):
        for name in sorted(dirnames) + sorted(filenames):
            count += 1
            stated = rowed.get(name.split(".", 1)[0])
            if stated is not None:
                impersonating.append(stated)
    if count == 0:
        return f"{label} is empty" if not errors else f"{label} could not be listed"
    at_least = "at least " if errors else ""
    sentence = f"{label} holds {at_least}{plural(count, 'entry', 'entries')}"
    if impersonating:
        named = ", ".join(sorted(set(impersonating)))
        sentence += (
            f", named like {named}" if count == 1
            else f", {len(impersonating)} of them named like {named}"
        )
    return sentence


def refuse_unnamed_top_level(bundle, ignored):
    """The bundle's own directory: the four named entries, debris, nothing else.

    This tool reads the top level. That sentence is the fix: it used to open
    four fixed paths and never ask what else was in the folder, which left the
    scope of a bundle undefined at the one level a person actually looks at.
    An independent checker could reasonably have refused a top-level extra by
    analogy with the `evidence/` rule and disagreed with this one about
    identical bytes, and a format whose checkers disagree is not a format.

    The named entries are not required here -- a bundle missing one of them
    fails where that file is read, as an unreadable bundle rather than as a
    finding, and that distinction is worth keeping. They are held to the shape
    rule, though, and this is the level at which that became worth saying: a
    symbolic link at `manifest.json` is the same door N5 closed under
    `evidence/`, one directory up and over the file that indexes everything
    else. "Every fact a checker uses is inside the folder" is a claim about
    the folder, not about one subfolder of it.
    """
    try:
        entries = sorted(bundle.iterdir())
    except OSError as error:
        raise Unreadable(f"could not list the bundle directory: {error}") from error
    for entry in entries:
        relative = entry.name
        if ignored_as_os_debris(relative):
            ignored.append((as_entry(entry, relative), entry))
            continue
        if relative == EVIDENCE_DIRNAME:
            info = entry.lstat()
            if stat.S_ISLNK(info.st_mode):
                raise Finding(
                    f"{EVIDENCE_DIRNAME} is a symbolic link, and a bundle is a "
                    "folder; what a link resolves to is not in this bundle and "
                    "can change without a byte here changing"
                )
            if not stat.S_ISDIR(info.st_mode):
                raise Finding(
                    f"{EVIDENCE_DIRNAME} is not a directory, and this format "
                    "names it as the folder the evidence files sit in"
                )
            continue
        if relative in TOP_LEVEL_ENTRIES:
            refuse_irregular(bundle, entry, entry.lstat())
            continue
        raise Finding(
            f"{as_entry(entry, relative)} is at the top level of this bundle "
            "and this format names no such entry; a bundle holds "
            f"{MANIFEST_FILENAME}, {LOG_FILENAME}, {EVIDENCE_DIRNAME}/ and "
            f"{README_FILENAME}, and nothing else that is not ignored by name"
        )


def refuse_irregular_entries(bundle, evidence_dir):
    """Every entry under `evidence/` is a regular file with one name.

    A bundle is a folder of regular files. The Layout section's claim that
    "every fact a checker uses is inside the folder" is only true if nothing in
    it is a door to somewhere else, and a symlink sitting at exactly the path
    the layout rule predicts is such a door: the bytes it resolves to hash
    clean, the manifest agrees with the chain, and the verdict is about a file
    that is not here. It is not a theoretical objection -- the same folder,
    byte-for-byte unedited, changes its verdict when the target outside it
    changes, which is the opposite of what a snapshot is for.

    Checked before any row is read, because it is a fact about the bundle's
    shape rather than about anything the manifest says.

    An entry ignored by name is not held to any of this, for the reason
    ignored_as_os_debris() gives: nothing opens it, so nothing it points at
    can reach a verdict. `__MACOSX/` is a directory and would otherwise be
    refused here as "not a regular file", which is the wrong thing to say
    about a folder an unpacker made.
    """
    if not evidence_dir.is_dir():
        return
    for entry in sorted(evidence_dir.iterdir()):
        if ignored_as_os_debris(entry.relative_to(bundle).as_posix()):
            continue
        refuse_irregular(bundle, entry, entry.lstat())


def refuse_irregular(bundle, path, info):
    """One entry, held to "a regular file with one name", or a finding.

    The second half is not the same rule as the first and is not implied by it.
    A **hard link** is a regular file by every type test there is: POSIX has no
    separate file type for one, and `realpath` resolves it to itself because,
    unlike a symbolic link, it names no target. What gives it away is that the
    inode has more than one name, and what that means for a bundle is the same
    thing the symlink rule exists to stop -- an edit made through the other
    name changes this bundle's verdict without a byte in this folder changing.
    It is narrower than the symlink case (the other name must be on the same
    volume, and the edit must be made in place rather than by replacing the
    file) and it is the same door.

    Signata's own exporter cannot produce one: it copies each evidence file
    from its source URL to the archive path and every write is atomic, so each
    file in a bundle it wrote is a fresh inode with exactly one name.
    """
    relative = path.relative_to(bundle).as_posix()
    if stat.S_ISLNK(info.st_mode):
        raise Finding(
            f"{relative} is a symbolic link, and a bundle is a folder of "
            "regular files; what a link resolves to is not in this bundle "
            "and can change without a byte here changing"
        )
    if not stat.S_ISREG(info.st_mode):
        raise Finding(
            f"{relative} is not a regular file, and a bundle is a folder of "
            "regular files"
        )
    if info.st_nlink > 1:
        raise Finding(
            f"{relative} has more than one name on this volume; what the other "
            "name holds can change without a byte here changing, and a bundle "
            "is a folder of regular files with one name each"
        )


def resolve_in_bundle(bundle, relative, item):
    """The one way this tool opens an evidence file.

    Three things, none of which `Path.is_file()` does: the directory entry is a
    regular file with one name and not a link; the path, fully resolved, is
    still inside the bundle, fully resolved; and the name the manifest states
    is byte-identical
    to the name the directory actually holds. The last matters on a
    case-insensitive filesystem, where a row naming `.png` opens an entry
    spelled `.PNG` and the format's "must be exactly" quietly stops being true.
    """
    path = bundle / relative

    # The directory listing first, so the verdict is the same on every
    # filesystem. On a case-insensitive volume a row naming `.png` would open
    # an entry spelled `.PNG`; on a case-sensitive one the same row finds no
    # entry at all. Both are the same fact -- the stated name is not the name
    # the folder holds -- and the finding names it the same way on both.
    parent, name = path.parent, path.name
    try:
        entries = os.listdir(parent)
    except OSError:
        entries = None
    if entries is not None and name not in entries:
        actual = [e for e in entries if e.lower() == name.lower()]
        if actual:
            raise Finding(
                f"evidence row {item} names {relative!r}, which the folder "
                f"spells {actual[0]!r}; the spelling is exact, and a filesystem "
                "that ignores the difference is not this format agreeing to"
            )
        raise Finding(
            f"{relative} is named by the manifest and is not in the bundle"
        )

    try:
        info = path.lstat()
    except OSError:
        raise Finding(
            f"{relative} is named by the manifest and is not in the bundle"
        ) from None
    refuse_irregular(bundle, path, info)

    root = os.path.realpath(bundle)
    real = os.path.realpath(path)
    if os.path.commonpath([root, real]) != root:
        raise Finding(
            f"{relative} resolves to {real}, which is outside this bundle"
        )
    return path


def layout_candidates(evidence_dir, item):
    """Files in `evidence/` that the layout rule says belong to this item.

    Used where the row does not name its file -- which the reference exporter's
    `unchained` rows do not -- and to notice a file sitting under an item that
    claims to have none.
    """
    if not evidence_dir.is_dir():
        return []
    found = []
    for path in sorted(evidence_dir.iterdir()):
        if path.is_file() and path.name.split(".", 1)[0] == item:
            found.append(path)
    return found


# ---------------------------------------------------------------------------
# The head
# ---------------------------------------------------------------------------

def run_head_check(script_dir, log_path):
    """(ok, first_line) from verify-signata-head.sh, or (None, why) if skipped.

    Skipped rather than failed when the environment cannot run it -- the head
    check is optional so a recipient with only Python still gets a chain
    verdict. Exit 2 from that tool means it could not read or could not run;
    that is not a verdict either, and it is not turned into one here.
    """
    tool = script_dir / "verify-signata-head.sh"
    if not tool.is_file():
        return None, f"{tool.name} is not beside this tool"
    if not os.access(tool, os.X_OK):
        return None, f"{tool.name} is not executable"
    try:
        done = subprocess.run(
            [str(tool), str(log_path)],
            capture_output=True, text=True, check=False,
        )
    except OSError as error:
        return None, f"{tool.name} could not be run: {error}"

    first_line = (done.stdout or done.stderr or "").split("\n")[0].strip()
    if done.returncode == 2:
        return None, first_line or f"{tool.name} could not run here"
    return done.returncode == 0, first_line


def key_line_from(key_source, key_id):
    """The `signingKeyIntroduced` line naming `key_id` in a log, or None.

    A key lookup, not a chain check. The bundle's own chain was walked before
    this, on the bundle's own bytes, and nothing found here took part in it.
    """
    try:
        source = pathlib.Path(key_source).read_text(encoding="utf-8")
    except OSError as error:
        raise Unreadable(f"could not read the key source: {error}") from error

    for line in source.split("\n"):
        if not line.strip():
            continue
        try:
            record = json.loads(line)
        except json.JSONDecodeError:
            continue
        if not isinstance(record, dict) or record.get("kind") != "signingKeyIntroduced":
            continue
        if detail_of(record).get("keyID") == key_id:
            return line
    return None


# ---------------------------------------------------------------------------
# Reporting
# ---------------------------------------------------------------------------

def plural(count, singular, several=None):
    return f"{count} {singular if count == 1 else (several or singular + 's')}"


def evidence_sentence(files_present, tally, unknown):
    """The evidence line, as segments that are counted and never summed.

    DEF-07's consequence, restated where it is easiest to get wrong: the number
    of items for which a capture entry survives is not the number of captures.
    The first number is how many files are in the folder; the rest are separate
    counts of separate standings, and this tool never adds any of them together.
    """
    parts = [f"{plural(files_present, 'file')} re-hashed"]
    parts.append(f"{tally['fileWithChainEntry']} matching the log")
    if tally["recordedDeleted"]:
        parts.append(f"{tally['recordedDeleted']} recorded deleted")
    if tally["fileWithoutChainEntry"]:
        parts.append(f"{tally['fileWithoutChainEntry']} with no capture entry")
    if tally["unchained"]:
        parts.append(
            f"{tally['unchained']} captured before digests existed "
            "(nothing to compare)"
        )
    if tally["unreadableAtExport"]:
        parts.append(
            f"{tally['unreadableAtExport']} could not be read when the bundle was made"
        )
    if tally["absentUnexplained"]:
        parts.append(
            f"{tally['absentUnexplained']} absent with nothing in the chain about why"
        )
    if unknown:
        parts.append(f"{unknown} with a standing this tool does not know")
    return "; ".join(parts)


def entries_after(last_seq, covers_seq):
    """How many entries in this bundle follow the one the signature covers.

    None when either number cannot be read as one. Returning `0` for garbage
    would let a manifest claiming `entriesAfterSignedHead: 0` agree with it.
    """
    try:
        return int(last_seq) - int(covers_seq)
    except (TypeError, ValueError):
        return None


# ---------------------------------------------------------------------------
# The check itself
# ---------------------------------------------------------------------------

def check(bundle_dir, key_source=None):
    """(exit_code, text) for a bundle with no findings.

    Raises `Finding` when something in the bundle disagrees with something else
    in it, and `Unreadable` when the bundle or the environment cannot be read.
    Both are caught in main(), which owns the exit codes.
    """
    script_dir = pathlib.Path(__file__).resolve().parent
    bundle = pathlib.Path(bundle_dir)
    notices = []
    # Entries ignored by name, at either level, gathered for one notice.
    ignored = []

    if not bundle.is_dir():
        raise Unreadable(f'"{bundle_dir}" is not a readable directory')

    manifest_path = bundle / MANIFEST_FILENAME
    log_path = bundle / LOG_FILENAME
    evidence_dir = bundle / EVIDENCE_DIRNAME
    try:
        manifest_text = manifest_path.read_text(encoding="utf-8")
    except OSError as error:
        raise Unreadable(f"could not read {MANIFEST_FILENAME}: {error}") from error
    try:
        manifest = json.loads(manifest_text)
    except json.JSONDecodeError as error:
        raise Unreadable(f"{MANIFEST_FILENAME} is not valid JSON: {error}") from error
    if not isinstance(manifest, dict):
        raise Unreadable(f"{MANIFEST_FILENAME} is not a JSON object")

    stated_format = manifest.get("bundleFormat")
    if stated_format != BUNDLE_FORMAT:
        raise Unreadable(
            f"this bundle states bundleFormat {stated_format!r}; this tool "
            f"knows {BUNDLE_FORMAT!r} and refuses to guess at another"
        )

    # After the format check and not before it: which entries a folder may
    # hold is a rule of `signata-export/1`, and a bundle claiming to be some
    # other format is refused rather than judged by this one's layout.
    refuse_unnamed_top_level(bundle, ignored)

    try:
        log_bytes = log_path.read_bytes()
    except OSError as error:
        raise Unreadable(f"could not read {LOG_FILENAME}: {error}") from error
    lines = log_bytes.decode("utf-8", errors="strict").split("\n")
    refuse_blank_lines(lines)
    records = parse_lines(lines)

    log_module = load_log_verifier(script_dir)

    # --- 1. the log --------------------------------------------------------
    stated_log = manifest.get("log")
    if not isinstance(stated_log, dict):
        raise Unreadable(f"{MANIFEST_FILENAME} has no log object")
    stated_range = stated_log.get("range")
    is_slice = isinstance(stated_range, dict)

    own_first_seq = next(
        (r.get("seq") for r in records if isinstance(r.get("seq"), int)), None
    )
    if is_slice:
        # A declared range is checked against the log before it is used to
        # choose a walk. Otherwise declaring one is a way to switch a rule off.
        if stated_range.get("firstSeq") != own_first_seq:
            raise Finding(
                f"the manifest declares log.range.firstSeq "
                f"{as_json(stated_range.get('firstSeq'))} and this bundle's log "
                f"begins at seq {as_json(own_first_seq)}"
            )
        for member in ("statedSourceFirstSeq", "statedSourceLastSeq"):
            if not isinstance(stated_range.get(member), int):
                raise Finding(
                    f"the manifest's log.range.{member} is "
                    f"{as_json(stated_range.get(member))}, which is not a "
                    "sequence number"
                )
        # The only two things a bundle can say about the range it was cut
        # from. A slice cannot establish what the source held outside it --
        # that is stated, below -- but a source cannot have begun after the
        # slice's own first entry or ended before its own last one, because
        # those entries are here and their `seq` values were chain-verified a
        # moment ago. Both are self-refuting from the bundle's own bytes, so
        # both are findings. Bounding one and not the other, which an earlier
        # draft did, leaves the other half of the same claim unchecked.
        if stated_range["statedSourceFirstSeq"] > own_first_seq:
            raise Finding(
                "the manifest declares a source log that begins at seq "
                f"{stated_range['statedSourceFirstSeq']}, after this slice's "
                f"own first entry at seq {own_first_seq}; a cut cannot begin "
                "before what it was cut from"
            )
        walked = walk_slice(log_module, lines, expect_genesis=(own_first_seq == 1))
        if stated_range["statedSourceLastSeq"] < walked["last_seq"]:
            raise Finding(
                "the manifest declares a source log that ends at seq "
                f"{stated_range['statedSourceLastSeq']}, before this slice's "
                f"own last entry at seq {walked['last_seq']}; a cut cannot end "
                "after what it was cut from"
            )
    else:
        walked = walk_whole(log_module, lines)

    if is_slice:
        cut_at_the_front = stated_range["statedSourceFirstSeq"] < walked["first_seq"]
        log_line = (
            f"Chain intact: {walked['count']} entries verified "
            f"({walked['first_seq']}-{walked['last_seq']}), a stated slice of "
            f"{stated_range['statedSourceFirstSeq']}-"
            f"{stated_range['statedSourceLastSeq']}"
        )
        stated_note = (
            "what this slice was cut from -- statedSourceFirstSeq and "
            "statedSourceLastSeq -- is stated by the writer and cannot be "
            "checked from inside a slice."
        )
        if cut_at_the_front:
            stated_note += (
                f" Neither can the first entry's prev ({walked['carried_prev']}), "
                "which is the fingerprint of a line that is not here."
            )
        else:
            stated_note += (
                " This bundle's log begins at seq 1, so its first entry was "
                "held to the genesis rule like any whole log's."
            )
        notices.append(stated_note)
    else:
        log_line = walked["verdict"]
    notices.extend(walked["notes"])

    captured, deleted = chain_evidence(records)
    head_entry = newest_signed_head(records)
    key_is_here = introduces_a_key(records)

    # --- 2. the head -------------------------------------------------------
    stated_head = manifest.get("chainHead")
    has_stated_head = isinstance(stated_head, dict)
    stated_orphaned = bool(
        has_stated_head and stated_head.get("headSignatureIsOrphanedByTheSlice")
    )
    stated_key_here = bool(
        has_stated_head and stated_head.get("keyIntroductionIsInThisBundle")
    )
    stated_key_id = stated_head.get("keyID") if has_stated_head else None

    # The condition, derived from this bundle's content rather than read from
    # the flag. Both directions are compared below: a flag set falsely and a
    # flag cleared falsely are the same class of error, and only one of them
    # was caught before.
    derived_orphaned = bool(is_slice and head_entry is not None and not key_is_here)

    covers_line = None
    if head_entry is not None:
        head_detail = detail_of(head_entry)
        covers_raw = head_detail.get("coversSeq")
        try:
            covers_seq = int(covers_raw)
        except (TypeError, ValueError):
            raise Finding(
                f"the chainHeadSigned entry's detail.coversSeq is "
                f"{as_json(covers_raw)}, which is not a decimal sequence number"
            )
        signed_digest = head_detail.get("digest")

        # **The check no tool in this repository performed before this one.**
        # verify-signata-head.sh signs `coversSeq` and `digest` and never opens
        # the entry they name; verify-signata-log.py says outright that it does
        # not check that `detail.digest` names the entry at `detail.coversSeq`.
        # Between them a genuine signature stays valid over a log that was
        # rewritten and re-chained underneath it. This tool is the first that
        # holds the signature and the bytes at the same time, so it is the one
        # that has to compare them.
        covers_line = line_at_seq(lines, covers_seq)
        if covers_line is None:
            notices.append(
                f"the signed head covers entry {covers_seq}, which is not in "
                "this bundle, so its digest could not be compared to any line "
                "here. The signature was still checked against the key."
            )
        else:
            real = log_module.sha256_hex(covers_line)
            if signed_digest != real:
                raise Finding(
                    f"the signed head says entry {covers_seq} had digest "
                    f"{signed_digest}, and that entry in this bundle hashes to "
                    f"{real}; the signature is over a line this log no longer "
                    "carries"
                )

    if head_entry is None:
        head_line = "no signed head in this log; nothing to check"
    elif key_is_here:
        ok, detail = run_head_check(script_dir, log_path)
        if ok is None:
            head_line = f"not checked: {detail}"
        elif ok:
            after = entries_after(walked["last_seq"], covers_seq)
            head_line = (
                f"signed at entry {covers_seq}; "
                f"{plural(after, 'entry', 'entries')} after it are chain-linked "
                "only (checked against the key this bundle introduces, and its "
                "digest against this bundle's own entry "
                f"{covers_seq})"
            )
        else:
            raise Finding(detail.replace("INVALID: ", "").rstrip("."))
    else:
        # The orphaned head. Named, and not a failure.
        spliced = None
        if key_source is not None and isinstance(stated_key_id, str):
            spliced = key_line_from(key_source, stated_key_id)
        orphan_words = (
            "not checked -- orphaned head signature: this bundle begins after "
            "the entry that introduced the signing key"
            + (f" (keyID {stated_key_id})" if isinstance(stated_key_id, str) else "")
            + ", so the head signature cannot be checked from the bundle alone. "
            "Not a finding: the cut did this, not an edit."
        )
        if spliced is None:
            head_line = orphan_words
            if key_source is not None:
                head_line += (
                    f" The key source given ({key_source}) introduces no key "
                    "with that keyID."
                )
        else:
            with tempfile.TemporaryDirectory() as workdir:
                spliced_path = pathlib.Path(workdir) / LOG_FILENAME
                spliced_path.write_text(
                    spliced + "\n" + log_bytes.decode("utf-8"), encoding="utf-8"
                )
                ok, detail = run_head_check(script_dir, spliced_path)
            after = entries_after(walked["last_seq"], covers_seq)
            if ok is None:
                head_line = f"not checked: {detail}"
            elif ok:
                head_line = (
                    f"signed at entry {covers_seq}; "
                    f"{plural(after, 'entry', 'entries')} after it are "
                    "chain-linked only (orphaned by the slice; checked against "
                    f"the key introduced in {key_source}, found by the keyID "
                    "the manifest states)"
                )
            else:
                # **Not a finding.** The key came from a file the operator
                # named, not from the bundle. A wrong file is a fact about the
                # file; turning it into an accusation about the evidence is the
                # one thing this path must not do.
                head_line = orphan_words
                notices.append(
                    f"the key source given ({key_source}) introduces keyID "
                    f"{stated_key_id}, and the head signature did not verify "
                    f"against it -- \"{detail}\". That is a statement about "
                    "that file, not about this bundle: nothing in the bundle "
                    "vouches for a key that came from outside it."
                )

    # --- 3. the evidence files, against the chain --------------------------
    refuse_irregular_entries(bundle, evidence_dir)

    rows = manifest.get("evidence")
    if not isinstance(rows, list):
        raise Unreadable(f"{MANIFEST_FILENAME} has no evidence array")

    tally = {name: 0 for name in KNOWN_STANDINGS}
    unknown_standings = 0
    accounted_ids = set()
    files_present = 0
    seen_ids = []

    for row in rows:
        if not isinstance(row, dict):
            raise Unreadable(
                f"{MANIFEST_FILENAME} holds an evidence row that is not an object"
            )
        item = row.get("evidenceID")
        if not isinstance(item, str):
            raise Finding(f"an evidence row carries evidenceID {as_json(item)}")
        if item in accounted_ids:
            # Two rows for one item inflate every count they touch and leave a
            # reader no rule for which one to believe.
            raise Finding(f"evidence row {item} appears more than once")
        accounted_ids.add(item)
        seen_ids.append(item)

        standing = row.get("standing")
        deferred_manifest_check = None
        in_chain = captured.get(item)
        chain_digest = in_chain.get("digest") if in_chain else None
        was_deleted = deleted.get(item)

        if standing not in KNOWN_STANDINGS:
            # A revision of this format may name further standings and keep
            # `signata-export/1`; the Versioning section promises exactly that,
            # so an unknown one is reported and does not stop the check.
            unknown_standings += 1
            notices.append(
                f"evidence row {item} states standing {as_json(standing)}, which "
                "this tool does not know. Reported and not checked; a later "
                "revision of signata-export/1 may name it."
            )
            # The standing is not checked; the file it names still is. A row
            # this tool cannot interpret must not make a file in the folder
            # disappear from `counts.filesIncluded`, or tolerating the unknown
            # standing would turn into a hole under it. The path rule is not a
            # property of any standing and applies here too.
            if row.get("file") is not None:
                relative = check_archive_path(item, row.get("file"))
                resolve_in_bundle(bundle, relative, item)
                files_present += 1
            continue

        tally[standing] += 1
        stated_path = row.get("file")

        if standing in STANDINGS_WITH_FILE and stated_path is not None:
            relative = check_archive_path(item, stated_path)
            on_disk = resolve_in_bundle(bundle, relative, item)
            recomputed = sha256_of_file(on_disk)
            files_present += 1
            # The manifest's own sha256 and byteCount are compared **after**
            # the chain's digest, below. Order is the whole point of step 3: a
            # file and a manifest row that were changed together must be caught
            # by the chain, and reporting the manifest first would name the
            # index where the finding belongs to the evidence.
            deferred_manifest_check = (relative, on_disk, recomputed)
        elif standing in STANDINGS_WITH_FILE:
            # No `file` member. Legitimate for `unchained` -- the reference
            # exporter omits it while still copying the file -- and never for
            # the two standings whose names say a chain entry was consulted.
            if standing != "unchained":
                raise Finding(
                    f"evidence row {item} states {standing} and names no file"
                )
            found = layout_candidates(evidence_dir, item)
            if len(found) > 1:
                raise Finding(
                    f"evidence row {item} states unchained and more than one "
                    "file in the bundle is named for it"
                )
            if found:
                recomputed = sha256_of_file(found[0])
                files_present += 1
                if isinstance(row.get("sha256"), str) and row["sha256"] != recomputed:
                    raise Finding(
                        f"the manifest's sha256 for "
                        f"{found[0].relative_to(bundle).as_posix()} is not the "
                        "file's"
                    )
        else:
            if stated_path is not None:
                raise Finding(
                    f"evidence row {item} states {standing}, which means no "
                    "file, and names one anyway"
                )
            stray = layout_candidates(evidence_dir, item)
            if stray:
                raise Finding(
                    f"{stray[0].relative_to(bundle).as_posix()} is in the bundle "
                    f"and its row states {standing}, which means no file"
                )

        # --- what the chain says about this row's standing ------------------
        #
        # In both directions, for every standing the chain can speak to. A
        # standing the bundle's own log disproves is a finding against the
        # manifest, whichever standing it is: the log is the authority and the
        # manifest is an index.
        if standing == "fileWithChainEntry":
            if in_chain is None:
                raise Finding(
                    f"evidence row {item} states fileWithChainEntry and the log "
                    "carries no evidenceCaptured entry for it"
                )
            if not isinstance(chain_digest, str):
                raise Finding(
                    f"evidence row {item} states fileWithChainEntry and the "
                    "log's capture entry carries no evidenceDigest"
                )
            if recomputed != chain_digest:
                raise Finding(
                    f"{relative} does not match the digest the log records for "
                    f"it (log {chain_digest}, file {recomputed})"
                )
            for member, value in (
                ("capturedAtSeq", in_chain.get("seq")),
                ("eventID", in_chain.get("eventID")),
            ):
                if member in row and row[member] != value:
                    raise Finding(
                        f"evidence row {item} states {member} "
                        f"{as_json(row[member])} and the log's capture entry "
                        f"carries {as_json(value)}"
                    )
            if in_chain.get("eventID") is None and "eventID" in row:
                raise Finding(
                    f"evidence row {item} names an eventID and the log's capture "
                    "entry has none; an eventless capture names no producer"
                )
        elif standing == "fileWithoutChainEntry":
            if isinstance(chain_digest, str):
                raise Finding(
                    f"evidence row {item} states fileWithoutChainEntry and the "
                    "log carries a capture entry with a digest for it"
                )
        elif standing == "unchained":
            if isinstance(chain_digest, str):
                raise Finding(
                    f"evidence row {item} states unchained -- captured before "
                    "digests existed -- and the log carries an evidenceDigest "
                    "for it"
                )
        elif standing == "recordedDeleted":
            if was_deleted is None:
                raise Finding(
                    f"evidence row {item} states recordedDeleted and the log "
                    "carries no evidenceDeleted entry for it"
                )
            if row.get("cause") != was_deleted.get("cause"):
                raise Finding(
                    f"evidence row {item} states cause {as_json(row.get('cause'))} "
                    f"and the log records {as_json(was_deleted.get('cause'))}"
                )
        elif standing == "unreadableAtExport":
            if was_deleted is not None:
                # The exporter checks a recorded deletion before it checks
                # whether a read failed, so a row claiming the second while the
                # log carries the first cannot have come from it.
                raise Finding(
                    f"evidence row {item} states unreadableAtExport and the log "
                    "records a deletion for it, which the writer's own order "
                    "would have reported instead"
                )
            notices.append(
                f"{item} is stated unreadable at export. Nothing in this bundle "
                "can confirm or contradict that, by design -- it is a statement "
                "about what the exporting Mac could open. It is not a finding, "
                "and it is not evidence that anything is wrong."
            )
        elif standing == "absentUnexplained":
            if was_deleted is not None:
                raise Finding(
                    f"evidence row {item} states absentUnexplained and the log "
                    "records a deletion for it"
                )
            notices.append(f"{item} is absent and the chain says nothing about why.")

        if deferred_manifest_check is not None:
            relative, on_disk, recomputed = deferred_manifest_check
            if row.get("sha256") != recomputed:
                raise Finding(
                    f"the manifest's sha256 for {relative} is not the file's "
                    f"({as_json(row.get('sha256'))}, file {recomputed})"
                )
            if row.get("byteCount") != on_disk.stat().st_size:
                raise Finding(
                    f"the manifest's byteCount for {relative} is not the file's"
                )

    if seen_ids != sorted(seen_ids):
        notices.append(
            "the manifest's evidence rows are not sorted by evidenceID, which "
            "this format asks a writer for. Nothing here depends on the order."
        )

    # --- the other direction: the chain, enumerated ------------------------
    #
    # **The half a manifest walk cannot supply.** Everything above asks the
    # chain about a row. This asks the manifest about the chain, which is the
    # only direction in which a missing row is visible at all -- and a missing
    # row is not only an adversary's move: the index these rows come from is
    # unchained, unlocked, and can lose one by accident.
    for item in sorted(captured):
        if item in accounted_ids:
            continue
        if item in deleted:
            notices.append(
                f"the log records a capture and a deletion for {item}, and the "
                "manifest carries no row for it. Nothing is missing from the "
                "bundle: the file is gone because the log says it was deleted."
            )
            continue
        raise Finding(
            f"the log records an evidenceCaptured entry for {item} at entry "
            f"{captured[item].get('seq')} and the manifest carries no row for "
            "it; an item the chain records cannot be absent from the index "
            "that claims to list what is here"
        )
    for item in sorted(deleted):
        if item not in accounted_ids and item not in captured:
            notices.append(
                f"the log records a deletion for {item}, which it never records "
                "capturing, and the manifest carries no row for it."
            )

    # A file nobody accounts for is the manifest failing at the one job it has
    # -- unless it is one of the names this format ignores wherever they sit,
    # which are collected here and named in a notice rather than read.
    if evidence_dir.is_dir():
        for path in sorted(evidence_dir.rglob("*")):
            relative = path.relative_to(bundle).as_posix()
            if ignored_as_os_debris(relative):
                # The top of an ignored subtree, named once: everything under
                # `__MACOSX/` is ignored with the directory, not listed again.
                parent = path.parent.relative_to(bundle).as_posix()
                if not ignored_as_os_debris(parent):
                    ignored.append((as_entry(path, relative), path))
                continue
            if not path.is_file():
                continue
            stem = path.name.split(".", 1)[0]
            if path.parent != evidence_dir or stem not in accounted_ids:
                raise Finding(
                    f"{relative} is in the bundle and no manifest row accounts "
                    "for it"
                )

    # --- 4. the manifest, last ---------------------------------------------
    derived = {
        "file": LOG_FILENAME,
        "sha256": hashlib.sha256(log_bytes).hexdigest(),
        "byteCount": len(log_bytes),
        "entryCount": walked["count"],
        "firstSeq": walked["first_seq"],
        "lastSeq": walked["last_seq"],
    }
    for member, value in derived.items():
        if stated_log.get(member) != value:
            raise Finding(
                f"the manifest's log.{member} is {as_json(stated_log.get(member))} "
                f"and this tool derived {as_json(value)}"
            )
    if is_slice and stated_range.get("lastSeq") != derived["lastSeq"]:
        raise Finding(
            f"the manifest's log.range.lastSeq is "
            f"{as_json(stated_range.get('lastSeq'))} and this tool derived "
            f"{as_json(derived['lastSeq'])}"
        )

    if (head_entry is not None) != has_stated_head:
        raise Finding(
            "the manifest carries a chainHead object and the log has no signed "
            "head" if head_entry is None else
            "the log carries a signed head and the manifest omits chainHead"
        )
    if head_entry is not None:
        expected = {
            "coversSeq": covers_seq,
            "digest": detail_of(head_entry).get("digest"),
            "keyID": detail_of(head_entry).get("keyID"),
        }
        for member, value in expected.items():
            if stated_head.get(member) != value:
                raise Finding(
                    f"the manifest's chainHead.{member} is "
                    f"{as_json(stated_head.get(member))} and the log's "
                    f"chainHeadSigned entry carries {as_json(value)}"
                )
        after = entries_after(walked["last_seq"], covers_seq)
        if after is None or stated_head.get("entriesAfterSignedHead") != after:
            raise Finding(
                "the manifest's chainHead.entriesAfterSignedHead is "
                f"{as_json(stated_head.get('entriesAfterSignedHead'))} and this "
                f"tool derived {as_json(after)}"
            )
    if stated_key_here != key_is_here:
        raise Finding(
            "the manifest's chainHead.keyIntroductionIsInThisBundle is "
            f"{as_json(stated_key_here)} and this tool found "
            f"{'a' if key_is_here else 'no'} signingKeyIntroduced entry in the "
            "bundle's own log"
        )
    if stated_orphaned != derived_orphaned:
        raise Finding(
            "the manifest's chainHead.headSignatureIsOrphanedByTheSlice is "
            f"{as_json(stated_orphaned)} and this tool derived "
            f"{as_json(derived_orphaned)} from the bundle's own content"
        )

    stated_counts = manifest.get("counts")
    if not isinstance(stated_counts, dict):
        raise Unreadable(f"{MANIFEST_FILENAME} has no counts object")
    if stated_counts.get("filesIncluded") != files_present:
        raise Finding(
            f"the manifest's counts.filesIncluded is "
            f"{as_json(stated_counts.get('filesIncluded'))} and this tool found "
            f"{files_present} evidence {'file' if files_present == 1 else 'files'} "
            "in the bundle"
        )
    for member, standing in (
        ("recordedDeleted", "recordedDeleted"),
        ("withoutCaptureEntry", "fileWithoutChainEntry"),
        ("unreadableAtExport", "unreadableAtExport"),
        ("unchained", "unchained"),
    ):
        if stated_counts.get(member) != tally[standing]:
            raise Finding(
                f"the manifest's counts.{member} is "
                f"{as_json(stated_counts.get(member))} and its own rows tally "
                f"{tally[standing]}"
            )

    statement = manifest.get("statement")
    try:
        readme = (bundle / README_FILENAME).read_text(encoding="utf-8")
    except OSError as error:
        raise Unreadable(f"could not read {README_FILENAME}: {error}") from error
    if not isinstance(statement, str) or statement not in readme:
        raise Finding(
            f"the manifest's statement is not in {README_FILENAME}; the file a "
            "machine reads and the note a person reads disagree"
        )
    heading = readme.find("What is here")
    if heading != -1 and readme.find(statement) > heading:
        raise Finding(
            f"the manifest's statement appears in {README_FILENAME} only below "
            "the contents heading; it is what a reader is meant to read first"
        )
    # Driven by what was derived, never by the flag the writer stated -- a
    # writer that clears the flag would otherwise escape the sentence too.
    if derived_orphaned and "cannot be checked from the bundle alone" not in readme:
        notices.append(
            f"{README_FILENAME} does not carry the sentence this format asks a "
            "writer for when the head signature is orphaned by the slice. A "
            "requirement on the writer, not on this tool: the condition was "
            "derived here and reported above."
        )

    # Said out loud rather than left to trust: a recipient is entitled to know
    # the folder held something the verdict does not cover, and which.
    if ignored:
        # What a row would call its file, for naming an entry that impersonates
        # one. A row without a `file` still owns the layout path for its item.
        rowed = {}
        for row in rows if isinstance(rows, list) else []:
            if isinstance(row, dict) and isinstance(row.get("evidenceID"), str):
                stated = row.get("file")
                rowed[row["evidenceID"]] = (
                    stated if isinstance(stated, str)
                    else f"{EVIDENCE_DIRNAME}/{row['evidenceID']}"
                )
        inside = [
            ignored_directory_sentence(label, path, rowed)
            for label, path in sorted(ignored)
            if path.is_dir() and not path.is_symlink()
        ]
        notices.append(
            f"{plural(len(ignored), 'entry', 'entries')} ignored by name as "
            "operating-system debris, neither read nor counted: "
            + ", ".join(sorted(label for label, _ in ignored))
            + ". "
            + ("".join(f"{sentence}. " for sentence in inside))
            + ("Nothing inside an ignored directory is read, hashed or covered "
               "by any digest. " if inside else "")
            + "A Mac writes these into any folder it displays, copies or "
            "unpacks; this format names them and ignores them wherever they "
            "appear, and every other entry it does not name is a finding."
        )

    report = [
        f"Bundle checked: {BUNDLE_FORMAT}",
        f"  log      {log_line}",
        f"  head     {head_line}",
        f"  evidence {evidence_sentence(files_present, tally, unknown_standings)}",
        "  manifest agrees with the log",
    ]
    for notice in notices:
        report.append(f"Note: {notice}")
    report.append(
        "Note: this says what was compared. It does not say the bundle is "
        "complete -- a line can fail to reach a Signata log with nothing "
        "retrying it, so an entry that is not here is not a statement that "
        "nothing happened."
    )
    return EXIT_CLEAN, "\n".join(report)


def main(argv):
    refusal = interpreter_refusal()
    if refusal is not None:
        print(
            f"verify-signata-bundle.py: refusing to run -- {refusal}. Invoke it "
            "as `python3 verify-signata-bundle.py <path-to-bundle>`. This is a "
            "refusal to run, not a verdict about any bundle.",
            file=sys.stderr,
        )
        return EXIT_NO_INTERPRETER

    args = argv[1:]
    key_source = None
    if "--key-source" in args:
        index = args.index("--key-source")
        if index + 1 >= len(args):
            print(__doc__.strip(), file=sys.stderr)
            return EXIT_UNREADABLE
        key_source = args[index + 1]
        del args[index:index + 2]
    if len(args) != 1:
        print(__doc__.strip(), file=sys.stderr)
        return EXIT_UNREADABLE

    try:
        code, text = check(args[0], key_source=key_source)
    except Finding as finding:
        print(f"Bundle finding: {finding}.")
        return EXIT_FINDING
    except Unreadable as problem:
        print(f"Could not read bundle: {problem}.", file=sys.stderr)
        return EXIT_UNREADABLE

    print(text)
    return code


if __name__ == "__main__":
    sys.exit(main(sys.argv))
