#!/usr/bin/env python3
"""Verify the integrity of a Signata event log.

Standalone by design: this depends only on the Python standard library and
never loads Signata code. A tamper-evidence claim that can only be checked
by the program making the claim is not a claim anyone should accept.

Usage:
    verify-signata-log.py <path-to-security-events.jsonl>

Exit codes:
    0  chain intact, or the log predates chaining
    1  chain broken, or entries are missing
    2  the log could not be read

A log that ends while Signata was still running is reported as an extra line
and still exits 0. That is a finding about the recording, not about the chain.
"""

import hashlib
import json
import sys

GENESIS_PREV = "0" * 64


def sha256_hex(line: str) -> str:
    """Hash a stored line exactly as it appears on disk.

    Hashing the literal bytes rather than a re-encoding of the parsed value is
    deliberate: any re-encoding would have to agree byte-for-byte with the
    writer, and a disagreement would look identical to tampering.
    """
    return hashlib.sha256(line.encode("utf-8")).hexdigest()


def open_sessions(records):
    """Session IDs that were started and never closed, oldest first, plus
    whether the *last* one started is among them.

    Signata writes a sessionStarted when it launches and a sessionEnded when
    it quits gracefully, paired by detail.sessionID. A force quit, a panic and
    a power cut write nothing at all -- there is no code executing to write
    it -- so a session left open is the trace a run leaves when it was cut
    short.

    A log can accumulate more than one of these. Every session that ends
    without a graceful quit leaves its start unpaired, and nothing later in
    the file ever closes it -- the next launch gets a new session ID, not the
    old one. Crashes and force quits do this in the field; in Signata's own
    development, so does every test run that launches and kills the app. A
    long-lived log can carry a count of these that says nothing about its
    integrity.

    final_open answers a narrower question than "is anything open": whether
    the run the log actually ended on -- the most recent session started --
    is the one still unclosed. That is the one still-open session a reader
    holding this file right now can act on; the rest are history.

    Assumes session IDs are unique within the file, which is how Signata
    writes them -- a fresh UUID per launch, never reused. A hand-edited or
    hand-built log that repeats one is outside what this walk was designed
    to read correctly.
    """
    still_open = []
    latest_started = None

    for record in records:
        detail = record.get("detail")
        if not isinstance(detail, dict):
            detail = {}
        session_id = detail.get("sessionID")

        kind = record.get("kind")
        if kind == "sessionStarted":
            still_open.append(session_id)
            latest_started = session_id
        elif kind == "sessionEnded" and session_id is not None:
            if session_id in still_open:
                still_open.remove(session_id)

    final_open = bool(still_open) and still_open[-1] == latest_started
    return still_open, final_open


def describe_open_sessions(still_open, final_open):
    """The session notes for a log, or None if it has nothing to report.

    Two independent observations, and keeping them independent is the point.

    The headline -- the log's final session never closed -- is about how this
    file ends, and it is the one a reader holding the file can act on. It
    names no identifier: a real log carries dozens of these, and the question
    is what happened, not which UUID it happened to.

    The count is about the file's history: earlier runs that also never
    recorded an end. It is reported as a number rather than a list for the
    same reason, and it is reported whether or not the headline fires. An
    earlier version returned early when the final session had closed, which
    suppressed the count on exactly the logs where it was the only thing left
    to say -- a log ending in a graceful quit with ninety force quits behind
    it read as though nothing had ever gone wrong.

    Deliberately phrased as an observation about the recording rather than as
    a defect. It carries no exit code of its own: a run that was killed is
    exactly what these entries exist to make visible, and reporting one as a
    broken chain would tell the reader the opposite of the truth.
    """
    lines = []

    if final_open:
        lines.append(
            "Note: the log ended while Signata was still running. The final "
            "session was started and never closed, so that run was terminated "
            "without the chance to record its own end -- a force quit, a crash, "
            "or a power cut. The chain itself is unaffected."
        )

    # The final session is in still_open only when it is the open one, so it
    # is discounted here rather than filtered out of the list upstream --
    # open_sessions() reports what it found, and the reporting layer decides
    # which of those the reader is being told about.
    earlier = len(still_open) - (1 if final_open else 0)

    if earlier == 1:
        lines.append(
            "Note: 1 earlier run ended without recording its own end -- a "
            "force quit, a crash, or a power cut."
        )
    elif earlier > 1:
        lines.append(
            f"Note: {earlier} earlier runs ended without recording their own "
            "end -- a force quit, a crash, or a power cut each time."
        )

    return "\n".join(lines) if lines else None


def verify(lines):
    """Return (exit_code, human_readable_verdict)."""
    entries = [line for line in lines if line.strip()]

    pre_chain = 0
    chained = 0
    first_seq = None
    previous_seq = None
    previous_line = None
    records = []

    for line in entries:
        try:
            record = json.loads(line)
        except json.JSONDecodeError:
            record = {}
        if isinstance(record, dict):
            records.append(record)

        seq = record.get("seq")
        prev = record.get("prev")

        if seq is None or prev is None:
            # Unchained lines are only legitimate as history written before
            # chaining existed. One appearing after the chain starts means an
            # entry was inserted or the log was edited.
            if previous_seq is None:
                pre_chain += 1
                continue
            return 1, f"Chain broken at entry {previous_seq + 1}: unchained entry after the chain started"

        if previous_seq is None:
            if prev != GENESIS_PREV:
                return 1, f"Chain broken at entry {seq}: first chained entry does not start from genesis"
            first_seq = seq
        else:
            if seq != previous_seq + 1:
                return 1, f"Entries missing between {previous_seq} and {seq}"
            if prev != sha256_hex(previous_line):
                return 1, f"Chain broken at entry {seq}: does not follow from entry {previous_seq}"

        previous_seq = seq
        previous_line = line
        chained += 1

    if chained == 0:
        if pre_chain:
            return 0, f"Chain not started: {pre_chain} entries predate tamper-evident logging"
        return 0, "No events"

    verdict = f"Chain intact: {chained} entries verified ({first_seq}-{previous_seq})"
    if pre_chain:
        verdict += f", {pre_chain} earlier entries predate the chain"

    # Session pairing is reported only once the chain has verified. A broken
    # chain is the larger finding and the entries cannot be trusted to say
    # anything about sessions anyway.
    still_open, final_open = open_sessions(records)
    session_note = describe_open_sessions(still_open, final_open)
    if session_note:
        verdict += "\n" + session_note

    verdict += (
        "\nNote: the newest entry is not covered by any later link, so an edit "
        "to it is not detectable here."
    )
    return 0, verdict


def main(argv):
    if len(argv) != 2:
        print(__doc__.strip(), file=sys.stderr)
        return 2

    try:
        with open(argv[1], "r", encoding="utf-8") as handle:
            lines = handle.read().split("\n")
    except OSError as error:
        print(f"Could not read log: {error}", file=sys.stderr)
        return 2

    code, verdict = verify(lines)
    print(verdict)
    return code


if __name__ == "__main__":
    sys.exit(main(sys.argv))
