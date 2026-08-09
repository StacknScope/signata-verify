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
    """Session IDs that were started and never closed, oldest first.

    Signata writes a sessionStarted when it launches and a sessionEnded when
    it quits gracefully, paired by detail.sessionID. A force quit, a panic and
    a power cut write nothing at all -- there is no code executing to write
    it -- so a session left open is the trace a run leaves when it was cut
    short.
    """
    still_open = []

    for record in records:
        detail = record.get("detail")
        if not isinstance(detail, dict):
            detail = {}
        session_id = detail.get("sessionID")

        kind = record.get("kind")
        if kind == "sessionStarted":
            still_open.append(session_id)
        elif kind == "sessionEnded" and session_id is not None:
            if session_id in still_open:
                still_open.remove(session_id)

    return still_open


def describe_open_sessions(still_open):
    """The note for a log that ends mid-session, or None if none does.

    Deliberately phrased as an observation about the recording rather than as
    a defect. It carries no exit code of its own: a run that was killed is
    exactly what this entry exists to make visible, and reporting it as a
    broken chain would tell the reader the opposite of the truth.
    """
    if not still_open:
        return None

    if len(still_open) == 1:
        named = still_open[0] or "with no recorded identifier"
        subject = f"Session {named} was started and never closed"
    else:
        named = ", ".join(session or "unidentified" for session in still_open)
        subject = f"{len(still_open)} sessions were started and never closed: {named}"

    return (
        "Note: the log ended while Signata was still running. "
        f"{subject}, so that run was terminated without the chance to record "
        "its own end -- a force quit, a crash, or a power cut. The chain "
        "itself is unaffected."
    )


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
    session_note = describe_open_sessions(open_sessions(records))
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
