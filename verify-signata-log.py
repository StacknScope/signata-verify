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


def verify(lines):
    """Return (exit_code, human_readable_verdict)."""
    entries = [line for line in lines if line.strip()]

    pre_chain = 0
    chained = 0
    first_seq = None
    previous_seq = None
    previous_line = None

    for line in entries:
        try:
            record = json.loads(line)
        except json.JSONDecodeError:
            record = {}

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
