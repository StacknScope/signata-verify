#!/usr/bin/env bash
#
# Checks the verifier against the sample logs and asserts the exact output the
# README documents. A README that quotes output nobody checks goes stale
# silently, and stale output in a repository about verification is a bad look.
#
# Usage: ./test-samples.sh

set -u
cd "$(dirname "$0")"

PYTHON="${PYTHON:-python3}"
failures=0

check() {
    local file="$1"
    local want_code="$2"
    local want_line="$3"

    local output
    local code
    output="$($PYTHON verify-signata-log.py "samples/$file" 2>&1)"
    code=$?

    local first_line
    first_line="$(printf '%s\n' "$output" | head -1)"

    if [ "$code" != "$want_code" ]; then
        echo "FAIL $file: exit code $code, expected $want_code"
        failures=$((failures + 1))
        return
    fi

    if [ "$first_line" != "$want_line" ]; then
        echo "FAIL $file: output did not match"
        echo "  expected: $want_line"
        echo "  actual:   $first_line"
        failures=$((failures + 1))
        return
    fi

    echo "ok   $file -> $first_line"
}

check intact.jsonl       0 "Chain intact: 10 entries verified (1-10)"
check tampered.jsonl     1 "Chain broken at entry 5: does not follow from entry 4"
check truncated.jsonl    1 "Entries missing between 3 and 8"
check open-session.jsonl 0 "Chain intact: 10 entries verified (1-10)"

# The intact log must also carry the caveat about the newest entry. It is the
# one limitation a reader is most likely to miss, so the tool states it every
# time it succeeds, and that should not regress quietly either.
if ! $PYTHON verify-signata-log.py samples/intact.jsonl | grep -q "newest entry is not covered"; then
    echo "FAIL intact.jsonl: missing the unprotected-head caveat"
    failures=$((failures + 1))
else
    echo "ok   intact.jsonl -> states the unprotected-head caveat"
fi

# A log that ends mid-session must say so, and must still exit 0. The exit code
# is asserted above: an open session is a finding about the recording, not a
# broken chain, and conflating the two would make a force quit look like
# tampering.
if ! $PYTHON verify-signata-log.py samples/open-session.jsonl | grep -q "ended while Signata was still running"; then
    echo "FAIL open-session.jsonl: missing the unterminated-session note"
    failures=$((failures + 1))
else
    echo "ok   open-session.jsonl -> notes the unterminated session"
fi

# The converse, and the reason the note is worth trusting: a log whose sessions
# all closed must not carry it.
if $PYTHON verify-signata-log.py samples/intact.jsonl | grep -q "ended while Signata was still running"; then
    echo "FAIL intact.jsonl: reported an unterminated session that is not there"
    failures=$((failures + 1))
else
    echo "ok   intact.jsonl -> no unterminated-session note"
fi

# A path that does not exist is a read failure, not a verdict about integrity.
$PYTHON verify-signata-log.py samples/does-not-exist.jsonl >/dev/null 2>&1
if [ $? != 2 ]; then
    echo "FAIL missing file: expected exit code 2"
    failures=$((failures + 1))
else
    echo "ok   missing file -> exit 2"
fi

if [ "$failures" != 0 ]; then
    echo
    echo "$failures check(s) failed"
    exit 1
fi

echo
echo "All checks passed."
