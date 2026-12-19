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
check crash-loop.jsonl    0 "Chain intact: 7 entries verified (1-7)"
check closed-session.jsonl 0 "Chain intact: 8 entries verified (1-8)"
check one-earlier.jsonl   0 "Chain intact: 5 entries verified (1-5)"

# Format 2.5's `remoteCommand` entries, run through a verifier that has never
# heard of them. This is the check that turns the format's own rule -- a
# verifier that does not recognise a kind must still verify the chain -- from
# an assertion into a demonstration. The verifier is byte-identical to the one
# that predates the kind; if this line ever needs a code change to pass, the
# additive-over-2.4 claim in the format document is false.
check remote-commands.jsonl 0 "Chain intact: 5 entries verified (1-5)"

# Format 2.6's three additions, one sample each, through the same verifier and
# for the same reason the line above exists. Eight new kinds and six new
# detail members between them, and this tool reads not one of them: it keys off
# `kind` and reads only `detail.sessionID` and `detail.keyID`. If any of these
# three ever needs a code change to pass, the format document's
# additive-over-2.5 claim is false.
check bluetooth-and-power.jsonl 0 "Chain intact: 7 entries verified (1-7)"
check evidence-entries.jsonl   0 "Chain intact: 7 entries verified (1-7)"
check interval-capture.jsonl   0 "Chain intact: 9 entries verified (1-9)"

# Format 2.7's `launch` cause, and an `armed` entry ahead of its own run's
# `sessionStarted`. The verifier reads neither `cause` nor that order.
check launch-armed.jsonl       0 "Chain intact: 5 entries verified (1-5)"

# Format 2.8's `organization` cause, on `armed` and on `settingChanged`.
check organization.jsonl       0 "Chain intact: 5 entries verified (1-5)"

# Format 2.9's `evidenceUploaded`, another kind this verifier has never heard of.
check evidence-uploaded.jsonl  0 "Chain intact: 7 entries verified (1-7)"

# The hash chain here is fully intact -- every prev matches. What's wrong is
# structural, not cryptographic: the chainHeadSigned entry names a keyID no
# signingKeyIntroduced entry ever introduced. Checkable with no OpenSSL and
# no key material, and one of the few things that still notices an edit to
# the otherwise-unprotected newest entry's claimed signing key.
check head-key-not-introduced.jsonl 1 \
    "Chain intact (1-2), but entry 2 (chainHeadSigned) names keyID 'deadbeefdeadbeef', which no earlier signingKeyIntroduced entry in this log introduces."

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
#
# Pinned as the whole line rather than a fragment, because the README quotes
# the whole line. A fragment match would let the tail be reworded while this
# suite stayed green and the README went quietly stale -- which is the exact
# failure this file exists to prevent.
#
# No session ID in it, on purpose: the note mirrors the app's own verdict,
# which reports only whether the log's final session is open, not who it was.
open_session_note="Note: the log ended while Signata was still running. The final session was started and never closed, so that run was terminated without the chance to record its own end -- a force quit, a crash, or a power cut. The chain itself is unaffected."

if ! $PYTHON verify-signata-log.py samples/open-session.jsonl | grep -qxF "$open_session_note"; then
    echo "FAIL open-session.jsonl: the unterminated-session note did not match"
    echo "  expected: $open_session_note"
    echo "  actual:   $($PYTHON verify-signata-log.py samples/open-session.jsonl | sed -n 2p)"
    failures=$((failures + 1))
else
    echo "ok   open-session.jsonl -> notes the unterminated session"
fi

# A log with a crash loop -- several sessions in a row, none of them closed --
# must still lead with the same one-sentence headline about the final session,
# and demote the earlier ones to a count rather than naming all of them. This
# is the exact case that used to dump every unclosed session's UUID into the
# output; the fix is that it doesn't, and this pins that.
#
# Pinned as a whole-block equality, not three independent greps: order is the
# entire editorial point (headline first, count second, unprotected-head
# caveat last), and independent greps for membership don't pin order. A
# fragment-level check would stay green even if the two notes swapped places,
# or if the caveat moved above them -- either of which would leave this
# suite passing while README.md's quoted block went stale.
crash_loop_earlier_note="Note: 2 earlier runs ended without recording their own end -- a force quit, a crash, or a power cut each time."
head_caveat="Note: the newest entry is not covered by any later link, so an edit to it is not detectable here."

expected_crash_loop="$(printf '%s\n%s\n%s\n%s\n' \
    "Chain intact: 7 entries verified (1-7)" "$open_session_note" \
    "$crash_loop_earlier_note" "$head_caveat")"

if [ "$($PYTHON verify-signata-log.py samples/crash-loop.jsonl)" != "$expected_crash_loop" ]; then
    echo "FAIL crash-loop.jsonl: output did not match the expected block"
    echo "  expected:"
    echo "$expected_crash_loop" | sed 's/^/    /'
    echo "  actual:"
    $PYTHON verify-signata-log.py samples/crash-loop.jsonl | sed 's/^/    /'
    failures=$((failures + 1))
elif $PYTHON verify-signata-log.py samples/crash-loop.jsonl | grep -q "AAAAAAAA-0001\|BBBBBBBB-0002"; then
    # Guards a different property than the block equality above: even a
    # correctly ordered, correctly worded count must not leak an identifier.
    echo "FAIL crash-loop.jsonl: named an earlier session's identifier"
    failures=$((failures + 1))
else
    echo "ok   crash-loop.jsonl -> headline plus a count, no identifiers, in order"
fi

# The regression for DEF-02, and the shape no sample covered until now: a log
# whose final session closed cleanly, with force quits earlier in its history.
#
# Both halves matter. The headline must not fire -- claiming this log "ended
# while Signata was still running" is the false statement DEF-02 was filed on.
# But the count must still fire: a verifier that answers a wrong question by
# going silent has traded a wrong answer for a missing one, and the two
# earlier runs in this file are real history a reader should be told about.
#
# Also a whole-block equality, for the same reason as crash-loop above: this
# is the one sample where the headline is absent altogether, so it is also
# the one where accidentally emitting it in the wrong place is easiest to miss
# with fragment-only assertions.
expected_closed_session="$(printf '%s\n%s\n%s\n' \
    "Chain intact: 8 entries verified (1-8)" "$crash_loop_earlier_note" "$head_caveat")"

if [ "$($PYTHON verify-signata-log.py samples/closed-session.jsonl)" != "$expected_closed_session" ]; then
    echo "FAIL closed-session.jsonl: output did not match the expected block"
    echo "  expected:"
    echo "$expected_closed_session" | sed 's/^/    /'
    echo "  actual:"
    $PYTHON verify-signata-log.py samples/closed-session.jsonl | sed 's/^/    /'
    failures=$((failures + 1))
else
    echo "ok   closed-session.jsonl -> counts earlier runs, makes no claim about the ending"
fi

# The shape no sample covered before this pass: a log ending cleanly with
# exactly *one* abandoned run behind it -- the singular branch in
# describe_open_sessions(), reachable only when `earlier == 1`. Pinned as a
# full block for the same reason as the two samples above.
one_earlier_note="Note: 1 earlier run ended without recording its own end -- a force quit, a crash, or a power cut."

expected_one_earlier="$(printf '%s\n%s\n%s\n' \
    "Chain intact: 5 entries verified (1-5)" "$one_earlier_note" "$head_caveat")"

if [ "$($PYTHON verify-signata-log.py samples/one-earlier.jsonl)" != "$expected_one_earlier" ]; then
    echo "FAIL one-earlier.jsonl: output did not match the expected block"
    echo "  expected:"
    echo "$expected_one_earlier" | sed 's/^/    /'
    echo "  actual:"
    $PYTHON verify-signata-log.py samples/one-earlier.jsonl | sed 's/^/    /'
    failures=$((failures + 1))
else
    echo "ok   one-earlier.jsonl -> singular earlier-run note, no headline"
fi

# A log with no session entries at all must stay silent about both. The
# converse assertion for the headline already exists above; this is its twin
# for the count, and without it the count could start firing on every log.
if $PYTHON verify-signata-log.py samples/intact.jsonl | grep -q "earlier run"; then
    echo "FAIL intact.jsonl: reported earlier unclosed runs in a log with no session entries"
    failures=$((failures + 1))
else
    echo "ok   intact.jsonl -> no earlier-runs count"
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
