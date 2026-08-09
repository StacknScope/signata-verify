# Changelog

Changes to the verifiers in this repository.

The log and licence **formats** version separately, in
[`docs/event-log-format.md`](docs/event-log-format.md#versioning) and
[`docs/license-format.md`](docs/license-format.md). A change here alters what
a tool *prints*; a change there alters what a log or licence *is*. Nothing in
this file has ever changed the second kind.

Exit codes have never changed: `0` intact or pre-chain only, `1` broken or
entries missing, `2` unreadable. Session state has never affected them and
does not now.

## 2026-08-09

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

### Added

- `samples/crash-loop.jsonl` — three sessions in a row, none closed.
- `samples/closed-session.jsonl` — the same crash loop followed by a clean
  shutdown. The shape that separates the two notes, and the one no sample
  covered while the defects above were live.

## 2026-08-08

Initial publication of `verify-signata-log.py` and
`verify-signata-license.sh`, with the log and licence format specifications
and the sample logs and licences they are checked against.
