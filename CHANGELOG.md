# Changelog

Changes to the verifiers in this repository.

The log and licence **formats** version separately, in
[`docs/event-log-format.md`](docs/event-log-format.md#versioning) and
[`docs/license-format.md`](docs/license-format.md). A change here alters what
a tool *prints*; a change there alters what a log or licence *is*. Nothing in
this file has ever changed the second kind.

Exit codes have never changed: `0` for an intact chain, a pre-chain-only log,
or an empty log (`No events`); `1` for a broken chain, missing entries, or (as
of the entry below) a `chainHeadSigned` entry naming a key this log never
introduces; `2` when the log can't be read, and also when the tool is invoked
with the wrong number of arguments (it prints its own usage and exits `2`
without ever opening a file — a different reason for the same code, not an
inconsistency). Session state has never affected them and does not now.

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
