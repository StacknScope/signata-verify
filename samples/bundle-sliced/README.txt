Signata export bundle
=====================

A snapshot of one Mac's Signata event log and the evidence files present when this bundle was made. Entries can fail to reach the log, and this bundle does not show what is missing.

This bundle begins after the entry that introduced the signing key, so the head signature cannot be checked from the bundle alone; the manifest names the key.

What is here
------------

  manifest.json          a list of everything in this folder
  security-events.jsonl  the event log, exactly as it was on the Mac
  evidence/              the photographs and screenshots it records
  README.txt             this note

How to check it
---------------

The checker is a small open-source program. It is not made by, and does
not need, the application that wrote this folder.

  https://github.com/StacknScope/signata-verify

Download it, then run this from inside this folder:

  python3 /path/to/verify-signata-bundle.py .

It reads the log, re-computes the fingerprint of every file here, and
compares the two. It reports what it compared.

What a clean result means
-------------------------

It means every line in the log follows from the line before it, and
every evidence file here still has the fingerprint the log recorded when
it was captured.

It does not mean this is everything that happened. A line can fail to
reach the log, and there is no second attempt — so a missing entry is
not a statement that nothing occurred. It also does not establish which
Mac produced this folder, or who was using it.

Evidence files come in three kinds here, counted separately in
manifest.json: files that are present, items the log records as deleted
and whose file is therefore gone, and items captured before Signata
recorded fingerprints at all. A fourth line in manifest.json, apart from
those three, counts files that could not be read when this bundle was
made.
