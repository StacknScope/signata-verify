#!/usr/bin/env bash
#
# Checks the bundle checker against the sample bundles and asserts the exact
# output docs/export-bundle-format.md documents. Same reasoning as
# test-samples.sh: a document that quotes output nobody checks goes stale
# silently, and stale output in a repository about verification is a bad look.
#
# The second half of this file is different in kind from the first, and
# deliberately so. Every case below the "what a bundle cannot get away with"
# banner is an attack that a draft of this checker passed: it is built here,
# from a published sample, by the smallest change that produces it, and pinned
# to the exit code and message that now close it. A check that is not exercised
# by something that used to defeat it is a check nobody can trust.
#
# Usage: ./test-bundle-samples.sh

set -u
cd "$(dirname "$0")"

PYTHON="${PYTHON:-python3}"
BUNDLE="$PYTHON verify-signata-bundle.py"
failures=0

work="$(mktemp -d)" || { echo "could not create a temporary directory"; exit 2; }
trap 'rm -rf "$work"' EXIT

check() {
    local label="$1" want_code="$2" want_line="$3"; shift 3

    local output code first_line
    output="$("$@" 2>&1)"
    code=$?
    first_line="$(printf '%s\n' "$output" | head -1)"

    if [ "$code" != "$want_code" ]; then
        echo "FAIL $label: exit code $code, expected $want_code"
        echo "  output:   $first_line"
        failures=$((failures + 1))
        return
    fi
    if [ "$first_line" != "$want_line" ]; then
        echo "FAIL $label: output did not match"
        echo "  expected: $want_line"
        echo "  actual:   $first_line"
        failures=$((failures + 1))
        return
    fi
    echo "ok   $label -> $first_line"
}

want_says() {
    local label="$1" fragment="$2"; shift 2
    if ! "$@" 2>&1 | grep -qF "$fragment"; then
        echo "FAIL $label: output did not contain: $fragment"
        failures=$((failures + 1))
    else
        echo "ok   $label"
    fi
}

want_silent_about() {
    local label="$1" fragment="$2"; shift 2
    if "$@" 2>&1 | grep -qF "$fragment"; then
        echo "FAIL $label: output contained: $fragment"
        failures=$((failures + 1))
    else
        echo "ok   $label"
    fi
}

# A copy of a published sample, in the scratch directory, for one case to
# mutate. Attacks are built rather than shipped: the smallest change that
# produces one is more legible than a folder of near-identical fixtures, and it
# cannot drift away from the sample it was cut from.
derive() {
    local name="$1" base="$2"
    rm -rf "$work/$name"
    cp -R "samples/$base" "$work/$name"
    printf '%s' "$work/$name"
}

# Rewrites a bundle's manifest.json through a Python expression over `m`.
edit_manifest() {
    local dir="$1" program="$2"
    $PYTHON - "$dir" <<PY
import json, sys, pathlib
p = pathlib.Path(sys.argv[1]) / "manifest.json"
m = json.loads(p.read_text())
$program
p.write_text(json.dumps(m, indent=2, sort_keys=True))
PY
}

# ===========================================================================
# The four samples, pinned by exit code and first line
# ===========================================================================

check "clean" 0 "Bundle checked: signata-export/1" \
    $BUNDLE samples/bundle-clean

# One byte of one evidence file, changed after the export. The finding is
# against the *chain's* digest -- the manifest's own sha256 for that file still
# says what the file used to be, and a checker that compared the file to the
# manifest instead would find nothing wrong with either.
check "altered" 1 \
    "Bundle finding: evidence/D2B8E541-0C63-4F19-9E72-5A1B3D84C6F0.png does not match the digest the log records for it (log e374ac36f7b58e8fc65a265550d3977afa22eea49ccb9fb3e5278e5b6e257773, file 43671377c333787c8ae88cbb92ed9403847990f42086573651a9e942ecc26c9a)." \
    $BUNDLE samples/bundle-altered

# A contiguous range, reported as a stated slice and not as entries missing.
check "sliced" 0 "Bundle checked: signata-export/1" \
    $BUNDLE samples/bundle-sliced

# A pre-2.6 evidence item, still on disk, with no digest anywhere and no chain
# entry -- the shape the reference exporter produces on any Mac that has ever
# run a 1.4-era build. A draft of this checker exited 1 on it.
check "unchained" 0 "Bundle checked: signata-export/1" \
    $BUNDLE samples/bundle-unchained

# ===========================================================================
# What each verdict has to say, beyond its first line
# ===========================================================================

want_says "clean -> names the signed head and the entries after it" \
    "signed at entry 8; 3 entries after it are chain-linked only" \
    $BUNDLE samples/bundle-clean

# The head's own digest, against the bundle's own bytes. Two copies of one
# claim agreeing with each other is not a check.
want_says "clean -> checks the head digest against the covered entry" \
    "its digest against this bundle's own entry 8" \
    $BUNDLE samples/bundle-clean

want_says "clean -> counts the files and the standings separately" \
    "2 files re-hashed; 2 matching the log; 1 recorded deleted" \
    $BUNDLE samples/bundle-clean

# verify-signata-log.py says this every time it succeeds, and a bundle is where
# a recipient is least able to learn it any other way. A draft dropped every
# line of that verdict but the first.
want_says "clean -> carries the log verifier's own newest-entry caveat" \
    "the newest entry is not covered by any later link" \
    $BUNDLE samples/bundle-clean

want_says "clean -> states that a clean result is not a completeness claim" \
    "not a statement that nothing happened" \
    $BUNDLE samples/bundle-clean

want_says "unchained -> re-hashes the file and says there is nothing to compare" \
    "3 files re-hashed; 2 matching the log; 1 recorded deleted; 1 captured before digests existed (nothing to compare)" \
    $BUNDLE samples/bundle-unchained

want_says "sliced -> reports the range as stated, not as entries missing" \
    "Chain intact: 6 entries verified (6-11), a stated slice of 1-11" \
    $BUNDLE samples/bundle-sliced

want_says "sliced -> names the orphaned head signature" \
    "orphaned head signature: this bundle begins after the entry that introduced the signing key (keyID eeed3a91477a59ee)" \
    $BUNDLE samples/bundle-sliced

want_says "sliced -> says the orphan is not a finding" \
    "Not a finding: the cut did this, not an edit." \
    $BUNDLE samples/bundle-sliced

want_silent_about "sliced -> never says entries are missing" \
    "missing" \
    $BUNDLE samples/bundle-sliced

want_says "sliced -> carries the writer's orphan sentence in README.txt" \
    "cannot be checked from the bundle alone" \
    cat samples/bundle-sliced/README.txt

want_says "sliced -> reports the source ends as stated, not as checked" \
    "is stated by the writer and cannot be checked from inside a slice" \
    $BUNDLE samples/bundle-sliced

want_says "sliced + key source -> completes the head check and names the path" \
    "orphaned by the slice; checked against the key introduced in samples/bundle-clean/security-events.jsonl, found by the keyID the manifest states" \
    $BUNDLE samples/bundle-sliced --key-source samples/bundle-clean/security-events.jsonl

want_says "altered -> names the file rather than the bundle" \
    "evidence/D2B8E541-0C63-4F19-9E72-5A1B3D84C6F0.png" \
    $BUNDLE samples/bundle-altered

# ===========================================================================
# The layering the whole design rests on
# ===========================================================================
#
# For a whole log the bundle checker does not carry its own chain walk: it
# imports verify-signata-log.py and reports what that returns. If these two
# lines ever disagree, the composition claim in docs/export-bundle-format.md is
# false. (A slice is walked here, with two named relaxations; that is stated in
# the document and in walk_slice()'s docstring rather than glossed over.)
bundle_log_line="$($BUNDLE samples/bundle-clean | sed -n 2p | sed 's/^  log      //')"
published_log_line="$($PYTHON verify-signata-log.py samples/bundle-clean/security-events.jsonl | head -1)"

if [ "$bundle_log_line" != "$published_log_line" ]; then
    echo "FAIL composition: the bundle checker's log line is not the published verifier's"
    echo "  bundle:    $bundle_log_line"
    echo "  published: $published_log_line"
    failures=$((failures + 1))
else
    echo "ok   composition -> the log line is verify-signata-log.py's own"
fi

# And the converse, which is why walk_slice() exists at all: the published log
# verifier refuses a legitimate slice, correctly, because a whole log's first
# chained entry must start from genesis and a slice's cannot.
$PYTHON verify-signata-log.py samples/bundle-sliced/security-events.jsonl >/dev/null 2>&1
if [ $? != 1 ]; then
    echo "FAIL slice premise: the published log verifier no longer refuses a slice"
    failures=$((failures + 1))
else
    echo "ok   slice premise -> the published log verifier refuses a slice, as documented"
fi

# ===========================================================================
# What a bundle cannot get away with
#
# Every case below defeated a draft of this checker. Each is built from a
# published sample by the smallest change that produces it.
# ===========================================================================

# --- the chain is the authority, and it is enumerated ----------------------
#
# A row removed, its file removed, and the count decremented to agree. The
# manifest is internally perfect; the log records a capture the manifest has
# no row for. This is not only an adversary's move -- the index these rows come
# from is unchained and unlocked, and losing one produces this bundle.
a="$(derive a1-dropped-row bundle-clean)"
rm "$a/evidence/D2B8E541-0C63-4F19-9E72-5A1B3D84C6F0.png"
edit_manifest "$a" 'm["evidence"] = [r for r in m["evidence"] if not r["evidenceID"].startswith("D2B8")]
m["counts"]["filesIncluded"] = 1'
check "attack: a captured item with no manifest row" 1 \
    "Bundle finding: the log records an evidenceCaptured entry for D2B8E541-0C63-4F19-9E72-5A1B3D84C6F0 at entry 6 and the manifest carries no row for it; an item the chain records cannot be absent from the index that claims to list what is here." \
    $BUNDLE "$a"

# --- the signature has to anchor these bytes -------------------------------
#
# Entry 4 rewritten, every prev from entry 5 on recomputed, and the genuine
# chainHeadSigned entry left exactly as the machine wrote it. verify-signata-log.py
# says the chain is intact -- it is -- and verify-signata-head.sh says the
# signature is valid -- it is. Neither opens the entry the signature names, and
# the published format says so outright. This tool is the first that holds both
# at once, so it is the one that has to compare them.
a="$(derive a2-rewritten-under-head bundle-clean)"
$PYTHON - "$a" <<'PY'
import hashlib, json, pathlib, sys
p = pathlib.Path(sys.argv[1]) / "security-events.jsonl"
lines = p.read_text().split("\n")[:-1]
r = json.loads(lines[3]); r["context"]["machineName"] = "Someone-Elses-Mac"
lines[3] = json.dumps(r, sort_keys=True, separators=(",", ":"))
for i in range(4, len(lines)):
    r = json.loads(lines[i])
    r["prev"] = hashlib.sha256(lines[i - 1].encode()).hexdigest()
    lines[i] = json.dumps(r, sort_keys=True, separators=(",", ":"))
data = ("\n".join(lines) + "\n").encode()
p.write_bytes(data)
q = pathlib.Path(sys.argv[1]) / "manifest.json"
m = json.loads(q.read_text())
m["log"]["sha256"] = hashlib.sha256(data).hexdigest()
m["log"]["byteCount"] = len(data)
q.write_text(json.dumps(m, indent=2, sort_keys=True))
PY
want_says "attack premise: the published tools both pass the rewritten log" \
    "Chain intact: 11 entries verified (1-11)" \
    $PYTHON verify-signata-log.py "$a/security-events.jsonl"
want_says "attack premise: and the signature over it still verifies" \
    "VALID: the chain head is signed by the key introduced at entry 1." \
    ./verify-signata-head.sh "$a/security-events.jsonl"
check "attack: the log rewritten under a genuine signature" 1 \
    "Bundle finding: the signed head says entry 8 had digest 6f798931475435215f1ef9d547cb2dff89b99e354d3158c4468a80c81f4ad4a0, and that entry in this bundle hashes to b4f932707864dbc5b6f4a8c596d2331a4f3fb93ea017fbe75ea49f0f5ec73326; the signature is over a line this log no longer carries." \
    $BUNDLE "$a"

# --- a standing the bundle's own log disproves -----------------------------
a="$(derive a18-unchained-contradicts-chain bundle-clean)"
rm "$a/evidence/C1A7F430-9B52-4E08-8D61-4F0A2C93B7E5.jpg"
edit_manifest "$a" 'for r in m["evidence"]:
    if r["evidenceID"].startswith("C1A7"):
        for k in ("file", "sha256", "byteCount", "capturedAtSeq", "eventID"): r.pop(k, None)
        r["standing"] = "unchained"
m["counts"]["filesIncluded"] = 1
m["counts"]["unchained"] = 1'
check "attack: unchained on an item the chain gave a digest" 1 \
    "Bundle finding: evidence row C1A7F430-9B52-4E08-8D61-4F0A2C93B7E5 states unchained -- captured before digests existed -- and the log carries an evidenceDigest for it." \
    $BUNDLE "$a"

# --- a row's file is that row's file ---------------------------------------
a="$(derive a8-wrong-archive-path bundle-clean)"
edit_manifest "$a" 'first, second = m["evidence"][0], m["evidence"][1]
first["file"], second["file"] = second["file"], first["file"]
first["sha256"], second["sha256"] = second["sha256"], first["sha256"]
first["byteCount"], second["byteCount"] = second["byteCount"], first["byteCount"]'
check "attack: two rows naming each other's files" 1 \
    "Bundle finding: evidence row C1A7F430-9B52-4E08-8D61-4F0A2C93B7E5 names 'evidence/D2B8E541-0C63-4F19-9E72-5A1B3D84C6F0.png', which is not that item's own path; a file named for one item and rowed under another attributes it to the wrong recorded capture." \
    $BUNDLE "$a"

a="$(derive a11b-traversal bundle-clean)"
mv "$a/evidence/C1A7F430-9B52-4E08-8D61-4F0A2C93B7E5.jpg" "$a/../outside-photo.jpg"
edit_manifest "$a" 'm["evidence"][0]["file"] = "../outside-photo.jpg"'
check "attack: a row hashing a file outside the bundle" 1 \
    "Bundle finding: evidence row C1A7F430-9B52-4E08-8D61-4F0A2C93B7E5 names '../outside-photo.jpg'; this format names evidence files evidence/<evidenceID> with the source file's extension, and nothing else." \
    $BUNDLE "$a"

# --- the orphan condition is derived, not read -----------------------------
a="$(derive a12-orphan-understated bundle-sliced)"
edit_manifest "$a" 'm["chainHead"]["headSignatureIsOrphanedByTheSlice"] = False'
check "attack: the orphan flag cleared on a slice that orphans the head" 1 \
    "Bundle finding: the manifest's chainHead.headSignatureIsOrphanedByTheSlice is false and this tool derived true from the bundle's own content." \
    $BUNDLE "$a"

# --- declaring a range is not an exemption from the genesis rule -----------
a="$(derive a9-genesis-claims-slice bundle-clean)"
edit_manifest "$a" 'm["log"]["range"] = {"firstSeq": 1, "lastSeq": 11,
                     "statedSourceFirstSeq": 1, "statedSourceLastSeq": 4000}'
check "attack: a whole log declaring itself a slice" 0 \
    "Bundle checked: signata-export/1" \
    $BUNDLE "$a"
want_says "attack: ... is still held to the genesis rule, and says so" \
    "held to the genesis rule like any whole log's" \
    $BUNDLE "$a"
want_silent_about "attack: ... and does not claim a prev it can check is unknown" \
    "the fingerprint of a line that is not here" \
    $BUNDLE "$a"

$PYTHON - "$a" <<'PY'
import json, pathlib, sys
p = pathlib.Path(sys.argv[1]) / "security-events.jsonl"
lines = p.read_text().split("\n")[:-1]
r = json.loads(lines[0]); r["prev"] = "f" * 64
lines[0] = json.dumps(r, sort_keys=True, separators=(",", ":"))
p.write_bytes(("\n".join(lines) + "\n").encode())
PY
check "attack: ... and a false genesis in one is still a finding" 1 \
    "Bundle finding: chain broken at entry 1: this bundle's log begins at seq 1 and its first entry does not start from genesis; declaring a range does not exempt it from that rule." \
    $BUNDLE "$a"

# --- the counts mean what the document says --------------------------------
a="$(derive count-disagrees bundle-sliced)"
edit_manifest "$a" 'm["counts"]["filesIncluded"] = 1'
check "attack: filesIncluded that does not count the files" 1 \
    "Bundle finding: the manifest's counts.filesIncluded is 1 and this tool found 2 evidence files in the bundle." \
    $BUNDLE "$a"

# --- two rows for one item -------------------------------------------------
a="$(derive duplicate-row bundle-clean)"
edit_manifest "$a" 'm["evidence"].append(dict(m["evidence"][0]))
m["counts"]["filesIncluded"] = 3'
check "attack: one item, two rows" 1 \
    "Bundle finding: evidence row C1A7F430-9B52-4E08-8D61-4F0A2C93B7E5 appears more than once." \
    $BUNDLE "$a"

# --- a file for an item the log records as deleted -------------------------
a="$(derive deleted-but-present bundle-clean)"
cp "$a/evidence/C1A7F430-9B52-4E08-8D61-4F0A2C93B7E5.jpg" \
   "$a/evidence/E3C9F652-1D74-4A2B-8F83-6B2C4E95D701.jpg"
check "attack: a file present for a recorded deletion" 1 \
    "Bundle finding: evidence/E3C9F652-1D74-4A2B-8F83-6B2C4E95D701.jpg is in the bundle and its row states recordedDeleted, which means no file." \
    $BUNDLE "$a"

# --- a coversSeq that is not a number --------------------------------------
a="$(derive garbage-covers-seq bundle-clean)"
$PYTHON - "$a" <<'PY'
import hashlib, json, pathlib, sys
p = pathlib.Path(sys.argv[1]) / "security-events.jsonl"
lines = p.read_text().split("\n")[:-1]
r = json.loads(lines[8]); r["detail"]["coversSeq"] = "eight"
lines[8] = json.dumps(r, sort_keys=True, separators=(",", ":"))
for i in range(9, len(lines)):
    r = json.loads(lines[i])
    r["prev"] = hashlib.sha256(lines[i - 1].encode()).hexdigest()
    lines[i] = json.dumps(r, sort_keys=True, separators=(",", ":"))
data = ("\n".join(lines) + "\n").encode(); p.write_bytes(data)
q = pathlib.Path(sys.argv[1]) / "manifest.json"; m = json.loads(q.read_text())
m["log"]["sha256"] = hashlib.sha256(data).hexdigest(); m["log"]["byteCount"] = len(data)
q.write_text(json.dumps(m, indent=2, sort_keys=True))
PY
check "attack: a coversSeq no arithmetic can read" 1 \
    'Bundle finding: the chainHeadSigned entry'"'"'s detail.coversSeq is "eight", which is not a decimal sequence number.' \
    $BUNDLE "$a"

# --- the note a person reads and the file a machine reads ------------------
a="$(derive statement-buried bundle-clean)"
$PYTHON - "$a" <<'PY'
import json, pathlib, sys
d = pathlib.Path(sys.argv[1])
m = json.loads((d / "manifest.json").read_text())
text = (d / "README.txt").read_text()
(d / "README.txt").write_text(text.replace(m["statement"] + "\n", "", 1) + "\n" + m["statement"] + "\n")
PY
check "attack: the statement moved below the contents heading" 1 \
    "Bundle finding: the manifest's statement appears in README.txt only below the contents heading; it is what a reader is meant to read first." \
    $BUNDLE "$a"

# --- a whole log whose head names a key it never introduces ----------------
#
# The published verifier's own verdict, in the published verifier's own casing.
# A draft lowercased it, publishing `chainheadsigned` and `signingkeyintroduced`
# from the one tool whose claim is that it repeats what the log verifier said.
a="$(derive a17-whole-log-no-key bundle-clean)"
$PYTHON - "$a" <<'PY'
import hashlib, json, pathlib, sys
p = pathlib.Path(sys.argv[1]) / "security-events.jsonl"
lines = p.read_text().split("\n")[:-1]
r = json.loads(lines[0]); r["kind"] = "armed"; r["detail"] = {"cause": "user"}
lines[0] = json.dumps(r, sort_keys=True, separators=(",", ":"))
for i in range(1, len(lines)):
    r = json.loads(lines[i])
    r["prev"] = hashlib.sha256(lines[i - 1].encode()).hexdigest()
    lines[i] = json.dumps(r, sort_keys=True, separators=(",", ":"))
p.write_bytes(("\n".join(lines) + "\n").encode())
PY
want_says "attack: a head naming a key nothing introduces, in the published casing" \
    "entry 9 (chainHeadSigned) names keyID 'eeed3a91477a59ee', which no earlier signingKeyIntroduced entry in this log introduces" \
    $BUNDLE "$a"

# --- an operator's wrong key file is not an accusation ---------------------
#
# A log introducing the manifest's keyID with a different, genuine P-256 key --
# samples/head-valid.txt's, which this repository already publishes. The head
# will not verify against it. That is a fact about the file the operator named,
# and turning it into a finding about the evidence is the one thing this path
# must not do.
sed 's/"keyID":"5412aae8c09494a1"/"keyID":"eeed3a91477a59ee"/' \
    <(head -1 samples/head-valid.txt) > "$work/wrong-key-source.jsonl"
check "attack: a --key-source holding the wrong key" 0 \
    "Bundle checked: signata-export/1" \
    $BUNDLE samples/bundle-sliced --key-source "$work/wrong-key-source.jsonl"
want_says "attack: ... and it says whose file was wrong" \
    "the head signature did not verify against it" \
    $BUNDLE samples/bundle-sliced --key-source "$work/wrong-key-source.jsonl"

# --- a standing from a later revision --------------------------------------
#
# The Versioning section promises that a revision naming further standings
# keeps signata-export/1 and that a checker must tolerate what it does not
# know. A draft exited 2 on one, which cannot be published beside that promise.
a="$(derive a15-unknown-standing bundle-clean)"
edit_manifest "$a" 'm["evidence"][0]["standing"] = "fileWithChainEntryAndSomethingNew"'
check "attack: a standing this format has not named yet" 0 \
    "Bundle checked: signata-export/1" \
    $BUNDLE "$a"
want_says "attack: ... reported as unknown rather than guessed at" \
    'states standing "fileWithChainEntryAndSomethingNew", which this tool does not know' \
    $BUNDLE "$a"

# --- the unchained spelling that names its file ----------------------------
#
# The reference exporter omits `file` on an unchained row while copying the
# file anyway; a writer that names it is equally correct and both must pass.
a="$(derive a10b-unchained-names-its-file bundle-unchained)"
edit_manifest "$a" 'for r in m["evidence"]:
    if r["evidenceID"].startswith("F4D0"):
        r["file"] = "evidence/F4D0A763-2E85-4B3C-9A94-7C3D5FA6E812.jpg"
        r["sha256"] = "a2f32f2fcb2ee1b0613b56cd749b2ca27c51b92207a2c34728fec31b66ffe042"
        r["byteCount"] = 33'
check "attack: an unchained row that does name its file" 0 \
    "Bundle checked: signata-export/1" \
    $BUNDLE "$a"

# --- the residual this format publishes rather than hides ------------------
#
# `unreadableAtExport` is uncheckable by design (D33): nothing in a bundle can
# confirm or contradict "the exporting Mac could not open this file." A writer
# can therefore use it to drop a file the log records. This must exit 0 -- the
# alternative is calling every genuine I/O error tampering -- and the tool has
# to say plainly that nothing here checked it.
a="$(derive a19-unreadable-hides-a-drop bundle-clean)"
rm "$a/evidence/C1A7F430-9B52-4E08-8D61-4F0A2C93B7E5.jpg"
edit_manifest "$a" 'for r in m["evidence"]:
    if r["evidenceID"].startswith("C1A7"):
        for k in ("file", "sha256", "byteCount", "capturedAtSeq", "eventID"): r.pop(k, None)
        r["standing"] = "unreadableAtExport"
m["counts"]["filesIncluded"] = 1
m["counts"]["unreadableAtExport"] = 1'
check "residual: unreadableAtExport can hide a dropped file" 0 \
    "Bundle checked: signata-export/1" \
    $BUNDLE "$a"
want_says "residual: ... and the tool says nothing here can check it" \
    "Nothing in this bundle can confirm or contradict that, by design" \
    $BUNDLE "$a"

# --- a stated source range the bundle's own bytes refute -------------------
#
# What a slice was cut from is a claim, and almost all of it is uncheckable.
# Two parts are not: a source cannot have begun after this slice's first entry
# or ended before its last one, because those entries are here and their `seq`
# values were chain-verified a moment ago.
a="$(derive N1a-source-ends-early bundle-sliced)"
edit_manifest "$a" 'm["log"]["range"]["statedSourceLastSeq"] = 7'
check "attack: a source log said to end before the slice does" 1 \
    "Bundle finding: the manifest declares a source log that ends at seq 7, before this slice's own last entry at seq 11; a cut cannot end after what it was cut from." \
    $BUNDLE "$a"

# --- a door out of the folder ----------------------------------------------
#
# A symlink at exactly the path the layout rule predicts, pointing at
# byte-identical content outside the bundle. Every digest matches the chain and
# the manifest agrees with everything -- about a file that is not here. The
# consequence is not theoretical: the same folder, with no byte in it changed,
# gives a different verdict when the target outside it changes, which is the
# opposite of what a snapshot is for.
printf 'camera photo placeholder\n' > "$work/outside-identical.jpg"
a="$(derive N5-symlink-out bundle-clean)"
rm "$a/evidence/C1A7F430-9B52-4E08-8D61-4F0A2C93B7E5.jpg"
ln -s "$work/outside-identical.jpg" "$a/evidence/C1A7F430-9B52-4E08-8D61-4F0A2C93B7E5.jpg"
check "attack: an evidence file that is a link out of the bundle" 1 \
    "Bundle finding: evidence/C1A7F430-9B52-4E08-8D61-4F0A2C93B7E5.jpg is a symbolic link, and a bundle is a folder of regular files; what a link resolves to is not in this bundle and can change without a byte here changing." \
    $BUNDLE "$a"

# --- the same door, narrower ------------------------------------------------
#
# A hard link at the expected path to a file outside the bundle. It is a
# regular file by every type test there is -- POSIX has no separate type for
# one and realpath resolves it to itself -- so the symlink rule does not reach
# it. What gives it away is the second name on the inode, and what it costs is
# the same: an edit through the other name changes this bundle's verdict with
# no byte in this folder changed. Signata's own exporter copies bytes and
# writes atomically, so it can never produce one.
printf 'camera photo placeholder\n' > "$work/outside-hardlink.jpg"
a="$(derive H1-hardlink-out bundle-clean)"
rm "$a/evidence/C1A7F430-9B52-4E08-8D61-4F0A2C93B7E5.jpg"
ln "$work/outside-hardlink.jpg" "$a/evidence/C1A7F430-9B52-4E08-8D61-4F0A2C93B7E5.jpg"
check "attack: an evidence file with a second name outside the bundle" 1 \
    "Bundle finding: evidence/C1A7F430-9B52-4E08-8D61-4F0A2C93B7E5.jpg has more than one name on this volume; what the other name holds can change without a byte here changing, and a bundle is a folder of regular files with one name each." \
    $BUNDLE "$a"

# --- the same door, one directory up ---------------------------------------
#
# The rule above is about the folder, not about one subfolder of it. A symlink
# at manifest.json is the same door over the file that indexes everything else,
# and a symlink at evidence/ moves the whole set of hashed files outside the
# bundle at once. Both were reachable until this tool read its own top level.
cp samples/bundle-clean/manifest.json "$work/outside-manifest.json"
a="$(derive top-level-symlinked-manifest bundle-clean)"
rm "$a/manifest.json"
ln -s "$work/outside-manifest.json" "$a/manifest.json"
check "attack: a manifest that is a link out of the bundle" 1 \
    "Bundle finding: manifest.json is a symbolic link, and a bundle is a folder of regular files; what a link resolves to is not in this bundle and can change without a byte here changing." \
    $BUNDLE "$a"

rm -rf "$work/outside-evidence"
a="$(derive top-level-symlinked-evidence bundle-clean)"
mv "$a/evidence" "$work/outside-evidence"
ln -s "$work/outside-evidence" "$a/evidence"
check "attack: an evidence directory that is a link out of the bundle" 1 \
    "Bundle finding: evidence is a symbolic link, and a bundle is a folder; what a link resolves to is not in this bundle and can change without a byte here changing." \
    $BUNDLE "$a"

# --- a line the chain walk would never see ----------------------------------
#
# A blank line appended to the log, with the manifest's sha256 and byteCount
# updated so every other check agrees. verify-signata-log.py filters blank
# lines before it walks, which is the right forgiving behaviour for a log on a
# recipient's disk and the wrong one for a bundle: this is a file whose every
# byte is covered by a digest, written in one go by a program whose own slicer
# refuses a source containing a blank line. Pinned on both paths, because the
# whole-log path delegates to the published walk and inherits its forgiveness.
blank_line_bundle() {
    $PYTHON - "$1" <<'BLANK'
import hashlib, json, pathlib, sys
d = pathlib.Path(sys.argv[1])
p = d / "security-events.jsonl"
data = p.read_bytes() + b"\n"
p.write_bytes(data)
q = d / "manifest.json"
m = json.loads(q.read_text())
m["log"]["sha256"] = hashlib.sha256(data).hexdigest()
m["log"]["byteCount"] = len(data)
q.write_text(json.dumps(m, indent=2, sort_keys=True))
BLANK
}

a="$(derive B1-blank-line-whole bundle-clean)"
blank_line_bundle "$a"
check "attack: a blank line in a whole log, manifest updated to match" 1 \
    "Bundle finding: line 12 of security-events.jsonl is blank; every line of a bundle's log is an entry, and a line the chain walk does not see is a line nothing in this bundle has read." \
    $BUNDLE "$a"

a="$(derive B1b-blank-line-sliced bundle-sliced)"
blank_line_bundle "$a"
check "attack: the same blank line in a slice" 1 \
    "Bundle finding: line 7 of security-events.jsonl is blank; every line of a bundle's log is an entry, and a line the chain walk does not see is a line nothing in this bundle has read." \
    $BUNDLE "$a"

# --- a spelling the filesystem forgives and this format does not -----------
#
# On the default macOS filesystem a row naming `.png` opens an entry spelled
# `.PNG` without complaint, and the format's "must be exactly" quietly stops
# being true. Not a substitution vector on that filesystem -- two entries
# differing only by case cannot coexist there -- but a bundle that verifies on
# one filesystem and not on another is not a bundle anyone can rely on.
a="$(derive N3-case-only-extension bundle-clean)"
mv "$a/evidence/D2B8E541-0C63-4F19-9E72-5A1B3D84C6F0.png" \
   "$a/evidence/D2B8E541-0C63-4F19-9E72-5A1B3D84C6F0.PNG"
check "attack: a manifest path differing from the folder only in case" 1 \
    "Bundle finding: evidence row D2B8E541-0C63-4F19-9E72-5A1B3D84C6F0 names 'evidence/D2B8E541-0C63-4F19-9E72-5A1B3D84C6F0.png', which the folder spells 'D2B8E541-0C63-4F19-9E72-5A1B3D84C6F0.PNG'; the spelling is exact, and a filesystem that ignores the difference is not this format agreeing to." \
    $BUNDLE "$a"

# ===========================================================================
# What a checker ignores, and what it refuses -- the same at every level
# ===========================================================================
#
# A folder a person has opened is a folder an operating system has written to.
# One Finder session -- open the bundle, open evidence/ -- leaves a .DS_Store
# in both, and a copy through a filesystem without extended attributes leaves
# an AppleDouble ._name beside each file that had them. A draft of this checker
# never listed the top level at all, so the same file was silently fine there
# and "no manifest row accounts for it" one directory down: an untouched bundle
# reported as tampered with, and the answer differing between two subfolders of
# the same folder.
a="$(derive D38-finder-debris bundle-clean)"
touch "$a/.DS_Store" "$a/._manifest.json" "$a/evidence/.DS_Store" \
      "$a/evidence/._D2B8E541-0C63-4F19-9E72-5A1B3D84C6F0.png"
mkdir "$a/__MACOSX"
touch "$a/__MACOSX/._manifest.json"
check "debris: a bundle that has been opened in Finder and unzipped" 0 \
    "Bundle checked: signata-export/1" \
    $BUNDLE "$a"

# Ignored is not the same as unnoticed. A recipient is entitled to know the
# folder held something the verdict does not cover, and which -- including the
# contents of __MACOSX/, named once by the directory that holds them.
want_says "debris -> names every entry it ignored, at both levels" \
    "5 entries ignored by name as operating-system debris, neither read nor counted: .DS_Store, ._manifest.json, __MACOSX/, evidence/.DS_Store, evidence/._D2B8E541-0C63-4F19-9E72-5A1B3D84C6F0.png" \
    $BUNDLE "$a"

want_silent_about "debris -> never reports Finder's leavings as tampering" \
    "no manifest row accounts" \
    $BUNDLE "$a"

# Ignored is not the same as invisible either. A file one level inside an
# ignored directory, named for an item the manifest rows, is the one thing a
# notice that exists so nobody is surprised must not render as an empty folder.
# Its bytes are still read by nothing here -- listing a name is not opening a
# file -- and the notice says both halves.
a="$(derive D38-macosx-impersonation bundle-clean)"
mkdir "$a/__MACOSX"
printf 'not the photograph the chain recorded\n' \
    > "$a/__MACOSX/C1A7F430-9B52-4E08-8D61-4F0A2C93B7E5.jpg"
touch "$a/__MACOSX/._manifest.json"
check "debris: __MACOSX holding a file named like real evidence" 0 \
    "Bundle checked: signata-export/1" \
    $BUNDLE "$a"

want_says "debris -> says what an ignored directory holds, and what it impersonates" \
    "__MACOSX/ holds 2 entries, 1 of them named like evidence/C1A7F430-9B52-4E08-8D61-4F0A2C93B7E5.jpg. Nothing inside an ignored directory is read, hashed or covered by any digest." \
    $BUNDLE "$a"

# And the other half of the same rule, which is what makes ignoring three names
# safe: everything else unnamed is a finding, at both levels. A second checker
# that drew the line anywhere else would disagree with this one about identical
# bytes, which is the failure a format exists to prevent.
a="$(derive D38-extra-file bundle-clean)"
printf 'a note to self\n' > "$a/notes.txt"
check "attack: an unnamed file at the top level" 1 \
    "Bundle finding: notes.txt is at the top level of this bundle and this format names no such entry; a bundle holds manifest.json, security-events.jsonl, evidence/ and README.txt, and nothing else that is not ignored by name." \
    $BUNDLE "$a"

a="$(derive D38-extra-directory bundle-clean)"
mkdir "$a/extras"
printf 'and one more\n' > "$a/extras/notes.txt"
check "attack: an unnamed directory at the top level" 1 \
    "Bundle finding: extras/ is at the top level of this bundle and this format names no such entry; a bundle holds manifest.json, security-events.jsonl, evidence/ and README.txt, and nothing else that is not ignored by name." \
    $BUNDLE "$a"

# The rule the three ignored names are the only exception to. A file planted in
# evidence/ is exactly what the manifest exists to rule out, and it stays a
# finding whatever else this section now forgives.
a="$(derive D38-planted-evidence bundle-clean)"
printf 'a photograph nobody rowed\n' > "$a/evidence/99999999-9999-4999-8999-999999999999.jpg"
check "attack: an unnamed file inside evidence/" 1 \
    "Bundle finding: evidence/99999999-9999-4999-8999-999999999999.jpg is in the bundle and no manifest row accounts for it." \
    $BUNDLE "$a"

# ===========================================================================
# A bundle with nothing to put in evidence/
# ===========================================================================
#
# Every recorded item deleted before the export, so no row carries a file and
# there is nothing for the folder to hold. Built by appending an evidenceDeleted
# entry for each of the two surviving items to bundle-clean's log, re-chained
# and re-hashed, which is the only honest way to reach a bundle whose every row
# is a recorded deletion. The directory's absence and an empty directory are
# the same bundle to a checker, and neither is a finding.
all_deleted_bundle() {
    $PYTHON - "$1" <<'DELETED'
import hashlib, json, pathlib, shutil, sys
d = pathlib.Path(sys.argv[1])
p = d / "security-events.jsonl"
lines = p.read_text().split("\n")[:-1]
template = json.loads(lines[7])          # the evidenceDeleted entry at seq 8
for n, item in enumerate(("C1A7F430-9B52-4E08-8D61-4F0A2C93B7E5",
                          "D2B8E541-0C63-4F19-9E72-5A1B3D84C6F0"), start=12):
    r = dict(template)
    r["seq"] = n
    r["id"] = f"A5E1C230-000A-4000-8000-0000000000{n:02d}"
    r["occurredAt"] = f"2026-08-22T07:44:0{n - 12}Z"
    r["detail"] = {"cause": "retention", "evidenceID": item}
    r["prev"] = hashlib.sha256(lines[-1].encode()).hexdigest()
    lines.append(json.dumps(r, sort_keys=True, separators=(",", ":")))
data = ("\n".join(lines) + "\n").encode()
p.write_bytes(data)
shutil.rmtree(d / "evidence")
q = d / "manifest.json"
m = json.loads(q.read_text())
m["log"].update(sha256=hashlib.sha256(data).hexdigest(), byteCount=len(data),
                entryCount=13, lastSeq=13)
m["chainHead"]["entriesAfterSignedHead"] = 5
m["evidence"] = [{"cause": "retention", "evidenceID": r["evidenceID"],
                  "evidenceKind": r["evidenceKind"],
                  "standing": "recordedDeleted"} for r in m["evidence"]]
m["counts"] = {"filesIncluded": 0, "recordedDeleted": 3, "unchained": 0,
               "unreadableAtExport": 0, "withoutCaptureEntry": 0}
q.write_text(json.dumps(m, indent=2, sort_keys=True))
DELETED
}

absent="$(derive evidence-absent bundle-clean)"
all_deleted_bundle "$absent"
check "evidence: no evidence directory, every row a recorded deletion" 0 \
    "Bundle checked: signata-export/1" \
    $BUNDLE "$absent"

want_says "evidence: ... and counts no files without inventing a standing" \
    "0 files re-hashed; 0 matching the log; 3 recorded deleted" \
    $BUNDLE "$absent"

empty="$(derive evidence-empty bundle-clean)"
all_deleted_bundle "$empty"
mkdir "$empty/evidence"
check "evidence: an empty evidence directory" 0 \
    "Bundle checked: signata-export/1" \
    $BUNDLE "$empty"

# The rule itself, rather than two verdicts that happen to agree: an absent
# directory is an empty one, so the two bundles say the same thing line for
# line. A checker that noticed the difference would be reporting a filesystem
# detail as though a bundle had changed.
if [ "$($BUNDLE "$absent")" != "$($BUNDLE "$empty")" ]; then
    echo "FAIL evidence: an absent evidence/ and an empty one do not read alike"
    failures=$((failures + 1))
else
    echo "ok   evidence -> an absent evidence/ and an empty one read alike"
fi

# What is not legal: a row naming a file with no folder to hold it. The absence
# is only ever legal because nothing claimed to be in there.
a="$(derive evidence-absent-but-rowed bundle-clean)"
rm -rf "$a/evidence"
check "attack: a row naming a file with no evidence directory" 1 \
    "Bundle finding: evidence/C1A7F430-9B52-4E08-8D61-4F0A2C93B7E5.jpg is named by the manifest and is not in the bundle." \
    $BUNDLE "$a"

# ===========================================================================
# The ways a bundle can be unreadable rather than wrong
# ===========================================================================

check "missing bundle" 2 \
    'Could not read bundle: "samples/bundle-does-not-exist" is not a readable directory.' \
    $BUNDLE samples/bundle-does-not-exist

# A bundleFormat this tool does not know is a refusal, not a verdict. Unlike an
# unknown `standing`: the format identifier governs how everything else is
# read, so guessing at it is guessing at all of it.
a="$(derive unknown-format bundle-clean)"
sed 's|"signata-export/1"|"signata-export/99"|' samples/bundle-clean/manifest.json > "$a/manifest.json"
check "unknown format" 2 \
    "Could not read bundle: this bundle states bundleFormat 'signata-export/99'; this tool knows 'signata-export/1' and refuses to guess at another." \
    $BUNDLE "$a"

if [ "$failures" != 0 ]; then
    echo
    echo "$failures check(s) failed"
    exit 1
fi

echo
echo "All checks passed."
