#!/bin/bash
# Opens the sealed sample with the code inside open-signata-evidence.html, so a
# change to that page that breaks opening cannot pass unnoticed.
#
# Needs Node 20 or newer. Opening evidence does not: that takes only a browser.
set -euo pipefail
cd "$(dirname "$0")"

module=$(mktemp -d)
trap 'rm -rf "$module"' EXIT
sed -n '/^\/\/ BEGIN evidence-crypto.js$/,/^\/\/ END evidence-crypto.js$/p' open-signata-evidence.html > "$module/page.mjs"

MODULE="$module/page.mjs" node --input-type=module -e '
import { readFileSync } from "node:fs";
const { readRecoveryFile, openEvidence, makeKey, CannotOpen } = await import(process.env.MODULE);
const check = (name, isRight) => {
  console.log(`${isRight ? "ok  " : "FAIL"} ${name}`);
  if (!isRight) process.exitCode = 1;
};
const refuses = (sealed, key) => openEvidence(sealed, key, null).then(() => false, (error) => error instanceof CannotOpen);

const sealed = new Uint8Array(readFileSync("samples/evidence.sealed"));
const file = readFileSync("samples/evidence-key.json", "utf8");
const key = await readRecoveryFile(file);
check("the key fingerprint matches the recovery file", key.keyID === JSON.parse(file).keyID);

const opened = await openEvidence(sealed, key, null);
check("the sample opens", new TextDecoder().decode(opened.image).startsWith("not really a picture"));
check("its image matches its log entry", opened.isUnchanged && opened.entry.seq === 1);

const damaged = sealed.slice();
damaged[damaged.length - 1] ^= 1;
check("a changed file is refused", await refuses(damaged, key));
const other = await readRecoveryFile((await makeKey("Other")).recoveryFile);
check("another key is refused", await refuses(sealed, other));
'

# The page promises it cannot reach the network. This is what keeps it true.
if grep -q "default-src 'none'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; img-src blob:; form-action 'none'" open-signata-evidence.html; then
  echo "ok   the page forbids itself the network"
else
  echo "FAIL the page's network rule changed"
  exit 1
fi
