# Signata Sealed Evidence Format

**Version 1. Status: stable as of 2026-12-18.**

An organization can have its Macs send it copies of the photographs and
screenshots Signata took. Each copy is sealed on the Mac to a key only the
organization holds. This document specifies the sealed file and the recovery file
completely enough to open one without Signata, its dashboard, or us.

[`open-signata-evidence.html`](../open-signata-evidence.html) does it in a
browser with the network off.

## The sealed file

```
encapsulated key (65 bytes) || ciphertext
```

This is [HPKE](https://www.rfc-editor.org/rfc/rfc9180) single-shot encryption in
base mode:

| Part | Value |
| --- | --- |
| KEM | DHKEM(P-256, HKDF-SHA256), `0x0010` |
| KDF | HKDF-SHA256, `0x0001` |
| AEAD | AES-256-GCM, `0x0002` |
| `info` | the ASCII bytes `signata-evidence:v1` |
| `aad` | empty |

A new sender key is made for every file, so the Mac cannot open what it sealed.

## What is inside

```
log line || 0x0A || image
```

- **log line** is the `evidenceCaptured` entry for this image, exactly as it is in
  the Mac's log. See [`event-log-format.md`](event-log-format.md#evidence-in-the-chain).
  It never contains the byte `0x0A`.
- **image** is everything after the first `0x0A`: JPEG if the entry's
  `detail.evidenceKind` is `cameraPhoto`, PNG if it is `screenshot`.

## Checking it

1. The SHA-256 of **image** must equal `detail.evidenceDigest` in the log line. If
   not, the file was changed between being captured and being sealed.
2. The SHA-256 of **log line** is that entry's hash. The dashboard received the
   hash when the entry was reported, before the image. If the two match, the image
   is the one the Mac recorded at the time.

**What this does not prove.** Base mode does not authenticate the sender: anyone
with the public key can seal a file. Check 1 alone therefore only shows that a file
agrees with itself. Check 2 is what ties it to a Mac, and it relies on the
dashboard's record. Neither shows that what the camera saw was real.

## The recovery file

JSON, made by the organization's own browser and never sent anywhere:

| Field | Meaning |
| --- | --- |
| `format` | `signata-evidence-key/1` |
| `keyID` | SHA-256 of the public key as 65 uncompressed bytes, lowercase hex |
| `privateKey` | The P-256 private key as a JSON Web Key |
| `organization`, `createdAt`, `warning` | For people. A program must not rely on them. |

Work out `keyID` from `privateKey` rather than trusting the field. Signata and the
dashboard show its first 16 characters as the key's fingerprint.

Anyone with this file can open every image sealed to its key. If it is lost,
nobody can.

## Samples

`samples/evidence.sealed` was sealed by Apple's CryptoKit and opens with
`samples/evidence-key.json`. Its content is a short piece of text rather than a
picture. `./test-evidence-samples.sh` opens it with the page's own code.
