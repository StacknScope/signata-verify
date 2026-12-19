# Signata Event Log Format

**Version 2.9. Status: stable as of 2026-12-18.**

Each version in the 2.x line is additive over the one before it: each names
further `kind` values and optional fields, and none of them change anything
about `seq`, `prev`, or how a line is hashed. A verifier written against
version 1 verifies a version 2.9 log correctly and reports the same verdict
about its integrity. See [Versioning](#versioning).

This document specifies Signata's tamper-evident event log completely enough
to implement an independent verifier. A reference implementation ships in
[`verify-signata-log.py`](../verify-signata-log.py) and depends only on the
Python standard library.

> A tamper-evidence claim that can only be checked by the program making the
> claim is not a claim anyone should accept. That is why this document and the
> standalone verifier exist.

## Location

```
~/Library/Containers/com.stacknscope.Signata/Data/Library/Application Support/Signata/security-events.jsonl
```

Unsandboxed builds use `~/Library/Application Support/Signata/` directly.

## File shape

JSON Lines: one JSON object per line, UTF-8, `\n`-separated. Blank lines are
ignored. The file is append-only in normal operation; Signata never rewrites
an existing line.

## Entry fields

| Field | Type | Required | Meaning |
| --- | --- | --- | --- |
| `id` | UUID string | yes | Unique event identifier |
| `occurredAt` | ISO-8601 string | yes | When the event happened |
| `kind` | string | yes | Event kind (see below) |
| `summary` | string | yes | Human-readable description |
| `context` | object | yes | Machine context; all members optional |
| `evidenceIDs` | array of UUID strings | yes | Linked evidence items |
| `seq` | integer | chained entries only | Position in the chain, starting at 1 |
| `prev` | 64-char lowercase hex | chained entries only | SHA-256 of the previous line |
| `detail` | object | no | Structured payload for the entries below; absent otherwise |

`context` members, all optional: `batteryPercent` (integer), `wifiSSID`
(string), `machineName` (string), `userName` (string), `wakeReason` (string).

Signata writes every UUID string here — `id`, the members of `evidenceIDs`, and
the UUID-typed `detail` members below — as Foundation emits it, uppercase
hexadecimal and hyphenated, and a verifier compares them byte for byte rather
than case-folding.

A verifier must tolerate unknown fields and unknown `kind` values. Only `seq`
and `prev` matter for integrity.

## Event kinds

**What happened to the Mac.** These describe the machine, and are the entries
version 1 of this document specified:

`didWake`, `willSleep`, `screenLocked`, `screenUnlocked`, `usbAttached`,
`usbDetached`, `volumeMounted`, `volumeUnmounted`, `displayAdded`,
`displayRemoved`, `audioOutputChanged`.

**What happened to Signata.** Added in version 2. Signata records its own
state changes into the same chain, so that switching the app off leaves an
entry rather than merely leaving a gap:

| `kind` | Meaning |
| --- | --- |
| `armed` | Protection was turned on |
| `disarmed` | Protection was turned off |
| `settingChanged` | A named setting changed value |
| `sessionStarted` | Signata began running |
| `sessionEnded` | Signata stopped running, gracefully |
| `entitlementChanged` | The licence state changed — a trial ended, a licence was activated |
| `logReadFailed` | This log existed at launch but could not be read |
| `logWriteFailed` | One or more writes to this log reported failure during an earlier run — **added in version 2.3** |

`logReadFailed` deserves a word, because its absence would be the misleading
case. A failed read and an empty log look identical to a program asking "what
history is there?" — nothing comes back either way. Without this entry, "I
cannot read your history" and "you have no history" would render the same. It
is written before anything else at launch, and its `detail.outcome` is
`unreadable`.

`logWriteFailed` is its mirror image, added in version 2.3, and it is written
at the **next** launch rather than at the moment of failure — an entry saying
"this log could not be written" cannot be written to the log that has just
refused a write. It names the run whose writes failed, how many failed, when
the first and last of them did, and the kind of the last one. Its
`detail.outcome` is `unwritable`. The full definition, and the rule a verifier
author must follow on meeting one, are in [Failed writes](#failed-writes) —
read that rule before treating one of these entries as an explanation for
anything.

**What happened to the chain itself.** Added in version 2.1, and written by a
release only on a hand disarm — see the note at the head of
[Chain-head anchoring](#chain-head-anchoring) for exactly when they appear and
why their absence is normal. They close part of the gap described in
[What the chain does and does not prove](#what-the-chain-does-and-does-not-prove):

| `kind` | Meaning |
| --- | --- |
| `signingKeyIntroduced` | The public key Signata will sign chain heads with was recorded |
| `chainHeadSigned` | The chain head — the newest entry at the time — was signed |

Both are ordinary chained entries, with an ordinary `seq` and `prev` like any
other. Full mechanics, including the exact bytes a signature covers, are in
[Chain-head anchoring](#chain-head-anchoring) below.

**What happened when someone tried to switch Signata off.** Added in version
2.2. Signata can optionally require the device owner's authentication —
Touch ID, Apple Watch, or the login password — before protection stops or
before what it records changes. Each such challenge is recorded:

| `kind` | Meaning |
| --- | --- |
| `authorizationChallenged` | Authentication was demanded before a protected action, and this is what happened |

Also an ordinary chained entry. Its `detail` vocabulary — which action was
guarded, and how the challenge ended — is in
[Authorization challenges](#authorization-challenges) below, and it is worth
reading before treating one of these entries as evidence of anything.

**What happened when a command arrived from off the machine.** Added in
version 2.5. Signata can optionally accept `arm` and `disarm` commands from
the owner's own messaging channel. Every such command is recorded, and the
refusals are the entries that matter:

| `kind` | Meaning |
| --- | --- |
| `remoteCommand` | A command arrived from the owner's channel, and this is what happened to it |

An ordinary chained entry. Its `detail` vocabulary is in
[Remote commands](#remote-commands) below.

**Possession of the channel's credential is not authority.** A command
carries a time-based one-time code verified against a secret that never
travels the channel, so an entry with `outcome: refused` and
`refusalReason: invalidCode` means someone could post to the channel and
could not produce a code. That is the most valuable line this kind writes.
Read [Remote commands](#remote-commands) before treating any of these
entries as evidence — in particular before reading an `accepted` one as
evidence of anything at all.

**What happened to the machine's physical surroundings.** Added in
version 2.6. Two signals a person standing at the Mac produces and a
remote attacker does not:

| `kind` | Meaning |
| --- | --- |
| `bluetoothPaired` | A Bluetooth device gained a pairing with this Mac |
| `bluetoothUnpaired` | A Bluetooth device's pairing with this Mac was removed |
| `powerAdapterAttached` | The Mac began drawing power from its adapter |
| `powerAdapterDetached` | The Mac stopped drawing power from its adapter |

All four are ordinary chained entries, with an ordinary `seq` and `prev`,
and none of them carries a `detail` object.

**`bluetoothPaired` is not a connection.** Signata does not record
Bluetooth connections or reconnections at all — not recorded and
suppressed, not collected. Headphones returning to range produce nothing.
A verifier author must not read the absence of these entries as evidence
that no Bluetooth device was near the Mac; it is evidence only that no
bond was created or removed while Signata was running.

**`powerAdapterAttached` and `powerAdapterDetached` describe the power
source, not the battery.** A battery charging or draining across any
number of percentage points produces no entry. Only a change of the
*providing source* does.

Pairing state is read by polling, not by notification: macOS publishes no
pairing notification, only connect and disconnect. A change is recorded only when two
consecutive readings agree on it, so a pairing that both begins and reverses
before its confirming reading is recorded in **neither direction** — the
absence of a pair/unpair couple is not evidence the pairing never happened —
and a real change lands one reading late. Pairings
that change while Signata is not running are invisible — the paired set is
re-baselined at launch rather than compared against the last run. Absence
is not evidence.

**What happened to the evidence Signata captured.** Added in version 2.6.
Evidence Mode writes camera photographs and screenshots to disk; these
kinds are how the chain records that it did, that one was later removed, and that
a copy was sent to the organization that manages the Mac:

| `kind` | Meaning |
| --- | --- |
| `evidenceCaptured` | An evidence file was written, and this is the fingerprint of its bytes |
| `evidenceDeleted` | An evidence file was deleted, and this is what deleted it |
| `evidenceUploaded` | A sealed copy reached the organization that manages this Mac. Added in version 2.9 |

All are ordinary chained entries. Their `detail` vocabulary is in
[Evidence in the chain](#evidence-in-the-chain) below, along with the rule
that a digest this log claims for itself is a claim rather than a check
anyone can re-perform.

**What happened while Signata was photographing on an interval.** Added in
version 2.6. Evidence Mode can optionally capture on a fixed interval rather
than only when something happens, and each run of that is bracketed:

| `kind` | Meaning |
| --- | --- |
| `intervalCaptureStarted` | A capture run began, at the cadence the entry names |
| `intervalCaptureStopped` | That capture run ended |

Both are ordinary chained entries. What they carry, what is deliberately not
in them, and why the absence of either proves nothing, are in
[Interval capture](#interval-capture) below.

**A verifier that does not recognise a kind must still verify the chain.**
These are ordinary chained entries with ordinary `seq` and `prev` fields. A
reader that has never heard of `entitlementChanged` still hashes the line and
checks the link, and should report the chain intact if it is. Treating an
unknown kind as a defect would mean every verifier breaks the day Signata
records something new, which is the opposite of what publishing this format
is for.

## The `detail` object

`detail` carries the structured payload for the entries above. Every member is
optional and every member is a string.

| Field | Meaning | Values |
| --- | --- | --- |
| `setting` | On `settingChanged`, the setting that changed; on `authorizationChallenged`, the action that was guarded | the twenty-seven setting identifiers below, or one of the five protected actions |
| `from` | Previous value | `on`, `off`, a number as a string, or a named mode |
| `to` | New value | `on`, `off`, a number as a string, a named mode, `reconfigured`, or one of `trial`/`licensed`/`expired` |
| `cause` | What caused a state change; on `evidenceDeleted`, what deleted the file; on `evidenceUploaded`, who it was sent for | `user`, `schedule`, `sleep`, `entitlement`, `remote`, `launch`, `organization`, `retention`, `cap` |
| `sessionID` | Ties a session start to its end; on `logWriteFailed`, names the earlier run the entry is about and ties nothing | opaque string, unique per run |
| `outcome` | Result of an attempted action | `clean`, `unclean`, `incomplete`, `unknown`, `unreadable`, `unwritable`; on `authorizationChallenged` only — `requested`, `granted`, `refused`, `unavailable`; or — on `remoteCommand` only — `accepted`, `refused` |
| `failureCount` | On `logWriteFailed`, how many writes reported failure in the run it names | a decimal string |
| `firstFailureAt` | On `logWriteFailed`, when the first of those writes failed | ISO-8601 string |
| `lastFailureAt` | On `logWriteFailed`, when the last of them failed | ISO-8601 string |
| `lastFailureKind` | On `logWriteFailed`, the `kind` of the entry whose write failed last | one of the `kind` values above |
| `command` | On `remoteCommand`, the verb that arrived | `arm`, `disarm` |
| `refusalReason` | On `remoteCommand` with `outcome: refused`, why | one of the nine tokens below |
| `digest` | SHA-256 of the chain entry a signed head covers | 64-character lowercase hex |
| `signature` | The signature over the signing payload (see below) | DER-encoded ECDSA, lowercase hex |
| `keyID` | Identifies the signing key involved — names it, is not it | 16-character lowercase hex |
| `coversSeq` | The `seq` of the chain entry a signed head's signature covers | decimal string |
| `publicKey` | The public key a `signingKeyIntroduced` entry records | DER-encoded (X.509 SubjectPublicKeyInfo), lowercase hex |
| `evidenceID` | On `evidenceCaptured`, `evidenceDeleted` and `evidenceUploaded`, which evidence item the entry is about | UUID string |
| `evidenceKind` | On `evidenceCaptured`, what was captured | `cameraPhoto` or `screenshot` |
| `evidenceDigest` | On `evidenceCaptured`, SHA-256 of the captured file's bytes as written | 64-character lowercase hex |
| `eventID` | On `evidenceCaptured`, the `id` of the entry whose event triggered the capture; absent when none did | UUID string |
| `captureRunID` | On `intervalCaptureStarted` and `intervalCaptureStopped`, which capture run | opaque string, unique per capture run |
| `cadenceSeconds` | On `intervalCaptureStarted`, how long that run waits between captures | seconds, as a decimal string |

Two rules a verifier can rely on:

**`detail` is absent on entries that do not use it.** Every kind that predates
version 2 is written without it, and the canonical bytes of those entries are
unchanged from version 1. That is what keeps this change additive: an
`audioOutputChanged` line written by Signata 2.0 is byte-identical to one
written by Signata 1.x.

**Absent fields are omitted, never `null`.** A `detail` object contains only
the members that have a value. `{"cause":"user"}` is what an `armed` entry
carries; it does not carry `"setting":null`. Do not distinguish absent from
null, because null never appears.

**New tokens still count.** These vocabularies (`cause`, `evidenceKind`, and
their siblings) may grow in later revisions of this format. A build or a tool
that meets a token it cannot read must still count the entry itself: an
`evidenceDeleted` whose `cause` it cannot name is still a deletion of that
item id. Discarding the whole entry with the unreadable token silently narrows
what anything downstream — an export manifest, a summary — claims about the
log.

The values above are the ones Signata writes today, and they are deliberately
plain strings rather than a closed set. This payload gets read by independent
tools years after it is written, and a token a future reader has not seen
should read as an unfamiliar value, not as a parse failure. Treat any list
here as open.

### `setting` identifiers

A closed set in the application, so it can be given in full rather than by
example — an implementer has nowhere else to enumerate it from. A
`settingChanged` entry carries one of:

| Group | Identifiers |
| --- | --- |
| Triggers | `trigger.wakeSleep`, `trigger.lockUnlock`, `trigger.usb`, `trigger.volume`, `trigger.display`, `trigger.audioOutput` |
| Evidence capture | `evidence.camera`, `evidence.screenshot`, `evidence.intervalCapture` |
| Evidence limits | `evidence.retentionDays`, `evidence.storageCapMB` |
| Evidence mode | `evidence.screenshotMode` |
| Evidence cadence | `evidence.intervalCaptureCadence` |
| Delivery channels | `delivery.telegram`, `delivery.webhook` |
| App behaviour | `setting.autoArmOnSleep`, `setting.alertOnMaintenanceWake`, `setting.armAtLaunch` |
| Organization | `organization.reporting`, `organization.evidenceUpload` |
| Authentication | `setting.requiresAuthorizationToStop` |
| Rules | `rules.allowlist`, `rules.schedule`, `rules.alertRouting` |
| Remote commands | `setting.remoteCommands`, `setting.remoteDisarm`, `remote.pairing` |

Trigger, evidence-capture, delivery-channel, app-behaviour, organization,
authentication and remote-command settings move between `on` and `off`. The two evidence limits
are numbers written as strings. `evidence.screenshotMode` moves between the
named modes `primaryOnly` and `allDisplaysStitched` — a token rather than the
number the application stores internally, because a reader meeting `"to":"1"`
years from now has no way to learn what `1` meant.
`evidence.intervalCaptureCadence` is a number of **seconds**, written as a
string, for the reason the two evidence limits are numbers rather than named
modes: `"to":"900"` is a fifteen-minute interval and stays legible as one,
where a mode token would leave a reader needing this document in hand. Its
companion switch, `evidence.intervalCapture`, is an ordinary `on`/`off`
setting and sits with the other evidence-capture switches above;
[Interval capture](#interval-capture) describes what the two turn on. A cadence
change writes both a `settingChanged` on this identifier and the run entries it
causes; their relative order in the log is **not significant** — the published
sample shows one order, the shipping implementation writes the other, and a
verifier must treat the two identically. The
three `rules.*` identifiers and `remote.pairing` move to `reconfigured` and
carry no before-value, for the reasons given below.

Three of these deserve a word, because a reader could otherwise mistake them
for cosmetic preferences:

- `setting.autoArmOnSleep` governs whether Signata arms itself before the Mac
  sleeps. Turning it off is the difference between a protected machine and an
  unprotected one, which is why it is recorded rather than left to preferences.
- `setting.requiresAuthorizationToStop` governs whether authentication is
  demanded before protection stops — the feature described in
  [Authorization challenges](#authorization-challenges). Turning it **on**
  needs no authentication, so its `off` → `on` entry stands alone. Turning it
  **off** is itself a guarded action, so an `on` → `off` entry is preceded by
  an `authorizationChallenged` entry whose `detail.setting` is
  `disableRequirement` and whose `detail.outcome` is `granted`. An `on` → `off`
  entry with no such grant before it means either that no authenticator was
  wired up on that machine — in which case the change is deliberately allowed
  rather than blocked, so that a broken authenticator cannot lock an owner out
  of their own setting — or that a challenge entry was written and did not
  land. See
  [Challenge entries are best effort](#challenge-entries-are-best-effort). It
  is not, on its own, evidence of a bypass.
- `setting.remoteDisarm` governs whether a command arriving from off the
  machine may stop protection at all. It is off by default and separate from
  `setting.remoteCommands`, which governs the channel as a whole, so that an
  owner can accept remote *arm* without ever accepting remote *disarm*. An
  `off` → `on` entry on this identifier widens what the channel can do, which
  is why it is recorded rather than left to preferences. It does not override
  `setting.requiresAuthorizationToStop`: when both are on, a remote disarm is
  refused, and [Remote commands](#remote-commands) says why.

**`setting` means different things on different kinds, and `kind` is what
disambiguates.** A `settingChanged` entry's `setting` is one of the
twenty-seven identifiers above. An `authorizationChallenged` entry's `setting`
is one of the five protected actions below. A `remoteCommand` entry carries no
`setting` at all. The vocabularies do not overlap, but a verifier should key
off `kind` rather than off the token's shape.

### `to: "reconfigured"`, and the missing `from`

A `settingChanged` on a `delivery.*` identifier, a `rules.*` identifier, or
`remote.pairing` may carry `to` as the literal `reconfigured` with **no `from`
at all**. These are the entries in this format that deliberately record less
than they know, and their three different reasons belong here rather than in a
reader's guesswork.

For most webhook services the URL *is* the credential — anyone holding it can
post as you — which is already why Signata keeps it in the Keychain rather
than in preferences. Writing the old and new values into an append-only log
that users are encouraged to export and hand to other people would put a
secret somewhere it can never be taken back out of.

So the entry records **that** a delivery channel's configuration changed, and
deliberately nothing about what it changed to. There is no `from` because
there is no before-value it would be safe to write.

This is narrower than it may look. Turning a channel off is an ordinary
`on` → `off` change with both values present, because switching a channel off
does not touch its stored credentials. Only reconfiguration is redacted.

The `rules.*` identifiers redact for a different reason, and a reader should
not carry the credential explanation across to them. A rule set is not a
scalar: an allowlist is a list of device identities, a schedule is a set of
weekday windows. Writing them into `from` and `to` would either flatten them
into an unreadable string or reopen the identifier set — and this format's
whole discipline rests on that set staying closed and enumerable. So the entry
records **which of the three rule surfaces changed**, and the rule set itself
is not in the log.

Three identifiers rather than one `rules` token, because a single token would
say that rules changed and nothing about what — and someone who reconfigured
rules to stop alerts would leave an entry describing nothing they did. Three
rather than per-rule detail, for the closed-set reason above. Three is exactly
right while the only ways to change a rule are three purpose-built interfaces
with no general editor behind them. **If an editor is ever added, this
decision is reopened.**

`remote.pairing` redacts for the credential reason rather than the rule-set
one, and it is the sharpest case of the three. A `remote.pairing` entry
records that the pairing between this Mac and the owner's authenticator was
established, replaced or torn down. What it changed to is a shared secret —
**the second factor itself**, the thing that makes possession of the channel's
credential confer no authority. Writing anything about it into an append-only
log users are encouraged to export would put a credential somewhere it can
never be taken back out of, and would hand the exported file everything an
attacker needs to produce codes.

So the entry records **that** the pairing changed and nothing whatever about
it: not the secret, not a code, not a fingerprint or truncation or hash of
either, and not the channel's own token. There is no `from` because there is
no before-value it would be safe to write, and unpairing is recorded the same
way as pairing — the accompanying `setting.remoteCommands` → `off` entry is
what says the channel stopped.

### `to` on `entitlementChanged`

`entitlementChanged` carries `to` as one of `trial`, `licensed` or `expired`,
and `cause` as `entitlement` — attributed to the licence rather than to a
person, because nobody chose it and a reader must not infer that anyone did.

### `cause: launch` on `armed`

Added in version 2.7. Signata was set to arm itself whenever it starts, and it
started. Only an organization can set this, through a device-management profile;
there is no switch for it in the app.

`launch` appears on `armed` and never on `disarmed`. Two limits on reading it:

- **It names a configuration, not a person.** Nobody at the Mac did anything,
  and the entry does not say which organization set it. A profile's settings are
  not recorded in this log.
- **It may come just before its own run's `sessionStarted`.** Both are written
  during startup and their order is not guaranteed. An `armed` entry between one
  run's `sessionEnded` and the next run's `sessionStarted` is therefore ordinary
  and not a sign of reordering. The same is true of `cause: schedule` when
  Signata starts inside scheduled hours, in this version and earlier ones.

### `cause: organization`

Added in version 2.8. Someone signed in to the organization's dashboard acted on
this Mac, or Signata did something for that organization. It appears on three
kinds:

- **`armed`.** They asked this Mac to arm. `organization` never appears on
  `disarmed`: the dashboard has no way to disarm a Mac.
- **`settingChanged`.** The organization's policy, or the end of it, changed the
  value in force. `from` and `to` are the values Signata acted on, which can
  differ from what the person at the Mac had chosen. The dashboard can only make
  a setting stricter, so an entry that loosens one records a policy being
  relaxed or withdrawn, and the value going back to what it was without it.
- **`evidenceUploaded`**, always, since version 2.9. See
  [Copies sent to an organization](#copies-sent-to-an-organization).

The entry does not name the person or the organization. The dashboard keeps its
own record of who did what.

**`organization.reporting`** is `on` from the moment this Mac first reports to a
dashboard and `off` when it stops, because the profile was removed or the
organization removed the Mac. **`setting.armAtLaunch`** is recorded only when a
dashboard changes it. A value set by a device-management profile is still not
recorded, as stated above.

### `coversSeq` and `publicKey`

`chainHeadSigned` and `signingKeyIntroduced` do not have a genuine
"previous"/"new" pair to record, so unlike every other kind in this section
they do not use `from`/`to` at all. Each carries a dedicated field instead:

- `chainHeadSigned` carries `coversSeq` — the `seq` of the chain entry the
  signature covers, as a decimal string. Deliberately not named `seq`: a
  `chainHeadSigned` entry already has its own `seq`, the entry's own position
  in the chain, and the signature covers a *different* position, usually the
  one immediately before it. Calling the detail field `seq` would leave a
  reader unable to tell, from the field name alone, which position is meant.
- `signingKeyIntroduced` carries `publicKey` — the introduced key itself,
  DER-encoded, lowercase hex.

An earlier draft of this format reused `from` and `to` for these two values,
the same way `to: "reconfigured"` above deliberately omits `from`. That was a
mistake worth naming rather than quietly correcting: the security-critical
part of this format is the wrong place to make a reader disambiguate a reused
field name from context, especially a reader who cannot ask a follow-up
question. `coversSeq` and `publicKey` are additive, optional fields, present
only on the one kind each of them belongs to.

### Reserved `outcome` values

`accepted` **was** listed here as reserved for the result of an attempted
action and **not written by any version of Signata**, named only so that a
future entry using it would not be mistaken for something else. That is no
longer true, and the future entry has arrived: version 2.5 writes `accepted`
on `remoteCommand` entries, with the meaning given in
[Remote commands](#remote-commands) below. It is the one token in this
document that was reserved in advance and later claimed by exactly the kind of
entry it was reserved for.

The stale sentence is corrected here rather than deleted, for the reason the
one below it was: a reader who checked this document before 2.5 and remembers
"`accepted` never appears" needs to see that the rule changed, not merely find
the claim gone. **A verifier that took the old sentence at face value would be
wrong in a way that matters**, because it would meet the token on the one kind
whose entries it must be most careful with — see
[These entries record; they must not authorise](#these-entries-record-they-must-not-authorise).

`refused` **was** listed here as equally reserved and unwritten. That is no
longer true either: Signata 2.0 writes it on `authorizationChallenged`
entries, with the meaning given in
[Authorization challenges](#authorization-challenges) below, and version 2.5
writes it on `remoteCommand` entries too. The stale sentence is corrected here
rather than deleted, because a reader who checked this document before 2.0 and
remembers "`refused` never appears" needs to see that the rule changed, not
merely find the claim gone.

Nothing is reserved-and-unwritten in this section any more. The section is
kept rather than emptied, because both corrections are the record of a claim
this document made and had to withdraw.

## Authorization challenges

Version 2.2. Signata has an optional, off-by-default setting —
`setting.requiresAuthorizationToStop` — that demands the device owner's
authentication before protection stops or before what Signata records
changes. Every challenge it raises is written to the chain as an
`authorizationChallenged` entry.

**Why this is in the log at all.** The refusals are the point. *"Someone
tried to stop Signata at 03:14 and could not"* is an intrusion attempt with a
timestamp, recorded precisely because the attempt failed. The grants matter
less, and are recorded mainly so that the refusals are not the only thing the
log ever shows.

### Fields

An `authorizationChallenged` entry is an ordinary chained entry — ordinary
`seq`, ordinary `prev`, hashed like any other line — and carries a `detail`
object with exactly two members:

| Field | Meaning |
| --- | --- |
| `setting` | Which protected action was guarded — one of the five below. **Not** a `settingChanged` identifier. |
| `outcome` | How the challenge ended — one of the four below. |

No other `detail` member is ever present on this kind. In particular there is
no `from`, no `to`, and no `cause`: a challenge has no before-and-after pair
to record, and attributing it to `user` would add nothing, since a challenge
is by construction something a person was asked to answer.

`summary` is human-readable and carries the same two facts in prose —
`Authentication refused for disarm`, `Authentication requested for quit`. It
is written for a person reading a timeline. **A verifier must read `detail`,
never parse `summary`**; the prose is not part of this specification's
guarantees and may be reworded or localized.

**Nothing about the credential is ever recorded.** Not the method used
(Touch ID, Apple Watch, or password), not the number of attempts, not a
biometric template, not a hash of anything. The entry says an authentication
was demanded and how it ended, and that is the whole of it.

### `setting` — the five protected actions

A closed set, given in full for the same reason the setting identifiers are:

| Token | The action that was guarded |
| --- | --- |
| `disarm` | Stopping protection |
| `quit` | Quitting Signata while it is armed |
| `changeTrigger` | Changing which system events Signata records, while armed |
| `changeEvidence` | Changing what Signata captures — camera, screenshots, the retention window, the storage cap, the screenshot mode — while armed |
| `disableRequirement` | Turning off the authentication requirement itself |

`changeTrigger` and `changeEvidence` are kept apart even though the two
gates behave identically. A reader years from now needs to be able to tell
*"someone was challenged for turning off camera capture"* from *"someone was
challenged for turning off USB recording."* Those are different acts with
different consequences, and one token for both would throw that distinction
away for no gain.

`quit`, `changeTrigger` and `changeEvidence` are raised only while Signata is
armed, and `disarm` only arises when it is armed. `disableRequirement` is
raised whether armed or not — a setting able to switch itself off without
authenticating would protect nothing either way.

**A `disarmed` entry carrying `cause: entitlement` is never preceded by a
challenge, and that is correct.** When a trial or licence lapses, nobody
chose to stop protection, so there is nobody to authenticate and no prompt is
raised. Only `cause: user` disarms are guarded. A reader must not treat a
challenge-free entitlement stop as a bypass.

### `outcome` — the four results

| Token | Meaning |
| --- | --- |
| `requested` | A challenge was raised and its result is not yet known |
| `granted` | The device owner authenticated, and the guarded action proceeded |
| `refused` | A person was present and the challenge ended without a grant — a wrong credential, an explicit cancel, choosing a fallback, or biometrics locked out by repeated failures |
| `unavailable` | The challenge could not be put to anyone — nothing enrolled, the policy not evaluable, the prompt torn down by the system, no interactive session |

**`refused` is a claim about a person, and the distinction from
`unavailable` is deliberate.** Signata will not write `refused` for a screen
that locked mid-prompt, an app-initiated cancellation, an invalidated
context, or an unrecognised failure from a future OS: each of those is
`unavailable`. Folding them into `refused` would manufacture an intrusion
signal out of a machine's own housekeeping, and the value of a `refused`
entry comes entirely from it being true. A verifier or a reader should treat
`refused` as meaningful and `unavailable` as bookkeeping.

**`refused` and `unavailable` have identical consequences inside Signata.**
Both block the guarded action; neither stops the app, and neither stops it
recording. The two tokens differ only in what the log says happened, which is
why getting them right costs nothing operationally and matters entirely
evidentially.

### `requested`, and entries that have no outcome after them

Every challenge writes exactly one entry, carrying its outcome — **except
`quit`**, which writes two:

1. `{"setting":"quit","outcome":"requested"}` before the prompt goes up.
2. `{"setting":"quit","outcome":"granted"|"refused"|"unavailable"}` when it
   is answered.

Only `quit` needs the pair. The other four gates await their outcome and the
guarded action simply does not happen until it arrives, so there is no state
in which a prompt was raised, the guarded thing happened anyway, and the log
is silent. Quit is different: the process may be gone before anyone answers.

**A `requested` entry with no outcome entry after it is a fact, not a gap.**
It means a prompt went up and the process stopped before it was answered.
Read it that way. A verifier may report it; it must not treat it as a chain
defect, and it must not treat it as a refusal — nobody refused anything.

### Challenge entries are best effort

**The absence of an `authorizationChallenged` entry is no evidence either
way, and must never be read as evidence that no challenge occurred.**

Signata writes these entries with an append that does not retry. If it fails,
the entry is gone, and nothing later recovers it.

**The failure is not silent, but the notice is not in the log.** A failed
write is reported out of band — a row in the app's diagnostics, and an alert
to the owner's own channel — because an entry saying "the log could not be
written" cannot be written to the log that just refused a write. So the owner
of a running Mac has a chance of learning that something was lost. Someone
handed the file afterwards ordinarily does not.

**Ordinarily, and no longer always.** Versions of this document before 2.3
said flatly that *"nothing inside the file records that anything is missing
from it."* That is now too strong, and it is narrowed here rather than
deleted. A `logWriteFailed` entry — written at the *next* launch, never at
the moment of failure — can record that a run's writes failed, how many, and
the kind of the last one. It is itself best effort: it needs a later launch
that can write, and it needs the failure to have been remembered by a process
that may not have survived to remember it. See
[Failed writes](#failed-writes).

**The conclusion is unchanged: the absence of an entry proves nothing from the
file alone.** A transient I/O failure at the moment of a refused challenge
drops the single most valuable line this feature produces, and unless a later
launch manages to say so, the file that results is byte-for-byte
indistinguishable from one in which nobody was ever challenged. Even when a
`logWriteFailed` entry does land, it records that an entry of that kind was
lost at that time and never what it would have said: *"a challenge entry was
lost"* is a great deal weaker than *"someone tried to stop Signata at 03:14
and could not."*

This is the same limit that already applies to `sessionEnded` — see
[Sessions](#sessions) — stated here explicitly because a reader meeting a
challenge entry for the first time would otherwise reasonably assume the
record is complete. It is not a chain-integrity problem: nothing is
corrupted, no `seq` is skipped, and a log missing such an entry verifies
intact, correctly, because the entry never existed in the file.

### What authentication does and does not do

Stated here because a reader holding one of these entries is entitled to know
what the control around it was worth.

It raises the cost of *quietly* switching Signata off. It does not stop
someone force-quitting Signata, stopping it from the Terminal, or starting
the Mac from another disk to get past it entirely. macOS lets anyone with a
session terminate any process, and a sandboxed menu-bar app cannot prevent
that. What it changes is that the quiet route now costs an authentication and
the loud route leaves an open session behind — see
[Sessions](#sessions) — so every route to switching Signata off is either
authenticated or noisy.

## Remote commands

Version 2.5. Signata has an optional, off-by-default setting —
`setting.remoteCommands` — that lets the owner send `arm` and, only under a
second opt-in (`setting.remoteDisarm`), `disarm` from their own messaging
channel. Every command that parses as one is written to the chain as a
`remoteCommand` entry, accepted or refused alike.

**Why this is in the log at all, and it is the same answer the challenge
entries give.** The refusals are the point. A chat channel is reachable by
anyone who obtains its credential, so *"a disarm arrived at 03:14 and could
not produce a code"* is an intrusion attempt with a timestamp, recorded
precisely because it failed. **A forged disarm aimed at a correctly configured
Mac is the single most valuable line this feature can produce.**

**Possession of the channel's credential is not authority.** A command carries
a time-based one-time code (RFC 6238) checked against a secret established in
a pairing ceremony, held on this Mac, and never sent over the channel. Someone
holding the channel's token can read the chat and post to it, and cannot
produce a code of their own.

**And that claim has a limit, stated here because this document states
limits.** The code travels in the chat. Someone holding the channel's
credential can therefore *read* a code the owner has just sent and re-send it
with a different verb — a live race, not a forgery. The replay watermark
narrows this without closing it: whichever of the two commands is validated
**second** is refused as `replayedCode`, because its step is no longer newer
than the last one accepted. So the relay only succeeds if it is validated
first, which means beating the owner's own message through the channel.

What the second factor rules out is producing a code without the secret. It
does not rule out relaying one that is still in flight, and a reader weighing
an `accepted` entry is entitled to know that. **A lost race is not silent,
which is the compensation on offer**: the owner's own command comes back
refused as `replayedCode`, so a `replayedCode` refusal on a command the owner
knows they sent, paired with an `accepted` entry for a verb they did not send,
is the fingerprint of exactly this attack. It is the one refusal token whose
appearance the owner is in a position to contradict.

**Nothing about the credential is ever recorded.** Not the secret, not the
code that arrived, not a truncation or hash of either, not the channel's
token, not the sender's identity on that channel. The entry says which verb
arrived and what happened to it, and that is the whole of it.

### Fields

An ordinary chained entry — ordinary `seq`, ordinary `prev`, hashed like any
other line — carrying a `detail` object with two members, or three when the
command was refused:

| Field | Meaning |
| --- | --- |
| `command` | The verb that arrived — `arm` or `disarm`. |
| `outcome` | `accepted` or `refused`. |
| `refusalReason` | Present only with `outcome: refused` — one of the nine tokens below. |

No other `detail` member is ever present on this kind. In particular there is
no `from`, no `to`, no `cause` and no `sessionID`. **Absent fields are
omitted, never `null`** — an `accepted` entry carries no `refusalReason` key
at all, rather than a `refusalReason` of `none`.

`summary` is human-readable and carries the same facts in prose. **A verifier
must read `detail`, never parse `summary`**; the prose is not part of this
specification's guarantees and may be reworded or localized.

A `remoteCommand` entry is **not** an `authorizationChallenged` entry and the
two must not be conflated. A challenge is a claim about a person at this Mac
who was asked for a fingerprint; a remote command is a claim about a message
that arrived from somewhere else. Neither is written in place of the other,
and an accepted remote disarm never produces a challenge entry, because nobody
was ever asked anything — see `authenticationRequired` below.

### `refusalReason` — the nine tokens

A closed set in the application, given in full for the same reason the setting
identifiers are. They are listed in the order the checks are performed, which
is itself part of the specification:

| Token | Why the command was refused |
| --- | --- |
| `channelDisabled` | Remote commands are switched off on this Mac (`setting.remoteCommands` is `off`) |
| `notPaired` | No pairing secret exists on this Mac, so there is nothing a code could be checked against |
| `noCode` | The command parsed but carried no code at all |
| `invalidCode` | A code was present and did not match — **the forgery signal** |
| `expiredCode` | A code was present and matched a time step outside the accepted drift window |
| `replayedCode` | A code validated, but its time step is not newer than the last one accepted |
| `notEntitled` | The licence or trial has lapsed, so an arm cannot be carried out |
| `authenticationRequired` | A disarm arrived while *Require authentication to stop protection* is on |
| `disarmNotEnabled` | A disarm arrived while the separate remote-disarm opt-in is off |

**Authentication is decided before authorization, and that ordering is
load-bearing rather than incidental.** A disarm carrying a bad code, arriving
at a Mac where remote disarm was never enabled, records `invalidCode` — not
`disarmNotEnabled`. If the configuration checks ran first, every forgery aimed
at a correctly configured Mac would be filed as a configuration note, and the
most valuable line this feature can produce would be overwritten by the good
news that the attack could not have worked anyway. The owner needs to know
someone tried.

`channelDisabled` and `notPaired` sit above the code checks for the opposite
reason, and it is not a lapse in the rule above: with no secret there is
nothing to check a code against, and any code claim would then be refused as
`invalidCode` — a **false** intrusion signal on a Mac that was never paired.
The order is authentication-first among the checks that can actually be
performed.

`expiredCode` and `invalidCode` are kept apart deliberately. A code from
outside the drift window is an owner whose phone clock has drifted, or an
owner who was slow; a code that matches no step at all is a guess. Folding
them together would manufacture an intrusion signal out of a clock.

`replayedCode` is what a re-sent command looks like. Replay is closed by a
monotonic step watermark rather than a set of seen codes, so a command whose
step is not strictly newer than the last accepted one is refused even while
that code is still inside its own window. Two commands within the same
30-second step therefore produce one acceptance and one `replayedCode`, which
is the same rule every one-time-code login applies.

This is also the token to read carefully. Ordinarily it means the owner sent
two commands too quickly. But a `replayedCode` refusal on a command the owner
knows they sent is the trace a lost live race leaves, for the reason given
above — and it is the only entry in this format whose subject is in a
position to say it should not be there.

### `authenticationRequired` is a collision between two controls, not an attack

This token is the one a reader is most likely to misread, and it deserves its
own statement.

It means the owner has *Require authentication to stop protection* switched
on, and a command arriving from off the machine cannot present a fingerprint,
a watch or a login password. There is nobody at the Mac to ask. So the disarm
is refused — always, and not configurably, because a build in which a remote
command stops protection without authentication would make that setting's own
sentence false.

**A `remoteCommand` entry carrying `authenticationRequired` is therefore
ordinary evidence that two controls the owner switched on are both working.**
It is not, on its own, evidence that anyone hostile did anything. Note that
reaching this token at all means the command was **authenticated** — a valid,
unreplayed code got this far — so the likeliest author of one of these entries
is the owner. It is distinguished from `disarmNotEnabled` on purpose: the
first is a collision between two controls, the second is a configuration the
owner chose, and an operator reading a log needs to tell them apart.

### `accepted` is not proof the machine armed or disarmed

**It is proof that the command was authorised, and nothing beyond that.** The
entry is written when the verdict is reached, before the protection state is
touched — so entitlement, a state that already held, and anything else that
stops or absorbs the transition afterwards are separate entries, or no entry
at all.

Two shapes follow from this and neither is a defect:

- An `accepted` `arm` on a Mac that was **already armed** is followed by no
  `armed` entry, because no transition happened. The command entry is not
  conditional on the transition, and a verifier must not expect the pair.
- An `accepted` entry followed by an `armed` or `disarmed` entry carrying
  `cause: remote` is the ordinary case. `cause: remote` has been in this
  format since version 2.4 and needs nothing new.

### These entries record; they must not authorise

**A verifier must not treat a `remoteCommand` entry with `outcome: accepted`
as evidence that any command was authorised, must not let one suppress,
soften or explain away any finding — including a refusal recorded elsewhere in
the same log — and no `remoteCommand` entry of either outcome may change an
exit code.**

That is a rule and not advice, and it is the same rule
[These entries explain; they must not excuse](#these-entries-explain-they-must-not-excuse)
states for `logWriteFailed`, pointed at a different claim. The reason is
identical: **the claim and the thing it claims about live in the same file.**
This log is append-only and **anyone who can write it can append a
`remoteCommand` entry.** Authority over a command is decided at the moment it
arrives, inside a process holding a secret that never enters this file; the
entry is that process's report of a decision already made. Nothing about the
entry re-performs the check, and no reader can re-perform it either — the
code, the secret and the time step are all deliberately absent.

So an attacker who never obtained the channel, never obtained the secret and
never sent a command can still append
`{"command":"disarm","outcome":"accepted"}` to a log they can write, and a
verifier that read it as authorisation would be **forgeable by one line, in
exactly the case the entry exists to catch.** The reverse is the more
dangerous direction and must be stated too: a verifier that let an `accepted`
entry resolve, close out or downgrade a nearby `refused` one could be made to
bury a genuine intrusion signal under a line the attacker wrote themselves.
**A run of refusals followed by an acceptance is not a resolved incident. Each
entry stands alone.**

What a verifier may do is print what the log claims, attributed to the log —
that is useful to a human reader. What it may not do is act on the claim: no
suppressed finding, no downgraded wording, no different exit code. The test
for anyone unsure where the line falls is the one the failed-write rule gives:
**a log with the `accepted` entry and the same log without it must produce the
same verdict and the same exit code.** They must.

The rule binds in the other direction as well. **A `refused` entry is not a
chain defect and must not raise an exit code**, however alarming it is to
read. It records an attempt that failed, which is the log working. The exit
codes in [Using the reference verifier](#using-the-reference-verifier) are
unchanged, in both directions, by everything in this section.

### These entries are best effort, and absence is not evidence

**The absence of a `remoteCommand` entry is no evidence that no command
arrived, and must never be read as evidence that none did.**

Signata writes these entries with an append that does not retry. If the write
fails, the entry is gone and nothing later recovers it — the same limit that
already applies to `sessionEnded` and to `authorizationChallenged`, and it
bites hardest here. A transient I/O failure at the moment a forged disarm is
refused drops the single most valuable line this feature produces, and the
file that results is byte-for-byte indistinguishable from one in which nobody
ever tried.

A `logWriteFailed` entry at a later launch may record that a write of that
kind was lost, and it is best effort in turn — see
[Failed writes](#failed-writes). Even when one lands it records that an entry
was lost and never what it would have said: *"a remote-command entry was
lost"* is a great deal weaker than *"a disarm was forged at 03:14."*

Two further reasons the file can be silent about a command, neither of them a
loss:

- **A message that does not parse as a Signata command produces no entry at
  all.** The channel is a chat; it carries the owner's own conversation, other
  bots and stickers. Recording every message as a refused command would flood
  the chain with entries describing nothing and bury the real signal.
- **A Mac that never received the command has nothing to record.** An attacker
  who controls the channel can block a command from arriving. This is stated
  as a limit rather than hidden: the channel can be silenced, and a silenced
  channel and a quiet one look the same in this file.

None of this is a chain-integrity problem. Nothing is corrupted, no `seq` is
skipped, and a log missing any number of these entries verifies intact,
correctly, because the entries never existed in the file.

## Evidence in the chain

Version 2.6. Signata's optional Evidence Mode captures camera photographs and
screenshots. Until this version the chain said nothing about them: the files
sat on disk, an ordinary index beside them named what had been taken, and both
were rewritable by anyone who could write them. Version 2.6 puts the
fingerprint of each captured file into the chain when it lands, and records
each deletion there too, so that three facts a reader needs to tell apart stop
rendering identically — *this file is the one that was captured*, *this file
was deleted and here is why*, and *this file is gone and nothing says so*.

**What is not in these entries.** No image, no thumbnail, no file name, no
path, no dimensions, no camera identity, and nothing about what any capture
shows. An `evidenceCaptured` entry says a capture of a stated kind landed,
names it, and gives the fingerprint of its bytes. That is the whole of it.

### Fields

`evidenceCaptured` is an ordinary chained entry — ordinary `seq`, ordinary
`prev`, hashed like any other line — carrying a `detail` object with three
members, or four when an event triggered the capture:

| Field | Meaning |
| --- | --- |
| `evidenceID` | The item this entry is about, a UUID string. |
| `evidenceKind` | `cameraPhoto` or `screenshot`. |
| `evidenceDigest` | SHA-256 of the file's bytes as written, lowercase hex. |
| `eventID` | The `id` of the entry in this log whose event triggered the capture. **Present only when one did** — see below. |

`evidenceDeleted` carries two:

| Field | Meaning |
| --- | --- |
| `evidenceID` | The item that was deleted, naming what its `evidenceCaptured` entry named. |
| `cause` | What deleted it — `retention`, `cap` or `user`. |

`evidenceUploaded`, added in version 2.9, carries the same two:

| Field | Meaning |
| --- | --- |
| `evidenceID` | The item that was sent, naming what its `evidenceCaptured` entry named. |
| `cause` | Always `organization`. |

No other `detail` member is ever present on any of them. In particular there
is no `from`, no `to`, no `sessionID` and no `outcome`: none of them
describes a before-and-after pair, and none reports an attempt that could
have ended another way.

`summary` is human-readable and carries the same facts in prose — an
`evidenceDeleted` entry's summary names the cause, the way a refused
`remoteCommand` entry's names the refusal reason. **A verifier must read
`detail`, never parse `summary`**; the prose is not part of this
specification's guarantees and may be reworded or localized.

**`evidenceDigest` is deliberately not `digest`.** This document already has a
`digest` member and it means something else: the SHA-256 of a *chain entry*
that a signed head covers. The two hash different objects — one a line in this
file, one a photograph that is not in this file at all — and a reader who
mixed them up would be wrong about the one thing this section exists to state.
Same reasoning as `coversSeq` in
[`coversSeq` and `publicKey`](#coversseq-and-publickey): where being wrong
about which bytes were hashed is the whole of the mistake, a name should not
need `kind` to disambiguate it.

**The subject is in `detail.evidenceID`, not in the entry's top-level
`evidenceIDs` array.** `evidenceIDs` means *this event caused these captures*.
An `evidenceCaptured` entry is the record of a capture, not its cause, so a
reader building an event-to-evidence map from that array must not find the
record itself in it. Both new kinds carry their subject in `detail`.

### `eventID`, and the direction the link runs

**The link runs backwards, and it has to.** A triggering event's own entry is
sealed and hashed before the capture it triggers is dispatched, and this format
never rewrites a line — so that entry cannot name an item that did not exist
when it was written. `eventID` on the capture's entry is how the two are tied
together: from the later entry to the earlier one, which is the only direction
an append-only chain allows. A reader looking for the evidence belonging to an
event searches the captures for that event's `id`, rather than reading a list
off the event.

`eventID` is **absent** when nothing triggered the capture.

**Absent means the capture had no triggering event. It does not name the
producer, and it is not a loss.** A capture with no event is ordinarily an
interval capture — see [Interval capture](#interval-capture) — but it is not
only that: a capture taken by hand from Signata's own developer menu also has
no event, and nothing recorded anywhere distinguishes the two. So a missing
`eventID` must not be read as *the schedule took this*, and must not be read
as *the event was lost* either. Those are three different claims and this
field supports only the weakest of them.

An `eventID` naming an entry that is **not** in this log is a different thing
and it is a real observation about the recording: the entry it names was
dropped (see below) or removed. It is not a chain defect, and it must not
change an exit code.

### The three deletion causes

| Token | What deleted the file |
| --- | --- |
| `retention` | The retention window elapsed — evidence older than `evidence.retentionDays` |
| `cap` | The storage cap was reached — oldest first, until the folder is back under `evidence.storageCapMB` |
| `user` | A person deleted it |

`user` is the same token, carrying the same meaning, that `cause` already
carries on an `armed` or `disarmed` entry: a person did this. `retention` and
`cap` are new in version 2.6, and they are the only two `cause` tokens in this
format that name housekeeping rather than an act.

They are kept apart deliberately. *"This was deleted because the owner asked
for a thirty-day window"* and *"this was deleted because the folder hit its
ceiling"* are different facts about how much evidence a Mac is keeping, and
one token for both would leave a reader unable to tell a window the owner
chose from a machine quietly running out of room.

### A digest in this log is a claim, not a verification

**A verifier must not treat an `evidenceCaptured` entry as evidence that the
file it names was ever captured, must not let one suppress, soften or explain
away any finding, and no entry of either new kind may change an exit code.**

That is a rule and not advice, and it is the rule
[These entries record; they must not authorise](#these-entries-record-they-must-not-authorise)
states for `remoteCommand`, pointed at a third claim. The reason is the same
one both times: **the claim and the thing it claims about live in the same
file.** This log is append-only and anyone who can write it can append an
`evidenceCaptured` entry naming any digest they like, for a file that never
existed. Nothing about the entry re-performs the hashing, and a reader holding
only the log cannot re-perform it either — the bytes it fingerprints are not
in here.

What the digest is worth is narrower, and it is real. Given the file **and**
the log, a reader can hash the file and see whether it still matches what the
log recorded at capture; an attacker who alters an evidence file and does not
also rewrite this log leaves the two disagreeing. An attacker who rewrites
both is back to
[a wholesale rebuild](#what-the-chain-does-and-does-not-prove), which this
format has never claimed to detect.

**Nothing may ever backfill one.** The digest is taken once, from the bytes as
they were written, and the entry is written then. Hashing evidence at some
later moment would produce an entry attesting to whatever the file contains
now rather than to what was captured — which is the operation
[Pre-chain history](#pre-chain-history) already names as precisely what this
format exists to detect. Evidence captured before version 2.6 therefore has no
`evidenceCaptured` entry and never will: it is unchained evidence, exactly as
pre-chain entries are unchained history, and it is not failed evidence.

### Copies sent to an organization

Added in version 2.9. An organization can have the Macs it manages send it sealed
copies of photographs and screenshots. `organization.evidenceUpload` is `on` from
the moment that starts and `off` when it stops. Each copy then gets one
`evidenceUploaded` entry, written after the organization's service confirmed it.

- **Only captures an event triggered are sent.** An `evidenceUploaded` entry whose
  item has an `evidenceCaptured` entry with no `eventID` is not something Signata
  writes.
- **It says a copy left, not that anyone opened it.** The dashboard keeps its own
  record of who opened what.
- **The file on the Mac is unaffected.** A later `evidenceDeleted` entry is about
  that file and says nothing about the copy.
- **The same item can have two.** If Signata stops between sending a copy and
  remembering that it did, it sends it again and records it again.
- **Best effort**, like the entries below: the absence of one is no evidence that
  nothing was sent.

How a copy is sealed, and how to open one without Signata or the dashboard, is in
[`evidence-format.md`](evidence-format.md).

### Capture and deletion entries are best effort

**The absence of an `evidenceCaptured` entry is no evidence that no capture
happened, and the absence of an `evidenceDeleted` entry is no evidence that no
file was deleted.**

Signata writes both with an append that does not retry — the same limit that
already applies to `sessionEnded`, `authorizationChallenged` and
`remoteCommand`. If the write fails the entry is gone and nothing later
recovers it. A `logWriteFailed` entry at a later launch may record that a write
of that kind was lost, and is itself best effort in turn; see
[Failed writes](#failed-writes).

Two further reasons the file can be silent about a capture, neither of them a
loss: **Evidence Mode may have been off**, in which case there was nothing to
capture and nothing to record; and **evidence older than version 2.6 has no
entry**, for the backfill reason above.

None of this is a chain-integrity problem. Nothing is corrupted, no `seq` is
skipped, and a log missing any number of these entries verifies intact,
correctly, because the entries never existed in the file.

## Interval capture

Version 2.6. Evidence Mode ordinarily photographs when something happens. It
can also, under a separate opt-in — `evidence.intervalCapture` — photograph on
a fixed interval while protection is armed, at a cadence the owner chooses.
Each *capture run* is bracketed in the chain by two entries.

**Why the run is what is recorded, rather than each capture.** At the
one-minute cadence a chain entry per capture would be 1,440 entries a day, and
a log an auditor has to read through is worth less than one they can use. So
the run is bracketed — the start says a run began and at what cadence, the
stop says it ended — and the per-capture record is the `evidenceCaptured`
entry each capture writes for itself. See
[Evidence in the chain](#evidence-in-the-chain).

### Fields

`intervalCaptureStarted` is an ordinary chained entry carrying a `detail`
object with exactly two members:

| Field | Meaning |
| --- | --- |
| `captureRunID` | Identifies this capture run; the matching stop carries the same value. |
| `cadenceSeconds` | How long the run waits between captures, in seconds, as a decimal string. |

`intervalCaptureStopped` carries `captureRunID` and nothing else.

**The cadence is in the start entry on purpose.** A reader holding this file
should be able to tell a fifteen-minute run from a one-minute one without
reconstructing settings history from `settingChanged` entries elsewhere in the
log. Two runs that are otherwise identical in the chain may have produced six
captures or ninety.

**Seconds, as a string, with the unit in the field name.** Every `detail`
member in this format is a string, so the number is written as one, the same
way `evidence.retentionDays` and `evidence.storageCapMB` are. The unit is in
the name for the reason `evidence.screenshotMode` is a named mode rather than
a number: a reader years from now must not have to guess what `"900"` counted.

**`captureRunID` is deliberately not `runID`.** This format already uses the
word *run* for a run of the Signata process — that is what `detail.sessionID`
identifies, and what [Sessions](#sessions) is about. A bare `runID` beside it
would leave a reader working out from `kind` which kind of run was meant. A
capture run and a Signata session are different spans and neither contains the
other.

**A capture run outlives the session that started it, which is why it has an
identifier at all.** Signata runs one capture run at a time, and a run is not
ended by a quit or a crash: the cadence is recorded on disk, and the next time
protection is armed the same run is picked up rather than a new one begun. So a
start and its stop can sit either side of a `sessionEnded`/`sessionStarted`
pair, with any amount of history between them, and pairing them by position
rather than by `captureRunID` would go wrong the first time an entry was
dropped.

**A resumed run writes no second start.** It is the same run continuing, and a
second start entry would tell a reader a new one began. What a reader sees
instead is the session entries between the start and the stop, which is the
honest picture: nothing was captured while nothing was running.

**The stop does not say why it stopped.** A run ends for several different
reasons — the owner stopped it, protection was disarmed, the setting was
switched off — and publishing a token for each would mean publishing a closed
set this document then has to keep closed, ahead of an application that does
not yet write one. The entry records that the run stopped; the reason
ordinarily sits beside it, as a `disarmed` entry, a `settingChanged` on
`evidence.intervalCapture`, or a `sessionEnded`. **If a stop reason is ever
recorded it will be a new `detail` member and a new version of this document**,
never a repurposed `cause`.

### What a capture run deliberately does not record

**Skipped captures are not in this log.** An interval that comes due and takes
no photograph — the lid is closed, the battery is low — records a skip in a
plain file beside the evidence, `camera-skips.json`, and not here. **That file
is not tamper-evident**: nothing hashes it, nothing links it to this chain, and
it must never be read as though it were part of one. It is also camera-only, so
an interval that skipped while only screenshots were enabled leaves no durable
record anywhere at all.

This is stated rather than left to be discovered, because the arithmetic
invites the wrong conclusion. A six-hour run with the lid shut at the
one-minute cadence is 360 skips, and a reader who went looking for them in the
chain and found none could otherwise reasonably conclude that none happened.

**Per-capture digests are in the chain, and they are not in these entries.**
Each capture a run produces writes its own `evidenceCaptured` entry, which is
where the fingerprint and the item's identity live. The run entries say only
that a run happened and at what rate.

### Run entries are best effort, and absence is not a finding

**The absence of a capture-run entry is no evidence that no capture
occurred.**

No chain write in this format is guaranteed: Signata appends without retrying,
and if an append fails the entry is gone and nothing later recovers it. So a
run whose start entry was dropped looks, in the file, exactly like a run that
never began — while the `evidenceCaptured` entries of its captures may have
landed perfectly well, leaving captures that appear to belong to no run.
**That is not a defect and must not be reported as one.**

The same holds in the other direction. A start with no stop after it means
either that the run was still going when the log ends or that the stop was
dropped, and the file alone does not say which. A verifier may report an
unmatched start; it must not treat one as a chain defect, and it must not
treat one as evidence that capture is still running.

None of this is a chain-integrity problem. Nothing is corrupted, no `seq` is
skipped, and a log missing any number of these entries verifies intact,
correctly, because the entries never existed in the file.

## Sessions

`sessionStarted` and `sessionEnded` pair through `detail.sessionID`. A start
carries an identifier for the run; the matching end carries the same
identifier and closes it.

**A start with no matching end means the run was terminated without warning,
and a verifier should say so.** A graceful quit gets to write its own
`sessionEnded`. A force quit, a kernel panic and a power cut do not — nothing
is executing to write anything. So a log whose last session was never closed
is a log of a run that was cut short.

That is a finding about the recording, not about the chain. **It must not
change the exit code**, and a verifier must not report it as a break: the
whole point of the observation is to make a force quit visible, and a force
quit that reads as tampering tells the reader the opposite of the truth.

**A log can carry more than one unclosed session, and that is not itself a
finding.** A session's start is never revisited once the file moves on — the
next launch gets a new `sessionID`, not the old one — so every ungraceful
stop leaves a permanent gap behind. Crashes, force quits and power cuts do
this in the field, and in Signata's own development so does every test run
that launches and kills the app. A log that has been through several of those
can carry a count of unclosed sessions with no relationship to whether
anything is wrong with the file.

A verifier should therefore report on two different things, and keep them
visually separate:

- **The headline: is the log's *final* session open?** This is the one
  question worth a sentence, because it is the one still-open session a
  reader holding this file right now can act on — the run the log actually
  ended on. It names no identifier: the point is what happened, not which
  UUID it happened to.
- **The count: how many *earlier* sessions never closed?** Real information,
  reported as a number rather than dropped — but a number, not a list. A log
  that has passed through ninety crash-and-relaunch cycles should not turn a
  chain-integrity report into ninety lines of UUIDs; the one that matters is
  the last one, and burying it defeats the report.

**These two are independent, and a verifier must not gate one on the other.**
A log whose final session closed gracefully can still have force quits behind
it, and that history does not stop being true because the file happens to end
tidily. Reporting the count only when the headline fires hides it on precisely
the logs where it is the only thing left to say.

Signata itself makes the same observation from the other side, and records
what it concludes as `detail.outcome` on the next launch's `sessionStarted`,
along with the last `seq` the previous run reached in `detail.from`.

**How it reaches that conclusion was described wrongly here, and the
description is corrected rather than removed.** Every version of this document
before 2.3 said that Signata *"writes a marker at launch and clears it at
graceful termination, so a marker still present at the next launch means the
previous run ended uncleanly."* **The clearing half was true when it was
written for version 2, and stopped being true a day later, at version 2.1.**
Clearing the marker made a clean verdict unreachable: with no marker, the next
launch concluded there had been no previous run at all, so every graceful quit
reported as `unknown` and was indistinguishable from a first-ever launch. The
fix was to stop clearing it. Signata has not cleared it since, and this
sentence has described a replaced mechanism ever since.

What is actually true: **the marker means "a run started", not "a run is still
going", and the verdict comes from looking that marker up among the
`sessionEnded` identifiers in the log itself** — the same pairing this section
already asks a verifier to perform, performed by Signata over its own file.
The marker is overwritten at each launch and is never cleared. The order of
decision, which matters because more than one of these can be true at once:

1. **No marker at all** — no previous run is known. `outcome: unknown`.
2. **The log could not be read** — see
   [`logReadFailed`](#event-kinds). `outcome: unreadable`, and deliberately
   **no `from`**, because the sequence number would have come from the read
   that failed.
3. **The marker's identifier appears among the log's `sessionEnded`
   entries** — the previous run signed off. `outcome: clean`.
4. **Otherwise** — the previous run started and never signed off.
   `outcome: unclean`.

This is corrected rather than quietly deleted for the same reason the
[`refused` correction](#reserved-outcome-values) is: an implementer who took
the old sentence at face value would test for the marker's *presence* and
would build the wrong logic, with a graceful quit and a force quit confusing
themselves for each other. It changes nothing about the verification
algorithm — a verifier reads only the log and never sees the marker — but the
document was describing a mechanism that had been replaced.

Version 2.3 adds a fifth possibility between steps 3 and 4, `incomplete`, for
the case where the previous run's `sessionEnded` write was attempted and
reported failure. It is specified in [Failed writes](#failed-writes), together
with the rule that neither it nor a `logWriteFailed` entry may soften anything
this section requires a verifier to report.

This is the honest limit of any in-process design: a program that is not
executing cannot record its own death. An attacker who force-quits Signata
and never lets it run again leaves a log ending in an open session, and that
open session is the whole of the evidence.

## Failed writes

Version 2.3. Signata's appends to this log can fail — a full volume, a
permissions change, a transient I/O error — and when one does the entry is
gone, nothing retries it, and nothing later recovers what it would have said.
Versions before 2.3 had no vocabulary for recording that *inside* the file,
for the reason
[Challenge entries are best effort](#challenge-entries-are-best-effort)
gives: an entry saying "this log could not be written" cannot be written to
the log that has just refused a write.

Version 2.3 adds vocabulary for saying it at the **next launch** instead, in a
new process, opening a file that may since have become writable. Two
additions, answering two different questions:

- **`logWriteFailed`**, a new kind — *which* writes were lost from an earlier
  run, how many, and when.
- **`incomplete`**, a new `sessionStarted` `outcome` — what the *absence* of a
  `sessionEnded` means, in the case where its write is known to have been
  attempted and to have reported failure.

Neither replaces the other, and the reasons are worth stating, because a
reader could reasonably expect one of them to have been enough.

**Why the outcome token alone would not do.** `incomplete` can only ever
describe the sign-off write, because the sign-off is the only lost write that
changes what the log says about a session. But the loss that matters most is a
dropped `authorizationChallenged` entry — *"someone tried to stop Signata at
03:14 and could not"* — which changes no session verdict, and under a
token-only design would leave no trace in the log at all. A `logWriteFailed`
entry is the only place that fact can ever land in this file.

**Why the kind alone would not do.** The next launch's `sessionStarted` entry
has to carry *some* outcome, and without `incomplete` the only available one
is `unclean` — a force quit that did not happen. A companion entry sitting
beside a `sessionStarted` that still claims `unclean` leaves the wrong claim
in the log and asks every reader to correct it from context. `incomplete`
exists so that the entry making the claim is the entry that gets it right.

**Neither is folded into `unknown`, and that is deliberate.** `unknown`
already means *no previous run is known* — see [Sessions](#sessions). Folding "we know
the record is incomplete" into the same token as "we never knew" would make
two genuinely different facts render identically to every reader, human and
machine, which is the confusion this format has repeatedly spent versions
undoing.

### The `logWriteFailed` entry

An ordinary chained entry — ordinary `seq`, ordinary `prev`, hashed like any
other line — written at a launch that follows a run whose writes failed. Its
`detail` carries:

| Field | Meaning |
| --- | --- |
| `sessionID` | The **earlier** run whose writes failed. Not the run writing this entry. |
| `outcome` | `unwritable`, paralleling `logReadFailed`'s `unreadable`. |
| `failureCount` | How many writes reported failure in that run, as a decimal string. |
| `firstFailureAt` | When the first of them failed, ISO-8601. |
| `lastFailureAt` | When the last of them failed, ISO-8601. |
| `lastFailureKind` | The `kind` of the entry whose write failed last. |

Signata writes it immediately before that launch's own `sessionStarted` entry,
so it ordinarily sits one line above the entry whose `outcome` it explains.
**A verifier must not depend on that adjacency.** The two are linked by
`detail.sessionID` — the `logWriteFailed` entry names the *previous* run, the
`sessionStarted` entry beside it names the new one and describes the previous
one in its `outcome` — and either can appear without the other. A run whose
mid-session writes failed but whose sign-off landed produces a
`logWriteFailed` entry beside a `sessionStarted` that says `clean`, correctly.

**`detail.sessionID` here is a subject, not a pairing token.** Only
`sessionStarted` and `sessionEnded` participate in the session pairing
described in [Sessions](#sessions). A `logWriteFailed` entry naming a session
must never open one, and must never be treated as closing one — it is a
statement *about* a run, written after that run is over, and a verifier that
folded it into the pairing walk would close sessions that were never closed.
Key the pairing off `kind`, exactly as the algorithm below does.

**More than one may name the same session, and that is not a defect.** The
entry is written at a launch, and if that launch's own `sessionStarted` write
then fails, the launch after it says the same thing again. A duplicated true
statement is the deliberate choice over the bookkeeping that would be needed
to make it exactly once. A verifier must not read a repeat as tampering.

**It says the log is incomplete, not that the log is corrupt.** Those are
different facts and only one of them is true here. No `seq` is skipped by a
failed write — the entry never entered the file, so the chain never counted
it — and a log carrying any number of these entries verifies intact, exactly
as it did before.

### `incomplete` on `sessionStarted`

Written in place of `unclean` when the previous run's `sessionEnded` write was
attempted and reported failure. It carries `detail.from` — the last `seq` that
run reached — exactly as `unclean` does; the read that produced that number
succeeded, unlike the `unreadable` case where `from` is deliberately omitted.

It is a narrower claim than it may look. It says *the sign-off write was
attempted and failed*, not *the run ended gracefully*: Signata cannot know the
second, and this token must not be read as asserting it.

### The name, and one it is deliberately not

Signata has an internal notion by the similar name `chainWriteFailed`, which
appears in its diagnostics and its alerts and **never appears in this log at
all**. `logWriteFailed` is deliberately a different name rather than a reuse
of that one, so that a reader meeting the token never has to work out which of
two provenances is meant. The rule that separates them is one line and holds
in both directions: **`chainWriteFailed` is never in the log; `logWriteFailed`
is only ever in the log.**

### These entries explain; they must not excuse

**A verifier must not let a `logWriteFailed` entry, or an `incomplete`
outcome, suppress or soften the still-open-session finding
[Sessions](#sessions) requires, and neither may change the exit code.**

That is a rule and not advice, and the reason is that the claim and the thing
it claims about live in the same file. A `logWriteFailed` entry is an ordinary
line in an append-only log, and anyone who can write that log can append one.
An attacker who force-quits Signata creates exactly the gap this section
offers an innocent explanation for — and can then append a `logWriteFailed`
entry naming the session they interrupted, or edit the newest
`sessionStarted` to read `incomplete`, to supply that explanation themselves.
**A verifier that accepted an open session because the log said a write had
failed would be forgeable by one line, and forgeable precisely in the case the
finding exists to catch.**

So the entry **explains without excusing**. The `sessionEnded` genuinely is
not in the file. That a run ended without recording its own end remains a true
statement about the artifact, and a verifier's headline must keep saying it,
in the same words, whether or not an explanation sits nearby. What these
entries add is a possible reason, placed next to the finding for a reader to
weigh — never a fact that retires it.

The rule binds in the other direction too: **a `logWriteFailed` entry must not
raise the exit code either.** It is not a chain defect and it is not evidence
of one. The exit codes in
[Using the reference verifier](#using-the-reference-verifier) are unchanged, in
both directions, by everything in this section.

A verifier that wants to surface these entries may — printing what the log
claims, attributed to the log, is useful to a human reader. What it may not do
is act on the claim: no suppressed note, no downgraded wording on the finding
itself, no different exit code. If the two are ever hard to tell apart, the
test is whether a log with the explanation and a log without it produce the
same verdict and the same exit code. They must.

### Absence is still not evidence

**A log with no `logWriteFailed` entry does not mean that no write ever
failed.** The mechanism is best effort at every step. The next launch may have
been unable to write the entry too. The record of the failure may never have
been persisted at all — the likeliest single cause of a failed log write is a
full volume, which is equally likely to defeat whatever tried to remember the
failure. A process killed outright remembers nothing. And a Mac that never
runs Signata again produces no next launch to write anything.

This is the same limit that already applies to `sessionEnded` and to
`authorizationChallenged`, and it applies to the explanation as much as to the
thing explained: presence of one of these entries is a claim, absence of one
is not a finding, and neither changes what the chain itself proves.

## The chain

Each chained entry carries `seq`, incrementing by exactly 1, and `prev`, the
SHA-256 of the **previous line's literal UTF-8 bytes** as stored — not a
re-encoding of the parsed value.

The first chained entry uses the genesis sentinel:

```
prev = "0000000000000000000000000000000000000000000000000000000000000000"
```

**Hash the bytes, not a re-serialization.** Any re-encoding would have to agree
with the writer byte-for-byte, and a disagreement would be indistinguishable
from tampering. Hashing stored bytes removes that failure mode entirely, and is
what makes an independent implementation practical: a verifier does not need to
reproduce Swift's `JSONEncoder` output.

Signata writes with sorted keys and an ISO-8601 date strategy so its output
is reproducible, but **verification does not depend on that**. A chain authored
with different whitespace or key formatting verifies correctly, provided each
`prev` matches the bytes actually stored. The test suite pins this with a
fixture authored by the Python tool and verified by the in-app implementation.

## Pre-chain history

Entries written before chaining was introduced have no `seq` or `prev`. They
are valid history and are never rewritten — having the application retroactively
hash its own past evidence is precisely the operation this format exists to
detect.

A verifier must therefore accept unchained entries **before** the chain begins,
and reject them **after** it begins: an unchained line following a chained one
means an entry was inserted or the log was edited.

## Verification algorithm

```
pre_chain = 0; chained = 0
previous_seq = null; previous_line = null

for each non-blank line:
    parse seq and prev
    if seq or prev is absent:
        if previous_seq is null: pre_chain += 1; continue
        else: BROKEN at previous_seq + 1

    if previous_seq is null:
        if prev != GENESIS: BROKEN at seq
    else:
        if seq != previous_seq + 1: MISSING between previous_seq and seq
        if prev != sha256_hex(previous_line): BROKEN at seq

    previous_seq = seq; previous_line = line; chained += 1
```

Outcomes: `intact`, `pre-chain only`, `broken at N`, `entries missing between
N and M`, `empty`.

Session pairing runs afterwards, over the same entries, and only when the
chain verified. It reports, it does not judge:

```
open = []
latest_started = null
for each parsed entry, in order:
    if kind == "sessionStarted":
        open.append(detail.sessionID)
        latest_started = detail.sessionID
    if kind == "sessionEnded" and detail.sessionID is not null and detail.sessionID in open: remove it

final_open = open is non-empty and open[-1] == latest_started

if final_open:
    note that the log ended while Signata was still running (no identifier)

earlier = len(open) - (1 if final_open else 0)
if earlier > 0:
    note the count of earlier sessions that never closed
```

Only `sessionStarted` and `sessionEnded` take part in this walk. A
`logWriteFailed` entry carries a `detail.sessionID` too, and it is not a
participant here — it names a run it is reporting on, not one it opens or
closes. Nothing in [Failed writes](#failed-writes) changes a line of the walk
above, and nothing in it may change what the walk reports.

### Head-key provenance, checked without cryptography

`verify-signata-log.py` runs one further check, also only once the hash
chain has verified, and it needs no cryptography at all — it is bookkeeping
over the log's own structure:

```
introduced = {}
for each parsed entry, in order:
    if kind == "signingKeyIntroduced" and detail.keyID is a string:
        introduced.add(detail.keyID)
    if kind == "chainHeadSigned":
        if detail.keyID not in introduced: BROKEN — names a key never introduced earlier in this log
```

This is deliberately narrow. It cannot tell you a signature is genuine —
that needs `verify-signata-head.sh`, described in
[Chain-head anchoring](#chain-head-anchoring) below — and it does not check
that `detail.digest` correctly names the entry at `detail.coversSeq`. What it
does check is whether a `chainHeadSigned` entry's `keyID` corresponds to any
`signingKeyIntroduced` entry earlier in the same file. That is worth having
on its own: the newest entry in a log is otherwise unprotected by the hash
chain — nothing links to it yet — so an attacker editing it to claim a
different signing key changes no hash link at all. This check is one of the
few things here that still notices that specific edit, with no OpenSSL and
no key material required. A clean result from it means "this log is not
naming a signing key it never recorded introducing," nothing stronger.

A verifier that predates version 2.1, or one that chooses not to implement
this check, still verifies the hash chain of a log containing these entries
correctly — this is an additional check on top of chain integrity, not a
part of it, and a verifier that skips it is not thereby getting chain
verification wrong.

## Chain-head anchoring

Version 2.1 adds a second, narrower layer on top of the hash chain: signing
the newest entry itself, rather than only linking forward from it.

> **Signata signs, on one occasion only, and does not publish.** These two
> entries are written by a release — but far more narrowly than "Signata signs
> its log" would suggest, and the narrowness is the point.
>
> **What writes them.** Signata signs the chain head when the user disarms it
> by hand, and on no other occasion. Arming does not sign. Quitting does not
> sign. Neither does the entitlement backstop, the sleep gate, or any timer.
> A hand disarm produces one `chainHeadSigned` entry, and the first hand
> disarm on a given Mac is preceded — once, ever — by the single
> `signingKeyIntroduced` entry that Mac will have.
>
> **Signing requires the person to be present.** The key lives in the Secure
> Enclave behind a presence check, so a signature is produced only if someone
> authenticates at the moment of the disarm. If that check is declined, times
> out, or the Enclave is unavailable, the disarm still happens and **no
> signature entry is written**. This is deliberate: the entry means *a person
> was present and signed*, and it would be worth less than nothing if it could
> be produced without one.
>
> **So absence is still not a finding.** If you are looking for these entries
> in your own log and do not see them, the ordinary explanation is that
> nothing has hand-disarmed this Mac — not that anything is wrong. A log with
> no `chainHeadSigned` entry is a normal log. Their absence is not evidence of
> tampering, and a verifier must not report it as such.
>
> **Off-machine publishing is not built.** Nothing in the shipping app sends a
> head anywhere. Publishing is the half of this mechanism that would let a
> reader check a head against a copy Signata could not have altered after the
> fact, and until it exists, every signature here is one the same machine
> could have produced at any time — see *What this does and does not close*
> below, which is unchanged and still governs.
>
> **The honest reading of the rest of the log is unchanged**, and is the one
> in
> [What the chain does and does not prove](#what-the-chain-does-and-does-not-prove):
> everything after the most recently signed head is unprotected, and a
> wholesale rebuild is not detectable from inside the file.

### `signingKeyIntroduced`

Before Signata signs anything, it writes one of these, carrying the public
key it will sign with:

- `detail.publicKey` — the public key, DER-encoded (X.509
  SubjectPublicKeyInfo, ECDSA P-256 — the same encoding `openssl ec -pubout
  -outform DER` and CryptoKit's `P256.Signing.PublicKey.derRepresentation`
  both produce), lowercase hex.
- `detail.keyID` — the first 16 lowercase hex characters of the SHA-256
  digest of those DER bytes. It names the key; it is not key material, and
  nothing about it lets a reader recover the key.

The key is generated inside, and never leaves, a Secure Enclave. This entry
is the only place a verifier — or Signata itself, on a later run — can read
the public key from; there is nowhere else it is published.

### `chainHeadSigned`

Written once a head is signed. Carries:

- `detail.coversSeq` — the `seq` of the chain entry the signature covers, as
  a decimal string. This is *not* the `seq` of the `chainHeadSigned` entry
  itself: this entry's own `seq` and the `seq` it covers are two different
  numbers, and `coversSeq` says which one this field is.

  **The gap between them is not always one.** Ordinarily
  `chainHeadSigned`'s own `seq` is `coversSeq + 1` — the next chain position
  after whatever it signed. But the *first* time a key signs anything, a
  `signingKeyIntroduced` entry (below) is written immediately before the
  signature, in the same operation, carrying the public key a verifier needs.
  That entry sits between the covered entry and the signature, so for a
  first signature `chainHeadSigned`'s own `seq` is `coversSeq + 2`, not
  `coversSeq + 1`. A verifier must locate the signed entry by `coversSeq`
  itself, never by assuming a fixed offset from the `chainHeadSigned` entry's
  own position.
- `detail.digest` — the SHA-256 of that entry's stored line, lowercase hex.
  This is the same value a verifier already computes while checking the
  hash chain: it is exactly what the *next* entry's `prev` would be,
  computed one entry earlier than that next entry exists.

  Worked example, the same way [the `prev` example above](#the-chain) hashes
  a stored line by hand. This prints the fingerprint of the first line of
  `samples/intact.jsonl`:

  ```bash
  head -1 samples/intact.jsonl | tr -d '\n' | shasum -a 256
  ```

  A `chainHeadSigned` entry with `coversSeq: "1"` covering that log would
  carry exactly this value, unquoted, as its `digest` — the identical
  computation, over the identical bytes, that a verifier already performs
  while walking the hash chain.
- `detail.signature` — the signature, DER-encoded ECDSA, lowercase hex.
- `detail.keyID` — which introduced key produced it.

### The signing payload

The signature covers this exact byte string, with `$SEQ` standing for the
decimal `seq` from `detail.coversSeq` and `$DIGEST` for the 64-character
lowercase-hex value of `detail.digest`:

```
signata-chain-head:v1:$SEQ:$DIGEST
```

Built by literal concatenation — `"signata-chain-head:v1:" + seq + ":" +
digest` — never by re-encoding either value through JSON or anything else.

The position is inside the signed content on purpose: signing the digest
alone would produce a signature that stays valid if lifted onto a different
`seq`, which is a forgery this format would otherwise not see. The `:`
delimiters are unambiguous by construction rather than by convention: a
decimal `seq` can never itself contain `:`, so no `(seq, digest)` pair can
be mistaken for a different one, regardless of what characters `digest`
happens to contain.

### Verifying a signature

This needs ECDSA P-256, which the Python standard library does not provide,
so it is a separate tool: [`verify-signata-head.sh`](../verify-signata-head.sh),
which shells out to OpenSSL 3 the same way
[`verify-signata-license.sh`](../verify-signata-license.sh) does, and for
the same reason.

```bash
./verify-signata-head.sh security-events.jsonl
```

It finds the newest `chainHeadSigned` entry in the log, then the key to
check it against: the `signingKeyIntroduced` entry whose `detail.keyID`
matches the head's `detail.keyID`, among those at or before the head's own
`seq` in the file, preferring the newest such match. It rebuilds that key's
SPKI PEM from the hex DER in `detail.publicKey`, reconstructs the signing
payload from `detail.coversSeq` and `detail.digest`, and checks the
signature in `detail.signature` against it with OpenSSL.

It also distinguishes, in what it reports, between the key or signature
being **absent**, being **hex but not valid DER**, and the signature simply
**not verifying**. The first two are structural problems with the input —
something is malformed independently of any cryptography — and are reported
as such rather than folded into "the signature does not verify," which is
reserved for the case where the input is well-formed and the check itself
fails.

**A signature that verifies against a key introduced later in the file is a
failure, not a pass.** That key was not the one in force when the head was
signed, whatever order the file happens to be in today. Accepting it would
let an attacker who has since introduced a key of their own retroactively
"verify" a head they forged, which defeats the entire point of binding the
signature to a specific key in the first place.

If no `signingKeyIntroduced` entry matches, at or before that position, the
head cannot be verified, and the tool says so — it does not fall back to
treating some other key as good enough.

### What this does and does not close

**The rest of the chain needs nothing new.** `chainHeadSigned` and
`signingKeyIntroduced` are ordinary chained entries — same `seq`, same
`prev`, hashed the same way as any other entry. `verify-signata-log.py`
verifies a log containing them with no changes and no added dependency, and
it does not check the signature itself: it was never able to, and remains
exactly as capable as it was before this section existed.

**It closes part of "edits to the newest entry," not all of it.** A verified
head signature proves that whichever entry it covers had the digest it
claims, at the time of signing, under the key it names. It says nothing
about any entry Signata has not yet signed — including, ordinarily, the
entry that is newest *right now* — and a log that was never signed, or one
whose signed entries were stripped back out, is exactly as unprotected here
as it always was.

**It does not close a wholesale rebuild.** An attacker with full control of
the file can introduce their own key with their own `signingKeyIntroduced`
entry and sign their own forged head with it; nothing inside the file
distinguishes that from a genuine key introduction, because the file is the
only place either kind of key is recorded. What signing buys is narrower:
it makes it impossible to *silently* swap out the key for an already-signed
head — see [Head-key provenance](#head-key-provenance-checked-without-cryptography)
above for the one non-cryptographic check this format offers on that
front — and it means an attacker cannot forge a signature under the *real*
key at all, because that key never leaves the Enclave it was generated in.

**The off-machine-published head is a different, unrelated artifact.**
Signata can also publish a one-line summary of the current head —
`Signata chain head — seq N — digest — timestamp` — to a delivery channel
the user already has configured, so a copy exists somewhere this file
cannot be edited from. That line carries no signature and no key material by
design, so that a channel used for alerts does not also leak event content.
Nothing here or in `verify-signata-head.sh` checks it against anything; it
is a human-readable receipt, not an input to this tool.

## What the chain does and does not prove

**Detects:** editing any entry other than the newest, deleting entries,
reordering entries, truncation followed by forged appends, and any entry whose
`prev` does not match its predecessor.

**Does not detect:**

- **Edits to the newest entry.** Nothing links to it yet, and the hash chain
  alone still cannot see an edit here — that has not changed. Version 2.1
  adds a narrower defense against it, a chain head signed on-device with a
  key that cannot be exported; see
  [Chain-head anchoring](#chain-head-anchoring). It only covers what was
  actually signed, so a chain that was never signed, or one whose signed
  entries were later stripped back out, is back to exactly this limitation.
- **A wholesale rebuild.** An attacker who understands this format can delete
  the log and construct a fresh valid chain. Detecting that requires an anchor
  the attacker cannot rewrite — a published chain head or a Secure Enclave
  signature.
- **Anything after disk removal.** If the drive leaves the machine, no
  on-device artifact helps.

The chain raises the cost of casual editing, accidental corruption, and
selective deletion. It is not a defense against a determined, resourced
adversary, and it should never be described as one.

## Using the reference verifier

```bash
python3 verify-signata-log.py ~/Library/Containers/com.stacknscope.Signata/Data/Library/Application\ Support/Signata/security-events.jsonl
```

**Name the interpreter rather than relying on the script's shebang.** On macOS
`/usr/bin/env python3` can resolve to a developer-tools shim that exits `1`
with no output when no interpreter is selected, which is indistinguishable from
a verdict of "broken" to anything reading the exit status. The reference
verifier prints something on every exit it produces, so a silent non-zero exit
is never its verdict.

Exit codes: `0` intact or pre-chain only, `1` broken, entries missing, or a
`chainHeadSigned` entry names a key never introduced earlier in the log, `2`
log unreadable, `3` the tool refused to run because it could not identify the
interpreter running it — a refusal, never a verdict about a log. An
unterminated session is exit `0` with an extra line.
Nothing in [Failed writes](#failed-writes) changes any of these, in either
direction: a `logWriteFailed` entry neither raises an exit code nor lowers
one, and the reference verifier prints nothing for it.

Sample logs that exercise the intact, tampered, missing-entry,
unterminated-session, multiple-unterminated-session, unintroduced-key and
unrecognised-kind paths are in [`samples/`](../samples), and the
[README](../README.md) walks through running them.

Four of them exercise the unrecognised-kind path rather than one, because
every kind added since version 2.4 is unrecognised by this verifier and each
addition is demonstrated rather than asserted:
`samples/remote-commands.jsonl` (version 2.5), and version 2.6's
`samples/bluetooth-and-power.jsonl`,
`samples/evidence-entries.jsonl` and `samples/interval-capture.jsonl`. All
four verify intact, which is the rule at the end of
[Event kinds](#event-kinds) shown working.

Checking a signed head's cryptography is a separate tool,
[`verify-signata-head.sh`](../verify-signata-head.sh); see
[Chain-head anchoring](#chain-head-anchoring).

## Versioning

Changes that alter how `prev` is computed, or the meaning of `seq`, require a
new version of this document and a verifier that handles both. Adding optional
fields does not, because verifiers ignore unknown fields.

**Version 2.9 (2026-12-18).** One new `kind`, `evidenceUploaded`, carrying the existing
`evidenceID` and `cause` members, and one new `settingChanged` identifier,
`organization.evidenceUpload`, taking the closed set from twenty-six to
twenty-seven. `cause: organization` now appears on a third kind. See
[Copies sent to an organization](#copies-sent-to-an-organization). No new
`detail` member.

Nothing about `seq`, `prev`, hashing or the chain verification algorithm
changed, and the reference verifier is unmodified.
`samples/evidence-uploaded.jsonl` is the proof, and `./test-samples.sh` pins it.

**Version 2.8 (2026-12-18).** One new `cause` token, `organization`, on `armed` and
`settingChanged`, and two new `settingChanged` identifiers,
`setting.armAtLaunch` and `organization.reporting`, taking the closed set from
twenty-four to twenty-six. `cause` had not appeared on `settingChanged` before.
See [`cause: organization`](#cause-organization). No new `kind` or `detail`
member.

Nothing about `seq`, `prev`, hashing or the chain verification algorithm
changed, and the reference verifier is unmodified.
`samples/organization.jsonl` is the proof, and `./test-samples.sh` pins it.

**Version 2.7 (2026-12-17).** One new `cause` token, `launch`, on `armed`
entries. See [`cause: launch` on `armed`](#cause-launch-on-armed), which also
writes down an ordering that version 2.4's scheduled arming already produced and
this document never mentioned. No new `kind`, `detail` member or `setting`
identifier.

Nothing about `seq`, `prev`, hashing or the chain verification algorithm
changed, and no previously specified entry's bytes changed. The reference
verifier is unmodified: it has never read `detail.cause`.
`samples/launch-armed.jsonl` is the proof, and `./test-samples.sh` pins it.

This lands **before** the Signata build that writes it ships. Nothing shipping
today writes `launch`.

**Version 2.6 (2026-08-22).** Three additions in one revision, eight new
kinds between them, and two new `settingChanged` identifiers.

- **`bluetoothPaired`, `bluetoothUnpaired`, `powerAdapterAttached` and
  `powerAdapterDetached`** — a Bluetooth device gaining or losing a pairing
  with this Mac, and the Mac starting or stopping drawing power from its
  adapter. None of them carries a `detail` object. **A pairing is not a
  connection**: headphones returning to range produce nothing, pairing state
  is read by polling rather than by notification, and the absence of these
  entries is evidence only that no bond was created or removed while Signata
  was running. Defined at the end of [Event kinds](#event-kinds).
- **`evidenceCaptured` and `evidenceDeleted`**, with the `detail` members
  `evidenceID`, `evidenceKind`, `evidenceDigest` and `eventID`, and two new
  `cause` tokens, `retention` and `cap`. Evidence files are fingerprinted as
  they are written and the fingerprint goes into the chain; deletions are
  recorded with what deleted them. All of it is in
  [Evidence in the chain](#evidence-in-the-chain), along with the rule that a
  digest this log claims for itself may not be treated as a verification, may
  not soften any finding, and may not change an exit code. **That rule is the
  load-bearing part of this addition**, and it is version 2.5's rule pointed at
  a third claim: the log is appendable by anyone who can write it, so a
  fingerprint the log offers for a file that is not in the log is a claim, not
  a check.
- **`intervalCaptureStarted` and `intervalCaptureStopped`**, with the `detail`
  members `captureRunID` and `cadenceSeconds`, and the identifiers
  `evidence.intervalCapture` (`on`/`off`) and
  `evidence.intervalCaptureCadence` (seconds, as a string), taking the closed
  setting set from twenty-two to twenty-four. A capture run is bracketed
  rather than each capture recorded, for the reason
  [Interval capture](#interval-capture) gives; the cadence is in the start
  entry so that a reader can tell a fifteen-minute run from a one-minute one
  without reconstructing settings history. That section also states what is
  deliberately **not** here: skipped captures, which go to a plain
  `camera-skips.json` beside the evidence that **is not tamper-evident and
  must never be read as though it were**.

Nothing about `seq`, `prev`, hashing or the chain verification algorithm
changed, and no previously specified entry's bytes changed. A verifier written
against version 2.5, 2.4, 2.3, 2.2, 2.1, 2 or 1 reads a version 2.6 log and
reports the same verdict about its integrity; it simply does not name the new
kinds. `verify-signata-log.py` needs no change to verify a log containing
these entries, and gets none for it: it reads exactly two `detail` members —
`detail.sessionID`, to pair sessions, and `detail.keyID`, for the head-key
provenance check version 2.1 added — and keys both off `kind`, so every
`detail` member added here is invisible to it and every kind added here is an
unrecognised kind it correctly verifies and ignores. None of this addition
carries cryptographic material or a cross-entry invariant for a verifier to
check.

**Three samples are the proof rather than the assertion.** One per addition —
`samples/bluetooth-and-power.jsonl`, `samples/evidence-entries.jsonl` and
`samples/interval-capture.jsonl` — each carrying the new entries of one of
them. Run through the unmodified verifier each reports `Chain intact` and
exits `0`, and `./test-samples.sh` pins all three. If any of those checks ever
needs a code change to pass, the additive-over-2.5 claim above is false.

This lands **before** the Signata build that writes these entries ships, which
is the order the project's D6 rule requires. Nothing shipping today writes any
of them; a log that does not contain them is not missing anything, and — per
the two best-effort rules above — a log that does contain some of them may
still be missing others without anything being wrong.

**Version 2.5 (2026-08-14).** Added `remoteCommand`, the `detail.command` and
`detail.refusalReason` fields it carries with the nine refusal tokens, and
three `settingChanged` identifiers — `setting.remoteCommands`,
`setting.remoteDisarm` and `remote.pairing` — taking the closed set from
nineteen to twenty-two. `remote.pairing` carries `to: "reconfigured"` with no
`from`, for the credential reason `delivery.*` redacts for, applied to the
second factor itself. All of it is defined in
[Remote commands](#remote-commands), along with the rule that an `accepted`
entry may not be treated as authorisation, may not soften any finding, and may
not change an exit code. **That rule is the load-bearing part of this
version**, and it is the failed-write rule pointed at a different claim: the
log is appendable by anyone who can write it, so an authorisation the log
claims for itself is a claim, not a clearance.

Also corrects one thing this document had wrong rather than merely incomplete.
[Reserved `outcome` values](#reserved-outcome-values) said `accepted` was
*"not written by any version of Signata"*, which version 2.5 makes false. It
is corrected in place rather than deleted, exactly as `refused` was when
version 2.2 made the same sentence false about that token — a specification
whose reservations are trusted has to say when one of them was claimed.
`refused` now appears on a second kind as well, and that sentence is extended
rather than rewritten.

Nothing about `seq`, `prev`, hashing or the chain verification algorithm
changed, and no previously specified entry's bytes changed. A verifier written
against version 2.4, 2.3, 2.2, 2.1, 2 or 1 reads a version 2.5 log and reports
the same verdict about its integrity; it simply does not name the new kind,
and meets an unfamiliar `outcome` token as the unfamiliar value this document
has always told it to expect. `verify-signata-log.py` needs no change to
verify a log containing these entries and has none: it reads exactly two
`detail` members — `detail.sessionID`, to pair sessions, and `detail.keyID`,
for the head-key provenance check version 2.1 added — and keys both off
`kind`, so `detail.command` and `detail.refusalReason` are invisible to it and
`remoteCommand` is an unrecognised kind it correctly verifies and ignores.
This addition carries no cryptographic material and no cross-entry invariant
to check. `samples/remote-commands.jsonl` is the proof rather than the
assertion: the unmodified verifier reports it `Chain intact`, and
`./test-samples.sh` pins that.

This lands **before** the Signata build that writes these entries ships, which
is the order the project's D6 rule requires. Nothing shipping today writes a
`remoteCommand` entry; a log that does not contain one is not missing
anything, and — per
[These entries are best effort](#these-entries-are-best-effort-and-absence-is-not-evidence) —
a log that does not contain one never will be.

**Version 2.4 (2026-08-11).** Three `settingChanged` identifiers added:
`rules.allowlist`, `rules.schedule` and `rules.alertRouting`, taking the set
from sixteen to nineteen. All three carry `to: "reconfigured"` with no `from`,
extending a pattern that until now belonged to `delivery.*` alone — recorded
as an extension rather than made silently, because the paragraph describing
that pattern called it the one entry of its kind, and it is no longer.

Nothing about `seq`, `prev`, hashing or the chain verification algorithm
changed. `verify-signata-log.py` needs no change to verify a log containing
these entries and has none: it has never read `detail.setting` at all — it
pairs sessions by `detail.sessionID` and keys off `kind`.

This lands **before** the Signata build that writes these entries ships, which
is the order the project's D6 rule requires. Nothing shipping today writes a
`rules.*` entry; a log that does not contain one is not missing anything.

**Version 2.3 (2026-08-11).** Added `logWriteFailed`, the `outcome` tokens
`incomplete` (on `sessionStarted`) and `unwritable` (on `logWriteFailed`), and
the `failureCount`, `firstFailureAt`, `lastFailureAt` and `lastFailureKind`
detail fields the new kind carries — all defined in
[Failed writes](#failed-writes), along with the rule that neither the new kind
nor the new token may suppress or soften a still-open-session finding or
change an exit code. That rule is the load-bearing part of this version: the
log is appendable by anyone who can write it, so an explanation the log offers
for its own gap is a claim, not a clearance.

Also corrects one thing this document had wrong rather than merely incomplete:
[Sessions](#sessions) said Signata *"writes a marker at launch and clears it
at graceful termination,"* which was true when version 2 said it and has not
been true since version 2.1 — clearing the marker made a clean verdict
unreachable, so Signata stopped clearing it, and this document did not follow.
The corrected description, and the
order in which Signata actually decides between `clean`, `unclean`, `unknown`
and `unreadable`, are in that section. Recorded as a correction rather than
made silently, for the same reason version 2.2's two were: an implementer who
took the old sentence at face value would test the marker's presence and build
the wrong logic.

Nothing about `seq`, `prev`, hashing or the chain verification algorithm
changed, and no previously specified entry's bytes changed. A verifier written
against version 2.2, 2.1, 2, or 1 reads a version 2.3 log and reports the same
verdict about its integrity; it simply does not name the new kind, and meets
an unfamiliar `outcome` token as the unfamiliar value this document has always
told it to expect. `verify-signata-log.py` needs no change to verify a log
containing these entries and has none: it has never read `detail.outcome` at
all — it pairs sessions by `detail.sessionID` and keys off `kind`, so a new
outcome token is invisible to it and `logWriteFailed` is an unrecognised kind
it correctly ignores. Neither addition carries cryptographic material or a
cross-entry invariant to check, unlike the head-key provenance version 2.1
added, which did need code. A verifier that chooses to surface these entries
may, subject to the rule above.

**Version 2.2 (2026-08-10).** Added `authorizationChallenged` and the
`outcome` tokens `requested`, `granted`, `refused` and `unavailable` it uses,
along with the five protected-action tokens it carries in `setting`. Also
corrects two things this document had wrong rather than merely incomplete:
the `setting` identifier table listed twelve identifiers and called itself
complete when the application writes sixteen — `evidence.screenshotMode`,
`setting.autoArmOnSleep`, `setting.alertOnMaintenanceWake` and
`setting.requiresAuthorizationToStop` were missing, the first three of them
since version 2 — and `refused` was described as reserved and unwritten,
which `authorizationChallenged` makes false. Both corrections are recorded
here rather than made silently: a specification whose enumerations are
trusted as complete has to say when one of them was not.

Nothing about `seq`, `prev`, hashing or the chain verification algorithm
changed, and no previously specified entry's bytes changed. A verifier
written against version 2.1, 2, or 1 reads a version 2.2 log and reports the
same verdict about its integrity; it simply does not name the new kind.
`verify-signata-log.py` needs no change to verify a log containing these
entries and has none: `authorizationChallenged` adds no cryptographic
material and no cross-entry invariant for a verifier to check, unlike the
head-key provenance check version 2.1 added.

**Version 2.1 (2026-08-09).** Added `chainHeadSigned` and
`signingKeyIntroduced`, and the `digest`, `signature`, `keyID`, `coversSeq`
and `publicKey` detail fields they use. No release of this document was
tagged with `chainHeadSigned` or `signingKeyIntroduced` reusing `from`/`to`
the way earlier kinds do — that shape was corrected, in place, before any
release shipped it, which is why this is recorded as one version-2.1 entry
rather than a 2.1 and a 2.2. Nothing about `seq`, `prev`, hashing or the chain
verification algorithm changed, and no previously specified entry's bytes
changed. A verifier written against version 2 or version 1 reads a version
2.1 log and reports the same verdict about its integrity; it simply does not
name the two new kinds. `verify-signata-log.py` additionally performs the
non-cryptographic head-key-provenance check described above; a verifier that
does not implement that check still verifies the chain itself correctly —
see [Head-key provenance](#head-key-provenance-checked-without-cryptography).
Verifying the signature itself needs ECDSA P-256, which the Python standard
library does not have, so that part ships as a separate tool,
[`verify-signata-head.sh`](../verify-signata-head.sh).

**Version 2 (2026-08-08).** Added the seven configuration and lifecycle kinds,
and the optional `detail` object. Nothing about `seq`, `prev`, hashing or the
verification algorithm changed, and no previously specified entry's bytes
changed. A version 1 verifier reads a version 2 log and reports the same
verdict about its integrity; it simply does not name the new kinds or notice
an open session. The repository's own test suite pins that property against
`samples/open-session.jsonl`.

**Version 1 (2026-08-02).** The chained format and the eleven system event
kinds.
