# MARD 0.3: specification

Editor: James Nash, [TrackForge](https://trackforge.studio).

MARD (Music AI Rights Declaration) is a file format in which a rights holder says how
their musical works may be used for AI training and data mining. This document is the
normative text. `README.md` is the introduction; `vectors/` holds test vectors every
implementation must reproduce.

This is version 0.3. A 0.3 declaration carries two signatures, Ed25519 and the
post-quantum ML-DSA-87. 0.2 files stay valid; section 12.1 says what changed.

The words "must" and "must not" are requirements. A file that breaks one is not a MARD
file, and a checker must refuse it.

## 1. What a declaration is, and is not

A declaration is dated evidence of a public, machine-readable reservation of rights. It
does not stop anyone training a model, and its legal effect on a party who never looked
at it is untested. A reserved use is reserved against unlicensed use: it does not
override a licence granted by the declarant, or by a society acting within its mandate.

The issuer signs what the declarant said. The signature does not say the declarant owns
the works. Evidence the issuer holds about the declarant is listed in `attestations`,
each entry proving one thing; the format says "checked", never more.

## 2. Canonical JSON

Every hash and signature is over canonical JSON:

1. RFC 8785 (JSON Canonicalization Scheme): object members sorted by their names as
   UTF-16 code units, no whitespace, strings in UTF-8 with only `"`, `\` and the control
   characters U+0000 to U+001F escaped (`\b`, `\t`, `\n`, `\f`, `\r`, otherwise `\u00xx`
   in lowercase hex).
2. Every string, member names included, must be in Unicode Normalization Form C (NFC)
   and must not contain a lone surrogate. An issuer normalises before signing. A checker
   refuses a file that holds a string that is not NFC.
3. The only numbers are integers from 0 to 9007199254740991, written in decimal with no
   sign, fraction or exponent. A file must not contain any other number.
4. An object must not repeat a member name.
5. No string, member names included, may hold a control character (U+0000 to U+001F,
   U+007F to U+009F), a line or paragraph separator (U+2028, U+2029) or a character
   that changes the direction text is shown in (U+061C, U+200E, U+200F, U+202A to
   U+202E, U+2066 to U+2069). With them a name could add lines to a checker's report or
   be shown reversed. An issuer takes them out before signing; a checker refuses a file
   that holds one. So nothing in a MARD file needs a `\u` escape in its canonical form.

6. Arrays and objects may sit at most 32 deep, counting the file's own top-level object
   as 1. No valid file comes near that; the limit is there so that every checker
   refuses the same files and none can be made to fail by nesting alone.

Rules 2 to 6 cover the whole file, signed or not: the key record and every timestamp
entry are held to them as the declaration is. A checker applies them to everything it
reads before it checks anything else.

`canonical(x)` below means these bytes. `sha256(b)` is the SHA-256 of bytes `b`, written
as 64 lowercase hexadecimal characters wherever it appears in JSON.

## 3. Simple types

| Name | Rule |
|---|---|
| instant | `YYYY-MM-DDTHH:MM:SSZ`, a real moment in UTC |
| date | `YYYY-MM-DD`, a real day |
| uuid | 8-4-4-4-12 lowercase hexadecimal |
| hash | 64 lowercase hexadecimal characters |
| salt | 32 lowercase hexadecimal characters (16 random bytes) |
| ISWC | `T` and ten digits, no separators, with a valid check digit: 1 plus the sum of each of the first nine digits times its position (1 to 9); the tenth digit is (10 minus that sum modulo 10) modulo 10. `T0345246801` is valid |
| ISRC | 12 characters, no separators: two capital letters, three capital letters or digits, seven digits |
| IPI name number | 11 digits |
| base64 | the standard alphabet with padding, in its one canonical spelling: the bits the last character does not use are zero |
| text(n) | a string, under rule 5 of section 2, of at most n Unicode code points; text(1..n) also has at least one. An issuer trims white space from both ends before signing |

## 4. The declaration

A JSON object with exactly these members.

| Member | Type | Meaning |
|---|---|---|
| `format` | `"mard/0.3"`, or `"mard/0.2"` in a 0.2 file | The version. A 0.3 checker reads both; nothing else in the declaration differs between them |
| `declaration_id` | uuid | Chosen by the issuer, never reused |
| `stream` | 1 to 128 of `A-Z a-z 0-9 . _ ~ -` | An opaque identifier, the same on every declaration from this declarant through this issuer |
| `supersedes` | uuid or null | The stream's previous declaration, which this one replaces. Never its own `declaration_id` |
| `status` | `"active"` or `"withdrawn"` | |
| `declared_at` | instant | When the declarant confirmed it, as the issuer states it |
| `declarant` | object | Section 4.1 |
| `issuer` | object | `name` text(1..200) and `signing_key`, the fingerprint of the issuer's key record: in 0.2 the hash of the raw 32-byte Ed25519 public key, in 0.3 the composite fingerprint of section 9 |
| `authority` | object | `territories`: a list, either `["world"]` or one or more country codes in the ISO 3166-1 alpha-2 form (two capital letters), ascending, none repeated. A checker checks the form, not that a code is assigned |
| `catalog_default` | object or null | Section 4.2 |
| `licensing_route` | object | Section 4.3 |
| `works_commitment` | object | `tree` is `"rfc6962-sha256"`, `work_count` the number of works, `root` the hash in section 6 |
| `attestations` | list | Section 4.4 |

### 4.1 Declarant

Exactly `name` text(1..200), `role` and `identifiers`. `role` is one of `publisher`,
`writer`, `administrator`, `agent_for_members`, or null when no role is stated. An
issuer must write null unless the declarant stated a role or the issuer knows it; a
role is never assumed. `identifiers` is a list (it may be empty) of
`{"scheme": "ipi_name", "value": <IPI name number>}`, none repeated. The name, role
and identifiers are the declarant's own statement unless an attestation says otherwise.

### 4.2 The blanket statement

`catalog_default` is null, or exactly `uses` and `confirmed_at` (instant).

`uses` (here and on a work) has exactly the three DDEX allowed value set 12 `UseType`
names: `UseForDataMining`, `UseForTrainingGenerativeAI`,
`UseForTrainingNonGenerativeAI`. Each is `"reserved"` or `"not_stated"`.

A `catalog_default` covers every work the declarant controls within `authority`,
including works not listed and works written later. It is a complete declaration on its
own. When present, at least one of its uses must be `reserved`.

### 4.3 Who handles licence requests

Reserving a use and being open to a licensed deal are separate. `licensing_route` is one
of:

- `{"enquiries": "closed"}`
- `{"enquiries": "direct", "contact": <contact>}`
- `{"enquiries": "via_society"}`, optionally with `"society"`: text(1..200)

A contact is text(1..300) that is, in full, one of two things:

- an `https` address with a plain host and no user or password part:
  `https://[A-Za-z0-9](?:[A-Za-z0-9.-]*[A-Za-z0-9])?(?::[0-9]{1,5})?(?:[/?#][\x21-\x7e]*)?`
- a plain email address:
  ``[A-Za-z0-9.!#$%&'*+/=?^_`{|}~-]{1,64}@[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)+``

Nothing else is a contact: not `http`, not `mailto:`, `javascript:` or `data:` text, not
an address in capitals (`HTTPS://`). A name outside ASCII is written in its `xn--` form.
A page may then show a contact as a link without it carrying anything but an address.

A route is not a licence and not an offer.

### 4.4 Attestations

Each entry is exactly `type`, `value` text(1..300) and `checked_at` (date), and may also
carry `details`. It proves only what it names. `value` is the one-line summary.

| `type` | `value` | The issuer checked that | `details` it may carry |
|---|---|---|---|
| `email_domain` | a domain name | the declarant confirmed from an email address at this domain | none |
| `domain_matches_public_record` | a domain name | that domain is the website a public record lists for an identifier in `declarant.identifiers` | `record` (the public record's name), `identifier` (the identifier matched), `listed_since` (date) |
| `society_acknowledgement` | the society's name or code | the issuer itself fetched that society's acknowledgement of works from this declarant: either a file the society sent in answer to the declarant's registrations, or the society's own record of the works naming the declarant | `society` (name or code), `works_acknowledged` (whole number), `received_by` (how the issuer received the file or read the records), `acknowledged_on` (date), `file_sha256` (hash of the file received), `records_sha256` (when there is no single file: the SHA-256 of the society records read, each record's SHA-256 in lowercase hex, sorted and joined by line feeds) |
| `registration_rating` | the hash of a rating statement | an independent rating of the catalogue's registrations exists | `rated_on` (date), `rated_by` (who issued the rating) |

`details`, when present, is a flat object of 1 to 16 members. Each name is 1 to 32 of
`a-z 0-9 _` starting with a letter; each value is text(1..300) or a whole number. It is
left out when there is nothing to add. The table lists the names defined so far. A
later check may add names without a new format version, so a checker must accept a
name it does not know and show it as written.

### 4.5 Active and withdrawn

An `active` declaration must declare something: a `catalog_default`, or at least one
work.

A `withdrawn` declaration declares nothing. It must have a non-null `supersedes`,
`catalog_default` null, `licensing_route` `{"enquiries": "closed"}`, `work_count` 0 and
no attestations. It ends the stream's earlier declarations.

## 5. Works

Works are optional. A work is listed only when something is declared for it. Each is an
object with exactly these members (`licensing_route` may be left out):

| Member | Type | Meaning |
|---|---|---|
| `title` | text(1000) | |
| `iswc` | ISWC or null | |
| `components` | `["music"]`, `["lyrics"]` or `["music","lyrics"]` | What the declaration covers of this work. A declarant who controls only a composer's share states `music` |
| `embodied_in_isrcs` | list of ISRC, ascending, none repeated | Recordings of the work, to help a reader match it. It claims nothing over any recording |
| `writers_commitment` | hash or null | Section 5.1 |
| `uses` | as 4.2 | Replaces the blanket statement for this work |
| `licensing_route` | as 4.3 | Only when it differs from the declaration's |

A work whose uses are all `not_stated` may be listed only when the declaration has a
`catalog_default`: it takes that work out of the blanket statement.

### 5.1 Writers are never in clear

A MARD file must not name a work's writers or carry their identifiers.
`writers_commitment` is `sha256(canonical({"salt": <salt>, "writers": <list>}))`, where
the salt is random, used once, and different from the leaf's salt. The issuer or the
declarant keeps the salt and the list (the opening) privately; showing them to someone
later proves what the list was when the declaration was signed. The recommended entry is
`{"name": ..., "ipi_name": <IPI name number or null>, "role": ...}`. It is null when no
list is committed to.

## 6. The commitment to the works

The signed declaration carries one hash for all its works, so one work can be proven, or
shown to be absent, without showing the others.

1. Each work has a `sort_key`: `iswc:<ISWC>` when its `iswc` is not null, otherwise
   `local:<id>` where `<id>` is 1 to 64 of `A-Z a-z 0-9 . _ -`, chosen by the issuer and
   meaning nothing outside the stream. Nothing else is a sort key: after `iswc:` comes an
   ISWC with a valid check digit, wherever a sort key is written, a proof included.
2. Each work has a random salt.
3. A work's leaf is `canonical({"salt": <salt>, "sort_key": <sort_key>, "work_sha256":
   sha256(canonical(<work>))})`.
4. Leaves are ordered by `sort_key`, ascending by byte value. Two works must not share a
   `sort_key`.
5. `root` is the RFC 6962 Merkle tree hash of the leaves in that order: an empty list
   hashes to `sha256("")`; one leaf to `SHA-256(0x00 || leaf)`; and n > 1 leaves to
   `SHA-256(0x01 || hash(first k) || hash(the rest))`, k being the largest power of two
   smaller than n.

## 7. Signatures and the signed file

**0.3.** The issuer signs `canonical(declaration)` twice, with two keys:

- `signature`: Ed25519 (64 bytes), as in 0.2.
- `pq_signature`: ML-DSA-87 (FIPS 204, pure mode, 4,627 bytes), over the same bytes, with
  the context string `MARD declaration`: these 16 ASCII bytes and nothing else.

Both are written in base64. A 0.3 declaration is signed with both, and a checker accepts
it only when both verify, under the one composite key record of section 9. A file with
either signature missing, wrong, or made with another context fails. So the file stays
unforgeable as long as either algorithm holds.

The **signed declaration file** is exactly the bytes
`canonical({"declaration": <declaration>, "signature": <signature>, "pq_signature":
<pq_signature>})`. Timestamps are over these bytes, so the file can be saved and checked
with tools the issuer does not run.

**0.2.** The issuer signs `canonical(declaration)` with Ed25519 only. The signed declaration
file is exactly the bytes `canonical({"declaration": <declaration>, "signature":
<signature>})`, and a 0.2 file has no `pq_signature`.

A 0.3 declaration must be signed under a composite key record, and a 0.2 declaration under
an Ed25519 key record (section 9). A checker refuses any other pairing.

## 8. Timestamps

`timestamps` is a list of objects, each with a `type` of text(1..50). A checker reports
the types it does not know as not checked and does not fail on them.

`{"type": "opentimestamps", "proof": <base64>}`, with exactly these two members: an
OpenTimestamps detached proof whose
digest is the SHA-256 of the signed declaration file. Save that file and the decoded
proof as `<name>` and `<name>.ots` to check them at opentimestamps.org.

A timestamp proves the signed file existed no later than a time. A checker reports that
time. When it is later than `declared_at`, the stated time is not backed by the proof;
that is not a failure.

## 9. The bundle

What a declarant downloads and may publish. A JSON object with exactly:

| Member | |
|---|---|
| `format` | `"mard-bundle/0.3"`, or `"mard-bundle/0.2"` in a 0.2 file |
| `declaration` | Section 4 |
| `signature` | Section 7 |
| `pq_signature` | Section 7. In a 0.3 bundle only; a 0.2 bundle must not have it |
| `issuer_key` | The issuer's public key record, in one of two kinds (below). An issuer may add members of its own; a checker ignores them |
| `works` | A list of `{"salt", "sort_key", "work"}`, in the order of section 6 |
| `timestamps` | Section 8 |

A key record is one of:

- **Ed25519** (for 0.2 files): `algorithm` (`"ed25519"`), `public_key` (base64 of the raw 32
  bytes), `fingerprint` (the SHA-256 of those 32 bytes, equal to `issuer.signing_key`),
  `holder` text(1..200) and `valid_from` (date).
- **Composite** (for 0.3 files): `algorithm` (`"ed25519+ml-dsa-87"`), `public_key` (base64
  of the raw 32-byte Ed25519 key), `pq_public_key` (base64 of the raw 2,592-byte ML-DSA-87
  key), `fingerprint` (the SHA-256 of the Ed25519 raw bytes followed by the ML-DSA-87 raw
  bytes, equal to `issuer.signing_key`), `holder` and `valid_from`. One fingerprint binds
  both keys, so a declaration names both by naming one.

The bundle's own layout (indentation, member order) carries no meaning; a checker
recomputes every canonical form.

## 10. Proofs for one work

A JSON object with exactly `format` (`"mard-proof/0.3"`, or `"mard-proof/0.2"` for a 0.2
file), `declaration`, `signature`, `pq_signature` (0.3 only), `issuer_key`, `timestamps`
and `proof`.

**Inclusion.** `proof` is `{"type": "inclusion", "leaf_index", "leaf": {"salt",
"sort_key", "work"}, "audit_path"}`. `audit_path` is the list of hashes of RFC 6962
section 2.1.1 for leaf `leaf_index` (counted from 0) in a tree of `work_count` leaves. A
checker recomputes the root from the leaf and the path (RFC 9162 section 2.1.3.2) and
compares it with the signed `root`.

**Absence.** `proof` is `{"type": "absence", "sort_key", "left", "right"}`. `left` and
`right` are each null or `{"leaf_index", "leaf": {"salt", "sort_key", "work_sha256"},
"audit_path"}`: the neighbours on either side of where the key would be, shown without
their contents.

- With no works, both are null.
- Otherwise at least one is given. `left`, when given, has a smaller `sort_key` than the
  one asked about; `right` a larger one. When both are given, `right.leaf_index` is
  `left.leaf_index + 1`. When `left` is null, `right.leaf_index` is 0. When `right` is
  null, `left.leaf_index` is `work_count - 1`.
- Each given neighbour's path must lead to the signed `root`.

An absence proof relies on the leaves being in order. Anyone holding the bundle can
check that order; a holder of the proof alone relies on the issuer for it.

Absence from the list is not clearance. A `catalog_default` still covers a work that is
not listed, and a rights holder may have declared nothing.

## 11. Trust, and replacing a declaration

A checker takes a list of issuer keys it trusts, as key records of either kind (section
9). A signature by a key that is not on the list fails. So does a 0.3 file whose composite
record differs from the one on the list in either public key. A checker decides this before
it reports anything about the file as passed: anyone can sign a file that names any
declarant, so a checker must not show what such a file says. The issuer a checker names is
the holder on the reader's own list, not the name the file gives itself. A key record's
`valid_from` must not be after the day of `declared_at`.

An issuer that retires a key publishes its fingerprint, a day and a reason; from then on a
checker accepts a declaration signed with it only when a timestamp dates the signed file
before that day. This holds for both kinds of record: a composite key is retired by its
composite fingerprint. A timestamp dates a file before the day even if a retired key has
since been broken, which is why files signed before a retirement stay valid.

A checker reports each of a 0.3 file's two signatures on its own line. It reports a 0.2 file
as carrying an Ed25519 signature only, and does not fail it for that.

A later declaration in the same `stream` replaces an earlier one, and names it in
`supersedes`. A file cannot show that it is the latest. A checker working offline must
say that it has not checked for a later declaration.

## 12. Changes from earlier versions

### 12.1 Changes from 0.2

0.3 changes the signature and nothing else. The declaration's `format` is `mard/0.3` and
the bundle's `mard-bundle/0.3`; every other member of the declaration is as in 0.2. A 0.3
file carries a second signature, `pq_signature` (ML-DSA-87), beside the Ed25519 one, and is
signed under a composite key record (`ed25519+ml-dsa-87`) whose fingerprint covers both
public keys. The signed declaration file includes `pq_signature`. Section 7 gives the
rules, and section 9 the key record.

0.2 files remain valid and are checked exactly as before, under an Ed25519 key record. A 0.3
checker reports one as carrying an Ed25519 signature only; that is a note, not a failure. A
0.2 checker does not read a 0.3 file. A publish request (`mar-submission/1`) is unchanged: it
is signed with the Ed25519 key.

### 12.2 Changes from draft 0.1

0.1 files (`trackforge-ai-rights-declaration/0.1`) are not MARD files. 0.2 adds the
declarant, issuer, authority, licensing route and attestations; lists only works with
something declared; drops "allowed under licence" for `reserved` plus a route; commits
to works by a Merkle root; uses RFC 8785; and checks ISWC, ISRC and IPI forms.

A 0.2 declaration's `supersedes` may name a declaration signed in the 0.1 draft format,
so a stream begun under the draft keeps one chain; a checker does not read the 0.1 file
it names.

## 13. File names

A name is not part of the format: a checker reads a file's bytes and takes no account of
what the file is called. These endings are recommended, so that people and tools can
tell the files apart:

| File | Ending |
|---|---|
| A bundle (section 9) or a proof (section 10) | `.mard.json` |
| The signed declaration file (section 7) | `.mard-signed.json` |
| An OpenTimestamps proof for the signed file (section 8) | the signed file's name, then `.ots` |

A register may serve the same files under names of its own.
