# The Music AI Register: its files

The Music AI Register (`https://musicairegister.org`) is one place MARD files are kept.
It is a set of files at fixed addresses. Every file can be checked on its own with the
tools in this repository, so a reader does not have to trust the host, and anyone may
mirror the files as they are. This document is the normative text for those files.
`SPEC.md` is the normative text for the MARD files themselves; words defined there
(canonical, instant, hash, text, the signed declaration file, the bundle, a proof) mean
the same here.

The register states what was declared, by whom, with what evidence, and when. It does
not judge who owns a work. **Finding nothing in the register for a work is not clearance
to use it**: a blanket statement covers works that are not listed, and a rights holder
may have declared nothing.

## 1. What is published

A declaration is published when its issuer asks for it (section 10). The register accepts
a bundle only when it checks (`SPEC.md` sections 9 and 11) against the register's list of
issuer keys. A `mard-bundle/0.3` bundle is accepted only under a composite key record
(`ed25519+ml-dsa-87`) on that list, and only when both of its signatures verify (`SPEC.md`
section 7); the record in the bundle must be the register's own record of the key, including
`pq_public_key`. A `mard-bundle/0.2` bundle is accepted under an Ed25519 key record as before.
Publication is not part of the signed declaration: the log (section 5) records what was
published and when.

The register refuses a new declaration under an issuer key from the day the key is retired.
A retirement is the key's retirement record, `keys/retired/<fingerprint>.json` beside the
key record. It takes the same form as a [status key retirement
record](https://github.com/trackforgehq/trackforge-rating/blob/main/spec/status.md#retirement-record)
in TrackForge's public rating record, with `format` set to
`trackforge-ai-rights-key-retirement/1`, and is endorsed the same way, with `endorsed_by`
naming TrackForge's Ed25519 rating key. Its `date` is the first day (UTC) the key is
retired. A declaration is refused when that day is on or before the day the register logs
it (the log's own clock, section 5). A retirement record that does not check is ignored,
and the key stays as it is. Declarations published before the retirement stay published: a
reader decides what a retired key's files are worth with their timestamps (`SPEC.md`
section 11).

Declarations of one `stream` form a chain through `supersedes`. A stream's **current**
declaration is the published one that no other published declaration of the stream
supersedes. A declaration's **standing** is one of:

| Standing | Meaning |
|---|---|
| `current` | The stream's current declaration, with `status` `active` |
| `withdrawn` | The stream's current declaration, with `status` `withdrawn` |
| `replaced` | A later published declaration of the stream supersedes it |

A stream is kept by one issuer. The register does not accept a declaration whose stream
holds a published declaration signed with a key it lists for another holder. It accepts a
new declaration of a stream only when it was declared after the stream's current
declaration, so that the new one becomes current. A `declaration_id` is published once:
the same signed declaration sent again changes nothing, and another with that id is not
accepted.

Only a stream's current declaration, when `active`, appears in the identifier files
(section 3) and the bulk files (section 4). Earlier declarations keep their own files
(section 2): they are dated evidence of what was said then.

A declaration is **checked** when it carries at least one attestation (`SPEC.md` section
4.4), and **unchecked** otherwise. The register never says "verified": an attestation
proves only what it names.

## 2. One declaration

`<id>` is the `declaration_id`, in lower case.

| Address | Content |
|---|---|
| `/d/<id>` | A page for people: what the declaration says, its standing, its evidence, and links to the files below |
| `/d/<id>/declaration.json` | The bundle (`mard-bundle/0.2`, or `mard-bundle/0.3` for a declaration signed with both signatures) |
| `/d/<id>/signed.json` | The signed declaration file, byte for byte; a 0.3 file holds its `pq_signature` too. The timestamps and the log entry are over these bytes |
| `/d/<id>/signed.json.ots` | The OpenTimestamps proof for `signed.json`, as a file, when the bundle carries one |

`signed.json` never changes. `declaration.json` changes only in its `timestamps`, and
`signed.json.ots` is replaced, when a pending proof is completed. The page is rewritten
when the standing changes.

| Address | Content |
|---|---|
| `/s/<stream>/` | A page for people: who declared, what the stream's current declaration says, and text the declarant can copy to their own website so that the W3C's TDM Reservation Protocol points at this address. The address stays the same when the stream's current declaration changes |
| `/s/<stream>/latest.json` | The stream's current declaration |

`latest.json` is a JSON object with exactly:

| Member | |
|---|---|
| `format` | `"mar-stream/1"` |
| `stream` | The stream |
| `declaration_id` | The current declaration |
| `status` | Its `status`: `"active"` or `"withdrawn"` |
| `declared_at` | Its `declared_at` |
| `signed_sha256` | The hash of its `signed.json` |
| `page` | `"/d/<id>"` |
| `bundle` | `"/d/<id>/declaration.json"` |

A declaration names its stream, so a reader holding any declaration can ask whether a
later one has replaced it.

## 3. One identifier

| Address | Content |
|---|---|
| `/iswc/<ISWC>.json` | Every current, active declaration that lists a work with this ISWC |
| `/isrc/<ISRC>.json` | Every current, active declaration that lists a work with this ISRC in `embodied_in_isrcs` |

`<ISWC>` is written as in a MARD file (`T` and ten digits, the last a valid check
digit); `<ISRC>` as twelve characters in capitals. The file is a JSON object with
exactly:

| Member | |
|---|---|
| `format` | `"mar-identifier/1"` |
| `scheme` | `"iswc"` or `"isrc"` |
| `value` | The identifier |
| `not_clearance` | The fixed text of section 7 |
| `declarations` | A list, ordered by `declared_at` then `declaration_id`, never empty |

Each entry of `declarations` is exactly:

| Member | |
|---|---|
| `declaration_id` | |
| `checked` | `true` or `false` (section 1) |
| `page` | `"/d/<id>"` |
| `proof` | An inclusion proof (`mard-proof/0.2`, or `mard-proof/0.3` for a 0.3 declaration; `SPEC.md` section 10) for the work |

The proof carries the signed declaration, its signature, the issuer's key record and the
timestamps, so the entry checks with nothing else. The file changes only when a declaration
that lists the identifier is published, replaced, withdrawn or removed, or a timestamp
proof is completed. A declaration that lists the
identifier on more than one work has one entry per work.

There is no file for an identifier nothing lists. The address then answers 404, with a
JSON object of `format` `"mar-identifier/1"`, `scheme`, `value`, `not_clearance` and an
empty `declarations`. A blanket statement names no works, so it is in no identifier
file: section 4.2 lists them.

## 4. Bulk files

Built together, after every publication and once a night. A reader downloads them and
checks its own lists locally; nothing is sent to the register.

| Address | Content |
|---|---|
| `/bulk/index-all.csv`, `/bulk/index-all.parquet` | One row per identifier per listed work, from every current, active declaration |
| `/bulk/index-checked.csv`, `/bulk/index-checked.parquet` | The same, from checked declarations only |
| `/bulk/declarations-all.csv`, `/bulk/declarations-all.parquet` | One row per stream: its current declaration, active or withdrawn |
| `/bulk/declarations-checked.csv`, `/bulk/declarations-checked.parquet` | The same, checked declarations only |
| `/bulk/manifest.json` | The hash of each bulk file, and the log the build saw |

A CSV file is UTF-8 with no byte order mark, a header row, `\n` line ends, and fields
quoted as RFC 4180 says when they hold a comma or a double quote. A value is written as
declared: the file is for programs, and a spreadsheet may read a value that starts with
`=`, `+`, `-` or `@` as a formula. A Parquet file holds the same rows in the same order,
every column a string.

### 4.1 The index

Columns, in this order. Rows are ordered by `scheme`, `value`, `declared_at`,
`declaration_id`, `leaf_index`.

| Column | |
|---|---|
| `scheme` | `iswc` or `isrc` |
| `value` | The identifier |
| `declaration_id` | |
| `stream` | |
| `declarant_name` | |
| `declared_at` | |
| `title` | The work's title |
| `iswc` | The work's ISWC, or empty |
| `components` | `music`, `lyrics` or `music+lyrics` |
| `use_for_data_mining` | `reserved` or `not_stated`: the work's own `uses` |
| `use_for_training_generative_ai` | |
| `use_for_training_non_generative_ai` | |
| `enquiries` | `closed`, `direct` or `via_society`: the work's `licensing_route` when it has one, otherwise the declaration's |
| `contact` | The contact when `enquiries` is `direct`, otherwise empty |
| `society` | The society when `enquiries` is `via_society` and one is named, otherwise empty |
| `checked` | `true` or `false` |
| `leaf_index` | The work's position in the declaration's tree |
| `page` | `/d/<id>` |

A work with an ISWC and three ISRCs has four rows.

### 4.2 The declarations

Columns, in this order. Rows are ordered by `declared_at`, `declaration_id`.

| Column | |
|---|---|
| `declaration_id` | |
| `stream` | |
| `status` | `active` or `withdrawn` |
| `declared_at` | |
| `declarant_name` | |
| `declarant_role` | The role, or empty |
| `ipi_names` | The declarant's IPI name numbers, ascending, joined by `;`, or empty |
| `territories` | `world`, or the country codes joined by `;` |
| `default_use_for_data_mining` | The blanket statement's value, or empty when there is none |
| `default_use_for_training_generative_ai` | |
| `default_use_for_training_non_generative_ai` | |
| `enquiries` | The declaration's `licensing_route` |
| `contact` | |
| `society` | |
| `work_count` | |
| `attestation_types` | The types of its attestations, ascending, none repeated, joined by `;`, or empty |
| `checked` | `true` or `false` |
| `signed_sha256` | The hash of `signed.json` |
| `page` | `/d/<id>` |

### 4.3 The manifest

A JSON object with exactly `format` (`"mar-manifest/1"`), `built_at` (instant),
`log_size` and `log_root` (the log the build saw, section 5), `streams` (the number of
rows in `declarations-all`), `not_clearance` (section 7) and `files`: a list, ordered by
`path`, of `{"path", "sha256", "bytes", "rows"}` for each of the eight bulk files, where
`rows` does not count a header.

## 5. The log

`/log/entries.jsonl` is the list of everything published, oldest first. It is only ever
added to. It holds hashes, identifiers and times and no personal data, so it is never
rewritten: when a page is removed from the register, its entry stays.

Each line is the canonical form of one entry, followed by `\n`. An entry is a JSON
object with exactly:

| Member | |
|---|---|
| `seq` | The entry's position, counted from 0 |
| `logged_at` | instant |
| `action` | `"publish"` |
| `declaration_id` | |
| `stream` | |
| `signed_sha256` | The hash of the declaration's `signed.json` |

`logged_at` never goes backwards from one entry to the next. A declaration is published
once: no two entries share a `declaration_id`. A later version of this document may add
actions; a checker must skip an entry whose `action` it does not know, and still count
it in the tree.

The log's **root** at size *n* is the RFC 6962 Merkle tree hash (`SPEC.md` section 6,
step 5) of its first *n* entries, each leaf being the entry's line without the `\n`.

### 5.1 Checkpoints

A checkpoint is the register's signed statement of the log's size and root at a time.
`/log/checkpoint` is the latest; `/log/checkpoints/<size>.json` keeps each one made,
`<size>` being the log's size in decimal. A checkpoint is a JSON object with exactly:

| Member | |
|---|---|
| `format` | `"mar-checkpoint/1"` or `"mar-checkpoint/2"` |
| `checkpoint` | Exactly `origin` (`"musicairegister.org"`), `size`, `root` (hash), `at` (instant) and `signing_key` (in `/1` the hash of the register key's raw 32-byte Ed25519 public key; in `/2` the composite fingerprint of the register key's record) |
| `signature` | The register key's Ed25519 signature over `canonical(checkpoint)`, in base64 |
| `pq_signature` | `/2` only: the register key's ML-DSA-87 signature (FIPS 204, pure mode) over the same bytes, with the context string `MAR checkpoint` (14 ASCII bytes), in base64 |
| `register_key` | The register key's public key record, as `issuer_key` in `SPEC.md` section 9: an Ed25519 record in `/1`, a composite `ed25519+ml-dsa-87` record in `/2` |
| `timestamps` | A list, as `SPEC.md` section 8, over the bytes `canonical({"checkpoint": <checkpoint>, "signature": <signature>})`, or in `/2` `canonical({"checkpoint": <checkpoint>, "signature": <signature>, "pq_signature": <pq_signature>})` |

A `/2` checkpoint counts only when both signatures verify under a composite key record on
the reader's list. The register makes `/2` checkpoints once it holds the ML-DSA-87 half of a
composite register key; until then, and for every checkpoint already made, the format is `/1`.
A `/1` file is never rewritten, so a log may hold `/1` checkpoints followed by `/2` ones, and
a reader accepts both.

The register key signs checkpoints and nothing else. It is not an issuer key: a
declaration signed with it is refused.

Besides `opentimestamps`, a checkpoint's `timestamps` may hold
`{"type": "rfc3161", "tsa": <text(1..200)>, "token": <base64>}`: an RFC 3161 time-stamp
token whose message imprint is the SHA-256 of the same bytes.

A checkpoint is made when the log has grown since the last one, at most every six hours.
A checkpoint's `checkpoint` and `signature` never change once made; its `timestamps` may
be completed later, in both files.
A reader who keeps a checkpoint can later check that the log it is shown still begins
with the same entries: the root at the kept size must be the kept root.

## 6. Keys

| Address | Content |
|---|---|
| `/keys/issuers/<fingerprint>.json` | The key record of an issuer whose declarations the register accepts |
| `/keys/register/<fingerprint>.json` | The key record of a register key: Ed25519, or composite (`ed25519+ml-dsa-87`) for `mar-checkpoint/2`. The older records stay, so older checkpoints still check |

A reader decides for itself which issuer keys it trusts (`SPEC.md` section 11). The
register's list is what the register accepted, not an instruction to a reader.

## 7. The fixed text

`not_clearance` is always exactly:

> Finding nothing here for a work is not clearance to use it. A blanket statement covers works that are not listed, and a rights holder may have declared nothing.

## 8. How the files are served

Every address answers over `https` with no account, no key and no terms to accept. JSON,
CSV, Parquet and the log answer with `Access-Control-Allow-Origin: *`, so a page or a
tool anywhere may fetch them. A JSON file is `application/json`; a CSV file `text/csv;
charset=utf-8`; a Parquet file `application/vnd.apache.parquet`; the log
`application/x-ndjson`; an `.ots` file `application/octet-stream`.

## 9. Removing a declaration's files

The register removes a declaration's page and files when it must (a successful objection
or an impersonation complaint). Its log entry stays, and so does every checkpoint. A
removed declaration is treated from then on as if it had not been published when the
stream's current declaration is worked out.

## 10. Asking the register to publish

An issuer whose key is on the register's list asks it to publish a declaration by sending
a submission to `POST https://musicairegister.org/submit`, as the body of the request
(`Content-Type: application/json`, at most 8 MiB). No account is needed. A valid bundle
shows who signed a declaration, not that its issuer wants it published, so a submission
also carries a publish request signed with the same key.

| Member | Content |
|---|---|
| `format` | `"mar-submission/1"` |
| `bundle` | The bundle (`SPEC.md` section 9) |
| `request` | An object with exactly `signed_sha256`, the hash of the declaration's signed file, and `signature`, the base64 Ed25519 signature, by the declaration's signing key, over the bytes of the line `MARD publish request 1`, a line feed, and `signed_sha256` in ASCII |

No canonical JSON object begins with that line, so a request's signature cannot be taken
for a declaration's. `python sign.py request` in this repository makes a submission from
a bundle and the issuer's private key.

The register publishes the declaration when the submission checks, the bundle is accepted
and the rules for its stream in section 1 are met. It answers with a JSON object:

| Status | Meaning |
|---|---|
| 201 | Published: `status` is `"published"`, with `declaration_id`, `stream` and `page`, the address of the declaration's page |
| 200 | Already published: the same signed declaration was published before. The same members, with `status` `"already published"` |
| 409 | Not published, because it conflicts with what the register holds. `error` says why |
| 413 | The submission is larger than 8 MiB |
| 422 | Not published, because the submission does not check or its key is not on the register's list. `error` says why |
| 429 | Too many submissions under this key for now. `Retry-After` gives the seconds to wait |
| 503 | The register cannot publish just now. Send it again later |

Sending the same submission again is always safe. The declaration's own files and its
stream's files are written when it is published; the identifier and bulk files follow
when the register next rebuilds them.
