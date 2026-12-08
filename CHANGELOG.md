# Changelog

Every change to MARD and to the files in this repository, newest first.

A change that alters what counts as a valid MARD file gets a new version number, and the
specification of each published version stays at its own address,
`https://musicairegister.org/mard/<version>/`. Other changes, such as clearer wording,
new examples or fixes to the tools, are listed under the version they belong to, with
their date. How to propose a change: `CONTRIBUTING.md`.

## 0.3

Specification: <https://musicairegister.org/mard/0.3/>. Schema:
<https://musicairegister.org/mard/0.3/schema.json>.

### 8 December 2026

- `REGISTER.md` section 1 now gives the form of an issuer key's retirement record, with a
  link to the published format it follows. Clearer wording; no change to what the register
  accepts.

### 7 December 2026

- MARD 0.3 adds a post-quantum signature beside Ed25519 and changes nothing else. A 0.3
  declaration has `format` `mard/0.3` and a bundle `mard-bundle/0.3`. The issuer signs the
  declaration's canonical bytes with Ed25519 (`signature`, as before) and with ML-DSA-87
  (FIPS 204, pure mode, context `MARD declaration`; the new `pq_signature`), under a new
  composite key record (`algorithm` `ed25519+ml-dsa-87`, with `pq_public_key`; its
  fingerprint is the SHA-256 of the two raw public keys one after the other). The signed
  declaration file holds both signatures, and timestamps cover it. A checker accepts a 0.3
  file only when both signatures verify, and reports each. Proofs for one work cut from a
  0.3 bundle are `mard-proof/0.3`. Specification sections 4, 7, 9, 10, 11 and 12.1.
- 0.2 files remain valid and check exactly as before; a 0.3 checker reports that they carry
  an Ed25519 signature only. `mar-submission/1` publish requests are unchanged.
- The tools: `mard sign` (`sign.py`) makes a 0.3 file when given `--pq-seed` with a composite
  key record, and still makes a 0.2 file with an Ed25519 key alone; `keygen --post-quantum`
  makes the composite key. `verify.py` and `check.html` check both signatures. `check.html`
  checks ML-DSA-87 through WebCrypto where the browser offers it and otherwise reports it as
  not checked, which is not a failure. `mard` 0.3.0 needs `cryptography` 48 or later, the
  first release with ML-DSA in a working backend.
- `schema.json` accepts both versions. New examples and test vectors (`examples/0.3/`,
  `examples/test-keys-0.3/`, `vectors/vectors-0.3.json`, `vectors/invalid-0.3.json`, made by
  `vectors/make_0_3.py`) use fixed test keys, never a real issuer's. Every 0.2 vector is
  unchanged.
- TrackForge's composite AI rights key (`83bd7d73…`, Ed25519 and ML-DSA-87) joins the
  trusted issuer keys beside its Ed25519 key (`674606f7…`): in `keys/`, in the `mard`
  package and in `check.html`'s built-in list, which now holds both. The Music AI Register's
  composite checkpoint key (`342673d6…`) joins `keys/register/`.

## 0.2

Specification: <https://musicairegister.org/mard/0.2/>. Schema:
<https://musicairegister.org/mard/0.2/schema.json>.

### 6 December 2026

- `mard` 0.2.1 on PyPI adds `mard sign request`, which does what `sign.py request` does,
  and `mard.submission` and `mard.check_submission` to the library. No change to the
  format.

### 5 December 2026

- `REGISTER.md` section 10: how an issuer whose key is listed asks the register to publish
  a declaration, by sending it to `POST https://musicairegister.org/submit` with a publish
  request signed by the same key (`mar-submission/1`). Section 1 now states the rules for
  a stream: it is kept by one issuer, a new declaration must be declared after the current
  one, and a `declaration_id` is published once. `sign.py request` makes a submission. No
  change to what counts as a valid MARD file.
- Section 4.4: a `society_acknowledgement` may rest on the society's own record of the works
  naming the declarant, as well as on a file the society sent, and its `details` may carry
  `records_sha256` when there is no single file. Clearer wording; no change to what counts
  as a valid MARD file.
- `REGISTER.md` section 2 gains `/s/<stream>/`, a page for each stream with text the declarant
  can copy to their own website. No change to the format, and no change to any existing
  address or file.

### 4 December 2026

- Named the specification's editor, and added `NOTICE` and a copyright line to the
  README. No change to the format.
- Added this changelog and `CONTRIBUTING.md`.
- The reference tools are a Python package, `mard` 0.2.0 on PyPI: `pip install mard`
  gives the command `mard` with `mard verify`, `mard sign` and `mard prove`, and the
  library as `import mard`. The package's version follows the format's. `verify.py`,
  `sign.py` and `prove.py` still work from a copy of this repository, unchanged; the
  helpers `ots.py` and `report.py` moved inside the package. No change to the format.

### 3 December 2026

- Added section 13 of the specification, "File names": a bundle or a proof is best saved
  under a name ending `.mard.json`. A checker does not look at names, so no file became
  valid or invalid.
- `sign.py` and `check.html` now name the signed declaration file
  `<declaration id>.mard-signed.json`, and `verify.py --export` does the same.
- Added `REGISTER.md`, which describes the Music AI Register's files, and the register's
  checkpoint key record in `keys/register/`.

### 30 November 2026

- MARD 0.2 published: the specification, the JSON Schema, the reference tools
  (`verify.py`, `sign.py`, `prove.py`, `check.html`), examples and test vectors.
- 0.2 replaces the 0.1 draft (`trackforge-ai-rights-declaration/0.1`). A 0.1 file is not
  a MARD file; section 12 of the specification lists what changed.
