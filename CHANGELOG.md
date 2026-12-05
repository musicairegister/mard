# Changelog

Every change to MARD and to the files in this repository, newest first.

A change that alters what counts as a valid MARD file gets a new version number, and the
specification of each published version stays at its own address,
`https://musicairegister.org/mard/<version>/`. Other changes, such as clearer wording,
new examples or fixes to the tools, are listed under the version they belong to, with
their date. How to propose a change: `CONTRIBUTING.md`.

## 0.2

Specification: <https://musicairegister.org/mard/0.2/>. Schema:
<https://musicairegister.org/mard/0.2/schema.json>.

### 5 December 2026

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
