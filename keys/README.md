# Trusted issuer keys

The checkers (`verify.py`, `check.html`) accept a declaration only when it is signed by
a key on the reader's list of trusted issuer keys. This folder is the default list: one
file per key, named `<fingerprint>.json`, where the fingerprint is the SHA-256 of the
key's raw 32 bytes (for a composite key, of the Ed25519 and the ML-DSA-87 raw bytes one
after the other). An Ed25519 key record, for 0.2 files, holds `algorithm` (`ed25519`),
`public_key`, `fingerprint`, `holder` and `valid_from`. A composite key record, for 0.3
files, holds `algorithm` (`ed25519+ml-dsa-87`), `public_key` (Ed25519), `pq_public_key`
(ML-DSA-87), `fingerprint`, `holder` and `valid_from`. An issuer may add members of its
own, which checkers ignore. To trust another issuer, add its key record here, or keep your own
folder and pass it with `--trusted-keys`.

## The keys here

TrackForge's AI rights keys sign the declarations made in the TrackForge CWR Workspace
and nothing else:

- `674606f7….json` (Ed25519) is the key of its MARD 0.2 declarations.
- `83bd7d73….json` (Ed25519 and ML-DSA-87) is the key of its MARD 0.3 declarations.

Each record also carries TrackForge's own endorsement of it by its offline rating key
(`format`, `endorsed_by`, `endorsement`), which the MARD checkers do not use.

## Retired keys

A retired key gets a record in `retired/<fingerprint>.json` (with `fingerprint`,
`date` and `reason`). From that date the key signs nothing, and a checker accepts the
key's declarations only when a timestamp dates the signed file before it. Keep your
copy of this folder up to date so your checker sees retirements.

## The register's own keys

The `register/` folder holds the key records of the Music AI Register's checkpoint keys
(`REGISTER.md` section 5.1): one Ed25519, and one with Ed25519 and ML-DSA-87. They are not
issuer keys: they sign the register's log checkpoints and nothing else, and a declaration
signed with one is refused.
