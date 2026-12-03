# Trusted issuer keys

The checkers (`verify.py`, `check.html`) accept a declaration only when it is signed by
a key on the reader's list of trusted issuer keys. This folder is the default list: one
file per key, named `<fingerprint>.json`, where the fingerprint is the SHA-256 of the
key's raw 32 bytes. A key record holds `algorithm` (`ed25519`), `public_key`,
`fingerprint`, `holder` and `valid_from`; an issuer may add members of its own, which
checkers ignore. To trust another issuer, add its key record here, or keep your own
folder and pass it with `--trusted-keys`.

## The key here

`674606f7….json` is TrackForge's AI rights key, which signs the declarations made in
the TrackForge CWR Workspace and nothing else. Its record also carries TrackForge's own
endorsement of it by its offline rating key (`format`, `endorsed_by`, `endorsement`),
which the MARD checkers do not use.

## Retired keys

A retired key gets a record in `retired/<fingerprint>.json` (with `fingerprint`,
`date` and `reason`). From that date the key signs nothing, and a checker accepts the
key's declarations only when a timestamp dates the signed file before it. Keep your
copy of this folder up to date so your checker sees retirements.

## The register's own key

The `register/` folder holds the key record of the Music AI Register's checkpoint key
(`REGISTER.md` section 5.1). It is not an issuer key: it signs the register's log
checkpoints and nothing else, and a declaration signed with it is refused.
