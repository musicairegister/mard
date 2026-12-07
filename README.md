<p align="center">
  <a href="https://musicairegister.org/mard/"><img src="https://raw.githubusercontent.com/musicairegister/mard/main/.github/banner.png" alt="MARD: Music AI Rights Declaration, version 0.3. An open, signed file format." width="100%"></a>
</p>

<p align="center">
  <a href="https://pypi.org/project/mard/"><img src="https://img.shields.io/pypi/v/mard?label=pypi&color=111111" alt="mard on PyPI"></a>
  <img src="https://img.shields.io/badge/python-3.11%2B-111111" alt="Python 3.11 or later">
  <a href="https://github.com/musicairegister/mard/blob/main/LICENSE"><img src="https://img.shields.io/badge/licence-Apache%202.0-111111" alt="Licence: Apache 2.0"></a>
  <a href="https://musicairegister.org/mard/0.3/"><img src="https://img.shields.io/badge/spec-0.3-111111" alt="Specification version 0.3"></a>
</p>

<p align="center">
  <a href="https://musicairegister.org/mard/0.3/"><b>Specification</b></a> ·
  <a href="#install"><b>Install</b></a> ·
  <a href="#checking-a-file"><b>Check a file</b></a> ·
  <a href="https://musicairegister.org"><b>Music AI Register</b></a>
</p>

# MARD: Music AI Rights Declaration (version 0.3)

MARD is a small open file format. In a MARD file a rights holder says how their musical
works may be used for AI training and data mining, an issuer signs what they said, and a
timestamp shows when the signed file existed. Anyone can check a file with the tools
here, without asking the issuer or anyone else.

Version 0.3 signs every declaration twice, with Ed25519 and with the post-quantum
ML-DSA-87 (FIPS 204), and a checker accepts a file only when both signatures verify. The
file stays unforgeable as long as either algorithm holds. 0.2 files remain valid and are
checked as before; the report says they carry an Ed25519 signature only.

The [Music AI Register](https://musicairegister.org) is one place MARD files are kept. The format
does not depend on it: anyone may issue, host and check MARD files.

## What a declaration is, and is not

A declaration is **dated evidence of a public, machine-readable reservation of rights**.

- It does not stop anyone training a model.
- Its legal effect on a party who never looked at it is untested.
- A reserved use is reserved against unlicensed use. It does not override a licence
  granted by the declarant, or by a society acting within its mandate.
- The signature is the issuer's, over what the declarant said. It does not say the
  declarant owns the works. Anything the issuer checked about the declarant is listed
  in the file as an attestation, each proving one thing.
- Finding nothing declared for a work is not clearance to use it.

## What a file says

| Part | What it is |
|---|---|
| The declarant | A name and, where stated, a role (publisher, writer, administrator, agent for members) and IPI name numbers. Their own statement. A role is never assumed |
| The blanket statement | For each of three uses, `reserved` or `not_stated`, covering every work the declarant controls in the stated territories, including works not listed and works written later. Complete on its own |
| Who handles licence requests | `closed`, `direct` with a contact, or `via_society`. Separate from the reservation, and not an offer |
| Works | Optional. Only works with something declared: title, ISWC, whether the music, the lyrics or both are covered, and ISRCs of recordings to help matching (claiming nothing over a recording). **Writers are never named**; each work carries only a salted hash of its writers list |
| Attestations | What the issuer checked, such as the email domain the declarant confirmed from, each with a one-line summary and optional details |
| Text | No name, title or contact may hold a control character, a line break or a character that changes the direction text is shown in, so no file can add lines to a checker's report or show a name reversed |
| The stream | An identifier shared by all of a declarant's declarations through one issuer. A later declaration replaces an earlier one; a withdrawn one declares nothing |

The three uses are the DDEX allowed value set 12 `UseType` names, word for word:

| Name | Meaning |
|---|---|
| `UseForDataMining` | Text and data mining of the works |
| `UseForTrainingGenerativeAI` | Training AI that generates music or other content |
| `UseForTrainingNonGenerativeAI` | Training AI that does not generate, such as recommendation or identification |

In the EU, a reserved use is a rights holder's reservation under Article 4(3) of the
Digital Single Market Directive.

## Install

```
pip install mard
```

This gives you the `mard` command (Python 3.11 or later; the one dependency is `cryptography`, version 48 or later):

```
mard verify examples/reserved.json --trusted-keys examples/test-keys
mard prove examples/reserved.json iswc:T0345246801 --out proof.mard.json
mard sign keygen --holder "Example Songs Ltd" --out my-key
```

`verify` checks a file, `prove` cuts a proof about one work, and `sign` is the reference
signer (`keygen`, `sign`, `attach` and `request`). Run `mard COMMAND --help` for the options.

You do not have to install anything from a clone: `python verify.py`, `python prove.py`
and `python sign.py` still work there with the same arguments.

## The files here

| File | For |
|---|---|
| `SPEC.md` | The specification. Everything a second implementation needs |
| `REGISTER.md` | The Music AI Register's files: their addresses, the log and its checkpoints |
| `schema.json` | JSON Schema for a bundle and a proof |
| `check.html` | Checks a file in your browser, with nothing installed |
| `verify.py` | Checks a file from the command line (the same tool as `mard verify`) |
| `sign.py` | A reference signer: issue declarations with your own key |
| `prove.py` | Cuts a proof about one work out of a bundle |
| `mard/` | The format as a small Python library (also the installable `mard` package), used by the three tools |
| `examples/` | Example files, signed with the test keys in `examples/test-keys/` (0.2) and `examples/test-keys-0.3/` (0.3) |
| `vectors/` | Test vectors: values every implementation must reproduce, and files every checker must refuse |
| `keys/` | The default list of trusted issuer keys |
| `CHANGELOG.md` | Every change, with its date |
| `CONTRIBUTING.md` | How to propose a change |
| `LICENSE`, `NOTICE` | The licence, and who made the format |

## Checking a file

**In a browser.** Open `check.html` and choose the file. The page says where it was
loaded from and how to check the page itself. It sends nothing anywhere. It checks the
ML-DSA-87 signature of a 0.3 file only in a browser that offers that algorithm; elsewhere it
says so, which is not a failure, and `verify.py` checks it.

**On the command line** (Python 3.11 or later):

```bash
pip install -r requirements.txt
```

```bash
python verify.py examples/reserved.json --trusted-keys examples/test-keys
```

The checker confirms that:

1. the file follows the format;
2. the signature is by the key the file names (for a 0.3 file, both the Ed25519 and the
   ML-DSA-87 signature, each reported on its own line, under a composite key record), and
   that key is on your list of trusted issuer keys (`keys/` by default; `--trusted-keys` for your own list). This is decided
   first. Anyone can sign a file that names any declarant, so for a key that is not on
   your list the checker reports nothing as passed and does not show what the file
   says. The issuer it names is the holder on your own list;
3. the works in the file are exactly the ones the signed declaration commits to;
4. each timestamp proof is for this signed declaration, and, with
   `--bitcoin-explorer` (an `https` address), that the Bitcoin block it names does commit to it. It then
   reports the time the file is proven to have existed by. That time is usually some
   hours after the stated one; this is expected and is not a failure;
5. if the issuer has retired the signing key, that a timestamp dates the file before
   the retirement.

It always says that it has **not checked whether a later declaration replaced this
one**. A file cannot show that it is the latest.

Exit code 0 means every check passed; 1 means a check failed; 3 means nothing failed
but something could not be checked, such as a timestamp still waiting for Bitcoin.

**With tools the issuer does not run.** `python verify.py FILE --export DIR` (or the
buttons in `check.html`) saves the exact signed declaration file and its OpenTimestamps
proof. Drop both on opentimestamps.org to check the timestamp there.

## One work, without the rest

The signed declaration carries a single hash for all its works (a sorted, salted Merkle
tree). So the holder of a bundle can show that one work is listed, or that a work is
not, without showing any other work's contents:

```bash
python prove.py examples/reserved.json iswc:T0345246801 --out proof.mard.json
```

```bash
python verify.py proof.mard.json --trusted-keys examples/test-keys
```

A proof that a work is not listed shows only the sort keys and hashes of its two
neighbours. It is not clearance: a blanket statement still covers a work that is not
listed.

## Issuing with your own key

```bash
python sign.py keygen --holder "Example Songs Ltd" --out my-key
```

```bash
python sign.py sign examples/sign-input.json --key my-key/issuer-key.pem --key-record my-key/<fingerprint>.json --out declaration.mard.json
```

`sign.py` then says how to timestamp the signed file with any OpenTimestamps tool and
attach the proof. Keep `issuer-key.pem` private. A reader will accept your declarations
once your key record (the `.json` file `keygen` wrote) is on their list of trusted keys.
If a list of writers was given, `sign.py` writes it with its salts to a separate file
that must stay private: showing it later proves what the list was.

To sign MARD 0.3, with both keys, make a composite key and give the seed of its ML-DSA-87
key too (`keygen --post-quantum` writes the seed to `pq-seed.b64`; keep it private like the
PEM). Without `--pq-seed` the signer still produces a 0.2 file with an Ed25519 key:

```bash
python sign.py keygen --holder "Example Songs Ltd" --out my-key --post-quantum
```

```bash
python sign.py sign examples/sign-input.json --key my-key/issuer-key.pem --key-record my-key/<fingerprint>.json --pq-seed my-key/pq-seed.b64 --out declaration.mard.json
```

To publish on the Music AI Register once your key is on its list, make a submission and
send it:

```bash
python sign.py request declaration.mard.json --key my-key/issuer-key.pem --out submission.json
```

```bash
curl --data-binary @submission.json -H 'Content-Type: application/json' https://musicairegister.org/submit
```

The register answers whether it published the declaration, and why not if it did not
(`REGISTER.md` section 10).

A bundle or a proof is best saved under a name ending `.mard.json`; `sign.py` names the
signed file `<declaration id>.mard-signed.json`. A checker does not look at names
(`SPEC.md` section 13).

## Who issues

Anyone, with the signer above. The first issuer is TrackForge, whose CWR Workspace lets
a rights holder sign a declaration of the settings they have confirmed there; its key
is the one in `keys/`. An issuer says what it checks before it signs, and lists it in
each file as attestations. Where a file carries none, the issuer checked nothing about
the declarant.

## Version

0.3 adds the post-quantum signature to 0.2 and changes nothing else; 0.2 files remain
valid. `SPEC.md` section 12.1 lists what changed. 0.2 replaced the 0.1 draft
(`trackforge-ai-rights-declaration/0.1`), which these tools do not read (section 12.2).

## Licence

Apache License 2.0: see `LICENSE`. It covers the specification, the schema, the examples
and the tools.

Copyright 2026 Adaptive Intelligence (trading as TrackForge). MARD was created by James
Nash at TrackForge. `NOTICE` says so, and the licence asks that a copy or a derived work
keeps it.
