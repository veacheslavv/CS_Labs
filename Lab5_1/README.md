# Laboratory Work No. 5.1 — Public Key Infrastructure and Digital Signatures

**Course:** Cryptography and Security\
**Author:** Veaceslav Morari, FAF-243\
**Teacher:** Maia Zaica

## Tasks

- Initialize an internal certificate authority (CA) with OpenSSL and a self-signed X.509 certificate. Use a 4096-bit RSA key and a validity period of 3650 days.
- Generate 2048-bit RSA keys for users and issue certificates valid for 365 days.
- Sign documents with RSA and SHA-256. Verify the signer's certificate against the local CA and its certificate revocation list (CRL), then verify the detached file signature.
- Revoke a user's certificate and publish an updated CRL.

The 365-day period applies to the X.509 certificate. Revocation removes trust in that certificate, so both signing and verification through the application reject it.

## Files

| File | Contents |
| --- | --- |
| `pki.py` | Interactive menu, command-line interface and demonstration |
| `openssl.cnf` | CA policy, X.509 extensions and CRL configuration |
| `document.txt` | Sample document |
| `test_pki.py` | End-to-end tests with disposable CAs |
| [report/Lab5_1_Report.pdf](report/Lab5_1_Report.pdf) | Compiled report |
| [report/Lab5_1_Report.tex](report/Lab5_1_Report.tex) | LaTeX source |
| [screenshots/fig1_pki_demo.png](screenshots/fig1_pki_demo.png) | Captured console output of the demonstration |

## How to run

Run these commands from `Lab5_1`. Requires Python 3.8+ and OpenSSL 3.x. The script searches `PATH` and the standard Windows locations for Git for Windows and OpenSSL. Python packages are unnecessary.

```text
python pki.py
python pki.py demo
python pki.py --verbose demo
python -m unittest -v
```

The menu and individual commands use the local `pki/` directory by default. It holds the root key, CA database, CRL and user files. Git ignores that directory. The demo creates a temporary CA and removes its data when the run ends.

### Work with an empty store

```text
python pki.py --store pki/example init
python pki.py --store pki/example issue alice
python pki.py --store pki/example sign alice document.txt --out pki/example/document.sig
python pki.py --store pki/example verify alice document.txt pki/example/document.sig
python pki.py --store pki/example revoke alice
python pki.py --store pki/example verify alice document.txt pki/example/document.sig
python pki.py --store pki/example list
```

Choose a new store path to repeat the manual example. Signing without `--out` creates `<file>.sig` next to the input. Relative file paths are interpreted from the invoking directory. The CRL is valid for 30 days. Use `python pki.py --store pki/example refresh-crl` to renew it. The `verify` command exits with `0` for a valid signature, `1` for a rejected certificate or signature, and `2` for an invalid invocation or a missing input.

## Results

| Verification case | Observed result |
| --- | --- |
| Original document and Alice's certificate | Signature accepted |
| Modified document and Alice's certificate | Signature rejected |
| Original document and Bob's certificate | Signature rejected |
| Original document after Alice's certificate was revoked | Certificate rejected before checking the signature |

![Console output of the four verification cases](screenshots/fig1_pki_demo.png)

## Build the report

Run from `Lab5_1/report` with XeLaTeX. The second pass resolves the contents and figure reference.

```text
xelatex Lab5_1_Report.tex
xelatex Lab5_1_Report.tex
```
