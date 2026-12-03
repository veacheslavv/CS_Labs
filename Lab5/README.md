# Laboratory Work No. 5 — Public Key Cryptography

**Course:** Cryptography and Security
**Author:** Veaceslav Morari, FAF-243
**Teacher:** Maia Zaica

## Tasks

- **2.1** — RSA: generate the keys (n of at least 2048 bits), encrypt and decrypt m = "Morari Veaceslav".
- **2.2** — ElGamal with the 2048-bit prime p and generator g = 2 from the assignment: generate the keys, encrypt and decrypt the same message.
- **3** — Diffie-Hellman key exchange between Alice and Bob (same p and g) to obtain a 256-bit AES key.

The message is converted to a number through the hexadecimal ASCII codes of its characters:
`Morari Veaceslav` → `4D6F72617269205665616365736C6176`<sub>16</sub> → `102929220541970849294574650718128202102`<sub>10</sub>.

## Files

| File | Contents |
| --- | --- |
| `lab5.wl` | Wolfram Language script with every step of the three tasks (for Wolfram Mathematica or the Wolfram Cloud) |
| `public_key_crypto.py` | Python implementation of the same steps, used to generate the random values and to check every result |
| `test_public_key_crypto.py` | Unit tests (small textbook examples + all the values of the report) |
| `lab5_values.json` | The random values used in the report (RSA primes, ElGamal x and k, Diffie-Hellman a and b) |
| `lab5_template.wl` | Template from which `lab5.wl` is generated |
| `screenshots/` | Output of the Python verification |
| `report/Lab5_Report.pdf` | The laboratory report ([PDF](report/Lab5_Report.pdf), LaTeX source in `report/Lab5_Report.tex`, numbers in `report/lab5_values.tex`) |

## How to run

Requires Python 3.8+.

```
python public_key_crypto.py              # run all three tasks with the values from lab5_values.json
python public_key_crypto.py --export     # regenerate lab5.wl and report/lab5_values.tex from the json
python public_key_crypto.py --new        # generate NEW random values (the report must then be rebuilt)
python -m unittest -v test_public_key_crypto
```

**Wolfram:** open a notebook in Wolfram Mathematica or at <https://www.wolframcloud.com>, paste the contents of `lab5.wl` and evaluate it cell by cell. The random values are fixed in the script (the generating commands `RandomPrime` / `RandomInteger` are in the comments), so the results are the same as in the report. Wolfram|Alpha itself does not accept inputs of 600+ digits.

## Result

| Task | Result |
| --- | --- |
| RSA, n of 2048 bits, e = 65537 | decrypted message: `Morari Veaceslav` |
| ElGamal, p of 2048 bits, g = 2 | decrypted message: `Morari Veaceslav` |
| Diffie-Hellman | K<sub>Alice</sub> = K<sub>Bob</sub>; AES-256 key = SHA-256(K) = `A4C0C4FFE674E84712464886F5EC540DE3F9BD207212B490A05580780B7542B1` |

![Python verification](screenshots/fig1_python_verification.png)
