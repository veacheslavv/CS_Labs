# Laboratory Work No. 3 — Polyalphabetic Ciphers

**Course:** Cryptography and Security
**Author:** Veaceslav Morari, FAF-243
**Teacher:** Maia Zaica
**Task:** 3.2 (even number in the group register)

## Task

Implement the Vigenère cipher for messages in Romanian (31 letters, encoded as 0 … 30). Encryption and decryption follow the formulas

- c<sub>i</sub> = (m<sub>i</sub> + k<sub>i</sub>) mod 31
- m<sub>i</sub> = (c<sub>i</sub> − k<sub>i</sub>) mod 31

Only letters (A–Z, a–z, Ă Â Î Ș Ț) are allowed; for any other character the program shows the correct range. The key must have at least 7 letters. Spaces are removed and the text is converted to uppercase before the operation.

## Files

| File | Contents |
| --- | --- |
| `vigenere_cipher.py` | The program: alphabet encoding, input validation, the cipher, calculation table, console menu |
| `test_vigenere_cipher.py` | Unit tests |
| `screenshots/` | Screenshots of the running program used in the report |
| `report/Lab3_Report.pdf` | The laboratory report ([PDF](report/Lab3_Report.pdf), LaTeX source in `report/Lab3_Report.tex`) |

## How to run

Requires Python 3.7+.

```
python vigenere_cipher.py
python -m unittest -v test_vigenere_cipher
```

## Example

| Key | Message | Cryptogram |
| --- | --- | --- |
| SECURITATE | Criptografia este știința scrierii secrete | UVLJJWARTKAEIMJNLTÂNEZCMȚZÂEJNAWIYHNME |
| SECURITATE | Atacul începe în zori | SYCYLȚBNWJGJMIQWJI |

## Screenshots

**Encryption**

![Encryption](screenshots/fig1_encryption.png)

**Decryption**

![Decryption](screenshots/fig2_decryption.png)

**Invalid menu option, short key and invalid characters**

![Invalid input](screenshots/fig3_invalid_input.png)
