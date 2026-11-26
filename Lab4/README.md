# Laboratory Work No. 4 — Block Ciphers. The DES Algorithm

**Course:** Cryptography and Security
**Author:** Veaceslav Morari, FAF-243
**Teacher:** Maia Zaica
**Task:** 2.5 (n = 16, 16 mod 11 = 5)

## Task

Given K+ in the DES algorithm, determine all 16 round keys K<sub>i</sub>. The program displays the tables used (PC-1, PC-2, the shift schedule) and every intermediate step: C<sub>0</sub>, D<sub>0</sub>, the shifted halves C<sub>i</sub>, D<sub>i</sub> and K<sub>i</sub> = PC-2(C<sub>i</sub>D<sub>i</sub>).

The input can be given in three ways:

1. K+ directly — 56 binary digits or 14 hex digits (spaces are ignored);
2. an 8-character key K, from which K+ = PC-1(K) is computed;
3. a random K+.

## Files

| File | Contents |
| --- | --- |
| `des_round_keys.py` | The program: DES tables, PC-1/PC-2 permutations, left shifts, the 16 round keys, console menu |
| `test_des_round_keys.py` | Unit tests (checked against the example from J. O. Grabbe, *The DES Algorithm Illustrated*) |
| `screenshots/` | Screenshots of the running program used in the report |
| `report/Lab4_Report.pdf` | The laboratory report ([PDF](report/Lab4_Report.pdf), LaTeX source in `report/Lab4_Report.tex`) |

## How to run

Requires Python 3.7+.

```
python des_round_keys.py
python -m unittest -v test_des_round_keys
```

## Example

Key K = `Lab4_DES` → K+ = `00F70E99479118` (hex)

| i | K<sub>i</sub> (hex) | i | K<sub>i</sub> (hex) |
| --- | --- | --- | --- |
| 1 | B0B04E79A300 | 9 | 19585A58E052 |
| 2 | 803ED616823D | 10 | 2469CC65C40C |
| 3 | 747650131DC4 | 11 | 126D058834CA |
| 4 | 46D56008A1B1 | 12 | 492D31ACD225 |
| 5 | CAC157636C05 | 13 | C5A4AD124EE2 |
| 6 | 2DC30B6A019A | 14 | D386829C8911 |
| 7 | 2311AB85510F | 15 | 789AA2836650 |
| 8 | B908D14612E0 | 16 | A1BA20C11AC3 |

## Screenshots

**Step 0 — K+ = PC-1(K)**

![PC-1](screenshots/fig1_k_plus_pc1.png)

**Step 1 — the halves C<sub>i</sub> and D<sub>i</sub>**

![C and D](screenshots/fig2_c_d_halves.png)

**Step 2 — the round keys K<sub>i</sub> = PC-2(C<sub>i</sub>D<sub>i</sub>)**

![Round keys](screenshots/fig3_round_keys.png)

**Invalid input**

![Invalid K+](screenshots/fig4_invalid_k_plus.png)

![Invalid key](screenshots/fig5_invalid_key.png)

**Random K+**

![Random K+](screenshots/fig6_random_k_plus.png)
