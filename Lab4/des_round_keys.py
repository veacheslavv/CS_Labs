import secrets
import sys

PC1 = [57, 49, 41, 33, 25, 17, 9,
       1, 58, 50, 42, 34, 26, 18,
       10, 2, 59, 51, 43, 35, 27,
       19, 11, 3, 60, 52, 44, 36,
       63, 55, 47, 39, 31, 23, 15,
       7, 62, 54, 46, 38, 30, 22,
       14, 6, 61, 53, 45, 37, 29,
       21, 13, 5, 28, 20, 12, 4]

PC2 = [14, 17, 11, 24, 1, 5,
       3, 28, 15, 6, 21, 10,
       23, 19, 12, 4, 26, 8,
       16, 7, 27, 20, 13, 2,
       41, 52, 31, 37, 47, 55,
       30, 40, 51, 45, 33, 48,
       44, 49, 39, 56, 34, 53,
       46, 42, 50, 36, 29, 32]

SHIFTS = [1, 1, 2, 2, 2, 2, 2, 2, 1, 2, 2, 2, 2, 2, 2, 1]

HEX_DIGITS = "0123456789ABCDEF"


# ------------------------------------------------------------- bit helpers

def permute(bits, table):
    return "".join(bits[pos - 1] for pos in table)


def rotate_left(bits, n):
    return bits[n:] + bits[:n]


def bits_to_hex(bits):
    return "".join(HEX_DIGITS[int(bits[i:i + 4], 2)] for i in range(0, len(bits), 4))


def hex_to_bits(hex_str):
    return "".join(format(HEX_DIGITS.index(ch), "04b") for ch in hex_str.upper())


def group(bits, size):
    return " ".join(bits[i:i + size] for i in range(0, len(bits), size))


# -------------------------------------------------------------- validation

def parse_k_plus(raw):
    text = raw.replace(" ", "")
    if len(text) == 56 and set(text) <= {"0", "1"}:
        return text
    if len(text) == 14 and all(ch in HEX_DIGITS for ch in text.upper()):
        return hex_to_bits(text)
    return None


def parse_key_8(raw):
    if len(raw) != 8:
        return None, f"the key must have exactly 8 characters (you entered {len(raw)})"
    for ch in raw:
        if not 32 <= ord(ch) <= 126:
            return None, f"invalid character '{ch}': only printable ASCII characters (codes 32-126) are allowed"
    return raw, None


# --------------------------------------------------------------- algorithm

def key_to_bits(key):
    return "".join(format(ord(ch), "08b") for ch in key)


def k_plus_from_key(key):
    return permute(key_to_bits(key), PC1)


def halves(k_plus):
    c, d = k_plus[:28], k_plus[28:]
    result = [(c, d)]
    for shift in SHIFTS:
        c, d = rotate_left(c, shift), rotate_left(d, shift)
        result.append((c, d))
    return result


def round_keys(k_plus):
    return [permute(c + d, PC2) for c, d in halves(k_plus)[1:]]


# ----------------------------------------------------------- user interface

def print_table(title, table, width):
    print(f"  {title}:")
    for i in range(0, len(table), width):
        print("    " + " ".join(f"{v:>2}" for v in table[i:i + width]))


def print_shift_schedule():
    print("  Number of left shifts per round:")
    print("    Round i: " + " ".join(f"{i:>2}" for i in range(1, 17)))
    print("    Shifts:  " + " ".join(f"{s:>2}" for s in SHIFTS))


def ask_choice(prompt, options):
    while True:
        choice = input(prompt).strip().upper()
        if choice in options:
            return choice
        print(f"  Error: please enter one of: {', '.join(options)}.")


def ask_k_plus():
    while True:
        k_plus = parse_k_plus(input("K+ (56 binary digits or 14 hex digits): "))
        if k_plus is not None:
            return k_plus
        print("  Error: K+ must contain exactly 56 binary digits (0/1) or 14 hexadecimal "
              "digits (0-9, A-F); spaces are ignored.")


def ask_key_8():
    while True:
        key, error = parse_key_8(input("Key (8 characters): "))
        if key is not None:
            return key
        print(f"  Error: {error}.")


def show_pc1_step(key):
    print("\n--- Step 0: K+ = PC-1(K) ---")
    print("  Char  ASCII  Hex  Bits")
    for ch in key:
        print(f"   {ch}    {ord(ch):>3}    {ord(ch):02X}  {ord(ch):08b}")
    print(f"  K (64 bits) = {group(key_to_bits(key), 8)}")
    print_table("PC-1 (56 positions of K; bits 8, 16, ..., 64 are parity bits and are dropped)", PC1, 7)
    k_plus = k_plus_from_key(key)
    print(f"  K+ = PC-1(K) = {group(k_plus, 7)}")
    input("\nPress Enter to continue...")
    return k_plus


def show_round_keys(k_plus):
    print(f"\n  K+ = {group(k_plus, 7)}  (hex {bits_to_hex(k_plus)})")

    print("\n--- Step 1: split K+ into C0 and D0, then shift them left ---")
    print_shift_schedule()
    print()
    print("     i  shifts  C_i                           D_i")
    for i, (c, d) in enumerate(halves(k_plus)):
        shift = SHIFTS[i - 1] if i else "-"
        print(f"    {i:>2}    {shift:>2}    {c}  {d}")

    input("\nPress Enter to compute the round keys K_i = PC-2(C_i D_i)...")
    print("\n--- Step 2: K_i = PC-2(C_i D_i) ---")
    print_table("PC-2 (48 positions of C_i D_i)", PC2, 6)
    print()
    print("     i  K_i (48 bits)                                          hex")
    for i, k in enumerate(round_keys(k_plus), start=1):
        print(f"    {i:>2}  {group(k, 6)}   {bits_to_hex(k)}")


def main():
    for stream in (sys.stdin, sys.stdout):
        if hasattr(stream, "reconfigure"):
            stream.reconfigure(encoding="utf-8")

    while True:
        print("\n===== Laboratory Work No. 4 - DES: the 16 round keys K_i (task 2.5) =====")
        print("1 - Enter K+")
        print("2 - Enter an 8-character key K (K+ = PC-1(K))")
        print("3 - Generate K+ randomly")
        print("0 - Exit")
        choice = ask_choice("Choose an option: ", ["1", "2", "3", "0"])
        if choice == "0":
            print("Goodbye!")
            break
        if choice == "1":
            k_plus = ask_k_plus()
        elif choice == "2":
            k_plus = show_pc1_step(ask_key_8())
        else:
            k_plus = format(secrets.randbits(56), "056b")
            print("  Random K+ generated.")
        show_round_keys(k_plus)


if __name__ == "__main__":
    main()
