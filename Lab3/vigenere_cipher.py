import sys
import unicodedata

ALPHABET = ["A", "Ă", "Â", "B", "C", "D", "E", "F", "G", "H", "I", "Î", "J",
            "K", "L", "M", "N", "O", "P", "Q", "R", "S", "Ș", "T", "Ț", "U",
            "V", "W", "X", "Y", "Z"]
LOWERCASE = ["a", "ă", "â", "b", "c", "d", "e", "f", "g", "h", "i", "î", "j",
             "k", "l", "m", "n", "o", "p", "q", "r", "s", "ș", "t", "ț", "u",
             "v", "w", "x", "y", "z"]
N = len(ALPHABET)  # 31

TO_UPPER = {}
for upper, lower in zip(ALPHABET, LOWERCASE):
    TO_UPPER[upper] = upper
    TO_UPPER[lower] = upper
TO_UPPER.update({"Ş": "Ș", "ş": "Ș", "Ţ": "Ț", "ţ": "Ț"})

MIN_KEY_LEN = 7
ALLOWED = "A-Z, a-z, Ă Â Î Ș Ț, ă â î ș ț"
TABLE_WIDTH = 20


# ---------------------------------------------------------------- validation

def normalize_text(text):
    text = unicodedata.normalize("NFC", text)
    result = []
    for ch in text:
        if ch == " ":
            continue
        if ch not in TO_UPPER:
            return None, ch
        result.append(TO_UPPER[ch])
    return "".join(result), None


# ------------------------------------------------------------------- cipher

def vigenere(text, key, sign, alphabet=ALPHABET):
    n = len(alphabet)
    code = {letter: i for i, letter in enumerate(alphabet)}
    result = []
    for i, ch in enumerate(text):
        k = code[key[i % len(key)]]
        result.append(alphabet[(code[ch] + sign * k) % n])
    return "".join(result)


def vigenere_encrypt(message, key, alphabet=ALPHABET):
    return vigenere(message, key, +1, alphabet)       # c_i = (m_i + k_i) mod n


def vigenere_decrypt(cryptogram, key, alphabet=ALPHABET):
    return vigenere(cryptogram, key, -1, alphabet)    # m_i = (c_i - k_i) mod n


def extend_key(key, length):
    return "".join(key[i % len(key)] for i in range(length))


# ----------------------------------------------------------- user interface

def ask_choice(prompt, options):
    while True:
        choice = input(prompt).strip().upper()
        if choice in options:
            return choice
        print(f"  Error: please enter one of: {', '.join(options)}.")


def ask_text(prompt):
    while True:
        text, bad = normalize_text(input(prompt))
        if bad is not None:
            print(f"  Error: invalid character '{bad}'. Allowed characters: {ALLOWED} and spaces.")
        elif not text:
            print("  Error: the text must contain at least one letter.")
        else:
            return text


def ask_key(prompt):
    while True:
        key, bad = normalize_text(input(prompt))
        if bad is not None:
            print(f"  Error: invalid character '{bad}' in the key. Allowed characters: {ALLOWED}.")
        elif len(key) < MIN_KEY_LEN:
            print(f"  Error: the key must contain at least {MIN_KEY_LEN} letters "
                  f"(you entered {len(key)}).")
        else:
            return key


def print_table(source, key, result, encrypt):
    code = {letter: i for i, letter in enumerate(ALPHABET)}
    full_key = extend_key(key, len(source))
    if encrypt:
        names = ("Message M", "Key K", "M", "K", "M+K mod 31", "Cryptogram C")
    else:
        names = ("Cryptogram C", "Key K", "C", "K", "C-K mod 31", "Message M")
    for start in range(0, len(source), TABLE_WIDTH):
        part = slice(start, start + TABLE_WIDTH)
        rows = [
            list(source[part]),
            list(full_key[part]),
            [str(code[ch]) for ch in source[part]],
            [str(code[ch]) for ch in full_key[part]],
            [str(code[ch]) for ch in result[part]],
            list(result[part]),
        ]
        print()
        for name, cells in zip(names, rows):
            print(f"  {name:>12} | " + " ".join(f"{c:>2}" for c in cells))


def run(encrypt):
    if encrypt:
        print("\n=== Encryption: c_i = (m_i + k_i) mod 31 ===")
    else:
        print("\n=== Decryption: m_i = (c_i - k_i) mod 31 ===")
    key = ask_key(f"Key (at least {MIN_KEY_LEN} letters): ")
    source = ask_text("Message: " if encrypt else "Cryptogram: ")
    result = vigenere_encrypt(source, key) if encrypt else vigenere_decrypt(source, key)
    print(f"  Key:               {key}")
    print(f"  Prepared message:  {source}" if encrypt else f"  Cryptogram:        {source}")
    print_table(source, key, result, encrypt)
    print()
    if encrypt:
        print(f"  Cryptogram:        {result}")
    else:
        print(f"  Decrypted message: {result}")


def main():
    for stream in (sys.stdin, sys.stdout):
        if hasattr(stream, "reconfigure"):
            stream.reconfigure(encoding="utf-8")

    while True:
        print("\n========== Laboratory Work No. 3 - Vigenere Cipher ==========")
        print("1 - Encrypt a message")
        print("2 - Decrypt a cryptogram")
        print("0 - Exit")
        choice = ask_choice("Choose an option: ", ["1", "2", "0"])
        if choice == "0":
            print("Goodbye!")
            break
        run(encrypt=(choice == "1"))


if __name__ == "__main__":
    main()
