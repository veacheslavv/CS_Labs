import hashlib
import json
import secrets
import sys
from math import gcd
from pathlib import Path

HERE = Path(__file__).resolve().parent
VALUES_FILE = HERE / "lab5_values.json"
WOLFRAM_FILE = HERE / "lab5.wl"
REPORT_VALUES_FILE = HERE / "report" / "lab5_values.tex"

MESSAGE = "Morari Veaceslav"

# p and g from the assignment (2048 bits, the ffdhe2048 group of RFC 7919)
P = int(
    "3231700607131100730015351347782516336248805713348907517458843413926"
    "980683413621000279205636264016468545855635793533081692882902308057347"
    "262527355474246124574102620252791657297286270630032526342821314576693"
    "141422365422094111134862999165747826803423055308634905063555771221918"
    "789033272956969612974385624174123623722519734640269185579776797682301"
    "462539793305801522685873076119753243646747585546071504389684494036613"
    "049769781285429595865959756705128385213278446852292550456827287911372"
    "009893187395914337417583782600027803497319855206060753323412260325468"
    "4088120031105907484281003994966956119696956248629032338072839127039")
G = 2
RSA_E = 65537


# ------------------------------------------------------------- number theory

def is_probable_prime(n, rounds=40):
    if n < 2:
        return False
    for small in (2, 3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 37):
        if n % small == 0:
            return n == small
    d, r = n - 1, 0
    while d % 2 == 0:
        d, r = d // 2, r + 1
    for _ in range(rounds):
        a = secrets.randbelow(n - 3) + 2
        x = pow(a, d, n)
        if x in (1, n - 1):
            continue
        for _ in range(r - 1):
            x = pow(x, 2, n)
            if x == n - 1:
                break
        else:
            return False
    return True


def random_prime(low, high):
    while True:
        candidate = low + secrets.randbelow(high - low + 1)
        if is_probable_prime(candidate):
            return candidate


def random_in_range(low, high):
    return low + secrets.randbelow(high - low + 1)


# -------------------------------------------------------------- the message

def text_to_hex(text):
    return "".join(format(ord(ch), "02X") for ch in text)


def text_to_int(text):
    return int(text_to_hex(text), 16)


def int_to_text(number):
    hex_str = format(number, "X")
    if len(hex_str) % 2:
        hex_str = "0" + hex_str
    return "".join(chr(int(hex_str[i:i + 2], 16)) for i in range(0, len(hex_str), 2))


# ---------------------------------------------------------------------- RSA

def rsa_generate_primes():
    low, high = 3 * 2 ** 1022, 2 ** 1024 - 1      # p, q >= 1.5 * 2^1023, so n has 2048 bits
    p = random_prime(low, high)
    q = random_prime(low, high)
    while q == p or gcd(RSA_E, (p - 1) * (q - 1)) != 1:
        q = random_prime(low, high)
    return p, q


def rsa_keys(p, q, e=RSA_E):
    n = p * q
    phi = (p - 1) * (q - 1)
    d = pow(e, -1, phi)
    return n, phi, d


def rsa_encrypt(m, e, n):
    return pow(m, e, n)


def rsa_decrypt(c, d, n):
    return pow(c, d, n)


# ------------------------------------------------------------------ ElGamal

def elgamal_public_key(x, p=P, g=G):
    return pow(g, x, p)


def elgamal_encrypt(m, y, k, p=P, g=G):
    return pow(g, k, p), (pow(y, k, p) * m) % p


def elgamal_decrypt(c1, c2, x, p=P):
    s = pow(c1, x, p)
    return (c2 * pow(s, -1, p)) % p


def elgamal_random_k(p=P):
    while True:
        k = random_in_range(2, p - 2)
        if gcd(k, p - 1) == 1:
            return k


# ------------------------------------------------------------ Diffie-Hellman

def dh_public(secret, p=P, g=G):
    return pow(g, secret, p)


def dh_shared(other_public, secret, p=P):
    return pow(other_public, secret, p)


def aes_key_from_secret(shared, p=P):
    size = (p.bit_length() + 7) // 8                   # 256 bytes
    return hashlib.sha256(shared.to_bytes(size, "big")).hexdigest().upper()


# ------------------------------------------------------------------- values

def generate_values():
    p, q = rsa_generate_primes()
    return {
        "rsa_p": p, "rsa_q": q, "rsa_e": RSA_E,
        "elgamal_x": random_in_range(2, P - 2),
        "elgamal_k": elgamal_random_k(),
        "dh_a": random_in_range(2, P - 2),
        "dh_b": random_in_range(2, P - 2),
    }


def compute_all(v):
    r = {"m_hex": text_to_hex(MESSAGE), "m": text_to_int(MESSAGE)}
    m = r["m"]
    r["n"], r["phi"], r["d"] = rsa_keys(v["rsa_p"], v["rsa_q"], v["rsa_e"])
    r["rsa_c"] = rsa_encrypt(m, v["rsa_e"], r["n"])
    r["rsa_m"] = rsa_decrypt(r["rsa_c"], r["d"], r["n"])
    r["elgamal_y"] = elgamal_public_key(v["elgamal_x"])
    r["elgamal_c1"], r["elgamal_c2"] = elgamal_encrypt(m, r["elgamal_y"], v["elgamal_k"])
    r["elgamal_m"] = elgamal_decrypt(r["elgamal_c1"], r["elgamal_c2"], v["elgamal_x"])
    r["dh_A"] = dh_public(v["dh_a"])
    r["dh_B"] = dh_public(v["dh_b"])
    r["dh_K_alice"] = dh_shared(r["dh_B"], v["dh_a"])
    r["dh_K_bob"] = dh_shared(r["dh_A"], v["dh_b"])
    r["aes_key"] = aes_key_from_secret(r["dh_K_alice"])
    return r


def load_values():
    return {k: int(v) for k, v in json.loads(VALUES_FILE.read_text()).items()}


def save_values(v):
    VALUES_FILE.write_text(json.dumps({k: str(x) for k, x in v.items()}, indent=2) + "\n")


def write_wolfram_script(v):
    template = (HERE / "lab5_template.wl").read_text(encoding="utf-8")
    text = template
    for name, value in [("P", P), ("G", G), ("MESSAGE", MESSAGE)] + list(v.items()):
        text = text.replace("{{" + name + "}}", str(value))
    WOLFRAM_FILE.write_text(text, encoding="utf-8")


def write_report_values(v):
    r = compute_all(v)
    numbers = {
        "rsaP": v["rsa_p"], "rsaQ": v["rsa_q"], "rsaN": r["n"], "rsaPhi": r["phi"],
        "rsaD": r["d"], "rsaC": r["rsa_c"],
        "elgX": v["elgamal_x"], "elgY": r["elgamal_y"], "elgK": v["elgamal_k"],
        "elgCa": r["elgamal_c1"], "elgCb": r["elgamal_c2"],
        "dhA": v["dh_a"], "dhB": v["dh_b"], "dhYA": r["dh_A"], "dhYB": r["dh_B"], "dhK": r["dh_K_alice"],
    }
    lines = ["% Generated by public_key_crypto.py from lab5_values.json - do not edit",
             f"\\newcommand{{\\msgHex}}{{{r['m_hex']}}}",
             f"\\newcommand{{\\msgDec}}{{{r['m']}}}",
             f"\\newcommand{{\\rsaE}}{{{v['rsa_e']}}}",
             f"\\newcommand{{\\elgP}}{{{P}}}",
             f"\\newcommand{{\\aesKey}}{{{r['aes_key']}}}"]
    for name, value in numbers.items():
        lines.append(f"\\newcommand{{\\{name}}}{{{value}}}")
        lines.append(f"\\newcommand{{\\{name}Digits}}{{{len(str(value))}}}")
        lines.append(f"\\newcommand{{\\{name}Bits}}{{{value.bit_length()}}}")
    REPORT_VALUES_FILE.write_text("\n".join(lines) + "\n", encoding="utf-8")


# ------------------------------------------------------------------- output

def short(number):
    s = str(number)
    if len(s) <= 44:
        return s
    return f"{s[:20]}...{s[-20:]} ({len(s)} digits, {number.bit_length()} bits)"


def show(label, value):
    print(f"  {label:<34} {value}")


def run(v):
    r = compute_all(v)
    m = r["m"]

    print("\n=== Message ===")
    show("m (text)", MESSAGE)
    show("ASCII codes", " ".join(str(ord(ch)) for ch in MESSAGE))
    show("m (hex)", r["m_hex"])
    show("m (decimal)", m)

    print("\n=== Task 2.1: RSA ===")
    show("1. p (random prime)", short(v["rsa_p"]))
    show("   q (random prime)", short(v["rsa_q"]))
    show("   p, q prime?", is_probable_prime(v["rsa_p"]) and is_probable_prime(v["rsa_q"]))
    show("2. n = p*q", short(r["n"]))
    show("3. phi(n) = (p-1)(q-1)", short(r["phi"]))
    show("4. e", v["rsa_e"])
    show("   gcd(e, phi(n))", gcd(v["rsa_e"], r["phi"]))
    show("5. d = e^-1 mod phi(n)", short(r["d"]))
    show("   e*d mod phi(n)", v["rsa_e"] * r["d"] % r["phi"])
    show("6. c = m^e mod n", short(r["rsa_c"]))
    show("7. m' = c^d mod n", r["rsa_m"])
    show("   m' as text", int_to_text(r["rsa_m"]))

    print("\n=== Task 2.2: ElGamal (p from the assignment, g = 2) ===")
    show("p", short(P))
    show("   p prime? (p-1)/2 prime?", f"{is_probable_prime(P)}, {is_probable_prime((P - 1) // 2)}")
    show("1. x (private key, 1 < x < p-1)", short(v["elgamal_x"]))
    show("2. y = g^x mod p (public key)", short(r["elgamal_y"]))
    show("3. k (random, gcd(k, p-1) = 1)", short(v["elgamal_k"]))
    show("   gcd(k, p-1)", gcd(v["elgamal_k"], P - 1))
    show("4. c1 = g^k mod p", short(r["elgamal_c1"]))
    show("   c2 = y^k * m mod p", short(r["elgamal_c2"]))
    show("5. m' = c2 * (c1^x)^-1 mod p", r["elgamal_m"])
    show("   m' as text", int_to_text(r["elgamal_m"]))

    print("\n=== Task 3: Diffie-Hellman key exchange for AES-256 ===")
    show("1. a (Alice's secret)", short(v["dh_a"]))
    show("   b (Bob's secret)", short(v["dh_b"]))
    show("2. A = g^a mod p (Alice -> Bob)", short(r["dh_A"]))
    show("   B = g^b mod p (Bob -> Alice)", short(r["dh_B"]))
    show("3. K = B^a mod p (Alice)", short(r["dh_K_alice"]))
    show("   K = A^b mod p (Bob)", short(r["dh_K_bob"]))
    show("   equal?", r["dh_K_alice"] == r["dh_K_bob"])
    show("4. AES-256 key = SHA-256(K)", r["aes_key"][:32])
    show("", r["aes_key"][32:])


def main():
    for stream in (sys.stdin, sys.stdout):
        if hasattr(stream, "reconfigure"):
            stream.reconfigure(encoding="utf-8")

    if "--new" in sys.argv or not VALUES_FILE.exists():
        save_values(generate_values())
        print(f"New random values saved to {VALUES_FILE.name}.")
    values = load_values()
    if "--new" in sys.argv or "--export" in sys.argv:
        write_wolfram_script(values)
        write_report_values(values)
        print(f"Written {WOLFRAM_FILE.name} and report/{REPORT_VALUES_FILE.name}.")
    run(values)


if __name__ == "__main__":
    main()
