import unittest
from math import gcd

from public_key_crypto import (P, aes_key_from_secret, compute_all, dh_public, dh_shared,
                               elgamal_decrypt, elgamal_encrypt, elgamal_public_key,
                               int_to_text, is_probable_prime, load_values, rsa_decrypt,
                               rsa_encrypt, rsa_keys, text_to_hex, text_to_int)


class TestMessage(unittest.TestCase):
    def test_ascii_hex_decimal(self):
        self.assertEqual(text_to_hex("Morari Veaceslav"), "4D6F72617269205665616365736C6176")
        self.assertEqual(text_to_int("AB"), 0x4142)
        self.assertEqual(int_to_text(text_to_int("Morari Veaceslav")), "Morari Veaceslav")


class TestSmallExamples(unittest.TestCase):
    def test_rsa_textbook(self):
        n, phi, d = rsa_keys(61, 53, 17)
        self.assertEqual((n, phi, d), (3233, 3120, 2753))
        self.assertEqual(rsa_encrypt(65, 17, n), 2790)
        self.assertEqual(rsa_decrypt(2790, d, n), 65)

    def test_elgamal_small(self):
        p, g, x, k, m = 23, 5, 6, 3, 10
        y = elgamal_public_key(x, p, g)
        self.assertEqual(y, 8)
        c1, c2 = elgamal_encrypt(m, y, k, p, g)
        self.assertEqual((c1, c2), (10, 14))
        self.assertEqual(elgamal_decrypt(c1, c2, x, p), m)

    def test_dh_small(self):
        p, g, a, b = 23, 5, 6, 15
        A, B = dh_public(a, p, g), dh_public(b, p, g)
        self.assertEqual((A, B), (8, 19))
        self.assertEqual(dh_shared(B, a, p), dh_shared(A, b, p))
        self.assertEqual(dh_shared(B, a, p), 2)

    def test_primality(self):
        self.assertTrue(is_probable_prime(2 ** 127 - 1))
        self.assertFalse(is_probable_prime(2 ** 128 + 1))
        self.assertFalse(is_probable_prime(561))  # Carmichael number


class TestLabValues(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.v = load_values()
        cls.r = compute_all(cls.v)

    def test_given_p(self):
        self.assertEqual(P.bit_length(), 2048)
        self.assertTrue(is_probable_prime(P))
        self.assertTrue(is_probable_prime((P - 1) // 2))

    def test_rsa(self):
        self.assertTrue(is_probable_prime(self.v["rsa_p"]))
        self.assertTrue(is_probable_prime(self.v["rsa_q"]))
        self.assertGreaterEqual(self.r["n"].bit_length(), 2048)
        self.assertEqual(self.v["rsa_e"] * self.r["d"] % self.r["phi"], 1)
        self.assertEqual(self.r["rsa_m"], self.r["m"])

    def test_elgamal(self):
        self.assertTrue(1 < self.v["elgamal_x"] < P - 1)
        self.assertEqual(gcd(self.v["elgamal_k"], P - 1), 1)
        self.assertEqual(self.r["elgamal_m"], self.r["m"])
        # the other decryption formula: m = c2 * c1^(p-1-x) mod p
        c1, c2, x = self.r["elgamal_c1"], self.r["elgamal_c2"], self.v["elgamal_x"]
        self.assertEqual(c2 * pow(c1, P - 1 - x, P) % P, self.r["m"])

    def test_diffie_hellman(self):
        self.assertTrue(1 < self.v["dh_a"] < P - 1 and 1 < self.v["dh_b"] < P - 1)
        self.assertEqual(self.r["dh_K_alice"], self.r["dh_K_bob"])
        self.assertEqual(len(self.r["aes_key"]), 64)  # 64 hex digits = 256 bits
        self.assertEqual(self.r["aes_key"], aes_key_from_secret(self.r["dh_K_bob"]))


if __name__ == "__main__":
    unittest.main()
