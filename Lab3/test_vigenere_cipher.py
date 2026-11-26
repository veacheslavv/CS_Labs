import unittest

from vigenere_cipher import (ALPHABET, extend_key, normalize_text,
                             vigenere_decrypt, vigenere_encrypt)

ENGLISH = [chr(ord("A") + i) for i in range(26)]


class TestVigenere(unittest.TestCase):
    def test_normalize(self):
        self.assertEqual(normalize_text("Per aspera ad astra")[0], "PERASPERAADASTRA")
        self.assertEqual(normalize_text("țară și ştiinţă")[0], "ȚARĂȘIȘTIINȚĂ")
        self.assertEqual(normalize_text("abc1"), (None, "1"))
        self.assertEqual(normalize_text("Salut!"), (None, "!"))

    def test_extend_key(self):
        self.assertEqual(extend_key("SUPER", 16), "SUPERSUPERSUPERS")

    def test_example_from_the_guide(self):
        # Example 3.1 of the laboratory guide, English alphabet (n = 26)
        c = vigenere_encrypt("PERASPERAADASTRA", "SUPER", ENGLISH)
        self.assertEqual(c, "HYGEJHYGERVUHXIS")
        self.assertEqual(vigenere_decrypt(c, "SUPER", ENGLISH), "PERASPERAADASTRA")

    def test_romanian_by_hand(self):
        # Ș(22) + Z(30) = 52 mod 31 = 21 -> S ;  A(0) - Z(30) = -30 mod 31 = 1 -> Ă
        self.assertEqual(vigenere_encrypt("Ș", "Z"), "S")
        self.assertEqual(vigenere_decrypt("A", "Z"), "Ă")

    def test_polyalphabetic(self):
        # the same plaintext letter gets different ciphertext letters
        c = vigenere_encrypt("AAAAAAA", "SECURITATE")
        self.assertEqual(c, "SECURIT")

    def test_round_trip(self):
        m = "".join(ALPHABET) * 3
        for key in ["SECURITATE", "CRIPTOGRAFIE", "ĂÂÎȘȚZZ"]:
            self.assertEqual(vigenere_decrypt(vigenere_encrypt(m, key), key), m)


if __name__ == "__main__":
    unittest.main()
