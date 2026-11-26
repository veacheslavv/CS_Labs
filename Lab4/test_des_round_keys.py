import unittest

from des_round_keys import (bits_to_hex, halves, hex_to_bits, k_plus_from_key,
                            parse_k_plus, parse_key_8, permute, round_keys)

# Example from J. O. Grabbe, "The DES Algorithm Illustrated": K = 133457799BBCDFF1
K = hex_to_bits("133457799BBCDFF1")
K_PLUS = "11110000110011001010101011110101010101100110011110001111"


def key_from_bits(bits):
    return "".join(chr(int(bits[i:i + 8], 2)) for i in range(0, 64, 8))


class TestRoundKeys(unittest.TestCase):
    def test_pc1(self):
        from des_round_keys import PC1
        self.assertEqual(permute(K, PC1), K_PLUS)

    def test_k_plus_from_ascii_key(self):
        # "ABCDEFGH" = 41 42 43 44 45 46 47 48
        k = k_plus_from_key("ABCDEFGH")
        from des_round_keys import PC1
        self.assertEqual(k, permute(hex_to_bits("4142434445464748"), PC1))
        self.assertEqual(len(k), 56)

    def test_halves(self):
        h = halves(K_PLUS)
        self.assertEqual(h[0], ("1111000011001100101010101111", "0101010101100110011110001111"))
        self.assertEqual(h[1], ("1110000110011001010101011111", "1010101011001100111100011110"))
        self.assertEqual(h[16], h[0])  # 28 shifts in total bring C and D back

    def test_round_keys(self):
        keys = round_keys(K_PLUS)
        self.assertEqual(len(keys), 16)
        self.assertEqual(keys[0], "000110110000001011101111111111000111000001110010")
        self.assertEqual(keys[1], "011110011010111011011001110110111100100111100101")
        self.assertEqual(keys[15], "110010110011110110001011000011100001011111110101")
        self.assertEqual(bits_to_hex(keys[0]), "1B02EFFC7072")

    def test_parse_k_plus(self):
        self.assertEqual(parse_k_plus("F0CCAAF556678F"), K_PLUS)
        self.assertEqual(parse_k_plus("1111000 0110011 0010101 0101111 0101010 1011001 1001111 0001111"), K_PLUS)
        for bad in ["", "F0CCAAF556678", "G0CCAAF556678F", "1" * 55, "2" * 56]:
            self.assertIsNone(parse_k_plus(bad))

    def test_parse_key_8(self):
        self.assertEqual(parse_key_8("Lab4_DES"), ("Lab4_DES", None))
        self.assertIsNone(parse_key_8("short")[0])
        self.assertIsNone(parse_key_8("cheieDÉS")[0])


if __name__ == "__main__":
    unittest.main()
