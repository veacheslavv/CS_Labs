(* ::Package:: *)
(* Laboratory Work No. 5 - Public key cryptography
   Author: Veaceslav Morari, FAF-243
   Run in Wolfram Mathematica or in a notebook at https://www.wolframcloud.com
   (evaluate the cells one by one).
   The random values were generated once with the commands shown in the comments
   and fixed here, so that the results are the same as in the report. *)


(* ================= The message: text -> ASCII -> hex -> decimal ================= *)

msg = "{{MESSAGE}}";
ToCharacterCode[msg]                          (* ASCII codes *)
IntegerString[ToCharacterCode[msg], 16, 2]    (* every character as 2 hex digits *)
mHex = StringJoin[IntegerString[ToCharacterCode[msg], 16, 2]]
m = FromDigits[mHex, 16]                      (* decimal representation of the message *)


(* ================================ Task 2.1: RSA ================================ *)

(* Step 1. Two different random primes of 1024 bits each:
   p = RandomPrime[{3*2^1022, 2^1024 - 1}];  q = RandomPrime[{3*2^1022, 2^1024 - 1}]
   (p, q >= 1.5*2^1023 guarantees that n = p q has exactly 2048 bits) *)
p = {{rsa_p}};
q = {{rsa_q}};
{PrimeQ[p], PrimeQ[q], p != q, BitLength[p], BitLength[q]}

(* Step 2. The modulus *)
n = p q
BitLength[n]                                  (* 2048 *)

(* Step 3. Euler's function *)
phi = (p - 1) (q - 1)

(* Step 4. Public exponent e, 1 < e < phi, GCD[e, phi] = 1 *)
e = {{rsa_e}};
GCD[e, phi]                                   (* 1 *)

(* Step 5. Private exponent d = e^-1 mod phi *)
d = PowerMod[e, -1, phi]
Mod[e d, phi]                                 (* 1 *)

(* Public key (e, n), private key (d, n) *)

(* Step 6. Encryption c = m^e mod n (m < n) *)
m < n
c = PowerMod[m, e, n]

(* Step 7. Decryption m = c^d mod n *)
mRSA = PowerMod[c, d, n]
mRSA == m
FromCharacterCode[IntegerDigits[mRSA, 256]]   (* back to text *)


(* ============================ Task 2.2: ElGamal ============================ *)

p = {{P}};
g = {{G}};
{PrimeQ[p], BitLength[p], PrimeQ[(p - 1)/2]}  (* p is a 2048-bit safe prime *)

(* Step 1. Private key x, random with 1 < x < p - 1:
   x = RandomInteger[{2, p - 2}] *)
x = {{elgamal_x}};

(* Step 2. Public key y = g^x mod p; the public key is (p, g, y) *)
y = PowerMod[g, x, p]

(* Step 3. Random session key k, 1 < k < p - 1, GCD[k, p - 1] = 1:
   k = RandomInteger[{2, p - 2}] (repeated until GCD[k, p - 1] == 1) *)
k = {{elgamal_k}};
GCD[k, p - 1]                                 (* 1 *)

(* Step 4. Encryption: the cryptogram is the pair (c1, c2) *)
m < p
c1 = PowerMod[g, k, p]
c2 = Mod[PowerMod[y, k, p] m, p]

(* Step 5. Decryption: m = c2 * (c1^x)^-1 mod p *)
s = PowerMod[c1, x, p];
mElGamal = Mod[c2 PowerMod[s, -1, p], p]
mElGamal == m
FromCharacterCode[IntegerDigits[mElGamal, 256]]


(* ===================== Task 3: Diffie-Hellman key exchange ===================== *)

(* p and g are the same as in Task 2.2 *)

(* Step 1. Secret numbers, random with 1 < a, b < p - 1:
   a = RandomInteger[{2, p - 2}];  b = RandomInteger[{2, p - 2}] *)
a = {{dh_a}};
b = {{dh_b}};

(* Step 2. Public values, sent over the open channel *)
yA = PowerMod[g, a, p]                        (* Alice -> Bob *)
yB = PowerMod[g, b, p]                        (* Bob -> Alice *)

(* Step 3. Each party computes the shared secret *)
kAlice = PowerMod[yB, a, p]
kBob = PowerMod[yA, b, p]
kAlice == kBob                                (* True *)

(* Step 4. 256-bit AES key = SHA-256 of the shared secret (256 bytes, big-endian) *)
aesKey = Hash[ByteArray[IntegerDigits[kAlice, 256, 256]], "SHA256", "HexString"]
StringLength[aesKey] * 4                      (* 256 bits *)
