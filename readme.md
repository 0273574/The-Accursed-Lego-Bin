# 🧩 The Accursed Lego Bin — Crypto Challenge Writeup

**CTF:** UMassCTF 2026  
**Category:** Crypto  
**Author:** kacper  
**Team:** [zsti_freaks](https://github.com/0273574/zsti-freaks-writeups)

---

## 🔍 Challenge Overview

A cryptography challenge involving RSA encryption with a small public exponent (`e = 7`), a seeded PRNG shuffle of flag bits, and a multi-round scramble. The goal was to reverse the entire process: recover the RSA seed, then undo the shuffles to retrieve the original flag.

---

## 📁 Provided Files

- `encoder.py` — the encryption script used to generate the output
- `output.txt` — contains the encrypted seed and the shuffled flag bits in hex

### `output.txt`
```
seed = 27853968878118202600616...90439
flag = a9fa3c5e51d4cea498554399...5179
```

---

## 🔬 Understanding the Encoder

Reading through `encoder.py`, the encryption process was:

1. A plaintext string `"I_LOVE_RNG"` was RSA-encrypted with `e = 7` and a freshly generated 2048-bit modulus `n`, producing `seed = pow(plain, 7, n)`.
2. The flag was converted to a list of bits (LSB-first per character).
3. The bit list was shuffled **10 times** using `random.shuffle()`, each time seeded with `seed * (i + 1)` for `i` in `0..9`.
4. The shuffled bits were written to `output.txt` as hex, along with `enc_seed = pow(seed, 7, n)` — i.e., the seed encrypted **again**.

The key observations:

- `enc_seed = pow(seed, 7, n)`, and `seed = pow(plain, 7, n)`, so `enc_seed = pow(plain, 49, n)`.
- However, the actual vulnerability is simpler: `seed` itself is a **small number** relative to `n` (it is `pow("I_LOVE_RNG", 7, n)`), meaning `enc_seed = seed^7` **without modular reduction** — a classic **small exponent RSA attack** (no padding, small message, small `e`). Taking the exact 7th integer root of `enc_seed` recovers `seed` directly.

---

## 🛠️ Solution

### Step 1 — Recover the Seed via Integer Root

Since `e = 7` is small and no padding was used, `enc_seed = seed^7` in plain integers. We compute the exact 7th root:

```python
import gmpy2

seed, exact = gmpy2.iroot(enc_seed, 7)
assert exact, "Root not exact!"
seed = int(seed)
```

### Step 2 — Reverse the Shuffles

Python's `random.shuffle()` is deterministic given a seed. To undo 10 rounds of shuffling applied in order `i = 0..9`, we replay each shuffle to get the index permutation, then apply the **inverse permutation** in **reverse order** (`i = 9..0`):

```python
for i in reversed(range(10)):
    random.seed(seed * (i + 1))
    
    indices = list(range(len(flag_bits)))
    random.shuffle(indices)

    new_bits = [0] * len(flag_bits)
    for j, k in enumerate(indices):
        new_bits[k] = flag_bits[j]
    
    flag_bits = new_bits
```

### Step 3 — Reconstruct the Flag

Once all shuffles are reversed, the bits are grouped back into bytes and decoded as ASCII:

```python
result_bytes = []
for i in range(0, len(flag_bits), 8):
    byte = int(''.join(flag_bits[i:i+8]), 2)
    result_bytes.append(byte)

flag = bytes(result_bytes).decode()
print("Recovered flag:", flag)
```

---

## 📄 Full `solve.py`

```python
import random
import gmpy2

enc_seed = 27853968878118202600616227164274184566757028924504378904793832254042520819991144639702067205911203237440164930417495337197532501173607130020895075421529488925453640401673956438276491981209692168887241600331323119747563338336714474549971016558306628074198388772585672217715120627041791075104601103026751194857235765309608359123653353317678322176850235969280946203083455072140605141795053378439195293814791874092411691470992665912679118059266672118104677436338717139016415491690881114160151442145485980845723522027034166250144387200630948484934412980402141190370298072772878692178174395473352346736568834853932546775351591579301264010616662074516876263415244325179769805404580595987957830206775099221681479552297343673953519347816803686755315058241114932909715588571465125584675910868587612361307253375806962785674201551995414052898626175776112925401104907258409223265509906782478388392655489350014728299523474441953620142576405825798349964376116586305354010422094308152856531053593521850744465605649669069637606613192817098670399196448110611736116364403445860585755736974514672765253945103150765043635481842335038685418842068710568699703147745504514090439

flag_hex = "a9fa3c5e51d4cea498554399848ad14aa0764e15a6a2110b6613f5dc87fa70f17fafbba7eb5a2a5179"

# Step 1: recover seed via 7th integer root
seed, exact = gmpy2.iroot(enc_seed, 7)
assert exact, "Root not exact!"
seed = int(seed)

# Step 2: load shuffled flag bits
flag_bytes = bytes.fromhex(flag_hex)
flag_bits = []
for b in flag_bytes:
    bits = bin(b)[2:].zfill(8)
    flag_bits.extend(list(bits))

# Step 3: reverse all 10 shuffle rounds
for i in reversed(range(10)):
    random.seed(seed * (i + 1))
    indices = list(range(len(flag_bits)))
    random.shuffle(indices)

    new_bits = [0] * len(flag_bits)
    for j, k in enumerate(indices):
        new_bits[k] = flag_bits[j]
    flag_bits = new_bits

# Step 4: reconstruct flag
result_bytes = []
for i in range(0, len(flag_bits), 8):
    byte = int(''.join(flag_bits[i:i+8]), 2)
    result_bytes.append(byte)

flag = bytes(result_bytes).decode()
print("Recovered flag:", flag)
```

---

## 🛠️ Techniques Used

| Technique | Description |
|-----------|-------------|
| **Small exponent RSA attack** | With `e = 7` and no padding, `enc_seed = seed^7` in plain integers — recoverable via exact integer root |
| **PRNG state reconstruction** | Python's `random` is deterministic; replaying the seeded shuffles yields the exact permutations used |
| **Inverse permutation** | Reversing a shuffle requires computing and applying the inverse of the permutation index-by-index |

---

## 📝 Key Takeaways

- RSA with a small public exponent (`e = 7`) and **no padding** is critically weak — if the plaintext is small enough that `m^e < n`, encryption is equivalent to plain integer exponentiation and trivially reversible.
- Python's `random` module is **not cryptographically secure**. Using it for anything security-sensitive — especially with a recoverable seed — is a serious vulnerability.
- Shuffling is a reversible operation when the PRNG state is known. Always use a cryptographically secure RNG for obfuscation schemes.

---

*Writeup by **kacper** | Team **zsti_freaks***
