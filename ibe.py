# libs
# ## charm-crypto
# ## PBL
# ## blst
# ## pymcl

import os, hmac, hashlib
import pymcl



# ---- KDF: HKDF-SHA256 to derive a keystream from GT ----
def hkdf_sha256(ikm: bytes, salt: bytes, info: bytes, out_len: int) -> bytes:
    prk = hmac.new(salt, ikm, hashlib.sha256).digest()
    out, t = b"", b""
    counter = 1
    while len(out) < out_len:
        t = hmac.new(prk, t + info + bytes([counter]), hashlib.sha256).digest()
        out += t
        counter += 1
    return out[:out_len]



def xor_bytes(a: bytes, b: bytes) -> bytes:
    return bytes(x ^ y for x, y in zip(a, b))



# Try to serialize GT element; fall back to str(...).encode() if needed
def gt_to_bytes(gt) -> bytes:
    if hasattr(gt, "serialize"):
        return gt.serialize()
    return str(gt).encode("utf-8")



class BF_IBE:
    """
    Boneh–Franklin Identity-Based Encryption over BLS12-381 with pymcl.
    Groups:
      - G1 additive (library uses multiplicative-like syntax), generator = pymcl.g1
      - G2 additive, generator = pymcl.g2
      - GT multiplicative target group
    Pairing: pymcl.pairing(P_in_G1, Q_in_G2) -> GT
    """
    def __init__(self, kdf_salt: bytes = b"BF-IBE-H2-SALT", kdf_info: bytes = b"mask"):
        self.g1 = pymcl.g1  # generator of G1 (P)
        self.g2 = pymcl.g2  # generator of G2 (not directly used in this variant)
        self.kdf_salt = kdf_salt
        self.kdf_info = kdf_info


    # H1: map identity -> Q_ID in G2  (NOTE: G2, to match K_pub in G1)
    @staticmethod
    def H1(identity: bytes):
        return pymcl.G2.hash(identity)  # ∈ G2


    # H2: map GT -> {0,1}^n
    def H2(self, gt_element, n_bytes: int) -> bytes:
        seed = gt_to_bytes(gt_element)
        return hkdf_sha256(seed, salt=self.kdf_salt, info=self.kdf_info, out_len=n_bytes)


    # ---- Set up master secret and public parameters ----
    def setup(self):
        s = pymcl.Fr.random()       # master secret in Fr
        P = self.g1                 # P ∈ G1
        K_pub = P * s               # s·P ∈ G1
        params = {"P": P, "K_pub": K_pub}
        return params, s


    # ---- Extract user private key for an identity string ----
    def extract(self, msk, identity: str):
        Q_ID = self.H1(identity.encode("utf-8"))  # ∈ G2
        d_ID = Q_ID * msk                          # s·Q_ID ∈ G2
        return d_ID


    # ---- Encrypt: c = (U, V) with U in G1 and V bytes ----
    def encrypt(self, params, identity: str, msg: bytes):
        P = params["P"]             # ∈ G1
        K_pub = params["K_pub"]     # ∈ G1
        Q_ID = self.H1(identity.encode("utf-8"))   # ∈ G2
        r = pymcl.Fr.random()
        U = P * r                                # ∈ G1
        # g = e(K_pub, Q_ID)^r ∈ GT    (ORDER MATTERS: G1 first, G2 second)
        g = (pymcl.pairing(K_pub, Q_ID)) ** r
        mask = self.H2(g, n_bytes=len(msg))
        V = xor_bytes(msg, mask)
        return (U, V)


    # ---- Decrypt ----
    def decrypt(self, d_ID, ciphertext):
        U, V = ciphertext                         # U ∈ G1
        # g' = e(U, d_ID) = e(rP, sQ_ID) = e(P, Q_ID)^{rs}
        g_prime = pymcl.pairing(U, d_ID)          # G1 first, G2 second
        mask = self.H2(g_prime, n_bytes=len(V))
        m = xor_bytes(V, mask)
        return m




# --------- quick self-test -----------
if __name__ == "__main__":
    ibe = BF_IBE()
    params, msk = ibe.setup()
    ID = "alice@example.com"
    d_ID = ibe.extract(msk, ID)

    msg = b"Pairing-based IBE over BLS12-381 (pymcl)!"
    ct = ibe.encrypt(params, ID, msg)
    dec = ibe.decrypt(d_ID, ct)
    print("OK:", dec == msg)