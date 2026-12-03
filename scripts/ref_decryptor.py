#!/usr/bin/env python3
"""
Rocin'Time v1.0 Independent Reference Decryptor (Idea 6 & Idea 11)
==================================================================
Implemented strictly from `docs/rocintime/SPEC_V1.md` and verified against
`docs/rocintime/KAT_VECTORS.json`, with ZERO Rust FFI and ZERO exotic packages
(uses ONLY Python 3 standard library + standard `cryptography`).

Proves that any 2036 engineer or AI can independently reconstruct a working
Rocin'Time v1.0 decryptor directly from the embedded `SPEC_V1.md` + `KAT_VECTORS.json`.

Usage:
  python3 scripts/ref_decryptor.py kat --kat docs/rocintime/KAT_VECTORS.json
  python3 scripts/ref_decryptor.py unlock --in capsule.zip --sig-hex <96-hex> \
      --out-dir ./recovered [--passphrase <pw> | --recovery-file <sheet.txt>] [--pk-hex <192-hex>]
"""

from __future__ import annotations

import argparse
import hashlib
import hmac
import json
import os
import struct
import sys
import zipfile
from typing import Optional, Tuple

from cryptography.hazmat.primitives.ciphers.aead import AESGCM, ChaCha20Poly1305
from cryptography.hazmat.primitives.kdf.argon2 import Argon2id

# ============================================================================
# Hardcoded drand quicknet constants (SPEC_V1.md Section 2)
# ============================================================================
DRAND_PUBLIC_KEY_G2_HEX = (
    "83cf0f2896adee7eb8b5f01fcad3912212c437e0073e911fb90022d3e760183c"
    "8c4b450b6a0a6c3ac6a5776a2d1064510d1fec758c921cc22b0e17e63aaf4bcb"
    "5ed66304de9cf809bd274ca73bab4af5a6e9c76a4bc09e76eae8991ef5ece45a"
)
QUICKNET_G1_DST = b"BLS_SIG_BLS12381G1_XMD:SHA-256_SSWU_RO_NUL_"
SUPERBLOCK_MAGIC = b"RTIME1_SUPERBLK!"
ARCHIVE_MAGIC = b"RT1ARCV\x00"

# ============================================================================
# Pure-Python BLS12-381 Field Tower, Curve Arithmetic, Optimal Ate Pairing,
# and RFC 9380 HashToG1 (SSWU + 11-isogeny + cofactor clearing)
# ============================================================================
P = 0x1A0111EA397FE69A4B1BA7B6434BACD764774B84F38512BF6730D2A0F6B0F6241EABFFFEB153FFFFB9FEFFFFFFFFAAAB
R = 0x73EDA753299D7D483339D80809A1D80553BDA402FFFE5BFEFFFFFFFF00000001
BLS_X = 0xD201000000010000  # negative parameter u = -BLS_X
# RFC 9380 Section 8.8.1 effective G1 cofactor h_eff = 1 - u = 1 + BLS_X
G1_COFACTOR = 0xD201000000010001
G2_COFACTOR = (
    0x5D543A95414E7F1091D50792876A202CD91DE4547085ABAA68A205B2E5A7DDFA628F1CB4D9E82EF21537E293A6691AE1616EC6E786F0C70CF1C38E31C7238E5
)


class Fp:
    __slots__ = ("v",)

    def __init__(self, v: int):
        self.v = v % P

    def __add__(self, o: Fp) -> Fp:
        return Fp(self.v + o.v)

    def __sub__(self, o: Fp) -> Fp:
        return Fp(self.v - o.v)

    def __neg__(self) -> Fp:
        return Fp(-self.v)

    def __mul__(self, o: Fp) -> Fp:
        return Fp(self.v * o.v)

    def __pow__(self, e: int) -> Fp:
        return Fp(pow(self.v, e, P))

    def inv(self) -> Fp:
        if self.v == 0:
            raise ZeroDivisionError("Fp inverse of 0")
        return Fp(pow(self.v, P - 2, P))

    def sq(self) -> Fp:
        return Fp(self.v * self.v)

    def sqrt(self) -> Optional[Fp]:
        r = pow(self.v, (P + 1) // 4, P)
        if (r * r) % P != self.v:
            return None
        return Fp(r)

    def is_zero(self) -> bool:
        return self.v == 0

    def to_be_bytes(self) -> bytes:
        return self.v.to_bytes(48, "big")

    def __eq__(self, o: object) -> bool:
        return isinstance(o, Fp) and self.v == o.v


FP_ZERO = Fp(0)
FP_ONE = Fp(1)


class Fp2:
    """Fp[u] / (u^2 + 1)"""

    __slots__ = ("c0", "c1")

    def __init__(self, c0: Fp, c1: Fp):
        self.c0 = c0
        self.c1 = c1

    def __add__(self, o: Fp2) -> Fp2:
        return Fp2(self.c0 + o.c0, self.c1 + o.c1)

    def __sub__(self, o: Fp2) -> Fp2:
        return Fp2(self.c0 - o.c0, self.c1 - o.c1)

    def __neg__(self) -> Fp2:
        return Fp2(-self.c0, -self.c1)

    def __mul__(self, o: Fp2) -> Fp2:
        a, b = self.c0, self.c1
        c, d = o.c0, o.c1
        return Fp2(a * c - b * d, a * d + b * c)

    def sq(self) -> Fp2:
        a, b = self.c0, self.c1
        return Fp2((a + b) * (a - b), (a * b) + (a * b))

    def mul_by_nonresidue(self) -> Fp2:
        # multiply by (1 + u)
        return Fp2(self.c0 - self.c1, self.c0 + self.c1)

    def inv(self) -> Fp2:
        t = (self.c0.sq() + self.c1.sq()).inv()
        return Fp2(self.c0 * t, -(self.c1 * t))

    def sqrt(self) -> Optional[Fp2]:
        if self.is_zero():
            return FP2_ZERO
        if self.c1.is_zero():
            s = self.c0.sqrt()
            if s is not None:
                return Fp2(s, FP_ZERO)
            s = (-self.c0).sqrt()
            return Fp2(FP_ZERO, s) if s is not None else None
        norm = self.c0.sq() + self.c1.sq()
        s_norm = norm.sqrt()
        if s_norm is None:
            return None
        inv2 = Fp(2).inv()
        delta = (self.c0 + s_norm) * inv2
        x0 = delta.sqrt()
        if x0 is None:
            delta = (self.c0 - s_norm) * inv2
            x0 = delta.sqrt()
            if x0 is None:
                return None
        x1 = self.c1 * (x0 + x0).inv()
        return Fp2(x0, x1)

    def is_zero(self) -> bool:
        return self.c0.is_zero() and self.c1.is_zero()

    def __eq__(self, o: object) -> bool:
        return isinstance(o, Fp2) and self.c0 == o.c0 and self.c1 == o.c1


FP2_ZERO = Fp2(FP_ZERO, FP_ZERO)
FP2_ONE = Fp2(FP_ONE, FP_ZERO)


class Fp6:
    """Fp2[v] / (v^3 - (1 + u))"""

    __slots__ = ("c0", "c1", "c2")

    def __init__(self, c0: Fp2, c1: Fp2, c2: Fp2):
        self.c0 = c0
        self.c1 = c1
        self.c2 = c2

    def __add__(self, o: Fp6) -> Fp6:
        return Fp6(self.c0 + o.c0, self.c1 + o.c1, self.c2 + o.c2)

    def __sub__(self, o: Fp6) -> Fp6:
        return Fp6(self.c0 - o.c0, self.c1 - o.c1, self.c2 - o.c2)

    def __neg__(self) -> Fp6:
        return Fp6(-self.c0, -self.c1, -self.c2)

    def mul_by_nonresidue(self) -> Fp6:
        return Fp6(self.c2.mul_by_nonresidue(), self.c0, self.c1)

    def __mul__(self, o: Fp6) -> Fp6:
        a0, a1, a2 = self.c0, self.c1, self.c2
        b0, b1, b2 = o.c0, o.c1, o.c2
        t0 = a0 * b0
        t1 = a1 * b1
        t2 = a2 * b2
        c0 = ((a1 + a2) * (b1 + b2) - t1 - t2).mul_by_nonresidue() + t0
        c1 = (a0 + a1) * (b0 + b1) - t0 - t1 + t2.mul_by_nonresidue()
        c2 = (a0 + a2) * (b0 + b2) - t0 - t2 + t1
        return Fp6(c0, c1, c2)

    def sq(self) -> Fp6:
        return self * self

    def inv(self) -> Fp6:
        c0 = self.c0.sq() - (self.c1 * self.c2).mul_by_nonresidue()
        c1 = self.c2.sq().mul_by_nonresidue() - self.c0 * self.c1
        c2 = self.c1.sq() - self.c0 * self.c2
        t = ((self.c1 * c2 + self.c2 * c1).mul_by_nonresidue() + self.c0 * c0).inv()
        return Fp6(c0 * t, c1 * t, c2 * t)

    def __eq__(self, o: object) -> bool:
        return isinstance(o, Fp6) and self.c0 == o.c0 and self.c1 == o.c1 and self.c2 == o.c2


FP6_ZERO = Fp6(FP2_ZERO, FP2_ZERO, FP2_ZERO)
FP6_ONE = Fp6(FP2_ONE, FP2_ZERO, FP2_ZERO)


class Fp12:
    """Fp6[w] / (w^2 - v)"""

    __slots__ = ("c0", "c1")

    def __init__(self, c0: Fp6, c1: Fp6):
        self.c0 = c0
        self.c1 = c1

    def __mul__(self, o: Fp12) -> Fp12:
        aa = self.c0 * o.c0
        bb = self.c1 * o.c1
        c1 = (self.c0 + self.c1) * (o.c0 + o.c1) - aa - bb
        c0 = aa + bb.mul_by_nonresidue()
        return Fp12(c0, c1)

    def sq(self) -> Fp12:
        ab = self.c0 * self.c1
        c0 = (self.c0 + self.c1) * (self.c0 + self.c1.mul_by_nonresidue()) - ab - ab.mul_by_nonresidue()
        c1 = ab + ab
        return Fp12(c0, c1)

    def conjugate(self) -> Fp12:
        return Fp12(self.c0, -self.c1)

    def inv(self) -> Fp12:
        t = (self.c0.sq() - self.c1.sq().mul_by_nonresidue()).inv()
        return Fp12(self.c0 * t, -(self.c1 * t))

    def __pow__(self, e: int) -> Fp12:
        res = FP12_ONE
        base = self
        while e > 0:
            if e & 1:
                res = res * base
            base = base.sq()
            e >>= 1
        return res

    def to_canonical_576_bytes(self) -> bytes:
        """Exact canonical 576 B Gt layout matching SPEC_V1.md Section 3.1."""
        return b"".join(
            [
                self.c0.c0.c0.to_be_bytes(),
                self.c0.c0.c1.to_be_bytes(),
                self.c0.c1.c0.to_be_bytes(),
                self.c0.c1.c1.to_be_bytes(),
                self.c0.c2.c0.to_be_bytes(),
                self.c0.c2.c1.to_be_bytes(),
                self.c1.c0.c0.to_be_bytes(),
                self.c1.c0.c1.to_be_bytes(),
                self.c1.c1.c0.to_be_bytes(),
                self.c1.c1.c1.to_be_bytes(),
                self.c1.c2.c0.to_be_bytes(),
                self.c1.c2.c1.to_be_bytes(),
            ]
        )

    def __eq__(self, o: object) -> bool:
        return isinstance(o, Fp12) and self.c0 == o.c0 and self.c1 == o.c1


FP12_ONE = Fp12(FP6_ONE, FP6_ZERO)


# --- G1 & G2 Affine/Projective Arithmetic ---
G1_INF = None
G2_INF = None

G1_GEN = (
    Fp(0x17F1D3A73197D7942695638C4FA9AC0FC3688C4F9774B905A14E3A3F171BAC586C55E83FF97A1AEFFB3AF00ADB22C6BB),
    Fp(0x08B3F481E3AAA0F1A09E30ED741D8AE4FCF5E095D5D00AF600DB18CB2C04B3EDD03CC744A2888AE40CAA232946C5E7E1),
)
G2_GEN = (
    Fp2(
        Fp(0x024AA2B2F08F0A91260805272DC51051C6E47AD4FA403B02B4510B647AE3D1770BAC0326A805BBEFD48056C8C121BDB8),
        Fp(0x13E02B6052719F607DACD3A088274F65596BD0D09920B61AB5DA61BBDC7F5049334CF11213945D57E5AC7D055D042B7E),
    ),
    Fp2(
        Fp(0x0CE5D527727D6E118CC9CDC6DA2E351AADFD9BAA8CBDD3A76D429A695160D12C923AC9CC3BACA289E193548608B82801),
        Fp(0x0606C4A02EA734CC32ACD2B02BC28B99CB3E287E85A763AF267492AB572E99AB3F370D275CEC1DA1AAA9075FF05F79BE),
    ),
)


def ec_add(p1, p2, zero_f):
    if p1 is None:
        return p2
    if p2 is None:
        return p1
    x1, y1 = p1
    x2, y2 = p2
    if x1 == x2:
        if y1 != y2 or y1 == zero_f:
            return None
        lam = (x1.sq() + x1.sq() + x1.sq()) * (y1 + y1).inv()
    else:
        lam = (y2 - y1) * (x2 - x1).inv()
    x3 = lam.sq() - x1 - x2
    y3 = lam * (x1 - x3) - y1
    return (x3, y3)


def ec_mul(pt, k: int, zero_f):
    res = None
    addend = pt
    while k > 0:
        if k & 1:
            res = ec_add(res, addend, zero_f)
        addend = ec_add(addend, addend, zero_f)
        k >>= 1
    return res


def decode_g1(data: bytes) -> Tuple[Fp, Fp]:
    if len(data) != 48:
        raise ValueError("G1 compressed point must be 48 bytes")
    flags = data[0] >> 5
    if (flags & 4) == 0:
        raise ValueError("G1 point must be compressed")
    if (flags & 2) != 0:
        raise ValueError("G1 identity point forbidden")
    sort_flag = (flags & 1) != 0
    b = bytearray(data)
    b[0] &= 0x1F
    xv = int.from_bytes(b, "big")
    if xv >= P:
        raise ValueError("G1 x >= p")
    x = Fp(xv)
    y = (x * x * x + Fp(4)).sqrt()
    if y is None:
        raise ValueError("G1 point not on curve")
    if (y.v * 2 > P) != sort_flag:
        y = -y
    pt = (x, y)
    if ec_mul(pt, R, FP_ZERO) is not None:
        raise ValueError("G1 point not in prime-order subgroup")
    return pt


def decode_g2(data: bytes) -> Tuple[Fp2, Fp2]:
    if len(data) != 96:
        raise ValueError("G2 compressed point must be 96 bytes")
    flags = data[0] >> 5
    if (flags & 4) == 0:
        raise ValueError("G2 point must be compressed")
    if (flags & 2) != 0:
        raise ValueError("G2 identity point forbidden")
    sort_flag = (flags & 1) != 0
    b0 = bytearray(data[:48])
    b0[0] &= 0x1F
    xc1 = int.from_bytes(b0, "big")
    xc0 = int.from_bytes(data[48:96], "big")
    if xc0 >= P or xc1 >= P:
        raise ValueError("G2 x coord >= p")
    x = Fp2(Fp(xc0), Fp(xc1))
    b_g2 = Fp2(Fp(4), Fp(4))
    y = (x * x * x + b_g2).sqrt()
    if y is None:
        raise ValueError("G2 point not on curve")
    y_larger = (y.c1.v * 2 > P) if not y.c1.is_zero() else (y.c0.v * 2 > P)
    if y_larger != sort_flag:
        y = -y
    pt = (x, y)
    if ec_mul(pt, R, FP2_ZERO) is not None:
        raise ValueError("G2 point not in prime-order subgroup")
    return pt


def encode_g2(pt: Tuple[Fp2, Fp2]) -> bytes:
    x, y = pt
    y_larger = (y.c1.v * 2 > P) if not y.c1.is_zero() else (y.c0.v * 2 > P)
    c1_bytes = bytearray(x.c1.to_be_bytes())
    c1_bytes[0] |= 0x80 | (0x20 if y_larger else 0x00)
    return bytes(c1_bytes) + x.c0.to_be_bytes()


def encode_g1(pt: Tuple[Fp, Fp]) -> bytes:
    x, y = pt
    y_larger = y.v * 2 > P
    b = bytearray(x.to_be_bytes())
    b[0] |= 0x80 | (0x20 if y_larger else 0x00)
    return bytes(b)


def line_func(t, q, p_g1) -> Fp12:
    """Evaluates sparse M-type twist line function in Fp12 matching bls12_381_plus."""
    tx, ty = t
    qx, qy = q
    px, py = p_g1
    if tx == qx and ty == qy:
        lam = (tx.sq() + tx.sq() + tx.sq()) * (ty + ty).inv()
    else:
        lam = (qy - ty) * (qx - tx).inv()
    # Evaluate line y - ty - lam*(x - tx) at untwisted P = (px, py) on E'(Fp12):
    # Twist map: (x, y) -> (x * w^-2, y * w^-3), multiplying by w^3 yields:
    # c0 = py (at w^0 * v^0) -> wait: in bls12_381_plus D-type/M-type:
    # M-type twist (v = 1+u, w^2 = v): psi(x', y') = (x'/w^2, y'/w^3) ->
    # y_P - (lam * x_P * w + (ty - lam*tx) * w^3) ... normalized by Fp6/Fp12:
    # In bls12_381_plus pairings.rs:
    #   c0 = (-py) at c0.c0, c1 = lam * px at c0.c1, c2 = (lam*tx - ty) at c1.c1
    #   Wait: let's match bls12_381_plus `ell` directly:
    #   c0 = Fp2(-py, 0) in fp12.c0.c0,
    #   c1 = lam * Fp2(px, 0) in fp12.c0.c1,
    #   c2 = (ty - lam * tx) in fp12.c1.c1? Let's use exact untwist formula!
    # Untwist M-type: E'(Fp2): y'^2 = x'^3 + 4(1+u), E(Fp12): y^2 = x^3 + 4,
    # isomorphism (x', y') -> (x' / w^2, y' / w^3) where w^6 = 1+u.
    # Line through T, Q on E': (y' - ty) - lam*(x' - tx) = 0.
    # Substituting x' = px * w^2, y' = py * w^3:
    #   py * w^3 - lam * px * w^2 + (lam * tx - ty) = 0
    # Wait: w^2 = v and w^3 = v * w! So:
    #   fp12.c0.c0 = lam * tx - ty
    #   fp12.c0.c1 = -(lam * Fp2(px, 0))
    #   fp12.c1.c1 = Fp2(py, 0)
    c00 = lam * tx - ty
    c01 = -(lam * Fp2(px, FP_ZERO))
    c11 = Fp2(py, FP_ZERO)
    return Fp12(Fp6(c00, c01, FP2_ZERO), Fp6(FP2_ZERO, c11, FP2_ZERO))


def pairing(p_g1: Tuple[Fp, Fp], q_g2: Tuple[Fp2, Fp2]) -> Fp12:
    """Optimal Ate pairing e(P, Q) in canonical bls12_381_plus Fp12 representation."""
    f = FP12_ONE
    t = q_g2
    bits = bin(BLS_X)[3:]  # skip '0b1'
    for bit in bits:
        f = f.sq() * line_func(t, t, p_g1)
        t = ec_add(t, t, FP2_ZERO)
        if bit == "1":
            f = f * line_func(t, q_g2, p_g1)
            t = ec_add(t, q_g2, FP2_ZERO)
    # BLS_X is negative -> conjugate
    f = f.conjugate()
    # Standard zkcrypto / blst / bls12_381_plus optimal Ate final exponentiation:
    # f^(3 * (p^12 - 1) // r) (Hayashida-Hayasaka-Teruya 2020; SPEC_V1.md §3.1)
    f1 = f.conjugate() * f.inv()
    hard_exp = (3 * (P**4 - P**2 + 1)) // R
    f2 = (f1 ** (P**2)) * f1
    return f2**hard_exp


# --- RFC 9380 HashToG1 (BLS12381G1_XMD:SHA-256_SSWU_RO_) ---
def expand_message_xmd_sha256(msg: bytes, dst: bytes, len_in_bytes: int) -> bytes:
    b_in_bytes = 32
    s_in_bytes = 64
    ell = (len_in_bytes + b_in_bytes - 1) // b_in_bytes
    dst_prime = dst + bytes([len(dst)])
    z_pad = bytes(s_in_bytes)
    l_i_b_str = struct.pack(">H", len_in_bytes)
    msg_prime = z_pad + msg + l_i_b_str + b"\x00" + dst_prime
    b0 = hashlib.sha256(msg_prime).digest()
    b1 = hashlib.sha256(b0 + b"\x01" + dst_prime).digest()
    out = bytearray(b1)
    prev = b1
    for i in range(2, ell + 1):
        xored = bytes(a ^ b for a, b in zip(b0, prev))
        bi = hashlib.sha256(xored + bytes([i]) + dst_prime).digest()
        out.extend(bi)
        prev = bi
    return bytes(out[:len_in_bytes])


# Simplified SWU + 11-isogeny constants from RFC 9380 Appendix E.2 (BLS12-381 G1)
ISO_A = Fp(0x144698A3B8E9433D693A02C96D4982B0EA985383EE66A8D8E8981AEFD881AC98936F8DA0E0F97F5CF428082D584C1D)
ISO_B = Fp(0x12E2908D11688030018B12E8753EEE3B2016C1F0F24F4070A0B9C14FCEF35EF55A23215A316CEAA5D1CC48E98E172BE0)
ISO_Z = Fp(11)

# Exact IETF RFC 9380 Appendix E.2 BLS12-381 G1 11-isogeny coefficients (ascending powers)
RFC9380_XNUM = [
    Fp(0x11a05f2b1e833340b809101dd99815856b303e88a2d7005ff2627b56cdb4e2c85610c2d5f2e62d6eaeac1662734649b7),
    Fp(0x17294ed3e943ab2f0588bab22147a81c7c17e75b2f6a8417f565e33c70d1e86b4838f2a6f318c356e834eef1b3cb83bb),
    Fp(0x0d54005db97678ec1d1048c5d10a9a1bce032473295983e56878e501ec68e25c958c3e3d2a09729fe0179f9dac9edcb0),
    Fp(0x1778e7166fcc6db74e0609d307e55412d7f5e4656a8dbf25f1b33289f1b330835336e25ce3107193c5b388641d9b6861),
    Fp(0x0e99726a3199f4436642b4b3e4118e5499db995a1257fb3f086eeb65982fac18985a286f301e77c451154ce9ac8895d9),
    Fp(0x1630c3250d7313ff01d1201bf7a74ab5db3cb17dd952799b9ed3ab9097e68f90a0870d2dcae73d19cd13c1c66f652983),
    Fp(0x0d6ed6553fe44d296a3726c38ae652bfb11586264f0f8ce19008e218f9c86b2a8da25128c1052ecaddd7f225a139ed84),
    Fp(0x17b81e7701abdbe2e8743884d1117e53356de5ab275b4db1a682c62ef0f2753339b7c8f8c8f475af9ccb5618e3f0c88e),
    Fp(0x080d3cf1f9a78fc47b90b33563be990dc43b756ce79f5574a2c596c928c5d1de4fa295f296b74e956d71986a8497e317),
    Fp(0x169b1f8e1bcfa7c42e0c37515d138f22dd2ecb803a0c5c99676314baf4bb1b7fa3190b2edc0327797f241067be390c9e),
    Fp(0x10321da079ce07e272d8ec09d2565b0dfa7dccdde6787f96d50af36003b14866f69b771f8c285decca67df3f1605fb7b),
    Fp(0x06e08c248e260e70bd1e962381edee3d31d79d7e22c837bc23c0bf1bc24c6b68c24b1b80b64d391fa9c8ba2e8ba2d229),
]
RFC9380_XDEN = [
    Fp(0x08ca8d548cff19ae18b2e62f4bd3fa6f01d5ef4ba35b48ba9c9588617fc8ac62b558d681be343df8993cf9fa40d21b1c),
    Fp(0x12561a5deb559c4348b4711298e536367041e8ca0cf0800c0126c2588c48bf5713daa8846cb026e9e5c8276ec82b3bff),
    Fp(0x0b2962fe57a3225e8137e629bff2991f6f89416f5a718cd1fca64e00b11aceacd6a3d0967c94fedcfcc239ba5cb83e19),
    Fp(0x03425581a58ae2fec83aafef7c40eb545b08243f16b1655154cca8abc28d6fd04976d5243eecf5c4130de8938dc62cd8),
    Fp(0x13a8e162022914a80a6f1d5f43e7a07dffdfc759a12062bb8d6b44e833b306da9bd29ba81f35781d539d395b3532a21e),
    Fp(0x0e7355f8e4e667b955390f7f0506c6e9395735e9ce9cad4d0a43bcef24b8982f7400d24bc4228f11c02df9a29f6304a5),
    Fp(0x0772caacf16936190f3e0c63e0596721570f5799af53a1894e2e073062aede9cea73b3538f0de06cec2574496ee84a3a),
    Fp(0x14a7ac2a9d64a8b230b3f5b074cf01996e7f63c21bca68a81996e1cdf9822c580fa5b9489d11e2d311f7d99bbdcc5a5e),
    Fp(0x0a10ecf6ada54f825e920b3dafc7a3cce07f8d1d7161366b74100da67f39883503826692abba43704776ec3a79a1d641),
    Fp(0x095fc13ab9e92ad4476d6e3eb3a56680f682b4ee96f7d03776df533978f31c1593174e4b4b7865002d6384d168ecdd0a),
    Fp(0x000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000001),
]
RFC9380_YNUM = [
    Fp(0x090d97c81ba24ee0259d1f094980dcfa11ad138e48a869522b52af6c956543d3cd0c7aee9b3ba3c2be9845719707bb33),
    Fp(0x134996a104ee5811d51036d776fb46831223e96c254f383d0f906343eb67ad34d6c56711962fa8bfe097e75a2e41c696),
    Fp(0x00cc786baa966e66f4a384c86a3b49942552e2d658a31ce2c344be4b91400da7d26d521628b00523b8dfe240c72de1f6),
    Fp(0x01f86376e8981c217898751ad8746757d42aa7b90eeb791c09e4a3ec03251cf9de405aba9ec61deca6355c77b0e5f4cb),
    Fp(0x08cc03fdefe0ff135caf4fe2a21529c4195536fbe3ce50b879833fd221351adc2ee7f8dc099040a841b6daecf2e8fedb),
    Fp(0x16603fca40634b6a2211e11db8f0a6a074a7d0d4afadb7bd76505c3d3ad5544e203f6326c95a807299b23ab13633a5f0),
    Fp(0x04ab0b9bcfac1bbcb2c977d027796b3ce75bb8ca2be184cb5231413c4d634f3747a87ac2460f415ec961f8855fe9d6f2),
    Fp(0x0987c8d5333ab86fde9926bd2ca6c674170a05bfe3bdd81ffd038da6c26c842642f64550fedfe935a15e4ca31870fb29),
    Fp(0x09fc4018bd96684be88c9e221e4da1bb8f3abd16679dc26c1e8b6e6a1f20cabe69d65201c78607a360370e577bdba587),
    Fp(0x0e1bba7a1186bdb5223abde7ada14a23c42a0ca7915af6fe06985e7ed1e4d43b9b3f7055dd4eba6f2bafaaebca731c30),
    Fp(0x19713e47937cd1be0dfd0b8f1d43fb93cd2fcbcb6caf493fd1183e416389e61031bf3a5cce3fbafce813711ad011c132),
    Fp(0x18b46a908f36f6deb918c143fed2edcc523559b8aaf0c2462e6bfe7f911f643249d9cdf41b44d606ce07c8a4d0074d8e),
    Fp(0x0b182cac101b9399d155096004f53f447aa7b12a3426b08ec02710e807b4633f06c851c1919211f20d4c04f00b971ef8),
    Fp(0x0245a394ad1eca9b72fc00ae7be315dc757b3b080d4c158013e6632d3c40659cc6cf90ad1c232a6442d9d3f5db980133),
    Fp(0x05c129645e44cf1102a159f748c4a3fc5e673d81d7e86568d9ab0f5d396a7ce46ba1049b6579afb7866b1e715475224b),
    Fp(0x15e6be4e990f03ce4ea50b3b42df2eb5cb181d8f84965a3957add4fa95af01b2b665027efec01c7704b456be69c8b604),
]
RFC9380_YDEN = [
    Fp(0x16112c4c3a9c98b252181140fad0eae9601a6de578980be6eec3232b5be72e7a07f3688ef60c206d01479253b03663c1),
    Fp(0x1962d75c2381201e1a0cbd6c43c348b885c84ff731c4d59ca4a10356f453e01f78a4260763529e3532f6102c2e49a03d),
    Fp(0x058df3306640da276faaae7d6e8eb15778c4855551ae7f310c35a5dd279cd2eca6757cd636f96f891e2538b53dbf67f2),
    Fp(0x16b7d288798e5395f20d23bf89edb4d1d115c5dbddbcd30e123da489e726af41727364f2c28297ada8d26d98445f5416),
    Fp(0x0be0e079545f43e4b00cc912f8228ddcc6d19c9f0f69bbb0542eda0fc9dec916a20b15dc0fd2ededda39142311a5001d),
    Fp(0x08d9e5297186db2d9fb266eaac783182b70152c65550d881c5ecd87b6f0f5a6449f38db9dfa9cce202c6477faaf9b7ac),
    Fp(0x166007c08a99db2fc3ba8734ace9824b5eecfdfa8d0cf8ef5dd365bc400a0051d5fa9c01a58b1fb93d1a1399126a775c),
    Fp(0x16a3ef08be3ea7ea03bcddfabba6ff6ee5a4375efa1f4fd7feb34fd206357132b920f5b00801dee460ee415a15812ed9),
    Fp(0x1866c8ed336c61231a1be54fd1d74cc4f9fb0ce4c6af5920abc5750c4bf39b4852cfe2f7bb9248836b233d9d55535d4a),
    Fp(0x167a55cda70a6e1cea820597d94a84903216f763e13d87bb5308592e7ea7d4fbc7385ea3d529b35e346ef48bb8913f55),
    Fp(0x04d2f259eea405bd48f010a01ad2911d9c6dd039bb61a6290e591b36e636a5c871a5c29f4f83060400f8b49cba8f6aa8),
    Fp(0x0accbb67481d033ff5852c1e48c50c477f94ff8aefce42d28c0f9a88cea7913516f968986f7ebbea9684b529e2561092),
    Fp(0x0ad6b9514c767fe3c3613144b45f1496543346d98adf02267d5ceef9a00d9b8693000763e3b90ac11e99b138573345cc),
    Fp(0x02660400eb2e4f3b628bdd0d53cd76f2bf565b94e72927c1cb748df27942480e420517bd8714cc80d1fadc1326ed06f7),
    Fp(0x0e0fa1d816ddc03e6b24255e0d7819c171c40f65e273b853324efcd6356caa205ca2f570f13497804415473a1d634b8f),
    Fp(0x000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000001),
]


def poly_eval(coeffs: list[Fp], x: Fp) -> Fp:
    acc = FP_ZERO
    for c in reversed(coeffs):
        acc = acc * x + c
    return acc


def map_to_curve_sswu(u: Fp) -> Tuple[Fp, Fp]:
    z_u2 = ISO_Z * u.sq()
    tv1 = (z_u2.sq() + z_u2)
    if tv1.is_zero():
        x1 = ISO_B * (ISO_Z * ISO_A).inv()
    else:
        x1 = (-ISO_B * ISO_A.inv()) * (FP_ONE + tv1.inv())
    gx1 = x1 * x1 * x1 + ISO_A * x1 + ISO_B
    x2 = z_u2 * x1
    gx2 = x2 * x2 * x2 + ISO_A * x2 + ISO_B
    y1 = gx1.sqrt()
    if y1 is not None:
        x, y = x1, y1
    else:
        y2 = gx2.sqrt()
        assert y2 is not None
        x, y = x2, y2
    if (u.v & 1) != (y.v & 1):
        y = -y
    # Apply 11-isogeny to E: y^2 = x^3 + 4
    xn = poly_eval(RFC9380_XNUM, x)
    xd = poly_eval(RFC9380_XDEN, x)
    yn = poly_eval(RFC9380_YNUM, x)
    yd = poly_eval(RFC9380_YDEN, x)
    return (xn * xd.inv(), y * yn * yd.inv())


def hash_to_g1(msg: bytes, dst: bytes = QUICKNET_G1_DST) -> Tuple[Fp, Fp]:
    uniform = expand_message_xmd_sha256(msg, dst, 128)
    u0 = Fp(int.from_bytes(uniform[0:64], "big"))
    u1 = Fp(int.from_bytes(uniform[64:128], "big"))
    p0 = map_to_curve_sswu(u0)
    p1 = map_to_curve_sswu(u1)
    q = ec_add(p0, p1, FP_ZERO)
    return ec_mul(q, G1_COFACTOR, FP_ZERO)


# ============================================================================
# HKDF-SHA-512, Dual-AEAD, Crockford Recovery Sheet, IBE Unseal
# ============================================================================
def hkdf_sha512(salt: bytes, ikm: bytes, info: bytes, length: int) -> bytes:
    if length < 0 or length > 255 * 64:
        raise ValueError(f"HKDF-SHA-512 output length out of bounds: {length}")
    prk = hmac.new(salt, ikm, hashlib.sha512).digest()
    okm = bytearray()
    t = b""
    counter = 1
    while len(okm) < length:
        t = hmac.new(prk, t + info + bytes([counter]), hashlib.sha512).digest()
        okm.extend(t)
        counter += 1
    return bytes(okm[:length])


def dual_open(key_mat_72: bytes, counter: int, aad: bytes, ct: bytes) -> bytes:
    if len(key_mat_72) != 72:
        raise ValueError("Dual-AEAD key material must be 72 bytes")
    if len(ct) < 32:
        raise ValueError("Dual-AEAD ciphertext shorter than 32-byte tags")
    k_aes = key_mat_72[0:32]
    k_chacha = key_mat_72[32:64]
    n_aes = key_mat_72[64:68] + struct.pack(">Q", counter)
    n_chacha = key_mat_72[68:72] + struct.pack(">Q", counter)
    inner_ct = ChaCha20Poly1305(k_chacha).decrypt(n_chacha, ct, aad)
    return AESGCM(k_aes).decrypt(n_aes, inner_ct, aad)


def ibe_unseal(pk_g2_bytes: bytes, round_num: int, sig_g1_bytes: bytes, u_bytes: bytes, v_bytes: bytes, w_bytes: bytes) -> bytes:
    if round_num < 1:
        raise ValueError("IBE round must be >= 1")
    if len(v_bytes) != 32 or len(w_bytes) != 32:
        raise ValueError("IBE ciphertext V and W must each be 32 bytes")
    pk_g2 = decode_g2(pk_g2_bytes)
    sig_g1 = decode_g1(sig_g1_bytes)
    u_pt = decode_g2(u_bytes)
    round_digest = hashlib.sha256(struct.pack(">Q", round_num)).digest()
    q_id = hash_to_g1(round_digest, QUICKNET_G1_DST)
    # 1. Verify BLS12-381 beacon signature: e(sig_g1, G2_gen) == e(Q_id, P_pub)
    if pairing(sig_g1, G2_GEN) != pairing(q_id, pk_g2):
        raise ValueError("BLS12-381 quicknet beacon signature verification failed")
    # 2. Compute G_id' = e(S_id, U)
    g_id = pairing(sig_g1, u_pt)
    h2 = hashlib.sha256(b"ROCINTIME/v1/ibe/H2" + g_id.to_canonical_576_bytes()).digest()
    sigma = bytes(a ^ b for a, b in zip(v_bytes, h2))
    h4 = hashlib.sha256(b"ROCINTIME/v1/ibe/H4" + sigma).digest()
    k_time = bytes(a ^ b for a, b in zip(w_bytes, h4))
    # 3. Fujisaki-Okamoto CCA check
    wide64 = hkdf_sha512(b"ROCINTIME/v1/ibe/H3", sigma + k_time, b"r-wide-64", 64)
    r_scalar = int.from_bytes(wide64, "little") % R
    if r_scalar == 0:
        raise ValueError("IBE derived zero scalar")
    u_check = encode_g2(ec_mul(G2_GEN, r_scalar, FP2_ZERO))
    if not hmac.compare_digest(u_check, u_bytes):
        raise ValueError("IBE Fujisaki-Okamoto consistency check failed")
    return k_time


def crc16_ccitt(data: bytes) -> int:
    crc = 0xFFFF
    for byte in data:
        crc ^= byte << 8
        for _ in range(8):
            crc = ((crc << 1) ^ 0x1021) & 0xFFFF if (crc & 0x8000) else (crc << 1) & 0xFFFF
    return crc


CROCKFORD_MAP = {
    **{str(i): i for i in range(10)},
    "O": 0, "I": 1, "L": 1,
    "A": 10, "B": 11, "C": 12, "D": 13, "E": 14, "F": 15, "G": 16, "H": 17,
    "J": 18, "K": 19, "M": 20, "N": 21, "P": 22, "Q": 23, "R": 24, "S": 25,
    "T": 26, "V": 27, "W": 28, "X": 29, "Y": 30, "Z": 31,
}


def parse_recovery_sheet(lines: list[str]) -> bytes:
    if len(lines) != 4:
        raise ValueError("Recovery sheet must have 4 lines")
    secret = bytearray()
    for idx, line in enumerate(lines):
        cleaned = [c.upper() for c in line if c not in "- \r\n\t"]
        if len(cleaned) != 16:
            raise ValueError(f"Line {idx + 1} must have 16 Crockford chars")
        bit_buf = 0
        bits = 0
        out = bytearray()
        for ch in cleaned:
            val = CROCKFORD_MAP.get(ch)
            if val is None:
                raise ValueError(f"Line {idx + 1} contains invalid Crockford character: {ch!r}")
            bit_buf = (bit_buf << 5) | val
            bits += 5
            if bits >= 8:
                bits -= 8
                out.append((bit_buf >> bits) & 0xFF)
        expected = crc16_ccitt(bytes([idx]) + bytes(out[:8]))
        actual = struct.unpack(">H", out[8:10])[0]
        if actual != expected:
            raise ValueError(f"Recovery sheet line {idx + 1} CRC-16 mismatch")
        secret.extend(out[:8])
    return bytes(secret)


# ============================================================================
# Superblock, Carving, Super-Stripe & Inner TLV Decoder (SPEC_V1.md §4-5)
# ============================================================================
TIER_PARAMS = {
    0: (4 * 1024, 4 * 1024 + 64, 4 * 1024, 1),
    1: (64 * 1024, 64 * 1024 + 64, 16 * 1024, 4),
    2: (256 * 1024, 256 * 1024 + 64, 64 * 1024, 4),
}
MAX_ARGON2_M_KIB = 1024 * 1024
MAX_ARGON2_T_COST = 32
MAX_ARGON2_P_LANES = 32
MAX_ARCHIVE_ENTRIES = 1024
MAX_NAME_LEN = 255
DRAND_CHAIN_HASH = bytes.fromhex(
    "52db9ba70e0cc0f6eaf7803dd07447a1f5477735fd3f661792ba94600c84e971"
)


def _validate_archive_filename(name: str) -> str:
    if not name or len(name.encode("utf-8")) > MAX_NAME_LEN:
        raise ValueError("Invalid archive item filename length")
    if (
        name in (".", "..")
        or name.endswith(".")
        or name.endswith(" ")
        or "/" in name
        or "\\" in name
        or ":" in name
        or any(ord(c) < 0x20 or ord(c) == 0x7F for c in name)
        or any(c in '*?"<>|' for c in name)
    ):
        raise ValueError(f"Unsafe archive filename: {name!r}")
    return name


def parse_superblock_body(body: bytes) -> dict:
    if len(body) < 128:
        raise ValueError("Superblock body too short")
    if not hmac.compare_digest(hashlib.sha512(body[:-64]).digest(), body[-64:]):
        raise ValueError("Superblock SHA-512 mismatch")
    b = body[:-64]
    p = 0

    def take(n: int) -> bytes:
        nonlocal p
        if n < 0 or p + n > len(b):
            raise ValueError("Truncated Superblock body")
        s = b[p : p + n]
        p += n
        return s

    fmt_ver = struct.unpack(">H", take(2))[0]
    if fmt_ver != 1:
        raise ValueError(f"Unsupported Superblock format version: {fmt_ver}")
    layer_depth = take(1)[0]
    outer_wrap_flags = struct.unpack(">I", take(4))[0]
    decoy_slot_flags = struct.unpack(">I", take(4))[0]
    if layer_depth != 0 or outer_wrap_flags != 0 or decoy_slot_flags != 0:
        raise ValueError("Unsupported non-zero v1.0 Superblock extension flags")
    mode = take(1)[0]
    if mode not in (1, 2):
        raise ValueError(f"Invalid Superblock protection mode: {mode}")
    is_test_raw = take(1)[0]
    if is_test_raw not in (0, 1):
        raise ValueError(f"Invalid Superblock domain flag: {is_test_raw}")
    is_test = is_test_raw != 0
    tier = take(1)[0]
    if tier not in TIER_PARAMS:
        raise ValueError(f"Invalid Superblock tier: {tier}")
    padded_plain_len = struct.unpack(">Q", take(8))[0]
    capsule_id = take(16)
    capsule_salt = take(32)
    created_round = struct.unpack(">Q", take(8))[0]
    unlock_round = struct.unpack(">Q", take(8))[0]
    unlock_utc = struct.unpack(">Q", take(8))[0]
    if unlock_round == 0:
        raise ValueError("Superblock unlock_round must be >= 1")

    slot_count = take(1)[0]
    if slot_count == 0 or slot_count > 8:
        raise ValueError(f"Invalid timelock_slots count: {slot_count}")
    slots = []
    for _ in range(slot_count):
        st = take(1)[0]
        ch = take(32)
        sr = struct.unpack(">Q", take(8))[0]
        u = take(96)
        v = take(32)
        w = take(32)
        if st != 1 or not hmac.compare_digest(ch, DRAND_CHAIN_HASH) or sr != unlock_round:
            raise ValueError("Superblock timelock slot inconsistent with drand quicknet header")
        slots.append({"slot_type": st, "chain_hash": ch, "unlock_round": sr, "u": u, "v": v, "w": w})

    has_user = take(1)[0]
    if has_user not in (0, 1):
        raise ValueError(f"Invalid user_slots presence flag: {has_user}")
    user_slots = None
    if has_user == 1:
        m_kib, t_cost, p_lanes = struct.unpack(">III", take(12))
        if not (
            64 <= m_kib <= MAX_ARGON2_M_KIB
            and 1 <= t_cost <= MAX_ARGON2_T_COST
            and 1 <= p_lanes <= MAX_ARGON2_P_LANES
        ):
            raise ValueError(f"Argon2id params out of bounds: m={m_kib} t={t_cost} p={p_lanes}")
        pw_salt = take(32)
        rc_salt = take(32)
        pw_wrap = take(64)
        rc_wrap = take(64)
        user_slots = {
            "m_kib": m_kib,
            "t_cost": t_cost,
            "p_lanes": p_lanes,
            "pw_salt": pw_salt,
            "rc_salt": rc_salt,
            "pw_wrap": pw_wrap,
            "rc_wrap": rc_wrap,
        }
    if (mode == 1 and user_slots is None) or (mode == 2 and user_slots is not None):
        raise ValueError("Superblock protection mode inconsistent with user_slots")

    root_count = struct.unpack(">I", take(4))[0]
    if root_count == 0 or root_count > 10_000:
        raise ValueError(f"Invalid super_stripe_roots count: {root_count}")
    ss_roots = [take(32) for _ in range(root_count)]
    merkle_root = take(32)
    if p != len(b):
        raise ValueError("Trailing bytes in Superblock body")

    cm = hashlib.sha256()
    cm.update(b"RT1/capsule-merkle/v1")
    cm.update(struct.pack(">Q", len(ss_roots)))
    for r in ss_roots:
        cm.update(r)
    if not hmac.compare_digest(cm.digest(), merkle_root):
        raise ValueError("Superblock capsule_merkle_root inconsistent with super_stripe_roots")

    # Recompute header_core_hash identically to SPEC_V1.md / Superblock::header_core_hash
    hc = hashlib.sha256()
    hc.update(b"RT1/header-core/v1")
    hc.update(struct.pack(">HBIIBBB", fmt_ver, layer_depth, outer_wrap_flags, decoy_slot_flags, mode, int(is_test), tier))
    hc.update(struct.pack(">Q", padded_plain_len))
    hc.update(capsule_id + capsule_salt)
    hc.update(struct.pack(">QQQ", created_round, unlock_round, unlock_utc))
    hc.update(struct.pack(">H", len(slots)))
    for sl in slots:
        hc.update(bytes([sl["slot_type"]]) + sl["chain_hash"] + struct.pack(">Q", sl["unlock_round"]) + sl["u"] + sl["v"] + sl["w"])
    if user_slots:
        hc.update(b"\x01" + struct.pack(">III", user_slots["m_kib"], user_slots["t_cost"], user_slots["p_lanes"]))
        hc.update(user_slots["pw_salt"] + user_slots["rc_salt"] + user_slots["pw_wrap"] + user_slots["rc_wrap"])
    else:
        hc.update(b"\x00")

    return {
        "format_version": fmt_ver,
        "layer_depth": layer_depth,
        "mode": mode,
        "is_test": is_test,
        "tier": tier,
        "padded_plain_len": padded_plain_len,
        "capsule_id": capsule_id,
        "capsule_salt": capsule_salt,
        "unlock_round": unlock_round,
        "slots": slots,
        "user_slots": user_slots,
        "ss_roots": ss_roots,
        "merkle_root": merkle_root,
        "header_core_hash": hc.digest(),
    }


MAX_CAPSULE_READ_BYTES = 512 * 1024 * 1024  # 512 MiB reference safety cap


def _read_zip_member_bounded(zf: zipfile.ZipFile, member_name: str, max_bytes: int) -> bytes:
    info = zf.getinfo(member_name)
    mode = (info.external_attr >> 16) & 0o170000
    if mode == 0o120000:
        raise ValueError(f"Refusing symlink ZIP entry: {member_name}")
    chunks: list[bytes] = []
    total = 0
    with zf.open(info, "r") as stream:
        while True:
            chunk = stream.read(65536)
            if not chunk:
                break
            total += len(chunk)
            if total > max_bytes:
                raise ValueError(
                    f"ZIP entry {member_name!r} exceeds reference safety limit ({max_bytes} bytes)"
                )
            chunks.append(chunk)
    return b"".join(chunks)


def extract_rtime_and_superblock(zip_path: str) -> Tuple[bytes, dict]:
    import zlib

    rtime = None
    try:
        with zipfile.ZipFile(zip_path, "r") as zf:
            rtime = _read_zip_member_bounded(zf, "capsule.rtime", MAX_CAPSULE_READ_BYTES)
    except (zipfile.BadZipFile, KeyError, RuntimeError):
        rtime = None

    if rtime is not None:
        blob = rtime
    else:
        with open(zip_path, "rb") as f:
            blob = f.read(MAX_CAPSULE_READ_BYTES + 1)
        if len(blob) > MAX_CAPSULE_READ_BYTES:
            raise ValueError(
                f"Input capsule exceeds reference safety limit ({MAX_CAPSULE_READ_BYTES} bytes)"
            )
    pos = 0
    while True:
        hit = blob.find(SUPERBLOCK_MAGIC, pos)
        if hit == -1:
            raise ValueError("No valid Rocin'Time Superblock found")
        if hit + 64 > len(blob):
            raise ValueError("No valid Rocin'Time Superblock found")
        hdr = blob[hit : hit + 64]
        expected_crc = struct.unpack(">I", hdr[60:64])[0]
        if (zlib.crc32(hdr[:60]) & 0xFFFFFFFF) != expected_crc:
            pos = hit + 1
            continue
        tier = hdr[18]
        sb_len = struct.unpack(">I", hdr[20:24])[0]
        sb_off = struct.unpack(">Q", hdr[24:32])[0]
        total_len = struct.unpack(">Q", hdr[32:40])[0]
        body_len = struct.unpack(">I", hdr[40:44])[0]
        if tier not in TIER_PARAMS or sb_len != TIER_PARAMS[tier][2] or hit + sb_len > len(blob):
            pos = hit + 1
            continue
        slice_len = (sb_len - 192) // 32
        data_capacity = 16 * slice_len
        if body_len < 128 or body_len > data_capacity or hit < sb_off:
            pos = hit + 1
            continue
        rtime_start = hit - sb_off
        if total_len < sb_len or rtime_start + total_len > len(blob):
            pos = hit + 1
            continue
        data_bytes = blob[hit + 192 : hit + 192 + data_capacity]
        body = data_bytes[:body_len]
        if not hmac.compare_digest(hashlib.sha256(body).digest()[:16], hdr[44:60]):
            pos = hit + 1
            continue
        try:
            sb = parse_superblock_body(body)
            if sb["tier"] != tier:
                pos = hit + 1
                continue
            return blob[rtime_start : rtime_start + total_len], sb
        except Exception:
            pos = hit + 1


def _write_verified_file_atomic(out_dir_real: str, name: str, data: bytes) -> str:
    import tempfile

    out_p = os.path.join(out_dir_real, name)
    parent_real = os.path.realpath(os.path.dirname(out_p))
    if parent_real != out_dir_real:
        raise ValueError(f"Refusing path escape outside output directory: {name}")
    if os.path.islink(out_p):
        raise ValueError(f"Refusing to overwrite symlink: {out_p}")
    fd, tmp_name = tempfile.mkstemp(prefix=f".{name}.", suffix=".tmp", dir=out_dir_real)
    try:
        os.chmod(tmp_name, 0o600)
        with os.fdopen(fd, "wb") as f:
            f.write(data)
            f.flush()
            os.fsync(f.fileno())
        if os.path.islink(out_p):
            raise ValueError(f"Refusing to overwrite symlink: {out_p}")
        os.replace(tmp_name, out_p)
    except Exception:
        try:
            os.unlink(tmp_name)
        except OSError:
            pass
        raise
    return out_p


def decrypt_capsule_file(
    zip_path: str,
    sig_hex: str,
    out_dir: str,
    passphrase: Optional[bytes],
    recovery_lines: Optional[list[str]],
    pk_g2_hex: str,
) -> list[str]:
    pk_g2_bytes = bytes.fromhex(pk_g2_hex.strip())
    sig_g1_bytes = bytes.fromhex(sig_hex.strip())
    if len(pk_g2_bytes) != 96:
        raise ValueError(f"Expected 96-byte compressed G2 public key, got {len(pk_g2_bytes)} bytes")
    if len(sig_g1_bytes) != 48:
        raise ValueError(f"Expected 48-byte compressed G1 signature, got {len(sig_g1_bytes)} bytes")

    rtime, sb = extract_rtime_and_superblock(zip_path)
    slot0 = sb["slots"][0]
    k_time = ibe_unseal(
        pk_g2_bytes,
        slot0["unlock_round"],
        sig_g1_bytes,
        slot0["u"],
        slot0["v"],
        slot0["w"],
    )

    k_user = None
    if sb["mode"] == 1:
        us = sb["user_slots"]
        if recovery_lines is not None:
            rc_sec = parse_recovery_sheet(recovery_lines)
            a2 = Argon2id(
                salt=us["rc_salt"],
                length=32,
                iterations=us["t_cost"],
                lanes=us["p_lanes"],
                memory_cost=us["m_kib"],
            ).derive(rc_sec)
            kek = hkdf_sha512(sb["capsule_salt"], k_time + a2, b"ROCINTIME/v1/slot/recovery", 72)
            k_user = dual_open(kek, 0, b"RT1/slot/rc", us["rc_wrap"])
        elif passphrase is not None:
            a2 = Argon2id(
                salt=us["pw_salt"],
                length=32,
                iterations=us["t_cost"],
                lanes=us["p_lanes"],
                memory_cost=us["m_kib"],
            ).derive(passphrase)
            kek = hkdf_sha512(sb["capsule_salt"], k_time + a2, b"ROCINTIME/v1/slot/passphrase", 72)
            k_user = dual_open(kek, 0, b"RT1/slot/pw", us["pw_wrap"])
        else:
            raise ValueError("TwoFactorAnd capsule requires --passphrase or --recovery-file")

    if sb["is_test"]:
        domain = b"ROCINTIME-TESTONLY/v1/two-factor" if sb["mode"] == 1 else b"ROCINTIME-TESTONLY/v1/timelock-only"
    else:
        domain = b"ROCINTIME/v1/two-factor" if sb["mode"] == 1 else b"ROCINTIME/v1/timelock-only"
    ikm = (k_time + k_user) if k_user is not None else k_time
    root_dek = hkdf_sha512(sb["capsule_salt"], ikm, domain + sb["header_core_hash"], 64)

    chunk_plain_len, shard_len, sb_len, interleave = TIER_PARAMS[sb["tier"]]
    unit = chunk_plain_len * interleave
    if sb["padded_plain_len"] == 0 or sb["padded_plain_len"] % unit != 0:
        raise ValueError("Superblock padded_plain_len not aligned to tier geometry")
    total_chunks = sb["padded_plain_len"] // chunk_plain_len
    max_per_ss = interleave * 64
    ss_count = (total_chunks + max_per_ss - 1) // max_per_ss
    if ss_count != len(sb["ss_roots"]):
        raise ValueError("Superblock super_stripe_roots count mismatch")
    mid_after = ss_count // 2 if ss_count >= 2 else ss_count

    cursor = sb_len
    global_chunk = 0
    padded_plain = bytearray()
    for ss_idx in range(ss_count):
        rem = total_chunks - global_chunk
        n_chunks = min(rem, max_per_ss)
        k = n_chunks // interleave
        total_shards = interleave * 2 * k
        data_region = total_shards * shard_len
        tmr_len = 3 * total_shards * 32
        ss_len = data_region + tmr_len
        if cursor + ss_len > len(rtime):
            raise ValueError(f"Super-Stripe {ss_idx} truncated")
        ss_bytes = rtime[cursor : cursor + ss_len]
        cursor += ss_len
        if ss_idx + 1 == mid_after:
            cursor += sb_len

        # Un-interleave and decrypt original data chunks (slots 0..k-1)
        for slot in range(k):
            for s in range(interleave):
                flat = slot * interleave + s
                shard = ss_bytes[flat * shard_len : (flat + 1) * shard_len]
                if len(shard) != shard_len:
                    raise ValueError("Truncated shard")
                c_idx = global_chunk + slot * interleave + s
                is_final = 1 if (c_idx + 1 == total_chunks) else 0
                c_salt = shard[0:16]
                p_len = struct.unpack(">I", shard[16:20])[0]
                if p_len != chunk_plain_len or shard[20] != is_final or shard[21:32] != b"\x00" * 11:
                    raise ValueError(f"Chunk {c_idx} header mismatch")
                ck = hkdf_sha512(c_salt, root_dek, b"RT1/chunk" + struct.pack(">Q", c_idx), 72)
                aad = b"RTIME1\x00\x00" + sb["capsule_id"] + bytes([sb["layer_depth"]]) + struct.pack(">QBI", c_idx, is_final, p_len)
                plain = dual_open(ck, c_idx, aad, shard[32:])
                padded_plain.extend(plain)
        global_chunk += n_chunks

    # Decode and verify ALL inner TLV archive entries before writing anything to disk (SPEC_V1.md §5)
    if len(padded_plain) < 20 or padded_plain[0:8] != ARCHIVE_MAGIC:
        raise ValueError("Invalid inner TLV magic")
    count = struct.unpack(">I", padded_plain[8:12])[0]
    raw_end = struct.unpack(">Q", padded_plain[12:20])[0]
    if count == 0 or count > MAX_ARCHIVE_ENTRIES:
        raise ValueError(f"Invalid inner TLV entry count: {count}")
    if raw_end < 20 or raw_end > len(padded_plain):
        raise ValueError("Inner archive raw_end out of bounds")
    pos = 20
    verified_entries: list[tuple[str, bytes]] = []
    seen_names: set[str] = set()
    for _ in range(count):
        if pos + 3 > raw_end:
            raise ValueError("Truncated inner TLV entry header")
        entry_type = padded_plain[pos]
        if entry_type not in (1, 2, 3):
            raise ValueError(f"Unknown inner TLV entry_type: {entry_type}")
        pos += 1
        nlen = struct.unpack(">H", padded_plain[pos : pos + 2])[0]
        pos += 2
        if nlen == 0 or nlen > MAX_NAME_LEN or pos + nlen + 2 > raw_end:
            raise ValueError("Invalid inner TLV filename length")
        name = _validate_archive_filename(bytes(padded_plain[pos : pos + nlen]).decode("utf-8"))
        if name in seen_names:
            raise ValueError(f"Duplicate inner TLV filename: {name}")
        seen_names.add(name)
        pos += nlen
        mlen = struct.unpack(">H", padded_plain[pos : pos + 2])[0]
        pos += 2
        if mlen > MAX_NAME_LEN or pos + mlen + 8 > raw_end:
            raise ValueError("Invalid inner TLV mime length")
        pos += mlen
        dlen = struct.unpack(">Q", padded_plain[pos : pos + 8])[0]
        pos += 8
        if pos + dlen + 32 > raw_end:
            raise ValueError("Truncated inner TLV entry payload")
        data = bytes(padded_plain[pos : pos + dlen])
        pos += dlen
        want_sha = bytes(padded_plain[pos : pos + 32])
        pos += 32
        if not hmac.compare_digest(hashlib.sha256(data).digest(), want_sha):
            raise ValueError(f"SHA-256 mismatch for {name}")
        verified_entries.append((name, data))
    if pos != raw_end:
        raise ValueError("Inner archive raw_end mismatch")

    if os.path.islink(out_dir):
        raise ValueError(f"Refusing symlinked output directory: {out_dir}")
    os.makedirs(out_dir, exist_ok=True)
    out_dir_real = os.path.realpath(out_dir)
    extracted = [_write_verified_file_atomic(out_dir_real, name, data) for name, data in verified_entries]
    return extracted


def verify_kat_file(kat_path: str) -> None:
    with open(kat_path, "r", encoding="utf-8") as f:
        kat = json.load(f)
    ibe = kat["drand_quicknet_round_1000_ibe"]
    rec = ibe_unseal(
        bytes.fromhex(ibe["public_key_g2_hex"]),
        ibe["round"],
        bytes.fromhex(ibe["signature_g1_hex"]),
        bytes.fromhex(ibe["expected_u_g2_hex"]),
        bytes.fromhex(ibe["expected_v_hex"]),
        bytes.fromhex(ibe["expected_w_hex"]),
    )
    if not hmac.compare_digest(rec, bytes.fromhex(ibe["k_time_hex"])):
        raise ValueError("Python IBE KAT mismatch!")

    rs = kat["recovery_sheet_crc16"]
    if not hmac.compare_digest(parse_recovery_sheet(rs["lines"]), bytes.fromhex(rs["secret_hex"])):
        raise ValueError("Python recovery sheet CRC-16 KAT mismatch!")

    kd = kat["argon2id_hkdf_dual_aead"]
    a2 = Argon2id(
        salt=bytes.fromhex(kd["salt_hex"]),
        length=32,
        iterations=kd["t_cost"],
        lanes=kd["p_lanes"],
        memory_cost=kd["m_kib"],
    ).derive(kd["passphrase_utf8"].encode("utf-8"))
    if not hmac.compare_digest(a2.hex(), kd["expected_argon2id_hex"]):
        raise ValueError("Python Argon2id KAT mismatch!")
    dk = hkdf_sha512(bytes.fromhex(kd["salt_hex"]), a2, kd["hkdf_info_utf8"].encode("utf-8"), 72)
    pt = dual_open(dk, 0, kd["aad_utf8"].encode("utf-8"), bytes.fromhex(kd["expected_dual_ct_hex"]))
    if not hmac.compare_digest(pt, kd["plaintext_utf8"].encode("utf-8")):
        raise ValueError("Python Dual-AEAD KAT mismatch!")
    print("PYTHON_REF_KAT_ALL_PASSED")


def main() -> int:
    ap = argparse.ArgumentParser(description="Rocin'Time v1.0 independent Python reference decryptor")
    sub = ap.add_subparsers(dest="cmd", required=True)
    p_kat = sub.add_parser("kat")
    p_kat.add_argument("--kat", required=True)

    p_un = sub.add_parser("unlock")
    p_un.add_argument("--in", dest="in_zip", required=True)
    p_un.add_argument("--sig-hex", required=True)
    p_un.add_argument("--out-dir", required=True)
    p_un.add_argument("--passphrase")
    p_un.add_argument("--recovery-file")
    p_un.add_argument("--pk-hex", default=DRAND_PUBLIC_KEY_G2_HEX)

    args = ap.parse_args()
    if args.cmd == "kat":
        verify_kat_file(args.kat)
        return 0
    rec_lines = None
    if args.recovery_file:
        if os.path.islink(args.recovery_file):
            raise ValueError(f"Refusing symlinked recovery file: {args.recovery_file}")
        with open(args.recovery_file, "r", encoding="utf-8") as f:
            rec_lines = [l.strip() for l in f if l.strip()]
        if not rec_lines:
            raise ValueError(f"Recovery sheet file is empty: {args.recovery_file}")
    pw = args.passphrase.encode("utf-8") if args.passphrase is not None else None
    files = decrypt_capsule_file(args.in_zip, args.sig_hex, args.out_dir, pw, rec_lines, args.pk_hex)
    print(json.dumps({"status": "unlocked_by_python_ref", "files": files}))
    return 0


if __name__ == "__main__":
    sys.exit(main())
