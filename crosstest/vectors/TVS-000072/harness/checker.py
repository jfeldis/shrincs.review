#!/usr/bin/env python3
"""TVS-000072 independent checker — TASK-116139.

Written from the specification surface (SHRINCS WOTS-TW map + the node's pinned inline
construction at src/crypto/shrincs.cpp d8b78453 blob 74d6838f), NOT copied from any lane's
code. Provides:
  - my_nibbles / my_map: base_2b(message, 4, 32) MSB-first + 12-bit big-endian checksum digits
  - my_tweakable / my_chain / my_t_sl / my_pk_from_sig: the seeded-SHA256 tweakable hash,
    chain iteration and T_sl compression, recomputed from scratch with hashlib.
This is the independent evidence for the expected values in vectors.jsonl (the generator's
expected column comes from this file, cross-checked against the reference's two maps).
"""
import hashlib

N = 16
CHAIN_COUNT1 = 32
CHAIN_COUNT2 = 3
CHAIN_COUNT = CHAIN_COUNT1 + CHAIN_COUNT2
CHAIN_MAX = 15
CHECKSUM_MAX = CHAIN_COUNT1 * CHAIN_MAX  # 480

SL_WOTS_TW_HASH = 0
SL_WOTS_TW_PK = 1


def my_nibbles(msg: bytes):
    """base_2b(msg, 4, 32): the 32 nibbles of the 16 bytes, most significant first."""
    assert len(msg) == N
    out = []
    for byte in msg:
        out.append((byte >> 4) & 0x0F)
        out.append(byte & 0x0F)
    return out


def my_map(msg: bytes):
    """Direct WOTS-TW index map: 32 message digits + checksum = 480 - sum, 3 big-endian nibbles."""
    digits = my_nibbles(msg)
    total = sum(digits)
    checksum = CHECKSUM_MAX - total
    assert 0 <= checksum <= CHECKSUM_MAX
    # 480 < 16**3, so three 4-bit digits hold it exactly, most significant first.
    c_digits = [(checksum >> 8) & 0xF, (checksum >> 4) & 0xF, checksum & 0xF]
    return digits + c_digits


class MyHasher:
    """The node's Hasher construction re-implemented: SHA-256 state after pk_seed || zeros(48)
    (exactly one 64-byte block), then per call: copy state, write packed 22-byte address and
    input, finalize, keep the first 16 bytes."""

    def __init__(self, pk_seed: bytes):
        assert len(pk_seed) == N
        self._base = hashlib.sha256(pk_seed + b"\x00" * (64 - N))

    @staticmethod
    def _adrs(height: int, index: int, typ: int, word1: int, word2: int, word3: int) -> bytes:
        assert 0 <= height <= 0xFF and 0 <= index < (1 << 64) and 0 <= typ <= 0xFF
        assert 0 <= word1 <= 0xFFFFFFFF and 0 <= word2 <= 0xFFFFFFFF and 0 <= word3 <= 0xFFFFFFFF
        return (bytes([height]) + index.to_bytes(8, "big") + bytes([typ])
                + word1.to_bytes(4, "big") + word2.to_bytes(4, "big") + word3.to_bytes(4, "big"))

    def tweaked(self, adrs_packed: bytes, data: bytes) -> bytes:
        h = self._base.copy()
        h.update(adrs_packed)
        h.update(data)
        return h.digest()[:N]


def my_chain(h: MyHasher, node: bytes, start: int, stop: int, height: int, tree: int,
             keypair: int, chain: int) -> bytes:
    """chain_iter: for j in start..stop-1, node = F(adrs{word1=keypair, word2=chain, word3=j}, node)."""
    assert 0 <= start <= stop <= CHAIN_MAX
    for j in range(start, stop):
        adrs = h._adrs(height, tree, SL_WOTS_TW_HASH, keypair, chain, j)
        node = h.tweaked(adrs, node)
    return node


def my_pk_from_sig(h: MyHasher, signature: bytes, message: bytes, height: int, tree: int,
                   keypair: int) -> bytes:
    """Recover the WOTS-TW public key: per chain, iterate from the digit to 15, then T_sl."""
    assert len(signature) == CHAIN_COUNT * N
    indexes = my_map(message)
    tips = bytearray()
    for i in range(CHAIN_COUNT):
        node = signature[i * N:(i + 1) * N]
        tips += my_chain(h, node, indexes[i], CHAIN_MAX, height, tree, keypair, i)
    adrs = h._adrs(height, tree, SL_WOTS_TW_PK, keypair, 0, 0)
    return h.tweaked(adrs, bytes(tips))
