#!/usr/bin/env python3
"""TVS-000072 generator — TASK-116139 (R4 WOTS+TW checksum indexes + recovered public keys).

Lanes produced:
  expected        independent recomputation (checker.py), cross-checked against both reference maps
  ref_direct      impl/shrincs.py wots_tw_message_to_indexes      (PIN-R4-bip-impl aba7b302, blob 414ed01c, L686-706)
  ref_alt         impl/shrincs.py wots_tw_message_to_indexes_alt  (FIPS-205-style, L708-719)
  independent     checker.py (own base_2b + checksum + tweakable hash + chain + T_sl)
  wallet / node   filled by the harness probes (wallet-probes.txt, node-probes.txt) after cargo/g++ runs.

Fixed public test material (synthetic; nothing secret):
  pk_seed = 000102...0f  sk_seed = 202122...2f  layer=1  tree_address=1234  keypair_index=511
Rows: 481 checksum rows (checksum 0..480) + 64 nibble-extreme rows (32 positions x {0,15} over
baseline 0x77*16) + 1 pk-from-sig row + 1 mutated-signature pk row = 547 rows.
"""
import json
import sys

sys.path.insert(0, "/project/var/tvs-build-TASK-116139/ref")
sys.path.insert(0, "/project/var/tvs-build-TASK-116139")
import shrincs  # reference, PIN-R4-bip-impl @ aba7b302 blob 414ed01c
import checker  # independent

PK_SEED = bytes(range(16))            # 000102...0f
SK_SEED = bytes(0x20 + i for i in range(16))  # 202122...2f
LAYER, TREE, KP = 1, 1234, 511

REASON_MAP = ("impl/shrincs.py:686-706 (direct) + :708-719 (alt) at aba7b302 blob 414ed01c; "
              "wallet crates/shrincs/src/wots.rs:41-52 at 88a2202a blob 3b0d213e; "
              "node src/crypto/shrincs.cpp:179-189 inline at d8b78453 blob 74d6838f (source-derived); "
              "independent = checker.py; priors GRV-035605/GRV-043973/GRV-000564/GRV-001886 (481-checksum agreement), "
              "GRV-044672 (pk-recovery equality), GRV-040338 (node step indexes)")


def msg_for_checksum(c: int) -> bytes:
    """16-byte message whose 32 message digits sum to 480 - c, built deterministically:
    first (s//15) digits are 15, then the remainder digit, then zeros."""
    s = 480 - c
    assert 0 <= s <= 480
    n15, rem = divmod(s, 15)
    digits = [0] * 32
    for i in range(n15):
        digits[i] = 15
    if n15 < 32:
        digits[n15] = rem
    return bytes((digits[2 * j] << 4) | digits[2 * j + 1] for j in range(16))


def nibble_extreme(p: int, v: int) -> bytes:
    """Baseline 0x77*16 (all nibbles 7) with message-nibble position p set to v (0 or 15)."""
    b = bytearray(b"\x77" * 16)
    if p % 2 == 0:
        b[p // 2] = (b[p // 2] & 0x0F) | (v << 4)
    else:
        b[p // 2] = (b[p // 2] & 0xF0) | v
    return bytes(b)


def hexs(b: bytes) -> str:
    return b.hex()


def main() -> None:
    rows = []
    wallet_probes = []
    node_probes = []
    h_ind = checker.MyHasher(PK_SEED)

    def map_row(rid: str, msg: bytes, kind: str):
        ref_d = list(shrincs.wots_tw_message_to_indexes(msg))
        ref_a = list(shrincs.wots_tw_message_to_indexes_alt(msg))
        ind = checker.my_map(msg)
        assert ref_d == ind, (rid, "reference-direct vs independent", ref_d, ind)
        assert ref_a == ind, (rid, "reference-alt vs independent", ref_a, ind)
        rows.append({
            "format": "shrincs-vector/1",
            "id": rid,
            "op": "wots_tw_message_to_indexes",
            "input": {"message": hexs(msg)},
            "expected": ind,
            "reason": REASON_MAP + f" ({kind})",
            "observed": {
                "ref_direct": {"indexes": ref_d},
                "ref_alt": {"indexes": ref_a},
                "independent": {"indexes": ind},
            },
        })
        wallet_probes.append(f"{rid}|twmap|{hexs(msg)}")
        node_probes.append(f"{rid}|twindexes|{hexs(msg)}")

    # 481 checksum rows: checksum 0..480
    for c in range(481):
        map_row(f"TVS-000072/ck-{c:03d}", msg_for_checksum(c), f"checksum {c}, digit sum {480 - c}")
    # 64 nibble-extreme rows: 32 positions x {0, 15} over baseline 0x77*16
    for p in range(32):
        for v in (0, 15):
            map_row(f"TVS-000072/nib-{p:02d}-{v:02d}", nibble_extreme(p, v),
                    f"nibble position {p} set to {v}, baseline 0x77*16")

    # pk-from-sig row: one fixed public test seed and signature (message all-ff, checksum 0)
    msg_ff = b"\xff" * 16
    sig = shrincs.wots_tw_sign(msg_ff, SK_SEED, PK_SEED, LAYER, TREE, KP)
    assert len(sig) == 560
    pk_ref = shrincs.wots_tw_pubkey_from_sig(sig, msg_ff, PK_SEED, LAYER, TREE, KP)
    pk_ind = checker.my_pk_from_sig(h_ind, sig, msg_ff, LAYER, TREE, KP)
    pk_gen = shrincs.wots_tw_pubkey_gen(SK_SEED, PK_SEED, LAYER, TREE, KP)
    assert pk_ref == pk_ind == pk_gen, ("pk-from-sig lanes disagree", pk_ref.hex(), pk_ind.hex(), pk_gen.hex())
    rows.append({
        "format": "shrincs-vector/1",
        "id": "TVS-000072/pk-ff",
        "op": "wots_tw_pubkey_from_sig",
        "input": {"signature": hexs(sig), "message": hexs(msg_ff), "pk_seed": hexs(PK_SEED),
                  "layer": LAYER, "tree_address": TREE, "keypair_index": KP},
        "expected": hexs(pk_ref),
        "reason": REASON_MAP + " (sign at impl/shrincs.py:754-787, recovery :789-821; wallet wots.rs:92-116; "
                  "node shrincs.cpp:174-200 real callable; anchor: wots_tw_pubkey_gen equality per GRV-044672)",
        "observed": {
            "ref_direct": {"pk": hexs(pk_ref)},
            "independent": {"pk": hexs(pk_ind)},
            "reference_pubkey_gen_anchor": hexs(pk_gen),
        },
    })
    wallet_probes.append(f"TVS-000072/pk-ff|twpkfromsig|{hexs(sig)}|{hexs(msg_ff)}|{hexs(PK_SEED)}|{LAYER}|{TREE}|{KP}")
    wallet_probes.append(f"TVS-000072/pk-ff-anchor|twpkgen|{hexs(SK_SEED)}|{hexs(PK_SEED)}|{LAYER}|{TREE}|{KP}")
    node_probes.append(f"TVS-000072/pk-ff|twpkfromsig|{hexs(sig)}|{hexs(msg_ff)}|{hexs(PK_SEED)}|{LAYER}|{TREE}|{KP}")

    # mutated-signature row: flip one byte of chain 0's node; every lane must agree on the
    # (different) recovered public key - a deterministic negative vector, no error path.
    sig_mut = bytearray(sig)
    sig_mut[0] ^= 0x01
    sig_mut = bytes(sig_mut)
    pk_ref_m = shrincs.wots_tw_pubkey_from_sig(sig_mut, msg_ff, PK_SEED, LAYER, TREE, KP)
    pk_ind_m = checker.my_pk_from_sig(h_ind, sig_mut, msg_ff, LAYER, TREE, KP)
    assert pk_ref_m == pk_ind_m and pk_ref_m != pk_ref, ("mutated pk lanes disagree", pk_ref_m.hex(), pk_ind_m.hex())
    rows.append({
        "format": "shrincs-vector/1",
        "id": "TVS-000072/pk-ff-mut",
        "op": "wots_tw_pubkey_from_sig",
        "input": {"signature": hexs(sig_mut), "message": hexs(msg_ff), "pk_seed": hexs(PK_SEED),
                  "layer": LAYER, "tree_address": TREE, "keypair_index": KP,
                  "mutation": "signature byte 0 XOR 0x01 (chain 0 node, single-bit edit)"},
        "expected": hexs(pk_ref_m),
        "reason": REASON_MAP + " (negative vector: a single-bit signature edit changes every recovered key; "
                  "all lanes agree on the different value; no error path exists)",
        "observed": {
            "ref_direct": {"pk": hexs(pk_ref_m)},
            "independent": {"pk": hexs(pk_ind_m)},
        },
    })
    wallet_probes.append(f"TVS-000072/pk-ff-mut|twpkfromsig|{hexs(sig_mut)}|{hexs(msg_ff)}|{hexs(PK_SEED)}|{LAYER}|{TREE}|{KP}")
    node_probes.append(f"TVS-000072/pk-ff-mut|twpkfromsig|{hexs(sig_mut)}|{hexs(msg_ff)}|{hexs(PK_SEED)}|{LAYER}|{TREE}|{KP}")

    with open("/project/var/tvs-build-TASK-116139/rows.jsonl", "w") as f:
        for r in rows:
            f.write(json.dumps(r, separators=(",", ":")) + "\n")
    with open("/project/var/tvs-build-TASK-116139/wallet-probes.txt", "w") as f:
        f.write("\n".join(wallet_probes) + "\n")
    with open("/project/var/tvs-build-TASK-116139/node-probes.txt", "w") as f:
        f.write("\n".join(node_probes) + "\n")
    print(f"rows={len(rows)} wallet_probes={len(wallet_probes)} node_probes={len(node_probes)}")
    print(f"pk-ff={pk_ref.hex()}")
    print(f"pk-ff-mut={pk_ref_m.hex()}")


if __name__ == "__main__":
    main()
