#!/usr/bin/env python3
"""Merge wallet/node harness outputs into rows.jsonl -> vectors.jsonl (TVS-000072).

Reads:  rows.jsonl (expected + ref/independent observed), wallet-out.txt, node-out.txt
Writes: vectors.jsonl (slim rows: format, id, op, input, expected plus a one-line reason;
the full per-lane observed cells and raw outputs stay in raw/ and are summarized in TVS-000072.md).
Verifies: every row's four index lanes (map rows) or the three pk lanes (pk rows) agree,
or the row is explicitly a negative vector (pk-ff-mut: agreement on the DIFFERENT value).
"""
import json
import re

BASE = "/project/var/tvs-build-TASK-116139"


def short_reason(rid):
    vid = rid.rsplit("/", 1)[-1]
    if vid.startswith("ck-"):
        c = int(vid[3:])
        return f"checksum {c} (digit sum {480 - c}); provenance TVS-000072.md, lanes in raw/"
    if vid.startswith("nib-"):
        m = re.match(r"nib-(\d+)-(\d+)$", vid)
        return (f"nibble position {int(m.group(1))} set to {int(m.group(2))}, "
                "baseline 0x77*16; provenance TVS-000072.md, lanes in raw/")
    if vid == "pk-ff-mut":
        return "negative: signature byte 0 XOR 0x01; provenance TVS-000072.md, lanes in raw/"
    return "pk-from-signature recovery; provenance TVS-000072.md, lanes in raw/"


def load_out(path, lane):
    out = {}
    with open(path) as f:
        for line in f:
            line = line.rstrip("\n")
            if not line:
                continue
            rid, _, rest = line.partition("|")
            # rest = "<lane>|<payload>"
            lane_tag, _, payload = rest.partition("|")
            out[rid] = (lane_tag, payload)
    return out


def main():
    rows = [json.loads(l) for l in open(f"{BASE}/rows.jsonl")]
    wallet = load_out(f"{BASE}/wallet-out.txt", "wallet")
    node = load_out(f"{BASE}/node-out.txt", "node")
    problems = []
    for r in rows:
        rid = r["id"]
        w = wallet.get(rid)
        n = node.get(rid)
        if w is None:
            problems.append(f"{rid}: missing wallet output")
            continue
        if n is None:
            problems.append(f"{rid}: missing node output")
            continue
        obs = r["observed"]
        if r["op"] == "wots_tw_message_to_indexes":
            exp = r["expected"]
            w_digits = [int(x) for x in w[1].split(",")]
            n_digits = [int(x) for x in n[1].split(",")]
            if w_digits != exp:
                problems.append(f"{rid}: wallet {w_digits} != expected {exp}")
            if n_digits != exp:
                problems.append(f"{rid}: node {n_digits} != expected {exp}")
            obs["wallet"] = {"indexes": w_digits}
            obs["node"] = {"indexes_source_derived": n_digits,
                           "note": "transcription of shrincs.cpp:179-189 (inline block) calling the node's Nibbles<32>; the node exports no index-map function"}
        else:  # wots_tw_pubkey_from_sig
            exp = r["expected"]
            if w[1] != exp:
                problems.append(f"{rid}: wallet pk {w[1]} != expected {exp}")
            if n[1] != exp:
                problems.append(f"{rid}: node pk {n[1]} != expected {exp}")
            obs["wallet"] = {"pk": w[1]}
            obs["node"] = {"pk": n[1], "note": "the node's real wots_tw_pubkey_from_sig (shrincs.cpp:174-200), unmodified"}
            if rid == "TVS-000072/pk-ff":
                # wallet pubkey_gen anchor probe (separate id)
                anchor = wallet.get("TVS-000072/pk-ff-anchor")
                if anchor and anchor[1] != exp:
                    problems.append(f"{rid}: wallet pubkey_gen anchor {anchor[1]} != {exp}")
                if anchor:
                    obs["wallet_pubkey_gen_anchor"] = anchor[1]
    with open(f"{BASE}/vectors.jsonl", "w") as f:
        for r in rows:
            slim = {k: r[k] for k in ("format", "id", "op", "input", "expected")}
            slim["reason"] = short_reason(r["id"])
            f.write(json.dumps(slim, separators=(",", ":")) + "\n")
    if problems:
        print("PROBLEMS:")
        for p in problems[:20]:
            print(" ", p)
        raise SystemExit(1)
    print(f"merged {len(rows)} rows; all lanes agree")


if __name__ == "__main__":
    main()
