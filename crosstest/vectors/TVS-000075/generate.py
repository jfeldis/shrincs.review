#!/usr/bin/env python3
"""TVS-000075 row generator — TASK-116133 packed66 P-521 boundary vectors.

Exact integer arithmetic only (no contributor code executed). Emits:
  rows.txt        "<id> <hex>" lines for the C harness (ground-truth cross-check)
  rows.json       full row data (expected accept/reject, parity, y, legendre, reason)
Constants derived from the pinned artifact curves/secp521r1.h (blob at 5576d1d):
  p = 2^521-1 (P521_FE_P_BYTES 0x01 ff*65), a = -3 (group_impl.h p521_curve_rhs),
  b = P521_B_LIMBS (identical in 9x58 and 21x25 representations; generator G on curve verified).
"""
import json

P = (1 << 521) - 1

def unlimb(ls, R=58):
    v = 0
    for i, l in enumerate(ls):
        v |= l << (R * i)
    return v

# curves/secp521r1.h 9x58 (little-endian 58-bit) limbs, at clone commit 5576d1d
B = unlimb([0x03451fd46b503f00, 0x00f7e20f4b0d3c7b, 0x000bd3bb1bf07357, 0x0147b1fa4dec594b,
           0x018ef109e1561939, 0x026cc57cee2d2264, 0x00540eea2da725b9, 0x02687e4a688682da,
           0x0051953eb9618e1c])
GX = unlimb([0x017e7e31c2e5bd66, 0x022cf0615a90a6fe, 0x00127a2ffa8de334, 0x01dfbf9d64a3f877,
            0x006b4d3dbaa14b5e, 0x014fed487e0a2bd8, 0x015b4429c6481390, 0x03a73678fb2d988e,
            0x00c6858e06b70404])
GY = unlimb([0x00be94769fd16650, 0x031c21a89cb09022, 0x039013fad0761353, 0x02657bd099031542,
            0x03273e662c97ee72, 0x01e6d11a05ebef45, 0x03d1bd998f544495, 0x03001172297ed0b1,
            0x011839296a789a3b])
assert (pow(GX, 3, P) - 3 * GX + B) % P == pow(GY, 2, P), "generator not on curve"
assert B < P

def rhs(x):
    return (pow(x, 3, P) - 3 * x + B) % P

def legendre(r):
    if r % P == 0:
        return 0
    v = pow(r, (P - 1) // 2, P)
    return 1 if v == 1 else (-1 if v == P - 1 else 0)

def sqrt_if_qr(r):
    """p = 2^521-1 ≡ 3 (mod 4): sqrt = r^((p+1)/4), valid iff legendre == 1."""
    if legendre(r) != 1:
        return None
    y = pow(r, (P + 1) // 4, P)
    assert pow(y, 2, P) == r
    return y

def packed_hex(x, parity):
    """66-byte big-endian packed66: byte0 bit7=parity, bits6-1=0 reserved, bit0=x bit520; bytes1-65 = x low 520 bits."""
    b0 = (parity << 7) | ((x >> 520) & 1)
    body = (x & ((1 << 520) - 1)).to_bytes(65, "big")
    return bytes([b0]) + body

rows = []
def add(rid, op, inp, expected, reason):
    rows.append({"id": rid, "op": op, "input": inp, "expected": expected, "reason": reason})

# --- 1. valid x, both parities (12 rows) ---
VALID_X = [0, 1, 2, P - 2, P - 1, 1 << 520]
for x in VALID_X:
    r = rhs(x)
    leg = legendre(r)
    assert leg == 1, f"x={x:#x} rhs legendre={leg} (expected +1 per task scope)"
    y = sqrt_if_qr(r)
    y2 = P - y
    for parity, yy in ((y & 1, y), ((y2 & 1), y2)):
        h = packed_hex(x, parity).hex()
        yhex = f"{yy:0131x}"
        reason = (f"rhs(x)=x^3-3x+b mod p={r:0131x}; Legendre(rhs)=+1 (p=2^521-1, a=-3, b=0x5195...3f00); "
                  f"y=rhs^((p+1)/4) mod p={yhex} (y^2==rhs verified); parity bit7={parity} selects y or p-y; "
                  f"byte0=0x{packed_hex(x,parity)[0]:02x} (bit7 parity, bits6-1 reserved zero, bit0=x520={(x>>520)&1}); "
                  f"bytes1-65=x low 520 bits big-endian; accept expected (fe_set_bytes_limit canonical, ge_set_xo_var sqrt ok)")
        add(f"pk-{len(rows):03d}", "eckey_pubkey_parse_packed",
            {"pub66": h, "size": 66},
            {"accept": True, "parity": parity, "y": yhex, "legendre_rhs": 1,
             "roundtrip_packed66": h},
            reason)

# --- 2. off-curve x (4 rows) ---
OFF = [(3, 0), (3, 1), (5, 0), ((1 << 520) - 1, 1)]
for x, parity in OFF:
    r = rhs(x)
    leg = legendre(r)
    assert leg == -1, f"x={x:#x} legendre={leg} (expected -1 per task scope)"
    h = packed_hex(x, parity).hex()
    reason = (f"rhs(x)={r:0131x}; Legendre(rhs)=-1 (non-square mod p=2^521-1); p521_fe_sqrt fails -> "
              f"p521_ge_impl_set_xo_var returns 0 (group_impl.h L291-303); reject expected regardless of parity bit7={parity}")
    add(f"nc-{len(rows):03d}", "eckey_pubkey_parse_packed",
        {"pub66": h, "size": 66},
        {"accept": False, "parity": parity, "legendre_rhs": -1},
        reason)

# --- 3. reserved byte0 bits, zero tail (6 rows) ---
for b0 in (0x02, 0x40, 0x7e, 0x82, 0xc0, 0xFF):
    h = (bytes([b0]) + bytes(65)).hex()
    x_would = (b0 & 1) << 520
    reason = (f"byte0=0x{b0:02x}: (pub66[0] & 0x7e) != 0 -> reject at eckey_impl.h L29 BEFORE any x parse or curve test "
              f"(bits 6-1 reserved must be zero; only 0x00/0x01/0x80/0x81 pass); pre-curve rejection rule; "
              f"would-be x=(byte0&1)<<520={x_would:#x} with parity={(b0>>7)&1} never evaluated")
    add(f"rb-{len(rows):03d}", "eckey_pubkey_parse_packed",
        {"pub66": h, "size": 66},
        {"accept": False, "byte0": f"0x{b0:02x}", "rule": "reserved-bits-0x7e"},
        reason)

# --- 4. x = p, both parities (2 rows) ---
for parity in (0, 1):
    h = packed_hex(P, parity).hex()
    reason = (f"x=p=2^521-1 (66-byte BE 0x01 ff*65, all 521 bits one): reserved bits clear so L29 passes, but "
              f"xbuf parses to value p; p521_fe_impl_set_bytes_limit overflow rule (field_9x58_impl.h L262-275: "
              f"lower 8 limbs all == M=(2^58-1) AND top limb == TOPM -> value >= p) rejects BEFORE any modular "
              f"reduction or curve test (pre-reduction rejection); x=p-1 row above is the accepted boundary contrast "
              f"(limb0 = M-1 != M); parity bit7={parity} irrelevant")
    add(f"xp-{len(rows):03d}", "eckey_pubkey_parse_packed",
        {"pub66": h, "size": 66},
        {"accept": False, "x": "p", "parity": parity, "rule": "set_bytes_limit-pre-reduction"},
        reason)

# --- 5. wrong lengths (2 rows) ---
base = packed_hex(1, 0)  # valid x=1 even-parity encoding as payload
h65 = base[:65].hex()
reason = ("65-byte input: p521_eckey_pubkey_parse size dispatch (eckey_impl.h L55-77) handles only 66 (packed), "
          "67 (SEC1 compressed, header 0x02/0x03), 133 (SEC1 uncompressed); 65 falls to else -> return 0; "
          "packed66 is exactly 66 bytes, length rejection precedes any field/curve test")
add(f"ln-{len(rows):03d}", "eckey_pubkey_parse",
    {"hex": h65, "size": 65},
    {"accept": False, "rule": "size-dispatch"},
    reason)
h67 = (b"\x04" + base).hex()  # 67 bytes total: header 0x04 (not 0x02/0x03) + 66-byte payload
reason = ("67-byte input with byte0=0x04: size==67 branch requires header 0x02/0x03 (SEC1 compressed, out of scope "
          "per task); header 0x04 fails it, size==133 branch fails, else -> return 0; the 67-byte length distinction "
          "is the only SEC1 interaction in scope")
add(f"ln-{len(rows):03d}", "eckey_pubkey_parse",
    {"hex": h67, "size": 67},
    {"accept": False, "rule": "size-dispatch"},
    reason)

# --- 6. infinity (1 row) ---
reason = ("infinity has no packed encoding: p521_eckey_pubkey_serialize_packed returns 0 for p521_ge_is_infinity "
          "(eckey_impl.h L41-43), and the serialize wrapper repeats the infinity guard (L82-84); "
          "parse side never yields infinity (ge_set_xo_var sets infinity=0 on success, group_impl.h L300); "
          "no 66-byte input can encode the point at infinity")
add(f"inf-{len(rows):03d}", "eckey_pubkey_serialize_packed",
    {"point": "infinity"},
    {"accept": False, "rule": "infinity-no-packed-encoding"},
    reason)

# --- harness input file ---
with open("/project/var/tvs75-build/rows.txt", "w") as f:
    for r in rows:
        if "pub66" in r["input"]:
            f.write(f"{r['id']} {r['input']['pub66']}\n")
        elif "hex" in r["input"]:
            f.write(f"{r['id']} {r['input']['hex']}\n")
with open("/project/var/tvs75-build/rows.json", "w") as f:
    json.dump(rows, f, indent=1)
print(f"{len(rows)} rows written; legendre checks: valid x all +1, off-curve all -1 (asserted)")
for x in VALID_X + [3, 5, (1 << 520) - 1]:
    print(f"  x={x if x < 10 else hex(x)}: legendre(rhs)={legendre(rhs(x))}")
