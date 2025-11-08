#!/usr/bin/env python3
# advanced_hash_tester.py
# Güvenli analiz: pubkey -> çeşitli hash varyasyonları, XOR maske tespiti, uncompressed test (coincurve opsiyonel)

import hashlib
import csv
from pathlib import Path

# optional: if you have coincurve installed, uncompressed test yapılır
try:
    import coincurve
    HAVE_COINCURVE = True
except Exception:
    HAVE_COINCURVE = False

def sha256(b): return hashlib.sha256(b).digest()
def ripemd160(b): return hashlib.new("ripemd160", b).digest()
def hash160(pub): return ripemd160(sha256(pub))
def xor_bytes(a,b): return bytes(x ^ y for x,y in zip(a,b))

def compute_variations(pub_hex, expected_addr=None):
    pub = bytes.fromhex(pub_hex)
    out = {}
    out['standard'] = hash160(pub).hex()
    out['ripemd_only'] = ripemd160(pub).hex()
    out['sha_first20'] = sha256(pub)[:20].hex()
    out['rev_input_standard'] = ripemd160(sha256(pub[::-1])).hex()
    out['double_sha_ripemd'] = ripemd160(sha256(sha256(pub))).hex()
    if pub[0] in (2,3):
        out['no_prefix'] = ripemd160(sha256(pub[1:])).hex()
        # try alt prefix
        out['alt_prefix'] = ripemd160(sha256(bytes([3-pub[0]]) + pub[1:])).hex()
    # small byte manipulations
    if len(pub) > 1:
        rotated = pub[1:]+pub[:1]
        out['rot1'] = ripemd160(sha256(rotated)).hex()
        swapped = pub[-1:]+pub[1:-1]+pub[:1]
        out['swap_first_last'] = ripemd160(sha256(swapped)).hex()
    out['bitflip_all'] = ripemd160(sha256(bytes([b^0xFF for b in pub]))).hex()
    # custom two/three-step chains
    s1 = sha256(pub); r1 = ripemd160(s1); s2 = sha256(r1)[:20]
    out['sha_rip_sha_trunc20'] = s2.hex()
    # address-string hashed (if provided)
    if expected_addr:
        try:
            out['addr_string_hash'] = ripemd160(sha256(expected_addr.encode())).hex()
        except:
            pass
    # uncompressed if possible
    if HAVE_COINCURVE and pub[0] in (2,3):
        try:
            c = coincurve.PublicKey(pub)
            u = c.format(compressed=False)  # 65 bytes
            out['uncomp_standard'] = hash160(u).hex()
        except Exception:
            pass
    return out

def detect_xor_mask_for_row(pub_hex, expected_hash_hex):
    pub = bytes.fromhex(pub_hex)
    expected = bytes.fromhex(expected_hash_hex)
    comp = hash160(pub)
    if comp == expected:
        return None
    if len(comp) == len(expected):
        return xor_bytes(comp, expected).hex()
    return None

def analyze_csv(path_csv):
    path = Path(path_csv)
    assert path.exists(), "CSV yok: " + path_csv
    rows = list(csv.DictReader(open(path, newline='', encoding='utf-8')))
    masks = {}
    variations_summary = []
    for r in rows:
        bit = r.get('bits') or r.get('Bit') or r.get('bit')
        try: bit = int(bit)
        except: continue
        pub = r.get('public_key') or r.get('pubkey') or r.get('Pubkey') or ""
        expected_h = r.get('hash160_compressed') or r.get('hash160') or r.get('Hash160') or ""
        addr = r.get('address') or r.get('addr') or ""
        if not pub:
            variations_summary.append((bit, "no_pub", "", {}))
            continue
        vars = compute_variations(pub, expected_addr=addr)
        mask = None
        if expected_h:
            try:
                mask = detect_xor_mask_for_row(pub, expected_h)
                if mask:
                    masks.setdefault(mask, []).append(bit)
            except Exception:
                mask = "err"
        # store small sample of variations for quick inspection
        sample = {k: v for i,(k,v) in enumerate(vars.items()) if i < 8}
        variations_summary.append((bit, "ok", mask or "", sample))
    return variations_summary, masks

if __name__ == "__main__":
    import sys
    if len(sys.argv) < 2:
        print("Kullanım: python advanced_hash_tester.py dataset.csv")
        raise SystemExit(1)
    dataset = sys.argv[1]
    summary, masks = analyze_csv(dataset)
    print("=== VARIATION SUMMARY (first 8 variations per bit) ===")
    for bit,status,mask,sample in sorted(summary, key=lambda x: x[0]):
        print(f"Bit {bit:3}: status={status} mask={mask} sample_keys={list(sample.keys())}")
    print("\n=== MASKS FOUND ===")
    if not masks:
        print("No masks")
    else:
        for mask,bits in masks.items():
            print(f"Mask {mask} -> bits: {bits}")
