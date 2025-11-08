#!/usr/bin/env python3
# xor_mask_analysis.py
# Educational analysis of XOR mask on hash160 values.

import binascii
import hashlib

# Given values from your run:
standard_hex = "9a012260d01c5113df66c8a8438c9f7a1e3d5dac"
expected_hex = "9f1adb20baeacc38b3f49f3df6906a0e48f2df3d"
mask_hex = "051bf9406af69d2b6c925795b51cf57456cf8291"

# Helper functions
def hex_bytes(h):
    return bytes.fromhex(h)

def xor_bytes(a, b):
    return bytes(x ^ y for x, y in zip(a, b))

def hamming_weight(b):
    return sum(bin(byte).count("1") for byte in b)

def bytes_to_bitstring(b):
    return "".join(f"{byte:08b}" for byte in b)

def base58check_from_hash160(h160_bytes, testnet=False):
    # version byte: mainnet 0x00, testnet 0x6f
    version = b"\x6f" if testnet else b"\x00"
    payload = version + h160_bytes
    checksum = hashlib.sha256(hashlib.sha256(payload).digest()).digest()[:4]
    full = payload + checksum
    # base58 encoding (simple)
    alphabet = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"
    num = int.from_bytes(full, "big")
    s = ""
    while num > 0:
        num, rem = divmod(num, 58)
        s = alphabet[rem] + s
    # leading zeros
    n_zeros = len(full) - len(full.lstrip(b"\x00"))
    return "1" * n_zeros + s

# Convert
std = hex_bytes(standard_hex)
exp = hex_bytes(expected_hex)
mask = hex_bytes(mask_hex)

# Sanity checks
assert len(std) == 20 and len(exp) == 20 and len(mask) == 20, "Hash160 and mask must be 20 bytes"

# Recompute mask = std ^ exp
computed_mask = xor_bytes(std, exp)
print("Computed mask == provided mask ?", computed_mask.hex() == mask_hex)
print("Mask hex:", mask_hex)
print("Mask (binary):", bytes_to_bitstring(mask))
print("Mask Hamming weight (number of set bits):", hamming_weight(mask))
print()

# Show byte-by-byte hex diff
print("Byte index | std_hex    | exp_hex    | mask_hex")
for i, (a,b,m) in enumerate(zip(std, exp, mask)):
    print(f"{i:2d}         {a:02x}        {b:02x}        {m:02x}")

print("\nFirst 64 bits (std vs exp):")
print("std  :", bytes_to_bitstring(std)[:64])
print("exp  :", bytes_to_bitstring(exp)[:64])
print("mask :", bytes_to_bitstring(mask)[:64])

# Addresses from both hashes (mainnet and testnet)
print("\nAddresses (mainnet) from standard and expected:")
print(" standard ->", base58check_from_hash160(std, testnet=False))
print(" expected ->", base58check_from_hash160(exp, testnet=False))

print("\nAddresses (testnet) from standard and expected:")
print(" standard ->", base58check_from_hash160(std, testnet=True))
print(" expected ->", base58check_from_hash160(exp, testnet=True))

# Hypothetical: what if the same mask were applied to pubkey bytes? (purely illustrative)
example_pub_hex = "03fd5487722d2576cb6d7081426b66a3e2986c1ce8358d479063fb5f2bb6dd5849"
pub = bytes.fromhex(example_pub_hex)
print("\nExample pubkey (len):", len(pub), "bytes")

# If mask were same length as pub (it's 20 bytes; pub is 33 bytes). We'll show XOR with first 20 bytes only:
masked_pub_first20 = bytes(a ^ b for a,b in zip(pub[:20], mask)) + pub[20:]
print("Hypothetical pubkey (first20*xor mask) hex:", masked_pub_first20.hex())

# If you instead repeated/truncated mask to pub length (bad idea in real world), example:
from itertools import cycle
mask_repeated = bytes([a ^ b for a,b in zip(pub, bytes([x for x in cycle(mask)]))])
print("Hypothetical pubkey (mask repeated to pub len) hex:", mask_repeated.hex())

print("\nNote: The two hypothetical pubkeys above are just byte-level XOR results.")
print("They DO NOT correspond to 'EC point addition' and will generally not be valid secp256k1 public keys.")
print("Attempting to interpret them as EC points or to derive private key differences is not viable in practice.")
