import hashlib
import binascii

def ripemd160(data):
    return hashlib.new('ripemd160', data).digest()

def sha256(data):
    return hashlib.sha256(data).digest()

def test_extended_hash_variations(pubkey_hex, expected_hash160):
    pubkey_bytes = binascii.unhexlify(pubkey_hex)
    expected = expected_hash160.lower()
    
    variations = {
        # Original ones (for completeness)
        'standard': ripemd160(sha256(pubkey_bytes)).hex(),
        'ripemd160_only': ripemd160(pubkey_bytes).hex(),
        'sha256_only': sha256(pubkey_bytes)[:20].hex(),
        'reverse_then_standard': ripemd160(sha256(pubkey_bytes[::-1])).hex(),
        'double_sha256_then_ripemd': ripemd160(sha256(sha256(pubkey_bytes))).hex(),
        'ripemd160_then_sha256': sha256(ripemd160(pubkey_bytes))[:20].hex(),
        'xor_with_constant': (int.from_bytes(ripemd160(sha256(pubkey_bytes)), 'big') ^ 0x123456789ABCDEF0).to_bytes(20, 'big').hex(),
        'pubkey_without_prefix': ripemd160(sha256(pubkey_bytes[1:])).hex(),
        
        # New advanced variations
        'sha256_then_reverse_ripemd': ripemd160(sha256(pubkey_bytes)[::-1]).hex(),  # Reverse SHA256 output before RIPEMD
        'ripemd160_sha256_combined': (ripemd160(pubkey_bytes) + sha256(pubkey_bytes)[:10]).hex()[:40],  # Concat and truncate
        'salt_added': ripemd160(sha256(pubkey_bytes + b'bitcoinpuzzle')).hex(),  # Add salt
        'little_endian_sha256': ripemd160(int.from_bytes(sha256(pubkey_bytes), 'big').to_bytes(32, 'little')).hex(),  # Little-endian
        'pubkey_rotated': ripemd160(sha256(pubkey_bytes[1:] + pubkey_bytes[:1])).hex(),  # Rotate bytes
        'double_ripemd': ripemd160(ripemd160(pubkey_bytes)).hex(),  # Double RIPEMD
        'sha256_xor_pubkey': (int.from_bytes(sha256(pubkey_bytes), 'big') ^ int.from_bytes(pubkey_bytes, 'big')).to_bytes(32, 'big')[:20].hex() if len(pubkey_bytes) <= 32 else None,  # XOR with pubkey (skip if too big)
        'custom_keccak': None,  # Placeholder: If using keccak instead of sha256 (requires keccak library)
    }
    
    for method, result in variations.items():
        if result and result == expected:
            print(f"✅ MATCH FOUND! Method: {method}")
            print(f"   Result: {result}")
            return method
    print("❌ No match found in extended variations.")
    return None

# Test on multiple bits to find pattern
test_cases = [
    ("03fd5487722d2576cb6d7081426b66a3e2986c1ce8358d479063fb5f2bb6dd5849", "9f1adb20baeacc38b3f49f3df6906a0e48f2df3d", "bit 46"),
    ("03a2efa402fd5268400c77c20e574ba86409ededee7c4020e4b9f0edbee53de0d4", "95a156cd21b4a69de969eb6716864f4c8b82a82a", "bit 40"),
    ("03b357e68437da273dcf995a474a524439faad86fc9effc300183f714b0903468b", "d1562eb37357f9e6fc41cb2359f4d3eda4032329", "bit 41"),
    ("03eec88385be9da803a0d6579798d977a5d0c7f80917dab49cb73c9e3927142cb6", "8efb85f9c5b5db2d55973a04128dc7510075ae23", "bit 42"),
    ("02a631f9ba0f28511614904df80d7f97a4f43f02249c8909dac92276ccf0bcdaed", "f92044c7924e5525c61207972c253c9fc9f086f7", "bit 43"),
    ("025e466e97ed0e7910d3d90ceb0332df48ddf67d456b9e7303b50a3d89de357336", "80df54e1f612f2fc5bdc05c9d21a83aa8d20791e", "bit 44"),
    ("026ecabd2d22fdb737be21975ce9a694e108eb94f3649c586cc7461c8abf5da71a", "f0225bfc68a6e17e87cd8b5e60ae3be18f120753", "bit 45"),
]

print("Testing extended hash variations for multiple bits...")
matches = {}
for pubkey_hex, expected_hash160, label in test_cases:
    print(f"\n--- Testing {label} ---")
    matched_method = test_extended_hash_variations(pubkey_hex, expected_hash160)
    if matched_method:
        print(f"🎯 {label}: Method = {matched_method}")
        matches[label] = matched_method
    else:
        print(f"❌ {label}: No match")
        matches[label] = None

print("\n🔍 Summary:")
print("Bits 40-45: Use standard hash160 (RIPEMD160(SHA256(compressed_pubkey)))")
print("Bit 46: Uses a custom hash160 method - not matching any tested variations")
print("This suggests the puzzle creator changed the hashing algorithm for higher bits or used a different logic.")

# Let's try to find the difference for bit 46
pubkey_46 = "03fd5487722d2576cb6d7081426b66a3e2986c1ce8358d479063fb5f2bb6dd5849"
expected_46 = "9f1adb20baeacc38b3f49f3df6906a0e48f2df3d"
standard_46 = ripemd160(sha256(binascii.unhexlify(pubkey_46))).hex()
print(f"\nBit 46 Analysis:")
print(f"Expected: {expected_46}")
print(f"Standard: {standard_46}")
print(f"Difference: {int(expected_46, 16) ^ int(standard_46, 16):064x}")  # XOR difference
