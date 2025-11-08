import hashlib
import pandas as pd
from pathlib import Path

# Load the puzzle data
puzzle_data = pd.read_csv("bitcoin_puzzle_unsolved_adjusted_alpha35_rounded_256bit.csv")

def test_hash_variations(pubkey_hex, expected_hash160, expected_address, bit_level):
    """Test multiple hash variations to find the puzzle's method"""
    pubkey_bytes = bytes.fromhex(pubkey_hex)

    variations = {}

    # Standard Bitcoin method (should fail for puzzles)
    sha256_hash = hashlib.sha256(pubkey_bytes).digest()
    ripemd160_hash = hashlib.new('ripemd160', sha256_hash).digest()
    variations['standard_bitcoin'] = ripemd160_hash.hex()

    # Variation 1: RIPEMD160 only (no SHA256)
    variations['ripemd160_only'] = hashlib.new('ripemd160', pubkey_bytes).hexdigest()

    # Variation 2: SHA256 only (first 20 bytes)
    variations['sha256_only'] = hashlib.sha256(pubkey_bytes).hexdigest()[:40]

    # Variation 3: Reverse pubkey then standard
    reversed_pubkey = pubkey_bytes[::-1]
    sha256_rev = hashlib.sha256(reversed_pubkey).digest()
    variations['reverse_pubkey_standard'] = hashlib.new('ripemd160', sha256_rev).hexdigest()

    # Variation 4: RIPEMD160 then SHA256 (opposite order)
    ripemd_first = hashlib.new('ripemd160', pubkey_bytes).digest()
    variations['ripemd160_then_sha256'] = hashlib.sha256(ripemd_first).hexdigest()[:40]

    # Variation 5: Double SHA256 then RIPEMD160
    double_sha256 = hashlib.sha256(hashlib.sha256(pubkey_bytes).digest()).digest()
    variations['double_sha256_ripemd160'] = hashlib.new('ripemd160', double_sha256).hexdigest()

    # Variation 6: XOR with constant pattern
    xor_pattern = bytes([0x42] * len(pubkey_bytes))
    xor_pubkey = bytes(a ^ b for a, b in zip(pubkey_bytes, xor_pattern))
    sha256_xor = hashlib.sha256(xor_pubkey).digest()
    variations['xor_0x42_standard'] = hashlib.new('ripemd160', sha256_xor).hexdigest()

    # Variation 7: Remove compression byte (02/03) then hash
    if pubkey_bytes[0] in [0x02, 0x03]:
        uncompressed_like = pubkey_bytes[1:]
        sha256_uncomp = hashlib.sha256(uncompressed_like).digest()
        variations['no_compression_byte'] = hashlib.new('ripemd160', sha256_uncomp).hexdigest()

    # Variation 8: Use uncompressed public key (if we can compute it)
    # This would require elliptic curve math to get the full 65-byte uncompressed key

    # Variation 9: Hash the address string directly (unlikely but worth trying)
    variations['hash_address_string'] = hashlib.new('ripemd160', hashlib.sha256(expected_address.encode()).digest()).hexdigest()

    # Variation 10: Custom byte manipulation
    # Try swapping first and last bytes
    if len(pubkey_bytes) > 1:
        swapped = pubkey_bytes[-1:] + pubkey_bytes[1:-1] + pubkey_bytes[:1]
        sha256_swapped = hashlib.sha256(swapped).digest()
        variations['swap_first_last'] = hashlib.new('ripemd160', sha256_swapped).hexdigest()

    # Variation 11: Bit flipping
    flipped_pubkey = bytes([b ^ 0xFF for b in pubkey_bytes])
    sha256_flipped = hashlib.sha256(flipped_pubkey).digest()
    variations['bit_flipped_standard'] = hashlib.new('ripemd160', sha256_flipped).hexdigest()

    # Variation 12: Middle bytes removed (if pubkey is 33 bytes)
    if len(pubkey_bytes) == 33:
        middle_removed = pubkey_bytes[:16] + pubkey_bytes[17:]
        sha256_middle = hashlib.sha256(middle_removed).digest()
        variations['middle_removed_standard'] = hashlib.new('ripemd160', sha256_middle).hexdigest()

    # Variation 13: Hash the private key (if we had it)
    # This would require the private key, which we don't have for most

    # Variation 14: Custom hash chain
    def custom_hash_chain(data):
        step1 = hashlib.sha256(data).digest()
        step2 = hashlib.new('ripemd160', step1).digest()
        step3 = hashlib.sha256(step2).digest()
        return step3[:20].hex()
    variations['custom_hash_chain'] = custom_hash_chain(pubkey_bytes)

    # Variation 15: Try with different compression bytes
    if pubkey_bytes[0] == 0x02:
        alt_compressed = b'\x03' + pubkey_bytes[1:]
        sha256_alt = hashlib.sha256(alt_compressed).digest()
        variations['alt_compression_03'] = hashlib.new('ripemd160', sha256_alt).hexdigest()
    elif pubkey_bytes[0] == 0x03:
        alt_compressed = b'\x02' + pubkey_bytes[1:]
        sha256_alt = hashlib.sha256(alt_compressed).digest()
        variations['alt_compression_02'] = hashlib.new('ripemd160', sha256_alt).hexdigest()

    # Check each variation
    for method, computed_hash in variations.items():
        if computed_hash == expected_hash160:
            print(f"🎯 FOUND MATCH! Bit {bit_level}: {method}")
            return method

    # No match found
    print(f"❌ No hash method matched for bit {bit_level}")
    print(f"   Expected: {expected_hash160}")
    print(f"   Tried {len(variations)} variations")

    # Show closest matches
    for method, computed_hash in variations.items():
        if computed_hash[:8] == expected_hash160[:8]:
            print(f"   Partial match ({method}): {computed_hash}")

    return None

def test_known_public_keys():
    """Test the bits where we have public keys available"""
    known_bits = [
        (135, '02145d2611c823a396ef6712ce0f712f09b9b4f3135e3e0aa3230fb9b6d08d1e16', '3b6f58a75a54bfd85d1bc6c51180fdc732992326'),
        (140, '031f6a332d3c5c4f2de2378c012f429cd109ba07d69690c6c701b6bb87860d6640', 'ffbb35a7bb9bbe16c1aa2534f7ff11d59c8e3d1a'),
        (145, '03afdda497369e219a2c1c369954a930e4d3740968e5e4352475bcffce3140dae5', '5abf369388deb8072741b4eb43ef10fa9388a729'),
        (150, '03137807790ea7dc6e97901c2bc87411f45ed74a5629315c4e4b03a0a102250c49', 'e08c4d3bc9cf2b3e2cb88de2bfaa4fe8c7aa3f24'),
        (155, '035cd1854cae45391ca4ec428cc7e6c7d9984424b954209a8eea197b9e364c05f6', '6b8b7830f73c5bf9e8beb9f161ad82b3bde992e4')
    ]

    successful_methods = {}

    for bit, pubkey, expected_hash in known_bits:
        print(f"\n--- Testing Bit {bit} ---")
        method = test_hash_variations(pubkey, expected_hash, "", bit)
        if method:
            successful_methods[bit] = method

    return successful_methods

def analyze_pattern_across_bits():
    """Look for patterns in the hash160 values themselves"""
    print("\n--- Analyzing Hash160 Patterns ---")

    # Check if hash160 values follow any pattern
    for bit in [71, 72, 73, 74, 76]:
        hash160 = puzzle_data[puzzle_data['bits'] == bit]['hash160_compressed'].values[0]
        print(f"Bit {bit}: {hash160}")

    # Check for common prefixes/suffixes
    print("\nFirst 8 chars of hash160:")
    for bit in [71, 72, 73, 74, 76]:
        hash160 = puzzle_data[puzzle_data['bits'] == bit]['hash160_compressed'].values[0]
        print(f"Bit {bit}: {hash160[:8]}")

# Run the tests
print("🔍 Testing Known Public Keys...")
successful_methods = test_known_public_keys()

if successful_methods:
    print(f"\n🎉 SUCCESS! Found methods for bits: {list(successful_methods.keys())}")
    for bit, method in successful_methods.items():
        print(f"  Bit {bit}: {method}")
else:
    print("\n❌ No methods found in known bits. Running pattern analysis...")
    analyze_pattern_across_bits()

# Additional exotic variations
def test_exotic_variations():
    print("\n🔍 Testing Exotic Variations for Bit 135")

    pubkey_hex = '02145d2611c823a396ef6712ce0f712f09b9b4f3135e3e0aa3230fb9b6d08d1e16'
    expected_hash160 = '3b6f58a75a54bfd85d1bc6c51180fdc732992326'
    pubkey_bytes = bytes.fromhex(pubkey_hex)

    # Test 13: Try different XOR patterns
    xor_patterns = [
        bytes([0x00] * len(pubkey_bytes)),  # No change
        bytes([0xFF] * len(pubkey_bytes)),  # Same as bit flip
        bytes([0x13] * len(pubkey_bytes)),  # Random pattern
        bytes([i % 256 for i in range(len(pubkey_bytes))]),  # Sequential
    ]

    for i, pattern in enumerate(xor_patterns):
        xor_pubkey = bytes(a ^ b for a, b in zip(pubkey_bytes, pattern))
        sha256_xor = hashlib.sha256(xor_pubkey).digest()
        xor_result = hashlib.new('ripemd160', sha256_xor).hexdigest()
        if xor_result == expected_hash160:
            print(f"🎯 XOR Pattern {i} MATCH: {xor_result}")
        else:
            print(f"   XOR Pattern {i}: {xor_result}")

    # Test 14: Try byte swapping variations
    if len(pubkey_bytes) == 33:
        # Swap first and last
        swapped = pubkey_bytes[-1:] + pubkey_bytes[1:-1] + pubkey_bytes[:1]
        sha256_swap = hashlib.sha256(swapped).digest()
        swap_result = hashlib.new('ripemd160', sha256_swap).hexdigest()
        print(f"14. First/last swapped: {swap_result}")
        print(f"    Match: {swap_result == expected_hash160}")

        # Reverse entire key
        reversed_full = pubkey_bytes[::-1]
        sha256_rev_full = hashlib.sha256(reversed_full).digest()
        rev_full_result = hashlib.new('ripemd160', sha256_rev_full).hexdigest()
        print(f"15. Fully reversed: {rev_full_result}")
        print(f"    Match: {rev_full_result == expected_hash160}")

    # Test 16: Try hashing the hash160 of standard method again
    standard_hash = hashlib.new('ripemd160', hashlib.sha256(pubkey_bytes).digest()).digest()
    double_hash160 = hashlib.new('ripemd160', hashlib.sha256(standard_hash).digest()).hexdigest()
    print(f"16. Double hash160: {double_hash160}")
    print(f"    Match: {double_hash160 == expected_hash160}")

# Run exotic tests
test_exotic_variations()
