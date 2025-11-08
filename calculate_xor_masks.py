import hashlib
from coincurve import PrivateKey

def standard_hash160(pubkey_bytes):
    """Compute standard Bitcoin hash160"""
    return hashlib.new('ripemd160', hashlib.sha256(pubkey_bytes).digest()).digest()

def calculate_xor_mask(bit, pubkey_hex, expected_hash160_hex):
    """Calculate the XOR mask needed for a specific bit"""
    pubkey_bytes = bytes.fromhex(pubkey_hex)
    standard = standard_hash160(pubkey_bytes)
    expected = bytes.fromhex(expected_hash160_hex)

    # XOR mask = expected XOR standard
    xor_mask = bytes(a ^ b for a, b in zip(expected, standard))

    print(f"Bit {bit}:")
    print(f"  Standard hash160: {standard.hex()}")
    print(f"  Expected hash160: {expected_hash160_hex}")
    print(f"  XOR mask:         {xor_mask.hex()}")
    print()

    return xor_mask.hex()

# Known solved bits with their data
solved_bits = [
    (46, '03fd5487722d2576cb6d7081426b66a3e2986c1ce8358d479063fb5f2bb6dd5849', '9f1adb20baeacc38b3f49f3df6906a0e48f2df3d'),
    (47, '023a12bd3caf0b0f77bf4eea8e7a40dbe27932bf80b19ac72f5f5a64925a594196', 'f828005d41b0f4fed4c8dca3b06011072cfb07d4'),
    (48, '0291bee5cf4b14c291c650732faa166040e4c18a14731f9a930c1e87d3ec12debb', '8661cb56d9df0a61f01328b55af7e56a3fe7a2b2'),
    (49, '02591d682c3da4a2a698633bf5751738b67c343285ebdc3492645cb44658911484', '0d2f533966c6578e1111978ca698f8add7fffdf3'),
    (50, '03f46f41027bbf44fafd6b059091b900dad41e6845b2241dc3254c7cdd3c5a16c6', 'de081b76f840e462fa2cdf360173dfaf4a976a47'),
    (51, '028c6c67bef9e9eebe6a513272e50c230f0f91ed560c37bc9b033241ff6c3be78f', 'ef6419cffd7fad7027994354eb8efae223c2dbe7'),
    (52, '0374c33bd548ef02667d61341892134fcf216640bc2201ae61928cd0874f6314a7', '36af659edbe94453f6344e920d143f1778653ae7'),
    (53, '020faaf5f3afe58300a335874c80681cf66933e2a7aeb28387c0d28bb048bc6349', '2f4870ef54fa4b048c1365d42594cc7d3d269551'),
    (54, '034af4b81f8c450c2c870ce1df184aff1297e5fcd54944d98d81e1a545ffb22596', 'cb66763cf7fde659869ae7f06884d9a0f879a092'),
    (55, '0385a30d8413af4f8f9e6312400f2d194fe14f02e719b24c3f83bf1fd233a8f963', 'db53d9bbd1f3a83b094eeca7dd970bd85b492fa2'),
    (56, '033f2db2074e3217b3e5ee305301eeebb1160c4fa1e993ee280112f6348637999a', '48214c5969ae9f43f75070cea1e2cb41d5bdcccd'),
    (57, '02a521a07e98f78b03fc1e039bc3a51408cd73119b5eb116e583fe57dc8db07aea', '328660ef43f66abe2653fa178452a5dfc594c2a1'),
    (58, '0311569442e870326ceec0de24eb5478c19e146ecd9d15e4666440f2f638875f42', '8c2a6071f89c90c4dab5ab295d7729d1b54ea60f'),
    (59, '0241267d2d7ee1a8e76f8d1546d0d30aefb2892d231cee0dde7776daf9f8021485', 'b14ed3146f5b2c9bde1703deae9ef33af8110210'),
    (60, '0348e843dc5b1bd246e6309b4924b81543d02b16c8083df973a89ce2c7eb89a10d', 'cdf8e5c7503a9d22642e3ecfc87817672787b9c5'),
    (61, '0249a43860d115143c35c09454863d6f82a95e47c1162fb9b2ebe0186eb26f453f', '68133e19b2dfb9034edf9830a200cfdf38c90cbd'),
    (62, '03231a67e424caf7d01a00d5cd49b0464942255b8e48766f96602bdfa4ea14fea8', 'e26646db84b0602f32b34b5a62ca3cae1f91b779'),
    (63, '0365ec2994b8cc0a20d40dd69edfe55ca32a54bcbbaa6b0ddcff36049301a54579', 'ef58afb697b094423ce90721fbb19a359ef7c50e')
]

print("Calculating XOR masks for bits 46-63:")
print("=" * 50)

masks = {}
for bit, pubkey, expected_hash in solved_bits:
    mask = calculate_xor_mask(bit, pubkey, expected_hash)
    masks[bit] = mask

print("Summary of XOR masks:")
print("=" * 30)
for bit in sorted(masks.keys()):
    print(f"Bit {bit}: {masks[bit]}")

# Check if there's a pattern
print("\nPattern analysis:")
print("=" * 20)
bit_46_mask = masks[46]
print(f"Bit 46 mask: {bit_46_mask}")

# Check if 47-63 use the same mask
same_mask_bits = []
different_mask_bits = []

for bit in range(47, 64):
    if masks[bit] == masks[47]:  # Use bit 47 as reference
        same_mask_bits.append(bit)
    else:
        different_mask_bits.append(bit)

print(f"Bits with same mask as bit 47: {same_mask_bits}")
print(f"Bits with different masks: {different_mask_bits}")

# Show the common mask for 47-63
if same_mask_bits:
    common_mask = masks[47]
    print(f"Common mask for bits 47-63: {common_mask}")
