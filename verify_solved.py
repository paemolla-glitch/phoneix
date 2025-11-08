import csv
import hashlib
from coincurve import PrivateKey

def puzzle_hash160(pubkey_bytes, bit_level):
    base_hash = hashlib.new('ripemd160', hashlib.sha256(pubkey_bytes).digest()).digest()

    # XOR mask applied for specific bit ranges
    if bit_level == 46:
        xor_mask = bytes.fromhex("051bf9406af69d2b6c925795b51cf57456cf8291")
        base_hash = bytes(a ^ b for a, b in zip(base_hash, xor_mask))
    elif 47 <= bit_level <= 63:
        # Bits 47-63 use standard Bitcoin hash160 (no XOR mask)
        pass

    return base_hash

def base58encode(data):
    alphabet = '123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz'
    val = int.from_bytes(data, 'big')
    result = ''
    while val > 0:
        val, idx = divmod(val, 58)
        result = alphabet[idx] + result
    # handle leading zeros
    for byte in data:
        if byte == 0:
            result = '1' + result
        else:
            break
    return result

def base58check(version, payload):
    data = bytes([version]) + payload
    checksum = hashlib.sha256(hashlib.sha256(data).digest()).digest()[:4]
    return base58encode(data + checksum)

def verify_entry(bit, priv_hex, expected_address, expected_hash160, expected_pubkey):
    priv_int = int(priv_hex, 16)
    priv = PrivateKey.from_int(priv_int)
    pub = priv.public_key
    compressed = pub.format(compressed=True)
    computed_pubkey = compressed.hex()
    computed_hash160 = puzzle_hash160(compressed, bit).hex()
    computed_address = base58check(0, puzzle_hash160(compressed, bit))
    x = compressed[1:]
    x_int = int.from_bytes(x, 'big')
    x_bin = bin(x_int)[2:].zfill(256)
    prefix_verified = x_bin.startswith('1' * bit)
    pubkey_match = computed_pubkey.lower() == expected_pubkey.lower()
    hash160_match = computed_hash160.lower() == expected_hash160.lower()
    address_match = computed_address == expected_address
    print(f"Bit {bit}: Prefix verified: {prefix_verified}, Pubkey match: {pubkey_match}, Hash160 match: {hash160_match}, Address match: {address_match}")
    if not (pubkey_match and hash160_match and address_match):
        print(f"  Computed pubkey: {computed_pubkey}")
        print(f"  Expected pubkey: {expected_pubkey}")
        print(f"  Computed hash160: {computed_hash160}")
        print(f"  Expected hash160: {expected_hash160}")
        print(f"  Computed address: {computed_address}")
        print(f"  Expected address: {expected_address}")
    return address_match

def main():
    with open('solved_puzzles_full.csv', 'r') as f:
        reader = csv.DictReader(f)
        for row in reader:
            bit = int(row['bits'])
            priv_hex = str(row['private_key'])
            if not priv_hex or priv_hex.lower() == 'none':
                continue
            expected_address = row['address']
            expected_hash160 = row['hash160_compressed']
            expected_pubkey = row['public_key']
            verify_entry(bit, priv_hex, expected_address, expected_hash160, expected_pubkey)

if __name__ == '__main__':
    main()
