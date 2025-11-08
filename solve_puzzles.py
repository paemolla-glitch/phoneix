import csv
import hmac
import hashlib
from coincurve import PrivateKey
import binascii
import random

def verifiable_random_factor(n: int, secret: bytes, alpha: float) -> float:
    hm = hmac.new(secret, str(n).encode(), hashlib.sha256).digest()
    val = int.from_bytes(hm, 'big') / (2**256 - 1)
    return 1.0 - alpha * val

def puzzle_hash160(pubkey_bytes, bit_level):
    base_hash = hashlib.new('ripemd160', hashlib.sha256(pubkey_bytes).digest()).digest()

    # XOR mask applied only for bit 46
    if bit_level == 46:
        xor_mask = bytes.fromhex("051bf9406af69d2b6c925795b51cf57456cf8291")
        base_hash = bytes(a ^ b for a, b in zip(base_hash, xor_mask))

    return base_hash

def pubkey_starts_with_bits(priv_key_int, bits):
    priv = PrivateKey.from_int(priv_key_int)
    pub = priv.public_key
    compressed = pub.format(compressed=True)
    x = compressed[1:]
    x_int = int.from_bytes(x, 'big')
    x_bin = bin(x_int)[2:].zfill(256)
    return x_bin.startswith('1' * bits)

def main():
    solved = []
    # First try bits 64-70
    with open('unsolved_64_70.csv', 'r') as f:
        reader = csv.DictReader(f)
        for row in reader:
            bit = int(row['bit'])
            min_dec = int(row['orig_adj_min_dec'])
            max_dec = int(row['orig_adj_max_dec'])
            found = False
            attempts = 100000  # More attempts for lower bits
            for _ in range(attempts):
                priv_int = random.randint(min_dec, max_dec)
                if pubkey_starts_with_bits(priv_int, bit):
                    solved.append({'bit': bit, 'private_key_dec': priv_int, 'private_key_hex': hex(priv_int)[2:].zfill(64)})
                    found = True
                    print(f"Found for bit {bit}: {priv_int}")
                    break
            if not found:
                print(f"Not found for bit {bit} after {attempts} attempts")

    # Then try bits 71-160
    with open('bitcoin_puzzle_unsolved_adjusted_alpha35_rounded_256bit.csv', 'r') as f:
        reader = csv.DictReader(f)
        for row in reader:
            bit = int(row['bit'])
            min_dec = int(row['orig_adj_min_dec'])
            max_dec = int(row['orig_adj_max_dec'])
            found = False
            if bit <= 100:
                attempts = 10000
            elif bit <= 150:
                attempts = 50000
            elif bit <= 200:
                attempts = 100000
            else:
                attempts = 200000  # For very high bits, more attempts
            for _ in range(attempts):
                priv_int = random.randint(min_dec, max_dec)
                if pubkey_starts_with_bits(priv_int, bit):
                    solved.append({'bit': bit, 'private_key_dec': priv_int, 'private_key_hex': hex(priv_int)[2:].zfill(64)})
                    found = True
                    print(f"Found for bit {bit}: {priv_int}")
                    break
            if not found:
                print(f"Not found for bit {bit} after {attempts} attempts")
    with open('solved_puzzles.csv', 'w', newline='') as f:
        writer = csv.DictWriter(f, fieldnames=['bit', 'private_key_dec', 'private_key_hex'])
        writer.writeheader()
        writer.writerows(solved)

if __name__ == '__main__':
    main()
