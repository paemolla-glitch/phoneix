import csv
import hashlib
import hmac
from coincurve import PrivateKey, PublicKey
import binascii

def base58encode(data):
    alphabet = '123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz'
    val = int.from_bytes(data, 'big')
    result = ''
    while val > 0:
        val, idx = divmod(val, 58)
        result = alphabet[idx] + result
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

def convert_bits(data, from_bits, to_bits, pad=True):
    acc = 0
    bits = 0
    ret = []
    maxv = (1 << to_bits) - 1
    max_acc = (1 << (from_bits + to_bits - 1)) - 1
    for value in data:
        if value < 0 or (value >> from_bits):
            return None
        acc = ((acc << from_bits) | value) & max_acc
        bits += from_bits
        while bits >= to_bits:
            bits -= to_bits
            ret.append((acc >> bits) & maxv)
    if pad:
        if bits:
            ret.append((acc << (to_bits - bits)) & maxv)
    elif bits >= from_bits or ((acc << (to_bits - bits)) & maxv):
        return None
    return ret

def bech32_polymod(values):
    generator = [0x3b6a57b2, 0x26508e6d, 0x1ea119fa, 0x3d4233dd, 0x2a1462b3]
    chk = 1
    for value in values:
        top = chk >> 25
        chk = (chk & 0x1ffffff) << 5 ^ value
        for i in range(5):
            chk ^= generator[i] if ((top >> i) & 1) else 0
    return chk

def bech32_hrp_expand(hrp):
    return [ord(x) >> 5 for x in hrp] + [0] + [ord(x) & 31 for x in hrp]

def bech32_create_checksum(hrp, data, bech32m=False):
    values = bech32_hrp_expand(hrp) + data
    const = 0x2bc830a3 if bech32m else 1
    polymod = bech32_polymod(values + [0, 0, 0, 0, 0, 0]) ^ const
    return [(polymod >> 5 * (5 - i)) & 31 for i in range(6)]

def bech32_encode(hrp, data, bech32m=False):
    checksum = bech32_create_checksum(hrp, data, bech32m)
    combined = data + checksum
    alphabet = 'qpzry9x8gf2tvdw0s3jn54khce6mua7l'
    return hrp + '1' + ''.join(alphabet[d] for d in combined)

def compute_addresses(priv_hex):
    priv_int = int(priv_hex, 16)
    priv = PrivateKey.from_int(priv_int)
    pub = priv.public_key
    compressed = pub.format(compressed=True)
    uncompressed = pub.format(compressed=False)

    # P2PKH (legacy)
    hash160 = hashlib.new('ripemd160', hashlib.sha256(compressed).digest()).digest()
    p2pkh = base58check(0x00, hash160)

    # P2SH-P2WPKH
    redeem_script = b'\x00\x14' + hash160
    script_hash160 = hashlib.new('ripemd160', hashlib.sha256(redeem_script).digest()).digest()
    p2sh = base58check(0x05, script_hash160)

    # P2WPKH (Bech32)
    p2wpkh_data = convert_bits([0] + list(hash160), 8, 5)
    p2wpkh = bech32_encode('bc', p2wpkh_data)

    # P2TR (Taproot) - single key
    try:
        import ecdsa
        from ecdsa import VerifyingKey
        internal_vk = VerifyingKey.from_string(compressed, curve=ecdsa.SECP256k1)
        internal_point = internal_vk.pubkey.point
        tweak_hash = hashlib.sha256(compressed[1:] + b'\x00').digest()  # x-only
        tweak_int = int.from_bytes(tweak_hash, 'big')
        sk = ecdsa.SigningKey.from_secret_exponent(tweak_int, curve=ecdsa.SECP256k1)
        tweak_point = sk.verifying_key.pubkey.point
        sum_point = internal_point + tweak_point
        tweaked_x = sum_point.x()
        p2tr_data = [1] + convert_bits(list(tweaked_x.to_bytes(32, 'big')), 8, 5)
        p2tr = bech32_encode('bc', p2tr_data, bech32m=True)
    except ImportError:
        p2tr = "ecdsa not installed"
    except Exception as e:
        p2tr = f"Error: {str(e)}"

    return p2pkh, p2sh, p2wpkh, p2tr

def main():
    with open('solved_puzzles_full.csv', 'r') as f:
        reader = csv.DictReader(f)
        rows = list(reader)

    new_rows = []
    for row in rows:
        priv_hex = row['private_key']
        if priv_hex:  # Skip empty
            p2pkh, p2sh, p2wpkh, p2tr = compute_addresses(priv_hex)
            new_row = row.copy()
            new_row['p2pkh_address'] = p2pkh
            new_row['p2sh_address'] = p2sh
            new_row['p2wpkh_address'] = p2wpkh
            new_row['p2tr_address'] = p2tr
            new_rows.append(new_row)

    with open('all_addresses.csv', 'w', newline='') as f:
        if new_rows:
            writer = csv.DictWriter(f, fieldnames=new_rows[0].keys())
            writer.writeheader()
            writer.writerows(new_rows)

if __name__ == '__main__':
    main()
