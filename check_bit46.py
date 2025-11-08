from coincurve import PrivateKey
import hashlib

priv_hex = '00000000000000000000000000000000000000000000000000000000002ec18388d544'
priv_int = int(priv_hex, 16)
priv = PrivateKey.from_int(priv_int)
pub = priv.public_key
compressed = pub.format(compressed=True)
print('Pubkey:', compressed.hex())

# Compute hash160 with XOR mask for bit 46
base_hash = hashlib.new('ripemd160', hashlib.sha256(compressed).digest()).digest()
xor_mask = bytes.fromhex('051bf9406af69d2b6c925795b51cf57456cf8291')
final_hash = bytes(a ^ b for a, b in zip(base_hash, xor_mask))
print('Hash160:', final_hash.hex())

# Compute address
data = b'\x00' + final_hash
checksum = hashlib.sha256(hashlib.sha256(data).digest()).digest()[:4]
final_data = data + checksum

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

print('Address:', base58encode(final_data))
print('Private key:', priv_hex)
