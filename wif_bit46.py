import hashlib

priv_hex = '00000000000000000000000000000000000000000000000000000000002ec18388d544'
priv_bytes = bytes.fromhex(priv_hex)

# Add version byte (0x80 for mainnet) and compression flag (0x01)
extended_key = b'\x80' + priv_bytes + b'\x01'

# Compute checksum
checksum = hashlib.sha256(hashlib.sha256(extended_key).digest()).digest()[:4]

# Final data to encode
wif_data = extended_key + checksum

# Base58 encode
def base58encode(data):
    alphabet = '123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz'
    val = int.from_bytes(data, 'big')
    result = ''
    while val > 0:
        val, idx = divmod(val, 58)
        result = alphabet[idx] + result
    # Handle leading zeros
    for byte in data:
        if byte == 0:
            result = '1' + result
        else:
            break
    return result

wif = base58encode(wif_data)
print('WIF:', wif)
