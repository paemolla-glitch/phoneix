import hashlib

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

# Test for bit 74
hash160 = bytes.fromhex('9f1adb20baeacc38b3f49f3df6906a0e48f2df3d')
address = base58check(0, hash160)
print(f"Computed address for bit 74: {address}")
print(f"Expected address: 1FWGcVDK3JGzCC3WtkYetULPszMaK2Jksv")
