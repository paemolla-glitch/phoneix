"""
Utility functions for Bitcoin cryptographic operations.
Includes hash160, base58 encoding, key derivation, and address generation.
"""

import hashlib
import logging
from typing import Optional, Union

logger = logging.getLogger(__name__)

# Try to import coincurve (faster) or fallback to ecdsa
try:
    import coincurve
    CRYPTO_BACKEND = 'coincurve'
    logger.info("Using coincurve for cryptographic operations")
except ImportError:
    try:
        import ecdsa
        from ecdsa import SECP256k1
        CRYPTO_BACKEND = 'ecdsa'
        logger.warning("coincurve not available, using ecdsa (slower)")
    except ImportError:
        CRYPTO_BACKEND = None
        logger.error("No cryptographic library available! Install coincurve or ecdsa")


# Base58 alphabet
BASE58_ALPHABET = '123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz'


def hash160(data: bytes) -> bytes:
    """
    Perform RIPEMD-160(SHA-256(data)) - Bitcoin's hash160.

    Args:
        data: Input data (typically a public key)

    Returns:
        20-byte hash160 result
    """
    sha256_hash = hashlib.sha256(data).digest()
    ripemd160_hash = hashlib.new('ripemd160', sha256_hash).digest()
    return ripemd160_hash


def base58_encode(data: bytes) -> str:
    """
    Encode bytes to base58 string.

    Args:
        data: Bytes to encode

    Returns:
        Base58 encoded string
    """
    # Convert bytes to integer
    num = int.from_bytes(data, byteorder='big')

    # Encode to base58
    encoded = ''
    while num > 0:
        num, remainder = divmod(num, 58)
        encoded = BASE58_ALPHABET[remainder] + encoded

    # Add '1' for each leading zero byte
    for byte in data:
        if byte == 0:
            encoded = '1' + encoded
        else:
            break

    return encoded


def base58_decode(encoded: str) -> bytes:
    """
    Decode base58 string to bytes.

    Args:
        encoded: Base58 encoded string

    Returns:
        Decoded bytes
    """
    # Decode from base58 to integer
    num = 0
    for char in encoded:
        num = num * 58 + BASE58_ALPHABET.index(char)

    # Convert integer to bytes
    combined = num.to_bytes(25, byteorder='big')

    # Count leading '1's
    leading_zeros = len(encoded) - len(encoded.lstrip('1'))

    # Add leading zero bytes
    return b'\x00' * leading_zeros + combined.lstrip(b'\x00')


def base58_check_encode(payload: bytes, version: bytes = b'\x00') -> str:
    """
    Encode data with version byte and checksum using Base58Check.

    Args:
        payload: Data to encode (typically hash160)
        version: Version byte (0x00 for Bitcoin mainnet P2PKH)

    Returns:
        Base58Check encoded string (Bitcoin address)
    """
    # Prepend version byte
    versioned_payload = version + payload

    # Calculate checksum (first 4 bytes of double SHA-256)
    checksum = hashlib.sha256(hashlib.sha256(versioned_payload).digest()).digest()[:4]

    # Concatenate and encode
    full_payload = versioned_payload + checksum

    return base58_encode(full_payload)


def base58_check_decode(address: str) -> tuple[bytes, bytes]:
    """
    Decode Base58Check encoded address.

    Args:
        address: Base58Check encoded address

    Returns:
        Tuple of (version_byte, payload)

    Raises:
        ValueError: If checksum is invalid
    """
    decoded = base58_decode(address)

    # Extract components
    version = decoded[:1]
    payload = decoded[1:-4]
    checksum = decoded[-4:]

    # Verify checksum
    versioned_payload = version + payload
    calculated_checksum = hashlib.sha256(hashlib.sha256(versioned_payload).digest()).digest()[:4]

    if checksum != calculated_checksum:
        raise ValueError("Invalid checksum")

    return version, payload


def private_key_to_public_key(private_key: Union[int, bytes], compressed: bool = True) -> bytes:
    """
    Derive public key from private key.

    Args:
        private_key: Private key as integer or bytes
        compressed: Whether to return compressed public key

    Returns:
        Public key bytes (compressed or uncompressed)

    Raises:
        RuntimeError: If no cryptographic library is available
    """
    if CRYPTO_BACKEND is None:
        raise RuntimeError("No cryptographic library available")

    # Convert to integer if bytes
    if isinstance(private_key, bytes):
        private_key = int.from_bytes(private_key, byteorder='big')

    if CRYPTO_BACKEND == 'coincurve':
        # Use coincurve (faster)
        try:
            priv_key = coincurve.PrivateKey.from_int(private_key)
            pub_key = priv_key.public_key
            return pub_key.format(compressed=compressed)
        except Exception as e:
            logger.error(f"Error deriving public key with coincurve: {e}")
            raise

    elif CRYPTO_BACKEND == 'ecdsa':
        # Use ecdsa (fallback)
        try:
            # Convert private key to bytes (32 bytes)
            private_key_bytes = private_key.to_bytes(32, byteorder='big')

            # Create signing key
            signing_key = ecdsa.SigningKey.from_string(private_key_bytes, curve=SECP256k1)
            verifying_key = signing_key.get_verifying_key()

            # Get public key point
            point = verifying_key.pubkey.point

            if compressed:
                # Compressed format: 02/03 + x coordinate
                prefix = b'\x02' if point.y() % 2 == 0 else b'\x03'
                x_bytes = point.x().to_bytes(32, byteorder='big')
                return prefix + x_bytes
            else:
                # Uncompressed format: 04 + x + y
                return b'\x04' + verifying_key.to_string()

        except Exception as e:
            logger.error(f"Error deriving public key with ecdsa: {e}")
            raise


def public_key_to_address(public_key: bytes, version: bytes = b'\x00') -> str:
    """
    Convert public key to Bitcoin address.

    Args:
        public_key: Public key bytes (compressed or uncompressed)
        version: Version byte (0x00 for mainnet P2PKH)

    Returns:
        Bitcoin address
    """
    # Calculate hash160
    h160 = hash160(public_key)

    # Encode as Base58Check
    return base58_check_encode(h160, version)


def private_key_to_address(private_key: Union[int, bytes],
                           compressed: bool = True,
                           version: bytes = b'\x00') -> str:
    """
    Convert private key directly to Bitcoin address.

    Args:
        private_key: Private key as integer or bytes
        compressed: Whether to use compressed public key
        version: Version byte (0x00 for mainnet P2PKH)

    Returns:
        Bitcoin address
    """
    # Derive public key
    public_key = private_key_to_public_key(private_key, compressed)

    # Convert to address
    return public_key_to_address(public_key, version)


def apply_xor_mask(hash160_bytes: bytes, mask_hex: str) -> bytes:
    """
    Apply XOR mask to hash160 (used for puzzle 46).

    Args:
        hash160_bytes: Original hash160 bytes
        mask_hex: Mask in hex string format

    Returns:
        XOR'd hash160 bytes
    """
    mask_bytes = bytes.fromhex(mask_hex)

    if len(hash160_bytes) != len(mask_bytes):
        raise ValueError(f"Hash160 and mask lengths don't match: {len(hash160_bytes)} vs {len(mask_bytes)}")

    return bytes(a ^ b for a, b in zip(hash160_bytes, mask_bytes))


def private_key_to_wif(private_key: Union[int, bytes],
                      compressed: bool = True,
                      testnet: bool = False) -> str:
    """
    Convert private key to Wallet Import Format (WIF).

    Args:
        private_key: Private key as integer or bytes
        compressed: Whether to use compressed format
        testnet: Whether to use testnet version byte

    Returns:
        WIF encoded private key
    """
    # Convert to bytes if integer
    if isinstance(private_key, int):
        private_key_bytes = private_key.to_bytes(32, byteorder='big')
    else:
        private_key_bytes = private_key

    # Version byte (0x80 for mainnet, 0xef for testnet)
    version = b'\xef' if testnet else b'\x80'

    # Add compression flag if compressed
    payload = private_key_bytes + (b'\x01' if compressed else b'')

    return base58_check_encode(payload, version)


def wif_to_private_key(wif: str) -> tuple[int, bool]:
    """
    Convert WIF to private key.

    Args:
        wif: WIF encoded private key

    Returns:
        Tuple of (private_key_int, compressed)
    """
    version, payload = base58_check_decode(wif)

    # Check version byte
    if version not in (b'\x80', b'\xef'):
        raise ValueError(f"Invalid WIF version byte: {version.hex()}")

    # Check if compressed
    if len(payload) == 33 and payload[-1] == 0x01:
        compressed = True
        private_key_bytes = payload[:-1]
    elif len(payload) == 32:
        compressed = False
        private_key_bytes = payload
    else:
        raise ValueError(f"Invalid WIF payload length: {len(payload)}")

    private_key_int = int.from_bytes(private_key_bytes, byteorder='big')

    return private_key_int, compressed


def validate_private_key(private_key: int) -> bool:
    """
    Validate that private key is in valid range.

    Args:
        private_key: Private key as integer

    Returns:
        True if valid, False otherwise
    """
    # Bitcoin's curve order (secp256k1)
    N = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141

    return 0 < private_key < N


def int_to_hex(value: int, length: int = 64) -> str:
    """
    Convert integer to hex string with padding.

    Args:
        value: Integer value
        length: Desired hex string length (default 64 for 256-bit)

    Returns:
        Hex string
    """
    return f'{value:0{length}x}'


def hex_to_int(hex_str: str) -> int:
    """
    Convert hex string to integer.

    Args:
        hex_str: Hex string

    Returns:
        Integer value
    """
    return int(hex_str, 16)


def format_private_key(private_key: int) -> dict:
    """
    Format private key in multiple representations.

    Args:
        private_key: Private key as integer

    Returns:
        Dictionary with different formats
    """
    return {
        'decimal': str(private_key),
        'hex': int_to_hex(private_key),
        'wif_compressed': private_key_to_wif(private_key, compressed=True),
        'wif_uncompressed': private_key_to_wif(private_key, compressed=False),
    }


def get_crypto_backend() -> Optional[str]:
    """
    Get the current cryptographic backend.

    Returns:
        Backend name ('coincurve', 'ecdsa', or None)
    """
    return CRYPTO_BACKEND


def benchmark_key_generation(iterations: int = 1000) -> float:
    """
    Benchmark key generation performance.

    Args:
        iterations: Number of iterations to test

    Returns:
        Keys per second
    """
    import time

    if CRYPTO_BACKEND is None:
        logger.error("No cryptographic backend available")
        return 0.0

    start_time = time.time()

    for i in range(1, iterations + 1):
        _ = private_key_to_public_key(i)

    elapsed = time.time() - start_time
    keys_per_second = iterations / elapsed

    logger.info(f"Benchmark: {keys_per_second:.2f} keys/second ({CRYPTO_BACKEND})")

    return keys_per_second
