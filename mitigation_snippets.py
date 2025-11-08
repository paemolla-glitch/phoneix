
# Mitigation snippets (Python)
import hmac, hashlib, math, secrets
from typing import Tuple

def verifiable_random_factor(n: int, secret: bytes, alpha: float) -> float:
    # Use HMAC-SHA256(secret||n) as a pseudo-random but verifiable source.
    hm = hmac.new(secret, str(n).encode(), hashlib.sha256).digest()
    val = int.from_bytes(hm, 'big') / (2**256 - 1)
    # map val in [0,1] to factor range [1-alpha, 1]
    return 1.0 - alpha * val

def clamp_factor(f: float, min_factor: float=0.01) -> float:
    return max(min_factor, min(1.0, f))

def add_jitter(f: float, n: int, secret: bytes, jitter_range: float=0.01) -> float:
    # produce small signed jitter in [-jitter_range, jitter_range], via HMAC
    hm = hmac.new(secret, (str(n)+':jitter').encode(), hashlib.sha256).digest()
    val = int.from_bytes(hm, 'big') / (2**256 - 1)
    signed = (val - 0.5) * 2.0 * jitter_range
    return clamp_factor(f + signed, min_factor=0.01)

# Example parameter attestation using ECDSA (pseudo)
# In practice, use well-established libs (cryptography, ecdsa)
def sign_parameters(params_bytes: bytes, private_key) -> bytes:
    # placeholder: sign params using private key (implementation depends on lib)
    raise NotImplementedError("Use cryptography.hazmat.primitives.asymmetric.ec to sign")

def verify_parameters(params_bytes: bytes, signature: bytes, public_key) -> bool:
    raise NotImplementedError("Use cryptography lib to verify ECDSA signatures")
