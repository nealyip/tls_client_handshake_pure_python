"""
TLS 1.3 key_share named groups (RFC 8446 §4.2.8).

Each group class knows how to:
  * generate()            -> a client-side private state for one KeyShareEntry
  * state.key_exchange    -> the bytes sent in the ClientHello key_share entry
  * state.exchange(bytes) -> the shared secret, given the server's key_exchange

Supported groups:
  x25519          (0x001D)  classic ECDHE
  X25519MLKEM768  (0x11EC)  post-quantum hybrid, draft-ietf-tls-ecdhe-mlkem

X25519MLKEM768 wire format (the ML-KEM part comes FIRST for this group):
  client key_exchange = ML-KEM-768 encapsulation key (1184) || X25519 public (32)  = 1216 bytes
  server key_exchange = ML-KEM-768 ciphertext       (1088) || X25519 public (32)  = 1120 bytes
  shared secret       = ML-KEM-768 shared secret    (32)   || X25519 shared (32)  =   64 bytes

The 64-byte concatenation is fed into the key schedule exactly like an ECDHE
secret: Handshake Secret = HKDF-Extract(derived, shared_secret).
"""

from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey, X25519PublicKey


class _X25519State:
    def __init__(self):
        self._private = X25519PrivateKey.generate()
        self.key_exchange = self._private.public_key().public_bytes_raw()

    def exchange(self, server_key_exchange: bytes) -> bytes:
        if len(server_key_exchange) != 32:
            raise ValueError(f'x25519 key_share must be 32 bytes, got {len(server_key_exchange)}')
        return self._private.exchange(X25519PublicKey.from_public_bytes(server_key_exchange))


class _X25519MLKEM768State:
    MLKEM_EK_LEN = 1184
    MLKEM_CT_LEN = 1088
    X25519_LEN = 32

    def __init__(self):
        from cryptography.hazmat.primitives.asymmetric.mlkem import MLKEM768PrivateKey
        self._mlkem = MLKEM768PrivateKey.generate()
        self._x25519 = X25519PrivateKey.generate()
        self.key_exchange = (self._mlkem.public_key().public_bytes_raw()
                             + self._x25519.public_key().public_bytes_raw())
        # Kept for debug output: the two halves of the last computed shared secret
        self.mlkem_shared_secret = None
        self.x25519_shared_secret = None

    def exchange(self, server_key_exchange: bytes) -> bytes:
        expected = self.MLKEM_CT_LEN + self.X25519_LEN
        if len(server_key_exchange) != expected:
            raise ValueError(f'X25519MLKEM768 key_share must be {expected} bytes, '
                             f'got {len(server_key_exchange)}')
        ciphertext = server_key_exchange[:self.MLKEM_CT_LEN]
        server_x25519 = server_key_exchange[self.MLKEM_CT_LEN:]
        self.mlkem_shared_secret = self._mlkem.decapsulate(ciphertext)
        self.x25519_shared_secret = self._x25519.exchange(X25519PublicKey.from_public_bytes(server_x25519))
        return self.mlkem_shared_secret + self.x25519_shared_secret


class NamedGroup:
    code = b''
    name = ''
    _state_class = None

    @classmethod
    def generate(cls):
        return cls._state_class()


class X25519Group(NamedGroup):
    code = b'\x00\x1d'
    name = 'x25519'
    _state_class = _X25519State


class X25519MLKEM768Group(NamedGroup):
    code = b'\x11\xec'
    name = 'x25519mlkem768'
    _state_class = _X25519MLKEM768State


GROUPS = {g.name: g for g in (X25519MLKEM768Group, X25519Group)}


def get_by_code(code: bytes):
    return next((g for g in GROUPS.values() if g.code == code), None)


def mlkem_available() -> bool:
    """ML-KEM needs cryptography >= 48 built against OpenSSL >= 3.5 (or AWS-LC / BoringSSL)."""
    try:
        from cryptography.exceptions import UnsupportedAlgorithm
        from cryptography.hazmat.primitives.asymmetric.mlkem import MLKEM768PrivateKey
    except ImportError:
        return False
    try:
        MLKEM768PrivateKey.generate()
    except UnsupportedAlgorithm:
        return False
    return True
