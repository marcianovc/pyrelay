"""NIP-44: Encrypted Payloads (Versioned).

Implements NIP-44 version 0x02 encryption/decryption:
secp256k1 ECDH, HKDF-SHA256, ChaCha20, HMAC-SHA256, base64.

See https://github.com/nostr-protocol/nips/blob/master/44.md

These functions operate on raw payloads (base64-encoded strings). They do not
define any Nostr event kinds; they are meant to be used as the ``content`` of a
signed NIP-01 event (e.g. kind 4 or kind 1059/21059).
"""

import base64
import hashlib
import hmac
import os
import struct
from typing import Tuple

import secp256k1

# NIP-44 version byte
NIP44_VERSION = 0x02

# Constants
MIN_PLAINTEXT_SIZE = 1
MAX_PLAINTEXT_SIZE = 4_294_967_295  # 2^32 - 1
EXTENDED_PREFIX_THRESHOLD = 65_536
SALT = b"nip44-v2"

# ChaCha20 constants
CHACHA_KEY_SIZE = 32
CHACHA_NONCE_SIZE = 12  # NIP-44 uses first 12 bytes of the 16-byte nonce input
CHACHA_COUNTER = 0

_HMAC_BLOCK_SIZE = 64


def _rotate_left(value: int, shift: int) -> int:
    return ((value << shift) | (value >> (32 - shift))) & 0xFFFFFFFF


def _quarter_round(state: list[int], a: int, b: int, c: int, d: int) -> None:
    state[a] = (state[a] + state[b]) & 0xFFFFFFFF
    state[d] = _rotate_left(state[d] ^ state[a], 16)
    state[c] = (state[c] + state[d]) & 0xFFFFFFFF
    state[b] = _rotate_left(state[b] ^ state[c], 12)
    state[a] = (state[a] + state[b]) & 0xFFFFFFFF
    state[d] = _rotate_left(state[d] ^ state[a], 8)
    state[c] = (state[c] + state[d]) & 0xFFFFFFFF
    state[b] = _rotate_left(state[b] ^ state[c], 7)


def chacha20_block(key: bytes, counter: int, nonce: bytes) -> bytes:
    """Single ChaCha20 block (64 bytes) as per RFC 8439."""
    if len(key) != 32:
        raise ValueError("chacha20 key must be 32 bytes")
    if len(nonce) != 12:
        raise ValueError("chacha20 nonce must be 12 bytes")

    constants = [0x61707865, 0x3320646E, 0x79622D32, 0x6B206574]
    key_words = list(struct.unpack("<8I", key))
    nonce_words = list(struct.unpack("<3I", nonce))

    state = [
        constants[0],
        constants[1],
        constants[2],
        constants[3],
        key_words[0],
        key_words[1],
        key_words[2],
        key_words[3],
        key_words[4],
        key_words[5],
        key_words[6],
        key_words[7],
        counter,
        nonce_words[0],
        nonce_words[1],
        nonce_words[2],
    ]

    for _ in range(10):  # 20 rounds = 10 column + 10 diagonal
        _quarter_round(state, 0, 4, 8, 12)
        _quarter_round(state, 1, 5, 9, 13)
        _quarter_round(state, 2, 6, 10, 14)
        _quarter_round(state, 3, 7, 11, 15)
        _quarter_round(state, 0, 5, 10, 15)
        _quarter_round(state, 1, 6, 11, 12)
        _quarter_round(state, 2, 7, 8, 13)
        _quarter_round(state, 3, 4, 9, 14)

    return struct.pack("<16I", *(s & 0xFFFFFFFF for s in state))


def chacha20_encrypt(key: bytes, nonce: bytes, plaintext: bytes) -> bytes:
    """ChaCha20 encryption (XOR with keystream). Counter starts at 0."""
    if len(key) != 32:
        raise ValueError("chacha20 key must be 32 bytes")
    if len(nonce) != 12:
        raise ValueError("chacha20 nonce must be 12 bytes")

    output = bytearray()
    counter = CHACHA_COUNTER
    offset = 0
    while offset < len(plaintext):
        block = chacha20_block(key, counter, nonce)
        chunk = plaintext[offset : offset + 64]
        output.extend(b ^ k for b, k in zip(chunk, block))
        offset += 64
        counter += 1
    return bytes(output)


def hkdf_extract(ikm: bytes, salt: bytes) -> bytes:
    return hmac.new(salt, ikm, hashlib.sha256).digest()


def hkdf_expand(okm: bytes, info: bytes, length: int) -> bytes:
    if length > 255 * hashlib.sha256().digest_size:
        raise ValueError("HKDF expand length too large")

    result = bytearray()
    counter = 1
    prev = b""
    while len(result) < length:
        prev = hmac.new(okm, prev + info + bytes([counter]), hashlib.sha256).digest()
        result.extend(prev)
        counter += 1
    return bytes(result[:length])


def hkdf(ikm: bytes, salt: bytes, info: bytes, length: int) -> bytes:
    prk = hkdf_extract(ikm, salt)
    return hkdf_expand(prk, info, length)


def _calc_padded_len(unpadded_len: int) -> int:
    if unpadded_len <= MIN_PLAINTEXT_SIZE:
        return 32

    # next_power_of_two = 1 << (floor(log2(unpadded_len - 1))) + 1
    next_power = 1 << ((unpadded_len - 1).bit_length()) + 1
    if next_power <= 256:
        chunk = 32
    else:
        chunk = next_power // 8

    return chunk * (((unpadded_len - 1) // chunk) + 1)


def pad(plaintext: bytes) -> bytes:
    unpadded_len = len(plaintext)
    if unpadded_len < MIN_PLAINTEXT_SIZE or unpadded_len > MAX_PLAINTEXT_SIZE:
        raise ValueError("invalid plaintext length")

    if unpadded_len >= EXTENDED_PREFIX_THRESHOLD:
        prefix = b"\x00\x00" + struct.pack(">I", unpadded_len)  # 6 bytes
    else:
        prefix = struct.pack(">H", unpadded_len)  # 2 bytes

    padded_len = _calc_padded_len(unpadded_len)
    suffix = b"\x00" * (padded_len - unpadded_len)
    return prefix + plaintext + suffix


def unpad(padded: bytes) -> bytes:
    if len(padded) < 2:
        raise ValueError("invalid padding")

    first_two = struct.unpack(">H", padded[0:2])[0]
    if first_two == 0:
        if len(padded) < 6:
            raise ValueError("invalid padding")
        unpadded_len = struct.unpack(">I", padded[2:6])[0]
        if unpadded_len < EXTENDED_PREFIX_THRESHOLD:
            raise ValueError("invalid padding")
        prefix_len = 6
    else:
        unpadded_len = first_two
        prefix_len = 2

    unpadded = padded[prefix_len : prefix_len + unpadded_len]
    if (
        unpadded_len == 0
        or len(unpadded) != unpadded_len
        or len(padded) != prefix_len + _calc_padded_len(unpadded_len)
    ):
        raise ValueError("invalid padding")

    return unpadded


def get_conversation_key(private_key_a: bytes, public_key_b: bytes) -> bytes:
    """ECDH shared secret: conv(a, B) == conv(b, A). Returns 32 bytes."""
    if len(private_key_a) != 32:
        raise ValueError("private key must be 32 bytes")
    if len(public_key_b) != 33:
        raise ValueError("public key must be 33 bytes (compressed secp256k1)")

    pubkey = secp256k1.PublicKey()
    pubkey.deserialize(public_key_b)
    shared_x = pubkey.ecdh(private_key_a)
    return hkdf(shared_x, SALT, b"", 32)


def get_message_keys(
    conversation_key: bytes, nonce: bytes
) -> Tuple[bytes, bytes, bytes]:
    if len(conversation_key) != 32:
        raise ValueError("conversation_key must be 32 bytes")
    if len(nonce) != 32:
        raise ValueError("nonce must be 32 bytes")

    keys = hkdf(conversation_key, nonce, nonce, 76)
    chacha_key = keys[0:32]
    chacha_nonce = keys[32:44]
    hmac_key = keys[44:76]
    return chacha_key, chacha_nonce, hmac_key


def encrypt_payload(plaintext: str, conversation_key: bytes, nonce: bytes) -> str:
    """Encrypt a UTF-8 string into a NIP-44 v2 base64 payload."""
    padded = pad(plaintext.encode("utf-8"))
    chacha_key, chacha_nonce, hmac_key = get_message_keys(conversation_key, nonce)
    ciphertext = chacha20_encrypt(chacha_key, chacha_nonce, padded)
    mac = hmac.new(hmac_key, nonce + ciphertext, hashlib.sha256).digest()

    raw = bytes([NIP44_VERSION]) + nonce + ciphertext + mac
    return base64.b64encode(raw).decode("ascii")


def decrypt_payload(payload: str, conversation_key: bytes) -> str:
    """Decrypt a NIP-44 v2 base64 payload into a UTF-8 string."""
    if not payload or payload[0] == "#":
        raise ValueError("unknown encryption version")

    if len(payload) < 132:
        raise ValueError("invalid payload size")

    data = base64.b64decode(payload)
    if len(data) < 99:
        raise ValueError("invalid data size")

    version = data[0]
    if version != NIP44_VERSION:
        raise ValueError(f"unknown version {version}")

    nonce = data[1:33]
    ciphertext = data[33:-32]
    mac = data[-32:]

    chacha_key, chacha_nonce, hmac_key = get_message_keys(conversation_key, nonce)
    expected_mac = hmac.new(hmac_key, nonce + ciphertext, hashlib.sha256).digest()
    if not hmac.compare_digest(expected_mac, mac):
        raise ValueError("mac mismatch")

    padded = chacha20_encrypt(chacha_key, chacha_nonce, ciphertext)
    plaintext_bytes = unpad(padded)
    return plaintext_bytes.decode("utf-8")


def encrypt_for_recipient(
    plaintext: str, sender_private_key: bytes, recipient_public_key: bytes
) -> Tuple[str, bytes]:
    """Encrypt ``plaintext`` for ``recipient_public_key`` using ``sender_private_key``.

    Returns the base64 payload and the nonce used (useful for debugging/testing).
    """
    conversation_key = get_conversation_key(sender_private_key, recipient_public_key)
    nonce = os.urandom(32)
    payload = encrypt_payload(plaintext, conversation_key, nonce)
    return payload, nonce


def decrypt_from_sender(
    payload: str, recipient_private_key: bytes, sender_public_key: bytes
) -> str:
    """Decrypt a NIP-44 payload sent by ``sender_public_key`` to ``recipient_private_key``."""
    conversation_key = get_conversation_key(recipient_private_key, sender_public_key)
    return decrypt_payload(payload, conversation_key)


def public_key_from_hex(hex_str: str) -> bytes:
    """Convert a 64-char hex public key to 33-byte compressed SEC1 encoding."""
    raw = bytes.fromhex(hex_str)
    if len(raw) != 32:
        raise ValueError("public key hex must be 32 bytes")
    pubkey = secp256k1.PublicKey()
    pubkey.deserialize(raw)
    return pubkey.serialize()


def private_key_from_hex(hex_str: str) -> bytes:
    """Convert a 64-char hex private key to 32 raw bytes."""
    raw = bytes.fromhex(hex_str)
    if len(raw) != 32:
        raise ValueError("private key hex must be 32 bytes")
    return raw
