import secrets

import pytest

from pyrelay.nostr.nip44 import (
    decrypt_from_sender,
    decrypt_payload,
    encrypt_for_recipient,
    encrypt_payload,
    get_conversation_key,
    get_message_keys,
)


def _make_keypair():
    return secrets.token_bytes(32)


def _public_key(private_key: bytes) -> bytes:
    import secp256k1

    return secp256k1.PrivateKey(private_key).pubkey.serialize()


def test_encrypt_decrypt_roundtrip():
    sk_a = _make_keypair()
    sk_b = _make_keypair()
    pk_b = _public_key(sk_b)
    pk_a = _public_key(sk_a)

    message = "Hello, NIP-44 encrypted world!"
    payload, _ = encrypt_for_recipient(message, sk_a, pk_b)
    decrypted = decrypt_from_sender(payload, sk_b, pk_a)
    assert decrypted == message


def test_conversation_key_is_symmetrical():
    sk_a = _make_keypair()
    sk_b = _make_keypair()
    pk_b = _public_key(sk_b)
    pk_a = _public_key(sk_a)

    key_ab = get_conversation_key(sk_a, pk_b)
    key_ba = get_conversation_key(sk_b, pk_a)
    assert key_ab == key_ba
    assert len(key_ab) == 32


def test_message_keys_lengths():
    conversation_key = secrets.token_bytes(32)
    nonce = secrets.token_bytes(32)
    chacha_key, chacha_nonce, hmac_key = get_message_keys(conversation_key, nonce)
    assert len(chacha_key) == 32
    assert len(chacha_nonce) == 12
    assert len(hmac_key) == 32


def test_encrypt_payload_different_nonces_different_output():
    sk_a = _make_keypair()
    sk_b = _make_keypair()
    pk_b = _public_key(sk_b)

    conversation_key = get_conversation_key(sk_a, pk_b)
    message = "same message"
    payload1, nonce1 = encrypt_for_recipient(message, sk_a, pk_b)
    payload2, nonce2 = encrypt_for_recipient(message, sk_a, pk_b)
    assert nonce1 != nonce2
    assert payload1 != payload2


def test_decrypt_payload_mac_mismatch():
    sk_a = _make_keypair()
    sk_b = _make_keypair()
    pk_b = _public_key(sk_b)
    pk_a = _public_key(sk_a)

    payload, _ = encrypt_for_recipient("hello", sk_a, pk_b)
    # Corromper o payload
    corrupted = payload[:-1] + ("A" if payload[-1] != "A" else "B")
    with pytest.raises(ValueError, match="mac mismatch|padding"):
        decrypt_from_sender(corrupted, sk_b, pk_a)


def test_decrypt_payload_unknown_version():
    sk_b = _make_keypair()
    pk_a = _public_key(_make_keypair())
    with pytest.raises(ValueError, match="unknown encryption version"):
        decrypt_from_sender("#notbase64", sk_b, pk_a)


def test_decrypt_payload_too_short():
    sk_b = _make_keypair()
    pk_a = _public_key(_make_keypair())
    with pytest.raises(ValueError, match="invalid payload size"):
        decrypt_from_sender("AQ==", sk_b, pk_a)


def test_decrypt_payload_invalid_base64():
    sk_b = _make_keypair()
    pk_a = _public_key(_make_keypair())
    with pytest.raises(Exception):
        decrypt_from_sender("!!!not valid base64!!!", sk_b, pk_a)


def test_encrypt_decrypt_long_message():
    sk_a = _make_keypair()
    sk_b = _make_keypair()
    pk_b = _public_key(sk_b)
    pk_a = _public_key(sk_a)

    message = "x" * 10000
    payload, _ = encrypt_for_recipient(message, sk_a, pk_b)
    decrypted = decrypt_from_sender(payload, sk_b, pk_a)
    assert decrypted == message


def test_encrypt_decrypt_empty_ish_message():
    sk_a = _make_keypair()
    sk_b = _make_keypair()
    pk_b = _public_key(sk_b)
    pk_a = _public_key(sk_a)

    message = "a"
    payload, _ = encrypt_for_recipient(message, sk_a, pk_b)
    decrypted = decrypt_from_sender(payload, sk_b, pk_a)
    assert decrypted == message


def test_encrypt_payload_and_decrypt_payload_directly():
    conversation_key = secrets.token_bytes(32)
    nonce = secrets.token_bytes(32)
    message = "direct payload test"
    payload = encrypt_payload(message, conversation_key, nonce)
    decrypted = decrypt_payload(payload, conversation_key)
    assert decrypted == message
