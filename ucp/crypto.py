"""
UCP encryption.  Twin file: thunderwire/electron/ucp/crypto.cjs

Handshake (one round trip, same idea as the Noise "NX" pattern):

    HELLO    client -> server   client one-time public key (32)
    WELCOME  server -> client   server one-time public key (32)
                                server permanent public key (32)
                                proof (32)

Both sides combine two X25519 secrets: one-time/one-time, so old recordings
stay unreadable even if the server key leaks later, and one-time/permanent, so
only the real server can compute the proof. HKDF-SHA256 turns them into one
AES-256-GCM key per direction.

The nonce is the packet number, which is never used twice with one key. The
packet header is authenticated too, so it cannot be changed unnoticed.
"""
import hashlib
import hmac
from dataclasses import dataclass, replace
from pathlib import Path

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey, X25519PublicKey
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.hashes import SHA256
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.hazmat.primitives.serialization import (
    Encoding, NoEncryption, PrivateFormat, load_pem_private_key,
)

from .packet import CRC_OFFSET, FLAG_ENCRYPTED, HEADER_SIZE, MAX_PAYLOAD, Packet, PacketBuilder, PacketError

PROTOCOL = b'UCP v1 X25519 HKDF-SHA256 AES-256-GCM'
KEY_SIZE = 32
TAG_SIZE = 16
MAX_PLAINTEXT = MAX_PAYLOAD - TAG_SIZE


class SecureChannel:
    """Encrypts and decrypts the packets of one connection."""

    def __init__(self, send_key: bytes, receive_key: bytes):
        self._send = AESGCM(send_key)
        self._receive = AESGCM(receive_key)

    def seal(self, packet: Packet) -> bytes:
        """Return the finished datagram for a plaintext packet."""
        if len(packet.payload) > MAX_PLAINTEXT:
            raise PacketError(f'payload too large (max {MAX_PLAINTEXT} bytes)')
        # Build once with an empty body to get the exact header to authenticate.
        blank = replace(packet, flags=FLAG_ENCRYPTED, payload=bytes(len(packet.payload) + TAG_SIZE))
        header = PacketBuilder.build(blank)[:CRC_OFFSET]
        sealed = self._send.encrypt(_nonce(header), packet.payload, header)
        return PacketBuilder.build(replace(blank, payload=sealed))

    def open(self, packet: Packet, datagram: bytes) -> Packet:
        """Return the packet with its plaintext, or raise PacketError."""
        header = datagram[:CRC_OFFSET]
        try:
            plaintext = self._receive.decrypt(_nonce(header), datagram[HEADER_SIZE:], header)
        except InvalidTag:
            raise PacketError('decryption failed') from None
        return replace(packet, payload=plaintext, flags=0)


@dataclass(frozen=True)
class Accepted:
    welcome: bytes
    channel: SecureChannel


class ClientHandshake:
    def __init__(self, connection_id: int, private_key: X25519PrivateKey | None = None):
        self._private = private_key or X25519PrivateKey.generate()
        self._connection_id = connection_id
        self.hello = self._private.public_key().public_bytes_raw()

    def finish(self, welcome: bytes) -> tuple[SecureChannel, bytes]:
        """Return (channel, server permanent key), or raise PacketError."""
        if len(welcome) != 3 * KEY_SIZE:
            raise PacketError('malformed WELCOME')
        one_time, permanent, proof = (welcome[i:i + KEY_SIZE] for i in (0, 32, 64))
        to_server, to_client, expected = _derive(
            _shared(self._private, one_time), _shared(self._private, permanent),
            self._connection_id, self.hello, one_time, permanent)
        if not hmac.compare_digest(proof, expected):
            raise PacketError('server could not prove its identity')
        return SecureChannel(to_server, to_client), permanent


def accept(identity: X25519PrivateKey, connection_id: int, hello: bytes,
           private_key: X25519PrivateKey | None = None) -> Accepted:
    """Server side of the handshake. Raises PacketError for a bad HELLO."""
    if len(hello) != KEY_SIZE:
        raise PacketError('malformed HELLO')
    private_key = private_key or X25519PrivateKey.generate()
    one_time = private_key.public_key().public_bytes_raw()
    permanent = identity.public_key().public_bytes_raw()
    to_server, to_client, proof = _derive(
        _shared(private_key, hello), _shared(identity, hello),
        connection_id, hello, one_time, permanent)
    return Accepted(one_time + permanent + proof, SecureChannel(to_client, to_server))


def fingerprint(public_key: bytes) -> str:
    """Short form of a public key that two people can compare by eye."""
    digest = hashlib.sha256(public_key).hexdigest()[:16]
    return ' '.join(digest[i:i + 4] for i in range(0, 16, 4))


def load_or_create_identity(path) -> X25519PrivateKey:
    """The server's permanent key. Clients remember it, so keep the file."""
    path = Path(path)
    try:
        key = load_pem_private_key(path.read_bytes(), password=None)
    except FileNotFoundError:
        key = X25519PrivateKey.generate()
        with path.open('xb') as file:  # never overwrites an existing key
            path.chmod(0o600)
            file.write(key.private_bytes(Encoding.PEM, PrivateFormat.PKCS8, NoEncryption()))
    if not isinstance(key, X25519PrivateKey):
        raise ValueError(f'{path} is not an X25519 key')
    return key


def _shared(private_key, public_bytes):
    try:
        return private_key.exchange(X25519PublicKey.from_public_bytes(public_bytes))
    except ValueError:
        raise PacketError('invalid public key') from None


def _derive(one_time_secret, permanent_secret, connection_id, hello, one_time, permanent):
    transcript = hashlib.sha256(
        PROTOCOL + connection_id.to_bytes(8, 'big') + hello + one_time + permanent).digest()
    keys = HKDF(SHA256(), 96, salt=transcript, info=b'ucp keys').derive(one_time_secret + permanent_secret)
    proof = hmac.digest(keys[64:], transcript, 'sha256')
    return keys[:32], keys[32:64], proof


def _nonce(header):
    return bytes(4) + header[14:22]  # the packet number
