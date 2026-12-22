import json
import tempfile
import unittest
import uuid
from pathlib import Path

from ucp.crypto import (
    MAX_PLAINTEXT, ClientHandshake, X25519PrivateKey, accept, fingerprint, load_or_create_identity,
)
from ucp.packet import MAX_DATAGRAM, Packet, PacketBuilder, PacketError, PacketType

V = json.loads((Path(__file__).parent / 'crypto_vectors.json').read_text('utf-8'))
CONNECTION = int(V['connection_id'])


def key(name):
    return X25519PrivateKey.from_private_bytes(bytes.fromhex(V[name]))


def connect():
    client = ClientHandshake(CONNECTION, key('client_private'))
    accepted = accept(key('server_permanent_private'), CONNECTION, client.hello, key('server_one_time_private'))
    channel, server_key = client.finish(accepted.welcome)
    return client, accepted, channel, server_key


class CryptoTests(unittest.TestCase):
    def test_shared_vectors(self):
        client, accepted, channel, server_key = connect()
        self.assertEqual(client.hello.hex(), V['hello'])
        self.assertEqual(accepted.welcome.hex(), V['welcome'])
        self.assertEqual(server_key.hex(), V['welcome'][64:128])
        for name, sender, receiver, kind, payload in (
                ('data', channel, accepted.channel, PacketType.DATA, V['text'].encode()),
                ('ack', accepted.channel, channel, PacketType.ACK, b'')):
            packet = Packet(kind, uuid.UUID(V['msg_id']), payload, CONNECTION, int(V[name]['packet_number']))
            raw = sender.seal(packet)
            self.assertEqual(raw.hex(), V[name]['datagram'])
            self.assertEqual(receiver.open(PacketBuilder.parse(raw), raw), packet)

    def test_tampering_is_detected_even_with_a_valid_crc(self):
        _, accepted, channel, _ = connect()
        raw = channel.seal(Packet(PacketType.DATA, uuid.uuid4(), b'pay 100', CONNECTION, 1))
        for offset in [3, *range(6, 38), *range(44, len(raw))]:
            changed = bytearray(raw)
            changed[offset] ^= 1
            changed[40:44] = PacketBuilder.crc32(bytes(changed)).to_bytes(4, 'big')
            with self.subTest(offset), self.assertRaises(PacketError):
                accepted.channel.open(PacketBuilder.parse(bytes(changed)), bytes(changed))

    def test_directions_use_different_keys(self):
        _, _, channel, _ = connect()
        raw = channel.seal(Packet(PacketType.DATA, uuid.uuid4(), b'x', CONNECTION, 1))
        with self.assertRaises(PacketError):
            channel.open(PacketBuilder.parse(raw), raw)

    def test_fake_server_cannot_claim_the_real_key(self):
        client = ClientHandshake(CONNECTION)
        real = key('server_permanent_private').public_key().public_bytes_raw()
        fake = accept(X25519PrivateKey.generate(), CONNECTION, client.hello).welcome
        with self.assertRaisesRegex(PacketError, 'prove'):
            client.finish(fake[:32] + real + fake[64:])

    def test_bad_handshakes(self):
        identity = X25519PrivateKey.generate()
        for hello in (b'', b'x' * 31, bytes(32)):  # all zeros is a known weak key
            with self.assertRaises(PacketError):
                accept(identity, 1, hello)
        for welcome in (b'', bytes(96), b'x' * 95):
            with self.assertRaises(PacketError):
                ClientHandshake(1).finish(welcome)

    def test_size_limit(self):
        _, _, channel, _ = connect()
        packet = Packet(PacketType.DATA, uuid.uuid4(), b'x' * MAX_PLAINTEXT, CONNECTION, 1)
        self.assertEqual(len(channel.seal(packet)), MAX_DATAGRAM)
        with self.assertRaises(PacketError):
            channel.seal(Packet(PacketType.DATA, uuid.uuid4(), b'x' * (MAX_PLAINTEXT + 1), CONNECTION, 1))

    def test_identity_file(self):
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / 'key.pem'
            first = load_or_create_identity(path).private_bytes_raw()
            self.assertEqual(load_or_create_identity(path).private_bytes_raw(), first)
            path.write_text('damaged')
            with self.assertRaises(ValueError):
                load_or_create_identity(path)
            self.assertEqual(path.read_text(), 'damaged')  # not overwritten

    def test_fingerprint(self):
        self.assertRegex(fingerprint(bytes(32)), r'^([0-9a-f]{4} ){3}[0-9a-f]{4}$')
