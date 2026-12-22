"""Run alone, without a database:  python -m unittest ucp.tests.test_packet"""
import json
import random
import struct
import unittest
import uuid
import zlib
from dataclasses import replace
from pathlib import Path

from ucp.packet import (
    CRC_OFFSET, HEADER_SIZE, MAX_DATAGRAM, MAX_PAYLOAD,
    Packet, PacketBuilder, PacketError, PacketType,
)

VECTORS = json.loads((Path(__file__).parent / 'packet_vectors.json').read_text('utf-8'))
SAMPLE = Packet(PacketType.DATA, uuid.UUID('00112233-4455-6677-8899-aabbccddeeff'), b'hello', 7, 9)


def with_valid_crc(datagram):
    """Re-seal an edited packet, so the check behind the CRC is what gets tested."""
    raw = bytearray(datagram)
    raw[CRC_OFFSET:CRC_OFFSET + 4] = bytes(4)
    struct.pack_into('!I', raw, CRC_OFFSET, zlib.crc32(raw))
    return bytes(raw)


class PacketTests(unittest.TestCase):
    def assertRejected(self, datagram, reason):
        with self.assertRaisesRegex(PacketError, reason):
            PacketBuilder.parse(datagram)

    def test_shared_vectors_build_and_parse(self):
        for v in VECTORS:
            with self.subTest(v['name']):
                packet = Packet(
                    PacketType[v['type']], uuid.UUID(v['msg_id']), bytes.fromhex(v['payload_hex']),
                    int(v['connection_id']), int(v['packet_number']), v['flags'],
                )
                self.assertEqual(PacketBuilder.build(packet).hex(), v['datagram_hex'])
                self.assertEqual(PacketBuilder.parse(bytes.fromhex(v['datagram_hex'])), packet)

    def test_size_limits(self):
        biggest = PacketBuilder.build(replace(SAMPLE, payload=b'x' * MAX_PAYLOAD))
        self.assertEqual(len(biggest), MAX_DATAGRAM)
        self.assertEqual(len(PacketBuilder.parse(biggest).payload), MAX_PAYLOAD)
        with self.assertRaisesRegex(PacketError, 'too large'):
            PacketBuilder.build(replace(SAMPLE, payload=b'x' * (MAX_PAYLOAD + 1)))
        self.assertRejected(biggest + b'x', 'bad datagram size')

    def test_build_rejects_bad_fields(self):
        for change in ({'type': 99}, {'flags': 2}, {'connection_id': -1},
                       {'connection_id': 2 ** 64}, {'packet_number': 2 ** 64}):
            with self.subTest(change), self.assertRaises(PacketError):
                PacketBuilder.build(replace(SAMPLE, **change))

    def test_every_truncation_is_rejected(self):
        raw = PacketBuilder.build(SAMPLE)
        for size in range(len(raw)):
            self.assertRejected(raw[:size], 'size|length')

    def test_every_single_bit_flip_is_rejected(self):
        raw = PacketBuilder.build(SAMPLE)
        for bit in range(len(raw) * 8):
            damaged = bytearray(raw)
            damaged[bit // 8] ^= 1 << (bit % 8)
            with self.assertRaises(PacketError, msg=f'bit {bit}'):
                PacketBuilder.parse(bytes(damaged))

    def test_wrong_header_values_with_valid_crc(self):
        raw = PacketBuilder.build(SAMPLE)
        for offset, value, reason in (
            (0, 0, 'not a UCP'), (2, 2, 'version'), (3, 0, 'type'), (3, 99, 'type'),
            (4, 2, 'flags'), (5, 1, 'flags'), (39, 4, 'length'),
        ):
            with self.subTest(offset=offset, value=value):
                edited = bytearray(raw)
                edited[offset] = value
                self.assertRejected(with_valid_crc(edited), reason)

    def test_random_input_only_raises_packet_error(self):
        rng = random.Random(1)
        for i in range(20000):
            raw = rng.randbytes(rng.randrange(0, 200))
            if i % 2 and len(raw) >= HEADER_SIZE:  # get past the magic/version checks
                raw = with_valid_crc(b'UC\x01' + raw[3:38] + struct.pack('!H', len(raw) - HEADER_SIZE) + raw[40:])
            try:
                PacketBuilder.parse(raw)
            except PacketError:
                pass


if __name__ == '__main__':
    unittest.main()
