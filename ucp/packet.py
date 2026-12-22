"""
UCP packet format, version 1.  Twin file: thunderwire/electron/ucp/packet.cjs

One UCP packet is exactly one UDP datagram. All numbers are big-endian.

    offset size field
    0      2    magic           b'UC'
    2      1    version         1
    3      1    type            HELLO / WELCOME / DATA / ACK / ERROR
    4      1    flags           bit 0 = payload is encrypted
    5      1    reserved        must be 0
    6      8    connection_id   which client session this belongs to
    14     8    packet_number   unique per connection and direction
    22     16   msg_id          UUID; an ACK repeats the msg_id it confirms
    38     2    payload_length
    40     4    crc32           of the whole packet with this field set to 0
    44     ...  payload

CRC32 catches accidental damage only. Protection against deliberate changes
comes from encryption, not from this field.
"""
import struct
import uuid
import zlib
from dataclasses import dataclass
from enum import IntEnum

MAGIC = b'UC'
VERSION = 1
FLAG_ENCRYPTED = 0x01
KNOWN_FLAGS = FLAG_ENCRYPTED

_HEADER = struct.Struct('!2sBBBBQQ16sHI')
HEADER_SIZE = _HEADER.size
CRC_OFFSET = 40
# Stays below the usual 1500-byte network limit, so IP never splits a packet.
MAX_DATAGRAM = 1200
MAX_PAYLOAD = MAX_DATAGRAM - HEADER_SIZE
_MAX_U64 = 2 ** 64 - 1


class PacketType(IntEnum):
    HELLO = 1
    WELCOME = 2
    DATA = 3
    ACK = 4
    ERROR = 5


class PacketError(ValueError):
    """The packet is malformed or damaged. Receivers drop it."""


@dataclass(frozen=True)
class Packet:
    type: PacketType
    msg_id: uuid.UUID
    payload: bytes = b''
    connection_id: int = 0
    packet_number: int = 0
    flags: int = 0


class PacketBuilder:
    @staticmethod
    def crc32(datagram: bytes) -> int:
        """CRC32 of a datagram, treating its crc32 field as zero."""
        crc = zlib.crc32(datagram[:CRC_OFFSET])
        crc = zlib.crc32(b'\0\0\0\0', crc)
        return zlib.crc32(datagram[HEADER_SIZE:], crc)

    @staticmethod
    def build(packet: Packet) -> bytes:
        try:
            packet_type = PacketType(packet.type)
        except ValueError:
            raise PacketError('unknown packet type') from None
        if packet.flags & ~KNOWN_FLAGS:
            raise PacketError('unknown flags')
        if not 0 <= packet.connection_id <= _MAX_U64:
            raise PacketError('connection_id out of range')
        if not 0 <= packet.packet_number <= _MAX_U64:
            raise PacketError('packet_number out of range')
        if len(packet.payload) > MAX_PAYLOAD:
            raise PacketError(f'payload too large (max {MAX_PAYLOAD} bytes)')

        datagram = bytearray(_HEADER.pack(
            MAGIC, VERSION, packet_type, packet.flags, 0,
            packet.connection_id, packet.packet_number, packet.msg_id.bytes,
            len(packet.payload), 0,
        ) + packet.payload)
        struct.pack_into('!I', datagram, CRC_OFFSET, PacketBuilder.crc32(datagram))
        return bytes(datagram)

    @staticmethod
    def parse(datagram: bytes) -> Packet:
        """Return the Packet, or raise PacketError. Never raises anything else."""
        if not HEADER_SIZE <= len(datagram) <= MAX_DATAGRAM:
            raise PacketError('bad datagram size')

        (magic, version, packet_type, flags, reserved, connection_id,
         packet_number, msg_id, length, crc) = _HEADER.unpack_from(datagram)

        if magic != MAGIC:
            raise PacketError('not a UCP packet')
        if version != VERSION:
            raise PacketError('unsupported version')
        if length != len(datagram) - HEADER_SIZE:
            raise PacketError('payload length mismatch')
        if crc != PacketBuilder.crc32(datagram):
            raise PacketError('checksum mismatch')
        if flags & ~KNOWN_FLAGS or reserved:
            raise PacketError('unknown flags')
        try:
            packet_type = PacketType(packet_type)
        except ValueError:
            raise PacketError('unknown packet type') from None

        return Packet(
            type=packet_type,
            msg_id=uuid.UUID(bytes=bytes(msg_id)),
            payload=bytes(datagram[HEADER_SIZE:]),
            connection_id=connection_id,
            packet_number=packet_number,
            flags=flags,
        )
