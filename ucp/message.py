"""
Content of a chat DATA packet.  Twin file: thunderwire/electron/ucp/message.cjs

    offset size field
    0      16   session token (UUID from POST /api/login/)
    16     4    recipient user id, big-endian
    20     ...  message text, UTF-8
"""
import struct
import uuid
from dataclasses import dataclass

from .packet import MAX_PAYLOAD

_PREFIX = struct.Struct('!16sI')
ENCRYPTION_OVERHEAD = 16  # reserved for the AES-GCM tag
MAX_TEXT_BYTES = MAX_PAYLOAD - ENCRYPTION_OVERHEAD - _PREFIX.size


@dataclass(frozen=True)
class ChatMessage:
    token: uuid.UUID
    recipient_id: int
    text: str


def encode_message(message: ChatMessage) -> bytes:
    text = message.text.encode('utf-8')
    if len(text) > MAX_TEXT_BYTES:
        raise ValueError(f'message is too long (max {MAX_TEXT_BYTES} bytes)')
    return _PREFIX.pack(message.token.bytes, message.recipient_id) + text


def decode_message(payload: bytes) -> ChatMessage:
    """Raises ValueError if the payload is malformed."""
    if len(payload) < _PREFIX.size:
        raise ValueError('message is too short')
    token, recipient_id = _PREFIX.unpack_from(payload)
    return ChatMessage(uuid.UUID(bytes=token), recipient_id, payload[_PREFIX.size:].decode('utf-8'))
