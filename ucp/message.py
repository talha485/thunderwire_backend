"""
Content of a chat DATA packet.  Twin file: thunderwire/electron/ucp/message.cjs

    offset size field
    0      16   session token (UUID from POST /api/login/)
    16     1    chat type: 0 = person, 1 = group
    17     4    user id or group id, big-endian
    21     1    kind: 0 = text, 1 = file
    22     16   msg_id of the message this one replies to, or zeros
    38     ...  text: the message, UTF-8
                file: 16-byte id of a file that was uploaded before (POST /api/files/)
"""
import struct
import uuid
from dataclasses import dataclass

from .packet import MAX_PAYLOAD

PERSON, GROUP = 0, 1
TEXT, FILE = 0, 1
_PREFIX = struct.Struct('!16sBIB16s')
_NO_REPLY = bytes(16)
ENCRYPTION_OVERHEAD = 16  # reserved for the AES-GCM tag
MAX_TEXT_BYTES = MAX_PAYLOAD - ENCRYPTION_OVERHEAD - _PREFIX.size


@dataclass(frozen=True)
class ChatMessage:
    token: uuid.UUID
    chat_id: int  # user id, or group id if is_group
    text: str = ''
    file_id: uuid.UUID | None = None  # set = this is a file message, without text
    is_group: bool = False
    reply_to: uuid.UUID | None = None


def encode_message(message: ChatMessage) -> bytes:
    if message.file_id:
        kind, body = FILE, message.file_id.bytes
    else:
        kind, body = TEXT, message.text.encode('utf-8')
    if len(body) > MAX_TEXT_BYTES:
        raise ValueError(f'message is too long (max {MAX_TEXT_BYTES} bytes)')
    return _PREFIX.pack(
        message.token.bytes, GROUP if message.is_group else PERSON, message.chat_id, kind,
        message.reply_to.bytes if message.reply_to else _NO_REPLY) + body


def decode_message(payload: bytes) -> ChatMessage:
    """Raises ValueError if the payload is malformed."""
    if len(payload) < _PREFIX.size:
        raise ValueError('message is too short')
    token, chat_type, chat_id, kind, reply_to = _PREFIX.unpack_from(payload)
    body = payload[_PREFIX.size:]
    if chat_type not in (PERSON, GROUP) or kind not in (TEXT, FILE):
        raise ValueError('unknown kind of message')
    return ChatMessage(
        token=uuid.UUID(bytes=token),
        chat_id=chat_id,
        text=body.decode('utf-8') if kind == TEXT else '',
        file_id=uuid.UUID(bytes=body) if kind == FILE else None,  # ValueError if not 16 bytes
        is_group=chat_type == GROUP,
        reply_to=None if reply_to == _NO_REPLY else uuid.UUID(bytes=reply_to),
    )
