"""Stores chat messages that arrive over UCP. Returning normally means ACK."""
from asgiref.sync import sync_to_async
from django.db import InterfaceError, OperationalError, connection

from ucp.engine import ErrorCode, Rejected
from ucp.message import decode_message
from .models import Message, Session
from .serializers import SendMessageSerializer
from .utils import crc32_hex


def store_message(packet) -> Message:
    try:
        incoming = decode_message(packet.payload)
    except ValueError:
        raise Rejected(ErrorCode.BAD_REQUEST, 'malformed message') from None

    session = Session.objects.select_related('user').filter(token=incoming.token).first()
    if session is None or session.is_expired or not session.user.is_active:
        raise Rejected(ErrorCode.UNAUTHORIZED, 'please sign in again')

    # Same rules as the REST endpoint.
    serializer = SendMessageSerializer(
        data={'recipient_id': incoming.recipient_id, 'content': incoming.text})
    if not serializer.is_valid():
        raise Rejected(ErrorCode.BAD_REQUEST, str(next(iter(serializer.errors.values()))[0]))

    # msg_id is unique in the database, so a resend is never stored twice,
    # even if the server restarted between the two attempts.
    recipient = serializer.validated_data['recipient_id']
    message, created = Message.objects.get_or_create(
        msg_id=packet.msg_id,
        defaults={
            'sender': session.user,
            'recipient': recipient,
            'content': incoming.text,
            'checksum': crc32_hex(incoming.text),
            'delivery_status': Message.DeliveryStatus.ACKED,
        },
    )
    if not created and (message.sender_id, message.recipient_id, message.content) != (
            session.user.id, recipient.id, incoming.text):
        raise Rejected(ErrorCode.CONFLICT, 'message id already used')
    return message


def _store_or_reconnect(packet):
    try:
        store_message(packet)
    except (OperationalError, InterfaceError):
        connection.close()  # reconnect on the next attempt; no ACK goes out now
        raise


async def handle_packet(packet, addr):
    # ORM calls block, so they run in a worker thread, not on the event loop.
    await sync_to_async(_store_or_reconnect)(packet)
