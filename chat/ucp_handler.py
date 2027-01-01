"""Stores chat messages that arrive over UCP. Returning normally means ACK."""
from asgiref.sync import sync_to_async
from django.db import InterfaceError, OperationalError, connection, transaction
from rest_framework.exceptions import ValidationError

from ucp.engine import ErrorCode, Rejected
from ucp.message import decode_message
from .chats import find_chat
from .live import announce
from .models import Attachment, Message, Session
from .serializers import ContentSerializer
from .utils import crc32_hex


def store_message(packet) -> Message:
    try:
        incoming = decode_message(packet.payload)
    except ValueError:
        raise Rejected(ErrorCode.BAD_REQUEST, 'malformed message, please update the app') from None

    session = Session.objects.select_related('user').filter(token=incoming.token).first()
    if session is None or session.is_expired or not session.user.is_active:
        raise Rejected(ErrorCode.UNAUTHORIZED, 'please sign in again')

    # A resend is never stored twice, even if the server restarted in between,
    # or if the message was edited or deleted since.
    stored = Message.objects.filter(msg_id=packet.msg_id).select_related('reply_to').first()
    if stored:
        return _check_same(stored, incoming, session.user)

    try:
        chat = find_chat(session.user, **{'group_id' if incoming.is_group else 'user_id': incoming.chat_id})
    except ValidationError as exc:
        raise Rejected(ErrorCode.BAD_REQUEST, exc.detail['error']) from None

    attachment, content = None, incoming.text
    if incoming.file_id:
        attachment = Attachment.objects.filter(pk=incoming.file_id, sender=session.user, **chat.target).first()
        if attachment is None:
            raise Rejected(ErrorCode.BAD_REQUEST, 'the file is not on the server, please attach it again')
        if Message.objects.filter(attachment=attachment).exists():
            raise Rejected(ErrorCode.CONFLICT, 'this file was already sent')
        content = attachment.name

    serializer = ContentSerializer(data={'content': content})  # same rules as for an edit
    if not serializer.is_valid():
        raise Rejected(ErrorCode.BAD_REQUEST, str(next(iter(serializer.errors.values()))[0]))

    reply_to = None
    if incoming.reply_to:
        reply_to = chat.messages().filter(msg_id=incoming.reply_to).first()
        if reply_to is None:
            raise Rejected(ErrorCode.BAD_REQUEST, 'the message you reply to is not in this chat')

    # msg_id is unique in the database, which also settles two copies at the same moment.
    # Together with announce(): a stored message that nobody hears about would look lost.
    with transaction.atomic():
        message, created = Message.objects.get_or_create(
            msg_id=packet.msg_id,
            defaults={
                'sender': session.user,
                **chat.target,
                'content': content,
                'attachment': attachment,
                'reply_to': reply_to,
                'checksum': crc32_hex(content),
                'delivery_status': Message.DeliveryStatus.ACKED,
            },
        )
        if created:
            announce(message, new=True)
    if not created:
        return _check_same(message, incoming, session.user)
    return message


def _check_same(stored, incoming, user):
    same = (
        stored.sender_id == user.id
        and incoming.chat_id == (stored.group_id if incoming.is_group else stored.recipient_id)
        and incoming.reply_to == (stored.reply_to.msg_id if stored.reply_to else None)
    )
    if incoming.file_id:
        same = same and (stored.attachment_id == incoming.file_id or stored.deleted_at is not None)
    else:
        same = same and stored.attachment_id is None and stored.checksum == crc32_hex(incoming.text)
    if not same:
        raise Rejected(ErrorCode.CONFLICT, 'message id already used')
    return stored


def _store_or_reconnect(packet):
    try:
        store_message(packet)
    except (OperationalError, InterfaceError):
        connection.close()  # reconnect on the next attempt; no ACK goes out now
        raise


async def handle_packet(packet, addr):
    # ORM calls block, so they run in a worker thread, not on the event loop.
    await sync_to_async(_store_or_reconnect)(packet)
