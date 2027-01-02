import re
import secrets
from collections import Counter
from datetime import timedelta
from django.conf import settings
from django.contrib.auth.models import User
from django.contrib.auth.hashers import make_password
from django.contrib.auth.password_validation import validate_password
from django.core.cache import cache
from django.core.exceptions import ValidationError
from django.core.mail import send_mail
from django.db import IntegrityError, connection, transaction
from django.db.models import Count, Max, OuterRef, Prefetch, Q, Subquery
from django.db.models.functions import Coalesce
from django.http import HttpResponse
from django.shortcuts import get_object_or_404
from django.utils import timezone
from rest_framework.exceptions import PermissionDenied, ValidationError as DRFValidationError
from rest_framework.views import APIView
from rest_framework.generics import ListAPIView
from rest_framework.parsers import FileUploadParser
from rest_framework.permissions import AllowAny
from rest_framework.response import Response
from rest_framework.throttling import ScopedRateThrottle
from rest_framework import status
from .chats import chat_from_key, find_chat, visible_messages
from .live import announce, call_signal, hub
from .models import Attachment, Group, Message, Profile, Reaction, ReadMark, Session
from .serializers import (
    AttachmentSerializer, CallLogSerializer, ChangeEmailSerializer, ContentSerializer, EmailSerializer, GroupSerializer,
    LoginSerializer, MembersSerializer, MessageSerializer, PasswordSerializer, ReactionInputSerializer, ReadSerializer,
    RegisterSerializer, ResetPasswordSerializer, SendMessageSerializer, SignalSerializer, StatusSerializer, UploadSerializer, UserSerializer,
)
from .utils import crc32_hex

HISTORY_LIMIT = 50
HISTORY_LIMIT_SINCE = 1000  # jumping to an old message loads everything after it
SEARCH_LIMIT = 30
KEEP_UNSENT_FILES = timedelta(days=7)  # so that a failed message can still be retried
MAX_PHOTO_BYTES = 200_000
MAX_SIGNAL_BYTES = 100_000
RESET_SECONDS = 600  # how long a password reset code is valid
RESET_TRIES = 5


def account_with(email):
    return User.objects.filter(email__iexact=email, is_active=True).order_by('id').first()


class RegisterView(APIView):
    authentication_classes = []
    permission_classes = [AllowAny]

    def post(self, request):
        serializer = RegisterSerializer(data=request.data)
        serializer.is_valid(raise_exception=True)
        username = serializer.validated_data['username']
        password = serializer.validated_data['password']

        # "ALICE" would be too easy to confuse with "alice".
        if User.objects.filter(username__iexact=username).exists():
            return Response({'error': 'username already taken'}, status=status.HTTP_400_BAD_REQUEST)
        email = serializer.validated_data['email']
        if User.objects.filter(email__iexact=email).exists():
            return Response({'error': 'this email already has an account'}, status=status.HTTP_400_BAD_REQUEST)

        # Runs AUTH_PASSWORD_VALIDATORS from settings (min length 8, not too
        # common, not all digits, not similar to the username).
        try:
            validate_password(password, user=User(username=username))
        except ValidationError as e:
            return Response({'error': ' '.join(e.messages)}, status=status.HTTP_400_BAD_REQUEST)

        try:
            with transaction.atomic():
                user = User.objects.create_user(username=username, email=email, password=password)
        except IntegrityError:  # someone else took the name a moment ago
            return Response({'error': 'username already taken'}, status=status.HTTP_400_BAD_REQUEST)
        hub.publish(None, {'type': 'refresh'})  # the new person appears in all sidebars
        return Response(UserSerializer(user).data, status=status.HTTP_201_CREATED)


class LoginView(APIView):
    authentication_classes = []
    permission_classes = [AllowAny]
    throttle_classes = [ScopedRateThrottle]
    throttle_scope = 'login'

    def post(self, request):
        serializer = LoginSerializer(data=request.data)
        serializer.is_valid(raise_exception=True)
        username = serializer.validated_data['username']
        password = serializer.validated_data['password']

        try:
            user = User.objects.get(username=username)
        except User.DoesNotExist:
            make_password(password)  # takes as long as a real check, so the time does not reveal which names exist
            return Response({'error': 'invalid credentials'}, status=status.HTTP_401_UNAUTHORIZED)

        if not user.is_active or not user.check_password(password):
            return Response({'error': 'invalid credentials'}, status=status.HTTP_401_UNAUTHORIZED)

        # housekeeping: drop this user's expired sessions
        Session.objects.filter(user=user, expires_at__lte=timezone.now()).delete()
        session = Session.objects.create(user=user)

        return Response({
            'token': str(session.token),
            'expires_at': session.expires_at,
            'user': UserSerializer(user).data,
        })


class LogoutView(APIView):
    def post(self, request):
        request.auth.delete()  # request.auth is the Session from SessionTokenAuthentication
        return Response(status=status.HTTP_204_NO_CONTENT)


class PasswordView(APIView):
    throttle_classes = [ScopedRateThrottle]
    throttle_scope = 'login'

    def post(self, request):
        serializer = PasswordSerializer(data=request.data)
        serializer.is_valid(raise_exception=True)
        if not request.user.check_password(serializer.validated_data['old_password']):
            return Response({'error': 'the current password is wrong'}, status=status.HTTP_400_BAD_REQUEST)
        password = serializer.validated_data['new_password']
        try:
            validate_password(password, user=request.user)
        except ValidationError as e:
            return Response({'error': ' '.join(e.messages)}, status=status.HTTP_400_BAD_REQUEST)
        request.user.set_password(password)
        request.user.save(update_fields=['password'])
        # Whoever knew the old password is signed out everywhere else.
        Session.objects.filter(user=request.user).exclude(pk=request.auth.pk).delete()
        return Response(status=status.HTTP_204_NO_CONTENT)


class EmailView(APIView):
    """Accounts from before version 1.3 have no email yet. Needs the password, because the email can reset it."""
    throttle_classes = [ScopedRateThrottle]
    throttle_scope = 'login'

    def post(self, request):
        serializer = ChangeEmailSerializer(data=request.data)
        serializer.is_valid(raise_exception=True)
        if not request.user.check_password(serializer.validated_data['password']):
            return Response({'error': 'the current password is wrong'}, status=status.HTTP_400_BAD_REQUEST)
        email = serializer.validated_data['email']
        if User.objects.filter(email__iexact=email).exclude(pk=request.user.pk).exists():
            return Response({'error': 'this email already has an account'}, status=status.HTTP_400_BAD_REQUEST)
        request.user.email = email
        request.user.save(update_fields=['email'])
        return Response(status=status.HTTP_204_NO_CONTENT)


class ForgotPasswordView(APIView):
    """
    Step 1 of a password reset: emails a 6-digit code. During development the email
    is printed in the window of the HTTPS server (see MAILERS in settings.py).
    The codes are only kept in the memory of this server.
    """
    authentication_classes = []
    permission_classes = [AllowAny]
    throttle_classes = [ScopedRateThrottle]
    throttle_scope = 'reset'

    def post(self, request):
        serializer = EmailSerializer(data=request.data)
        serializer.is_valid(raise_exception=True)
        user = account_with(serializer.validated_data['email'])
        if user:
            code = f'{secrets.randbelow(10 ** 6):06}'
            cache.set(f'reset-tries:{user.pk}', 0, RESET_SECONDS)
            cache.set(f'reset-code:{user.pk}', code, RESET_SECONDS)
            send_mail('ThunderWire password reset',
                      f'Your code is {code}\n\nIt is valid for {RESET_SECONDS // 60} minutes. '
                      'If you did not ask for it, ignore this email.', None, [user.email])
        # The same answer for an unknown email: it must not reveal who has an account.
        return Response(status=status.HTTP_204_NO_CONTENT)


class ResetPasswordView(APIView):
    """Step 2: the code and a new password."""
    authentication_classes = []
    permission_classes = [AllowAny]
    throttle_classes = [ScopedRateThrottle]
    throttle_scope = 'reset'

    def post(self, request):
        serializer = ResetPasswordSerializer(data=request.data)
        serializer.is_valid(raise_exception=True)
        user = account_with(serializer.validated_data['email'])
        if not user or not self.code_is_right(user, serializer.validated_data['code']):
            return Response({'error': 'the code is wrong or no longer valid'}, status=status.HTTP_400_BAD_REQUEST)
        password = serializer.validated_data['new_password']
        try:
            validate_password(password, user=user)
        except ValidationError as e:
            return Response({'error': ' '.join(e.messages)}, status=status.HTTP_400_BAD_REQUEST)
        cache.delete(f'reset-code:{user.pk}')  # works only once
        user.set_password(password)
        user.save(update_fields=['password'])
        Session.objects.filter(user=user).delete()  # signed out everywhere
        return Response(status=status.HTTP_204_NO_CONTENT)

    def code_is_right(self, user, code):
        tries, right = f'reset-tries:{user.pk}', cache.get(f'reset-code:{user.pk}')
        if right is None:
            return False
        cache.add(tries, 0, RESET_SECONDS)
        if cache.incr(tries) > RESET_TRIES:
            return False
        if not secrets.compare_digest(code.strip().encode(), right.encode()):
            return False
        cache.set(tries, 0, RESET_SECONDS)  # a weak new password is not a wrong code
        return True


# ---- what the sidebar shows --------------------------------------------------

class OverviewView(APIView):
    """All people and groups with unread counts, for the sidebar."""

    def get(self, request):
        me = request.user
        shown = Message.objects.exclude(hidden_for=me)
        direct = shown.filter(group=None)
        last = Counter()  # user id -> newest message id
        for person, rows in (('recipient', direct.filter(sender=me)), ('sender', direct.filter(recipient=me))):
            for user_id, newest in rows.values_list(person).annotate(Max('id')).order_by():
                last[user_id] = max(last[user_id], newest)
        marks = ReadMark.objects.filter(user=me)
        unread = dict(
            direct.filter(recipient=me, deleted_at=None)
            .filter(id__gt=Coalesce(Subquery(marks.filter(peer=OuterRef('sender')).values('last_id')[:1]), 0))
            .values_list('sender').annotate(Count('id')).order_by())
        seen = dict(ReadMark.objects.filter(peer=me).values_list('user', 'last_id'))
        profiles = {p.user_id: p for p in Profile.objects.defer('photo')}

        def person(user):
            profile = profiles.get(user.id)
            return {
                'id': user.id, 'username': user.username,
                'status': profile.status if profile else '',
                'photo': profile.photo_version if profile else 0,
                'last_seen': profile.last_seen if profile else None,
                'online': hub.is_online(user.id),
                'last_id': last[user.id], 'unread': unread.get(user.id, 0), 'seen': seen.get(user.id, 0),
            }

        mine = Group.objects.filter(members=me)
        group_last = dict(shown.filter(group__in=mine).values_list('group').annotate(Max('id')).order_by())
        group_unread = dict(
            shown.filter(group__in=mine, deleted_at=None).exclude(sender=me)
            .filter(id__gt=Coalesce(Subquery(marks.filter(group=OuterRef('group')).values('last_id')[:1]), 0))
            .values_list('group').annotate(Count('id')).order_by())
        groups = Group.objects.filter(Q(is_public=True) | Q(pk__in=mine)).prefetch_related(
            Prefetch('members', User.objects.only('id'))).order_by('name', 'id')

        return Response({
            'me': {**person(me), 'email': me.email},  # nobody else sees it
            'users': [person(u) for u in User.objects.filter(is_active=True).exclude(pk=me.pk).order_by('username')],
            'groups': [{
                'id': g.id, 'name': g.name, 'is_public': g.is_public,
                'members': (members := sorted(m.id for m in g.members.all())),
                'joined': me.id in members,
                'last_id': group_last.get(g.id, 0), 'unread': group_unread.get(g.id, 0),
            } for g in groups],
        })


class UserListView(ListAPIView):
    serializer_class = UserSerializer

    def get_queryset(self):
        return User.objects.filter(is_active=True).exclude(pk=self.request.user.pk).order_by('username')


# ---- messages ------------------------------------------------------------------

class SendMessageView(APIView):
    """
    Plain REST way to store a message. The desktop app does not use it: it
    sends over UCP instead (see chat/ucp_handler.py).
    """
    def post(self, request):
        serializer = SendMessageSerializer(data=request.data)
        serializer.is_valid(raise_exception=True)
        chat = find_chat(request.user, user_id=serializer.validated_data['recipient_id'])
        content = serializer.validated_data['content']

        message = Message.objects.create(
            sender=request.user,
            **chat.target,
            content=content,
            checksum=crc32_hex(content),
            delivery_status=Message.DeliveryStatus.ACKED,
        )
        announce(message, new=True)
        return Response(MessageSerializer(message).data, status=status.HTTP_201_CREATED)


class MessageHistoryView(ListAPIView):
    """
    The newest 50 messages of ?chat=u5 or ?chat=g3, oldest first.
    &before=<id>: the 50 before that one. &since=<id>: everything from that one on.
    """
    serializer_class = MessageSerializer

    def get_queryset(self):
        messages = chat_from_key(self.request.user, self.request.query_params.get('chat')).messages()
        messages = MessageSerializer.prefetch(messages.exclude(hidden_for=self.request.user))
        before, since = self.number('before'), self.number('since')
        if since is not None:
            return messages.filter(id__gte=since).order_by('id')[:HISTORY_LIMIT_SINCE]
        if before is not None:
            messages = messages.filter(id__lt=before)
        return list(messages.order_by('-id')[:HISTORY_LIMIT])[::-1]

    def number(self, name):
        value = self.request.query_params.get(name)
        if value is None:
            return None
        if not re.fullmatch('[0-9]{1,18}', value):
            raise DRFValidationError({'error': f'{name} must be a message id'})
        return int(value)


class SearchView(ListAPIView):
    """The newest messages that contain ?q=, from all chats of the user."""
    serializer_class = MessageSerializer

    def get_queryset(self):
        words = self.request.query_params.get('q', '').strip().replace('\0', '')
        if len(words) < 2:
            return Message.objects.none()
        found = visible_messages(self.request.user).filter(content__icontains=words, deleted_at=None, is_call=False)
        found = found.exclude(hidden_for=self.request.user)
        return MessageSerializer.prefetch(found).order_by('-id')[:SEARCH_LIMIT]


class MessageView(APIView):
    """Edit or delete one of your own messages."""

    def own_message(self, request, msg_id):
        message = get_object_or_404(visible_messages(request.user), msg_id=msg_id, deleted_at=None)
        if message.sender_id != request.user.id or message.is_call:
            raise PermissionDenied('you can only change your own messages')
        return message

    def patch(self, request, msg_id):
        message = self.own_message(request, msg_id)
        if message.attachment_id:
            raise PermissionDenied('a file cannot be edited')
        serializer = ContentSerializer(data=request.data)
        serializer.is_valid(raise_exception=True)
        message.content = serializer.validated_data['content']
        message.edited_at = timezone.now()
        message.save(update_fields=['content', 'edited_at'])
        announce(message)
        return Response(MessageSerializer(message).data)

    def delete(self, request, msg_id):
        message = self.own_message(request, msg_id)
        attachment = message.attachment
        with transaction.atomic():
            message.content, message.attachment, message.deleted_at = '', None, timezone.now()
            message.save(update_fields=['content', 'attachment', 'deleted_at'])
            message.reactions.all().delete()
            if attachment:
                attachment.delete()
            announce(message)
        if attachment:
            attachment.file.delete(save=False)
        return Response(status=status.HTTP_204_NO_CONTENT)


class HideView(APIView):
    """Delete for me: everybody else keeps the message."""

    def post(self, request, msg_id):
        message = get_object_or_404(visible_messages(request.user), msg_id=msg_id)
        message.hidden_for.add(request.user)
        hub.publish([request.user.id], {'type': 'hidden', 'id': message.id, 'msg_id': str(message.msg_id)})
        return Response(status=status.HTTP_204_NO_CONTENT)


class ReactionView(APIView):
    """The same emoji again takes the reaction back."""

    def post(self, request, msg_id):
        serializer = ReactionInputSerializer(data=request.data)
        serializer.is_valid(raise_exception=True)
        message = get_object_or_404(visible_messages(request.user), msg_id=msg_id, deleted_at=None, is_call=False)
        reaction, created = Reaction.objects.get_or_create(
            message=message, user=request.user, emoji=serializer.validated_data['emoji'])
        if not created:
            reaction.delete()
        announce(message)
        return Response(status=status.HTTP_204_NO_CONTENT)


class ReadView(APIView):
    """This user has now seen the chat up to this message."""

    def post(self, request):
        chat = chat_from_key(request.user, request.data.get('chat'))
        serializer = ReadSerializer(data=request.data)
        serializer.is_valid(raise_exception=True)
        message_id = serializer.validated_data['message_id']
        if chat.mark_read(message_id) and chat.peer:
            hub.publish([chat.peer.id], {'type': 'seen', 'chat': chat.key_for(chat.peer.id), 'message_id': message_id})
        return Response(status=status.HTTP_204_NO_CONTENT)


class TypingView(APIView):
    def post(self, request):
        chat = chat_from_key(request.user, request.data.get('chat'))
        stopped = request.data.get('stopped') is True
        for user_id in chat.others():
            hub.publish([user_id], {'type': 'typing', 'chat': chat.key_for(user_id),
                                    'username': request.user.username, 'stopped': stopped})
        return Response(status=status.HTTP_204_NO_CONTENT)


# ---- files -----------------------------------------------------------------------

class FileUploadView(APIView):
    """
    Step 1 of sending a file: store it. The body is the file itself and ?chat=
    says who may read it. Step 2 is a UCP message with its id.
    """
    parser_classes = [FileUploadParser]

    def post(self, request):
        file = request.data.get('file')
        if not file:
            return Response({'error': 'the file is empty'}, status=status.HTTP_400_BAD_REQUEST)
        if file.size > settings.MAX_FILE_BYTES:
            return Response({'error': f'the file is larger than {settings.MAX_FILE_BYTES // 2 ** 20} MB'},
                            status=status.HTTP_413_REQUEST_ENTITY_TOO_LARGE)
        chat = chat_from_key(request.user, request.query_params.get('chat'))
        serializer = UploadSerializer(data={'name': file.name})
        serializer.is_valid(raise_exception=True)

        # housekeeping: files of this user that never became a message
        for old in Attachment.objects.filter(sender=request.user, message=None,
                                             created_at__lt=timezone.now() - KEEP_UNSENT_FILES):
            old.delete()
            old.file.delete(save=False)

        attachment = Attachment.objects.create(
            sender=request.user, **chat.target, name=serializer.validated_data['name'], size=file.size, file=file)
        return Response(AttachmentSerializer(attachment).data, status=status.HTTP_201_CREATED)


class FileView(APIView):
    """The file itself, for everybody who can see its message."""

    def get(self, request, file_id):
        attachment = get_object_or_404(
            Attachment, Q(message__in=visible_messages(request.user)) | Q(message=None, sender=request.user),
            pk=file_id)
        try:
            with attachment.file.open() as file:
                content = file.read()
        except FileNotFoundError:
            return Response({'error': 'the file is no longer on the server'}, status=status.HTTP_404_NOT_FOUND)
        # Always a plain download, so a browser never runs an uploaded page.
        return HttpResponse(content, content_type='application/octet-stream',
                            headers={'Content-Disposition': 'attachment'})


# ---- profile -----------------------------------------------------------------------

class ProfileView(APIView):
    def patch(self, request):
        serializer = StatusSerializer(data=request.data)
        serializer.is_valid(raise_exception=True)
        Profile.objects.update_or_create(user=request.user, defaults=serializer.validated_data)
        hub.publish(None, {'type': 'refresh'})
        return Response(status=status.HTTP_204_NO_CONTENT)


class PhotoView(APIView):
    """The app makes the photo small before it uploads it."""
    parser_classes = [FileUploadParser]

    def post(self, request):
        file = request.data.get('file')
        if not file or file.size > MAX_PHOTO_BYTES:
            return Response({'error': 'the photo is empty or too large'}, status=status.HTTP_400_BAD_REQUEST)
        photo = file.read()
        if not photo.startswith(b'\xff\xd8\xff'):
            return Response({'error': 'the photo must be a JPEG'}, status=status.HTTP_400_BAD_REQUEST)
        return self.save(request.user, photo)

    def delete(self, request):
        return self.save(request.user, None)

    def save(self, user, photo):
        # The version is a time, so an old number never comes back for a different photo.
        version = int(timezone.now().timestamp()) if photo else 0
        Profile.objects.update_or_create(user=user, defaults={'photo': photo, 'photo_version': version})
        hub.publish(None, {'type': 'refresh'})
        return Response({'photo': version})


class UserPhotoView(APIView):
    def get(self, request, user_id):
        profile = get_object_or_404(Profile, user_id=user_id, photo__isnull=False)
        return HttpResponse(bytes(profile.photo), content_type='image/jpeg')


# ---- groups ------------------------------------------------------------------------

class GroupListView(APIView):
    def post(self, request):
        serializer = GroupSerializer(data=request.data)
        serializer.is_valid(raise_exception=True)
        data = serializer.validated_data
        with transaction.atomic():
            group = Group.objects.create(name=data['name'], is_public=data['is_public'], created_by=request.user)
            group.members.set([request.user, *data['member_ids']])
        hub.publish(None, {'type': 'refresh'})
        return Response({'id': group.id, 'name': group.name}, status=status.HTTP_201_CREATED)


class GroupMembersView(APIView):
    """Any member can add people."""

    def post(self, request, group_id):
        group = find_chat(request.user, group_id=group_id).group
        serializer = MembersSerializer(data=request.data)
        serializer.is_valid(raise_exception=True)
        for user in serializer.validated_data['member_ids'].exclude(chat_groups=group):
            add_member(group, user)
        hub.publish(None, {'type': 'refresh'})
        return Response(status=status.HTTP_204_NO_CONTENT)


class GroupJoinView(APIView):
    def post(self, request, group_id):
        add_member(get_object_or_404(Group, pk=group_id, is_public=True), request.user)
        hub.publish(None, {'type': 'refresh'})
        return Response(status=status.HTTP_204_NO_CONTENT)


class GroupLeaveView(APIView):
    def post(self, request, group_id):
        find_chat(request.user, group_id=group_id).group.members.remove(request.user)
        hub.publish(None, {'type': 'refresh'})
        return Response(status=status.HTTP_204_NO_CONTENT)


def add_member(group, user):
    with transaction.atomic():
        group.members.add(user)
        find_chat(user, group_id=group.id).mark_read()  # old messages are not "new" for them


# ---- calls -------------------------------------------------------------------------

class CallSignalView(APIView):
    """
    Passes the call set-up (WebRTC) from one app to the other. Sound and picture
    then go directly between the two computers, not through the server or UCP.
    """

    def post(self, request):
        if int(request.META.get('CONTENT_LENGTH') or 0) > MAX_SIGNAL_BYTES:
            return Response({'error': 'too large'}, status=status.HTTP_413_REQUEST_ENTITY_TOO_LARGE)
        chat = chat_from_key(request.user, request.data.get('chat'))
        serializer = SignalSerializer(data=request.data)
        serializer.is_valid(raise_exception=True)
        if chat.peer is None:
            return Response({'error': 'calls are between two people'}, status=status.HTTP_400_BAD_REQUEST)
        call_signal(request.user, chat.peer.id, **serializer.validated_data)
        return Response({'online': hub.is_online(chat.peer.id)})


class CallLogView(APIView):
    """The line in the chat after a call, written by the caller's app."""

    def post(self, request):
        chat = chat_from_key(request.user, request.data.get('chat'))
        serializer = CallLogSerializer(data=request.data)
        serializer.is_valid(raise_exception=True)
        if chat.peer is None:
            return Response({'error': 'calls are between two people'}, status=status.HTTP_400_BAD_REQUEST)
        seconds = serializer.validated_data['seconds']
        name = 'video call' if serializer.validated_data['video'] else 'voice call'
        content = f'Missed {name}' if seconds is None else f'{name.capitalize()}, {seconds // 60}:{seconds % 60:02}'
        message, created = Message.objects.get_or_create(
            msg_id=serializer.validated_data['call_id'],
            defaults={'sender': request.user, **chat.target, 'content': content, 'is_call': True,
                      'checksum': crc32_hex(content), 'delivery_status': Message.DeliveryStatus.ACKED})
        if created:
            announce(message, new=True)
        return Response(status=status.HTTP_204_NO_CONTENT)


class StatusView(APIView):
    authentication_classes = []
    permission_classes = [AllowAny]

    def get(self, request):
        try:
            connection.ensure_connection()
            db_ok = True
        except Exception:
            db_ok = False

        return Response(
            {
                'status': 'ok' if db_ok else 'degraded',
                'database': 'up' if db_ok else 'down',
                'server_time': timezone.now(),
            },
            status=status.HTTP_200_OK if db_ok else status.HTTP_503_SERVICE_UNAVAILABLE,
        )
