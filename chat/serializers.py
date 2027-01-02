from rest_framework import serializers
from django.contrib.auth.models import User
from django.contrib.auth.validators import UnicodeUsernameValidator
from .models import Attachment, Group, Message, Reaction


def clean_text(text):
    # Invisible characters can make "virus.exe" look like a picture. The two
    # that stay are needed for Urdu and for emoji.
    return ''.join(c for c in text if c.isprintable() or c in '\u200c\u200d')


class EmailSerializer(serializers.Serializer):
    email = serializers.EmailField(max_length=254)

    def validate_email(self, value):
        return value.lower()  # so that one address cannot belong to two accounts


class RegisterSerializer(EmailSerializer):
    username = serializers.CharField(max_length=150, validators=[UnicodeUsernameValidator()])
    password = serializers.CharField(max_length=128, trim_whitespace=False)


class LoginSerializer(serializers.Serializer):
    username = serializers.CharField()
    password = serializers.CharField(trim_whitespace=False)


class PasswordSerializer(serializers.Serializer):
    old_password = serializers.CharField(max_length=128, trim_whitespace=False)
    new_password = serializers.CharField(max_length=128, trim_whitespace=False)


class ChangeEmailSerializer(EmailSerializer):
    password = serializers.CharField(max_length=128, trim_whitespace=False)


class ResetPasswordSerializer(EmailSerializer):
    code = serializers.CharField(max_length=20)
    new_password = serializers.CharField(max_length=128, trim_whitespace=False)


class UserSerializer(serializers.ModelSerializer):
    class Meta:
        model = User
        fields = ['id', 'username']


class AttachmentSerializer(serializers.ModelSerializer):
    class Meta:
        model = Attachment
        fields = ['id', 'name', 'size']


class ReactionSerializer(serializers.ModelSerializer):
    user = UserSerializer(read_only=True)

    class Meta:
        model = Reaction
        fields = ['emoji', 'user']


class QuoteSerializer(serializers.ModelSerializer):
    """The message that another one replies to."""
    sender = UserSerializer(read_only=True)

    class Meta:
        model = Message
        fields = ['id', 'msg_id', 'sender', 'content', 'deleted_at']


class MessageSerializer(serializers.ModelSerializer):
    sender = UserSerializer(read_only=True)
    recipient = UserSerializer(read_only=True)
    attachment = AttachmentSerializer(read_only=True)
    reply_to = QuoteSerializer(read_only=True)
    reactions = ReactionSerializer(read_only=True, many=True)

    class Meta:
        model = Message
        fields = ['id', 'msg_id', 'sender', 'recipient', 'group', 'content', 'attachment', 'reply_to', 'reactions',
                  'is_call', 'checksum', 'delivery_status', 'timestamp', 'edited_at', 'deleted_at']

    @staticmethod
    def prefetch(queryset):
        return queryset.select_related(
            'sender', 'recipient', 'attachment', 'reply_to__sender').prefetch_related('reactions__user')


class ContentSerializer(serializers.Serializer):
    content = serializers.CharField(max_length=4000, trim_whitespace=False)

    def validate_content(self, value):
        if not value.strip():
            raise serializers.ValidationError('message cannot be empty')
        return value


class SendMessageSerializer(ContentSerializer):
    recipient_id = serializers.IntegerField(min_value=1, max_value=2 ** 31 - 1)


class ReactionInputSerializer(serializers.Serializer):
    emoji = serializers.CharField(max_length=16)

    def validate_emoji(self, value):
        # Every emoji has a part outside the ordinary letters and signs.
        if not any(ord(c) >= 0x2190 for c in value) or any(c.isalpha() for c in value):
            raise serializers.ValidationError('not an emoji')
        return value


class UploadSerializer(serializers.Serializer):
    name = serializers.CharField(max_length=255)

    def to_internal_value(self, data):
        return super().to_internal_value({'name': clean_text(data['name'])})


class StatusSerializer(serializers.Serializer):
    status = serializers.CharField(max_length=100, allow_blank=True)

    def validate_status(self, value):
        return clean_text(value)


class MembersSerializer(serializers.Serializer):
    member_ids = serializers.ListField(
        child=serializers.IntegerField(min_value=1, max_value=2 ** 31 - 1), max_length=500, allow_empty=True)

    def validate_member_ids(self, value):
        return User.objects.filter(pk__in=value, is_active=True)  # unknown ids are ignored


class GroupSerializer(MembersSerializer):
    name = serializers.CharField(max_length=60)
    is_public = serializers.BooleanField()

    def validate_name(self, value):
        name = clean_text(value).lstrip('#').strip()
        if not name:
            raise serializers.ValidationError('please enter a name')
        return name

    def validate(self, data):
        if data['is_public'] and Group.objects.filter(is_public=True, name__iexact=data['name']).exists():
            raise serializers.ValidationError({'name': 'a channel with this name already exists'})
        return data


class ReadSerializer(serializers.Serializer):
    message_id = serializers.IntegerField(min_value=1, max_value=2 ** 62)


class SignalSerializer(serializers.Serializer):
    KINDS = ['offer', 'answer', 'ice', 'decline', 'hangup', 'busy']
    call_id = serializers.UUIDField()
    kind = serializers.ChoiceField(KINDS)
    data = serializers.JSONField(allow_null=True, default=None)


class CallLogSerializer(serializers.Serializer):
    call_id = serializers.UUIDField()  # becomes the msg_id, so a call is logged once
    video = serializers.BooleanField()
    seconds = serializers.IntegerField(min_value=0, max_value=10 ** 6, allow_null=True)  # null = nobody answered
