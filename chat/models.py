import uuid
from datetime import timedelta
from django.db import models
from django.db.models import Q
from django.contrib.auth.models import User
from django.utils import timezone

SESSION_LIFETIME = timedelta(hours=24)


def one_target(name):
    """A row belongs to one person or to one group, never to both or none."""
    return models.CheckConstraint(
        name=name,
        condition=Q(recipient__isnull=False, group__isnull=True) | Q(recipient__isnull=True, group__isnull=False))


class Profile(models.Model):
    user = models.OneToOneField(User, primary_key=True, related_name='profile', on_delete=models.CASCADE)
    status = models.CharField(max_length=100, blank=True)
    photo = models.BinaryField(null=True)  # a small JPEG, made by the app
    photo_version = models.PositiveIntegerField(default=0)  # 0 = no photo; changes with every new one
    last_seen = models.DateTimeField(null=True)


class Group(models.Model):
    """A channel (public: everyone can find and join it) or a private group."""
    name = models.CharField(max_length=60)
    is_public = models.BooleanField()
    created_by = models.ForeignKey(User, related_name='+', null=True, on_delete=models.SET_NULL)
    members = models.ManyToManyField(User, related_name='chat_groups')
    created_at = models.DateTimeField(auto_now_add=True)

    def __str__(self):
        return self.name


def stored_name(attachment, filename):
    return str(attachment.id)  # never the sender's file name: it is not trusted


class Attachment(models.Model):
    """An uploaded file. It belongs to a chat as soon as a message points to it."""
    id = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)
    sender = models.ForeignKey(User, related_name='+', on_delete=models.CASCADE)
    recipient = models.ForeignKey(User, related_name='+', null=True, on_delete=models.CASCADE)
    group = models.ForeignKey(Group, related_name='+', null=True, on_delete=models.CASCADE)
    name = models.CharField(max_length=255)
    size = models.PositiveIntegerField()
    file = models.FileField(upload_to=stored_name)
    created_at = models.DateTimeField(auto_now_add=True)

    class Meta:
        constraints = [one_target('attachment_one_target')]

    def __str__(self):
        return self.name


class Message(models.Model):
    class DeliveryStatus(models.IntegerChoices):
        PENDING = 0, 'pending'
        ACKED = 1, 'acked'
        FAILED = 2, 'delivery_failed'  # UCP: no ACK after 3 retries

    msg_id = models.UUIDField(default=uuid.uuid4, editable=False, unique=True)
    sender = models.ForeignKey(User, related_name='sent_messages', on_delete=models.CASCADE)
    recipient = models.ForeignKey(User, related_name='received_messages', null=True, blank=True,
                                  on_delete=models.CASCADE)
    group = models.ForeignKey(Group, related_name='messages', null=True, blank=True, on_delete=models.CASCADE)
    content = models.TextField(blank=True)  # for a file: its name; empty once deleted
    attachment = models.OneToOneField(Attachment, null=True, blank=True, on_delete=models.RESTRICT)
    reply_to = models.ForeignKey('self', related_name='+', null=True, blank=True, on_delete=models.SET_NULL)
    is_call = models.BooleanField(default=False)  # a line like "Voice call, 2 min 5 s"
    checksum = models.CharField(max_length=16)  # of the content as it was sent, also after an edit
    delivery_status = models.IntegerField(choices=DeliveryStatus.choices, default=DeliveryStatus.PENDING)
    timestamp = models.DateTimeField(auto_now_add=True)
    edited_at = models.DateTimeField(null=True, blank=True)
    # The row stays, so that a late resend cannot bring a deleted message back.
    deleted_at = models.DateTimeField(null=True, blank=True)
    hidden_for = models.ManyToManyField(User, related_name='+', blank=True)  # "Delete for me"

    class Meta:
        constraints = [one_target('message_one_target')]

    def __str__(self):
        return f'{self.sender} - {self.group or self.recipient} - {self.timestamp}'


class Reaction(models.Model):
    message = models.ForeignKey(Message, related_name='reactions', on_delete=models.CASCADE)
    user = models.ForeignKey(User, related_name='+', on_delete=models.CASCADE)
    emoji = models.CharField(max_length=16)

    class Meta:
        ordering = ['id']
        constraints = [models.UniqueConstraint(fields=['message', 'user', 'emoji'], name='one_reaction_each')]


class ReadMark(models.Model):
    """How far `user` has read one chat. Message ids only grow, so one number is enough."""
    user = models.ForeignKey(User, related_name='read_marks', on_delete=models.CASCADE)
    peer = models.ForeignKey(User, related_name='+', null=True, on_delete=models.CASCADE)
    group = models.ForeignKey(Group, related_name='+', null=True, on_delete=models.CASCADE)
    last_id = models.BigIntegerField()

    class Meta:
        constraints = [
            models.UniqueConstraint(fields=['user', 'peer'], name='one_mark_per_peer'),
            models.UniqueConstraint(fields=['user', 'group'], name='one_mark_per_group'),
        ]


def default_expiry():
    return timezone.now() + SESSION_LIFETIME


class Session(models.Model):
    token = models.UUIDField(default=uuid.uuid4, editable=False, unique=True)
    user = models.ForeignKey(User, related_name='auth_sessions', on_delete=models.CASCADE)
    created_at = models.DateTimeField(auto_now_add=True)
    expires_at = models.DateTimeField(default=default_expiry)

    @property
    def is_expired(self):
        return timezone.now() >= self.expires_at

    def __str__(self):
        return f'{self.user} - expires {self.expires_at}'
