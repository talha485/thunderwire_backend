"""
One name for every chat, as seen by one user: "u5" = direct messages with user 5,
"g3" = group 3. All rules about who may see what are in this file.
"""
import re
from dataclasses import dataclass

from django.contrib.auth.models import User
from django.db.models import Max, Q
from rest_framework.exceptions import ValidationError

from .models import Group, Message, ReadMark


@dataclass(frozen=True)
class Chat:
    me: User
    peer: User | None = None
    group: Group | None = None

    @property
    def target(self):
        """The fields of a new message or attachment in this chat."""
        return {'recipient': self.peer, 'group': self.group}

    def messages(self):
        if self.group:
            return Message.objects.filter(group=self.group)
        return Message.objects.filter(
            Q(sender=self.me, recipient=self.peer) | Q(sender=self.peer, recipient=self.me))

    def others(self):
        """Ids of everybody else in the chat."""
        if self.peer:
            return [self.peer.id]
        return [pk for pk in self.group.members.values_list('id', flat=True) if pk != self.me.id]

    def key_for(self, user_id):
        """The name of this chat in the app of one of the others."""
        return f'g{self.group.id}' if self.group else f'u{self.me.id}'

    def mark_read(self, message_id=None):
        """Returns True if something was unread before."""
        newest = self.messages().aggregate(newest=Max('id'))['newest'] or 0
        last_id = newest if message_id is None else min(message_id, newest)
        mark, created = ReadMark.objects.get_or_create(
            user=self.me, peer=self.peer, group=self.group, defaults={'last_id': last_id})
        return created or bool(
            ReadMark.objects.filter(pk=mark.pk, last_id__lt=last_id).update(last_id=last_id))


def find_chat(me, *, user_id=None, group_id=None) -> Chat:
    if group_id is not None:
        group = Group.objects.filter(pk=group_id, members=me).first()
        if group is None:
            raise ValidationError({'error': 'you are not a member of this group'})
        return Chat(me, group=group)
    peer = User.objects.filter(pk=user_id, is_active=True).exclude(pk=me.pk).first()
    if peer is None:
        raise ValidationError({'error': 'recipient does not exist'})
    return Chat(me, peer=peer)


def chat_from_key(me, key) -> Chat:
    match = re.fullmatch(r'([ug])([0-9]{1,9})', str(key))
    if not match:
        raise ValidationError({'error': 'unknown chat'})
    number = int(match[2])
    return find_chat(me, group_id=number) if match[1] == 'g' else find_chat(me, user_id=number)


def visible_messages(me):
    # A subquery instead of a join, which would repeat a message for every member.
    # Your own messages in a group you left are not visible either.
    return Message.objects.filter(
        Q(recipient=me) | Q(sender=me, group=None) | Q(group__in=Group.objects.filter(members=me)))
