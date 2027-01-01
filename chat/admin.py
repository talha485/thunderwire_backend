from django.contrib import admin
from .models import Attachment, Group, Message, Session


@admin.register(Message)
class MessageAdmin(admin.ModelAdmin):
    list_display = ['msg_id', 'sender', 'recipient', 'group', 'delivery_status', 'timestamp']
    list_filter = ['delivery_status']
    raw_id_fields = ['reply_to', 'attachment']


@admin.register(Attachment)
class AttachmentAdmin(admin.ModelAdmin):
    list_display = ['name', 'size', 'sender', 'recipient', 'group', 'created_at']


@admin.register(Group)
class GroupAdmin(admin.ModelAdmin):
    list_display = ['name', 'is_public', 'created_by', 'created_at']


@admin.register(Session)
class SessionAdmin(admin.ModelAdmin):
    list_display = ['user', 'created_at', 'expires_at']
