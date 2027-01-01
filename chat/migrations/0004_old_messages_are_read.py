from django.db import migrations
from django.db.models import Max


def mark_read(apps, schema_editor):
    """Without this, every message from before the update would count as unread."""
    Message = apps.get_model('chat', 'Message')
    ReadMark = apps.get_model('chat', 'ReadMark')
    pairs = Message.objects.values_list('recipient', 'sender').annotate(Max('id')).order_by()
    ReadMark.objects.bulk_create(
        ReadMark(user_id=user, peer_id=peer, last_id=last_id) for user, peer, last_id in pairs)


class Migration(migrations.Migration):
    dependencies = [('chat', '0003_full_chat')]
    operations = [migrations.RunPython(mark_read, migrations.RunPython.noop)]
