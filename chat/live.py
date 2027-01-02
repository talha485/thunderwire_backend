"""
Live updates: every app keeps one HTTPS request open (GET /api/live/) and the
server writes one line of JSON for everything that happens.

    messages   Any process (the UCP server too) calls announce(). PostgreSQL's
               NOTIFY carries the id to the HTTPS server, which reads the message
               and passes it on. NOTIFY waits for the commit by itself.
    the rest   Typing, online and call signals start in the HTTPS server and go
               straight to the open requests. They are never stored.

Events are only a shortcut. After every (re)connect the app asks for everything
again, so a lost event is never a lost message.
"""
import asyncio
import json
import logging
import threading
import time
import uuid
from collections import defaultdict, deque

import psycopg
from asgiref.sync import sync_to_async
from django.conf import settings
from django.db import connection
from django.http import JsonResponse, StreamingHttpResponse
from django.utils import timezone
from rest_framework.exceptions import AuthenticationFailed

from .authentication import SessionTokenAuthentication
from .models import Message, Profile, Session

log = logging.getLogger(__name__)

CHANNEL = 'tw_messages'
PING_SECONDS = 15  # the app reconnects if it hears nothing for longer
OFFLINE_DELAY = 4  # a short reconnect should not look like leaving
SIGNAL_LIFETIME = 45  # seconds; an app that connects now still rings for a call that just started
MAX_WAITING_EVENTS = 1000


def announce(message, *, new=False):
    with connection.cursor() as cursor:
        cursor.execute('SELECT pg_notify(%s, %s)', [CHANNEL, f'{"new" if new else "changed"}:{message.pk}'])


class Hub:
    """The open requests of all apps. Its state is only touched on the event loop."""

    def __init__(self):
        self._loop = None
        self._streams = defaultdict(set)  # user id -> queues
        self._signals = defaultdict(lambda: deque(maxlen=300))  # user id -> (time, event)

    # ---- called from any thread ----

    def publish(self, user_ids, event):
        self._call(self._publish, None if user_ids is None else list(user_ids), event)

    def signal(self, user_ids, event):
        self._call(self._signal, list(user_ids), event)

    def is_online(self, user_id):
        return bool(self._streams.get(user_id))

    def _call(self, function, *args):
        if self._loop and not self._loop.is_closed():  # otherwise nobody is connected
            self._loop.call_soon_threadsafe(function, *args)

    # ---- on the event loop ----

    def _publish(self, user_ids, event):
        for user_id in list(self._streams) if user_ids is None else user_ids:
            for queue in self._streams.get(user_id, ()):
                if queue.qsize() < MAX_WAITING_EVENTS:
                    queue.put_nowait(event)

    def _signal(self, user_ids, event):
        for user_id in user_ids:
            self._signals[user_id].append((time.monotonic(), event))
        self._publish(user_ids, event)

    def _recent_signals(self, user_id):
        """Signals of calls that are still ringing or being set up."""
        now = time.monotonic()
        recent = [event for at, event in self._signals.pop(user_id, ()) if now - at < SIGNAL_LIFETIME]
        if recent:
            self._signals[user_id].extend((now, event) for event in recent)
        over = {e['call_id'] for e in recent if e['kind'] in ('decline', 'hangup', 'busy')}
        answered = {e['call_id'] for e in recent if e['kind'] == 'answer'}
        return [e for e in recent if e['call_id'] not in over
                and not (e['kind'] == 'offer' and e['call_id'] in answered)]

    def join(self, user_id):
        loop = asyncio.get_running_loop()
        if self._loop is not loop:
            self._loop = loop
            self._streams.clear()
            threading.Thread(target=self._listen, args=(loop,), daemon=True, name='tw-listen').start()
        queue = asyncio.Queue()
        for event in self._recent_signals(user_id):
            queue.put_nowait(event)
        first = not self.is_online(user_id)
        self._streams[user_id].add(queue)
        if first:
            self._publish(None, {'type': 'presence', 'user_id': user_id, 'online': True})
        return queue

    def leave(self, user_id, queue):
        self._streams[user_id].discard(queue)
        if not self._streams[user_id]:
            del self._streams[user_id]
            self._loop.call_later(OFFLINE_DELAY, self._announce_offline, user_id)

    def _announce_offline(self, user_id):
        if not self.is_online(user_id):
            self._loop.run_in_executor(None, _save_last_seen, user_id)
            self._publish(None, {'type': 'presence', 'user_id': user_id, 'online': False,
                                 'last_seen': timezone.now().isoformat()})

    # ---- its own thread: waits for PostgreSQL ----

    def _listen(self, loop):
        database = settings.DATABASES['default']
        started = False
        while self._loop is loop and not loop.is_closed():
            try:
                with psycopg.connect(
                        dbname=connection.settings_dict['NAME'], user=database['USER'],
                        password=database['PASSWORD'], host=database['HOST'], port=database['PORT'],
                        autocommit=True, connect_timeout=5) as listener:
                    listener.execute(f'LISTEN {CHANNEL}')
                    # Something may have happened before we were listening.
                    self.publish(None, {'type': 'refresh'})
                    started = True
                    while self._loop is loop and not loop.is_closed():
                        for notification in listener.notifies(timeout=2):
                            self._pass_on(*notification.payload.split(':'))
            except psycopg.Error as exc:
                log.error('live updates: no database (%s), trying again', exc)
                time.sleep(2 if started else 1)

    def _pass_on(self, what, message_id):
        try:
            message, user_ids = _load_message(message_id)
        except Exception:
            log.exception('live updates: cannot load message %s', message_id)
            self.publish(None, {'type': 'refresh'})
            return
        if message:
            self.publish(user_ids, {'type': 'message', 'new': what == 'new', 'message': message})


hub = Hub()


def _load_message(message_id):
    from .serializers import MessageSerializer  # it needs the models to be ready
    try:
        message = MessageSerializer.prefetch(Message.objects.filter(pk=message_id)).first()
        if message is None:
            return None, []
        if message.group_id:
            user_ids = list(message.group.members.values_list('id', flat=True))
        else:
            user_ids = [message.sender_id, message.recipient_id]
        # A later edit or reaction must not bring it back for those who deleted it for themselves.
        hidden_for = set(message.hidden_for.values_list('id', flat=True))
        user_ids = [user_id for user_id in user_ids if user_id not in hidden_for]
        return json.loads(json.dumps(MessageSerializer(message).data, default=str)), user_ids
    finally:
        connection.close()  # back to the pool


def _save_last_seen(user_id):
    try:
        Profile.objects.update_or_create(user_id=user_id, defaults={'last_seen': timezone.now()})
    except Exception:  # e.g. the account was just deleted
        log.warning('cannot save when user %s was last seen', user_id)
    finally:
        connection.close()


def _sign_in(request):
    try:
        return SessionTokenAuthentication().authenticate(request)
    finally:
        # This request stays open for hours; it must not keep a connection.
        connection.close()


def _still_signed_in(session_id):
    try:
        return Session.objects.filter(pk=session_id, expires_at__gt=timezone.now(), user__is_active=True).exists()
    finally:
        connection.close()


def _line(event):
    return json.dumps(event, default=str) + '\n'


async def live_view(request):
    """A plain Django view, because Django REST Framework views are not async."""
    try:
        signed_in = await sync_to_async(_sign_in)(request)
    except AuthenticationFailed as exc:
        return JsonResponse({'detail': str(exc.detail)}, status=401)
    if signed_in is None:
        return JsonResponse({'detail': 'please sign in'}, status=401)
    user, session = signed_in

    async def lines():
        queue = hub.join(user.id)
        checked_at = time.monotonic()
        try:
            yield _line({'type': 'hello'})
            while True:
                try:
                    event = await asyncio.wait_for(queue.get(), PING_SECONDS)
                except TimeoutError:
                    event = {'type': 'ping'}
                # Also when events keep coming: they must stop soon after the session is over.
                if time.monotonic() - checked_at >= PING_SECONDS:
                    if not await sync_to_async(_still_signed_in)(session.pk):
                        return
                    checked_at = time.monotonic()
                yield _line(event)
        finally:
            hub.leave(user.id, queue)

    return StreamingHttpResponse(lines(), content_type='application/x-ndjson', headers={'Cache-Control': 'no-store'})


def call_signal(sender, recipient_id, call_id, kind, data):
    event = {'type': 'signal', 'id': str(uuid.uuid4()), 'call_id': str(call_id), 'kind': kind, 'data': data,
             'from': {'id': sender.id, 'username': sender.username}, 'to': recipient_id}
    # The sender's own other windows stop ringing when one of them answers.
    both = kind in ('answer', 'decline', 'hangup')
    hub.signal([recipient_id, sender.id] if both else [recipient_id], event)
