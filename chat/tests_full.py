"""Tests of files, groups, calls and everything around a message."""
import asyncio
import json
import re
import threading
import time
import uuid
from datetime import timedelta
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest import mock
from asgiref.sync import sync_to_async
from django.contrib.auth.models import User
from django.core import mail
from django.core.cache import cache
from django.db import connection
from django.test import AsyncClient, TransactionTestCase, override_settings
from django.utils import timezone
from rest_framework.test import APITestCase
from ucp.engine import ErrorCode, Rejected
from ucp.message import ChatMessage, encode_message
from ucp.packet import Packet, PacketType
from . import live
from .models import Attachment, Group, Message, Session
from .tests import make_users
from .ucp_handler import store_message


def ucp(session, chat_id, text='', **fields):
    return Packet(PacketType.DATA, fields.pop('msg_id', None) or uuid.uuid4(),
                  encode_message(ChatMessage(session.token, chat_id, text, **fields)))


class FileTests(APITestCase):
    def setUp(self):
        folder = TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.folder = Path(folder.name)
        override = override_settings(MEDIA_ROOT=folder.name)
        override.enable()
        self.addCleanup(override.disable)
        self.alice, self.bob, self.session = make_users()
        self.sign_in(self.session)

    def sign_in(self, session):
        self.client.credentials(HTTP_AUTHORIZATION=f'Bearer {session.token}')

    def upload(self, content=b'\x89PNG data', name='my%20photo.png', to=None):
        return self.client.post(
            f'/api/files/?chat=u{to or self.bob.id}', content, content_type='application/octet-stream',
            headers={'Content-Disposition': f"attachment; filename*=UTF-8''{name}"})

    def packet(self, file_id, *, to=None, msg_id=None, session=None):
        return Packet(PacketType.DATA, msg_id or uuid.uuid4(), encode_message(ChatMessage(
            (session or self.session).token, to or self.bob.id, file_id=uuid.UUID(file_id))))

    def test_send_and_open_a_file(self):
        uploaded = self.upload(b'a\0\xff' * 1_000_000)  # large enough to go through a temporary file
        self.assertEqual(uploaded.status_code, 201, uploaded.data)
        packet = self.packet(uploaded.data['id'])
        store_message(packet)
        store_message(packet)  # a resend

        self.sign_in(Session.objects.create(user=self.bob))
        history = self.client.get(f'/api/messages/history/?chat=u{self.alice.id}').json()
        self.assertEqual([(m['content'], m['attachment']) for m in history],
                         [('my photo.png', {'id': uploaded.data['id'], 'name': 'my photo.png', 'size': 3_000_000})])
        answer = self.client.get(f"/api/files/{uploaded.data['id']}/")
        self.assertEqual(answer.content, b'a\0\xff' * 1_000_000)
        self.assertEqual((answer['Content-Type'], answer['Content-Disposition'], answer['X-Content-Type-Options']),
                         ('application/octet-stream', 'attachment', 'nosniff'))

    def test_only_the_two_people_can_open_it(self):
        url = f"/api/files/{self.upload().data['id']}/"
        self.assertEqual(self.client.get(url).status_code, 200)
        self.sign_in(Session.objects.create(user=User.objects.create_user('eve')))
        self.assertEqual(self.client.get(url).status_code, 404)
        self.client.credentials()
        self.assertEqual(self.client.get(url).status_code, 401)
        self.assertEqual(self.upload().status_code, 401)

    def test_bad_uploads_are_refused(self):
        with override_settings(MAX_FILE_BYTES=10):
            self.assertEqual(self.upload(b'x' * 11).status_code, 413)
            self.assertEqual(self.upload(b'x' * 10).status_code, 201)
        for bad in (self.upload(b''), self.upload(to=999999), self.upload(to='x'), self.upload(name='%00'),
                    self.client.post('/api/files/', b'x', content_type='application/octet-stream')):
            self.assertEqual(bad.status_code, 400)

    def test_the_name_is_cleaned_and_never_used_as_a_path(self):
        r = self.upload(name='..%2F..%2Fevil%E2%80%AEgnp.exe')
        self.assertEqual(r.data['name'], 'evilgnp.exe')
        self.assertEqual([p.name for p in self.folder.iterdir()], [r.data['id']])

    def test_a_file_message_needs_your_own_unsent_file(self):
        file_id = self.upload().data['id']
        bobs = Session.objects.create(user=self.bob)
        eve = User.objects.create_user('eve')
        for packet in (self.packet(str(uuid.uuid4())), self.packet(file_id, to=eve.id),
                       self.packet(file_id, session=bobs, to=self.alice.id)):
            with self.assertRaises(Rejected) as caught:
                store_message(packet)
            self.assertEqual(caught.exception.code, ErrorCode.BAD_REQUEST)
        store_message(self.packet(file_id))
        with self.assertRaises(Rejected) as caught:
            store_message(self.packet(file_id))
        self.assertEqual(caught.exception.code, ErrorCode.CONFLICT)

    def test_old_unsent_files_are_removed(self):
        sent, unsent, fresh = (self.upload().data['id'] for _ in range(3))
        store_message(self.packet(sent))
        Attachment.objects.exclude(pk=fresh).update(created_at=timezone.now() - timedelta(days=8))
        newest = self.upload().data['id']
        self.assertEqual({p.name for p in self.folder.iterdir()}, {sent, fresh, newest})

    def test_a_file_missing_on_disk_is_reported(self):
        file_id = self.upload().data['id']
        (self.folder / file_id).unlink()
        self.assertEqual(self.client.get(f'/api/files/{file_id}/').status_code, 404)


class ChatTestCase(APITestCase):
    def setUp(self):
        cache.clear()
        self.alice, self.bob, self.session = make_users()
        self.eve = User.objects.create_user('eve')
        self.sessions = {u: Session.objects.create(user=u) for u in (self.alice, self.bob, self.eve)}

    def call(self, user, method, path, data=None, expect=None):
        self.client.credentials(HTTP_AUTHORIZATION=f'Bearer {self.sessions[user].token}')
        r = getattr(self.client, method)(f'/api{path}', data, format='json')
        if expect:
            self.assertEqual(r.status_code, expect, r.data)
        return r

    def send(self, sender, to, text, **fields):
        return store_message(ucp(self.sessions[sender], to.id, text, is_group=isinstance(to, Group), **fields))

    def overview(self, user):
        data = self.call(user, 'get', '/overview/', expect=200).json()
        return {**{u['username']: u for u in data['users']}, **{g['name']: g for g in data['groups']}}

    def assertRejected(self, code, *args, **kwargs):
        with self.assertRaises(Rejected) as caught:
            self.send(*args, **kwargs)
        self.assertEqual(caught.exception.code, code)


class MessageActionTests(ChatTestCase):
    def test_edit_and_delete_only_your_own(self):
        m = self.send(self.alice, self.bob, 'helo')
        url = f'/messages/{m.msg_id}/'
        self.call(self.bob, 'patch', url, {'content': 'x'}, 403)
        self.call(self.bob, 'delete', url, expect=403)
        self.call(self.eve, 'patch', url, {'content': 'x'}, 404)
        self.call(self.eve, 'delete', url, expect=404)
        self.call(self.alice, 'patch', url, {'content': ' '}, 400)
        r = self.call(self.alice, 'patch', url, {'content': 'hello'}, 200)
        self.assertEqual(r.data['content'], 'hello')
        self.assertIsNotNone(r.data['edited_at'])
        self.call(self.bob, 'post', f'{url}react/', {'emoji': '👍'}, 204)
        self.call(self.alice, 'delete', url, expect=204)
        row = self.call(self.bob, 'get', f'/messages/history/?chat=u{self.alice.id}').json()[0]
        self.assertEqual((row['content'], row['reactions']), ('', []))
        self.assertIsNotNone(row['deleted_at'])
        for method, path in (('patch', url), ('delete', url), ('post', f'{url}react/')):
            self.call(self.alice, method, path, {'content': 'x', 'emoji': '👍'}, 404)

    def test_delete_for_me_hides_it_only_for_me(self):
        kept, m = self.send(self.alice, self.bob, 'first'), self.send(self.alice, self.bob, 'secret words')
        history = lambda user, other: [row['content'] for row in self.call(
            user, 'get', f'/messages/history/?chat=u{other.id}').json()]
        url = f'/messages/{m.msg_id}/'
        self.call(self.eve, 'post', f'{url}hide/', expect=404)
        for _ in range(2):
            self.call(self.bob, 'post', f'{url}hide/', expect=204)  # also somebody else's message
        self.assertEqual(history(self.bob, self.alice), ['first'])
        self.assertEqual(history(self.alice, self.bob), ['first', 'secret words'])
        self.assertEqual(self.call(self.bob, 'get', '/messages/search/', {'q': 'secret'}).json(), [])
        self.assertEqual(len(self.call(self.alice, 'get', '/messages/search/', {'q': 'secret'}).json()), 1)
        shown = self.overview(self.bob)['alice']
        self.assertEqual((shown['unread'], shown['last_id']), (1, kept.id))
        self.assertEqual(self.overview(self.alice)['bob']['last_id'], m.id)
        # A later change is not sent to bob, and a late resend does not bring it back.
        with mock.patch.object(live.connection, 'close'):
            self.assertEqual(live._load_message(m.pk)[1], [self.alice.id])
        self.send(self.alice, self.bob, 'secret words', msg_id=m.msg_id)
        self.assertEqual(history(self.bob, self.alice), ['first'])
        self.call(self.alice, 'delete', url, expect=204)
        self.call(self.alice, 'post', f'{url}hide/', expect=204)  # also the line that is left
        self.assertEqual(history(self.alice, self.bob), ['first'])

    def test_delete_for_me_in_a_group(self):
        group = Group.objects.create(name='team', is_public=False)
        group.members.set([self.alice, self.bob])
        m = self.send(self.alice, group, 'hi all')
        self.call(self.bob, 'post', f'/messages/{m.msg_id}/hide/', expect=204)
        self.assertEqual((self.overview(self.bob)['team']['unread'], self.overview(self.bob)['team']['last_id']), (0, 0))
        self.assertEqual(self.overview(self.alice)['team']['last_id'], m.id)

    def test_reactions_toggle(self):
        url = f'/messages/{self.send(self.alice, self.bob, "hi").msg_id}/react/'
        shown = lambda: [(r['emoji'], r['user']['username']) for r in self.call(
            self.alice, 'get', f'/messages/history/?chat=u{self.bob.id}').json()[0]['reactions']]
        for user, emoji in ((self.bob, '👍'), (self.alice, '👍'), (self.bob, '❤️')):
            self.call(user, 'post', url, {'emoji': emoji}, 204)
        self.assertEqual(shown(), [('👍', 'bob'), ('👍', 'alice'), ('❤️', 'bob')])
        self.call(self.bob, 'post', url, {'emoji': '👍'}, 204)
        self.assertEqual(shown(), [('👍', 'alice'), ('❤️', 'bob')])
        self.call(self.eve, 'post', url, {'emoji': '👍'}, 404)
        for bad in ('', 'ok', '<b>', '5', 'سلام'):
            self.call(self.bob, 'post', url, {'emoji': bad}, 400)

    def test_reply_stays_inside_the_chat(self):
        first = self.send(self.alice, self.bob, 'question')
        self.send(self.bob, self.alice, 'answer', reply_to=first.msg_id)
        row = self.call(self.alice, 'get', f'/messages/history/?chat=u{self.bob.id}').json()[1]
        self.assertEqual((row['reply_to']['content'], row['reply_to']['sender']['username']), ('question', 'alice'))
        self.assertRejected(ErrorCode.BAD_REQUEST, self.bob, self.eve, 'leak', reply_to=first.msg_id)
        self.assertRejected(ErrorCode.BAD_REQUEST, self.bob, self.alice, 'x', reply_to=uuid.uuid4())

    def test_unread_and_seen(self):
        for text in ('1', '2', '3'):
            last = self.send(self.alice, self.bob, text)
        self.assertEqual(self.overview(self.bob)['alice']['unread'], 3)
        self.assertEqual(self.overview(self.alice)['bob']['unread'], 0)
        self.assertEqual(self.overview(self.alice)['bob']['last_id'], last.id)
        read = lambda message_id: self.call(
            self.bob, 'post', '/read/', {'chat': f'u{self.alice.id}', 'message_id': message_id}, 204)
        read(last.id - 1)
        self.assertEqual(self.overview(self.bob)['alice']['unread'], 1)
        read(last.id - 2)  # an older answer that arrives late changes nothing
        self.assertEqual(self.overview(self.alice)['bob']['seen'], last.id - 1)
        read(10 ** 12)  # never further than what exists
        self.assertEqual(self.overview(self.alice)['bob']['seen'], last.id)
        self.send(self.alice, self.bob, '4')
        self.assertEqual(self.overview(self.bob)['alice']['unread'], 1)

    def test_search_finds_only_your_chats(self):
        self.send(self.alice, self.bob, 'the Quarterly report')
        self.send(self.eve, self.bob, 'report for eve')
        found = lambda user, q: [m['content'] for m in self.call(user, 'get', '/messages/search/', {'q': q}).json()]
        self.assertEqual(found(self.alice, 'REPORT'), ['the Quarterly report'])
        self.assertEqual(found(self.bob, 'report'), ['report for eve', 'the Quarterly report'])
        self.assertEqual(found(self.bob, 'r'), [])
        self.assertEqual(found(self.bob, '100%'), [])


class GroupTests(ChatTestCase):
    def create(self, user, name, public, *members, expect=201):
        r = self.call(user, 'post', '/groups/', {
            'name': name, 'is_public': public, 'member_ids': [m.id for m in members]}, expect)
        return Group.objects.get(pk=r.data['id']) if expect == 201 else None

    def test_private_group(self):
        group = self.create(self.alice, 'team', False, self.bob)
        m = self.send(self.alice, group, 'hi all')
        self.send(self.bob, group, 'hi', reply_to=m.msg_id)
        self.assertEqual(self.overview(self.bob)['team']['unread'], 1)
        self.assertEqual(self.overview(self.bob)['alice']['unread'], 0)  # a group is not a direct message
        self.assertNotIn('team', self.overview(self.eve))
        self.assertRejected(ErrorCode.BAD_REQUEST, self.eve, group, 'let me in')
        for method, path, data, code in (
                ('get', f'/messages/history/?chat=g{group.id}', None, 400), ('post', f'/groups/{group.id}/join/', None, 404),
                ('post', f'/groups/{group.id}/members/', {'member_ids': [self.eve.id]}, 400),
                ('post', f'/messages/{m.msg_id}/react/', {'emoji': '👍'}, 404), ('post', '/typing/', {'chat': f'g{group.id}'}, 400)):
            self.call(self.eve, method, path, data, code)
        self.assertEqual(self.call(self.eve, 'get', '/messages/search/?q=hi').json(), [])

        self.call(self.bob, 'post', f'/groups/{group.id}/members/', {'member_ids': [self.eve.id, 999999]}, 204)
        self.assertEqual(self.overview(self.eve)['team']['unread'], 0)
        self.assertEqual(len(self.call(self.eve, 'get', f'/messages/history/?chat=g{group.id}').json()), 2)

        self.call(self.alice, 'post', f'/groups/{group.id}/leave/', expect=204)
        self.assertNotIn('team', self.overview(self.alice))
        self.call(self.alice, 'delete', f'/messages/{m.msg_id}/', expect=404)
        self.assertEqual(self.call(self.alice, 'get', '/messages/search/?q=hi').json(), [])

    def test_channel(self):
        group = self.create(self.alice, '#general', True)
        self.assertEqual(group.name, 'general')
        self.create(self.bob, 'General', True, expect=400)
        self.create(self.bob, ' # ', True, expect=400)
        self.send(self.alice, group, 'welcome')
        self.assertEqual((self.overview(self.bob)['general']['joined'], self.overview(self.bob)['general']['unread']), (False, 0))
        self.assertRejected(ErrorCode.BAD_REQUEST, self.bob, group, 'not joined yet')
        self.call(self.bob, 'post', f'/groups/{group.id}/join/', expect=204)
        self.call(self.bob, 'post', f'/groups/{group.id}/join/', expect=204)
        self.send(self.bob, group, 'thanks')
        self.assertEqual(self.overview(self.alice)['general']['unread'], 1)

    def test_same_number_for_person_and_group_is_not_mixed_up(self):
        group = Group.objects.create(pk=self.bob.id, name='same', is_public=False)
        group.members.set([self.alice, self.eve])
        msg_id = uuid.uuid4()
        self.send(self.alice, group, 'x', msg_id=msg_id)
        self.assertRejected(ErrorCode.CONFLICT, self.alice, self.bob, 'x', msg_id=msg_id)
        self.assertEqual(self.call(self.alice, 'get', f'/messages/history/?chat=u{self.bob.id}').json(), [])


class ProfileTests(ChatTestCase):
    def test_status_and_photo(self):
        self.call(self.alice, 'patch', '/profile/', {'status': 'In a meeting'}, 204)
        self.call(self.alice, 'patch', '/profile/', {'status': 'x' * 101}, 400)
        upload = lambda data: self.client.post('/api/profile/photo/', data, content_type='image/jpeg',
                                               headers={'Content-Disposition': 'attachment; filename=p.jpg'})
        photo = b'\xff\xd8\xff' + bytes(500)
        self.assertEqual(upload(photo).status_code, 200)
        for bad in (b'<svg>', b'', photo + bytes(200_000)):
            self.assertEqual(upload(bad).status_code, 400)
        shown = self.overview(self.bob)['alice']
        self.assertEqual(shown['status'], 'In a meeting')
        self.assertGreater(shown['photo'], 0)
        r = self.client.get(f'/api/users/{self.alice.id}/photo/')
        self.assertEqual((r.content, r['Content-Type']), (photo, 'image/jpeg'))
        self.call(self.alice, 'delete', '/profile/photo/', expect=200)
        self.assertEqual(self.overview(self.bob)['alice']['photo'], 0)
        self.assertEqual(self.client.get(f'/api/users/{self.alice.id}/photo/').status_code, 404)

    def test_change_password(self):
        self.alice.set_password('old-Secret-1')
        self.alice.save()
        for old, new in (('wrong', 'new-Secret-1'), ('old-Secret-1', '123')):
            self.call(self.alice, 'post', '/password/', {'old_password': old, 'new_password': new}, 400)
        self.call(self.alice, 'post', '/password/', {'old_password': 'old-Secret-1', 'new_password': 'new-Secret-1'}, 204)
        self.alice.refresh_from_db()
        self.assertTrue(self.alice.check_password('new-Secret-1'))
        self.assertEqual(list(Session.objects.filter(user=self.alice)), [self.sessions[self.alice]])


class PasswordResetTests(ChatTestCase):
    def setUp(self):
        super().setUp()
        cache.clear()
        self.alice.email = 'alice@example.org'
        self.alice.set_password('old-Secret-1')
        self.alice.save()

    def post(self, path, **data):
        return self.client.post(f'/api/password/{path}/', data, format='json')

    def ask(self, email='alice@example.org'):
        self.assertEqual(self.post('forgot', email=email).status_code, 204)
        return re.search(r'code is (\d{6})', mail.outbox[-1].body)[1] if mail.outbox else None

    def reset(self, code, password='new-Secret-1', email='alice@example.org'):
        return self.post('reset', email=email, code=code, new_password=password).status_code

    def has_password(self, password):
        self.alice.refresh_from_db()
        return self.alice.check_password(password)

    def test_reset_works_once_and_signs_out_everywhere(self):
        code = self.ask('ALICE@example.org')
        self.assertEqual(mail.outbox[0].to, ['alice@example.org'])
        self.assertEqual(self.reset(code, '123'), 400)  # too weak; the code stays valid
        self.assertEqual(self.reset(f' {code} '), 204)
        self.assertTrue(self.has_password('new-Secret-1'))
        self.assertFalse(Session.objects.filter(user=self.alice).exists())
        self.assertTrue(Session.objects.filter(user=self.bob).exists())
        self.assertEqual(self.reset(code, 'other-Secret-1'), 400)

    def test_unknown_email_gets_the_same_answer_and_no_code(self):
        self.assertIsNone(self.ask('nobody@example.org'))
        self.assertEqual(self.reset('000000', email='nobody@example.org'), 400)
        self.assertEqual(self.reset('000000'), 400)  # nobody asked for a code

    def test_guessing_is_stopped(self):
        code = self.ask()
        wrong = f'{(int(code) + 1) % 10 ** 6:06}'
        for _ in range(5):
            self.assertEqual(self.reset(wrong), 400)
        self.assertEqual(self.reset(code), 400)  # too late, even with the right one
        self.assertTrue(self.has_password('old-Secret-1'))
        for _ in range(3):
            self.ask()
        self.assertEqual(self.post('forgot', email='alice@example.org').status_code, 429)

    def test_only_the_newest_code_of_this_account_works(self):
        first, second = self.ask(), self.ask()
        if first != second:
            self.assertEqual(self.reset(first), 400)
        self.bob.email = 'bob@example.org'
        self.bob.save()
        self.assertEqual(self.reset(second, email='bob@example.org'), 400)
        with mock.patch('django.core.cache.backends.locmem.time.time', return_value=time.time() + 601):
            self.assertEqual(self.reset(second), 400)
        self.assertEqual(self.reset(self.ask()), 204)

    def test_email_change_needs_the_password(self):
        self.call(self.alice, 'post', '/email/', {'email': 'new@example.org', 'password': 'wrong'}, 400)
        self.call(self.alice, 'post', '/email/', {'email': 'New@example.org', 'password': 'old-Secret-1'}, 204)
        me = self.call(self.alice, 'get', '/overview/').json()
        self.assertEqual(me['me']['email'], 'new@example.org')
        self.assertNotIn('email', me['users'][0])
        self.bob.set_password('bob-Secret-1')
        self.bob.save()
        self.call(self.bob, 'post', '/email/', {'email': 'NEW@example.org', 'password': 'bob-Secret-1'}, 400)


class CallTests(ChatTestCase):
    def test_log_is_written_once(self):
        call_id = str(uuid.uuid4())
        for seconds in (125, 126):
            self.call(self.alice, 'post', '/calls/log/', {
                'chat': f'u{self.bob.id}', 'call_id': call_id, 'video': True, 'seconds': seconds}, 204)
        self.call(self.alice, 'post', '/calls/log/', {
            'chat': f'u{self.bob.id}', 'call_id': str(uuid.uuid4()), 'video': False, 'seconds': None}, 204)
        rows = self.call(self.bob, 'get', f'/messages/history/?chat=u{self.alice.id}').json()
        self.assertEqual([(m['content'], m['is_call']) for m in rows], [('Video call, 2:05', True), ('Missed voice call', True)])
        self.call(self.alice, 'delete', f"/messages/{rows[0]['msg_id']}/", expect=403)

    def test_bad_signals(self):
        good = {'chat': f'u{self.bob.id}', 'call_id': str(uuid.uuid4()), 'kind': 'offer', 'data': {'sdp': 'x'}}
        self.assertEqual(self.call(self.alice, 'post', '/calls/signal/', good, 200).data, {'online': False})
        group = Group.objects.create(name='g', is_public=True)
        group.members.add(self.alice)
        for change in ({'kind': 'x'}, {'call_id': 'x'}, {'chat': f'g{group.id}'}, {'chat': 'u0'}):
            self.call(self.alice, 'post', '/calls/signal/', {**good, **change}, 400)
        self.call(self.alice, 'post', '/calls/signal/', {**good, 'data': 'x' * 100_000}, 413)


class LiveTests(TransactionTestCase):
    """The open request, including PostgreSQL's NOTIFY from another connection."""

    def test_events_stop_soon_after_the_session_is_over(self):
        alice, bob, session = make_users()

        async def scenario():
            response = await AsyncClient().get('/api/live/', headers={'Authorization': f'Bearer {session.token}'})
            lines = aiter(response.streaming_content)
            await anext(lines)
            await session.adelete()

            async def keep_talking():  # so the stream is never silent
                while True:
                    live.hub.publish([alice.id], {'type': 'typing'})
                    await asyncio.sleep(0.02)

            talking = asyncio.ensure_future(keep_talking())
            try:
                async with asyncio.timeout(5):
                    async for _ in lines:
                        pass
            finally:
                talking.cancel()
            await sync_to_async(lambda: connection.close())()

        with mock.patch.object(live, 'PING_SECONDS', 0.2), mock.patch.object(live, 'OFFLINE_DELAY', 0):
            asyncio.run(scenario())
        live.hub._loop = None

    def test_events(self):
        alice, bob, session = make_users()
        bobs = Session.objects.create(user=bob)
        bearer = lambda s: {'Authorization': f'Bearer {s.token}'}

        async def scenario():
            web = AsyncClient()
            self.assertEqual((await web.get('/api/live/')).status_code, 401)
            self.assertEqual((await web.get('/api/live/', headers={'Authorization': f'Bearer {uuid.uuid4()}'})).status_code, 401)
            post = lambda s, path, data: web.post(f'/api{path}', json.dumps(data), content_type='application/json', headers=bearer(s))

            async def until(lines, kind):
                async with asyncio.timeout(8):
                    async for line in lines:
                        event = json.loads(line)
                        if event['type'] == kind:
                            return event

            call = {'chat': f'u{bob.id}', 'call_id': str(uuid.uuid4()), 'data': {'sdp': 'v' * 20_000}}
            lines = aiter((await web.get('/api/live/', headers=bearer(session))).streaming_content)
            await until(lines, 'refresh')  # PostgreSQL is being listened to
            self.assertEqual((await post(session, '/calls/signal/', {**call, 'kind': 'offer'})).json(), {'online': False})
            bob_lines = aiter((await web.get('/api/live/', headers=bearer(bobs))).streaming_content)
            # Bob opens the app while it rings; the set-up is larger than NOTIFY allows.
            signal = await until(bob_lines, 'signal')
            self.assertEqual((signal['kind'], signal['from']['username'], len(signal['data']['sdp'])), ('offer', 'alice', 20_000))
            self.assertEqual((await until(lines, 'presence'))['user_id'], bob.id)
            self.assertEqual((await post(session, '/calls/signal/', {**call, 'kind': 'ice'})).json(), {'online': True})

            # Like the UCP server: another thread with its own database connection.
            thread = threading.Thread(target=self.store, args=(ucp(bobs, alice.id, 'live!'),))
            thread.start()
            event = await until(lines, 'message')
            thread.join()
            self.assertEqual((event['new'], event['message']['content'], event['message']['sender']['username']), (True, 'live!', 'bob'))
            await post(session, '/typing/', {'chat': f'u{bob.id}'})
            typing = await until(bob_lines, 'typing')
            self.assertEqual((typing['chat'], typing['stopped']), (f'u{alice.id}', False))
            await post(session, '/typing/', {'chat': f'u{bob.id}', 'stopped': True})
            self.assertTrue((await until(bob_lines, 'typing'))['stopped'])
            await post(session, '/read/', {'chat': f'u{bob.id}', 'message_id': event['message']['id']})
            self.assertEqual((await until(bob_lines, 'seen'))['message_id'], event['message']['id'])

            with mock.patch.object(live, 'OFFLINE_DELAY', 0):
                waiting = asyncio.ensure_future(anext(bob_lines))
                await asyncio.sleep(0.1)
                waiting.cancel()  # what the server does when the app disappears
                event = await until(lines, 'presence')
            self.assertEqual((event['user_id'], event['online']), (bob.id, False))
            waiting = asyncio.ensure_future(anext(lines))
            await asyncio.sleep(0.1)
            waiting.cancel()
            await asyncio.sleep(0.1)
            await sync_to_async(lambda: connection.close())()  # the one that the requests above used
            live.hub._loop = None  # ends the listening thread, so the test database can be removed
            await asyncio.sleep(3)
        asyncio.run(scenario())

    @staticmethod
    def store(packet):
        try:
            store_message(packet)
        finally:
            connection.close()

    def test_signals_of_finished_calls_are_not_repeated(self):
        hub = live.Hub()
        event = lambda call_id, kind: {'type': 'signal', 'call_id': call_id, 'kind': kind}
        for call_id, kind in (('a', 'offer'), ('a', 'hangup'), ('b', 'offer'), ('b', 'answer'), ('b', 'ice'), ('c', 'offer')):
            hub._signal([1], event(call_id, kind))
        for _ in range(2):  # also after a second reconnect
            self.assertEqual([(e['call_id'], e['kind']) for e in hub._recent_signals(1)],
                             [('b', 'answer'), ('b', 'ice'), ('c', 'offer')])
