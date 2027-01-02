import asyncio
import io
import logging
import uuid
from datetime import timedelta
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest import mock
from django.contrib.auth.hashers import make_password
from django.contrib.auth.models import User
from django.core.cache import cache
from django.db import OperationalError
from django.test import SimpleTestCase, TestCase, TransactionTestCase, override_settings
from django.utils import timezone
from rest_framework.test import APITestCase
from ucp.engine import ErrorCode, Rejected, UCPEngine, run
from ucp.message import ChatMessage, encode_message
from ucp.packet import Packet, PacketType
from .https_cert import load_or_create_certificate
from .models import Message, Session
from .ucp_handler import handle_packet, store_message
from .utils import crc32_hex


class ApiFlowTests(APITestCase):
    @classmethod
    def setUpTestData(cls):  # once for all tests, because hashing a password is slow
        cls.alice = User.objects.create_user('alice', password='pass12345')
        cls.bob = User.objects.create_user('bob', password='pass12345')

    def setUp(self):
        cache.clear()  # the login limit is counted there

    def login(self, username='alice'):
        r = self.client.post('/api/login/', {'username': username, 'password': 'pass12345'}, format='json')
        self.assertEqual(r.status_code, 200)
        self.client.credentials(HTTP_AUTHORIZATION=f"Bearer {r.data['token']}")
        return r.data['token']

    def test_register(self):
        r = self.client.post('/api/register/', {'username': 'carol', 'email': 'Carol@example.org', 'password': 'Str0ng-pass'}, format='json')
        self.assertEqual(r.status_code, 201)
        r = self.client.post('/api/register/', {'username': 'carol', 'email': 'Carol@example.org', 'password': 'Str0ng-pass'}, format='json')
        self.assertEqual(r.status_code, 400)
        self.assertEqual(r.data['error'], 'username already taken')

    def test_email_is_required_and_belongs_to_one_account(self):
        def register(name, **email):
            return self.client.post('/api/register/', {'username': name, 'password': 'Str0ng-pass', **email}, format='json')
        for bad in ({}, {'email': ''}, {'email': 'nobody'}):
            self.assertEqual(register('carol', **bad).status_code, 400)
        self.assertEqual(register('carol', email='Carol@Example.org').status_code, 201)
        self.assertEqual(User.objects.get(username='carol').email, 'carol@example.org')
        self.assertEqual(register('dave', email='CAROL@example.org').data['error'], 'this email already has an account')

    def test_register_rejects_weak_passwords(self):
        for bad in ['short', 'password', '12345678']:
            r = self.client.post('/api/register/', {'username': 'dave', 'email': 'dave@example.org', 'password': bad}, format='json')
            self.assertEqual(r.status_code, 400, bad)
            self.assertIn('error', r.data)
        self.assertFalse(User.objects.filter(username='dave').exists())

    def test_password_is_hashed_not_plaintext(self):
        self.assertTrue(self.alice.password.startswith('scrypt$'))

    def test_old_password_hash_is_upgraded_at_sign_in(self):
        old = make_password('pass12345', hasher='pbkdf2_sha256')
        User.objects.filter(pk=self.alice.pk).update(password=old)
        self.login()
        self.alice.refresh_from_db()
        self.assertTrue(self.alice.password.startswith('scrypt$'))
        self.login()

    def test_server_errors_are_shown(self):
        self.login()
        self.client.raise_request_exception = False
        with (mock.patch('chat.views.UserListView.get_queryset', side_effect=RuntimeError('boom')),
              mock.patch('sys.stderr', new_callable=io.StringIO) as shown):
            handler = logging.getLogger('django.request').handlers[0]
            with mock.patch.object(handler, 'stream', shown):
                self.assertEqual(self.client.get('/api/users/list/').status_code, 500)
        self.assertIn('RuntimeError: boom', shown.getvalue())

    def test_login_issues_24h_uuid_token(self):
        token = self.login()
        session = Session.objects.get(token=token)
        lifetime = session.expires_at - session.created_at
        self.assertAlmostEqual(lifetime.total_seconds(), 24 * 3600, delta=5)

    def test_bad_login(self):
        r = self.client.post('/api/login/', {'username': 'alice', 'password': 'nope'}, format='json')
        self.assertEqual(r.status_code, 401)

    def test_protected_endpoints_require_token(self):
        for url in ['/api/users/list/', '/api/messages/history/', '/api/overview/', '/api/messages/search/']:
            self.assertEqual(self.client.get(url).status_code, 401)
        self.assertEqual(self.client.post('/api/messages/send/', {}).status_code, 401)
        self.assertEqual(self.client.post('/api/logout/').status_code, 401)

    def test_garbage_and_expired_tokens_rejected(self):
        self.client.credentials(HTTP_AUTHORIZATION='Bearer not-a-uuid')
        self.assertEqual(self.client.get('/api/users/list/').status_code, 401)

        token = self.login()
        Session.objects.filter(token=token).update(expires_at=timezone.now() - timedelta(seconds=1))
        self.assertEqual(self.client.get('/api/users/list/').status_code, 401)
        self.assertFalse(Session.objects.filter(token=token).exists())

    def test_logout_invalidates_token(self):
        self.login()
        self.assertEqual(self.client.post('/api/logout/').status_code, 204)
        self.assertEqual(self.client.get('/api/users/list/').status_code, 401)

    def test_users_list_excludes_self(self):
        self.login()
        r = self.client.get('/api/users/list/')
        self.assertEqual([u['username'] for u in r.data], ['bob'])

    def test_send_and_history(self):
        self.login()
        r = self.client.post('/api/messages/send/', {'recipient_id': self.bob.id, 'content': 'hello bob'}, format='json')
        self.assertEqual(r.status_code, 201)
        self.assertEqual(r.data['checksum'], crc32_hex('hello bob'))
        self.assertEqual(r.data['recipient']['username'], 'bob')
        self.assertEqual(r.data['delivery_status'], Message.DeliveryStatus.ACKED)

        self.login('bob')
        r = self.client.get(f'/api/messages/history/?chat=u{self.alice.id}')
        self.assertEqual(r.status_code, 200)
        self.assertEqual(r.data[0]['content'], 'hello bob')

    def test_send_validation(self):
        self.login()
        r = self.client.post('/api/messages/send/', {'recipient_id': 9999, 'content': 'hi'}, format='json')
        self.assertEqual(r.status_code, 400)
        r = self.client.post('/api/messages/send/', {'recipient_id': self.bob.id, 'content': '   '}, format='json')
        self.assertEqual(r.status_code, 400)

    def test_history_is_last_50_oldest_first(self):
        for i in range(60):
            Message.objects.create(sender=self.alice, recipient=self.bob, content=str(i), checksum=crc32_hex(str(i)))
        self.login()
        r = self.client.get(f'/api/messages/history/?chat=u{self.bob.id}')
        self.assertEqual(len(r.data), 50)
        self.assertEqual(r.data[0]['content'], '10')
        self.assertEqual(r.data[-1]['content'], '59')
        first = r.data[0]['id']
        r = self.client.get(f'/api/messages/history/?chat=u{self.bob.id}&before={first}')
        self.assertEqual([m['content'] for m in r.data], [str(i) for i in range(10)])
        r = self.client.get(f'/api/messages/history/?chat=u{self.bob.id}&since={first + 45}')
        self.assertEqual([m['content'] for m in r.data], [str(i) for i in range(55, 60)])

    def test_history_does_not_leak_other_conversations(self):
        carol = User.objects.create_user('carol', password='pass12345')
        Message.objects.create(sender=self.bob, recipient=carol, content='secret', checksum='0')
        self.login()
        self.assertEqual(self.client.get(f'/api/messages/history/?chat=u{self.bob.id}').data, [])
        self.assertEqual(self.client.get('/api/messages/search/?q=secret').data, [])

    def test_status_is_public(self):
        r = self.client.get('/api/status/')
        self.assertEqual(r.status_code, 200)
        self.assertEqual(r.data['database'], 'up')

    def test_cors_allows_vite_dev_server(self):
        r = self.client.get('/api/status/', HTTP_ORIGIN='http://localhost:5173')
        self.assertEqual(r['Access-Control-Allow-Origin'], 'http://localhost:5173')


class HttpsCertificateTests(SimpleTestCase):
    def test_certificate_is_created_once_and_kept(self):
        with TemporaryDirectory() as folder:
            path = Path(folder) / 'https.pem'
            first = load_or_create_certificate(path)
            content = path.read_bytes()
            self.assertEqual(load_or_create_certificate(path), first)
            self.assertEqual(path.read_bytes(), content)
            self.assertNotEqual(load_or_create_certificate(Path(folder) / 'other.pem'), first)


# A fast hash: these tests are about the input, not about password strength.
@override_settings(PASSWORD_HASHERS=['django.contrib.auth.hashers.MD5PasswordHasher'])
class AccountInputTests(APITestCase):
    def setUp(self):
        cache.clear()  # the login limit is counted there
        self.alice = User.objects.create_user('alice', password='pass12345')

    def register(self, username, password='Str0ng-pass'):
        return self.client.post('/api/register/', {'username': username, 'email': 'new@example.org', 'password': password}, format='json')

    def login(self, password, **headers):
        return self.client.post('/api/login/', {'username': 'alice', 'password': password}, format='json', **headers)

    def test_bad_input_is_a_400_not_a_crash(self):
        for username in ('a' * 151, 'a\0b', '   ', 'two words', '', None, ['x']):
            with self.subTest(username):
                self.assertEqual(self.register(username).status_code, 400)
        self.assertEqual(self.register('bob', 1234567890123).status_code, 400)
        for url in ('/api/register/', '/api/login/'):
            for body in ({}, [1], {'username': 'a\0', 'password': 'x'}):
                with self.subTest(url, body=body):
                    self.assertEqual(self.client.post(url, body, format='json').status_code, 400)
        self.assertEqual(User.objects.count(), 1)

    def test_same_name_in_other_case_is_taken(self):
        self.assertEqual(self.register('ALICE').data['error'], 'username already taken')

    def test_name_taken_at_the_same_moment(self):
        with mock.patch('chat.views.User.objects.filter') as check:
            check.return_value.exists.return_value = False
            self.assertEqual(self.register('alice').data['error'], 'username already taken')

    def test_password_guessing_is_limited(self):
        for i in range(10):
            self.assertEqual(self.login('wrong', HTTP_X_FORWARDED_FOR=f'10.0.0.{i}').status_code, 401)
        self.assertEqual(self.login('wrong', HTTP_X_FORWARDED_FOR='10.0.0.99').status_code, 429)

    def test_history_with_odd_user_ids(self):
        session = Session.objects.create(user=self.alice)
        self.client.credentials(HTTP_AUTHORIZATION=f'Bearer {session.token}')
        for chat in ('u²', 'u' + '9' * 30, 'u-1', 'x', '', 'u999999999', 'g1', f'u{self.alice.id}'):
            r = self.client.get('/api/messages/history/', {'chat': chat})
            self.assertEqual(r.status_code, 400, chat)
        self.assertEqual(self.client.get('/api/messages/history/').status_code, 400)
        bob = User.objects.create_user('bobby')
        for name in ('before', 'since'):
            r = self.client.get('/api/messages/history/', {'chat': f'u{bob.id}', name: 'x'})
            self.assertEqual(r.status_code, 400)


def make_users():
    # No passwords: hashing is slow and these tests never log in.
    alice, bob = User.objects.create_user('alice'), User.objects.create_user('bob')
    return alice, bob, Session.objects.create(user=alice)


class UCPStoreTests(TestCase):
    def setUp(self):
        self.alice, self.bob, self.session = make_users()

    def packet(self, text='hello', *, token=None, to=None, msg_id=None):
        return Packet(PacketType.DATA, msg_id or uuid.uuid4(), encode_message(
            ChatMessage(token or self.session.token, self.bob.id if to is None else to, text)))

    def assertRejected(self, packet, code):
        with self.assertRaises(Rejected) as caught:
            store_message(packet)
        self.assertEqual(caught.exception.code, code)

    def test_stores_message(self):
        packet = self.packet('سلام 👋')
        store_message(packet)
        m = Message.objects.get()
        self.assertEqual((m.msg_id, m.sender, m.recipient, m.content, m.checksum, m.delivery_status),
                         (packet.msg_id, self.alice, self.bob, 'سلام 👋', crc32_hex('سلام 👋'), 1))

    def test_resend_is_stored_once(self):
        packet = self.packet()
        store_message(packet)
        store_message(packet)
        self.assertEqual(Message.objects.count(), 1)

    def test_message_is_not_stored_without_its_announcement(self):
        # Otherwise the resend would be confirmed, but the other person's open chat would never hear of it.
        packet = self.packet()
        with mock.patch('chat.ucp_handler.announce', side_effect=OperationalError('down')):
            with self.assertRaises(OperationalError):
                store_message(packet)
        self.assertEqual(Message.objects.count(), 0)
        with mock.patch('chat.ucp_handler.announce') as announce:
            store_message(packet)
        announce.assert_called_once()

    def test_reused_id_is_refused(self):
        packet = self.packet('a')
        store_message(packet)
        self.assertRejected(self.packet('b', msg_id=packet.msg_id), ErrorCode.CONFLICT)
        bobs = Session.objects.create(user=self.bob)
        self.assertRejected(self.packet('a', msg_id=packet.msg_id, token=bobs.token), ErrorCode.CONFLICT)

    def test_resend_after_edit_or_delete_is_confirmed_and_changes_nothing(self):
        packet = self.packet('first')
        store_message(packet)
        Message.objects.update(content='edited', edited_at=timezone.now())
        store_message(packet)
        Message.objects.update(content='', deleted_at=timezone.now())
        store_message(packet)
        self.assertEqual([m.content for m in Message.objects.all()], [''])

    def test_bad_sessions_are_refused(self):
        self.assertRejected(self.packet(token=uuid.uuid4()), ErrorCode.UNAUTHORIZED)
        self.session.expires_at = timezone.now()
        self.session.save()
        self.assertRejected(self.packet(), ErrorCode.UNAUTHORIZED)

    def test_bad_messages_are_refused(self):
        for packet in (self.packet('  '), self.packet('a\0b'), self.packet(to=999999), self.packet(to=2 ** 32 - 1),
                       Packet(PacketType.DATA, uuid.uuid4(), b'short'),
                       Packet(PacketType.DATA, uuid.uuid4(), self.packet().payload + b'\xff')):
            with self.subTest(packet.payload):
                self.assertRejected(packet, ErrorCode.BAD_REQUEST)
        self.assertEqual(Message.objects.count(), 0)


class UCPServerTests(TransactionTestCase):
    """Real UDP into the real database, including a short database outage."""

    def test_send_over_udp_survives_database_error(self):
        _, bob, session = make_users()
        payload = encode_message(ChatMessage(session.token, bob.id, 'over udp'))

        async def scenario():
            asyncio.get_running_loop().set_debug(False)
            server = await UCPEngine(handle_packet).start()
            client = await UCPEngine(timeout=1).start()
            try:
                with (mock.patch('chat.ucp_handler.store_message', side_effect=[OperationalError('down'), store_message]),
                      self.assertLogs('ucp.engine', 'ERROR')):
                    return await client.send(payload, server.address)
            finally:
                await client.close()
                await server.close()
        # the first attempt hits the outage, the second is stored
        result = run(scenario())
        self.assertEqual((result.status, result.attempts), ('acked', 2))
