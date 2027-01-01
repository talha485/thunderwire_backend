"""Run alone, without a database:  python -m unittest ucp.tests.test_engine"""
import asyncio
import logging
import socket
import time
import unittest
import uuid
from collections import Counter
from unittest import mock

from ucp.crypto import ClientHandshake, accept
from ucp.engine import ErrorCode, Rejected, UCPEngine
from ucp.loss import LossSimulator
from ucp.packet import Packet, PacketBuilder, PacketType

FAST = 0.15  # seconds, instead of the real 0.5 s


class DropFirst(LossSimulator):
    """Drops the first `count` packets, then nothing. Makes tests predictable."""

    def __init__(self, count):
        super().__init__()
        self.count = count

    def should_drop(self):
        self.count -= 1
        return self.count >= 0


class EngineTests(unittest.IsolatedAsyncioTestCase):
    loop_factory = asyncio.SelectorEventLoop

    async def asyncSetUp(self):
        # This test class turns on asyncio debug mode, which is slow enough to
        # make answers miss the shortened timeouts used here.
        asyncio.get_running_loop().set_debug(False)

    async def engine(self, handler=None, **options):
        engine = await UCPEngine(handler, **{'timeout': FAST, **options}).start()
        self.addAsyncCleanup(engine.close)
        return engine

    async def receiver(self, **options):
        stored = []

        async def store(packet, addr):
            stored.append(packet)
        return await self.engine(store, **options), stored

    async def test_ucp01_no_loss_no_retransmission(self):
        server, stored = await self.receiver()
        client = await self.engine(timeout=2)
        results = await asyncio.gather(*(client.send(str(i).encode(), server.address) for i in range(100)))
        self.assertEqual({(r.status, r.attempts) for r in results}, {('acked', 1)})
        self.assertCountEqual([p.payload for p in stored], [str(i).encode() for i in range(100)])

    async def test_ucp02_ten_percent_loss(self):
        server, stored = await self.receiver()
        client = await self.engine(timeout=0.2, loss=LossSimulator(0.10, seed=7))
        gate = asyncio.Semaphore(100)

        async def send(i):
            async with gate:
                return await client.send(str(i).encode(), server.address)
        results = await asyncio.gather(*(send(i) for i in range(1000)))
        status = Counter(r.status for r in results)
        self.assertGreaterEqual(status['acked'], 990)  # NFR-03
        self.assertGreater(sum(r.attempts > 1 for r in results), 100)  # loss really happened
        self.assertEqual(max(Counter(p.msg_id for p in stored).values()), 1)
        stored_ids = {p.msg_id for p in stored}
        self.assertTrue(all(r.msg_id in stored_ids for r in results if r.status == 'acked'))

    async def test_failed_after_three_retries(self):
        events = []
        client = await self.engine(loss=LossSimulator(1.0), on_event=lambda name, info: events.append(name))
        result = await client.send(b'hi', ('127.0.0.1', 9))
        self.assertEqual((result.status, result.attempts), ('failed', 4))
        self.assertGreaterEqual(result.elapsed, FAST * (1 + 2 + 4 + 8) * 0.95)
        self.assertEqual(events, ['sent', 'dropped'] + ['resent', 'dropped'] * 3 + ['failed'])

    async def test_wait_doubles_after_every_retry(self):
        clock = asyncio.get_running_loop().time
        times = []
        client = await self.engine(loss=LossSimulator(1.0), on_event=lambda name, info: times.append(clock()))
        await client.send(b'hi', ('127.0.0.1', 9))
        starts = [*times[0:8:2], times[8]]  # sent, resent x3, failed (between them: dropped)
        for i, expected in enumerate((1, 2, 4, 8)):
            self.assertAlmostEqual((starts[i + 1] - starts[i]) / FAST, expected, delta=0.5)

    async def test_retransmission_is_identical_bytes(self):
        for connected in (False, True):  # first the HELLO, then a DATA packet
            server, _ = await self.receiver()
            client = await self.engine()
            if connected:
                await client.send(b'hello', server.address)
            seen = []
            server.datagram_received = lambda data, addr: seen.append(data)  # goes silent
            result = await client.send(b'hi', server.address)
            self.assertEqual((result.status, result.attempts), ('failed', 4))
            self.assertEqual((len(seen), len(set(seen))), (4, 1))

    async def test_lost_ack_does_not_store_twice(self):
        server, stored = await self.receiver()
        original = server._reply
        dropped = []

        def lose_first_reply(*args):
            if dropped:
                original(*args)
            dropped.append(1)
        server._reply = lose_first_reply
        client = await self.engine()
        result = await client.send(b'once', server.address)
        self.assertEqual((result.status, result.attempts), ('acked', 2))
        self.assertEqual(len(stored), 1)

    async def test_retry_while_handler_is_still_running(self):
        calls = []

        async def slow(packet, addr):
            calls.append(packet)
            await asyncio.sleep(FAST * 2.5)
        server = await self.engine(slow)
        client = await self.engine()
        result = await client.send(b'slow', server.address)
        self.assertEqual(result.status, 'acked')
        self.assertGreater(result.attempts, 1)
        self.assertEqual(len(calls), 1)

    async def test_handler_crash_gives_no_ack_and_retry_succeeds(self):
        calls = []

        async def flaky(packet, addr):
            calls.append(packet)
            if len(calls) == 1:
                raise RuntimeError('database down')
        server = await self.engine(flaky)
        client = await self.engine()
        with self.assertLogs('ucp.engine', logging.ERROR):
            result = await client.send(b'x', server.address)
        self.assertEqual((result.status, result.attempts, len(calls)), ('acked', 2, 2))

    async def test_rejection_is_immediate_and_not_retried(self):
        async def refuse(packet, addr):
            raise Rejected(ErrorCode.BAD_REQUEST, 'no such user')
        server = await self.engine(refuse)
        client = await self.engine(timeout=2)
        result = await client.send(b'x', server.address)
        self.assertEqual((result.status, result.attempts, result.error_code, result.error),
                         ('rejected', 1, ErrorCode.BAD_REQUEST, 'no such user'))

    async def test_same_id_with_different_payload_reaches_the_handler(self):
        server, stored = await self.receiver()
        client = await self.engine()
        msg_id = uuid.uuid4()
        for payload in (b'a', b'a', b'b'):
            self.assertEqual((await client.send(payload, server.address, msg_id=msg_id)).status, 'acked')
        self.assertEqual([p.payload for p in stored], [b'a', b'b'])

    async def test_refused_message_can_succeed_later(self):
        signed_in = False

        async def handler(packet, addr):
            if not signed_in:
                raise Rejected(ErrorCode.UNAUTHORIZED, 'please sign in again')
        server = await self.engine(handler)
        client = await self.engine()
        msg_id = uuid.uuid4()
        self.assertEqual((await client.send(b'x', server.address, msg_id=msg_id)).status, 'rejected')
        signed_in = True
        self.assertEqual((await client.send(b'x', server.address, msg_id=msg_id)).status, 'acked')

    async def test_forged_answers_are_ignored(self):
        async def never(packet, addr):
            await asyncio.sleep(60)
        server = await self.engine(never)
        client = await self.engine()
        msg_id = uuid.uuid4()
        sending = asyncio.create_task(client.send(b'x', server.address, msg_id=msg_id))
        await asyncio.sleep(FAST / 2)
        connection_id, connection = next(iter(server._connections.items()))
        ack = Packet(PacketType.ACK, msg_id, b'', connection_id, 999)
        wrong_key = accept(server.identity, connection_id, bytes([9]) + bytes(31)).channel
        server.transport.sendto(PacketBuilder.build(ack), client.address)  # not encrypted
        server.transport.sendto(wrong_key.seal(ack), client.address)
        stranger = await self.engine()  # right key, wrong address
        stranger.transport.sendto(connection.channel.seal(ack), client.address)
        self.assertEqual((await sending).status, 'failed')

    async def test_server_restart_reconnects_automatically(self):
        server, stored = await self.receiver()
        client = await self.engine(timeout=2)
        await client.send(b'before', server.address)
        server._connections.clear()  # what a restart does
        results = await asyncio.gather(*(client.send(str(i).encode(), server.address) for i in range(20)))
        self.assertEqual({r.status for r in results}, {'acked'})
        self.assertEqual(len(stored), 21)
        self.assertEqual(len(server._connections), 1)  # 20 messages, one new handshake

    async def test_dead_keys_are_replaced_after_a_failure(self):
        # A restart between two HELLOs can leave both sides with different keys. The server
        # must ignore what it cannot decrypt, so only the client can notice and reconnect.
        server, stored = await self.receiver()
        client = await self.engine()
        await client.send(b'before', server.address)
        connection = next(iter(server._connections.values()))
        connection.channel = accept(server.identity, 1, bytes([9]) + bytes(31)).channel
        self.assertEqual((await client.send(b'lost', server.address)).status, 'failed')
        self.assertEqual((await client.send(b'after', server.address)).status, 'acked')
        self.assertEqual([p.payload for p in stored], [b'before', b'after'])

    async def test_forged_unknown_connection_cannot_lose_a_message(self):
        server, stored = await self.receiver()
        client = await self.engine()
        await client.send(b'first', server.address)
        original = client.datagram_received

        def attack(data, addr):
            packet = PacketBuilder.parse(data)
            if packet.type == PacketType.ACK:
                original(PacketBuilder.build(Packet(
                    PacketType.ERROR, packet.msg_id, bytes([ErrorCode.UNKNOWN_CONNECTION]), packet.connection_id)), addr)
            original(data, addr)
        client.datagram_received = attack
        result = await client.send(b'second', server.address)
        self.assertIn(result.status, ('acked', 'failed'))  # never hangs, never lies
        client.datagram_received = original
        self.assertEqual((await client.send(b'third', server.address)).status, 'acked')
        self.assertIn(b'second', [p.payload for p in stored])

    async def test_changed_server_identity_is_refused(self):
        server, stored = await self.receiver()
        good = server.identity.public_key().public_bytes_raw()
        client = await self.engine(trusted_key=bytes(32))
        result = await client.send(b'secret', server.address)
        self.assertEqual(result.status, 'rejected')
        self.assertIn('identity', result.error)
        self.assertEqual(stored, [])
        client.trusted_key = good
        self.assertEqual((await client.send(b'secret', server.address)).status, 'acked')

    async def test_nothing_readable_on_the_wire_and_replay_is_harmless(self):
        server, stored = await self.receiver()
        client = await self.engine()
        wire = []
        for engine in (server, client):
            def record(data, addr, original=engine.datagram_received):
                wire.append(data)
                original(data, addr)
            engine.datagram_received = record
        await client.send(b'TOP SECRET TEXT', server.address)
        self.assertEqual(len(wire), 4)  # HELLO, WELCOME, DATA, ACK
        self.assertFalse(any(b'SECRET' in data for data in wire))
        stranger = await self.engine()
        for data in list(wire):
            stranger.transport.sendto(data, server.address)
        await asyncio.sleep(FAST)
        self.assertEqual(len(stored), 1)

    async def test_hello_flood_does_not_push_out_real_clients(self):
        server, _ = await self.receiver()
        client = await self.engine()
        await client.send(b'x', server.address)
        with mock.patch('ucp.engine.MAX_CONNECTIONS', 10):
            for i in range(50):
                server._receive_hello(Packet(PacketType.HELLO, uuid.uuid4(), ClientHandshake(i).hello, i), client.address)
        self.assertEqual(len(server._connections), 10)
        result = await client.send(b'y', server.address)
        self.assertEqual((result.status, result.attempts), ('acked', 1))

    async def test_server_survives_garbage_and_vanished_clients(self):
        server, stored = await self.receiver()
        for i in range(20):
            with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as gone:
                gone.bind(('127.0.0.1', 0))
                gone.sendto(b'garbage', server.address)
                gone.sendto(b'', server.address)
                gone.sendto(PacketBuilder.build(Packet(PacketType.DATA, uuid.uuid4(), b'bye')), server.address)
            # The server now ACKs to a closed port. Blocking the loop lets the
            # network error queue up, which made the default Windows loop deaf.
            for _ in range(3):
                await asyncio.sleep(0)
                time.sleep(0.004)
        client = await self.engine()
        self.assertEqual((await client.send(b'still there?', server.address)).status, 'acked')
        self.assertEqual(len(stored), 1)  # unencrypted messages are never stored

    def test_refuses_the_unsafe_windows_loop(self):
        if not hasattr(asyncio, 'ProactorEventLoop'):
            self.skipTest('Windows only')
        with asyncio.Runner(loop_factory=asyncio.ProactorEventLoop) as runner:
            with self.assertRaisesRegex(RuntimeError, 'selector'):
                runner.run(UCPEngine().start())

    async def test_close_frees_the_port(self):
        first = await UCPEngine().start()
        address = first.address
        await first.close()
        second = await UCPEngine().start(*address)
        await second.close()

    async def test_message_can_be_sent_again_after_failure(self):
        server, stored = await self.receiver()
        client = await self.engine(loss=DropFirst(4))
        msg_id = uuid.uuid4()
        self.assertEqual((await client.send(b'x', server.address, msg_id=msg_id)).status, 'failed')
        self.assertEqual((await client.send(b'x', server.address, msg_id=msg_id)).status, 'acked')
        self.assertEqual(len(stored), 1)


class LossSimulatorTests(unittest.TestCase):
    def test_rate(self):
        loss = LossSimulator(0.2, seed=1)
        dropped = sum(loss.should_drop() for _ in range(10000))
        self.assertAlmostEqual(dropped / 10000, 0.2, delta=0.02)
        self.assertFalse(any(LossSimulator(0).should_drop() for _ in range(1000)))
        self.assertTrue(all(LossSimulator(1).should_drop() for _ in range(1000)))
        for bad in (-0.1, 1.1, float('nan')):
            with self.assertRaises(ValueError):
                loss.rate = bad


if __name__ == '__main__':
    unittest.main()
