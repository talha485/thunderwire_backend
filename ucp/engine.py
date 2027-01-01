"""
UCP reliability engine.  Twin file: thunderwire/electron/ucp/engine.cjs

Connecting: before the first message to a server, HELLO/WELCOME agree on keys
            (see crypto.py). Everything after that is encrypted.
Sending:    DATA goes out; if no ACK arrives within `timeout` seconds the same
            bytes are sent again, at most `max_retries` times. The wait doubles
            every time (0.5, 1, 2, 4 s): one lost packet is repaired quickly, a
            short network outage is survived, and a busy network is not flooded.
            Then: failed. HELLO follows the same rule.
Receiving:  the handler runs first and the ACK goes out only after it succeeds,
            so an ACK really means "stored". A resent DATA packet is answered
            again without running the handler twice. Refusals are not remembered,
            because the reason may be gone later (e.g. the user signed in again).

A server that restarted no longer knows the keys. It then answers with a plain
UNKNOWN_CONNECTION error and the client connects again. A forged one can only
cause an extra handshake.
"""
import asyncio
import hashlib
import logging
import secrets
import uuid
from collections import OrderedDict
from dataclasses import dataclass
from enum import IntEnum

from .crypto import (
    MAX_PLAINTEXT, ClientHandshake, SecureChannel, X25519PrivateKey, accept,
)
from .loss import LossSimulator
from .packet import FLAG_ENCRYPTED, Packet, PacketBuilder, PacketError, PacketType

log = logging.getLogger(__name__)

DEFAULT_TIMEOUT = 0.5  # first wait; it was a fixed 2 s until the benchmark
DEFAULT_MAX_RETRIES = 3
REMEMBERED_ACKS = 10_000
MAX_ACTIVE_HANDLERS = 1_000
MAX_CONNECTIONS = 1_000
MAX_CONNECTS_PER_MESSAGE = 3


def run(coroutine):
    """
    Like asyncio.run(), but always on the selector event loop. The default loop
    on Windows can stop receiving UDP for good when a client disappears: its
    pending "port unreachable" error ends the read loop.
    """
    return asyncio.run(coroutine, loop_factory=asyncio.SelectorEventLoop)


class ErrorCode(IntEnum):
    BAD_REQUEST = 1
    UNAUTHORIZED = 2
    CONFLICT = 3  # this msg_id was already used for a different message
    UNKNOWN_CONNECTION = 4  # the only error that is sent unencrypted


class Rejected(Exception):
    """Raised by a handler to refuse a message for good (sender must not retry)."""

    def __init__(self, code: ErrorCode, message: str = ''):
        super().__init__(message)
        self.code = code
        self.message = message


class ServerIdentityError(Exception):
    """The server is not the one this client trusts."""


@dataclass(frozen=True)
class SendResult:
    status: str  # 'acked', 'failed' or 'rejected'
    msg_id: uuid.UUID
    attempts: int
    elapsed: float
    error_code: int | None = None
    error: str = ''


@dataclass
class Session:
    """Client side of a connection to one server."""
    connection_id: int
    handshake: ClientHandshake
    channel: SecureChannel | None = None
    server_key: bytes | None = None


@dataclass
class Connection:
    """Server side of a connection from one client."""
    hello: tuple
    welcome: bytes
    channel: SecureChannel
    proven: bool = False  # True once the client sent something that decrypts


class ACKManager:
    """Remembers which packets still wait for an answer, and from whom."""

    def __init__(self):
        self._pending = {}

    def expect(self, msg_id, addr, session):
        future = asyncio.get_running_loop().create_future()
        self._pending[msg_id] = (addr, session, future)
        return future

    def session_for(self, packet: Packet, addr):
        """The session of the message this packet answers, or None."""
        expected_addr, session, future = self._pending.get(packet.msg_id, (None, None, None))
        if session is None or future.done() or (expected_addr, session.connection_id) != (addr, packet.connection_id):
            return None
        return session

    def resolve(self, reply: Packet):
        self._pending[reply.msg_id][2].set_result(reply)

    def forget(self, msg_id):
        self._pending.pop(msg_id, None)

    def cancel_all(self):
        for _, _, future in self._pending.values():
            future.cancel()


class UCPEngine(asyncio.DatagramProtocol):
    """
    handler:     async function(packet, addr), called once per new DATA packet.
                 Return = ACK. Raise Rejected = ERROR. Any other exception = no
                 answer, so the sender tries again. Makes this engine a server.
    identity:    the server's permanent key; a new one is made if not given.
    trusted_key: client only: refuse servers with a different permanent key.
    loss:        drops packets in both directions at this end. Enable it at one
                 end only, otherwise the loss is applied twice.
    on_event:    optional function(name, info) for live statistics.
    """

    def __init__(self, handler=None, *, identity=None, trusted_key=None,
                 timeout=DEFAULT_TIMEOUT, max_retries=DEFAULT_MAX_RETRIES,
                 loss=None, on_event=None):
        self.handler = handler
        self.identity = identity or (X25519PrivateKey.generate() if handler else None)
        self.trusted_key = trusted_key
        self.timeout = timeout
        self.max_retries = max_retries
        self.loss = loss or LossSimulator()
        self.on_event = on_event
        self.acks = ACKManager()
        self.transport = None
        self._closed = None
        self._next_packet_number = 0
        # client side
        self._sending = set()  # msg_ids
        self._connecting = {}  # addr -> task that returns (Session or None, attempts)
        # server side
        self._connections = OrderedDict()  # connection_id -> Connection, least used first
        self._active = {}  # (connection_id, msg_id) -> running handler task
        self._acked = OrderedDict()  # (same key, payload digest) -> None, oldest first

    async def start(self, host='127.0.0.1', port=0):
        loop = asyncio.get_running_loop()
        if not isinstance(loop, asyncio.SelectorEventLoop):
            raise RuntimeError('UCP needs the selector event loop: start it with ucp.engine.run()')
        await loop.create_datagram_endpoint(lambda: self, local_addr=(host, port))
        return self

    @property
    def address(self):
        return self.transport.get_extra_info('sockname')

    async def close(self):
        self.acks.cancel_all()
        tasks = [*self._active.values(), *self._connecting.values()]
        for task in tasks:
            task.cancel()
        await asyncio.gather(*tasks, return_exceptions=True)
        if self.transport:
            self.transport.close()
            await self._closed.wait()  # the port is really free after this

    # ---- sending ----------------------------------------------------------

    async def send(self, payload: bytes, addr, *, msg_id=None) -> SendResult:
        """`addr` must be an (ip, port) pair, because replies are matched to it."""
        if len(payload) > MAX_PLAINTEXT:
            raise PacketError(f'payload too large (max {MAX_PLAINTEXT} bytes)')
        msg_id = msg_id or uuid.uuid4()
        if msg_id in self._sending:
            raise ValueError(f'message {msg_id} is already being sent')
        self._sending.add(msg_id)
        clock = asyncio.get_running_loop().time
        started = clock()
        attempts = 0

        def result(status, code=None, error=''):
            self._emit(status, msg_id=msg_id, attempt=attempts)
            return SendResult(status, msg_id, attempts, clock() - started, code, error)

        try:
            for _ in range(MAX_CONNECTS_PER_MESSAGE):
                try:
                    session, tries = await self._session(addr)
                except ServerIdentityError as exc:
                    return result('rejected', error=str(exc))
                if session is None:
                    attempts += tries
                    return result('failed')
                datagram = session.channel.seal(self._packet(
                    PacketType.DATA, msg_id, payload, session.connection_id))
                reply, tries = await self._exchange(PacketType.DATA, datagram, addr, msg_id, session)
                attempts += tries
                if reply is None:
                    # Maybe the server cannot read our keys any more: make new ones next time.
                    self._disconnect(addr, session)
                    return result('failed')
                if reply.type == PacketType.ACK:
                    return result('acked')
                code = reply.payload[0] if reply.payload else None
                if code != ErrorCode.UNKNOWN_CONNECTION:
                    return result('rejected', code, reply.payload[1:].decode('utf-8', 'replace'))
                self._disconnect(addr, session)
            return result('failed')
        finally:
            self._sending.discard(msg_id)

    async def _exchange(self, packet_type, datagram, addr, msg_id, session):
        """Send until answered. Returns (reply or None, attempts)."""
        # The datagram is never rebuilt: sending different bytes with the same
        # packet number would break AES-GCM.
        answer = self.acks.expect(msg_id, addr, session)
        try:
            for attempt in range(1, self.max_retries + 2):
                self._emit('sent' if attempt == 1 else 'resent',
                           type=packet_type.name, msg_id=msg_id, attempt=attempt)
                self._transmit(datagram, addr, msg_id)
                await asyncio.wait([answer], timeout=self.timeout * 2 ** (attempt - 1))
                if answer.done():
                    return answer.result(), attempt
            return None, attempt
        finally:
            self.acks.forget(msg_id)

    async def _session(self, addr):
        """All messages to one server share one handshake."""
        task = self._connecting.get(addr)
        if task is None:
            task = self._connecting[addr] = asyncio.create_task(self._connect(addr))
        try:
            session, attempts = await asyncio.shield(task)
        except ServerIdentityError:
            self._forget_task(addr, task)
            raise
        if session is None:
            self._forget_task(addr, task)  # the next message tries again
        return session, attempts

    def _forget_task(self, addr, task):
        if self._connecting.get(addr) is task:
            del self._connecting[addr]

    def _disconnect(self, addr, session):
        # Several messages may notice the same dead session; only the first counts.
        task = self._connecting.get(addr)
        if task and task.done() and task.result()[0] is session:
            del self._connecting[addr]

    async def _connect(self, addr):
        connection_id = secrets.randbits(64)
        session = Session(connection_id, ClientHandshake(connection_id))
        msg_id = uuid.uuid4()
        datagram = PacketBuilder.build(self._packet(
            PacketType.HELLO, msg_id, session.handshake.hello, connection_id))
        _, attempts = await self._exchange(PacketType.HELLO, datagram, addr, msg_id, session)
        if session.channel is None:
            return None, attempts
        if self.trusted_key is not None and session.server_key != self.trusted_key:
            raise ServerIdentityError('the server identity has changed')
        return session, attempts

    def _packet(self, packet_type, msg_id, payload, connection_id):
        self._next_packet_number += 1
        return Packet(packet_type, msg_id, payload, connection_id, self._next_packet_number)

    def _transmit(self, datagram, addr, msg_id):
        if self.loss.should_drop():
            self._emit('dropped', msg_id=msg_id, direction='out')
        elif not self.transport.is_closing():
            self.transport.sendto(datagram, addr)

    # ---- receiving --------------------------------------------------------

    def connection_made(self, transport):
        self.transport = transport
        self._closed = asyncio.Event()

    def connection_lost(self, exc):
        self._closed.set()

    def error_received(self, exc):
        log.debug('UDP error: %s', exc)  # a lost peer; the timeout handles it

    def datagram_received(self, datagram, addr):
        try:
            packet = PacketBuilder.parse(datagram)
            if self.loss.should_drop():
                self._emit('dropped', msg_id=packet.msg_id, direction='in')
            elif packet.type == PacketType.HELLO:
                self._receive_hello(packet, addr)
            elif packet.type == PacketType.WELCOME:
                self._receive_welcome(packet, addr)
            elif packet.type == PacketType.DATA:
                self._receive_data(packet, datagram, addr)
            else:
                self._receive_answer(packet, datagram, addr)
        except PacketError as exc:
            self._emit('invalid', reason=str(exc))

    def _receive_welcome(self, packet, addr):
        session = self.acks.session_for(packet, addr)
        if session and session.channel is None:
            session.channel, session.server_key = session.handshake.finish(packet.payload)
            self.acks.resolve(packet)

    def _receive_answer(self, packet, datagram, addr):
        # Ask the waiting message, not the current connection: after a reconnect,
        # answers for messages sent on the old connection are still arriving.
        session = self.acks.session_for(packet, addr)
        if session is None or session.channel is None:
            return
        if packet.flags & FLAG_ENCRYPTED:
            self.acks.resolve(session.channel.open(packet, datagram))
        elif packet.type == PacketType.ERROR and packet.payload == bytes([ErrorCode.UNKNOWN_CONNECTION]):
            self.acks.resolve(packet)
        else:
            raise PacketError('answer is not encrypted')

    def _receive_hello(self, packet, addr):
        if self.identity is None:
            return
        hello = (packet.msg_id, packet.payload)
        connection = self._connections.get(packet.connection_id)
        if connection is None:
            accepted = accept(self.identity, packet.connection_id, packet.payload)
            connection = Connection(hello, accepted.welcome, accepted.channel)
            self._make_room()
            self._connections[packet.connection_id] = connection
        elif connection.hello != hello:
            raise PacketError('connection id already used')
        self._transmit(PacketBuilder.build(self._packet(
            PacketType.WELCOME, packet.msg_id, connection.welcome, packet.connection_id)),
            addr, packet.msg_id)

    def _make_room(self):
        if len(self._connections) >= MAX_CONNECTIONS:
            # Prefer dropping clients that only said HELLO, so a flood of fake
            # ones cannot push out the real ones. A dropped client reconnects.
            victim = next((key for key, c in self._connections.items() if not c.proven),
                          next(iter(self._connections)))
            del self._connections[victim]

    def _receive_data(self, packet, datagram, addr):
        if self.identity is None:
            return
        if not packet.flags & FLAG_ENCRYPTED:
            raise PacketError('message is not encrypted')
        connection = self._connections.get(packet.connection_id)
        if connection is None:
            self._emit('unknown_connection', msg_id=packet.msg_id)
            self._transmit(PacketBuilder.build(self._packet(
                PacketType.ERROR, packet.msg_id, bytes([ErrorCode.UNKNOWN_CONNECTION]),
                packet.connection_id)), addr, packet.msg_id)
            return
        packet = connection.channel.open(packet, datagram)
        connection.proven = True
        self._connections.move_to_end(packet.connection_id)

        key = (packet.connection_id, packet.msg_id)
        if key in self._active:
            return  # still being stored; the answer follows when that finishes
        # Same id with a different payload is not a resend: the handler decides.
        seen = (key, hashlib.sha256(packet.payload).digest())
        if seen in self._acked:
            self._emit('duplicate', msg_id=packet.msg_id)
            self._reply(connection, packet, addr, PacketType.ACK, b'')
            return
        if len(self._active) >= MAX_ACTIVE_HANDLERS:
            return  # overloaded: stay silent, the sender will retry
        self._active[key] = asyncio.create_task(self._handle(key, seen, connection, packet, addr))

    async def _handle(self, key, seen, connection, packet, addr):
        try:
            await self.handler(packet, addr)
        except Rejected as exc:
            self._emit('refused', msg_id=packet.msg_id)
            self._reply(connection, packet, addr, PacketType.ERROR,
                        bytes([exc.code]) + exc.message.encode('utf-8')[:200])
            return
        except Exception:
            log.exception('UCP handler failed; not acknowledging %s', packet.msg_id)
            return
        finally:
            del self._active[key]
        self._acked[seen] = None
        if len(self._acked) > REMEMBERED_ACKS:
            self._acked.popitem(last=False)
        self._emit('received', msg_id=packet.msg_id)
        self._reply(connection, packet, addr, PacketType.ACK, b'')

    def _reply(self, connection, packet, addr, packet_type, payload):
        self._transmit(connection.channel.seal(self._packet(
            packet_type, packet.msg_id, payload, packet.connection_id)), addr, packet.msg_id)

    def _emit(self, name, **info):
        if self.on_event:
            self.on_event(name, info)
