"""
UCP reliability engine.  Twin file: thunderwire/electron/ucp/engine.cjs

Sending:   DATA goes out; if no ACK arrives within `timeout` seconds the same
           bytes are sent again, at most `max_retries` times. Then: failed.
Receiving: the handler runs first and the ACK goes out only after it succeeds,
           so an ACK really means "stored". A resent DATA packet is answered
           again without running the handler twice. Refusals are not remembered,
           because the reason may be gone later (e.g. the user signed in again).
"""
import asyncio
import hashlib
import logging
import secrets
import uuid
from collections import OrderedDict
from dataclasses import dataclass
from enum import IntEnum

from .loss import LossSimulator
from .packet import Packet, PacketBuilder, PacketError, PacketType

log = logging.getLogger(__name__)

DEFAULT_TIMEOUT = 2.0
DEFAULT_MAX_RETRIES = 3
REMEMBERED_ACKS = 10_000
MAX_ACTIVE_HANDLERS = 1_000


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


class Rejected(Exception):
    """Raised by a handler to refuse a message for good (sender must not retry)."""

    def __init__(self, code: ErrorCode, message: str = ''):
        super().__init__(message)
        self.code = code
        self.message = message


@dataclass(frozen=True)
class SendResult:
    status: str  # 'acked', 'failed' or 'rejected'
    msg_id: uuid.UUID
    attempts: int
    elapsed: float
    error_code: int | None = None
    error: str = ''


class ACKManager:
    """Remembers which messages still wait for an answer, and from whom."""

    def __init__(self):
        self._pending = {}

    def expect(self, msg_id, addr, connection_id):
        if msg_id in self._pending:
            raise ValueError(f'message {msg_id} is already being sent')
        future = asyncio.get_running_loop().create_future()
        self._pending[msg_id] = (addr, connection_id, future)
        return future

    def resolve(self, reply: Packet, addr) -> bool:
        entry = self._pending.get(reply.msg_id)
        if entry is None or entry[:2] != (addr, reply.connection_id) or entry[2].done():
            return False
        entry[2].set_result(reply)
        return True

    def forget(self, msg_id):
        self._pending.pop(msg_id, None)

    def cancel_all(self):
        for _, _, future in self._pending.values():
            future.cancel()


class UCPEngine(asyncio.DatagramProtocol):
    """
    handler:  async function(packet, addr), called once per new DATA packet.
              Return = ACK. Raise Rejected = ERROR. Any other exception = no
              answer, so the sender tries again.
    loss:     drops packets in both directions at this end. Enable it at one
              end only, otherwise the loss is applied twice.
    on_event: optional function(name, info) for live statistics.
    """

    def __init__(self, handler=None, *, timeout=DEFAULT_TIMEOUT,
                 max_retries=DEFAULT_MAX_RETRIES, loss=None, on_event=None):
        self.handler = handler
        self.timeout = timeout
        self.max_retries = max_retries
        self.loss = loss or LossSimulator()
        self.on_event = on_event
        self.acks = ACKManager()
        self.transport = None
        self._closed = None
        self._next_packet_number = 0
        self._active = {}  # (addr, connection_id, msg_id) -> running handler task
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
        tasks = list(self._active.values())
        for task in tasks:
            task.cancel()
        await asyncio.gather(*tasks, return_exceptions=True)
        if self.transport:
            self.transport.close()
            await self._closed.wait()  # the port is really free after this

    # ---- sending ----------------------------------------------------------

    async def send(self, payload: bytes, addr, *, msg_id=None, connection_id=0) -> SendResult:
        """`addr` must be an (ip, port) pair, because replies are matched to it."""
        msg_id = msg_id or uuid.uuid4()
        # Built once: a retransmission must be the identical bytes.
        datagram = self._build(PacketType.DATA, msg_id, payload, connection_id)
        answer = self.acks.expect(msg_id, addr, connection_id)
        clock = asyncio.get_running_loop().time
        started = clock()
        try:
            for attempt in range(1, self.max_retries + 2):
                self._emit('sent' if attempt == 1 else 'resent', msg_id=msg_id, attempt=attempt)
                self._transmit(datagram, addr, msg_id)
                await asyncio.wait([answer], timeout=self.timeout)
                if answer.done():
                    return self._result(answer.result(), attempt, clock() - started)
            self._emit('failed', msg_id=msg_id, attempt=attempt)
            return SendResult('failed', msg_id, attempt, clock() - started)
        finally:
            self.acks.forget(msg_id)

    def _result(self, reply, attempts, elapsed):
        if reply.type == PacketType.ACK:
            self._emit('acked', msg_id=reply.msg_id, attempt=attempts)
            return SendResult('acked', reply.msg_id, attempts, elapsed)
        self._emit('rejected', msg_id=reply.msg_id, attempt=attempts)
        return SendResult(
            'rejected', reply.msg_id, attempts, elapsed,
            reply.payload[0] if reply.payload else None,
            reply.payload[1:].decode('utf-8', 'replace'),
        )

    def _build(self, packet_type, msg_id, payload, connection_id):
        datagram = PacketBuilder.build(Packet(
            packet_type, msg_id, payload, connection_id, self._next_packet_number))
        self._next_packet_number += 1
        return datagram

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
        except PacketError as exc:
            self._emit('invalid', reason=str(exc))
            return
        if self.loss.should_drop():
            self._emit('dropped', msg_id=packet.msg_id, direction='in')
        elif packet.flags:
            self._emit('invalid', reason='encryption is not supported yet')
        elif packet.type in (PacketType.ACK, PacketType.ERROR):
            self.acks.resolve(packet, addr)
        elif packet.type == PacketType.DATA and self.handler:
            self._receive_data(packet, addr)

    def _receive_data(self, packet, addr):
        key = (addr, packet.connection_id, packet.msg_id)
        if key in self._active:
            return  # still being stored; the answer follows when that finishes
        # Same id with a different payload is not a resend: the handler decides.
        seen = (key, hashlib.sha256(packet.payload).digest())
        if seen in self._acked:
            self._emit('duplicate', msg_id=packet.msg_id)
            self._reply(packet, addr, PacketType.ACK, b'')
            return
        if len(self._active) >= MAX_ACTIVE_HANDLERS:
            return  # overloaded: stay silent, the sender will retry
        self._active[key] = asyncio.create_task(self._handle(key, seen, packet, addr))

    async def _handle(self, key, seen, packet, addr):
        try:
            await self.handler(packet, addr)
        except Rejected as exc:
            self._emit('refused', msg_id=packet.msg_id)
            self._reply(packet, addr, PacketType.ERROR, _error_payload(exc.code, exc.message))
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
        self._reply(packet, addr, PacketType.ACK, b'')

    def _reply(self, packet, addr, packet_type, payload):
        self._transmit(self._build(packet_type, packet.msg_id, payload, packet.connection_id),
                       addr, packet.msg_id)

    def _emit(self, name, **info):
        if self.on_event:
            self.on_event(name, info)


def new_connection_id() -> int:
    return secrets.randbits(64)


def _error_payload(code, message):
    return bytes([code]) + message.encode('utf-8')[:200]
