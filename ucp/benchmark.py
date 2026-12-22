"""
Compares UCP with plain UDP and TCP while packets are being lost.

    python -m ucp.benchmark --out results.csv
    python -m ucp.benchmark --out results.csv --loss 10 --loss-by network

--loss-by simulator (default): packets are dropped inside this program. That
    cannot touch TCP, whose packets are handled by the operating system, so
    TCP is only measured at 0 % loss.
--loss-by network: the network already loses packets (Linux "tc netem", see
    .github/workflows/ucp-benchmark.yml). All protocols face the same loss.
    --loss is then only the label written to the results.

All protocols send the same messages at the same steady pace over a connection
that is already open. Latency is the time from sending a message until its
confirmation arrives, counted for confirmed messages only. UCP encrypts, plain
UDP and TCP do not.
"""
import argparse
import asyncio
import csv
import math
import platform
import struct
import uuid
from collections import Counter
from dataclasses import asdict, dataclass
from pathlib import Path

from .engine import UCPEngine, run
from .loss import LossSimulator

HOST = '127.0.0.1'
MESSAGE_SIZE = 100  # bytes, a typical chat line
MAX_WAIT = 30  # seconds to wait for late confirmations


@dataclass
class Row:
    protocol: str
    loss_percent: float
    loss_by: str
    sent: int
    delivered: int  # reached the receiver
    delivered_percent: float
    confirmed: int  # the sender knows that it was delivered
    duplicates: int  # handed to the receiving application more than once
    latency_median_ms: float
    latency_p95_ms: float
    latency_p99_ms: float
    latency_max_ms: float


class Recorder:
    """Collects what happened to the messages of one protocol."""

    def __init__(self):
        self.received = Counter()
        self.latencies = []  # seconds

    def row(self, protocol, loss, loss_by, sent):
        latencies = sorted(self.latencies)

        def percentile(p):  # nearest-rank
            return round(latencies[math.ceil(p / 100 * len(latencies)) - 1] * 1000, 2) if latencies else math.nan
        return Row(protocol, loss, loss_by, sent, len(self.received),
                   round(100 * len(self.received) / sent, 2), len(latencies),
                   self.received.total() - len(self.received),
                   percentile(50), percentile(95), percentile(99), percentile(100))


def make_message():
    message_id = uuid.uuid4().bytes
    return message_id, message_id.ljust(MESSAGE_SIZE, b'.')


async def send_steadily(send_one, count, interval):
    """Start one message every `interval` seconds, without waiting for answers."""
    clock = asyncio.get_running_loop().time
    started = clock()
    tasks = []
    for i in range(count):
        await asyncio.sleep(max(0, started + i * interval - clock()))
        tasks.append(asyncio.create_task(send_one()))
    await asyncio.gather(*tasks)


async def measure_ucp(count, interval, loss, timeout):
    recorder = Recorder()
    warm_up = True

    async def store(packet, addr):
        if not warm_up:
            recorder.received[packet.payload[:16]] += 1
    server = await UCPEngine(store).start(HOST)
    client = await UCPEngine(timeout=timeout).start(HOST)
    try:
        while (await client.send(b'connect', server.address)).status != 'acked':
            pass
        warm_up = False
        client.loss = loss

        async def send_one():
            result = await client.send(make_message()[1], server.address)
            if result.status == 'acked':
                recorder.latencies.append(result.elapsed)
        await send_steadily(send_one, count, interval)
    finally:
        await client.close()
        await server.close()
    return recorder


async def measure_udp(count, interval, loss):
    recorder = Recorder()
    loop = asyncio.get_running_loop()
    started = {}

    class Receiver(asyncio.DatagramProtocol):
        def connection_made(self, transport):
            self.transport = transport

        def datagram_received(self, data, addr):
            recorder.received[data[:16]] += 1
            self.transport.sendto(data[:16], addr)

    class Sender(asyncio.DatagramProtocol):
        def datagram_received(self, data, addr):
            if data in started and not loss.should_drop():
                recorder.latencies.append(loop.time() - started.pop(data))

    server, _ = await loop.create_datagram_endpoint(Receiver, local_addr=(HOST, 0))
    client, _ = await loop.create_datagram_endpoint(Sender, remote_addr=server.get_extra_info('sockname'))
    try:
        async def send_one():
            message_id, message = make_message()
            started[message_id] = loop.time()
            if not loss.should_drop():
                client.sendto(message)
        await send_steadily(send_one, count, interval)
        await asyncio.sleep(1)  # nothing is sent again, so this is enough
    finally:
        client.close()
        server.close()
    return recorder


async def measure_tcp(count, interval):
    recorder = Recorder()
    clock = asyncio.get_running_loop().time
    waiting = {}
    size = struct.Struct('!H')

    async def serve(reader, writer):
        try:
            while True:
                message = await reader.readexactly(size.unpack(await reader.readexactly(size.size))[0])
                recorder.received[message[:16]] += 1
                writer.write(message[:16])
        except (asyncio.IncompleteReadError, ConnectionError):
            pass
        finally:
            writer.close()

    async def read_confirmations():
        while True:
            message_id = await reader.readexactly(16)
            started, done = waiting.pop(message_id)
            recorder.latencies.append(clock() - started)
            done.set()

    server = await asyncio.start_server(serve, HOST, 0)
    reader, writer = await asyncio.open_connection(*server.sockets[0].getsockname())  # asyncio sets TCP_NODELAY
    confirmations = asyncio.create_task(read_confirmations())
    try:
        async def send_one():
            message_id, message = make_message()
            done = asyncio.Event()
            waiting[message_id] = clock(), done
            writer.write(size.pack(len(message)) + message)
            try:
                await asyncio.wait_for(done.wait(), MAX_WAIT)
            except TimeoutError:
                pass
        await send_steadily(send_one, count, interval)
    finally:
        confirmations.cancel()
        await asyncio.gather(confirmations, return_exceptions=True)
        writer.close()
        server.close()
    return recorder


async def measure(loss_percent, loss_by, count, interval, seed=1):
    """Measure every protocol at one loss level, at the same time."""
    simulated = loss_by == 'simulator'

    def loss():
        return LossSimulator(loss_percent / 100 if simulated else 0, seed)
    jobs = {
        'UDP': measure_udp(count, interval, loss()),
        'UCP (2 s timeout)': measure_ucp(count, interval, loss(), 2.0),
        'UCP (0.5 s timeout)': measure_ucp(count, interval, loss(), 0.5),
    }
    if not simulated or loss_percent == 0:
        jobs['TCP'] = measure_tcp(count, interval)
    recorders = await asyncio.gather(*jobs.values())
    return [recorder.row(name, loss_percent, loss_by, count) for name, recorder in zip(jobs, recorders)]


def main():
    parser = argparse.ArgumentParser(description='Compare UCP with UDP and TCP under packet loss.')
    parser.add_argument('--out', type=Path, required=True, help='CSV file; rows are added if it exists')
    parser.add_argument('--loss', type=float, nargs='+', default=[0, 5, 10, 20], help='percent')
    parser.add_argument('--loss-by', choices=['simulator', 'network'], default='simulator')
    parser.add_argument('--messages', type=int, default=1000, help='per protocol and loss level')
    parser.add_argument('--interval', type=float, default=5, help='milliseconds between messages')
    args = parser.parse_args()
    if args.loss_by == 'network' and len(args.loss) != 1:
        parser.error('--loss-by network needs exactly one --loss: the one the network is set to')
    if args.messages < 1 or args.interval < 0 or not all(0 <= loss <= 100 for loss in args.loss):
        parser.error('invalid --messages, --interval or --loss')

    print(f'{platform.system()} {platform.release()}, Python {platform.python_version()}, '
          f'{args.messages} messages of {MESSAGE_SIZE} bytes, one every {args.interval:g} ms')
    print(f'{"":20}{"loss":>6}{"delivered":>11}{"confirmed":>11}{"twice":>7}{"median ms":>11}{"p95 ms":>10}{"p99 ms":>10}')
    for loss in args.loss:
        rows = run(measure(loss, args.loss_by, args.messages, args.interval / 1000))
        new = not args.out.exists()
        with args.out.open('a', newline='', encoding='utf-8') as file:
            writer = csv.DictWriter(file, fieldnames=list(asdict(rows[0])))
            if new:
                writer.writeheader()
            writer.writerows(asdict(row) for row in rows)
        for r in rows:
            print(f'{r.protocol:20}{r.loss_percent:5g}%{r.delivered_percent:10.2f}%{r.confirmed:11}{r.duplicates:7}'
                  f'{r.latency_median_ms:11}{r.latency_p95_ms:10}{r.latency_p99_ms:10}', flush=True)


if __name__ == '__main__':
    main()
