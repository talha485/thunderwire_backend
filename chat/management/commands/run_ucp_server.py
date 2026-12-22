import asyncio
from datetime import datetime

from django.core.management.base import BaseCommand, CommandError

from chat.ucp_handler import handle_packet
from ucp.engine import UCPEngine, run

SHOWN_EVENTS = {
    'received': 'STORED + ACK',
    'refused': 'REFUSED',
    'duplicate': 'DUPLICATE, answered again',
    'invalid': 'INVALID, ignored',
}


class Command(BaseCommand):
    help = 'Receives chat messages over UCP (UDP) and stores them in the database.'

    def add_arguments(self, parser):
        parser.add_argument('--host', default='127.0.0.1', help='use 0.0.0.0 to accept other computers')
        parser.add_argument('--port', type=int, default=9000)

    def handle(self, *args, **options):
        try:
            run(self.serve(options['host'], options['port']))
        except KeyboardInterrupt:
            self.stdout.write('UCP server stopped')

    async def serve(self, host, port):
        engine = UCPEngine(handle_packet, on_event=self.show)
        try:
            await engine.start(host, port)
        except OSError as exc:
            raise CommandError(f'cannot listen on UDP {host}:{port}: {exc}') from exc
        self.stdout.write(f'UCP server listening on UDP {host}:{port} (Ctrl+C to stop)')
        self.stdout.flush()
        try:
            while True:
                await asyncio.sleep(0.5)  # wakes up so Ctrl+C is noticed on Windows
        finally:
            await engine.close()

    def show(self, name, info):
        if name in SHOWN_EVENTS:
            detail = info.get('msg_id') or info.get('reason', '')
            self.stdout.write(f'{datetime.now():%H:%M:%S}  {SHOWN_EVENTS[name]}  {detail}')
            self.stdout.flush()
