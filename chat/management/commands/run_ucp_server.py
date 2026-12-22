import asyncio
from datetime import datetime

from django.conf import settings
from django.core.management.base import BaseCommand, CommandError

from chat.ucp_handler import handle_packet
from ucp.crypto import fingerprint, load_or_create_identity
from ucp.engine import UCPEngine, run

SHOWN_EVENTS = {
    'received': 'STORED + ACK',
    'refused': 'REFUSED',
    'duplicate': 'DUPLICATE, answered again',
    'invalid': 'INVALID, ignored',
    'unknown_connection': 'UNKNOWN CLIENT, asked to reconnect',
}


class Command(BaseCommand):
    help = 'Receives chat messages over UCP (UDP) and stores them in the database.'

    def add_arguments(self, parser):
        parser.add_argument('--host', default='127.0.0.1', help='use 0.0.0.0 to accept other computers')
        parser.add_argument('--port', type=int, default=9000)
        parser.add_argument('--key-file', default=settings.BASE_DIR / 'ucp_server_key.pem',
                            help='permanent server key, created on first start')

    def handle(self, *args, **options):
        try:
            identity = load_or_create_identity(options['key_file'])
        except (OSError, ValueError) as exc:
            raise CommandError(f'cannot use the server key: {exc}') from exc
        try:
            run(self.serve(options['host'], options['port'], identity))
        except KeyboardInterrupt:
            self.stdout.write('UCP server stopped')

    async def serve(self, host, port, identity):
        engine = UCPEngine(handle_packet, identity=identity, on_event=self.show)
        try:
            await engine.start(host, port)
        except OSError as exc:
            raise CommandError(f'cannot listen on UDP {host}:{port}: {exc}') from exc
        self.stdout.write(f'UCP server listening on UDP {host}:{port} (Ctrl+C to stop)')
        self.stdout.write(f'Server key: {fingerprint(identity.public_key().public_bytes_raw())}')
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
