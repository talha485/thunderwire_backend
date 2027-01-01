import socket

import uvicorn
from django.conf import settings
from django.contrib.staticfiles.handlers import ASGIStaticFilesHandler
from django.core.asgi import get_asgi_application
from django.core.management.base import BaseCommand, CommandError

from chat.https_cert import load_or_create_certificate


def local_addresses():
    """This computer's own IPv4 addresses, the one of the active network first."""
    addresses = []
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as probe:
            probe.connect(('192.0.2.1', 9))  # sends nothing, only picks the network
            addresses.append(probe.getsockname()[0])
    except OSError:
        pass  # no network with a gateway
    try:
        addresses += socket.gethostbyname_ex(socket.gethostname())[2]
    except OSError:
        pass
    return list(dict.fromkeys(addresses))


class Command(BaseCommand):
    help = 'Serves the REST API over HTTPS. The desktop app only talks to this server.'

    def add_arguments(self, parser):
        parser.add_argument('--host', default='127.0.0.1', help='use 0.0.0.0 to accept other computers')
        parser.add_argument('--port', type=int, default=8443)
        parser.add_argument('--cert-file', default=settings.BASE_DIR / 'https_server.pem',
                            help='private key and certificate, created on first start')

    def handle(self, *args, **options):
        host, port = options['host'], options['port']
        try:
            certificate = load_or_create_certificate(options['cert_file'])
        except (OSError, ValueError) as exc:
            raise CommandError(f'cannot use the certificate: {exc}') from exc

        self.stdout.write(f'HTTPS server listening on {host}:{port} (Ctrl+C to stop)')
        self.stdout.write(f'Certificate: {certificate}')
        if host == '0.0.0.0':
            addresses = local_addresses()
            settings.ALLOWED_HOSTS = [*settings.ALLOWED_HOSTS, *addresses]
            self.stdout.write(f'Server address for other computers: {addresses[0] if addresses else "unknown, run ipconfig"}')
            if addresses[1:]:
                self.stdout.write(f'  (if this computer is the hotspot, or that fails: {" or ".join(addresses[1:])})')
        self.stdout.flush()
        # The static files handler only serves the admin pages' styles.
        uvicorn.run(ASGIStaticFilesHandler(get_asgi_application()), host=host, port=port,
                    ssl_certfile=options['cert_file'], lifespan='off', log_level='warning',
                    timeout_graceful_shutdown=2,  # live updates never end by themselves
                    # The default Windows loop prints an error whenever an app disappears suddenly.
                    loop='asyncio:SelectorEventLoop')
