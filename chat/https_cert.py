"""The HTTPS server's own certificate. The desktop app remembers it at the first
contact and refuses a different one later, exactly like the UCP server key."""
import datetime
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.hashes import SHA256
from cryptography.hazmat.primitives.serialization import Encoding, NoEncryption, PrivateFormat
from cryptography.x509.oid import NameOID

from ucp.crypto import fingerprint


def load_or_create_certificate(path) -> str:
    """Make sure the file (private key + certificate) exists. Returns the fingerprint."""
    path = Path(path)
    if not path.exists():
        key = ec.generate_private_key(ec.SECP256R1())
        name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, 'ThunderWire server')])
        now = datetime.datetime.now(datetime.timezone.utc)
        created = (
            x509.CertificateBuilder()
            .subject_name(name).issuer_name(name).public_key(key.public_key())
            .serial_number(x509.random_serial_number())
            .not_valid_before(now - datetime.timedelta(days=1))  # clocks may differ a little
            .not_valid_after(now + datetime.timedelta(days=3650))
            .add_extension(x509.SubjectAlternativeName([x509.DNSName('localhost')]), critical=False)
            .sign(key, SHA256())
        )
        with path.open('xb') as file:  # never overwrites an existing certificate
            path.chmod(0o600)
            file.write(key.private_bytes(Encoding.PEM, PrivateFormat.PKCS8, NoEncryption())
                       + created.public_bytes(Encoding.PEM))
    certificate = x509.load_pem_x509_certificate(path.read_bytes())
    return fingerprint(certificate.public_bytes(Encoding.DER))
