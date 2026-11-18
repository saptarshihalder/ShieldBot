import datetime
import ipaddress
import tempfile
import unittest
from pathlib import Path

from aiohttp import ClientSession, web
from cryptography import x509
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

from shieldbot.daemon import build_sample_traces
from shieldbot.openrouter_jury import Decision, JurySource, JuryVerdict
from shieldbot.relay import RelayJury, create_app, server_tls
from shieldbot.semantic_hasher import build_evidence


def write_certificates(directory: Path):
    now = datetime.datetime.now(datetime.timezone.utc)

    def issue(name, signing_key=None, issuer=None, purpose=None):
        key = Ed25519PrivateKey.generate()
        subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, name)])
        builder = (
            x509.CertificateBuilder().subject_name(subject).issuer_name(issuer or subject)
            .public_key(key.public_key()).serial_number(x509.random_serial_number())
            .not_valid_before(now - datetime.timedelta(minutes=5))
            .not_valid_after(now + datetime.timedelta(minutes=5))
            .add_extension(x509.BasicConstraints(ca=issuer is None, path_length=None), critical=True)
        )
        if purpose is not None:
            builder = builder.add_extension(x509.ExtendedKeyUsage([purpose]), critical=False)
        if purpose == ExtendedKeyUsageOID.SERVER_AUTH:
            builder = builder.add_extension(
                x509.SubjectAlternativeName([x509.IPAddress(ipaddress.ip_address("127.0.0.1"))]),
                critical=False,
            )
        certificate = builder.sign(signing_key or key, algorithm=None)
        (directory / f"{name}.pem").write_bytes(certificate.public_bytes(serialization.Encoding.PEM))
        (directory / f"{name}.key").write_bytes(key.private_bytes(
            serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        ))
        return subject, key

    subject, key = issue("ca")
    issue("server", key, subject, ExtendedKeyUsageOID.SERVER_AUTH)
    issue("client", key, subject, ExtendedKeyUsageOID.CLIENT_AUTH)


class RelayIntegrationTest(unittest.IsolatedAsyncioTestCase):
    async def test_tls_transport_outcomes_and_wire_parser(self):
        seen = []

        class LocalJury:
            async def deliberate(self, evidence):
                seen.append(evidence.wire())
                return JuryVerdict(Decision.BENIGN, JurySource.OPENROUTER)

        with tempfile.TemporaryDirectory() as path:
            root = Path(path)
            write_certificates(root)
            ca, server, server_key, cert, key = (str(root / name) for name in (
                "ca.pem", "server.pem", "server.key", "client.pem", "client.key",
            ))
            runner = web.AppRunner(create_app(LocalJury()))
            await runner.setup()
            try:
                site = web.TCPSite(runner, "127.0.0.1", 0, ssl_context=server_tls(ca, server, server_key))
                await site.start()
                relay = RelayJury("127.0.0.1", runner.addresses[0][1], ca=ca, cert=cert, key=key)
                evidence = build_evidence(build_sample_traces()["compiler"])
                self.assertEqual(await relay.deliberate(evidence),
                                 JuryVerdict(Decision.BENIGN, JurySource.RELAY))
                async with ClientSession() as session:
                    async with session.post(relay.url, ssl=relay.ssl, json={"text": "untrusted"}) as response:
                        self.assertEqual(response.status, 400)
                self.assertEqual(seen, [evidence.wire()])
            finally:
                await runner.cleanup()
