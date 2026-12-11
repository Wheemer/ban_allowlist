"""Check the actual certificates produced by the Link wizard."""

import base64
import ssl
import stat
from pathlib import Path

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.serialization import pkcs12
from cryptography.x509.oid import ExtendedKeyUsageOID

from custom_components.ip_ban_manager.link_certificates import issue_link_certificate


def test_link_device_enrollment_reuses_ca_and_issues_distinct_credentials(tmp_path):
    """Reuse the CA and issue separately password-protected device credentials."""
    first = issue_link_certificate(str(tmp_path))
    second = issue_link_certificate(str(tmp_path))
    trust = Path(first["trust_path"])
    assert trust == Path(second["trust_path"])
    assert stat.S_IMODE(trust.with_name("issuer.pem").stat().st_mode) == 0o600
    ca = x509.load_pem_x509_certificate(trust.read_bytes())
    devices = []
    for result in (first, second):
        bundle = base64.b64decode(result["bundle"])
        with pytest.raises(ValueError):
            pkcs12.load_key_and_certificates(bundle, b"wrong")
        key, certificate, chain = pkcs12.load_key_and_certificates(
            bundle, result["password"].encode("ascii")
        )
        assert certificate.verify_directly_issued_by(ca) is None
        assert certificate.public_key() == key.public_key()
        assert chain == [ca]
        usage = certificate.extensions.get_extension_for_class(x509.ExtendedKeyUsage)
        assert ExtendedKeyUsageOID.CLIENT_AUTH in usage.value
        devices.append(certificate.serial_number)
    assert devices[0] != devices[1]


def test_link_device_certificate_tls_handshake(tmp_path):
    """Authenticate a TLS connection with the issued Link client certificate."""
    result = issue_link_certificate(str(tmp_path))
    key, cert, _ = pkcs12.load_key_and_certificates(
        base64.b64decode(result["bundle"]), result["password"].encode("ascii")
    )
    credential = tmp_path / "credential.pem"
    credential.write_bytes(
        cert.public_bytes(serialization.Encoding.PEM)
        + key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        )
    )
    server = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    # The server identity is incidental here: exercise client authentication only.
    server.load_cert_chain(credential)
    server.load_verify_locations(result["trust_path"])
    server.verify_mode = ssl.CERT_REQUIRED
    client = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    client.check_hostname = False
    client.verify_mode = ssl.CERT_NONE

    def handshake():
        server_in, server_out = ssl.MemoryBIO(), ssl.MemoryBIO()
        client_in, client_out = ssl.MemoryBIO(), ssl.MemoryBIO()
        peers = [
            (
                server.wrap_bio(server_in, server_out, server_side=True),
                server_out,
                client_in,
            ),
            (client.wrap_bio(client_in, client_out), client_out, server_in),
        ]
        done = set()
        for _ in range(12):
            for peer, output, other_input in peers:
                if peer not in done:
                    try:
                        peer.do_handshake()
                    except ssl.SSLWantReadError:
                        pass
                    else:
                        done.add(peer)
                other_input.write(output.read())
            if len(done) == 2:
                return peers[0][0].getpeercert(binary_form=True)
        pytest.fail("TLS handshake did not finish")

    with pytest.raises(ssl.SSLError, match="PEER_DID_NOT_RETURN_A_CERTIFICATE"):
        handshake()
    client.load_cert_chain(credential)
    assert handshake() == cert.public_bytes(serialization.Encoding.DER)
