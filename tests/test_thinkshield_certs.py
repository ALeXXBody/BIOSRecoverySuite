"""ThinkShield Unlock Assistant certificate generation.

The five injected certificate variables are self-signed X.509 PEMs with LF line
endings — the same format the community-patched reference images inject (their
LenovoBiosCertificate record at NVRAM 0x3012e40 uses `0x0A` line endings).
OpenSSL's PEM parser inside LenovoCertAuthDxe accepts both, but byte-faithful
output to the proven-working format is the safer default.
"""

from cryptography import x509
from cryptography.x509.oid import NameOID

from bios_recovery.platforms.intel.me.thinkshield_unlock import _generate_certificates

EXPECTED_VARS = {
    "LenovoBiosCertificate",
    "LenovoBiosCertificateBackup",
    "LNV_CER_0",
    "LNV_CER_1",
    "Security_Key_certificate",
}


def test_all_five_certificate_variables_are_generated():
    certs = _generate_certificates()
    assert set(certs) == EXPECTED_VARS
    assert certs["LenovoBiosCertificate"] == certs["LenovoBiosCertificateBackup"]


def test_certificates_are_valid_x509_pem_with_lf_line_endings():
    certs = _generate_certificates()
    for name, pem in certs.items():
        assert pem.startswith(b"-----BEGIN CERTIFICATE-----\n"), name
        assert pem.endswith(b"-----END CERTIFICATE-----\n"), name
        assert b"\r" not in pem  # LF line endings, like the reference images
        cert = x509.load_pem_x509_certificate(pem)  # would raise on garbage
        assert cert.subject == cert.issuer  # self-signed
        assert cert.public_key().key_size in (1024, 2048)


def test_lenovo_ca_is_2048_bit_and_per_machine_1024_bit():
    certs = _generate_certificates()
    ca = x509.load_pem_x509_certificate(certs["LenovoBiosCertificate"])
    assert ca.subject.get_attributes_for_oid(NameOID.COMMON_NAME)[0].value == "Lenovo"
    assert ca.public_key().key_size == 2048
    for var in ("LNV_CER_0", "LNV_CER_1", "Security_Key_certificate"):
        c = x509.load_pem_x509_certificate(certs[var])
        assert c.public_key().key_size == 1024
        assert c.subject != ca.subject  # per-machine, not the CA
