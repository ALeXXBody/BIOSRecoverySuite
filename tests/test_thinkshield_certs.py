"""ThinkShield Unlock Assistant certificate generation.

The 16 injected certificate variables are self-signed X.509 PEMs with LF line
endings, padded with 0xFF to exactly 2013 bytes — the exact format of the
hardware-verified working cert-mode store (ThinkPad X13 Yoga Gen 4 unlocked
2026-12; structure cross-checked against the QR-working T14s Gen 4 image).

Structure: CN=Lenovo RSA-4096 CA (also used as Backup), RSA-2048 leaves with
20-digit numeric CNs, all basicConstraints(critical, CA=FALSE), every variable
with its own dedicated GUID.
"""

import binascii
import struct

from cryptography import x509
from cryptography.hazmat.primitives.asymmetric import padding as _padding
from cryptography.hazmat.primitives.serialization import load_pem_private_key
from cryptography.x509.oid import NameOID

from bios_recovery.platforms.intel.me.thinkshield_unlock import (
    CERT_DATA_SIZE,
    CERT_VARIABLES,
    SVP_CONFIG_GUID_LE,
    _generate_certificates,
    clear_svp_state,
    decode_logon_request,
)

EXPECTED_VARS = {name for name, _guid in CERT_VARIABLES}


def test_all_certificate_variables_are_generated():
    certs, _key = _generate_certificates()
    assert set(certs) == EXPECTED_VARS
    assert len(certs) == 16
    assert certs["LenovoBiosCertificate"] == certs["LenovoBiosCertificateBackup"]


def test_certificates_are_valid_x509_pem_padded_to_2013():
    certs, key_pem = _generate_certificates()
    for name, blob in certs.items():
        assert len(blob) == CERT_DATA_SIZE, name
        pem = blob.rstrip(b"\xff")
        assert blob[len(pem):] == b"\xff" * (CERT_DATA_SIZE - len(pem)), name
        assert pem.startswith(b"-----BEGIN CERTIFICATE-----\n"), name
        assert pem.endswith(b"-----END CERTIFICATE-----\n"), name
        assert b"\r" not in pem  # LF line endings, like the reference images
        cert = x509.load_pem_x509_certificate(pem)  # would raise on garbage
        assert cert.subject == cert.issuer  # self-signed
        assert cert.public_key().key_size in (2048, 4096)
        bc = cert.extensions.get_extension_for_class(x509.BasicConstraints)
        assert bc.critical is True and bc.value.ca is False


def test_lenovo_ca_is_4096_bit_and_per_machine_2048_bit():
    certs, key_pem = _generate_certificates()
    ca = x509.load_pem_x509_certificate(certs["LenovoBiosCertificate"])
    assert ca.subject.get_attributes_for_oid(NameOID.COMMON_NAME)[0].value == "Lenovo"
    assert ca.public_key().key_size == 4096  # machine encrypts 512-byte requests
    for var in EXPECTED_VARS - {"LenovoBiosCertificate", "LenovoBiosCertificateBackup"}:
        c = x509.load_pem_x509_certificate(certs[var])
        assert c.public_key().key_size == 2048
        assert c.subject != ca.subject  # per-machine, not the CA
        cn = c.subject.get_attributes_for_oid(NameOID.COMMON_NAME)[0].value
        assert len(cn) == 20 and cn.isdigit()
    # the returned private key is the CA's decode key
    priv = load_pem_private_key(key_pem, password=None)
    assert priv.public_key().public_numbers() == ca.public_key().public_numbers()


# ---------------------------------------------------------------------------
# decode_logon_request: the machine encrypts the CBBR request (16-digit code
# at plaintext offset 0x23) with the injected CA's public key
# ---------------------------------------------------------------------------


def _make_request(code: str) -> bytes:
    req = bytearray(b"\xff" * 0x33)
    req[0:4] = b"CBBR"
    struct.pack_into("<I", req, 4, 0x33)
    req[8] = 1
    req[0x23:0x33] = code.encode()
    return bytes(req)


def test_decode_logon_request_roundtrip_hex_and_raw():
    import secrets as _secrets

    certs, key_pem = _generate_certificates()
    pub = x509.load_pem_x509_certificate(certs["LenovoBiosCertificate"]).public_key()
    code = "".join(_secrets.choice("0123456789") for _ in range(16))
    ct = pub.encrypt(_make_request(code), _padding.PKCS1v15())
    assert len(ct) == 512  # RSA-4096: matches the reference flow's request size

    hex_text = binascii.hexlify(ct).decode().upper()
    assert decode_logon_request(hex_text.encode(), key_pem) == code
    assert decode_logon_request(ct, key_pem) == code

    # LogonRequest.txt as saved by a text editor: lowercase, 64-char lines
    wrapped = "\r\n".join(hex_text[i : i + 64] for i in range(0, len(hex_text), 64)).lower()
    assert decode_logon_request(wrapped.encode(), key_pem) == code


def test_decode_refuses_wrong_key_and_garbage():
    import secrets as _secrets

    certs, key_pem = _generate_certificates()
    other_certs, other_key = _generate_certificates()
    pub = x509.load_pem_x509_certificate(certs["LenovoBiosCertificate"]).public_key()
    code = "".join(_secrets.choice("0123456789") for _ in range(16))
    ct = pub.encrypt(_make_request(code), _padding.PKCS1v15())

    for bad in (other_key, b"not a key"):
        try:
            decode_logon_request(ct, bad)
            raise AssertionError("decoded with a wrong key")
        except ValueError:
            pass
    try:
        decode_logon_request(b"garbage input", key_pem)
        raise AssertionError("decoded garbage")
    except ValueError:
        pass


# ---------------------------------------------------------------------------
# clear_svp_state: LenovoSecurityConfig data[0x12] = 1 -> 0 (both live copies)
# ---------------------------------------------------------------------------

def _make_svp_record(flag: int) -> bytes:
    name = "LenovoSecurityConfig".encode("utf-16le") + b"\x00\x00"  # 42 bytes
    data = bytearray(139)
    data[0x12] = flag
    hdr = bytearray(36)
    hdr[0:2] = b"\xaa\x55"
    hdr[2] = 0x3F
    struct.pack_into("<I", hdr, 4, 0x8C)
    struct.pack_into("<I", hdr, 8, 7)
    struct.pack_into("<I", hdr, 12, len(name))
    struct.pack_into("<I", hdr, 16, len(data))
    hdr[20:36] = SVP_CONFIG_GUID_LE
    return bytes(hdr) + name + bytes(data)


def test_clear_svp_state_flips_both_live_copies(tmp_path):
    src = tmp_path / "dump.bin"
    img = bytearray(b"\xff" * 0x1000)
    rec = _make_svp_record(1)
    img[0x100:0x100 + len(rec)] = rec          # main
    img[0x400:0x400 + len(rec)] = rec          # backup
    src.write_bytes(bytes(img))

    out = tmp_path / "out.bin"
    r = clear_svp_state(str(src), str(out))
    assert r.status == "success"
    patched = out.read_bytes()
    # both flag bytes flipped 0x01 -> 0x00, nothing else changed
    assert patched[0x100 + 78 + 0x12] == 0x00
    assert patched[0x400 + 78 + 0x12] == 0x00
    assert sum(a != b for a, b in zip(bytes(img), patched)) == 2


def test_clear_svp_state_is_idempotent_and_skips_dead_records(tmp_path):
    src = tmp_path / "dump.bin"
    img = bytearray(b"\xff" * 0x1000)
    live = _make_svp_record(0)   # flag already 0
    dead = bytearray(_make_svp_record(1))
    dead[2] = 0x3D               # deleted record: must be skipped
    img[0x100:0x100 + len(live)] = live
    img[0x400:0x400 + len(dead)] = bytes(dead)
    src.write_bytes(bytes(img))

    out = tmp_path / "out.bin"
    r = clear_svp_state(str(src), str(out))
    assert r.status == "already_patched"
    assert not out.exists()
    assert out.with_name(out.stem + "_svpclear.bin").exists() is False
