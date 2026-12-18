"""ThinkShield Unlock Assistant — reproduces the community MEC17xx BIOS unlock patch.

Method, verified end-to-end on hardware (ThinkPad X13 Yoga Gen 4, MEC1723N EC,
unlocked 2026-12; structure cross-checked against the QR-working T14s Gen 4
image from the badcaps "unlock MEC17xx series" thread):

1. **Append five emptied Secure Boot key records** after the last record of the
   authenticated-variable chain: `db`, `dbx`, `KEK`, `PK` (state 0x3C, attrs
   0x27, 1-byte value 0x00, ImageSecurityDatabase / global GUIDs) and
   `SecureBootEnable` (state 0x3C, attrs 0x3, 1-byte value 0x00). With the key
   databases emptied this way the SVP manager switches to certificate-based
   authentication. The live key variables are NOT touched.
2. **Append the full 16-variable ThinkShield certificate set** into the free
   space after the chain: LenovoBiosCertificate + Backup (CN=Lenovo, RSA-4096),
   LNV_CER_0/1/2, LNV_PWD_certificate, UNLOCK_PW_certificate,
   Security_Key_certificate and SEC_01..08_certificate (RSA-2048, 20-digit
   numeric CNs). Every variable has its own dedicated GUID (observed in the
   working T14s Gen 4 store — a shared GUID is rejected by the BIOS). Data
   format: PEM X.509 text padded with 0xFF to exactly 2013 bytes, state 0x3F,
   attrs 0x7, zero timestamp.

The machine encrypts the LogonRequest with the public key of the injected
LenovoBiosCertificate using RSA-OAEP (SHA-1); the private key saved by this
tool is the decode key.

Operator workflow after flashing (hardware-proven):
  flash patched image → U1 key plugged in BEFORE power-on → power on → F1 →
  "Certificate-based Authentication" QR screen → "Save to File" writes
  LogonRequest.txt to the U1 stick → decode with the saved private key →
  type the 16-digit code WITH THE STICK PLUGGED IN (the unlock write goes
  through the maintenance interface; without the stick it fails with
  "SVP error" and the machine self-heals) → the U1 Maintenance Utilities
  menu opens → Initialize EEPROM (wipes SVP data AND machine identity) →
  restore serial/MTM/UUID + brand name with the maintenance utilities →
  Security → Certificate-based BIOS Authentication → Reset Request →
  decode → type code → set own supervisor password → restart → remove it
  (clears the bad-SVP-checksum POST 0177).
"""

from __future__ import annotations

import os
import struct
import uuid
from dataclasses import dataclass, field
from typing import Optional

from bios_recovery.core.safety import SameFileError, ensure_distinct, write_file_atomic

# Authenticated-variable record header: 60 bytes total.
# Layout: start(2) state(1) rsvd(1) attrs(4) mono(8) ts(16)
#         + pubkey(4) ns(4) ds(4) guid(16) = 60
RECORD_HEADER_SIZE = 60

EFI_GLOBAL_VARIABLE_GUID = uuid.UUID("8BE4DF61-93CA-11D2-AA0D-00E098032B8C")
IMAGE_SECURITY_DATABASE_GUID = uuid.UUID("D719B2CB-3D3A-4596-A3BC-DAD00E67656F")
SECUREBOOT_ENABLE_GUID = uuid.UUID("F0A30BC7-AF08-4556-99C4-001009C93A44")

# The full ThinkShield certificate set, in the order observed in the working
# cert-mode store of a ThinkPad T14s Gen 4 (badcaps "unlock MEC17xx series"
# thread). Every variable has its own dedicated GUID — the BIOS looks each one
# up by name+GUID, so a shared GUID makes the whole cert set invisible to it.
# GUID hex = the raw 16 bytes stored in the record header (offset 44..60).
CERT_VARIABLES = [
    ("SEC_06_certificate",           "cc97ef8c14b67d4692d46ee9e2c1f590"),
    ("SEC_04_certificate",           "d262f865b2b271479ac17c132eeef530"),
    ("SEC_08_certificate",           "156c81331e403144a75c3c14acb185d6"),
    ("SEC_03_certificate",           "a5082dcc016b12418efb700a39ff2317"),
    ("Security_Key_certificate",     "9270aa8075116b4a9d72afc3b50dbd01"),
    ("SEC_05_certificate",           "ba80b253468f2841a479c7e31e10b70f"),
    ("LNV_CER_2",                    "aad7f909500e274fba06554f1a29946e"),
    ("LenovoBiosCertificate",        "64714cfc5517004aa9f0de6226e34098"),
    ("LenovoBiosCertificateBackup",  "64714cfc5517004aa9f0de6226e34098"),
    ("SEC_02_certificate",           "1e1352d6af1f664b81d470ec98c1c071"),
    ("LNV_CER_0",                    "0836ebba81871649ac2c6563023c3b4b"),
    ("SEC_07_certificate",           "1971fe706cb5ff42aa15253c43ae1f6f"),
    ("UNLOCK_PW_certificate",        "48471672391f1d4e8eff24563c7f685c"),
    ("SEC_01_certificate",           "e62d3055528e5e429c9f897bff60ebcc"),
    ("LNV_PWD_certificate",          "d64b7200bf42884da2cc147dfee90c88"),
    ("LNV_CER_1",                    "b1eb0c5a451c8a48b41e49bac72f10fd"),
]
CA_CERT_NAMES = ("LenovoBiosCertificate", "LenovoBiosCertificateBackup")

# Fixed data size of ThinkShield certificate records: PEM text padded with FF.
CERT_DATA_SIZE = 2013

# The five emptied key records that switch the SVP manager into
# certificate-based authentication (state 0x3C, 1-byte 0x00 payload).
# Appended after the chain; the live key variables are not touched.
EMPTY_KEY_VARIABLES = [
    ("db", IMAGE_SECURITY_DATABASE_GUID, 0x27),
    ("dbx", IMAGE_SECURITY_DATABASE_GUID, 0x27),
    ("KEK", EFI_GLOBAL_VARIABLE_GUID, 0x27),
    ("PK", EFI_GLOBAL_VARIABLE_GUID, 0x27),
    ("SecureBootEnable", SECUREBOOT_ENABLE_GUID, 0x3),
]


@dataclass
class UnlockPatchReport:
    status: str  # "success" / "already_patched" / "error"
    output_path: str = ""
    deleted: list[str] = field(default_factory=list)
    added: list[str] = field(default_factory=list)
    byte_diffs: int = 0
    messages: list[str] = field(default_factory=list)


@dataclass
class VarRecord:
    offset: int
    state: int
    name: str
    guid: bytes
    name_size: int
    data_size: int
    data: bytes
    total: int  # aligned record size


def _find_nvram_stores(data: bytes, me_start: int, me_end: int) -> list[int]:
    """Locate the authenticated-variable store start offsets inside the ME region.

    The store is a chain of ``aa55`` records. We look for the *first* record in
    each chain by scanning for ``aa55`` with a plausible state byte, then walking
    the chain forward to confirm.
    """
    # The NVRAM store may be in the ME region *or* in the second chip of a
    # dual-32MB design (where the store lives in the BIOS/NVRAM area at
    # 0x3000000..). Search the whole image for chains of >=5 valid records.
    stores = []
    pos = 0
    while pos < len(data) - 64:
        idx = data.find(b"\xaa\x55", pos)
        if idx < 0 or idx + 64 > len(data):
            break
        state = data[idx + 2]
        if state not in (0x3F, 0x3D, 0x3C):
            pos = idx + 1
            continue
        recs = _walk_chain(data, idx, 0, len(data))
        if recs and len(recs) >= 5:
            stores.append(idx)
            last = recs[-1]
            pos = last.offset + last.total
        else:
            pos = idx + 1
    return stores


def _walk_chain(data: bytes, abs_start: int, me_start: int, me_end: int) -> list[VarRecord]:
    """Walk an authenticated-variable chain starting at ``abs_start``."""
    out = []
    off = abs_start
    limit = min(me_end, len(data))
    while off + RECORD_HEADER_SIZE <= limit:
        if data[off:off + 2] != b"\xaa\x55":
            break
        state = data[off + 2]
        if state not in (0x3F, 0x3D, 0x3C):
            break
        ns = struct.unpack_from("<I", data, off + 36)[0]
        ds = struct.unpack_from("<I", data, off + 40)[0]
        if not (0 <= ns <= 512 and ns % 2 == 0 and 0 <= ds <= 0x100000):
            break
        guid = data[off + 44 : off + 60]
        name_raw = data[off + 60 : off + 60 + ns]
        name = name_raw.decode("utf-16le", "ignore").split("\x00")[0]
        data_start = off + 60 + ns
        var_data = data[data_start : data_start + ds]
        total = 60 + ns + ds
        aligned = (total + 3) & ~3
        out.append(VarRecord(
            offset=off, state=state, name=name, guid=guid,
            name_size=ns, data_size=ds, data=var_data, total=aligned,
        ))
        off = off + aligned
    return out


def _make_record(
    name: str,
    guid,
    data: bytes,
    attrs: int = 0x07,  # NV | BS | RT
    state: int = 0x3F,
) -> bytes:
    """Build one authenticated-variable record.

    `guid` accepts a uuid.UUID, a canonical GUID string, or the raw 16 header
    bytes (hex string or bytes) as observed in the store.
    """
    name_b = name.encode("utf-16le") + b"\x00\x00"
    ns = len(name_b)
    ds = len(data)
    if isinstance(guid, uuid.UUID):
        guid_b = _guid_to_bytes(guid)
    elif isinstance(guid, str):
        guid_b = bytes.fromhex(guid)
    else:
        guid_b = bytes(guid)

    hdr = bytearray(RECORD_HEADER_SIZE)
    hdr[0:2] = b"\xaa\x55"
    hdr[2] = state
    hdr[3] = 0  # reserved
    struct.pack_into("<I", hdr, 4, attrs)
    struct.pack_into("<Q", hdr, 8, 0)  # monotonic count
    # timestamp: all zero (the observed added records have zero timestamps)
    struct.pack_into("<I", hdr, 32, 0)  # pubkey index / reserved
    struct.pack_into("<I", hdr, 36, ns)
    struct.pack_into("<I", hdr, 40, ds)
    hdr[44:60] = guid_b
    hdr[60:60 + ns] = name_b

    rec = bytes(hdr) + data
    # 4-byte align with FF pads
    while len(rec) % 4 != 0:
        rec += b"\xff"
    return rec


def _guid_to_bytes(guid: uuid.UUID) -> bytes:
    """Encode a UUID as EFI mixed-endian GUID bytes."""
    g = guid
    return (
        g.bytes_le[0:4] +   # Data1 (LE u32)
        g.bytes_le[4:6] +   # Data2 (LE u16)
        g.bytes_le[6:8] +   # Data3 (LE u16)
        g.bytes[8:16]       # Data4 (raw bytes)
    )


def _generate_certificates() -> tuple[dict[str, bytes], Optional[bytes]]:
    """Generate the ThinkShield certificate set for a machine.

    Structure verified on hardware (X13 Yoga Gen 4 unlocked 2026-12) and
    matching the working T14s Gen 4 store:

    - `LenovoBiosCertificate`/`Backup`: self-signed **RSA-4096**, CN=Lenovo.
      The machine encrypts the LogonRequest with this public key using
      RSA-OAEP-SHA1, so the private key is the decode key (returned so the
      caller can persist it).
    - All other variables: **RSA-2048**, CN = 20 random digits.
    - All 16 certificates: self-signed, basicConstraints(critical, CA=FALSE),
      PEM text padded with 0xFF to exactly CERT_DATA_SIZE (2013) bytes.
    Uses the ``cryptography`` package.
    """
    import datetime
    import random
    import string

    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import rsa

    now = datetime.datetime.now(datetime.timezone.utc)
    not_before = now
    not_after = now + datetime.timedelta(days=20 * 365)

    def _rand_cn(digits: int) -> str:
        return "".join(random.choice(string.digits) for _ in range(digits))

    def _make_cert(cn: str, key_size: int) -> tuple[bytes, "rsa.RSAPrivateKey"]:
        key = rsa.generate_private_key(public_exponent=65537, key_size=key_size)
        subject = x509.Name([
            x509.NameAttribute(x509.NameOID.COMMON_NAME, cn)
        ])
        cert = (
            x509.CertificateBuilder()
            .subject_name(subject)
            .issuer_name(subject)  # self-signed
            .public_key(key.public_key())
            .serial_number(x509.random_serial_number())
            .not_valid_before(not_before)
            .not_valid_after(not_after)
            .add_extension(
                x509.BasicConstraints(ca=False, path_length=None), critical=True
            )
            .sign(key, hashes.SHA256())
        )
        return (
            cert.public_bytes(serialization.Encoding.PEM),
            key,
        )

    ca_pem, ca_key = _make_cert("Lenovo", 4096)
    certs = {}
    for var, _guid_hex in CERT_VARIABLES:
        if var in CA_CERT_NAMES:
            pem = ca_pem
        else:
            pem, _ = _make_cert(_rand_cn(20), 2048)
        if len(pem) > CERT_DATA_SIZE:
            raise ValueError(
                f"{var}: PEM is {len(pem)} bytes, exceeds {CERT_DATA_SIZE}"
            )
        certs[var] = pem + b"\xff" * (CERT_DATA_SIZE - len(pem))
    ca_private_pem = ca_key.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption(),
    )
    return certs, ca_private_pem


SVP_CONFIG_GUID_LE = bytes.fromhex("8f80c1a24f0dc94ca619d1e641d39d49")


def clear_svp_state(input_path: str, output_path: Optional[str] = None) -> UnlockPatchReport:
    """Clear the supervisor-password-installed flag in LenovoSecurityConfig.

    LenovoSvpManagerSmm reads the LenovoSecurityConfig variable and treats
    data[0x12] == 1 as "supervisor password installed". Both live copies
    (main + redundant) of this variable carry the flag; flipping it to 0
    makes the BIOS treat the SVP as not set (no password prompt).

    The variable's record format: 36-byte header (aa55, state 0x3F, attrs,
    key index, NameSize, DataSize, GUID A2C1808F-0D4F-4CC9-A619-D1E641D39D49),
    the UTF-16 name, then the data blob. No per-record HMAC, so an in-place
    byte edit is safe.
    """
    report = UnlockPatchReport(status="error")
    if not os.path.isfile(input_path):
        report.messages.append(f"File not found: {input_path}")
        return report
    try:
        ensure_distinct(input_path, output_path)
    except SameFileError as exc:
        report.messages.append(str(exc))
        return report

    if output_path is None:
        base = os.path.splitext(input_path)[0]
        output_path = base + "_svpclear.bin"

    with open(input_path, "rb") as f:
        data = bytearray(f.read())
    original_len = len(data)

    expected_name = "LenovoSecurityConfig".encode("utf-16le") + b"\x00\x00"
    idx = 0
    changed = []
    skipped = []
    while True:
        i = data.find(SVP_CONFIG_GUID_LE, idx)
        if i < 0:
            break
        idx = i + 1
        hdr = i - 20
        if hdr < 0 or data[hdr : hdr + 2] != b"\xaa\x55":
            continue
        if data[hdr + 2] != 0x3F:  # only live records
            skipped.append(hdr)
            continue
        namesize = int.from_bytes(data[hdr + 12 : hdr + 16], "little")
        datasize = int.from_bytes(data[hdr + 16 : hdr + 20], "little")
        name_off = hdr + 36
        if namesize != len(expected_name) or data[name_off : name_off + namesize] != expected_name:
            continue
        if datasize < 0x13:
            continue
        flag_off = name_off + namesize + 0x12
        if flag_off >= original_len:
            continue
        if data[flag_off] == 0x01:
            data[flag_off] = 0x00
            changed.append(flag_off)
            report.messages.append(
                f"Cleared SVP-installed flag at 0x{flag_off:X} (LenovoSecurityConfig)"
            )
        else:
            report.messages.append(
                f"Flag at 0x{flag_off:X} is already 0x{data[flag_off]:02X}; left as-is"
            )

    if not changed:
        report.status = "already_patched"
        report.messages.append(
            "No live LenovoSecurityConfig record with SVP flag 0x01 was found; "
            "nothing written"
        )
        return report

    if len(data) != original_len:
        report.messages.append("Image size changed; refusing to write")
        return report

    try:
        write_file_atomic(output_path, data)
    except Exception as exc:
        report.messages.append(f"Failed to write output: {exc}")
        return report

    with open(input_path, "rb") as f:
        original = f.read()
    report.byte_diffs = sum(
        1 for i in range(min(len(original), len(data))) if original[i] != data[i]
    )
    report.status = "success"
    report.output_path = output_path
    report.messages.append(
        f"Patched image written to {output_path} ({report.byte_diffs} bytes changed). "
        "Flash it: the machine boots normally and BIOS Setup (F1) should open "
        "without a password prompt. Check SN/MTM/UUID in Setup and restore "
        "them with U1 only if they were cleared."
    )
    return report


def decode_logon_request(request_data: bytes, private_key_pem: bytes) -> str:
    """Decode a LogonRequest/ResetRequest into the 16-digit unlock code.

    The machine builds a 0x33-byte request (magic 'CBBR', length, type bytes,
    device/model ID) and appends the 16 ASCII code digits at offset 0x23;
    the whole request is RSA-OAEP-SHA1-encrypted with the public key of the
    injected LenovoBiosCertificate and written as hex text (LogonRequest.txt,
    or ResetRequest.txt from the 'Certificate-based BIOS Authentication'
    reset screen — same payload layout, type byte 0x01).

    `request_data` accepts the hex text (with optional whitespace/headers) or
    the raw ciphertext. `private_key_pem` is the PEM saved by apply_unlock_patch.
    Returns the 16 ASCII digits.

    Raises ValueError on any structural mismatch — never a wrong-code guess.
    """
    import binascii

    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import padding

    data = request_data
    text = "".join(request_data.decode("ascii", "ignore").split()).upper()
    if text.startswith("0X"):
        text = text[2:]
    is_hex_text = (
        bool(text)
        and len(text) >= 0x200
        and len(text) % 2 == 0
        and all(c in "0123456789ABCDEF" for c in text)
    )
    if is_hex_text:
        try:
            data = binascii.unhexlify(text)
        except (binascii.Error, ValueError) as exc:
            raise ValueError("LogonRequest is neither raw binary nor valid hex") from exc

    key = serialization.load_pem_private_key(private_key_pem, password=None)
    plaintext = None
    # The machine encrypts with RSA-OAEP (SHA-1) — verified against real
    # LogonRequest.txt / ResetRequest.txt files on hardware (2026-12).
    try:
        plaintext = key.decrypt(
            data,
            padding.OAEP(
                mgf=padding.MGF1(hashes.SHA1()),
                algorithm=hashes.SHA1(),
                label=None,
            ),
        )
    except ValueError:
        plaintext = None
    if plaintext is None:
        # Older builds / reference pairs used PKCS1v15 — keep as fallback.
        try:
            plaintext = key.decrypt(data, padding.PKCS1v15())
        except ValueError as exc:
            raise ValueError(
                f"decryption failed with the provided key ({exc})"
            ) from exc

    if len(plaintext) < 0x33 or plaintext[:4] != b"CBBR":
        raise ValueError(
            f"decrypted payload is not a CBBR request ({len(plaintext)} bytes, "
            f"magic {plaintext[:4]!r})"
        )
    code = plaintext[0x23 : 0x33].decode("ascii", "replace")
    if len(code) != 16 or not all("0" <= c <= "9" for c in code):
        raise ValueError(f"no 16-digit code at payload offset 0x23: {code!r}")
    return code


def format_unlock_code(code: str) -> str:
    """Format a 16-digit code in groups of 4 for error-free transcription."""
    return " ".join(code[i : i + 4] for i in range(0, len(code), 4))


def apply_unlock_patch(input_path: str, output_path: Optional[str] = None) -> UnlockPatchReport:
    """Apply the MEC17xx unlock patch to a BIOS dump.

    The patch (verified end-to-end on an X13 Yoga Gen 4, 2026-12):
      1. Finds the authenticated-variable store containing the live KEK
         variable (the main security store; on dual-chip designs it lives in
         the second chip's NVRAM area).
      2. Appends the full 16-variable ThinkShield certificate set (per-variable
         GUIDs, PEM padded with FF to 2013 bytes) into the free space after
         the chain.
      3. Appends the five emptied key records (db/dbx/KEK/PK/SecureBootEnable,
         state 0x3C, 1-byte 0x00) after the certificates. With the key
         databases emptied this way the SVP manager switches to
         certificate-based authentication; the live key variables are NOT
         touched.

    The output file is a new file (input untouched). The operator then:
      flashes the patched image → plugs the U1 key in BEFORE power-on →
      powers on → presses F1 → the "Certificate-based Authentication" QR
      screen appears → "Save to File" writes LogonRequest.txt to the U1
      stick → decode with the saved private key → type the 16-digit code
      WITH THE STICK PLUGGED IN → the U1 Maintenance Utilities menu opens →
      Initialize EEPROM (wipes SVP + machine identity) → restore
      serial/MTM/UUID + brand name → Security → Certificate-based BIOS
      Authentication → Reset Request → decode → type code → set own
      supervisor password → restart → remove it.
    """
    report = UnlockPatchReport(status="error")
    if not os.path.isfile(input_path):
        report.messages.append(f"File not found: {input_path}")
        return report
    try:
        ensure_distinct(input_path, output_path)
    except SameFileError as exc:
        report.messages.append(str(exc))
        return report

    if output_path is None:
        base = os.path.splitext(input_path)[0]
        output_path = base + "_unlockpatched.bin"

    with open(input_path, "rb") as f:
        data = bytearray(f.read())
    original_len = len(data)

    # Find the ME region from the flash descriptor
    from bios_recovery.core.bios_analyzer import BiosAnalyzer
    try:
        result = BiosAnalyzer().analyze(input_path)
    except Exception as exc:
        report.messages.append(f"Cannot analyze image: {exc}")
        return report
    me_region = next(
        (r for r in result.regions if r.region_type.name == "INTEL_ME"), None
    )
    if me_region is None:
        report.messages.append("No Intel ME region found in this image")
        return report

    # Locate the NVRAM stores (search whole image; the store may be in the
    # ME region or in the second chip of a dual-32MB design)
    stores = _find_nvram_stores(data, 0, len(data))
    if not stores:
        report.messages.append("No authenticated-variable store found in the ME region")
        return report
    report.messages.append(f"Found {len(stores)} NVRAM store(s) in the ME region")

    # For each store: walk the chain, mark security variables deleted
    changed = False
    # Find the store that contains the KEK variable (the main security store).
    # On dual-32MB designs this store lives in the second chip's NVRAM area,
    # not in the ME region. Only patch THAT store.
    target_store = None
    target_recs = None
    for store_start in stores:
        recs = _walk_chain(data, store_start, 0, len(data))
        kek = [r for r in recs if r.name == "KEK" and r.state == 0x3F]
        if kek:
            target_store = store_start
            target_recs = recs
            break
    if target_store is None:
        report.messages.append("No NVRAM store with KEK variable found")
        report.status = "already_patched"
        return report
    report.messages.append(f"Target store at {target_store:#x} ({len(target_recs)} records)")

    # Step 1: append the certificate set into the FF space after the chain
    certs, ca_private_pem = _generate_certificates()
    last = target_recs[-1]
    write_pos = last.offset + last.total
    # the store chain may have trailing deleted/invalid records; find the first FF
    while write_pos < len(data) and data[write_pos] != 0xFF:
        write_pos += 1

    for var_name, var_guid_hex in CERT_VARIABLES:
        already = any(r.name == var_name for r in target_recs)
        if already:
            report.messages.append(f"Variable {var_name} already present, skipping")
            continue
        cert_data = certs.get(var_name, b"")
        if not cert_data:
            continue
        rec_bytes = _make_record(var_name, var_guid_hex, cert_data, attrs=0x7)
        # check the target area is FF (free space)
        area = data[write_pos : write_pos + len(rec_bytes)]
        if any(b != 0xFF for b in area):
            report.messages.append(
                f"Space for {var_name} is not free (not all 0xFF); skipping"
            )
            continue
        data[write_pos : write_pos + len(rec_bytes)] = rec_bytes
        report.added.append(var_name)
        report.messages.append(
            f"Added variable: {var_name} ({CERT_DATA_SIZE} B, PEM + FF pad)"
        )
        changed = True
        write_pos += len(rec_bytes)

    # Step 2: append the five emptied key records (state 0x3C, 1-byte 0x00).
    # With the key databases emptied the SVP manager switches to
    # certificate-based authentication. Live key variables are not touched.
    for var_name, var_guid, var_attrs in EMPTY_KEY_VARIABLES:
        already = any(
            r.name == var_name and r.state == 0x3C and r.data_size == 1
            for r in target_recs
        )
        if already:
            report.messages.append(f"Empty key record {var_name} already present, skipping")
            continue
        rec_bytes = _make_record(
            var_name, var_guid, b"\x00", attrs=var_attrs, state=0x3C
        )
        area = data[write_pos : write_pos + len(rec_bytes)]
        if any(b != 0xFF for b in area):
            report.messages.append(
                f"Space for {var_name} is not free (not all 0xFF); skipping"
            )
            continue
        data[write_pos : write_pos + len(rec_bytes)] = rec_bytes
        report.added.append(var_name)
        report.messages.append(f"Added emptied key record: {var_name} (state 0x3C)")
        changed = True
        write_pos += len(rec_bytes)

    if not changed:
        report.status = "already_patched"
        report.messages.append("No changes needed (already patched or nothing to do)")
        return report

    if len(data) != original_len:
        report.messages.append("Image size changed; refusing to write")
        return report

    try:
        write_file_atomic(output_path, data)
    except Exception as exc:
        report.messages.append(f"Failed to write output: {exc}")
        return report

    # count diffs
    with open(input_path, "rb") as f:
        original = f.read()
    diffs = sum(1 for i in range(min(len(original), len(data))) if original[i] != data[i])
    report.byte_diffs = diffs
    report.status = "success"
    report.output_path = output_path
    # Save the decode key: the machine encrypts the unlock request with the
    # injected certificate's public key — the private half is the ONLY way to
    # read the code back out of the LogonRequest. Losing it means a re-patch.
    key_path = os.path.splitext(output_path)[0] + "_cert_private_key.pem"
    try:
        write_file_atomic(key_path, ca_private_pem)
        report.messages.append(
            f"Decode key saved to {key_path} — keep it with the patched image. "
            "The app's 'Decode Unlock Code' tool needs it after the machine "
            "writes the LogonRequest."
        )
    except Exception as exc:
        report.messages.append(
            f"WARNING: could not save the decode key ({exc}). Without it the "
            "LogonRequest cannot be decoded locally; re-run the patch."
        )
    report.messages.append(
        f"Patched image written to {output_path} ({diffs} bytes changed). "
        "Next: plug the U1 key in BEFORE power-on, power on, press F1 → the "
        "'Certificate-based Authentication' QR screen appears. Use 'Save to "
        "File' to write LogonRequest.txt to the U1 stick, then use the app's "
        "'Decode Unlock Code' tool with the saved private key. Type the "
        "16-digit code WITH THE STICK PLUGGED IN (otherwise the machine "
        "fails with 'SVP error' and self-heals). The U1 Maintenance "
        "Utilities menu opens: Initialize EEPROM (wipes SVP + machine "
        "identity), restore serial/MTM/UUID + brand name, then Security → "
        "Certificate-based BIOS Authentication → decode the Reset Request "
        "the same way → set own supervisor password → restart → remove it."
    )
    return report
