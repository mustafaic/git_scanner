"""S1/S7: sunucu kaydi girdi dogrulamasi (panel formu + executor ayni kurallari kullanir). Saf fonksiyonlar.

Her alan, sonradan `ssh` argumanina/dosya adina/known_hosts satirina girer -> katı beyaz liste regex.
Host anahtari ZORUNLU ve PINLI (bilinmeyen host anahtarini sessizce kabul etme YOK); parola girisi YOK."""

from __future__ import annotations

import base64
import binascii
import hashlib
import ipaddress
import re
from dataclasses import dataclass
from typing import List, Optional, Tuple

from core.host_schedule import parse_window

HOSTNAME_RE = re.compile(r"^[A-Za-z0-9]([A-Za-z0-9.\-]{0,253}[A-Za-z0-9])?$")
USER_RE = re.compile(r"^[a-z_][a-z0-9_\-]{0,31}$")
CREDENTIAL_REF_RE = re.compile(r"^(prod|nonprod)-[a-z0-9][a-z0-9_\-]{0,55}$")
HOST_KEY_RE = re.compile(r"^(ssh-ed25519|ecdsa-sha2-nistp256|ecdsa-sha2-nistp384|ecdsa-sha2-nistp521|ssh-rsa) ([A-Za-z0-9+/]+={0,2})(?: [^\r\n]{0,100})?$")
ENVIRONMENTS = ("prod", "nonprod")
MIN_FREQUENCY_HOURS, MAX_FREQUENCY_HOURS = 1, 24 * 14
DEFAULT_FREQUENCY_HOURS = 24


@dataclass
class HostInput:
    hostname: str
    ip: str
    ssh_port: int
    ssh_user: str
    credential_ref: str
    host_key: str  # 'ssh-ed25519 AAAA...' (yorum atilmis, tek satir)
    host_key_fingerprint: str
    environment: str
    owner: Optional[str]
    scan_frequency_hours: int
    maintenance_window: Optional[str] = None


def host_key_fingerprint(key_type: str, b64: str) -> str:
    """OpenSSH `ssh-keygen -lf` ile ayni: SHA256 + base64 (padding'siz)."""
    blob = base64.b64decode(b64, validate=True)
    return "SHA256:" + base64.b64encode(hashlib.sha256(blob).digest()).decode("ascii").rstrip("=")


def parse_host_key(line: str) -> Tuple[str, str, str]:
    """(tur, base64, parmakizi). Gecersizse ValueError. Blob icindeki tur adi satirdaki turle UYUSMALI."""
    line = (line or "").strip()
    m = HOST_KEY_RE.match(line)
    if not m:
        raise ValueError("host_key_format")
    key_type, b64 = m.group(1), m.group(2)
    try:
        blob = base64.b64decode(b64, validate=True)
    except (binascii.Error, ValueError) as exc:
        raise ValueError("host_key_base64") from exc
    if len(blob) < 4:
        raise ValueError("host_key_short")
    name_len = int.from_bytes(blob[:4], "big")
    if blob[4:4 + name_len].decode("ascii", errors="replace") != key_type:
        raise ValueError("host_key_type_mismatch")
    return key_type, b64, host_key_fingerprint(key_type, b64)


def validate_host_input(
    hostname: str, ip: str, ssh_port: str, ssh_user: str, credential_ref: str, host_key: str, environment: str,
    owner: str = "", scan_frequency_hours: str = "", expected_fingerprint: str = "", maintenance_window: str = "",
) -> Tuple[Optional[HostInput], List[str]]:
    """Donen: (HostInput | None, hata_kodlari). `expected_fingerprint` verilirse (admin'in baska kanaldan
    aldigi) yapistirilan anahtarin parmakiziyle ESLESMELI -- MITM'e karsi onboarding dogrulamasi."""
    errors: List[str] = []
    hostname, ip, ssh_user, credential_ref = hostname.strip(), ip.strip(), ssh_user.strip(), credential_ref.strip()
    environment = environment.strip()
    if not HOSTNAME_RE.match(hostname):
        errors.append("hostname")
    try:
        ip_norm = str(ipaddress.ip_address(ip))
    except ValueError:
        ip_norm = ""
        errors.append("ip")
    try:
        port = int(ssh_port or 22)
        if not 1 <= port <= 65535:
            raise ValueError
    except ValueError:
        port = 22
        errors.append("ssh_port")
    if not USER_RE.match(ssh_user) or ssh_user == "root":
        errors.append("ssh_user")  # root ile SSH toplayici yasak (sudo'suz, minimum yetki)
    if environment not in ENVIRONMENTS:
        errors.append("environment")
    elif not CREDENTIAL_REF_RE.match(credential_ref) or not credential_ref.startswith(environment + "-"):
        errors.append("credential_ref")  # prod/non-prod ayri key: ad oneki ortamla UYUSMALI
    fingerprint, key_line = "", ""
    try:
        key_type, b64, fingerprint = parse_host_key(host_key)
        key_line = f"{key_type} {b64}"
        if expected_fingerprint.strip() and expected_fingerprint.strip() != fingerprint:
            errors.append("host_key_fingerprint_mismatch")
    except ValueError as exc:
        errors.append(str(exc))
    freq = DEFAULT_FREQUENCY_HOURS
    if scan_frequency_hours.strip():
        try:
            freq = int(scan_frequency_hours)
            if not MIN_FREQUENCY_HOURS <= freq <= MAX_FREQUENCY_HOURS:
                raise ValueError
        except ValueError:
            errors.append("scan_frequency")
    owner = (owner or "").strip()[:255] or None
    window = (maintenance_window or "").strip() or None
    if window and parse_window(window) is None:
        errors.append("maintenance_window")
    if errors:
        return None, errors
    return HostInput(hostname, ip_norm, port, ssh_user, credential_ref, key_line, fingerprint, environment, owner, freq, window), []
