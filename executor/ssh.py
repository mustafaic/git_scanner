"""S2/S7: executor'in SSH katmani. SSH ozel anahtarlari YALNIZ bu surecte (executor servisi) okunur;
worker/orchestrator/app'te ASLA bulunmaz. Tek is: hedefte FORCED COMMAND ile baglanmis sabit
toplayiciyi calistirip ciktisini sinirli boyutta almak.

Komut satiri SABITTIR: uzak komut ARGUMANI YOKTUR (forced command zaten sabit toplayiciyi calistirir;
toplayici da argumani yok sayar). Host anahtari PINLI (StrictHostKeyChecking=yes + gecici known_hosts),
parola/klavye-etkilesimli giris KAPALI, agent/port/X11 yonlendirme KAPALI, ~/.ssh/config OKUNMAZ (-F /dev/null).
"""

from __future__ import annotations

import os
import stat
import subprocess
import tempfile
from dataclasses import dataclass
from pathlib import Path
from typing import List, Optional

from core.host_validation import CREDENTIAL_REF_RE, HOST_KEY_RE, USER_RE, parse_host_key

MAX_STDOUT_BYTES = 9 * 1024 * 1024  # toplayici 8 MiB'ta keser; fazlasi = protokol ihlali

# Cikis siniflari (hosts.last_collect_error / host_scans.error)
ERR_HOST_KEY = "host_key_mismatch"
ERR_AUTH = "auth_failed"
ERR_TIMEOUT = "timeout"
ERR_CONNECT = "connect_failed"
ERR_NO_KEY = "credential_missing"
ERR_ENV_MISMATCH = "credential_environment_mismatch"
ERR_BAD_RECORD = "invalid_host_record"
ERR_OVERSIZE = "output_too_large"
ERR_EMPTY = "empty_output"
PERMANENT_ERRORS = {ERR_HOST_KEY, ERR_AUTH, ERR_NO_KEY, ERR_ENV_MISMATCH, ERR_BAD_RECORD, ERR_OVERSIZE}


@dataclass
class SshTarget:
    host_id: int
    ip: str
    port: int
    user: str
    credential_ref: str
    host_key: str
    environment: str


@dataclass
class CollectResult:
    ok: bool
    stdout: bytes = b""
    error: Optional[str] = None
    detail: str = ""


def known_hosts_line(ip: str, port: int, host_key: str) -> str:
    entry = f"[{ip}]:{port}" if port != 22 else ip
    return f"{entry} {host_key}\n"


def build_ssh_args(target: SshTarget, key_path: str, known_hosts_path: str, timeout_seconds: int, ssh_binary: str = "ssh") -> List[str]:
    key_type = target.host_key.split(" ", 1)[0]
    return [
        ssh_binary, "-F", "/dev/null", "-T",
        "-o", "BatchMode=yes",
        "-o", "StrictHostKeyChecking=yes",
        "-o", f"UserKnownHostsFile={known_hosts_path}",
        "-o", "GlobalKnownHostsFile=/dev/null",
        "-o", f"HostKeyAlgorithms={key_type}",
        "-o", "UpdateHostKeys=no",
        "-o", "IdentitiesOnly=yes",
        "-o", "PubkeyAuthentication=yes",
        "-o", "PasswordAuthentication=no",
        "-o", "KbdInteractiveAuthentication=no",
        "-o", "GSSAPIAuthentication=no",
        "-o", "ForwardAgent=no",
        "-o", "ForwardX11=no",
        "-o", "ClearAllForwardings=yes",
        "-o", "RequestTTY=no",
        "-o", "PermitLocalCommand=no",
        "-o", f"ConnectTimeout={min(15, timeout_seconds)}",
        "-o", "ServerAliveInterval=5",
        "-o", "ServerAliveCountMax=3",
        "-o", "LogLevel=ERROR",
        "-p", str(target.port),
        "-i", key_path,
        f"{target.user}@{target.ip}",
    ]


def classify_stderr(stderr: str) -> str:
    s = stderr.lower()
    if "host key verification failed" in s or "remote host identification has changed" in s or "no matching host key type" in s:
        return ERR_HOST_KEY
    if "permission denied" in s or "authentication failed" in s:
        return ERR_AUTH
    if "timed out" in s or "timeout" in s:
        return ERR_TIMEOUT
    return ERR_CONNECT


def _validate_target(t: SshTarget) -> Optional[str]:
    if not (USER_RE.match(t.user) and t.user != "root" and CREDENTIAL_REF_RE.match(t.credential_ref)
            and HOST_KEY_RE.match(t.host_key) and 1 <= t.port <= 65535):
        return ERR_BAD_RECORD
    try:
        parse_host_key(t.host_key)
        import ipaddress

        ipaddress.ip_address(t.ip)
    except ValueError:
        return ERR_BAD_RECORD
    if not t.credential_ref.startswith(t.environment + "-"):
        return ERR_ENV_MISMATCH  # prod host'a non-prod anahtari (veya tersi) ASLA
    return None


def collect(target: SshTarget, key_dir: str, timeout_seconds: int = 90, ssh_binary: str = "ssh") -> CollectResult:
    problem = _validate_target(target)
    if problem:
        return CollectResult(False, error=problem)
    src = Path(key_dir) / target.credential_ref
    try:
        key_bytes = src.read_bytes()
    except OSError:
        return CollectResult(False, error=ERR_NO_KEY)
    with tempfile.TemporaryDirectory(prefix="collect-") as tmp:
        tmp_path = Path(tmp)
        os.chmod(tmp_path, 0o700)
        key_path, kh_path = tmp_path / "id", tmp_path / "known_hosts"
        key_path.write_bytes(key_bytes)
        os.chmod(key_path, stat.S_IRUSR | stat.S_IWUSR)  # ssh 0600 ister
        kh_path.write_text(known_hosts_line(target.ip, target.port, target.host_key), encoding="ascii")
        args = build_ssh_args(target, str(key_path), str(kh_path), timeout_seconds, ssh_binary)
        try:
            proc = subprocess.run(
                args, stdin=subprocess.DEVNULL, capture_output=True, timeout=timeout_seconds,
                env={"PATH": os.environ.get("PATH", "/usr/bin:/bin"), "HOME": str(tmp_path), "LC_ALL": "C"},
            )
        except subprocess.TimeoutExpired:
            return CollectResult(False, error=ERR_TIMEOUT)
        except OSError as exc:
            return CollectResult(False, error=ERR_CONNECT, detail=str(exc)[:200])
        finally:
            try:
                key_path.write_bytes(b"\x00" * len(key_bytes))  # anahtari diske birakma (tmpfs olsa da)
            except OSError:
                pass
    stderr = proc.stderr.decode("utf-8", errors="replace")[-300:]
    if proc.returncode != 0:
        return CollectResult(False, error=classify_stderr(stderr), detail=stderr[-200:])
    if len(proc.stdout) > MAX_STDOUT_BYTES:
        return CollectResult(False, error=ERR_OVERSIZE)
    if not proc.stdout.strip():
        return CollectResult(False, error=ERR_EMPTY)
    return CollectResult(True, stdout=proc.stdout)
