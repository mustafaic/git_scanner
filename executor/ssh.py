"""S2/S7: executor'in SSH katmani (asyncio). SSH ozel anahtarlari YALNIZ bu surecte okunur;
worker/orchestrator/app'te ASLA bulunmaz. Tek is: hedefte FORCED COMMAND ile baglanmis sabit toplayiciyi
calistirip ciktisini SINIRLI boyutta almak.

Komut satiri SABITTIR: uzak komut ARGUMANI YOKTUR. Host anahtari PINLI (StrictHostKeyChecking=yes +
gecici known_hosts), parola/klavye-etkilesimli giris KAPALI, agent/port/X11 yonlendirme KAPALI,
~/.ssh/config OKUNMAZ (-F /dev/null). Cikti AKARKEN sayilir: sinir asilinca oturum kesilir (bellege
sinirsiz veri alinmaz). Zaman asimi ve kill-switch yerel ssh surecine SIGTERM gonderir; hostta toplayicinin
kendi komut zaman asimlari gecerlidir.

`proxy` (compose'ta `ssh-gate:3128`) verilirse baglanti HTTP CONNECT ile yalniz izinli hedeflere gider;
host anahtari dogrulamasi uctan uca aynen gecerlidir."""

from __future__ import annotations

import asyncio
import ipaddress
import os
import re
import signal
import stat
import tempfile
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Callable, List, Optional

from core.host_schedule import PERMANENT_ERRORS
from core.host_validation import CREDENTIAL_REF_RE, HOST_KEY_RE, USER_RE, parse_host_key

MAX_STDOUT_BYTES = 9 * 1024 * 1024  # toplayici 8 MiB'ta keser; fazlasi = protokol ihlali
MAX_STDERR_BYTES = 4096
TERMINATE_GRACE_SECONDS = 5
_PROXY_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9.\-]{0,252}:\d{1,5}$")

# Cikis siniflari (raw_collections.outcome / hosts.last_collect_error)
ERR_HOST_KEY = "host_key_mismatch"
ERR_AUTH = "auth_failed"
ERR_TIMEOUT = "timeout"
ERR_CONNECT = "connect_failed"
ERR_NO_KEY = "credential_missing"
ERR_ENV_MISMATCH = "credential_environment_mismatch"
ERR_BAD_RECORD = "invalid_host_record"
ERR_OVERSIZE = "output_too_large"
ERR_EMPTY = "empty_output"
ERR_REMOTE = "remote_command_failed"
ERR_KILLED = "killed_by_kill_switch"
ERR_TARGET = "target_not_allowed"

__all__ = ["PERMANENT_ERRORS", "SshTarget", "CollectResult", "build_ssh_args", "classify_stderr", "collect", "known_hosts_line"]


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
    executed: bool = False  # toplayici hedefte calismis OLABILIR mi (gunluk limit bunu sayar)


class _Oversize(Exception):
    pass


def known_hosts_line(ip: str, port: int, host_key: str) -> str:
    entry = f"[{ip}]:{port}" if port != 22 else ip
    return f"{entry} {host_key}\n"


def build_ssh_args(
    target: SshTarget, key_path: str, known_hosts_path: str, timeout_seconds: int, ssh_binary: str = "ssh", proxy: str = "",
) -> List[str]:
    key_type = target.host_key.split(" ", 1)[0]
    args = [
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
    ]
    if proxy:
        if not _PROXY_RE.match(proxy):
            raise ValueError("invalid_ssh_proxy")
        # %h/%p: dogrulanmis IP ve port (ssh ProxyCommand'i kabukta calistirir).
        args += ["-o", f"ProxyCommand=nc -X connect -x {proxy} %h %p"]
    return args + ["-p", str(target.port), "-i", key_path, f"{target.user}@{target.ip}"]


def classify_stderr(stderr: str) -> str:
    s = stderr.lower()
    if "proxy error" in s and "403" in s:
        return ERR_TARGET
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
        ipaddress.ip_address(t.ip)
    except ValueError:
        return ERR_BAD_RECORD
    if not t.credential_ref.startswith(t.environment + "-"):
        return ERR_ENV_MISMATCH  # prod host'a non-prod anahtari (veya tersi) ASLA
    return None


def _signal_group(proc: asyncio.subprocess.Process, sig: int) -> None:
    try:
        os.killpg(proc.pid, sig)  # ssh + ProxyCommand ayni surec grubunda
    except (ProcessLookupError, PermissionError):
        pass


async def _discard(stream: asyncio.StreamReader) -> None:
    while await stream.read(65536):
        pass


async def _terminate(proc: asyncio.subprocess.Process) -> None:
    """SIGTERM; borular bosaltilir (aksi halde wait() takilabilir); sure dolarsa yerel surec zorla kapatilir."""
    _signal_group(proc, signal.SIGTERM)

    async def finish() -> None:
        await asyncio.gather(_discard(proc.stdout), _discard(proc.stderr), proc.wait())

    try:
        await asyncio.wait_for(finish(), TERMINATE_GRACE_SECONDS)
    except asyncio.TimeoutError:
        _signal_group(proc, signal.SIGKILL)
        try:
            await asyncio.wait_for(finish(), TERMINATE_GRACE_SECONDS)
        except asyncio.TimeoutError:
            pass


async def _run_ssh(
    args: List[str], env: dict, timeout_seconds: float, max_bytes: int, stop: Optional[asyncio.Event],
    stdin_data: bytes = b"", sink: Optional[Callable[[bytes], Any]] = None,
) -> CollectResult:
    out, err = bytearray(), bytearray()
    received = 0
    proc = await asyncio.create_subprocess_exec(
        *args, stdin=asyncio.subprocess.PIPE if stdin_data else asyncio.subprocess.DEVNULL,
        stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.PIPE, env=env, start_new_session=True,
    )
    if stdin_data:  # kucuk, sabit boyutlu girdi (boru tamponuna sigar)
        proc.stdin.write(stdin_data)
        proc.stdin.close()

    async def read_stdout() -> None:
        nonlocal received
        while True:
            chunk = await proc.stdout.read(65536)
            if not chunk:
                return
            received += len(chunk)
            if received > max_bytes:
                raise _Oversize()
            if sink is None:
                out.extend(chunk)
            else:
                sink(chunk)

    async def read_stderr() -> None:
        while True:
            chunk = await proc.stderr.read(4096)
            if not chunk:
                return
            err.extend(chunk)
            del err[:-MAX_STDERR_BYTES]

    async def drive() -> None:
        readers = [asyncio.ensure_future(read_stdout()), asyncio.ensure_future(read_stderr())]
        try:
            await asyncio.gather(*readers)
            await proc.wait()
        finally:
            for r in readers:
                r.cancel()
            await asyncio.gather(*readers, return_exceptions=True)

    main = asyncio.ensure_future(drive())
    waiters = {main}
    stopper = asyncio.ensure_future(stop.wait()) if stop is not None else None
    if stopper is not None:
        waiters.add(stopper)
    try:
        done, _ = await asyncio.wait(waiters, timeout=timeout_seconds, return_when=asyncio.FIRST_COMPLETED)
        if main not in done:
            main.cancel()
            await asyncio.gather(main, return_exceptions=True)
            error = ERR_KILLED if stopper is not None and stopper in done else ERR_TIMEOUT
            return CollectResult(False, error=error, executed=True)
        if isinstance(main.exception(), _Oversize):
            return CollectResult(False, error=ERR_OVERSIZE, executed=True)
        main.result()  # beklenmeyen okuma hatasi yukari firlar
    finally:
        if stopper is not None:
            stopper.cancel()
        await _terminate(proc)  # her durumda: yetim ssh/nc kalmaz

    stderr = err.decode("utf-8", errors="replace")
    if proc.returncode == 255:  # ssh'in kendi hatasi (baglanti/kimlik)
        return CollectResult(False, error=classify_stderr(stderr), detail=stderr[-200:], executed=bool(received))
    if proc.returncode != 0:
        return CollectResult(False, error=ERR_REMOTE, detail=f"exit={proc.returncode} {stderr[-150:]}", executed=True)
    if not (received if sink is not None else bytes(out).strip()):
        return CollectResult(False, error=ERR_EMPTY, executed=True)
    return CollectResult(True, stdout=bytes(out), executed=True)


async def collect(
    target: SshTarget, key_dir: str, timeout_seconds: float = 90, ssh_binary: str = "ssh",
    max_bytes: int = MAX_STDOUT_BYTES, proxy: str = "", stop: Optional[asyncio.Event] = None,
    stdin_data: bytes = b"", sink: Optional[Callable[[bytes], Any]] = None,
) -> CollectResult:
    """`stdin_data`/`sink` yalniz imaj arsivi alma (executor/image_save.py) icin: cikti bellege degil
    `sink`e akitilir. Toplama oturumunda ikisi de verilmez."""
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
        fd = os.open(key_path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, stat.S_IRUSR | stat.S_IWUSR)  # ssh 0600 ister
        try:
            os.write(fd, key_bytes)
        finally:
            os.close(fd)
        kh_path.write_text(known_hosts_line(target.ip, target.port, target.host_key), encoding="ascii")
        try:
            args = build_ssh_args(target, str(key_path), str(kh_path), int(timeout_seconds), ssh_binary, proxy)
            env = {"PATH": os.environ.get("PATH", "/usr/bin:/bin"), "HOME": str(tmp_path), "LC_ALL": "C", "SHELL": "/bin/sh"}
            return await _run_ssh(args, env, timeout_seconds, max_bytes, stop, stdin_data, sink)
        except ValueError as exc:
            return CollectResult(False, error=ERR_CONNECT, detail=str(exc)[:200])
        except OSError as exc:
            return CollectResult(False, error=ERR_CONNECT, detail=str(exc)[:200])
        finally:
            try:
                key_path.write_bytes(b"\x00" * len(key_bytes))  # anahtari diske birakma (tmpfs olsa da)
            except OSError:
                pass
