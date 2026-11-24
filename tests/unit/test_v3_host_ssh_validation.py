"""V3-3 S1/S2/S7: sunucu girdi dogrulamasi + executor SSH katmani (sahte ssh ikilisiyle). Gercek sshd'ye karsi
E2E: docs/VERIFIED_FACTS.md V3-3 satirlari."""

import base64
import hashlib
import json
import os
import stat
import struct
import textwrap
from pathlib import Path

import pytest

from core.host_validation import host_key_fingerprint, parse_host_key, validate_host_input
from executor import ssh as ex


def _key(key_type="ssh-ed25519", payload=b"x" * 32):
    name = key_type.encode()
    blob = struct.pack(">I", len(name)) + name + struct.pack(">I", len(payload)) + payload
    return f"{key_type} {base64.b64encode(blob).decode()}"


GOOD_KEY = _key()


def _inp(**kw):
    base = dict(hostname="web-01.corp", ip="10.1.2.3", ssh_port="22", ssh_user="scanner", credential_ref="prod-web", host_key=GOOD_KEY,
                environment="prod", owner="team-a", scan_frequency_hours="", expected_fingerprint="")
    base.update(kw)
    return validate_host_input(**base)


# --- dogrulama -------------------------------------------------------------------------------

def test_valid_host_input_normalizes_and_computes_fingerprint():
    inp, errs = _inp(ip="  10.1.2.3 ", host_key=GOOD_KEY + " root@box")
    assert errs == [] and inp.ip == "10.1.2.3" and inp.host_key == GOOD_KEY and inp.scan_frequency_hours == 24
    blob = base64.b64decode(GOOD_KEY.split()[1])
    assert inp.host_key_fingerprint == "SHA256:" + base64.b64encode(hashlib.sha256(blob).digest()).decode().rstrip("=")
    assert host_key_fingerprint("ssh-ed25519", GOOD_KEY.split()[1]) == inp.host_key_fingerprint


def test_expected_fingerprint_must_match_onboarding_mitm_guard():
    fp = parse_host_key(GOOD_KEY)[2]
    assert _inp(expected_fingerprint=fp)[1] == []
    assert "host_key_fingerprint_mismatch" in _inp(expected_fingerprint="SHA256:AAAA")[1]


@pytest.mark.parametrize(
    "kw,code",
    [
        (dict(hostname="bad host"), "hostname"), (dict(hostname="-x"), "hostname"), (dict(hostname="a;b"), "hostname"), (dict(hostname=""), "hostname"),
        (dict(ip="999.1.1.1"), "ip"), (dict(ip="host.corp"), "ip"), (dict(ip="10.0.0.1; id"), "ip"),
        (dict(ssh_port="0"), "ssh_port"), (dict(ssh_port="70000"), "ssh_port"), (dict(ssh_port="abc"), "ssh_port"),
        (dict(ssh_user="root"), "ssh_user"), (dict(ssh_user="Bad User"), "ssh_user"), (dict(ssh_user="-oProxyCommand=x"), "ssh_user"), (dict(ssh_user=""), "ssh_user"),
        (dict(environment="staging"), "environment"),
        (dict(credential_ref="nonprod-web"), "credential_ref"),  # prod host'a nonprod anahtari
        (dict(credential_ref="web"), "credential_ref"), (dict(credential_ref="prod-../etc/passwd"), "credential_ref"), (dict(credential_ref="prod-"), "credential_ref"),
        (dict(environment="nonprod", credential_ref="prod-web"), "credential_ref"),  # nonprod host'a prod anahtari
        (dict(host_key="ssh-ed25519 AAAA"), "host_key_short"), (dict(host_key="not a key"), "host_key_format"), (dict(host_key=""), "host_key_format"),
        (dict(host_key="ssh-dss AAAA"), "host_key_format"), (dict(host_key=GOOD_KEY + "\nssh-rsa AAA"), "host_key_format"),
        (dict(host_key=_key("ecdsa-sha2-nistp256").replace("ecdsa-sha2-nistp256", "ssh-ed25519", 1)), "host_key_type_mismatch"),
        (dict(scan_frequency_hours="0"), "scan_frequency"), (dict(scan_frequency_hours="9999"), "scan_frequency"), (dict(scan_frequency_hours="x"), "scan_frequency"),
    ],
)
def test_invalid_host_input_is_rejected(kw, code):
    inp, errs = _inp(**kw)
    assert inp is None and code in errs


def test_nonprod_host_with_nonprod_key_is_valid():
    assert _inp(environment="nonprod", credential_ref="nonprod-web")[1] == []


# --- SSH komut satiri ----------------------------------------------------------------------------

def _target(**kw):
    base = dict(host_id=1, ip="10.1.2.3", port=22, user="scanner", credential_ref="prod-web", host_key=GOOD_KEY, environment="prod")
    base.update(kw)
    return ex.SshTarget(**base)


def test_ssh_args_are_fixed_strict_and_have_no_remote_command():
    args = ex.build_ssh_args(_target(port=2222), "/tmp/k", "/tmp/kh", 90)
    assert args[:3] == ["ssh", "-F", "/dev/null"] and args[-1] == "scanner@10.1.2.3"  # uzak komut ARGUMANI yok
    opts = {args[i + 1].split("=")[0]: args[i + 1].split("=", 1)[1] for i, a in enumerate(args) if a == "-o"}
    assert opts["StrictHostKeyChecking"] == "yes" and opts["BatchMode"] == "yes" and opts["PasswordAuthentication"] == "no"
    assert opts["KbdInteractiveAuthentication"] == "no" and opts["ForwardAgent"] == "no" and opts["ClearAllForwardings"] == "yes"
    assert opts["IdentitiesOnly"] == "yes" and opts["GlobalKnownHostsFile"] == "/dev/null" and opts["UserKnownHostsFile"] == "/tmp/kh"
    assert opts["HostKeyAlgorithms"] == "ssh-ed25519" and opts["RequestTTY"] == "no" and opts["PermitLocalCommand"] == "no"
    assert args[args.index("-p") + 1] == "2222" and args[args.index("-i") + 1] == "/tmp/k" and "-T" in args


def test_known_hosts_line_formats_port():
    assert ex.known_hosts_line("10.1.2.3", 22, GOOD_KEY) == f"10.1.2.3 {GOOD_KEY}\n"
    assert ex.known_hosts_line("10.1.2.3", 2222, GOOD_KEY) == f"[10.1.2.3]:2222 {GOOD_KEY}\n"


@pytest.mark.parametrize(
    "stderr,code",
    [
        ("Host key verification failed.", ex.ERR_HOST_KEY),
        ("WARNING: REMOTE HOST IDENTIFICATION HAS CHANGED!", ex.ERR_HOST_KEY),
        ("Unable to negotiate: no matching host key type found", ex.ERR_HOST_KEY),
        ("scanner@10.0.0.1: Permission denied (publickey).", ex.ERR_AUTH),
        ("ssh: connect to host 10.0.0.1 port 22: Connection timed out", ex.ERR_TIMEOUT),
        ("ssh: connect to host 10.0.0.1 port 22: Connection refused", ex.ERR_CONNECT),
    ],
)
def test_stderr_classification(stderr, code):
    assert ex.classify_stderr(stderr) == code


@pytest.mark.parametrize(
    "kw,code",
    [
        (dict(user="root"), ex.ERR_BAD_RECORD), (dict(user="-oProxyCommand=id"), ex.ERR_BAD_RECORD), (dict(credential_ref="../../etc/shadow"), ex.ERR_BAD_RECORD),
        (dict(ip="host; id"), ex.ERR_BAD_RECORD), (dict(host_key="garbage"), ex.ERR_BAD_RECORD), (dict(port=0), ex.ERR_BAD_RECORD),
        (dict(environment="nonprod"), ex.ERR_ENV_MISMATCH),  # prod anahtari nonprod host'ta
    ],
)
def test_executor_refuses_bad_or_mismatched_records_without_touching_keys(tmp_path, kw, code):
    r = ex.collect(_target(**kw), str(tmp_path), 5, ssh_binary="/nonexistent/ssh")
    assert not r.ok and r.error == code


def test_missing_key_file_is_reported(tmp_path):
    r = ex.collect(_target(), str(tmp_path), 5, ssh_binary="/nonexistent/ssh")
    assert r.error == ex.ERR_NO_KEY


def _fake_ssh(tmp_path, body):
    p = tmp_path / "fakessh"
    p.write_text("#!/usr/bin/env python3\n" + textwrap.dedent(body))
    p.chmod(p.stat().st_mode | stat.S_IEXEC)
    return str(p)


def _keydir(tmp_path, ref="prod-web"):
    d = tmp_path / "keys"
    d.mkdir(exist_ok=True)
    (d / ref).write_text("PRIVATE-KEY-MATERIAL")
    return str(d)


def test_collect_success_passes_pinned_known_hosts_and_0600_key_then_wipes(tmp_path):
    log = tmp_path / "log.json"
    ssh = _fake_ssh(tmp_path, f"""
        import json, os, stat, sys
        a = sys.argv[1:]
        kh = [x.split("=", 1)[1] for x in a if x.startswith("UserKnownHostsFile=")][0]
        key = a[a.index("-i") + 1]
        json.dump({{"mode": oct(stat.S_IMODE(os.stat(key).st_mode)), "kh": open(kh).read(), "key": open(key).read(), "keypath": key,
                    "stdin_is_tty": sys.stdin.isatty(), "env_keys": sorted(os.environ)}}, open({str(log)!r}, "w"))
        sys.stdout.write("SCANNER-COLLECT 1\\n[end]\\n")
    """)
    secret_env = os.environ.setdefault("DATABASE_URL", "postgresql://secret")
    r = ex.collect(_target(), _keydir(tmp_path), 10, ssh_binary=ssh)
    assert r.ok and r.stdout.startswith(b"SCANNER-COLLECT 1")
    seen = json.loads(log.read_text())
    assert seen["mode"] == "0o600" and seen["kh"] == f"10.1.2.3 {GOOD_KEY}\n" and seen["key"] == "PRIVATE-KEY-MATERIAL"
    assert not Path(seen["keypath"]).exists()  # gecici dizin temizlendi
    assert "DATABASE_URL" not in seen["env_keys"] and secret_env  # uygulama sirlari ssh'e SIZMAZ


@pytest.mark.parametrize(
    "body,code",
    [
        ("import sys; sys.stderr.write('Host key verification failed.'); sys.exit(255)", ex.ERR_HOST_KEY),
        ("import sys; sys.stderr.write('Permission denied (publickey).'); sys.exit(255)", ex.ERR_AUTH),
        ("import sys; sys.stderr.write('Connection refused'); sys.exit(255)", ex.ERR_CONNECT),
        ("import sys; sys.exit(0)", ex.ERR_EMPTY),
        ("import sys; sys.stdout.write('x' * (10 * 1024 * 1024))", ex.ERR_OVERSIZE),
    ],
)
def test_collect_failure_modes(tmp_path, body, code):
    r = ex.collect(_target(), _keydir(tmp_path), 20, ssh_binary=_fake_ssh(tmp_path, body))
    assert not r.ok and r.error == code


def test_collect_timeout(tmp_path):
    r = ex.collect(_target(), _keydir(tmp_path), 1, ssh_binary=_fake_ssh(tmp_path, "import time; time.sleep(30)"))
    assert r.error == ex.ERR_TIMEOUT


def test_permanent_errors_set():
    assert ex.ERR_HOST_KEY in ex.PERMANENT_ERRORS and ex.ERR_AUTH in ex.PERMANENT_ERRORS
    assert ex.ERR_TIMEOUT not in ex.PERMANENT_ERRORS and ex.ERR_CONNECT not in ex.PERMANENT_ERRORS
