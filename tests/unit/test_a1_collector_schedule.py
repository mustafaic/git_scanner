"""A1: toplayici sema 2 (paket sorgu durumu, runtime, calisan imajlar), gpg-pubkey, zamanlama kurallari,
EOL tablosu, kurulum dosyalari ve compose izolasyonu (statik)."""

import datetime as dt
import hashlib
import json
from pathlib import Path

import pytest
import yaml

from core.eol import EOL, SUPPORTED, UNKNOWN, eol_status
from core.host_collector import CollectorError, parse_collector_output
from core.host_schedule import due_reason, in_window, parse_window

ROOT = Path(__file__).resolve().parents[2]
UTC = dt.timezone.utc
A, B, C = ("a" * 64), ("b" * 64), ("c" * 64)

PKG = "[packages-dpkg]\nbash\t5.2-1\tamd64\tbash\t5.2-1\tii \tDebian <a@debian.org>\n"


def v2(containers="status=ok\n", pkg=PKG, status="packages=0\n", runtime="kind=docker\nversion=Docker version 26.1.4\n"):
    return ("SCANNER-COLLECT 2\n[os-release]\nID=debian\nVERSION_ID=\"12\"\n[kernel]\n6.1.0-18-amd64\n"
            f"{pkg}[status]\n{status}[runtime]\n{runtime}[containers]\n{containers}[end]\n").encode()


def containers(*lines, status="ok"):
    return "".join(line + "\n" for line in lines) + f"status={status}\n"


C_LINE = f"C|/web|registry.corp.example:5000/team/web:1|sha256:{A}|sha256:{B}"
I_LINE = f'I|sha256:{A}|["registry.corp.example:5000/team/web@sha256:{C}"]|2026-04-16T23:53:26Z|linux|amd64'


# --- sema 2 -----------------------------------------------------------------------------------------


def test_v2_parses_runtime_and_running_containers():
    s = parse_collector_output(v2(containers(C_LINE, I_LINE)))
    assert (s.collector_version, s.runtime, s.runtime_version, s.image_status) == (2, "docker", "Docker version 26.1.4", "ok")
    [c] = s.containers
    assert (c.name, c.image_ref, c.image_id, c.digest_hint) == ("web", "registry.corp.example:5000/team/web:1", f"sha256:{A}", f"sha256:{B}")
    assert c.repo_digests == [f"registry.corp.example:5000/team/web@sha256:{C}"] and (c.os, c.arch) == ("linux", "amd64")


def test_v2_podman_bare_hex_ids_and_empty_hint_and_null_repodigests():
    s = parse_collector_output(v2(containers(f"C|db|localhost/db:dev|{A}|", f"I|{A}|null|2026-04-16 23:53:26.803599608 +0000 UTC|linux|arm64"),
                                  runtime="kind=podman\nversion=podman version 6.2.1\n"))
    [c] = s.containers
    assert c.image_id == f"sha256:{A}" and c.digest_hint is None and c.repo_digests == []
    assert c.image_created == "2026-04-16 23:53:26.803599608 +0000 UTC"


@pytest.mark.parametrize("status", ["no_docker_access", "no_runtime", "partial", "error"])
def test_v2_non_ok_status_is_preserved_without_affecting_packages(status):
    s = parse_collector_output(v2(f"status={status}\n"))
    assert s.image_status == status and len(s.packages) == 1 and s.containers == []


@pytest.mark.parametrize(
    "bad",
    [
        f"C|web;rm|nginx|sha256:{A}|", f"C|web|<script>|sha256:{A}|", "C|web|nginx|notadigest|", f"C|web|nginx|sha256:{A}|junk",
        f"C|web|nginx|sha256:{A}", "X|whatever", f"I|sha256:{A}|not-json|x|linux|amd64", f'I|sha256:{A}|{{"a":1}}|x|linux|amd64',
        f'I|sha256:{A}|["evil <b>"]|x|linux|amd64', f"I|sha256:{A}|[]|x|Lin ux|amd64", f"C|{'n' * 300}|nginx|sha256:{A}|",
    ],
)
def test_v2_poisoned_container_line_degrades_inventory_to_partial(bad):
    s = parse_collector_output(v2(containers(bad, C_LINE, I_LINE)))
    assert s.image_status == "partial" and [c.name for c in s.containers] == ["web"] and len(s.packages) == 1


def test_v2_duplicate_name_missing_image_info_and_missing_status_line_are_partial():
    assert parse_collector_output(v2(containers(C_LINE, C_LINE, I_LINE))).image_status == "partial"
    s = parse_collector_output(v2(containers(C_LINE)))
    assert s.image_status == "partial" and s.containers[0].repo_digests is None
    assert parse_collector_output(v2(C_LINE + "\n" + I_LINE + "\n")).image_status == "partial"
    assert parse_collector_output(v2("")).image_status == "error"
    assert parse_collector_output(v2("status=weird\n")).image_status == "error"


def test_v2_deeply_nested_repodigests_json_does_not_crash():
    line = f"I|sha256:{A}|{'[' * 7000}{']' * 7000}|x|linux|amd64"
    assert parse_collector_output(v2(containers(C_LINE, line))).image_status == "partial"


@pytest.mark.parametrize(
    "raw,reason",
    [
        (v2(status="packages=124\n"), "package_query_failed:124"),  # timeout: liste yarim
        (v2(status=""), "package_query_failed:unknown"),
        (v2(status="packages=<x>\n"), "package_query_failed:unknown"),
        (v2(runtime="kind=containerd\nversion=\n"), "bad_runtime"),
        (v2().replace(b"[containers]\nstatus=ok\n", b""), "missing_section:containers"),
        (v2().replace(b"[status]\npackages=0\n", b""), "missing_section:status"),
        (v2("x" * 20000 + "\nstatus=ok\n"), "line_too_long"),
        (v2("C|a\n" * 1200 + "status=ok\n"), "too_many_containers"),
        (v2().replace(b"SCANNER-COLLECT 2", b"SCANNER-COLLECT 1"), "bad_section"),  # sema 1'de yeni bolum yok
    ],
)
def test_v2_rejects(raw, reason):
    with pytest.raises(CollectorError) as e:
        parse_collector_output(raw)
    assert reason in str(e.value)


def test_rpm_gpg_pubkey_rows_do_not_count_as_invalid():
    keys = "".join("gpg-pubkey\t0\tfd431d51\t4ae0493b\t(none)\t(none)\t(none)\n" for _ in range(40))
    pkg = "[packages-rpm]\nbash\t0\t4.4.19\t14.el8\tx86_64\tbash-4.4.19-14.el8.src.rpm\tRed Hat, Inc.\n" + keys
    s = parse_collector_output(v2(pkg=pkg))
    assert [p.name for p in s.packages] == ["bash"] and s.invalid_lines == 0


# --- zamanlama --------------------------------------------------------------------------------------

NOW = dt.datetime(2026, 12, 1, 23, 30, tzinfo=UTC)


@pytest.mark.parametrize(
    "window,expected",
    [(None, True), ("", True), ("22:00-04:00", True), ("00:00-04:00", False), ("23:00-23:45", True), ("23:30-23:31", True),
     ("20:00-23:30", False), ("bozuk", False), ("10:00-10:00", False), ("24:00-01:00", False)],
)
def test_maintenance_window(window, expected):
    assert in_window(window, NOW) is expected


def test_window_is_evaluated_in_utc():
    local = NOW.astimezone(dt.timezone(dt.timedelta(hours=3)))  # 02:30+03:00 == 23:30Z
    assert in_window("23:00-23:59", local) is True
    assert parse_window("07:05-08:10") == (425, 490)


def _due(**kw):
    base = dict(now=NOW, last_collect_at=None, last_status=None, last_error=None, last_executed_at=None, requested_at=None,
                frequency_hours=24, min_interval_hours=24)
    base.update(kw)
    return due_reason(**base)


def _ago(**kw):
    return NOW - dt.timedelta(**kw)


def test_due_rules():
    assert _due() == "scheduled"
    assert _due(last_collect_at=_ago(hours=23), last_status="ok", last_executed_at=_ago(hours=23)) is None
    assert _due(last_collect_at=_ago(hours=25), last_status="ok", last_executed_at=_ago(hours=25)) == "scheduled"
    # sik tarama istense de gunluk limit
    assert _due(last_collect_at=_ago(hours=2), last_status="ok", last_executed_at=_ago(hours=2), frequency_hours=1) is None
    assert _due(last_collect_at=_ago(hours=30), last_status="ok", last_executed_at=_ago(hours=30), frequency_hours=48) is None
    # baglanilamadi (toplayici calismadi): saatte bir
    assert _due(last_collect_at=_ago(minutes=30), last_status="failed", last_error="connect_failed") is None
    assert _due(last_collect_at=_ago(minutes=61), last_status="failed", last_error="connect_failed") == "scheduled"
    # toplayici calisip zaman asimina ugradi: gunluk limit
    assert _due(last_collect_at=_ago(hours=2), last_status="failed", last_error="timeout", last_executed_at=_ago(hours=2)) is None
    for permanent in ("host_key_mismatch", "auth_failed", "target_not_allowed"):
        assert _due(last_collect_at=_ago(hours=5), last_status="failed", last_error=permanent) is None
        assert _due(last_collect_at=_ago(hours=25), last_status="failed", last_error=permanent) == "scheduled"


def test_manual_request_skips_backoff_but_never_the_daily_limit():
    failed = dict(last_collect_at=_ago(hours=1), last_status="failed", last_error="auth_failed")
    assert _due(**failed, requested_at=_ago(minutes=1)) == "manual"
    assert _due(**failed, requested_at=_ago(hours=2)) is None  # istek son denemeden eski: tuketilmis
    assert _due(last_collect_at=_ago(hours=1), last_status="ok", last_executed_at=_ago(hours=1), requested_at=_ago(minutes=1)) is None
    assert _due(last_collect_at=_ago(hours=2), last_status="ok", last_executed_at=_ago(hours=2), requested_at=_ago(minutes=1),
                min_interval_hours=1) == "manual"


# --- EOL ---------------------------------------------------------------------------------------------


@pytest.mark.parametrize(
    "os_id,version,today,expected",
    [
        ("debian", "11", dt.date(2026, 8, 31), SUPPORTED), ("debian", "11", dt.date(2026, 9, 1), EOL),
        ("debian", "12.9", dt.date(2026, 12, 1), SUPPORTED), ("ubuntu", "20.04", dt.date(2026, 12, 1), EOL),
        ("ubuntu", "24.04", dt.date(2026, 12, 1), SUPPORTED), ("rhel", "7.9", dt.date(2026, 12, 1), EOL),
        ("rhel", "8.4", dt.date(2026, 12, 1), SUPPORTED), ("centos", "7", dt.date(2026, 12, 1), UNKNOWN),
        ("debian", "99", dt.date(2026, 12, 1), UNKNOWN), (None, None, dt.date(2026, 12, 1), UNKNOWN),
    ],
)
def test_eol_status(os_id, version, today, expected):
    assert eol_status(os_id, version, today)[0] == expected


# --- kurulum dosyalari ve compose izolasyonu ---------------------------------------------------------


def test_collector_checksums_match_and_scripts_are_lf_only():
    base = ROOT / "deploy" / "host-collector"
    sums = dict(reversed(line.split(None, 1)) for line in (base / "SHA256SUMS").read_text().splitlines())
    assert set(sums) == {"secscan-collect", "secscan-docker-list", "secscan-docker-save"}
    for name, digest in sums.items():
        assert hashlib.sha256((base / name).read_bytes()).hexdigest() == digest, name
    for name in ("secscan-collect", "secscan-docker-list", "secscan-docker-save", "install.sh"):
        assert b"\r" not in (base / name).read_bytes(), name


def test_installer_validates_sudoers_before_changing_the_host_and_supports_sudo_rs():
    code = (ROOT / "deploy" / "host-collector" / "install.sh").read_text(encoding="utf-8")
    # dogrulama herhangi bir host degisikliginden (hesap, dosya) once gelir
    assert code.index('visudo -c -f "$sudoers_tmp"') < code.index("useradd --system") < code.index('"$SUDOERS"\nelse')
    # sudo-rs `requiretty` ayarini tanimaz: once klasik satir, reddedilirse onsuz
    assert code.index("write_sudoers 'env_reset, !requiretty'") < code.index("write_sudoers 'env_reset'\n")
    assert code.count('NOPASSWD: $WRAPPER \\"\\""') == 1 and code.count('NOPASSWD: $SAVER \\"\\""') == 1
    # ev dizini tarama hesabina yazilamaz (pam_motd / kullanici servisleri dosya birakamaz)
    assert "--no-create-home" in code and "--create-home --home-dir" not in code
    assert 'install -d -o root -g root -m 0755 "$HOME_DIR"\n' in code


def test_collector_and_wrapper_never_mutate_host_or_containers():
    base = ROOT / "deploy" / "host-collector"
    code = ""
    for name in ("secscan-collect", "secscan-docker-list"):
        code += "\n".join(l for l in (base / name).read_text().splitlines() if not l.lstrip().startswith("#"))
    for forbidden in (" exec ", " run --", " pull", " save", " stop", " restart", " rm ", " build", "apt-get", "apt update", "dnf ", "yum ",
                      "{{json .}}", ".Config.Env", ".Mounts", ".Labels", "NetworkSettings", " > /", ">>"):
        if forbidden == " exec ":  # yalniz kendi kendini temiz ortamla yeniden calistirma
            assert code.count("exec ") == 1 and "exec /usr/bin/env -i" in code
            continue
        assert forbidden not in code, forbidden


def _compose(name="docker-compose.yml"):
    class Loader(yaml.SafeLoader):
        pass

    for tag in ("!override", "!reset"):
        Loader.add_constructor(tag, lambda loader, node: loader.construct_sequence(node))
    return yaml.load((ROOT / "deploy" / name).read_text(encoding="utf-8"), Loader=Loader)


def test_only_executor_can_see_ssh_keys():
    for name, service in _compose()["services"].items():
        sources = [v.split(":")[0] for v in service.get("volumes", [])]
        if name == "executor":
            assert "./executor-secrets/ssh-keys" in sources
        else:
            assert not any(s.rstrip("/").endswith(("ssh-keys", "executor-secrets", "deploy")) for s in sources), name
    shared = ROOT / "deploy" / "secrets"
    assert not (shared / "ssh-keys").exists()


def test_executor_has_no_route_to_internet_and_no_superuser_credentials():
    doc = _compose()
    executor = doc["services"]["executor"]
    assert sorted(executor["networks"]) == ["executor-db", "executor-gate"]
    assert all(doc["networks"][n]["internal"] is True for n in executor["networks"])
    assert executor["environment"]["DATABASE_URL"].startswith("postgresql+psycopg://secscan_executor@")
    assert "POSTGRES_PASSWORD" not in json.dumps(executor)
    assert executor["environment"]["EXECUTOR_SSH_PROXY"] == "ssh-gate:3128"
    assert executor["read_only"] is True and executor["cap_drop"] == ["ALL"]


def test_defaults_are_closed():
    env = _compose()["services"]["orchestrator"]["environment"]
    assert env["IMAGE_REGISTRY_ALLOWLIST"] == "${IMAGE_REGISTRY_ALLOWLIST:-}"
    assert env["HOST_SCAN_ENABLED"] == "${HOST_SCAN_ENABLED:-false}" and env["HOST_DRY_INVENTORY"] == "${HOST_DRY_INVENTORY:-true}"
    targets = (ROOT / "deploy" / "proxy" / "ssh-gate-allow" / "targets.txt").read_text()
    assert [l for l in targets.splitlines() if l.strip() and not l.startswith("#")] == []


def test_egress_override_isolates_orchestrator():
    doc = _compose("docker-compose.egress.yml")
    assert doc["services"]["orchestrator"]["networks"] == ["egress-internal"] and doc["networks"]["egress-internal"]["internal"] is True
    assert doc["services"]["orchestrator"]["environment"]["HTTPS_PROXY"] == "http://egress-proxy:3128"
