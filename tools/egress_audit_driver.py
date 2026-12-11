"""A5: dis trafik denetimi surucusu. SENTETIK isaret adlarini veritabanina yazar ve orchestrator'in disari
cikan HER yolunu urun koduyla calistirir. Trafik deploy/egress-audit/ proxy'sinde yakalanir.

YALNIZ izole denetim projesinde: `EGRESS_AUDIT=1` ve BOS veritabani sart (uretim verisine dokunmaz)."""

from __future__ import annotations

import datetime as dt
import hashlib
import json
import os
import sys
import traceback
from pathlib import Path
from typing import Any, Callable, Dict, List

AUDIT_DIR = Path(os.environ.get("AUDIT_DIR", "/audit"))
REGISTRY = "registry.audit.example"
TEAMS_HOST = "hooks.audit.example"

CANARIES: Dict[str, List[str]] = {
    "repo": ["zqxorg-canary", "zqxrepo-canary"],
    "image": ["zqxteam-canary/zqximage-canary"],
    "package": ["zqxpackage-canary"],
    "host": ["zqxhost-canary.corp.example", "10.211.213.217"],
    "container": ["zqxcontainer-canary"],
    "file": ["zqxsecretfile-canary.env", "zqxdir-canary/package-lock.json"],
    "user": ["zqxuser-canary"],
}

# Sahte registry manifesti (deploy/egress-audit/addon.py ile AYNI baytlar).
CONFIG_BYTES = b'{"architecture":"amd64","os":"linux"}'
MANIFEST_BYTES = json.dumps({
    "schemaVersion": 2, "mediaType": "application/vnd.oci.image.manifest.v1+json",
    "config": {"mediaType": "application/vnd.oci.image.config.v1+json",
               "digest": "sha256:" + hashlib.sha256(CONFIG_BYTES).hexdigest(), "size": len(CONFIG_BYTES)},
    "layers": [{"mediaType": "application/vnd.oci.image.layer.v1.tar+gzip", "digest": "sha256:" + "5" * 64, "size": 123}],
}, separators=(",", ":")).encode("utf-8")


def spec(allowlist: List[str]) -> Dict[str, Any]:
    return {
        "allowlist": sorted(set(allowlist) | {REGISTRY, TEAMS_HOST}),
        "may_receive": {REGISTRY: ["image"], "api.github.com": ["repo"], "github.com": ["repo"]},
        "canaries": CANARIES,
        "must_reach": [["osv-vulnerabilities.storage.googleapis.com"], ["raw.githubusercontent.com"],
                       ["epss.empiricalsecurity.com"], ["mirror.gcr.io", "ghcr.io"], ["grype.anchore.io"], [REGISTRY],
                       ["api.github.com"], ["github.com"], [TEAMS_HOST]],
        "expected_names": {REGISTRY: ["image"], "api.github.com": ["repo"], "github.com": ["repo"]},
    }


def _seed(session: Any) -> None:
    from core.models import (
        Finding, Host, HostFinding, ImageFinding, ImageInstance, RepoImageRef, Repository, SecretFinding, User,
    )

    org, repo = CANARIES["repo"]
    image = f"{REGISTRY}/{CANARIES['image'][0]}"
    package, (hostname, ip), container = CANARIES["package"][0], CANARIES["host"], CANARIES["container"][0]
    secret_file, lockfile = CANARIES["file"]
    digest = "sha256:" + hashlib.sha256(MANIFEST_BYTES).hexdigest()
    session.add(User(username=CANARIES["user"][0], password_hash="x", role="admin", is_active=True))
    session.add(Repository(github_repo_id=1, owner=org, name=repo, full_name=f"{org}/{repo}", default_branch="main",
                           visibility="private"))
    host = Host(hostname=hostname, ip=ip, ssh_port=22, ssh_user="secscanner", credential_ref="prod-audit", host_key="k",
                host_key_fingerprint="SHA256:x", environment="prod", owner=CANARIES["user"][0],
                last_collect_error="host_key_mismatch", last_collect_at=dt.datetime.now(dt.timezone.utc))
    session.add(host)
    session.flush()
    session.add(ImageInstance(host_id=host.id, container_name=container, runtime="docker", image_ref=f"{image}:1",
                              image_id="sha256:" + hashlib.sha256(CONFIG_BYTES).hexdigest(), origin="pending",
                              repo_digests=[f"{image}@{digest}"], os="linux", arch="amd64", running=True))
    session.add(RepoImageRef(repo_id=1, path=lockfile, blob_sha="a", kind="dockerfile", line_no=1, raw_ref=f"{image}:2",
                             image_name=f"{image}:2", status="resolved"))
    common = dict(package_name=package, version="1.0", canonical_vulnerability_id="CVE-2099-1", aliases=[], kev=True,
                  severity_cvss_score=9.8)
    session.add(HostFinding(host_id=host.id, source_package=package, pkg_key=package, pkg_class="os-pkgs", pkg_type="debian",
                            **common))
    session.add(ImageFinding(image_digest=digest, pkg_key=package, pkg_class="os-pkgs", pkg_type="debian", **common))
    session.add(Finding(repo_id=1, lockfile_path=lockfile, ecosystem="npm", verification_status="VERIFIED", **common))
    session.add(SecretFinding(repo_id=1, rule_id="generic-api-key", file_path=secret_file, secret_content_hash="h",
                              custom_fingerprint="a5-audit"))


def main() -> int:
    if os.environ.get("EGRESS_AUDIT") != "1":
        print("reddedildi: yalniz izole denetim projesinde (EGRESS_AUDIT=1)", file=sys.stderr)
        return 2
    from sqlalchemy import func, select

    from core.config import load_settings
    from core.db import init_engine, session_scope
    from core.models import Finding, Host, Repository, SecretFinding

    cfg = load_settings()
    init_engine(cfg.database_url)
    with session_scope() as session:
        if any(session.execute(select(func.count()).select_from(m)).scalar_one() for m in (Repository, Host)):
            print("reddedildi: veritabani bos degil", file=sys.stderr)
            return 2
        _seed(session)

    allowlist = [line.strip() for line in Path(os.environ["EGRESS_ALLOWLIST_FILE"]).read_text(encoding="utf-8").splitlines()
                 if line.strip() and not line.startswith("#")]
    AUDIT_DIR.joinpath("audit-spec.json").write_text(json.dumps(spec(allowlist), indent=1), encoding="utf-8")

    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric import rsa

    from core.infra_notifications import notify_infra
    from core.notifications import TeamsSettings
    from orchestrator import main as om
    from orchestrator.connections import fetch_repository, fetch_token_info, list_visible_repositories
    from orchestrator.discovery import fetch_repository_by_name, list_installation_repositories
    from orchestrator.extraction import get_blob_content, get_repo_tree
    from orchestrator.github_auth import GitHubAppAuth, StaticTokenAuth
    from orchestrator.host_images import check_origins
    from orchestrator.images import ImageCfg, acquire_image, acquisition_targets, resolve_refs
    from orchestrator.matching import _notify_critical_sca_findings
    from orchestrator.refs import list_candidate_refs
    from orchestrator.secret_scan import _notify_new_secret_findings, clone_url_for_repo, ensure_mirror
    from orchestrator.sync import fetch_default_branch_head_sha
    from orchestrator.triggers import poll_head_shas

    results: List[Dict[str, str]] = []

    def flow(name: str, fn: Callable[[], Any]) -> None:
        try:
            fn()
            results.append({"flow": name, "result": "ok"})
        except Exception as exc:  # noqa: BLE001 -- sahte hedefler hata dondurur; onemli olan istegin yakalanmasi
            results.append({"flow": name, "result": f"error: {type(exc).__name__}: {exc}"[:200]})
            traceback.print_exc(limit=2)

    flow("advisory_mirrors", om._run_mirror_sync)
    flow("trivy_db", om._run_trivy_db_sync)
    flow("grype_db", om._run_grype_db_sync)

    image_cfg = ImageCfg.from_settings(cfg)

    def registry() -> None:
        with session_scope() as session:
            resolve_refs(session, image_cfg)
        with session_scope() as session:
            check_origins(session, image_cfg.allowlist, 20, image_cfg.docker_config_dir)
        with session_scope() as session:
            for digest in acquisition_targets(session, image_cfg):
                acquire_image(session, image_cfg, digest)

    flow("image_registry", registry)

    api = "https://api.github.com"
    org, name = CANARIES["repo"]
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048).private_bytes(
        serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()).decode()
    app_auth = GitHubAppAuth(api, "1", "2", key)
    pat = StaticTokenAuth("ghp_audit_synthetic_token")
    flow("github_discovery", lambda: list_installation_repositories(api, app_auth))
    flow("github_repo_meta", lambda: fetch_repository_by_name(api, "ghp_audit_synthetic_token", org, name))
    flow("github_head", lambda: fetch_default_branch_head_sha(api, pat, org, name, "main"))

    def connection() -> None:
        """GitHub baglantisi (2026-12-11): token dogrulama + gorunen repolar + liste modunda repo sorgusu."""
        token = "ghp_audit_synthetic_token"
        for fn in (lambda: fetch_token_info(api, token), lambda: list_visible_repositories(api, token),
                   lambda: fetch_repository(api, token, f"{org}/{name}")):
            try:
                fn()
            except Exception:  # noqa: BLE001
                traceback.print_exc(limit=1)

    flow("github_connection", connection)

    def contributors() -> None:
        """Otomatik sahip atama (2026-12-11): repo basina `GET /repos/{owner}/{repo}/contributors` (ayni host)."""
        from orchestrator.owner_sync import fetch_contributors

        try:
            fetch_contributors(api, "ghp_audit_synthetic_token", f"{org}/{name}")
        except Exception:  # noqa: BLE001
            traceback.print_exc(limit=1)

    flow("github_contributors", contributors)

    def graphql_and_tree() -> None:
        with session_scope() as session:
            repo = session.get(Repository, 1)
            for fn in (lambda: poll_head_shas(api, pat, [repo]), lambda: get_repo_tree(api, pat, org, name, "main"),
                       lambda: get_blob_content(api, pat, org, name, "0" * 40),
                       lambda: list_candidate_refs(api, pat, repo, ["release/*"], 3, 5)):
                try:
                    fn()
                except Exception:  # noqa: BLE001
                    traceback.print_exc(limit=1)

    flow("github_content", graphql_and_tree)
    flow("git_mirror", lambda: ensure_mirror(Path("/tmp/audit-mirrors"), f"{org}/{name}",
                                             clone_url_for_repo(api, f"{org}/{name}"), pat))

    teams = TeamsSettings(f"https://{TEAMS_HOST}/webhook", {
        "critical_infra_finding": True, "host_key_mismatch": True, "critical_sca_finding": True,
        "new_secret_finding": True, "daily_digest": True,
    })

    def notifications() -> None:
        with session_scope() as session:
            notify_infra(session, None, [], teams, "https://panel.audit.example")
            _notify_critical_sca_findings(session, session.execute(select(Finding)).scalars().all(), None, None, teams)
            _notify_new_secret_findings(session, session.execute(select(SecretFinding)).scalars().all(), None, None, teams)
            om._send_daily_digest(session, None, [], teams)

    flow("teams_notifications", notifications)
    AUDIT_DIR.joinpath("driver.json").write_text(json.dumps(results, indent=1), encoding="utf-8")
    for r in results:
        print(f"{r['flow']}: {r['result']}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
