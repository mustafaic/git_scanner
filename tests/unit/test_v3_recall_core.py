"""V3-1: B1 (KEV/EPSS saf mantik), B2 (ad normalizasyonu), B3 (atomik mirror)."""

import datetime as dt
import io
import json
import sys
import zipfile
from pathlib import Path

import httpx

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from adapters.osv_scanner import NormalizedPackageMatch, NormalizedVulnerability, parse  # noqa: E402
from core.enrichment import compute_enrichment, cve_ids_for  # noqa: E402
from core.finding_model import component_key, normalize_name_for_ecosystem  # noqa: E402
from core.lockfile_parser import parse_pipfile_lock  # noqa: E402
from orchestrator.matching import find_unmatched_vulnerable_packages, required_fresh_sources  # noqa: E402
from orchestrator.mirror import sync_osv_ecosystem_db  # noqa: E402


# --- B2 ---------------------------------------------------------------------

def test_pypi_names_normalize_pep503():
    assert normalize_name_for_ecosystem("PyPI", "Django") == "django"
    assert normalize_name_for_ecosystem("PyPI", "Flask_SQLAlchemy") == "flask-sqlalchemy"
    assert normalize_name_for_ecosystem("PyPI", "zope.interface") == "zope-interface"
    assert normalize_name_for_ecosystem("npm", "Lodash") == "Lodash"  # npm buyuk/kucuk harf duyarli


def test_pipfile_django_correlates_with_osv_lowercase_name():
    """V3-0 B2 yeniden uretimi: Pipfile.lock 'Django' + OSV 'django' ESLESMELI."""
    comps = parse_pipfile_lock(json.dumps({"default": {"Django": {"version": "==2.2.0"}}, "develop": {}}).encode())
    osv = {"results": [{"packages": [{"package": {"name": "django", "version": "2.2.0", "ecosystem": "PyPI"},
                                        "vulnerabilities": [{"id": "GHSA-aaaa-bbbb-cccc", "aliases": []}]}]}]}
    matches = parse(json.dumps(osv).encode())
    by_key = {component_key(m.ecosystem, m.name, m.version): m for m in matches}
    assert component_key(comps[0].ecosystem, comps[0].name, comps[0].version) in by_key


def test_unmatched_vulnerable_package_is_reported_not_dropped():
    m = NormalizedPackageMatch("npm", "left-pad", "1.0.0", None, [NormalizedVulnerability(canonical_id="GHSA-x")])
    clean = NormalizedPackageMatch("npm", "clean", "1.0.0", None, [])
    out = find_unmatched_vulnerable_packages([m, clean], {component_key("npm", "something-else", "1.0.0")})
    assert out == ["npm:left-pad@1.0.0"]  # zafiyetsiz paket raporlanmaz


# --- B1 (saf) ---------------------------------------------------------------

def test_cve_ids_for_uses_aliases_for_ghsa_canonical():
    assert cve_ids_for("GHSA-xxxx-yyyy-zzzz", ["CVE-2021-44228", "PYSEC-2021-1"]) == {"CVE-2021-44228"}
    assert cve_ids_for("GHSA-only", []) == set()  # CVE'siz: KEV/EPSS yok -- hata degil, dogal sinir
    assert cve_ids_for("cve-2020-8203", None) == {"CVE-2020-8203"}


def test_compute_enrichment_kev_and_max_epss():
    kev = {"CVE-2021-44228": dt.date(2021, 12, 10)}
    epss = {"CVE-2021-44228": (0.94, 0.99), "CVE-2021-45046": (0.50, 0.97)}
    is_kev, kev_date, score, pct = compute_enrichment({"CVE-2021-44228", "CVE-2021-45046"}, kev, epss)
    assert (is_kev, kev_date, score, pct) == (True, dt.date(2021, 12, 10), 0.94, 0.99)


def test_compute_enrichment_no_cve_is_all_empty():
    assert compute_enrichment(set(), {}, {}) == (False, None, None, None)


# --- B3 ---------------------------------------------------------------------

def test_required_fresh_sources_includes_only_used_osv_ecosystems():
    assert required_fresh_sources(None) == ["kev", "epss"]
    assert required_fresh_sources(["npm", "PyPI", "npm"]) == ["kev", "epss", "osv-PyPI", "osv-npm"]


def _zip_bytes() -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as z:
        z.writestr("GHSA-1.json", "{}")
    return buf.getvalue()


def _client(content: bytes, status: int = 200) -> httpx.Client:
    return httpx.Client(transport=httpx.MockTransport(lambda req: httpx.Response(status, content=content)))


def test_mirror_replaces_db_atomically_and_leaves_no_tmp(tmp_path):
    res = sync_osv_ecosystem_db(tmp_path, "npm", http_client=_client(_zip_bytes()))
    assert res.succeeded
    d = tmp_path / "osv-scalibr" / "npm"
    assert (d / "all.zip").is_file() and not (d / "all.zip.tmp").exists()


def test_mirror_invalid_zip_does_not_overwrite_existing_db(tmp_path):
    good = _zip_bytes()
    sync_osv_ecosystem_db(tmp_path, "npm", http_client=_client(good))
    res = sync_osv_ecosystem_db(tmp_path, "npm", http_client=_client(b"<html>captive portal</html>"))
    assert not res.succeeded and res.error == "invalid_zip"
    assert (tmp_path / "osv-scalibr" / "npm" / "all.zip").read_bytes() == good
