"""A1: calisan container envanteri -> `image_instances` + imaj KAYNAGI dogrulamasi (IMAGE_SPIKE §2-3).

`RepoDigests` yalniz ADAY'dir: containerd store ve Podman yerel build'de de doldurur, retag sahte kayit
ekler. 'registry_verified' yalniz izinli registry'deki manifest, calisan imajin kimligiyle (index /
platform / config digest) eslesirse verilir. Izinli listede olmayan registry icin HIC ag cagrisi yapilmaz
(imaj adi disari gitmez). Yalniz manifest okunur; imaj CEKILMEZ.

Kapatma guvenligi (A2, bkz. core/image_usage.py): container yalnizca envanter durumu 'ok' VE tarama sanity
gate'ten gecmisse 'calismiyor' sayilir. Imaj degisince onceki digest `held_digest`'te tutulur. Ayni imaj
ID'si baska bir kayitta dogrulanmissa kimlik AG CAGRISI OLMADAN kopyalanir (yeni adli container acilinca
digest bir an bile 'kullanilmiyor' gorunmesin)."""

from __future__ import annotations

import datetime as dt
import logging
from typing import Any, Dict, List, Optional, Sequence

from sqlalchemy import select
from sqlalchemy.orm import Session

from core.host_collector import HostSnapshot
from core.image_refs_parser import NormalizedRef, normalize_image_reference
from core.image_usage import UNDETERMINED_ORIGINS
from core.models import Host, ImageInstance
from orchestrator import registry as registry_mod
from orchestrator.registry import RegistryError, registry_allowed

LOG = logging.getLogger(__name__)

ORIGIN_PENDING = "pending"
ORIGIN_UNKNOWN = "unknown"  # imaj bilgisi okunamadi
ORIGIN_LOCAL_BUILD = "local_build"
ORIGIN_VERIFIED = "registry_verified"
ORIGIN_NOT_ALLOWED = "registry_not_allowed"
ORIGIN_NOT_FOUND = "registry_not_found"
ORIGIN_UNVERIFIED = "registry_unverified"
# Kayit 'pending' (gecici hata/henuz bakilmadi) ya da allowlist sonradan genisletilmis olabilir.
RECHECK_ORIGINS = (ORIGIN_PENDING, ORIGIN_NOT_ALLOWED)

MAX_CANDIDATES = 3
_IDENTITY_FIELDS = ("registry_repo", "index_digest", "platform_digest", "config_digest", "size_bytes")
_NO_LIMIT = 1 << 62


def update_instances(session: Session, host: Host, snap: HostSnapshot, trusted: bool, now: dt.datetime) -> None:
    """`trusted` = tarama sanity gate'ten gecti."""
    host.runtime = snap.runtime
    host.runtime_version = snap.runtime_version or None
    host.image_inventory_status = snap.image_status
    host.image_inventory_at = now
    if snap.image_status not in ("ok", "partial") or snap.runtime not in ("docker", "podman"):
        return  # okunamadi: onceki kayitlara DOKUNMA
    rows = {r.container_name: r for r in session.execute(
        select(ImageInstance).where(ImageInstance.host_id == host.id)).scalars()}
    seen = set()
    for c in snap.containers:
        seen.add(c.name)
        row = rows.get(c.name)
        if row is None:
            row = ImageInstance(host_id=host.id, container_name=c.name, first_seen_at=now, image_id=c.image_id, origin=ORIGIN_PENDING,
                                repo_digests=[])
            session.add(row)
        elif row.image_id != c.image_id:  # yeni digest deploy edildi
            row.held_digest = row.platform_digest or row.held_digest
            row.first_seen_at = now
            row.origin, row.origin_checked_at, row.repo_digests = ORIGIN_PENDING, None, []
            row.registry_repo = row.index_digest = row.platform_digest = row.config_digest = None
            row.size_bytes = None
            row.import_approved_by = None  # onay imaj ID'sine baglidir
            row.image_id = c.image_id
        row.runtime, row.image_ref, row.digest_hint = snap.runtime, c.image_ref, c.digest_hint
        row.running, row.last_seen_at = True, now
        if c.repo_digests is None:  # imaj bilgisi bu turda okunamadi: eskisini koru
            if not row.repo_digests and row.origin == ORIGIN_PENDING:
                row.origin = ORIGIN_UNKNOWN
        else:
            changed = sorted(row.repo_digests or []) != sorted(c.repo_digests)
            row.repo_digests = c.repo_digests
            row.image_created, row.os, row.arch = c.image_created or None, c.os or None, c.arch or None
            if changed or row.origin == ORIGIN_UNKNOWN:
                row.origin, row.origin_checked_at = ORIGIN_PENDING, None
        if row.platform_digest is None:
            _copy_known_identity(session, row, now)
        if snap.image_status == "ok" and trusted:
            row.confirmed_at = now
        _release_held(row)
    if snap.image_status == "ok" and trusted:
        for name, row in rows.items():
            if name not in seen:
                row.running = False


def _release_held(row: ImageInstance) -> None:
    """Koruma bittiyse alan SILINIR; aksi halde sonraki bir yeniden dogrulama (retag) eski digest'i yeniden
    'kullanimda' gosterip kapanmis bulgulari acip kapatirdi."""
    if (row.held_digest and row.origin not in UNDETERMINED_ORIGINS and row.confirmed_at is not None
            and row.first_seen_at is not None and row.confirmed_at >= row.first_seen_at):
        row.held_digest = None


def _copy_known_identity(session: Session, row: ImageInstance, now: dt.datetime) -> None:
    """`image_id` icerik adresli: baska kayitta dogrulanmis kimlik bu kayit icin de gecerlidir."""
    donor = session.execute(
        select(ImageInstance).where(
            ImageInstance.image_id == row.image_id, ImageInstance.platform_digest.is_not(None),
            ImageInstance.os == row.os, ImageInstance.arch == row.arch,
        ).order_by(ImageInstance.id).limit(1)
    ).scalar_one_or_none()
    if donor is None or donor is row:
        return
    for name in _IDENTITY_FIELDS:
        setattr(row, name, getattr(donor, name))
    row.origin, row.origin_checked_at = donor.origin, now


def candidates(repo_digests: Sequence[str]) -> List[NormalizedRef]:
    """Digest tasiyan, yerel olmayan (`localhost/...` disi) adaylar."""
    out = []
    for value in repo_digests or []:
        ref = normalize_image_reference(value)
        if ref is not None and ref.digest and ref.registry != "localhost":
            out.append(ref)
    return out


def _verify(row: ImageInstance, allowed: List[NormalizedRef], allowlist: Sequence[str], docker_config_dir: Optional[str], reg: Any) -> str:
    platform = f"{row.os or 'linux'}/{row.arch or 'amd64'}"
    transient = mismatch = False
    for ref in allowed[:MAX_CANDIDATES]:
        base = f"{ref.registry}/{ref.repository}"
        try:
            info = reg.check_image_limits(base, ref.digest, allowlist, platform, _NO_LIMIT, _NO_LIMIT, docker_config_dir)
        except RegistryError as exc:
            if exc.code == registry_mod.ERR_RATE_LIMITED:
                raise
            if exc.code == registry_mod.ERR_TRANSIENT:
                transient = True
            elif exc.code != registry_mod.ERR_NOT_FOUND:
                mismatch = True
            continue
        platform_digest = info.platform_digest or ref.digest
        if row.image_id in {ref.digest, platform_digest, info.config_digest} or row.digest_hint in {ref.digest, platform_digest}:
            row.registry_repo = base[:500]
            row.index_digest = ref.digest if info.platform_digest else None
            row.platform_digest = platform_digest
            row.config_digest = info.config_digest or None
            row.size_bytes = info.total_bytes
            return ORIGIN_VERIFIED
        mismatch = True
    if transient:
        return ORIGIN_PENDING
    return ORIGIN_UNVERIFIED if mismatch else ORIGIN_NOT_FOUND


def check_origins(
    session: Session, allowlist: Sequence[str], limit: int, docker_config_dir: Optional[str] = None,
    reg: Any = registry_mod,
) -> Dict[str, int]:
    """Bekleyen orneklerin kaynagini belirler; `limit` = bu turda en fazla AG dogrulamasi."""
    now = dt.datetime.now(dt.timezone.utc)
    rows = session.execute(
        select(ImageInstance).where(ImageInstance.origin.in_(RECHECK_ORIGINS), ImageInstance.running.is_(True))
        .order_by(ImageInstance.origin_checked_at.asc().nullsfirst(), ImageInstance.id)
    ).scalars().all()
    stats: Dict[str, int] = {}
    checked = 0
    cache: Dict[tuple, tuple] = {}
    for row in rows:
        remote = candidates(row.repo_digests)
        allowed = [r for r in remote if registry_allowed(r.registry, allowlist)]
        identity = None
        if not remote:
            origin = ORIGIN_LOCAL_BUILD
        elif not allowed:
            origin = ORIGIN_NOT_ALLOWED
        else:
            key = (row.image_id, row.digest_hint, row.os, row.arch, tuple(sorted(r.name for r in allowed)))
            if key not in cache:
                if checked >= limit:
                    continue
                checked += 1
                try:
                    result = _verify(row, allowed, allowlist, docker_config_dir, reg)
                except RegistryError as exc:  # yalniz hiz siniri: bu turda baska ag dogrulamasi yok
                    LOG.warning("Registry hiz siniri: imaj kaynagi dogrulamasi ertelendi (%s)", exc.detail[:100])
                    result, limit = ORIGIN_PENDING, checked
                cache[key] = (result, tuple(getattr(row, n) for n in _IDENTITY_FIELDS) if result == ORIGIN_VERIFIED else None)
            origin, identity = cache[key]
        # Dogrulama basarisizsa onceki kimlik KORUNUR: container ayni imaj ID'sini calistirmaya devam ediyor.
        if identity is not None:
            for name, value in zip(_IDENTITY_FIELDS, identity):
                setattr(row, name, value)
        row.origin, row.origin_checked_at = origin, now
        _release_held(row)
        stats[origin] = stats.get(origin, 0) + 1
    return stats
