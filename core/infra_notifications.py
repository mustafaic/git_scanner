"""A4: imaj/sunucu olaylari icin bildirimler (mevcut iletisim modeli, master_prompt.md 6).

Olaylar:
  * critical_infra_finding: baseline OLMAYAN, acik, KEV'de olan ya da CVSS >= 9 yeni imaj/sunucu bulgusu
    (veya sonradan KEV'e giren). TEK konsolide mesaj (ayni zafiyet 30 sunucuda 30 e-posta olmaz).
  * host_key_mismatch: pinli host anahtari uyusmuyor (olasi MITM) -- sunucu basina gunde bir.

Icerik: e-posta (kurum ici SMTP) varlik/paket/zafiyet adlarini tasir; Teams'e (dis hizmet) YALNIZ sayi ve
panel baglantisi gider (docs/THREAT_MODEL.md 9). Her oge (kanal, alici) basina bir kez gonderilir; gonderim
basarisizsa kayit geri alinir ve sonraki turda yeniden denenir (sessiz kayip yok)."""

from __future__ import annotations

import datetime as dt
import logging
import re
from dataclasses import dataclass
from typing import Any, Callable, Dict, List, Optional, Sequence

from sqlalchemy import func, or_, select
from sqlalchemy.dialects.postgresql import insert as pg_insert
from sqlalchemy.orm import Session

from core.models import (
    Host, HostFinding, HostFindingEvent, HostScan, ImageFinding, ImageFindingEvent, ImageInstance, NotificationLog,
)
from core.notifications import (
    CHANNEL_EMAIL, CHANNEL_TEAMS, TEAMS_RECIPIENT, SmtpSettings, TeamsSettings, send_email, send_teams_message,
)

LOG = logging.getLogger(__name__)

EVENT_CRITICAL_INFRA_FINDING = "critical_infra_finding"
EVENT_HOST_KEY_MISMATCH = "host_key_mismatch"
CRITICAL_CVSS = 9.0
WINDOW_HOURS = 48
MAX_ITEMS_PER_RUN = 5000  # guvenlik siniri; 48 saatlik pencere icin cok yuksek
MAX_LINES = 50
_OPEN = ("OPEN", "IN_PROGRESS", "REOPENED")
_CTRL_RE = re.compile(r"[\x00-\x1f\x7f]+")


@dataclass
class Item:
    key: str  # NotificationLog.dedup_key
    line: str  # yalniz e-postada kullanilir


def _clean(value: Any, limit: int = 120) -> str:
    """Sunucu/imaj kaynakli metin GUVENILMEYEN: e-posta govdesine satir/baslik enjekte edemez."""
    return _CTRL_RE.sub(" ", str(value if value is not None else "")).strip()[:limit]


def _critical_rows(session: Session, model: Any, event_model: Any, since: dt.datetime) -> List[Any]:
    kev_added = select(event_model.finding_id).where(event_model.event_type == "KEV_ADDED", event_model.created_at >= since)
    return list(session.execute(
        select(model).where(
            model.lifecycle_status.in_(_OPEN), model.baseline.is_(False),
            or_(model.kev.is_(True), model.severity_cvss_score >= CRITICAL_CVSS),
            or_(model.first_seen_at >= since, model.id.in_(kev_added)),
        ).order_by(model.kev.desc(), model.severity_cvss_score.desc().nullslast(), model.id).limit(MAX_ITEMS_PER_RUN)
    ).scalars().all())


def _severity(f: Any) -> str:
    score = f"CVSS {float(f.severity_cvss_score):.1f}" if f.severity_cvss_score is not None else "CVSS yok"
    return f"{score}, KEV" if f.kev else score


def critical_items(session: Session, since: dt.datetime) -> List[Item]:
    items: List[Item] = []
    host_rows = _critical_rows(session, HostFinding, HostFindingEvent, since)
    hosts = {h.id: h for h in session.execute(select(Host).where(Host.id.in_({f.host_id for f in host_rows}))).scalars()} \
        if host_rows else {}
    for f in host_rows:
        host = hosts.get(f.host_id)
        where = f"{host.hostname} ({host.environment})" if host else f"host {f.host_id}"
        items.append(Item(
            f"infra:host:{f.id}",
            f"[sunucu] {_clean(where)}: {_clean(f.canonical_vulnerability_id)} {_clean(f.source_package)} "
            f"{_clean(f.version)} ({_severity(f)})"))
    image_rows = _critical_rows(session, ImageFinding, ImageFindingEvent, since)
    running: Dict[str, List[str]] = {}
    if image_rows:
        for digest, hostname, container in session.execute(
            select(ImageInstance.platform_digest, Host.hostname, ImageInstance.container_name)
            .join(Host, Host.id == ImageInstance.host_id)
            .where(ImageInstance.platform_digest.in_({f.image_digest for f in image_rows}), ImageInstance.running.is_(True))
            .order_by(Host.hostname, ImageInstance.container_name)
        ).all():
            running.setdefault(digest, []).append(f"{hostname}/{container}")
    for f in image_rows:
        places = running.get(f.image_digest, [])
        extra = f" +{len(places) - 3}" if len(places) > 3 else ""
        where = f"çalışan: {', '.join(places[:3])}{extra}" if places else "çalışan container yok"
        items.append(Item(
            f"infra:image:{f.id}",
            f"[imaj] {f.image_digest[:19]} ({_clean(where, 300)}): {_clean(f.canonical_vulnerability_id)} "
            f"{_clean(f.package_name)} {_clean(f.version)} ({_severity(f)})"))
    return items


def host_key_items(session: Session) -> List[Item]:
    rows = session.execute(
        select(Host).where(Host.enabled.is_(True), Host.last_collect_error == "host_key_mismatch").order_by(Host.id)
    ).scalars().all()
    return [Item(
        f"hostkey:{h.id}:{(h.last_collect_at or dt.datetime.now(dt.timezone.utc)).date().isoformat()}",
        f"{_clean(h.hostname)} ({h.environment}, {_clean(h.ip, 64)}): host anahtarı pinli anahtarla uyuşmuyor",
    ) for h in rows]


def _link(panel_base_url: Optional[str], path: str) -> str:
    return f"{panel_base_url.rstrip('/')}{path}" if panel_base_url else path


_TEXTS: Dict[str, tuple] = {
    # olay: (konu, e-posta girisi, Teams basligi, panel yolu)
    EVENT_CRITICAL_INFRA_FINDING: (
        "[Kritik] Altyapıda {n} yeni kritik bulgu", "Yeni kritik/KEV imaj ve sunucu bulguları:",
        "Kritik altyapı bulgusu", "/infra"),
    EVENT_HOST_KEY_MISMATCH: (
        "[Güvenlik] {n} sunucuda host anahtarı uyuşmuyor",
        "Bağlantı kurulmadı. Yeniden kurulum değilse olası araya girme (MITM); parmak izini sunucu konsolundan doğrulayın.",
        "Host anahtarı uyuşmazlığı", "/infra/servers"),
}


def _claim(session: Session, event_type: str, items: Sequence[Item], channel: str, recipient: str, subject: str) -> List[Item]:
    done = set(session.execute(
        select(NotificationLog.dedup_key).where(
            NotificationLog.channel == channel, NotificationLog.recipient == recipient,
            NotificationLog.dedup_key.in_([i.key for i in items]))
    ).scalars().all())  # her turda binlerce bos INSERT denemesi yapilmasin
    fresh = []
    for item in (i for i in items if i.key not in done):
        result = session.execute(
            pg_insert(NotificationLog)
            .values(event_type=event_type, dedup_key=item.key, channel=channel, recipient=recipient, subject=subject[:300])
            .on_conflict_do_nothing(index_elements=["dedup_key", "channel", "recipient"])
            .returning(NotificationLog.id)
        )
        if result.first() is not None:
            fresh.append(item)
    return fresh


def _deliver(session: Session, event_type: str, items: Sequence[Item], channel: str, recipient: str,
             send: Callable[[List[Item]], None]) -> int:
    """Kayit + gonderim tek SAVEPOINT: gonderim hatasinda kayit geri alinir (sonraki turda yeniden denenir)."""
    savepoint = session.begin_nested()
    fresh = _claim(session, event_type, items, channel, recipient, _TEXTS[event_type][2])
    if not fresh:
        savepoint.rollback()
        return 0
    try:
        send(fresh)
    except Exception:  # noqa: BLE001 -- bir kanal/alici hatasi digerlerini durdurmamali
        savepoint.rollback()
        LOG.exception("Altyapi bildirimi gonderilemedi: event=%s channel=%s oge=%d", event_type, channel, len(fresh))
        return 0
    savepoint.commit()
    return len(fresh)


def send_batch(
    session: Session, event_type: str, items: Sequence[Item], smtp: Optional[SmtpSettings], recipients: Sequence[str],
    teams: Optional[TeamsSettings], panel_base_url: Optional[str] = None,
) -> Dict[str, int]:
    sent = {"email": 0, "teams": 0}
    if not items:
        return sent
    subject, intro, teams_title, path = _TEXTS[event_type]
    link = _link(panel_base_url, path)

    def email(recipient: str) -> Callable[[List[Item]], None]:
        def run(fresh: List[Item]) -> None:
            lines = [i.line for i in fresh[:MAX_LINES]]
            if len(fresh) > MAX_LINES:
                lines.append(f"... ve {len(fresh) - MAX_LINES} kayıt daha (panelde).")
            body = "\n".join([intro, "", *lines, "", f"Panel: {link}"])
            send_email(smtp, recipient, subject.format(n=len(fresh)), body)

        return run

    if smtp is not None:
        for recipient in recipients:
            sent["email"] += _deliver(session, event_type, items, CHANNEL_EMAIL, recipient, email(recipient))
    if teams is not None and teams.webhook_url and teams.events.get(event_type, False):
        def post(fresh: List[Item]) -> None:  # DIS HIZMET: varlik/paket/CVE adi YOK
            send_teams_message(teams.webhook_url, teams_title, f"{len(fresh)} yeni kayıt. Ayrıntılar panelde: {link}")

        sent["teams"] += _deliver(session, event_type, items, CHANNEL_TEAMS, TEAMS_RECIPIENT, post)
    return sent


def notify_infra(
    session: Session, smtp: Optional[SmtpSettings], recipients: Sequence[str], teams: Optional[TeamsSettings],
    panel_base_url: Optional[str] = None, now: Optional[dt.datetime] = None,
) -> Dict[str, Dict[str, int]]:
    if not (smtp and recipients) and not teams:
        return {}
    now = now or dt.datetime.now(dt.timezone.utc)
    return {
        EVENT_CRITICAL_INFRA_FINDING: send_batch(
            session, EVENT_CRITICAL_INFRA_FINDING, critical_items(session, now - dt.timedelta(hours=WINDOW_HOURS)),
            smtp, recipients, teams, panel_base_url),
        EVENT_HOST_KEY_MISMATCH: send_batch(
            session, EVENT_HOST_KEY_MISMATCH, host_key_items(session), smtp, recipients, teams, panel_base_url),
    }


def infra_digest_counts(session: Session, since: dt.datetime) -> Dict[str, int]:
    """Gunluk ozetin altyapi satirlari (yalniz sayi: Teams'e de gidebilir)."""
    counts = {"new": 0, "resolved": 0, "reopened": 0, "new_kev": 0}
    for model, event_model in ((ImageFinding, ImageFindingEvent), (HostFinding, HostFindingEvent)):
        def total(*where: Any) -> int:
            return session.execute(select(func.count()).select_from(model).where(*where)).scalar_one()

        counts["new"] += total(model.first_seen_at >= since, model.baseline.is_(False))
        counts["resolved"] += total(model.resolved_at >= since)
        counts["new_kev"] += total(model.first_seen_at >= since, model.baseline.is_(False), model.kev.is_(True))
        counts["reopened"] += session.execute(
            select(func.count(func.distinct(event_model.finding_id)))
            .where(event_model.event_type == "REOPENED", event_model.created_at >= since)
        ).scalar_one()
    counts["collect_failed"] = session.execute(
        select(func.count()).select_from(HostScan).where(HostScan.status == "collect_failed", HostScan.started_at >= since)
    ).scalar_one()
    counts["not_assessed_containers"] = session.execute(
        select(func.count()).select_from(ImageInstance)
        .where(ImageInstance.running.is_(True), ImageInstance.platform_digest.is_(None))
    ).scalar_one()
    return counts
