"""FastAPI dependency'leri: DB oturumu, oturum-cerezi tabanli kimlik
dogrulama, RBAC, Jinja2 template ortami (master_prompt.md 5 "Uygulama
guvenligi"). `app` servisi GitHub key'ini gormez, hicbir orchestrator
modulune import BAGIMLILIGI yoktur (sadece core.* ve kendi modelleri)."""

from __future__ import annotations

import datetime as dt
from pathlib import Path
from typing import Iterator, Optional

from fastapi import Depends, HTTPException, Request, Response
from fastapi.templating import Jinja2Templates
from markupsafe import Markup, escape
from sqlalchemy import select
from sqlalchemy.orm import Session as DbSession

from app.auth_service import get_session_user
from app.csrf import ensure_csrf_token, set_csrf_cookie
from core.config import load_settings
from core.db import session_scope
from core.lockfile_parser import display_vulnerability_id
from core.models import Repository, User

SESSION_COOKIE_NAME = "session_id"

TEMPLATES_DIR = Path(__file__).resolve().parent / "templates"
templates = Jinja2Templates(directory=str(TEMPLATES_DIR))
templates.env.filters["cve_id"] = display_vulnerability_id


def severity_badge(score: object) -> Markup:
    """CVSS skorunu renkli bir rozete cevirir (Critical/High/Medium/Low) --
    UI'da duz metin yerine tek bakista siddeti gosterir. Skor yoksa (None)
    notr bir "-" doner."""
    if score is None or score == "":
        return Markup('<span class="muted">-</span>')
    try:
        numeric = float(score)
    except (TypeError, ValueError):
        return Markup(f'<span class="muted">{escape(score)}</span>')
    if numeric >= 9.0:
        css_class, label = "sev-critical", "Kritik"
    elif numeric >= 7.0:
        css_class, label = "sev-high", "Yüksek"
    elif numeric >= 4.0:
        css_class, label = "sev-medium", "Orta"
    else:
        css_class, label = "sev-low", "Düşük"
    formatted = f"{numeric:g}"
    return Markup(
        f'<span class="badge cvss {css_class}" title="CVSS {formatted}: {label} önem">{formatted}</span>'
    )


templates.env.filters["severity_badge"] = severity_badge

# Durum rozetleri: ham enum (OPEN, RESOLVED ...) yerine Turkce, sade etiket.
# Ham kod `title`'da kalir (uzman kullanici / dokumantasyon eslemesi icin).
# Renk ailesi tokens.css "RENK ANLAM SOZLUGU"nu izler: "Acik" bir alarm
# DEGIL, bekleyen istir (info); kirmizi yalniz gercek problem icin.
_LIFECYCLE_LABELS: dict[str, str] = {
    "OPEN": "Açık",
    "IN_PROGRESS": "Üzerinde çalışılıyor",
    "RESOLVED": "Çözüldü",
    "REOPENED": "Yeniden açıldı",
    "FALSE_POSITIVE": "Yanlış alarm",
    "NOT_AFFECTED": "Etkilenmiyor",
    "ACCEPTED_RISK": "Risk kabul edildi",
    "ROTATED": "Anahtar yenilendi",
    "NEEDS_REVIEW": "İnceleme gerekli",
    "VERIFIED": "Doğrulandı",
}


def status_label(status: object) -> str:
    """Bulgu yasam dongusu durumunun Turkce etiketi (select option'lari icin)."""
    return _LIFECYCLE_LABELS.get(str(status), str(status))


def status_badge(status: object) -> Markup:
    """Bulgu durum rozeti: `badge-<KOD>` sinifi (renk) + Turkce etiket + title'da ham kod."""
    if not status:
        return Markup('<span class="muted">-</span>')
    key = str(status)
    return Markup(
        f'<span class="badge badge-{escape(key)}" title="{escape(key)}">{escape(status_label(key))}</span>'
    )


templates.env.filters["status_label"] = status_label
templates.env.filters["status_badge"] = status_badge

# Bulgu olay gecmisi (finding_events.event_type): ham kod yerine okunur etiket.
_EVENT_LABELS: dict[str, str] = {
    "CREATED": "Bulundu",
    "RESOLVED": "Çözüldü",
    "REOPENED": "Yeniden açıldı",
    "KEV_ADDED": "KEV listesine eklendi",
    "SUPPRESSED": "Bastırıldı",
    "ROTATED": "Anahtar yenilendi",
    "REMOVED_FROM_CODE": "Koddan silindi",
    "REAPPEARED_IN_CODE": "Kodda yeniden görüldü",
    "HOST_REMOVED": "Sunucu silindi",
}


def event_label(code: object) -> Markup:
    if not code:
        return Markup('<span class="muted">-</span>')
    key = str(code)
    label = _EVENT_LABELS.get(key) or _LIFECYCLE_LABELS.get(key) or key
    return Markup(f'<span title="{escape(key)}">{escape(label)}</span>')


templates.env.filters["event_label"] = event_label

# Tarama kosusu / toplama durumlari (scan_runs, host_scans, jobs).
_RUN_STATUS: dict[str, tuple[str, str]] = {
    "success": ("badge-success", "Başarılı"),
    "partial": ("badge-warning", "Kısmi"),
    "failed": ("badge-danger", "Başarısız"),
    "needs_review": ("badge-warning", "İnceleme gerekli"),
    "collected": ("badge-success", "Toplandı"),
    "collect_failed": ("badge-danger", "Toplanamadı"),
    "inventory": ("badge-neutral", "Yalnız envanter"),
    "pending": ("badge-neutral", "Bekliyor"),
    "running": ("badge-info", "Sürüyor"),
    "done": ("badge-success", "Tamamlandı"),
    "cancelled": ("badge-neutral", "İptal edildi"),
    "ok": ("badge-success", "Başarılı"),
}


def run_status_badge(status: object) -> Markup:
    if not status:
        return Markup('<span class="muted">-</span>')
    key = str(status)
    css_class, label = _RUN_STATUS.get(key, ("badge-neutral", key))
    return Markup(f'<span class="badge {css_class}" title="{escape(key)}">{escape(label)}</span>')


templates.env.filters["run_status_badge"] = run_status_badge

_ICON_ALERT = (
    '<svg class="icon" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.4" '
    'stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">'
    '<path d="M12 9v4m0 4h.01M10.3 3.9 2.7 17a2 2 0 0 0 1.7 3h15.2a2 2 0 0 0 1.7-3L13.7 3.9a2 2 0 0 0-3.4 0Z"/></svg>'
)


def kev_badge(count: object = None) -> Markup:
    """CISA KEV (aktif olarak somurulen) rozeti -- uygulamadaki tek "alarm"
    rozeti: dolu kritik renk + uyari ikonu (renk tek basina anlam tasimaz)."""
    suffix = f" {escape(count)}" if count not in (None, "") else ""
    return Markup(
        f'<span class="badge badge-kev" title="CISA KEV: aktif olarak sömürülüyor">{_ICON_ALERT}KEV{suffix}</span>'
    )


templates.env.globals["kev_badge"] = kev_badge

# Gelistirici-dostu yama durumu etiketleri (core.models.Finding.fix_status
# CheckConstraint ile birebir ayni altı deger). Amac: ham enum string'i
# yerine "patch var mi / henuz yayinlanmadi mi / bilinmiyor mu" sorusuna
# tek bakista cevap vermek. Kisa etiket hucrede, aciklama title'da.
# Yalniz eyleme donuk durum (yama var) renk tasir; "yama yok" bir uyari
# degil bir bilgidir (her satirda turuncu rozet alarm yorgunlugu yaratiyordu).
_FIX_STATUS_STYLE: dict[str, tuple[str, str]] = {
    "PATCH_AVAILABLE": ("badge-success", "Yama var"),
    "NO_FIX_YET": ("badge-neutral", "Henüz yama yok"),
    "FIX_UNKNOWN": ("badge-neutral", "Bilinmiyor"),
    "WONT_FIX": ("badge-neutral", "Düzeltilmeyecek"),
    "CONSTRAINT_BLOCKED": ("badge-warning", "Sürüm kısıtı"),
    "WORKAROUND": ("badge-info", "Geçici çözüm var"),
}
_FIX_STATUS_TOOLTIP: dict[str, str] = {
    "PATCH_AVAILABLE": "Bu bileşen için düzeltilmiş bir sürüm yayınlanmış.",
    "NO_FIX_YET": "Yayıncı/topluluk henüz bir düzeltme yayınlamadı -- şu an güncellenecek bir sürüm yok. İzlemeye devam edin, varsa geçici bir önlem uygulayın.",
    "FIX_UNKNOWN": "Düzeltme bilgisi güvenilir şekilde belirlenemedi (ekosistem veya sürüm formatı desteklenmiyor olabilir).",
    "WONT_FIX": "Yayıncı bu zafiyeti düzeltmeyeceğini belirtmiş.",
    "CONSTRAINT_BLOCKED": "Düzeltilmiş sürüm var ama mevcut sürüm kısıtlamaları (ör. major sürüm atlaması) nedeniyle otomatik önerilemiyor.",
    "WORKAROUND": "Resmi bir yama yok ama bilinen bir geçici çözüm (workaround) var.",
}


def fix_status_label(status: object, fix_version: object = None) -> Markup:
    """fix_status enum'unu (core.models.Finding.fix_status) gelistirici icin
    anlamli, tooltip'li bir rozete cevirir. "NO_FIX_YET" ile "FIX_UNKNOWN"
    bilerek farkli renk/metinle gosterilir -- biri "henuz yayinlanmadi",
    digeri "biz bilmiyoruz" demek, ikisi ayni sey degil."""
    if not status:
        return Markup('<span class="muted">-</span>')
    key = str(status)
    css_class, label = _FIX_STATUS_STYLE.get(key, ("badge-neutral", key))
    tooltip = _FIX_STATUS_TOOLTIP.get(key, "")
    text = escape(label)
    if key == "PATCH_AVAILABLE" and fix_version:
        text = Markup(f"{escape(label)}: {escape(fix_version)}")
        tooltip = f"{tooltip} {fix_version} sürümüne güncelleyin."
    return Markup(f'<span class="badge {css_class}" title="{escape(tooltip)}">{text}</span>')


templates.env.filters["fix_status_label"] = fix_status_label

# EPSS (Exploit Prediction Scoring System): bir CVE'nin onumuzdeki 30 gunde
# gercekten istismar edilme olasiligi tahmini. DB'de zaten toplanıyordu
# (core.models.Finding.epss_score) ama panelde hic gosterilmiyordu --
# KEV (zaten sömürülüyor) ile EPSS (sömürülme olasılığı) birlikte,
# CVSS'in (teorik şiddet) yanına, "gerçekten önemli mi" sorusuna somut bir
# sinyal daha ekliyor.
def epss_badge(score: object) -> Markup:
    if score is None or score == "":
        return Markup("")
    try:
        numeric = float(score)
    except (TypeError, ValueError):
        return Markup("")
    if numeric >= 0.10:
        css_class, label = "badge-danger", "Yüksek"
    elif numeric >= 0.01:
        css_class, label = "badge-warning", "Orta"
    else:
        css_class, label = "badge-neutral", "Düşük"
    pct = f"{numeric * 100:.1f}".replace(".", ",")
    tooltip = (
        f"EPSS %{pct}: önümüzdeki 30 gün içinde gerçekten istismar edilme olasılığı tahmini "
        f"(first.org). {label} olasılık."
    )
    return Markup(f'<span class="badge {css_class}" title="{escape(tooltip)}">EPSS {label} %{pct}</span>')


templates.env.filters["epss_badge"] = epss_badge


def timestamp(value: object) -> Markup:
    """Tarih/saat gosterimi: `2026-11-11 18:08:58`.

    Kullanici karari (2026-11-11): mikrosaniye ve saat dilimi eki
    GOSTERILMEZ -- `2026-11-11 18:08:58.390890+00:00` gibi bir deger
    tablolarda gereksiz yer kapliyor ve okumayi zorlastiriyordu. Degerler
    DB'de saat dilimi bilgili (UTC) tutulmaya DEVAM eder; kayip yasanmasin
    diye tam ISO deger `title` attribute'unda korunur (uzerine gelince
    gorunur) -- audit/denetim icin hassasiyet kaybolmaz.
    """
    if value is None or value == "":
        return Markup('<span class="muted">-</span>')
    if isinstance(value, dt.datetime):
        short, full = value.strftime("%Y-%m-%d %H:%M:%S"), value.isoformat()
    elif isinstance(value, dt.date):
        short, full = value.strftime("%Y-%m-%d"), value.isoformat()
    else:
        # Beklenmeyen bir tip (ör. zaten string'e cevrilmis bir deger) --
        # sessizce bozmak yerine oldugu gibi, escape edilerek gosterilir.
        return Markup(f'<span class="ts">{escape(str(value))}</span>')
    return Markup(f'<span class="ts" title="{escape(full)}">{escape(short)}</span>')


templates.env.filters["ts"] = timestamp


def age_label(seconds: object) -> str:
    """Saniyeyi okunur sureye cevirir: 45 sn, 3 dk, 5 sa, 2 gün. None -> '-'."""
    if seconds is None:
        return "-"
    value = max(int(float(seconds)), 0)  # type: ignore[arg-type]
    if value < 90:
        return f"{value} sn"
    if value < 90 * 60:
        return f"{round(value / 60)} dk"
    if value < 48 * 3600:
        return f"{round(value / 3600)} sa"
    return f"{round(value / 86400)} gün"


templates.env.filters["age"] = age_label


def format_number(value: object) -> str:
    """Buyuk tam sayilari TR okunurluguyle gosterir: 3886 -> "3.886". Sayi
    degilse (ör. zaten "-" veya bos) oldugu gibi doner -- stat kutulari ve
    donut merkezleri bazen sayi olmayan bir yer tutucu da alabiliyor."""
    try:
        return f"{int(value):,}".replace(",", ".")
    except (TypeError, ValueError):
        return str(value)


templates.env.filters["num"] = format_number

_RUNTIME_REASONS = {
    "kubernetes_or_cri": "Kubernetes / CRI-O kurulu: bu container'lar listelenmez ve taranmaz",
    "podman_rootless_invisible": "Podman: rootless container'lar görünmez",
    "containerd_without_docker": "Docker olmadan containerd: container'lar listelenmez",
}
templates.env.filters["runtime_reason"] = lambda code: _RUNTIME_REASONS.get(str(code), str(code))

_settings = load_settings()


def get_db() -> Iterator[DbSession]:
    with session_scope() as session:
        yield session


def get_current_user(request: Request, db: DbSession = Depends(get_db)) -> Optional[User]:
    token = request.cookies.get(SESSION_COOKIE_NAME)
    return get_session_user(db, token)


def require_user(user: Optional[User] = Depends(get_current_user)) -> User:
    """Girisi zorunlu kilar. 401 -- app/main.py'deki exception handler
    HTML isteklerinde /login'e yonlendirir, API/JSON isteklerinde duz 401
    doner."""
    if user is None:
        raise HTTPException(status_code=401, detail="login_required")
    return user


def require_admin(user: User = Depends(require_user)) -> User:
    """master_prompt.md 5 RBAC: durum degisikligi/token/secret rotasyonu
    gibi islemler SADECE admin'e acik."""
    if user.role != "admin":
        raise HTTPException(status_code=403, detail="admin_required")
    return user


def get_repo_names(db: DbSession, repo_ids: list[int]) -> dict[int, str]:
    if not repo_ids:
        return {}
    rows = db.execute(
        select(Repository.github_repo_id, Repository.full_name).where(Repository.github_repo_id.in_(repo_ids))
    ).all()
    return {row[0]: row[1] for row in rows}


def render_page(
    request: Request, name: str, context: dict, *, user: Optional[User] = None, status_code: int = 200
) -> Response:
    """Her HTML sayfasi icin ortak render yolu: csrf cookie/token'i
    garanti eder (base.html'deki logout formu dahil HER form bunu
    kullanir) ve `user`'i context'e ekler (nav/RBAC gorunurlugu icin)."""
    csrf_token, is_new = ensure_csrf_token(request)
    full_context = {"user": user, "csrf_token": csrf_token, **context}
    response = templates.TemplateResponse(request, name, full_context, status_code=status_code)
    if is_new:
        set_csrf_cookie(response, csrf_token, cookie_secure=_settings.session_cookie_secure)
    return response
