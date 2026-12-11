"""Arayuz dili (TR / EN), 2026-12-06 kullanici karari.

Kaynak dil TURKCE: sablon ve koddaki metinlerin kendisi mesaj kimligidir (msgid);
`app/locale/en.json` bu metinlerin Ingilizce karsiliklarini tutar. Bir karsilik yoksa
metin Turkce gosterilir (eksik ceviri sayfayi bozmaz; tests/unit/test_i18n_catalog.py
eksikleri yakalar).

Dil `lang` cerezinden okunur (varsayilan tr) ve istek boyunca bir contextvar'da tutulur
(LanguageMiddleware). Boylece hem sablonlar hem de route'larin urettigi hata/flash
mesajlari ayni dili kullanir.

Kullanim:
  * Sablonda sabit metin    : {{ _("Bulgular") }}  /  {% trans n=x %}{{ n }} bulgu{% endtrans %}
    (jinja2.ext.i18n "newstyle": `_()` her zaman %-bicimlenir, metindeki tek "%" icin "%%" yaz)
  * Sablonda dinamik etiket : {{ tr(etiket) }}  (Python sabitlerinden gelen, bicimlenmeyen metin)
  * Python'da               : from app.i18n import gettext as _ ;  _("Kullanıcı adı veya parola hatalı.")
  * Modul seviyesi sabitler : N_("...") ile isaretlenir (cikarim icin), kullanim aninda _()/tr() ile cevrilir.

Kapsam disi (bilincli): Teams/e-posta bildirimleri ve gunluk ozet, CSV/JSON disa aktarim
kolon adlari, ham veri degerleri (paket adi, CVE kimligi, hata metni)."""

from __future__ import annotations

import contextvars
import json
from http.cookies import SimpleCookie
from pathlib import Path
from typing import Any, Dict, Optional, Union

SUPPORTED = ("tr", "en")
DEFAULT_LANG = "tr"
LANG_COOKIE = "lang"
LANG_NAMES = {"tr": "Türkçe", "en": "English"}

_CATALOG_PATH = Path(__file__).resolve().parent / "locale" / "en.json"
_current: contextvars.ContextVar[str] = contextvars.ContextVar("ui_lang", default=DEFAULT_LANG)
_catalog: Optional[Dict[str, Union[str, list]]] = None


def _en() -> Dict[str, Union[str, list]]:
    global _catalog
    if _catalog is None:
        _catalog = json.loads(_CATALOG_PATH.read_text(encoding="utf-8")) if _CATALOG_PATH.exists() else {}
    return _catalog


def normalize(lang: Optional[str]) -> str:
    return lang if lang in SUPPORTED else DEFAULT_LANG


def current_lang() -> str:
    return _current.get()


def set_lang(lang: Optional[str]) -> contextvars.Token:
    return _current.set(normalize(lang))


def reset_lang(token: contextvars.Token) -> None:
    _current.reset(token)


def gettext(message: str) -> str:
    if _current.get() != "en":
        return message
    value = _en().get(message)
    if isinstance(value, list):
        value = value[0] if value else None
    return value or message


def ngettext(singular: str, plural: str, n: int) -> str:
    """Turkcede tekil/cogul genelde ayni yazilir; Ingilizce karsilik [tekil, cogul] listesi olabilir."""
    if _current.get() != "en":
        return singular if n == 1 else plural
    value = _en().get(singular)
    if isinstance(value, list) and len(value) >= 2:
        return value[0] if n == 1 else value[1]
    if isinstance(value, str) and value:
        return value
    return singular if n == 1 else plural


def N_(message: str) -> str:
    """Yalniz isaretleyici: modul seviyesindeki sabit metinleri ceviri cikarimina dahil eder;
    ceviri kullanim aninda gettext/tr ile yapilir."""
    return message


def lang_from_cookie_header(header: str) -> str:
    if not header:
        return DEFAULT_LANG
    cookie: SimpleCookie = SimpleCookie()
    try:
        cookie.load(header)
    except Exception:  # bozuk cerez basligi dili etkilememeli
        return DEFAULT_LANG
    morsel = cookie.get(LANG_COOKIE)
    return normalize(morsel.value if morsel else None)


class LanguageMiddleware:
    """Saf ASGI middleware: istegin `lang` cerezini contextvar'a koyar. En distaki middleware
    olarak eklenir; alt katmanlar (BaseHTTPMiddleware gorevleri, threadpool'daki sync route'lar)
    contextvar kopyasini miras alir."""

    def __init__(self, app: Any) -> None:
        self.app = app

    async def __call__(self, scope: dict, receive: Any, send: Any) -> None:
        if scope.get("type") != "http":
            await self.app(scope, receive, send)
            return
        header = ""
        for key, value in scope.get("headers") or []:
            if key == b"cookie":
                header = value.decode("latin-1")
                break
        token = set_lang(lang_from_cookie_header(header))
        try:
            await self.app(scope, receive, send)
        finally:
            reset_lang(token)


def safe_next(target: Optional[str]) -> str:
    """Dil degisiminden sonra donulecek yer: yalniz uygulama ici goreli yol (acik yonlendirme yok)."""
    if not target or not target.startswith("/") or target.startswith("//") or "\\" in target:
        return "/"
    if any(ord(ch) < 32 or ord(ch) == 127 for ch in target):
        return "/"
    return target


def install(env: Any) -> None:
    """Jinja ortamina i18n eklentisini ve yardimcilari kurar."""
    env.add_extension("jinja2.ext.i18n")
    env.install_gettext_callables(gettext, ngettext, newstyle=True)
    env.globals["tr"] = gettext
    env.globals["current_lang"] = current_lang
    env.globals["LANG_NAMES"] = LANG_NAMES
