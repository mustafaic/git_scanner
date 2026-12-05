"""Arayuz dili (app/i18n.py): Ingilizce sozluk eksiksiz mi, dil secimi ve yardimcilar dogru mu.

Sablonlardaki `_()` / `{% trans %}` metinleri Jinja'nin kendi cikaricisiyla, Python'daki
`_()` / `N_()` / `gettext()` cagrilari AST ile toplanir; HER biri app/locale/en.json'da
bos olmayan bir karsiliga sahip olmali (eksik ceviri Ingilizce arayuzde Turkce gorunurdu)."""

import ast
import json
from pathlib import Path

from jinja2 import Environment

from app import i18n

APP = Path(__file__).resolve().parents[2] / "app"
CATALOG = json.loads((APP / "locale" / "en.json").read_text(encoding="utf-8"))


def _template_msgids():
    env = Environment(extensions=["jinja2.ext.i18n"])
    found = {}
    for path in sorted((APP / "templates").glob("*.html")):
        for _line, _func, message in env.extract_translations(path.read_text(encoding="utf-8")):
            for msg in (message if isinstance(message, tuple) else (message,)):
                if msg:
                    found.setdefault(msg, path.name)
    return found


def _python_msgids():
    found = {}
    for path in sorted(APP.glob("*.py")):
        for node in ast.walk(ast.parse(path.read_text(encoding="utf-8"))):
            if (isinstance(node, ast.Call) and isinstance(node.func, ast.Name) and node.func.id in ("_", "N_", "gettext")
                    and node.args and isinstance(node.args[0], ast.Constant) and isinstance(node.args[0].value, str)):
                found.setdefault(node.args[0].value, path.name)
    return found


def test_every_template_message_has_an_english_translation():
    missing = {m: f for m, f in _template_msgids().items() if not CATALOG.get(m)}
    assert not missing, f"en.json'da eksik: {missing}"


def test_every_python_message_has_an_english_translation():
    missing = {m: f for m, f in _python_msgids().items() if not CATALOG.get(m)}
    assert not missing, f"en.json'da eksik: {missing}"


def test_format_placeholders_survive_translation():
    for key, value in CATALOG.items():
        for token in ("%(name)s", "%(host)s", "%(repo)s", "%(user)s", "%(label)s", "{n}", "{label}", "{source}", "{score}", "{pct}", "{version}", "{name}", "{rejected}", "{allowed}"):
            assert (token in key) == (token in value), (key, value, token)


def test_gettext_follows_current_language():
    token = i18n.set_lang("en")
    try:
        assert i18n.gettext("Bulgular") == "Findings"
        assert i18n.gettext("hic olmayan bir metin") == "hic olmayan bir metin"  # eksik -> Turkce kalir
    finally:
        i18n.reset_lang(token)
    assert i18n.gettext("Bulgular") == "Bulgular"  # varsayilan tr


def test_lang_cookie_parsing_and_normalization():
    assert i18n.lang_from_cookie_header("session_id=x; lang=en") == "en"
    assert i18n.lang_from_cookie_header("lang=de") == "tr"
    assert i18n.lang_from_cookie_header("") == "tr"
    assert i18n.lang_from_cookie_header("bozuk;;;=") in ("tr", "en")


def test_safe_next_only_allows_relative_paths():
    assert i18n.safe_next("/infra/servers?view=all") == "/infra/servers?view=all"
    for bad in ("https://evil.example", "//evil.example", "/\\evil", "", None, "/x\r\nSet-Cookie: a=b"):
        assert i18n.safe_next(bad) == "/"
