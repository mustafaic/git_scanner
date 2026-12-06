"""core/notifications.py testleri -- karar mantigi + SMTP gonderimi (mock'lu,
kullanici karari: gercek bir test SMTP sunucusu bu oturumda kurulmadi).
`record_and_maybe_send` (idempotent DB yazimi) gercek Postgres gerektirir,
bkz. tests/integration/test_app_panel_postgres.py (Asama 4 part 3)."""

import sys
from pathlib import Path
from unittest.mock import MagicMock, patch

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from core.notifications import (  # noqa: E402
    SmtpSettings,
    build_minimal_teams_text,
    parse_domains,
    send_email,
    smtp_from_config,
    split_recipients,
    send_teams_message,
    should_notify_critical_sca,
    should_notify_new_secret,
)


def test_baseline_secret_never_notifies():
    assert should_notify_new_secret(is_baseline=True) is False


def test_non_baseline_secret_always_notifies():
    assert should_notify_new_secret(is_baseline=False) is True


def test_baseline_sca_finding_never_notifies_even_if_kev():
    assert should_notify_critical_sca(kev=True, cvss_score=10.0, is_baseline=True) is False


def test_kev_sca_finding_notifies_regardless_of_cvss():
    assert should_notify_critical_sca(kev=True, cvss_score=None, is_baseline=False) is True


def test_high_cvss_sca_finding_notifies():
    assert should_notify_critical_sca(kev=False, cvss_score=9.5, is_baseline=False) is True


def test_moderate_cvss_sca_finding_does_not_notify_immediately():
    assert should_notify_critical_sca(kev=False, cvss_score=7.0, is_baseline=False) is False


def test_custom_critical_threshold_is_respected():
    assert should_notify_critical_sca(kev=False, cvss_score=7.5, is_baseline=False, critical_cvss_threshold=7.0) is True


def test_no_severity_data_does_not_notify():
    assert should_notify_critical_sca(kev=False, cvss_score=None, is_baseline=False) is False


def test_send_email_uses_starttls_and_login_when_credentials_present():
    # NOT: parola degerleri her testte benzersiz/uzun secilir -- register_secret
    # SURECIN TAMAMI icin GLOBAL bir maskeleme listesi tutar (core/logging_setup.py),
    # kisa/ortak bir deger (ör. "p") baska bir testteki metni de yanlislikla
    # redakte edip o testi kirabilir.
    settings = SmtpSettings(host="smtp.example.internal", port=587, use_tls=True, from_address="scanner@internal", username="smtp-user", password="unit-test-smtp-password-001")
    with patch("core.notifications.smtplib.SMTP") as mock_smtp:
        client = MagicMock()
        mock_smtp.return_value.__enter__.return_value = client
        send_email(settings, "owner@internal", "subject", "body")
        mock_smtp.assert_called_once_with("smtp.example.internal", 587, timeout=15)
        client.starttls.assert_called_once()
        client.login.assert_called_once_with("smtp-user", "unit-test-smtp-password-001")
        client.send_message.assert_called_once()


def test_send_email_skips_login_without_credentials():
    settings = SmtpSettings(host="smtp.example.internal", port=25, use_tls=False, from_address="scanner@internal")
    with patch("core.notifications.smtplib.SMTP") as mock_smtp:
        client = MagicMock()
        mock_smtp.return_value.__enter__.return_value = client
        send_email(settings, "owner@internal", "subject", "body")
        client.starttls.assert_not_called()
        client.login.assert_not_called()
        client.send_message.assert_called_once()


def test_send_email_password_is_registered_for_log_redaction():
    from core import logging_setup

    settings = SmtpSettings(host="h", port=25, use_tls=True, from_address="f", username="u", password="SuperSecretSmtpPw123")
    with patch("core.notifications.smtplib.SMTP") as mock_smtp:
        client = MagicMock()
        mock_smtp.return_value.__enter__.return_value = client
        send_email(settings, "owner@internal", "subject", "body")
    assert logging_setup._redact("password=SuperSecretSmtpPw123") == "password=***REDACTED***"


def test_tls_always_verifies_the_server_certificate():
    import ssl

    settings = SmtpSettings(host="smtp.corp.example", port=587, use_tls=True, from_address="scanner@corp.example")
    with patch("core.notifications.smtplib.SMTP") as mock_smtp:
        client = MagicMock()
        mock_smtp.return_value.__enter__.return_value = client
        send_email(settings, "owner@corp.example", "s", "b")
    context = client.starttls.call_args.kwargs["context"]
    assert context.verify_mode == ssl.CERT_REQUIRED and context.check_hostname is True
    message = client.send_message.call_args[0][0]
    assert message["Date"] and message["Message-ID"].endswith("@corp.example>")


def test_implicit_tls_uses_smtp_ssl_with_verification_and_no_starttls():
    import ssl

    settings = SmtpSettings(host="smtp.corp.example", port=465, use_tls=True, from_address="s@corp.example", implicit_tls=True)
    with patch("core.notifications.smtplib.SMTP_SSL") as mock_ssl, patch("core.notifications.smtplib.SMTP") as plain:
        client = MagicMock()
        mock_ssl.return_value.__enter__.return_value = client
        send_email(settings, "owner@corp.example", "s", "b")
    plain.assert_not_called()
    client.starttls.assert_not_called()
    assert mock_ssl.call_args.kwargs["context"].verify_mode == ssl.CERT_REQUIRED


def test_password_is_never_sent_without_tls():
    settings = SmtpSettings(host="h", port=25, use_tls=False, from_address="s@corp.example", username="u",
                            password="unit-test-smtp-password-002")
    with patch("core.notifications.smtplib.SMTP") as mock_smtp, pytest.raises(ValueError, match="without_tls"):
        send_email(settings, "owner@corp.example", "s", "b")
    mock_smtp.assert_not_called()


def test_recipients_are_limited_to_configured_domains():
    domains = parse_domains(" Corp.Example , alt.corp.example ")
    allowed, rejected = split_recipients(
        ["a@corp.example", "b@ALT.corp.example", "c@gmail.com", "d@evil-corp.example", "e@corp.example.evil.com",
         "f@x.corp.example", "Ad <g@corp.example>", "h@corp.example\r\nBcc: x@gmail.com", "i@gmail.com@corp.example", ""],
        domains)
    assert allowed == ["a@corp.example", "b@ALT.corp.example"] and len(rejected) == 8
    assert split_recipients(["a@corp.example"], parse_domains("")) == ([], ["a@corp.example"])


def test_smtp_config_reads_password_file_and_fails_closed(tmp_path):
    from core.config import Settings

    base = dict(database_url="postgresql://unused", smtp_host="smtp.corp.example", smtp_from_address="s@corp.example")
    secret = tmp_path / "smtp_password"
    secret.write_text("unit-test-smtp-password-003\n", encoding="utf-8")
    built = smtp_from_config(Settings(**base, smtp_username="u", smtp_password_file=str(secret), smtp_password="env-ignored"))
    assert built.password == "unit-test-smtp-password-003"
    assert smtp_from_config(Settings(**base, smtp_username="u", smtp_password_file=str(tmp_path / "yok"))) is None
    assert smtp_from_config(Settings(**base, smtp_username="u")) is None
    assert smtp_from_config(Settings(**{**base, "smtp_host": ""})) is None
    assert smtp_from_config(Settings(**base)).username is None


def test_compose_wires_smtp_to_orchestrator_without_a_plaintext_password():
    from pathlib import Path

    compose = (Path(__file__).resolve().parents[2] / "deploy" / "docker-compose.yml").read_text(encoding="utf-8")
    orchestrator = compose.split("\n  orchestrator:\n", 1)[1].split("\n  worker:\n", 1)[0]
    for name in ("SMTP_HOST", "SMTP_PORT", "SMTP_USE_TLS", "SMTP_IMPLICIT_TLS", "SMTP_CA_FILE", "SMTP_USERNAME",
                 "SMTP_PASSWORD_FILE", "SMTP_FROM_ADDRESS", "SMTP_ALLOWED_RECIPIENT_DOMAINS"):
        assert f"{name}:" in orchestrator, name
    assert "SMTP_PASSWORD:" not in compose
    app = compose.split("\n  app:\n", 1)[1].split("\n  watchdog:\n", 1)[0]
    assert "SMTP_ALLOWED_RECIPIENT_DOMAINS:" in app and "SMTP_PASSWORD_FILE:" not in app


def test_send_teams_message_posts_messagecard_payload():
    with patch("core.notifications.httpx.Client") as mock_client_cls:
        client = MagicMock()
        mock_client_cls.return_value.__enter__.return_value = client
        response = MagicMock()
        client.post.return_value = response
        send_teams_message("https://contoso.webhook.office.com/webhookb2/unit-test-token", "title", "text")
        client.post.assert_called_once()
        url, kwargs = client.post.call_args[0][0], client.post.call_args[1]
        assert url == "https://contoso.webhook.office.com/webhookb2/unit-test-token"
        assert kwargs["json"]["@type"] == "MessageCard"
        assert kwargs["json"]["title"] == "title"
        assert kwargs["json"]["text"] == "text"
        response.raise_for_status.assert_called_once()


def test_send_teams_message_raises_on_http_error():
    import httpx

    with patch("core.notifications.httpx.Client") as mock_client_cls:
        client = MagicMock()
        mock_client_cls.return_value.__enter__.return_value = client
        response = MagicMock()
        response.raise_for_status.side_effect = httpx.HTTPStatusError("bad", request=MagicMock(), response=MagicMock())
        client.post.return_value = response
        with pytest.raises(httpx.HTTPStatusError):
            send_teams_message("https://contoso.webhook.office.com/webhookb2/unit-test-token-2", "t", "x")


def test_send_teams_message_webhook_url_is_registered_for_log_redaction():
    from core import logging_setup

    with patch("core.notifications.httpx.Client") as mock_client_cls:
        client = MagicMock()
        mock_client_cls.return_value.__enter__.return_value = client
        send_teams_message("https://contoso.webhook.office.com/webhookb2/unit-test-secret-token-3", "t", "x")
    assert "unit-test-secret-token-3" not in logging_setup._redact(
        "https://contoso.webhook.office.com/webhookb2/unit-test-secret-token-3"
    )


def test_send_teams_message_suppresses_httpx_request_log_leak(caplog):
    """Regresyon testi: httpx, istek URL'sini loglarken yeniden serilestirir
    (ör. varsayilan :443 portunu dusurur) -- register_secret'teki metin
    eslesmesi bu durumda TUTMAZ ve webhook imzasi DUZ METIN sizar (gercek
    bir Power Automate webhook'una karsi ampirik olarak bulundu). send_teams_message
    bu yuzden httpx/httpcore'un istek logunu CAGRI SIRASINDA komple
    susturmali -- bu test gercek bir httpx.Client + MockTransport ile (tam
    httpx logging makinesini calistirarak, mock'lamadan) dogrular."""
    import logging

    import httpx

    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, json={"ok": True})

    real_client_cls = httpx.Client

    def client_factory(*args, **kwargs):
        return real_client_cls(transport=httpx.MockTransport(handler))

    secret_token = "super-secret-webhook-signature-xyz-789"
    url_with_default_port = f"https://contoso.webhook.office.com:443/webhookb2/{secret_token}"

    httpx_logger = logging.getLogger("httpx")
    original_level = httpx_logger.level
    httpx_logger.setLevel(logging.INFO)
    try:
        with caplog.at_level(logging.INFO, logger="httpx"):
            with patch("core.notifications.httpx.Client", side_effect=client_factory):
                send_teams_message(url_with_default_port, "t", "x")
        assert not any(secret_token in record.getMessage() for record in caplog.records), (
            "webhook URL'si httpx'in kendi istek loguna sizdi"
        )
        assert httpx_logger.level == logging.INFO  # cagri sonrasi onceki seviyeye geri donmeli
    finally:
        httpx_logger.setLevel(original_level)


def test_build_minimal_teams_text_never_includes_package_or_cve_details():
    """docs/THREAT_MODEL.md madde 9: Teams icerigi SADECE minimal olmali --
    bu fonksiyon finding/secret nesnesini parametre olarak bile almaz, bu
    yuzden yanlislikla detay sizdirmasi yapisal olarak imkansiz."""
    from core.notifications import EVENT_CRITICAL_SCA_FINDING, EVENT_NEW_SECRET_FINDING

    result = build_minimal_teams_text(EVENT_CRITICAL_SCA_FINDING)
    assert "title" in result and "text" in result
    assert "lodash" not in result["text"]  # ornek paket adi asla gecmemeli

    result2 = build_minimal_teams_text(EVENT_NEW_SECRET_FINDING, panel_base_url="https://scanner.internal")
    assert "https://scanner.internal/secrets" in result2["text"]


def test_daily_digest_is_one_simple_message_with_counts_period_and_scanned_sources():
    """master_prompt.md 6: 'Bulgu basina mesaj yok, konsolide'; yalniz CVSS >= 7. 2026-12-06: rapor zamani,
    kapsanan donem ve taranan kaynak SAYILARI da metinde (Teams'e de gider: isim yok, yalniz sayi)."""
    import datetime as dt

    from core.digest import build_digest

    now = dt.datetime(2026, 1, 1, 6, 0, tzinfo=dt.timezone.utc)
    counts = {"repos": {"closed": 3, "open": 12, "new": 2, "fix_published": 1}, "images": None,
              "servers": {"closed": 0, "open": 40, "new": 0, "fix_published": 0},
              "scanned": {"repos": {"scanned": 9, "total": 10, "last": now - dt.timedelta(minutes=20)},
                          "servers": {"scanned": 5, "total": 6, "last": None}},
              "not_scanned": {"repo_scans": 0}, "since": now - dt.timedelta(hours=24), "now": now, "scope": "patchable"}
    result = build_digest(counts, panel_url="https://scanner.internal/", tz_name="Europe/Istanbul")
    assert result["subject"] == "Günlük güvenlik özeti (2026-01-01)"
    assert result["body"].splitlines() == [
        "Rapor zamanı: 01.01.2026 09:00 (Türkiye saati)",
        "Kapsanan dönem: 31.12.2025 09:00 – 01.01.2026 09:00",
        "Kapsam: CVSS 7 ve üzeri, yaması yayımlanmış açıklar.",
        "", "Taranan kaynaklar (dönem içinde)",
        "  Repolar: 9 / 10 tarandı · son: 01.01.2026 08:40",
        "  Sunucular: 5 / 6 toplandı",
        "", "Repolar", "  Hâlâ açık: 12", "  Yeni: 2", "  Kapanan: 3", "  Yaması yeni yayımlanan: 1",
        "", "Sunucular", "  Hâlâ açık: 40", "  Yeni: 0", "  Kapanan: 0",
        "", "Panel: https://scanner.internal/"]
    assert "Docker" not in result["body"] and "Taranamadı" not in result["body"]  # kapali kategori ve bos uyari yok


def test_digest_list_cells_cannot_break_the_table_and_show_cve_first():
    from types import SimpleNamespace as F

    from core.digest_report import _fix, _ids, cell

    assert cell("a|b\nc`d") == "a\\|b c'd"
    assert cell(None) == "-" and len(cell("x" * 500)) == 120
    assert _ids(F(ids=["GHSA-a", "PYSEC-1", "CVE-2024-1"])) == ("CVE-2024-1", "GHSA-a, PYSEC-1")
    assert _ids(F(ids=["GHSA-b"])) == ("GHSA-b", "")
    assert _fix(F(fix_status="PATCH_AVAILABLE", fix_version="1.2.3")) == "1.2.3"
    assert _fix(F(fix_status="NO_FIX_YET", fix_version=None)) == "henüz yok"


def test_digest_counts_one_vulnerability_once_across_advisory_databases():
    import datetime as dt
    from types import SimpleNamespace as F

    from core.digest import dedupe_items

    since = dt.datetime(2026, 12, 5, tzinfo=dt.timezone.utc)

    def f(id_, vid, aliases, score=9.8, pkg="litellm", fix="NO_FIX_YET", fv=None, kev=False):
        return F(id=id_, repo_id=1, lockfile_path="requirements.txt", ecosystem="PyPI", package_name=pkg, version="1.0",
                 canonical_vulnerability_id=vid, aliases=aliases, severity_cvss_score=score, kev=kev, fix_status=fix,
                 fix_version=fv, first_seen_at=dt.datetime(2026, 12, 6), resolved_at=None)

    rows = [f(1, "GHSA-a", ["CVE-1", "PYSEC-1"], score=9.0), f(2, "PYSEC-1", ["CVE-1", "GHSA-a"], kev=True,
            fix="PATCH_AVAILABLE", fv="1.2"), f(3, "GHSA-b", ["CVE-2"]), f(4, "CVE-1", [], pkg="other")]
    items = dedupe_items("repos", rows, since, fix_ids={2})
    assert len(items) == 3, "GHSA-a ve PYSEC-1 ayni zafiyet (CVE-1): bir kez sayilir; baska paketteki CVE-1 ayri"
    merged = next(i for i in items if "GHSA-a" in i.ids)
    assert merged.ids[0] == "PYSEC-1" and set(merged.ids) == {"GHSA-a", "PYSEC-1", "CVE-1"}
    assert merged.kev and merged.cvss == 9.8 and merged.fix_version == "1.2" and merged.fix_published and merged.new
    # Bir Debian duyurusu (DSA) birden cok CVE'yi kapsar: ortak DSA kimligi FARKLI CVE'leri birlestirmez.
    dsa = [f(5, "CVE-7", ["DSA-1"], pkg="ffmpeg"), f(6, "CVE-8", ["DSA-1"], pkg="ffmpeg")]
    assert len(dedupe_items("repos", dsa, since, fix_ids=set())) == 2


def test_old_md_email_format_reads_as_digest_plus_list(monkeypatch):
    import core.settings_store as store

    monkeypatch.setattr(store, "get_setting", lambda session, key, default=None: {"scope": "all", "email_format": "md"})
    assert store.notification_rules(None)["email_format"] == "both"


def test_patchable_scope_filters_only_findings_without_a_patch():
    from core.notifications import SmtpSettings, TeamsSettings, wants_fix

    assert wants_fix("all", "NO_FIX_YET") and wants_fix("patchable", "PATCH_AVAILABLE")
    assert not wants_fix("patchable", "NO_FIX_YET") and not wants_fix("patchable", None)
    smtp = SmtpSettings(host="h", port=25, use_tls=False, from_address="a@b", scope="patchable")
    assert not smtp.wants_fix("FIX_UNKNOWN")
    assert TeamsSettings(webhook_url="u", events={}).wants_fix("NO_FIX_YET")
