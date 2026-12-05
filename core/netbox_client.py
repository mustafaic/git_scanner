"""NetBox entegrasyonu (2026-12-05 kullanici karari): sirket NetBox kullaniyor, tum
sunucu verisi orada -- admin'in sunucu ekleme formunda NetBox'tan cihaz arayip ad/IP
onceden doldurabilmesi icin minimal bir REST istemcisi. NetBox SSH kimlik bilgisi
TUTMAZ: bu nedenle entegrasyon tek-tiklamla sunucu EKLEMEZ, sadece formu doldurur --
admin SSH kullanici/anahtar alanlarini elle tamamlar (core/backup_crypto.py ile ayni
"minimal, dogrulanabilir" prensip).

httpx kisa omurlu client deseni, kod tabanindaki diger dis HTTP cagrilariyla AYNI
(bkz. core/notifications.py)."""

from __future__ import annotations

from typing import Any, Optional

import httpx

from core.backup_crypto import InvalidToken, decrypt_bytes, load_fernet_key
from core.settings_store import DEFAULT_NETBOX, NETBOX_KEY, get_setting


class NetboxError(Exception):
    pass


def load_credentials(db: Any, settings: Any) -> Optional[tuple[str, str]]:
    """DB'deki (base_url, sifreli api_key) ayarini okur ve key'i cozer. Entegrasyon
    yapilandirilmamissa ya da anahtar cozulemiyorsa (dosya yok/degismis) None doner --
    cagiran bunu "NetBox kullanilamaz" olarak ele alir, hata firlatmaz."""
    netbox = {**DEFAULT_NETBOX, **(get_setting(db, NETBOX_KEY) or {})}
    base_url, token = netbox.get("base_url"), netbox.get("api_key_encrypted")
    if not base_url or not token or not settings.netbox_encryption_key_path:
        return None
    try:
        key = load_fernet_key(settings.netbox_encryption_key_path)
        api_key = decrypt_bytes(token.encode("ascii"), key).decode("utf-8")
    except (OSError, InvalidToken):
        return None
    return base_url, api_key


def _headers(api_key: str) -> dict:
    return {"Authorization": f"Token {api_key}", "Accept": "application/json"}


def check_connection(base_url: str, api_key: str, http_client: Optional[httpx.Client] = None) -> None:
    """Basit baglanti testi: /api/status/ 200 donmeli. Hata NetboxError olarak yukseltilir."""
    client = http_client or httpx.Client(timeout=10.0)
    try:
        response = client.get(f"{base_url.rstrip('/')}/api/status/", headers=_headers(api_key))
        response.raise_for_status()
    except httpx.HTTPError as exc:
        raise NetboxError(str(exc)) from exc
    finally:
        if http_client is None:
            client.close()


def list_devices(base_url: str, api_key: str, q: str = "", limit: int = 50, http_client: Optional[httpx.Client] = None) -> list[dict]:
    """NetBox DCIM cihaz listesi, basitlestirilmis alanlarla: id, name, ip, site, role, status."""
    client = http_client or httpx.Client(timeout=15.0)
    try:
        params = {"limit": limit}
        if q:
            params["q"] = q
        response = client.get(f"{base_url.rstrip('/')}/api/dcim/devices/", headers=_headers(api_key), params=params)
        response.raise_for_status()
        payload = response.json()
    except httpx.HTTPError as exc:
        raise NetboxError(str(exc)) from exc
    except ValueError as exc:  # JSON ayristirma hatasi
        raise NetboxError(f"NetBox gecersiz yanit dondu: {exc}") from exc
    finally:
        if http_client is None:
            client.close()
    out = []
    for device in payload.get("results") or []:
        primary_ip = device.get("primary_ip") or {}
        ip = str(primary_ip.get("address") or "").split("/")[0]
        out.append({
            "id": device.get("id"), "name": device.get("name") or f"device-{device.get('id')}",
            "ip": ip, "site": (device.get("site") or {}).get("name") or "-",
            "role": (device.get("role") or device.get("device_role") or {}).get("name") or "-",
            "status": (device.get("status") or {}).get("label") or "-",
        })
    return out
