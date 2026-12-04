"""RHEL KAPISI (sartname §5): RHEL eslestirmesi kodlidir ama gercek RHEL lab dogrulamasi onaylanana kadar
prod sunucularda KAPALIDIR. Kapi yalniz ops config'idir (`RHEL_VALIDATED`, varsayilan false); panelden
degistirilemez. Non-prod (lab) sunucularda eslestirme calisir ve sonuclar 'dogrulanmadi' etiketlenir."""

from __future__ import annotations

from typing import Optional

REASON_RHEL_NOT_VALIDATED = "RHEL_NOT_VALIDATED"


def rhel_blocked(os_id: Optional[str], environment: str, validated: bool) -> bool:
    # 'prod' disindaki her deger (yalniz 'nonprod' mumkun) acik; bilinmeyen deger kapali tarafta kalir.
    return os_id == "rhel" and environment != "nonprod" and not validated


def rhel_unverified(os_id: Optional[str], validated: bool) -> bool:
    return os_id == "rhel" and not validated
