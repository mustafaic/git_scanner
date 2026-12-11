"""Otomatik sahip atama kurallari (core/owner_assignment.py, orchestrator/owner_sync.py) -- DB gerektirmez."""

from types import SimpleNamespace

from core.owner_assignment import clean_login, pick_candidates
from orchestrator.owner_sync import parse_contributors


def user(uid, name, active=True):
    return SimpleNamespace(id=uid, username=name, is_active=active)


USERS = {"ali": user(1, "ali"), "veli": user(2, "veli"), "ayse": user(3, "ayse"), "eski": user(4, "eski", active=False)}


def pick(rows, **kw):
    kw.setdefault("min_commits", 5)
    kw.setdefault("fallback", True)
    return [(c.login, c.user.username) for c in pick_candidates(rows, USERS, **kw)]


def test_top_committer_becomes_the_owner():
    assert pick([("Ali", 120), ("veli", 30)]) == [("Ali", "ali")], "login buyuk/kucuk harf ayrimsiz eslenir"


def test_unmapped_leader_falls_back_to_next_mapped_person_or_stays_unassigned():
    rows = [("ex-employee", 500), ("veli", 40), ("ayse", 3)]
    assert pick(rows) == [("veli", "veli")]
    assert pick(rows, fallback=False) == []


def test_inactive_account_never_becomes_owner():
    assert pick([("eski", 90), ("ayse", 20)]) == [("ayse", "ayse")]
    assert pick([("eski", 90), ("ayse", 20)], fallback=False) == []


def test_minimum_commit_threshold_applies_to_the_owner():
    assert pick([("ali", 4), ("veli", 2)]) == []
    assert pick([("ali", 4)], min_commits=3) == [("ali", "ali")]


def test_tie_gives_every_tied_person_up_to_three():
    assert pick([("ali", 10), ("veli", 10), ("ayse", 10)]) == [("ali", "ali"), ("veli", "veli"), ("ayse", "ayse")]
    assert pick([("ali", 10), ("veli", 10), ("ayse", 9)]) == [("ali", "ali"), ("veli", "veli")]


def test_current_owner_is_kept_while_within_80_percent_of_the_leader():
    rows = [("veli", 100), ("ali", 85)]
    assert pick(rows) == [("veli", "veli")], "mevcut sahip yok: lider"
    assert pick(rows, current_auto_ids=[1]) == [("ali", "ali")], "ali %85: sallanma yok, sahip degismez"
    assert pick([("veli", 100), ("ali", 70)], current_auto_ids=[1]) == [("veli", "veli")], "ali %70: lider devralir"


def test_login_cleaning_accepts_profile_urls_and_rejects_garbage():
    assert clean_login("  @Ali-Yilmaz ") == ("Ali-Yilmaz", None)
    assert clean_login("https://github.com/ali-yilmaz/") == ("ali-yilmaz", None)
    assert clean_login("") == (None, None) and clean_login(None) == (None, None)
    for bad in ("ali yilmaz", "-ali", "ali-", "a--b", "ali/../x", "<script>"):
        login, error = clean_login(bad)
        assert login is None and error, bad


def test_contributor_payload_drops_bots_anonymous_and_bad_rows():
    payload = [
        {"login": "ali", "contributions": 12, "type": "User"},
        {"login": "dependabot[bot]", "contributions": 300, "type": "Bot"},
        {"login": "ci-user", "contributions": 50, "type": "Bot"},
        {"login": "veli", "contributions": 0, "type": "User"},
        {"name": "anon", "contributions": 9, "type": "Anonymous"},
        {"login": "ayse", "contributions": 30},
        "garbage", None,
    ]
    assert parse_contributors(payload) == [("ayse", 30), ("ali", 12)]
    assert parse_contributors({"message": "Not Found"}) == []
