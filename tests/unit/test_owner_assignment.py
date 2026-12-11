"""Otomatik sahip atama kurallari (core/owner_assignment.py, orchestrator/owner_sync.py) -- DB gerektirmez."""

from types import SimpleNamespace

from core.owner_assignment import clean_login, pick_candidates
from orchestrator.owner_sync import parse_contributors


def user(uid, name, active=True):
    return SimpleNamespace(id=uid, username=name, is_active=active)


USERS = {"ali": user(1, "ali"), "veli": user(2, "veli"), "ayse": user(3, "ayse"), "eski": user(4, "eski", active=False)}


def pick(rows, **kw):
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


def test_one_commit_is_enough():
    assert pick([("ali", 1)]) == [("ali", "ali")]
    assert pick([("ghost", 1), ("veli", 1)], fallback=False) == [("veli", "veli")]


def test_tie_gives_every_tied_person_up_to_three():
    assert pick([("ali", 10), ("veli", 10), ("ayse", 10)]) == [("ali", "ali"), ("veli", "veli"), ("ayse", "ayse")]
    assert pick([("ali", 10), ("veli", 10), ("ayse", 9)]) == [("ali", "ali"), ("veli", "veli")]


def test_even_a_one_commit_lead_counts():
    assert pick([("veli", 100), ("ali", 99)]) == [("veli", "veli")]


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


def test_sync_includes_contributors_after_first_page():
    import httpx
    from orchestrator.owner_sync import fetch_contributors

    def respond(request):
        assert request.url.host == "api.example"
        if request.url.params["page"] == "1":
            return httpx.Response(200, json=[{"login": f"member-{n}", "contributions": 110 - n} for n in range(100)],
                                  headers={"Link": '<https://api.example/contributors?page=2>; rel="next"'})
        return httpx.Response(200, json=[{"login": "last", "contributions": 1}])

    with httpx.Client(transport=httpx.MockTransport(respond)) as client:
        rows = fetch_contributors("https://api.example", "test", "team/repo", client)
    assert len(rows) == 101 and rows[-1] == ("last", 1)


def test_renamed_repo_retries_only_the_known_github_id_on_the_same_api():
    import httpx
    import pytest
    from orchestrator.owner_sync import fetch_contributors

    base = "https://api.example"
    expected = base + "/repositories/42/contributors"
    for target in (expected, base + "/repositories/43/contributors", "https://other.example/repositories/42/contributors"):
        calls = []

        def respond(request):
            calls.append(request.url)
            if len(calls) == 1:
                return httpx.Response(301, headers={"location": target + "?page=99"})
            assert request.url.params["page"] == "1"
            return httpx.Response(200, json=[{"login": "dev", "contributions": 4}])

        with httpx.Client(transport=httpx.MockTransport(respond), follow_redirects=True) as client:
            if target == expected:
                assert fetch_contributors(base, "test", "org/old", client, repo_id=42) == [("dev", 4)]
                assert len(calls) == 2 and calls[1].path == "/repositories/42/contributors"
            else:
                with pytest.raises(httpx.HTTPStatusError):
                    fetch_contributors(base, "test", "org/old", client, repo_id=42)
                assert len(calls) == 1
