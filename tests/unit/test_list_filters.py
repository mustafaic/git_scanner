"""app/list_filters.py: gorunum kurali, acik filtreler ve rozet kovalari (DB gerektirmez)."""

from app.list_filters import (
    DEFAULT_VIEW, INFRA_FIX_VALUES, SCA_FIX_VALUES, SourceFilter, parse_cvss, parse_filters, sev_bucket,
)
from app.list_sort import resolve_sort


def test_default_view_is_actionable_when_no_explicit_filter():
    state = parse_filters()
    assert DEFAULT_VIEW == "actionable"
    assert state.view == "actionable" and not state.view_explicit and not state.has_explicit


def test_explicit_filter_without_view_widens_to_all():
    # Rozete tiklayip "Henuz yama yok" secen kullanici varsayilan daraltmaya takilmamali.
    for kwargs in ({"fix": "NO_FIX_YET"}, {"sev": "low"}, {"kev": "1"}, {"q": "openssl"}):
        state = parse_filters(**kwargs)
        assert state.view == "all" and state.has_explicit, kwargs


def test_explicit_view_wins_and_combines_with_filters():
    state = parse_filters(view="actionable", q="openssl")
    assert state.view == "actionable" and state.view_explicit and state.q == "openssl"


def test_legacy_show_all_maps_to_view_all():
    state = parse_filters(show="all")
    assert state.view == "all" and state.view_explicit


def test_invalid_values_are_ignored():
    state = parse_filters(view="bogus", sev="extreme", fix="DROP TABLE", kev="maybe", q="   ")
    assert (state.view, state.sev, state.fix, state.kev, state.q) == ("actionable", "", "", "", "")


def test_fix_values_are_scoped_per_list():
    assert parse_filters(fix="WORKAROUND", fix_values=INFRA_FIX_VALUES).fix == ""
    assert parse_filters(fix="WORKAROUND", fix_values=SCA_FIX_VALUES).fix == "WORKAROUND"


def test_chips_describe_active_filters():
    chips = parse_filters(sev="ge7", fix="PATCH_AVAILABLE", kev="1", q="jq").chips
    assert [(c.param, c.value) for c in chips] == [
        ("sev", "7 ve üzeri"), ("fix", "Yama var"), ("kev", "aktif sömürülen"), ("q", "jq")]


def test_sev_bucket_matches_badge_thresholds():
    assert [sev_bucket(v) for v in (9.8, 9.0, 8.9, 7.0, 6.9, 4.0, 3.9, None, "x")] == [
        "critical", "critical", "high", "high", "medium", "medium", "low", "", ""]


# ---- 2026-12-11: CVSS alt siniri, KEV var/yok, yama var/yok, kaynak secimi, "sutun:yon" siralama ----

def test_cvss_threshold_parses_decimals_and_rejects_out_of_range():
    assert parse_cvss("7.5") == 7.5 and parse_cvss("7,5") == 7.5 and parse_cvss(" 8 ") == 8.0
    for bad in ("", "abc", "0", "-1", "10.1", None):
        assert parse_cvss(bad) is None, bad
    state = parse_filters(cvss="7.5")
    assert state.cvss == 7.5 and state.view == "all" and state.has_explicit
    assert [(c.param, c.value) for c in state.chips] == [("cvss", "≥ 7.5")]


def test_kev_is_tristate():
    assert parse_filters(kev="1").kev == "1"
    assert parse_filters(kev="0").kev == "0" and parse_filters(kev="0").has_explicit
    assert parse_filters(kev="").kev == ""
    assert [c.value for c in parse_filters(kev="0").chips] == ["listede değil"]


def test_patch_groups_are_accepted_for_every_list():
    for values in (INFRA_FIX_VALUES, SCA_FIX_VALUES):
        assert parse_filters(fix="PATCHED", fix_values=values).fix == "PATCHED"
        assert parse_filters(fix="UNPATCHED", fix_values=values).fix == "UNPATCHED"
    assert [c.value for c in parse_filters(fix="UNPATCHED").chips] == ["Yaması olmayanlar"]


def test_source_filter_accepts_only_known_options():
    ok = parse_filters(source=SourceFilter("repo", "Repo", "42", [("42", "acme/api"), ("7", "acme/web")]))
    assert ok.source.value == "42" and ok.has_explicit and ok.view == "all"
    assert [(c.param, c.value) for c in ok.chips] == [("repo", "acme/api")]
    assert ok.clear_params == {"sev": None, "fix": None, "kev": None, "q": None, "cvss": None, "repo": None}
    # Kapsam disi (listede olmayan) deger yok sayilir: baskasinin reposu URL'den secilemez.
    other = parse_filters(source=SourceFilter("repo", "Repo", "999", [("42", "acme/api")]))
    assert other.source.value == "" and not other.has_explicit


def test_sort_select_value_carries_direction():
    class Col:
        def asc(self):
            return self

        def desc(self):
            return self

        def nullslast(self):
            return "expr"

    columns = {"severity": Col()}
    assert resolve_sort(columns, "severity:asc", "desc")[:2] == ("severity", "asc")
    assert resolve_sort(columns, "severity", "desc")[:2] == ("severity", "desc")
    assert resolve_sort(columns, "bogus:asc", "asc") == ("", "desc", None)
