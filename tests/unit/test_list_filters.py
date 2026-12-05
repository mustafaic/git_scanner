"""app/list_filters.py: gorunum kurali, acik filtreler ve rozet kovalari (DB gerektirmez)."""

from app.list_filters import (
    DEFAULT_VIEW, INFRA_FIX_VALUES, SCA_FIX_VALUES, parse_filters, sev_bucket,
)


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
    assert (state.view, state.sev, state.fix, state.kev, state.q) == ("actionable", "", "", False, "")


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
