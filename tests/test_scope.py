import pytest

from hackerone_mcp.scope import TargetError, check_target, parse_asset, parse_target


def asset(identifier, eligible=True, asset_type="URL", bounty=True, **extra):
    return {"asset_identifier": identifier, "asset_type": asset_type,
            "eligible_for_submission": eligible, "eligible_for_bounty": bounty,
            **extra}


OPEN = {"submission_state": "open"}

SCOPES = [
    asset("*.acme.com", asset_type="WILDCARD", max_severity="critical"),
    asset("https://portal.acme.io"),
    asset("https://shop.acme.net/store/*"),
    asset("10.20.0.0/16", asset_type="CIDR"),
    asset("203.0.113.7", asset_type="IP_ADDRESS"),
    asset("blog.acme.com", eligible=False),
    asset("10.20.30.0/24", eligible=False, asset_type="CIDR"),
    asset("com.acme.app", asset_type="GOOGLE_PLAY_APP_ID"),
    asset("Anything on partner.example.org", asset_type="OTHER"),
]


def decide(target, scopes=SCOPES, program=OPEN):
    return check_target(target, scopes, program=program)


# ---------------------------------------------------------------- allow cases
@pytest.mark.parametrize("target", [
    "api.acme.com",
    "API.ACME.COM",
    "api.acme.com.",
    "deep.sub.api.acme.com",
    "https://api.acme.com/v1/users?id=1",
    "api.acme.com:8443",
    "wss://ws.acme.com/socket",
    "portal.acme.io",
    "https://portal.acme.io/login",
    "https://shop.acme.net/store/cart",
    "10.20.1.5",
    "http://10.20.1.5:8080/admin",
    "10.20.4.0/24",
    "203.0.113.7",
])
def test_in_scope_targets(target):
    result = decide(target)
    assert result["in_scope"] is True, result
    assert result["decision"] == "in_scope"
    assert result["matched_in_scope"]


# ----------------------------------------------------------------- deny cases
@pytest.mark.parametrize("target,decision", [
    ("acme.com", "no_match"),                    # wildcard does not cover apex
    ("evilacme.com", "no_match"),                # not a subdomain
    ("acme.com.evil.org", "no_match"),           # suffix trick
    ("api.acme.com.evil.org", "no_match"),
    ("apiXacme.com", "no_match"),                # dot is literal, not "any char"
    ("sub.portal.acme.io", "no_match"),          # plain host covers only itself
    ("acme.io", "no_match"),
    ("shop.acme.net", "no_match"),               # only /store/ is in scope
    ("https://shop.acme.net/admin", "no_match"),
    ("blog.acme.com", "out_of_scope"),           # out-of-scope beats wildcard
    ("https://blog.acme.com/post/1", "out_of_scope"),
    ("10.20.30.9", "out_of_scope"),              # excluded range inside in-scope range
    ("10.20.0.0/16", "out_of_scope"),            # range overlapping an excluded range
    ("10.21.0.1", "no_match"),
    ("10.0.0.0/8", "out_of_scope"),              # wider range that covers an excluded one
    ("10.21.0.0/16", "no_match"),                # range outside the in-scope range
    ("203.0.113.8", "no_match"),
    ("partner.example.org", "no_match"),         # OTHER can never grant scope
    ("com.acme.app", "no_match"),                # app ids are not network targets
    ("example.com", "no_match"),
])
def test_out_of_scope_targets(target, decision):
    result = decide(target)
    assert result["in_scope"] is False, result
    assert result["decision"] == decision, result


def test_default_deny_with_no_scopes():
    assert decide("api.acme.com", scopes=[])["in_scope"] is False
    assert decide("api.acme.com", scopes=None)["in_scope"] is False


def test_hostname_is_never_resolved_to_match_ip_ranges():
    # Even if this name pointed into 10.20.0.0/16, only listed names count.
    result = decide("internal.other.org")
    assert result["in_scope"] is False


# ------------------------------------------------------ parser-confusion cases
@pytest.mark.parametrize("target", [
    "https://api.acme.com@evil.org/",        # userinfo trick
    "https://evil.org\\@api.acme.com/",      # backslash: parsers disagree
    "api.acme.com\\.evil.org",
    "api.acme.com evil.org",
    "api.acme.com\tevil.org",
    "api.acme.com\nevil.org",
    "api.acme.com\x00.evil.org",
    "аpi.acme.com",                          # Cyrillic 'а'
    "*.acme.com",                            # wildcard is not a target
    "javascript://api.acme.com/%0aalert(1)",
    "file://api.acme.com/etc/passwd",
    "ftp://api.acme.com/",
    "https://api.acme.com:99999999999999999999/",
    "https://api.acme.com:abc/",
    "",
    "   ",
    "https:///nohost",
    "api..acme.com",
    "-api.acme.com",
    "api.acme.com/../../evil",               # still api.acme.com: allowed below
])
def test_confusing_targets_never_slip_through_to_another_host(target):
    result = decide(target)
    if result["in_scope"]:
        # The only acceptable way to be allowed is to really be on acme.com.
        assert result["normalized"].endswith(".acme.com"), result
    else:
        assert result["decision"] in ("invalid_target", "no_match"), result


@pytest.mark.parametrize("target", [
    "https://api.acme.com@evil.org/", "https://evil.org\\@api.acme.com/",
    "api.acme.com evil.org", "аpi.acme.com", "*.acme.com", "",
    "file://api.acme.com/etc/passwd"])
def test_parse_target_rejects(target):
    with pytest.raises(TargetError):
        parse_target(target)


def test_ipv6_targets():
    scopes = [asset("2001:db8::/32", asset_type="CIDR")]
    assert decide("2001:db8::1", scopes=scopes)["in_scope"] is True
    assert decide("https://[2001:db8::1]:8443/x", scopes=scopes)["in_scope"] is True
    assert decide("2001:db9::1", scopes=scopes)["in_scope"] is False
    assert decide("10.0.0.1", scopes=scopes)["in_scope"] is False


# --------------------------------------------------------------- program state
@pytest.mark.parametrize("state", ["paused", "disabled", "closed", None, ""])
def test_program_not_open_denies_everything(state):
    result = decide("api.acme.com", program={"submission_state": state})
    assert result["in_scope"] is False
    assert result["decision"] == "program_not_open"


def test_program_state_not_checked_when_program_not_supplied():
    assert check_target("api.acme.com", SCOPES)["in_scope"] is True


# -------------------------------------------------------------- wildcard forms
def test_glued_wildcard_cannot_match_a_different_domain():
    scopes = [asset("*acme.com", asset_type="WILDCARD")]
    assert decide("evilacme.com", scopes=scopes)["in_scope"] is False
    assert decide("api.acme.com", scopes=scopes)["in_scope"] is True


def test_mid_label_wildcard_stays_inside_one_label():
    scopes = [asset("api-*.acme.com", asset_type="WILDCARD")]
    assert decide("api-eu.acme.com", scopes=scopes)["in_scope"] is True
    assert decide("api-eu.evil.acme.com", scopes=scopes)["in_scope"] is False
    assert decide("api-.acme.com", scopes=scopes)["in_scope"] is False


@pytest.mark.parametrize("identifier,target", [
    ("acme.*", "acme.org"),
    ("*.acme.*", "api.acme.org"),
    ("*.com", "anything.com"),
    ("*.co.uk", "anything.co.uk"),
])
def test_broad_wildcards_need_a_human(identifier, target):
    result = decide(target, scopes=[asset(identifier, asset_type="WILDCARD")])
    assert result["in_scope"] is False
    assert result["decision"] == "needs_human_review"


def test_all_wildcard_entry_grants_nothing():
    assert decide("a.b", scopes=[asset("*.*", asset_type="WILDCARD")])["in_scope"] is False
    assert decide("a.b", scopes=[asset("*", asset_type="WILDCARD")])["in_scope"] is False


def test_wildcard_under_country_suffix_is_fine_when_org_label_is_fixed():
    scopes = [asset("*.acme.co.uk", asset_type="WILDCARD")]
    assert decide("api.acme.co.uk", scopes=scopes)["in_scope"] is True
    assert decide("api.other.co.uk", scopes=scopes)["in_scope"] is False


def test_out_of_scope_wildcard_blocks_a_listed_host():
    scopes = [asset("pay.acme.com"),
              asset("*.acme.com", eligible=False, asset_type="WILDCARD")]
    assert decide("pay.acme.com", scopes=scopes)["decision"] == "out_of_scope"


def test_out_of_scope_free_text_type_can_block():
    scopes = [asset("*.acme.com", asset_type="WILDCARD"),
              asset("Do not test status.acme.com", eligible=False,
                    asset_type="OTHER")]
    assert decide("status.acme.com", scopes=scopes)["decision"] == "out_of_scope"
    assert decide("api.acme.com", scopes=scopes)["in_scope"] is True


# ----------------------------------------------------------------------- notes
def test_notes_explain_apex_and_path_limits():
    apex = decide("acme.com")
    assert any("not the name itself" in n for n in apex["notes"])
    bare = decide("shop.acme.net")
    assert any("Only specific paths" in n for n in bare["notes"])


def test_note_when_in_scope_but_not_bounty_eligible():
    scopes = [asset("vdp.acme.com", bounty=False)]
    result = decide("vdp.acme.com", scopes=scopes)
    assert result["in_scope"] is True
    assert any("not marked eligible for bounty" in n for n in result["notes"])


# --------------------------------------------------------------- asset parsing
def test_parse_asset_handles_lists_schemes_ports_and_noise():
    hosts = [p["host"] for p in parse_asset(
        "https://a.acme.com:443/, b.acme.com (prod); HTTP://C.ACME.COM")]
    assert hosts == ["a.acme.com", "b.acme.com", "c.acme.com"]
    assert parse_asset("All company owned assets") == []
    assert parse_asset(None) == []
    assert parse_asset("192.0.2.0/24")[0]["kind"] == "net"


def test_specific_entry_governs_over_wildcard():
    scopes = [asset("*.acme.com", asset_type="WILDCARD", bounty=True,
                    max_severity="critical"),
              asset("vdp.acme.com", bounty=False, max_severity="medium")]
    result = decide("vdp.acme.com", scopes=scopes)
    assert result["in_scope"] is True
    assert result["governing_asset"]["asset_identifier"] == "vdp.acme.com"
    assert any("not marked eligible for bounty" in n for n in result["notes"])
    other = decide("api.acme.com", scopes=scopes)
    assert other["governing_asset"]["asset_identifier"] == "*.acme.com"
    assert not any("bounty" in n for n in other["notes"])
