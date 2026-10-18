"""Unit tests for fingerprints/__init__.py — DHCPFingerprint catalog."""

import re

import pytest

from kea_dhcp_config_generator.fingerprints import DHCPFingerprint, _normalize_rule


@pytest.fixture(scope="module")
def lib() -> DHCPFingerprint:
    """Shared DHCPFingerprint instance — load once per module for speed."""
    return DHCPFingerprint()


def test_instantiation_loads_at_least_ten_rules(lib):
    """AC #1 & #3: ≥10 rules loaded from rule files."""
    assert len(lib._rules) >= 10


def test_names_returns_all_rule_names_in_load_order(lib):
    assert lib.names() == list(lib._rules)
    assert "Windows_10_11" in lib.names()


def test_filter_names_returns_file_ordered_names_that_resolve(lib):
    expected = ["LocalMAC", "RealMAC", "InvalidMAC"]
    names = lib.filter_names()
    assert names == expected
    assert all(lib.lookup(name) is not None for name in names)
    names.clear()
    assert lib.filter_names() == expected


def test_lookup_existing_rule_returns_dict(lib):
    """AC #2: lookup returns a dict (not None) for a known rule."""
    result = lib.lookup("iOS_14_26")
    assert result is not None
    assert isinstance(result, dict)


def test_lookup_result_has_required_keys(lib):
    """AC #2: returned dict contains all required fields."""
    result = lib.lookup("iOS_14_26")
    assert result["name"] == "iOS_14_26"
    assert "kea_version_min" in result
    assert "kea_version_max" in result
    assert "source" in result
    assert "validated_against" in result


def test_lookup_result_has_exactly_one_expression_key(lib):
    """AC #2 & #4: exactly one of test or template-test, never both."""
    result = lib.lookup("iOS_14_26")
    assert ("test" in result) != ("template-test" in result), (
        "Rule must have exactly one of 'test' or 'template-test'"
    )


def test_all_rules_have_exactly_one_expression_key(lib):
    """AC #4: invariant holds across all rules in the catalog."""
    for name, rule in lib._rules.items():
        has_test = "test" in rule
        has_template = "template-test" in rule
        assert has_test != has_template, (
            f"Rule '{name}': must have exactly one of 'test' or 'template-test', "
            f"got test={has_test}, template-test={has_template}"
        )


def test_all_rules_are_marked_validated_against_kea_321(lib):
    assert {rule["validated_against"] for rule in lib._rules.values()} == {"3.2.1"}


def test_ios_14_26_rule_has_updated_prl_patterns_and_provenance(lib):
    rule = lib.lookup("iOS_14_26")
    assert rule is not None
    assert rule["test"] == (
        "option[55].hex == 0x017903060f6c7277a2fc or "
        "option[55].hex == 0x017903060f6c7277fc or "
        "option[55].hex == 0x017903060f7277fc"
    )
    assert rule["source"] == "DHCP PRL patterns validated from iOS 14–26 devices"


def test_cisco_ap_rule_has_expected_test_expression(lib):
    rule = lib.lookup("CiscoAP")
    assert rule is not None
    assert rule["test"] == "substring(option[60].text, 0, 8) == 'Cisco AP'"


@pytest.mark.parametrize(
    ("name", "expression_key", "expression"),
    [
        (
            "LocalMAC",
            "template-test",
            "ifelse(substring(option[61].hex, 0, 1) == 0x01 and "
            "(substring(hexstring(option[61].hex, ''), 3, 1) == '2' or "
            "substring(hexstring(option[61].hex, ''), 3, 1) == '6' or "
            "substring(hexstring(option[61].hex, ''), 3, 1) == 'a' or "
            "substring(hexstring(option[61].hex, ''), 3, 1) == 'e'), "
            "concat('PRL_', ifelse(hexstring(option[55].hex, '') == '', "
            "'none', hexstring(option[55].hex, ''))), '')",
        ),
        (
            "RealMAC",
            "template-test",
            "ifelse(substring(option[61].hex, 0, 1) == 0x01 and "
            "(substring(hexstring(option[61].hex, ''), 3, 1) == '0' or "
            "substring(hexstring(option[61].hex, ''), 3, 1) == '4' or "
            "substring(hexstring(option[61].hex, ''), 3, 1) == '8' or "
            "substring(hexstring(option[61].hex, ''), 3, 1) == 'c'), "
            "concat('PRL_', ifelse(hexstring(option[55].hex, '') == '', "
            "'none', hexstring(option[55].hex, ''))), '')",
        ),
        (
            "InvalidMAC",
            "test",
            "substring(option[61].hex, 0, 1) == 0x01 and "
            "(substring(hexstring(option[61].hex, ''), 3, 1) == '1' or "
            "substring(hexstring(option[61].hex, ''), 3, 1) == '3' or "
            "substring(hexstring(option[61].hex, ''), 3, 1) == '5' or "
            "substring(hexstring(option[61].hex, ''), 3, 1) == '7' or "
            "substring(hexstring(option[61].hex, ''), 3, 1) == '9' or "
            "substring(hexstring(option[61].hex, ''), 3, 1) == 'b' or "
            "substring(hexstring(option[61].hex, ''), 3, 1) == 'd' or "
            "substring(hexstring(option[61].hex, ''), 3, 1) == 'f')",
        ),
    ],
)
def test_mac_rule_lookup_returns_exact_expression(lib, name, expression_key, expression):
    rule = lib.lookup(name)
    assert rule is not None
    assert rule[expression_key] == expression


def test_filter_member_references_precede_referencing_rules(lib):
    names = lib.filter_names()
    name_indices = {name: index for index, name in enumerate(names)}
    for index, name in enumerate(names):
        rule = lib.lookup(name)
        assert rule is not None
        for expression_key in ("test", "template-test"):
            expression = rule.get(expression_key, "")
            for referenced_name in re.findall(r"member\('([^']+)'\)", expression):
                assert referenced_name in name_indices, (
                    f"Rule '{name}' references unknown filter '{referenced_name}'"
                )
                assert name_indices[referenced_name] < index, (
                    f"Rule '{name}' references '{referenced_name}' before it is defined"
                )


def test_mac_rule_bit_partitions_are_disjoint_and_complete(lib):
    def expression(name):
        rule = lib.lookup(name)
        return rule.get("test", rule.get("template-test"))

    digits = {
        name: set(re.findall(r"== '([0-9a-f])'", expression(name)))
        for name in ("LocalMAC", "RealMAC", "InvalidMAC")
    }
    assert digits["LocalMAC"] == set("26ae")
    assert digits["RealMAC"] == set("048c")
    assert digits["InvalidMAC"] == set("13579bdf")
    assert digits["LocalMAC"].isdisjoint(digits["RealMAC"])
    assert digits["LocalMAC"].isdisjoint(digits["InvalidMAC"])
    assert digits["RealMAC"].isdisjoint(digits["InvalidMAC"])
    assert digits["LocalMAC"] | digits["RealMAC"] | digits["InvalidMAC"] == set("0123456789abcdef")


@pytest.mark.parametrize(
    ("name", "expression_key", "prefix"),
    [
        (
            "LocalMAC",
            "template-test",
            "ifelse(substring(option[61].hex, 0, 1) == 0x01 and (",
        ),
        (
            "RealMAC",
            "template-test",
            "ifelse(substring(option[61].hex, 0, 1) == 0x01 and (",
        ),
        (
            "InvalidMAC",
            "test",
            "substring(option[61].hex, 0, 1) == 0x01 and (",
        ),
    ],
)
def test_mac_unicast_rules_require_type_one_client_identifier(lib, name, expression_key, prefix):
    rule = lib.lookup(name)
    assert rule is not None
    assert rule[expression_key].startswith(prefix)


def test_lookup_nonexistent_returns_none(lib):
    """AC #5: lookup of unknown name returns None (never raises)."""
    assert lib.lookup("NonExistentRule_XYZ") is None


def test_lookup_nonexistent_does_not_raise(lib):
    """AC #5: no exception raised for missing rule."""
    try:
        lib.lookup("CompletelyFakeRule")
    except Exception as exc:  # noqa: BLE001
        pytest.fail(f"lookup() raised unexpectedly: {exc}")


def test_category_ios_covered(lib):
    """AC #3: ≥1 iOS rule exists."""
    ios_rules = [r for r in lib._rules if r.startswith("iOS_")]
    assert len(ios_rules) >= 1, "No iOS rules found"


def test_category_windows_covered(lib):
    """AC #3: ≥1 Windows rule exists."""
    win_rules = [r for r in lib._rules if r.startswith("Windows_")]
    assert len(win_rules) >= 1, "No Windows rules found"


def test_category_macos_covered(lib):
    """AC #3: ≥1 macOS rule exists."""
    mac_rules = [r for r in lib._rules if r.startswith("macOS")]
    assert len(mac_rules) >= 1, "No macOS rules found"


def test_category_android_covered(lib):
    """AC #3: ≥1 Android rule exists."""
    android_rules = [r for r in lib._rules if r.startswith("Android_")]
    assert len(android_rules) >= 1, "No Android rules found"


def test_category_routers_covered(lib):
    """AC #3: ≥1 home router rule exists."""
    router_rules = [r for r in lib._rules if "Router" in r or "router" in r.lower()]
    assert len(router_rules) >= 1, "No router rules found"


def test_category_iot_covered(lib):
    """AC #3: ≥1 IoT rule exists."""
    iot_rules = [r for r in lib._rules if "IoT" in r or "iot" in r.lower()]
    assert len(iot_rules) >= 1, "No IoT rules found"


def test_file_order_android_before_windows(lib):
    """AC #1: alphabetical file order preserved — Android rules appear before Windows."""
    rule_names = list(lib._rules.keys())
    android_indices = [i for i, n in enumerate(rule_names) if n.startswith("Android_")]
    windows_indices = [i for i, n in enumerate(rule_names) if n.startswith("Windows_")]
    assert android_indices and windows_indices
    assert min(android_indices) < min(windows_indices), (
        "android.yaml rules must appear before windows.yaml rules (alphabetical file order)"
    )


# ---- Story 3.2 tests ----


def test_global_config_has_fingerprint_library_version_field():
    """AC #1: GlobalConfig.fingerprint_library_version is an optional string field."""
    from kea_dhcp_config_generator.models.input import GlobalConfig

    fields = GlobalConfig.model_fields
    assert "fingerprint_library_version" in fields
    field = fields["fingerprint_library_version"]
    assert not field.is_required()  # optional


def test_version_pinning_match_no_warnings():
    """AC #2: matching version → no warnings on lib.warnings."""
    import importlib.metadata

    installed = importlib.metadata.version("kea-dhcp-config-generator")
    lib_pinned = DHCPFingerprint(pinned_version=installed)
    assert lib_pinned.warnings == []


def test_version_pinning_mismatch_emits_warning():
    """AC #3: mismatched version → one ConfigWarning on lib.warnings."""
    lib_bad = DHCPFingerprint(pinned_version="9.9.9")
    assert len(lib_bad.warnings) == 1
    warning = lib_bad.warnings[0]
    assert "9.9.9" in warning.message
    assert warning.yaml_path == "fingerprint_library_version"


def test_version_pinning_mismatch_message_contains_installed_version():
    """AC #3: warning message includes both pinned and installed version strings."""
    import importlib.metadata

    installed = importlib.metadata.version("kea-dhcp-config-generator")
    lib_bad = DHCPFingerprint(pinned_version="9.9.9")
    assert installed in lib_bad.warnings[0].message


def test_fuzzy_match_close_name_returns_suggestion(lib):
    """AC #4: fuzzy_match on a near-miss name returns the close rule."""
    result = lib.fuzzy_match("iOS_14_16")
    assert "iOS_14_26" in result


def test_fuzzy_match_transposition_typo(lib):
    """AC #5: fuzzy_match catches character transposition typos."""
    result = lib.fuzzy_match("Andriod_12_14")
    assert "Android_12_14" in result


def test_fuzzy_match_unrelated_returns_empty(lib):
    """AC #6: fuzzy_match returns empty list for completely unrelated names."""
    result = lib.fuzzy_match("CompletelyUnrelated")
    assert result == []


def test_fuzzy_match_returns_list(lib):
    """Type contract: fuzzy_match always returns a list (never None)."""
    result = lib.fuzzy_match("any_name")
    assert isinstance(result, list)


def test_test_conditions_rules_render_golden_test_strings(lib):
    assert lib.lookup("iOS_14_26")["test"] == (
        "option[55].hex == 0x017903060f6c7277a2fc or "
        "option[55].hex == 0x017903060f6c7277fc or "
        "option[55].hex == 0x017903060f7277fc"
    )
    assert lib.lookup("Fedora")["test"] == (
        "option[55].hex == 0x0102060c0f1a1c79032128292a77f9fc116c or "
        "option[55].hex == 0x0102060c0f1a1c79032128292a77f9fc11"
    )
    assert "Fedora" not in lib.filter_names()
    assert lib.lookup("HomeRouter")["test"] == (
        "option[55].hex == 0x0103060f2b2c2e2f2179f9 or "
        "option[55].hex == 0x0103060f2179f9 or "
        "option[55].hex == 0x0103060c0f1c2a2b3c8a"
    )


def test_normalize_rule_renders_test_conditions_and_keeps_them():
    rule = {"name": "R", "test_conditions": {"all_of": ["a == 1", "b == 2"]}}
    assert _normalize_rule(rule, "x.yaml")["test"] == "a == 1 and b == 2"
    assert rule["test_conditions"] == {"all_of": ["a == 1", "b == 2"]}


@pytest.mark.parametrize("other", ["test", "template-test"])
def test_normalize_rule_rejects_test_conditions_with_test(other):
    rule = {"name": "Dup", "test_conditions": "a == 1", other: "b == 2"}
    with pytest.raises(ValueError, match=r"x\.yaml.*'Dup'|'Dup'.*x\.yaml"):
        _normalize_rule(rule, "x.yaml")
