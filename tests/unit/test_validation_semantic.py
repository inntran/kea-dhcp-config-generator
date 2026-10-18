"""Unit tests for validation/semantic.py — subnet checks (4.2) + classification (4.3)."""

from pathlib import Path

import pytest

from kea_dhcp_config_generator import loader
from kea_dhcp_config_generator.fingerprints import DHCPFingerprint
from kea_dhcp_config_generator.models import input as input_models
from kea_dhcp_config_generator.validation.errors import (
    ConfigWarning,
    FingerprintError,
    SubnetConfigError,
)
from kea_dhcp_config_generator.validation.semantic import (
    validate_classification,
    validate_semantic,
)


def _run(tmp_path: Path, yaml_text: str):
    cfg_path = tmp_path / "config.yaml"
    cfg_path.write_text(yaml_text)
    raw = loader.load(cfg_path)
    config = input_models.parse(raw)
    return validate_semantic(config, raw)


# ---- AC #1: overlapping subnets ----


def test_overlapping_subnets_yields_one_error(tmp_path):
    yaml_text = "dhcp4:\n  subnets:\n    - subnet: 10.0.4.0/23\n    - subnet: 10.0.4.0/24\n"
    errors = _run(tmp_path, yaml_text)
    assert len(errors) == 1
    err = errors[0]
    assert isinstance(err, SubnetConfigError)
    assert "10.0.4.0/23" in err.message
    assert "10.0.4.0/24" in err.message
    # Line of the second subnet's "- subnet: 10.0.4.0/24" entry.
    assert err.line == 4
    assert err.yaml_path == "dhcp4.subnets[1]"
    assert "non-overlapping" in (err.suggestion or "")


def test_non_overlapping_subnets_no_error(tmp_path):
    yaml_text = "dhcp4:\n  subnets:\n    - subnet: 10.0.1.0/24\n    - subnet: 10.0.2.0/24\n"
    assert _run(tmp_path, yaml_text) == []


# ---- AC #2: pool end equals broadcast ----


def test_pool_end_at_broadcast_yields_specific_suggestion(tmp_path):
    yaml_text = (
        "dhcp4:\n"
        "  subnets:\n"
        "    - subnet: 10.0.1.0/24\n"
        "      pools:\n"
        "        - range: 10.0.1.10 - 10.0.1.255\n"
    )
    errors = _run(tmp_path, yaml_text)
    assert len(errors) == 1
    err = errors[0]
    assert isinstance(err, SubnetConfigError)
    assert "broadcast" in err.message
    assert "10.0.1.255" in err.message
    assert err.suggestion == "use 10.0.1.254 instead"
    assert err.line == 5
    assert err.yaml_path == "dhcp4.subnets[0].pools[0].range"


@pytest.mark.parametrize(
    "pool_range",
    [
        "10.0.1.0 - 10.0.1.20",
        "10.0.1.200 - 10.0.1.255",
        "10.0.1.0 - 10.0.1.255",
    ],
)
def test_compatibility_allows_slash24_network_and_broadcast_endpoints(tmp_path, pool_range):
    yaml_text = (
        "dhcp4:\n"
        "  compatibility:\n"
        "    exclude-first-last-24: true\n"
        "  subnets:\n"
        "    - subnet: 10.0.1.0/24\n"
        "      pools:\n"
        f'        - range: "{pool_range}"\n'
    )
    errors = _run(tmp_path, yaml_text)
    assert not any(
        "outside subnet" in error.message or "broadcast" in error.message for error in errors
    )


def test_compatibility_endpoint_exception_is_only_for_slash24(tmp_path):
    yaml_text = (
        "dhcp4:\n"
        "  compatibility:\n"
        "    exclude-first-last-24: true\n"
        "  subnets:\n"
        "    - subnet: 10.0.0.0/23\n"
        "      pools:\n"
        '        - range: "10.0.0.0 - 10.0.1.255"\n'
    )
    errors = _run(tmp_path, yaml_text)
    assert any("broadcast" in error.message for error in errors)


# ---- AC #3: pool out of bounds ----


def test_pool_start_below_subnet_yields_out_of_bounds(tmp_path):
    yaml_text = (
        "dhcp4:\n"
        "  subnets:\n"
        "    - subnet: 10.0.1.0/24\n"
        "      pools:\n"
        "        - range: 9.255.255.1 - 10.0.1.50\n"
    )
    errors = _run(tmp_path, yaml_text)
    assert len(errors) == 1
    err = errors[0]
    assert isinstance(err, SubnetConfigError)
    assert "outside" in err.message
    assert "10.0.1.0/24" in err.message
    assert "10.0.1.1 - 10.0.1.254" in (err.suggestion or "")


def test_pool_end_above_subnet_yields_out_of_bounds(tmp_path):
    yaml_text = (
        "dhcp4:\n"
        "  subnets:\n"
        "    - subnet: 10.0.1.0/24\n"
        "      pools:\n"
        "        - range: 10.0.1.10 - 10.0.2.5\n"
    )
    errors = _run(tmp_path, yaml_text)
    assert len(errors) == 1
    assert "outside" in errors[0].message


def test_auto_pool_never_flagged(tmp_path):
    # /30 has only 2 usable addresses; an auto pool is still valid by construction.
    yaml_text = (
        "dhcp4:\n  subnets:\n    - subnet: 10.0.1.0/30\n      pools:\n        - range: auto\n"
    )
    assert _run(tmp_path, yaml_text) == []


def test_pool_range_within_slash31_is_allowed(tmp_path):
    yaml_text = (
        "dhcp4:\n"
        "  subnets:\n"
        "    - subnet: 10.0.1.0/31\n"
        "      pools:\n"
        "        - range: 10.0.1.0 - 10.0.1.1\n"
    )
    assert _run(tmp_path, yaml_text) == []


def test_pool_range_within_slash32_is_allowed(tmp_path):
    yaml_text = (
        "dhcp4:\n"
        "  subnets:\n"
        "    - subnet: 10.0.1.7/32\n"
        "      pools:\n"
        "        - range: 10.0.1.7 - 10.0.1.7\n"
    )
    assert _run(tmp_path, yaml_text) == []


def test_malformed_pool_range_surfaces_as_subnet_error(tmp_path):
    yaml_text = (
        "dhcp4:\n"
        "  subnets:\n"
        "    - subnet: 10.0.1.0/24\n"
        "      pools:\n"
        "        - range: not-a-range\n"
    )
    errors = _run(tmp_path, yaml_text)
    assert len(errors) == 1
    err = errors[0]
    assert isinstance(err, SubnetConfigError)
    assert "invalid pool range" in err.message
    assert err.line == 5


# ---- AC #4: duplicate reservation IPs ----


def test_duplicate_reservation_ips_in_same_subnet_yields_error(tmp_path):
    yaml_text = (
        "dhcp4:\n"
        "  subnets:\n"
        "    - subnet: 10.0.1.0/24\n"
        "      reservations:\n"
        "        - hw-address: aa:bb:cc:dd:ee:01\n"
        "          ip-address: 10.0.1.50\n"
        "        - hw-address: aa:bb:cc:dd:ee:02\n"
        "          ip-address: 10.0.1.50\n"
    )
    errors = _run(tmp_path, yaml_text)
    assert len(errors) == 1
    err = errors[0]
    assert isinstance(err, SubnetConfigError)
    assert "10.0.1.50" in err.message
    # Message includes both reservation line numbers.
    assert "5" in err.message and "7" in err.message
    assert err.line == 7
    assert err.yaml_path == "dhcp4.subnets[0].reservations[1]"


def test_same_ip_in_different_subnets_no_error(tmp_path):
    yaml_text = (
        "dhcp4:\n"
        "  subnets:\n"
        "    - subnet: 10.0.1.0/24\n"
        "      reservations:\n"
        "        - hw-address: aa:bb:cc:dd:ee:01\n"
        "          ip-address: 10.0.1.50\n"
        "    - subnet: 10.0.2.0/24\n"
        "      reservations:\n"
        "        - hw-address: aa:bb:cc:dd:ee:02\n"
        "          ip-address: 10.0.1.50\n"
    )
    assert _run(tmp_path, yaml_text) == []


def test_three_duplicates_yields_two_errors(tmp_path):
    yaml_text = (
        "dhcp4:\n"
        "  subnets:\n"
        "    - subnet: 10.0.1.0/24\n"
        "      reservations:\n"
        "        - hw-address: aa:bb:cc:dd:ee:01\n"
        "          ip-address: 10.0.1.50\n"
        "        - hw-address: aa:bb:cc:dd:ee:02\n"
        "          ip-address: 10.0.1.50\n"
        "        - hw-address: aa:bb:cc:dd:ee:03\n"
        "          ip-address: 10.0.1.50\n"
    )
    errors = _run(tmp_path, yaml_text)
    assert len(errors) == 2


# ---- AC #5: valid config ----


def test_valid_config_no_errors(tmp_path):
    yaml_text = (
        "dhcp4:\n"
        "  subnets:\n"
        "    - subnet: 10.0.1.0/24\n"
        "      pools:\n"
        "        - range: 10.0.1.10 - 10.0.1.100\n"
        "      reservations:\n"
        "        - hw-address: aa:bb:cc:dd:ee:01\n"
        "          ip-address: 10.0.1.200\n"
        "        - hw-address: aa:bb:cc:dd:ee:02\n"
        "          ip-address: 10.0.1.201\n"
        "    - subnet: 10.0.2.0/24\n"
    )
    assert _run(tmp_path, yaml_text) == []


# ---- AC #6: collect-all across check types ----


def test_collect_all_returns_multiple_errors(tmp_path):
    yaml_text = (
        "dhcp4:\n"
        "  subnets:\n"
        "    - subnet: 10.0.1.0/24\n"
        "      pools:\n"
        "        - range: 10.0.1.10 - 10.0.1.255\n"
        "      reservations:\n"
        "        - hw-address: aa:bb:cc:dd:ee:01\n"
        "          ip-address: 10.0.1.50\n"
        "        - hw-address: aa:bb:cc:dd:ee:02\n"
        "          ip-address: 10.0.1.50\n"
        "    - subnet: 10.0.1.0/25\n"
    )
    errors = _run(tmp_path, yaml_text)
    # 1 overlap + 1 broadcast-end + 1 duplicate reservation
    assert len(errors) >= 3
    messages = [e.message for e in errors]
    assert any("overlaps" in m for m in messages)
    assert any("broadcast" in m for m in messages)
    assert any("duplicate" in m for m in messages)


def test_no_dhcp4_returns_empty(tmp_path):
    yaml_text = "dhcp6:\n  subnets: []\n"
    assert _run(tmp_path, yaml_text) == []


def test_validate_semantic_never_raises(tmp_path):
    """Even with multiple error conditions, validate_semantic only returns; never raises."""
    yaml_text = (
        "dhcp4:\n"
        "  subnets:\n"
        "    - subnet: 10.0.1.0/24\n"
        "      pools:\n"
        "        - range: not-a-range\n"
    )
    # Should not raise.
    errors = _run(tmp_path, yaml_text)
    assert isinstance(errors, list)


def test_option_data_next_server_is_rejected_at_every_dhcp4_scope(tmp_path):
    yaml_text = (
        "dhcp4:\n"
        "  option-data:\n"
        "    - name: next-server\n"
        "      data: 10.0.1.5\n"
        "  subnets:\n"
        "    - subnet: 10.0.1.0/24\n"
        "      option-data:\n"
        "        - name: next-server\n"
        "          data: 10.0.1.6\n"
        "      pools:\n"
        "        - range: 10.0.1.10 - 10.0.1.20\n"
        "          option-data:\n"
        "            - name: next-server\n"
        "              data: 10.0.1.7\n"
        "      reservations:\n"
        "        - hw-address: aa:bb:cc:dd:ee:ff\n"
        "          ip-address: 10.0.1.8\n"
        "          option-data:\n"
        "            - name: next-server\n"
        "              data: 10.0.1.9\n"
    )
    errors = _run(tmp_path, yaml_text)
    assert len(errors) == 4
    assert all("DHCPv4 header field" in error.message for error in errors)
    assert all(error.suggestion and "pools cannot set it" in error.suggestion for error in errors)
    assert [error.yaml_path for error in errors] == [
        "dhcp4.option-data[0].name",
        "dhcp4.subnets[0].option-data[0].name",
        "dhcp4.subnets[0].pools[0].option-data[0].name",
        "dhcp4.subnets[0].reservations[0].option-data[0].name",
    ]
    assert all(error.line is not None for error in errors)


def test_resolved_v4_auto_pool_overlaps_explicit_pool(tmp_path):
    yaml_text = (
        "dhcp4:\n"
        "  subnets:\n"
        "    - subnet: 10.0.1.0/24\n"
        "      pools:\n"
        "        - range: 10.0.1.10 - 10.0.1.50\n"
        "        - range: auto\n"
    )
    errors = _run(tmp_path, yaml_text)
    overlap = next(
        error for error in errors if "pool" in error.message and "overlap" in error.message
    )
    assert "10.0.1.10 - 10.0.1.50" in overlap.message
    assert "10.0.1.1 - 10.0.1.254" in overlap.message
    assert overlap.yaml_path == "dhcp4.subnets[0].pools[1]"
    assert overlap.line == 6


def test_unresolvable_v4_block_pool_is_reported_without_overlap_error(tmp_path):
    yaml_text = (
        "dhcp4:\n"
        "  subnets:\n"
        "    - subnet: 10.0.1.0/24\n"
        "      pools:\n"
        "        - block-size: 24\n"
        "          block-count: 2\n"
    )
    errors = _run(tmp_path, yaml_text)
    assert len(errors) == 1
    assert "exceeds the subnet's usable range" in errors[0].message
    assert errors[0].yaml_path == "dhcp4.subnets[0].pools[0]"
    assert errors[0].line == 5


@pytest.mark.parametrize(
    ("first_pool", "second_pool"),
    [
        (
            '{pool-type: na, range: "2001:db8:1::1 - 2001:db8:1::20"}',
            '{pool-type: na, range: "2001:db8:1::10 - 2001:db8:1::30"}',
        ),
        (
            '{pool-type: pd, prefix: "2001:db8:1::", prefix-len: 48, delegated-len: 56}',
            '{pool-type: pd, prefix: "2001:db8:1::", prefix-len: 52, delegated-len: 60}',
        ),
        (
            '{pool-type: na, range: "2001:db8:1::10 - 2001:db8:1::20"}',
            '{pool-type: pd, prefix: "2001:db8:1::", prefix-len: 48, delegated-len: 56}',
        ),
    ],
)
def test_dhcp6_na_and_pd_pool_ranges_must_be_pairwise_disjoint(tmp_path, first_pool, second_pool):
    yaml_text = (
        'dhcp6:\n  subnets:\n    - subnet: "2001:db8::/32"\n      pools:\n'
        f"        - {first_pool}\n"
        f"        - {second_pool}\n"
    )
    errors = _run(tmp_path, yaml_text)
    overlap = next(
        error for error in errors if "pool" in error.message and "overlap" in error.message
    )
    assert overlap.yaml_path == "dhcp6.subnets[0].pools[1]"
    assert overlap.line is not None
    assert "2001:db8:1:" in overlap.message


# ---- Story 4.3 tests: validate_classification() ----


def _run_class(tmp_path: Path, yaml_text: str, *, library=None):
    cfg_path = tmp_path / "config.yaml"
    cfg_path.write_text(yaml_text)
    raw = loader.load(cfg_path)
    config = input_models.parse(raw)
    lib = library if library is not None else DHCPFingerprint()
    return validate_classification(config, raw, lib)


def test_unknown_class_no_close_match_yields_error_with_no_suggestion(tmp_path):
    yaml_text = (
        "dhcp4:\n"
        "  subnets:\n"
        "    - subnet: 10.0.1.0/24\n"
        "      pools:\n"
        "        - range: auto\n"
        "          client-class: zZqXX_no_match_here\n"
    )
    errors, warnings = _run_class(tmp_path, yaml_text)
    assert len(errors) == 1
    err = errors[0]
    assert isinstance(err, FingerprintError)
    assert err.suggestion is None
    assert err.yaml_path == "dhcp4.subnets[0].pools[0].client-class"
    assert err.line == 6
    assert "unknown client-class" in err.message
    assert '"zZqXX_no_match_here"' in err.message


def test_unknown_class_in_list_reports_indexed_path_and_line(tmp_path):
    yaml_text = (
        "dhcp4:\n"
        "  subnets:\n"
        "    - subnet: 10.0.1.0/24\n"
        "      pools:\n"
        "        - range: auto\n"
        "          client-classes: [HomeRouter, zZqXX_no_match_here]\n"
    )
    errors, _ = _run_class(tmp_path, yaml_text)
    assert len(errors) == 1
    assert errors[0].yaml_path == "dhcp4.subnets[0].pools[0].client-classes[1]"
    assert errors[0].line == 6


def test_unknown_class_in_snake_case_list_is_validated(tmp_path):
    """The snake_case field name (populate_by_name) must not skip list members."""
    yaml_text = (
        "dhcp4:\n"
        "  subnets:\n"
        "    - subnet: 10.0.1.0/24\n"
        "      pools:\n"
        "        - range: auto\n"
        "          client_classes: [HomeRouter, zZqXX_no_match_here]\n"
    )
    errors, _ = _run_class(tmp_path, yaml_text)
    assert len(errors) == 1
    assert errors[0].yaml_path == "dhcp4.subnets[0].pools[0].client_classes[1]"
    assert errors[0].line == 6


def test_unknown_dhcp6_class_in_list_reports_indexed_path_and_line(tmp_path):
    yaml_text = (
        "dhcp6:\n"
        "  subnets:\n"
        '    - subnet: "2001:db8::/64"\n'
        "      pools:\n"
        "        - pool-type: na\n"
        "          range: auto\n"
        "          client-classes: [HomeRouter, zZqXX_no_match_here]\n"
    )
    errors, _ = _run_class(tmp_path, yaml_text)
    assert len(errors) == 1
    assert errors[0].yaml_path == "dhcp6.subnets[0].pools[0].client-classes[1]"
    assert errors[0].line == 7


def test_unknown_class_with_close_match_yields_did_you_mean(tmp_path):
    # Verify our canonical rule actually exists.
    lib = DHCPFingerprint()
    assert lib.lookup("Android_12_14") is not None

    yaml_text = (
        "dhcp4:\n"
        "  subnets:\n"
        "    - subnet: 10.0.1.0/24\n"
        "      pools:\n"
        "        - range: auto\n"
        "          client-class: Android_12_15\n"  # one-char off
    )
    errors, warnings = _run_class(tmp_path, yaml_text)
    assert len(errors) == 1
    assert errors[0].suggestion == 'did you mean "Android_12_14"?'


@pytest.mark.parametrize(
    "name",
    [
        "ALL",
        "KNOWN",
        "UNKNOWN",
        "DROP",
        "SKIP_DDNS",
        "VENDOR_CLASS_MSFT",
        "HA_server1",
        "AFTER_phase1",
        "EXTERNAL_radius",
    ],
)
def test_builtin_class_names_never_flagged(tmp_path, name):
    yaml_text = (
        "dhcp4:\n"
        "  subnets:\n"
        "    - subnet: 10.0.1.0/24\n"
        "      pools:\n"
        "        - range: auto\n"
        f"          client-class: {name}\n"
    )
    errors, warnings = _run_class(tmp_path, yaml_text)
    assert errors == []
    # Also no catch-all warning because single restricted pool.
    # This subnet has every pool class-restricted → would normally trigger AC #2.
    assert len(warnings) == 1  # catch-all warning is independent of class identity


def test_subnet_level_unknown_class_yields_error(tmp_path):
    yaml_text = (
        "dhcp4:\n  subnets:\n    - subnet: 10.0.1.0/24\n      client-class: zZqXX_no_match_here\n"
    )
    errors, warnings = _run_class(tmp_path, yaml_text)
    assert len(errors) == 1
    assert errors[0].yaml_path == "dhcp4.subnets[0].client-class"


def test_user_classes_and_declared_spawned_classes_are_valid_references(tmp_path):
    yaml_text = (
        "dhcp4:\n"
        "  client-classes:\n"
        "    - name: DeviceVendor\n"
        "      template-test: option[60].text\n"
        "    - name: SPAWN_DeviceVendor_camera\n"
        "    - name: LocalClass\n"
        "      test: \"option[60].text == 'local'\"\n"
        "  subnets:\n"
        "    - subnet: 10.0.1.0/24\n"
        "      client-class: LocalClass\n"
        "      pools:\n"
        "        - range: 10.0.1.10 - 10.0.1.50\n"
        "          client-class: SPAWN_DeviceVendor_camera\n"
    )
    errors, _ = _run_class(tmp_path, yaml_text)
    assert errors == []


@pytest.mark.parametrize(
    ("stack", "pools", "singular_pools", "expected_path"),
    [
        (
            "dhcp4",
            "        - range: auto\n          client-classes: [iOS_14_26, HomeRouter]\n",
            "        - range: auto\n          client-class: iOS_14_26\n",
            "dhcp4.subnets[0]",
        ),
        (
            "dhcp6",
            "        - pool-type: na\n"
            "          range: auto\n"
            "          client-classes: [iOS_14_26, HomeRouter]\n",
            "        - pool-type: na\n          range: auto\n          client-class: iOS_14_26\n",
            "dhcp6.subnets[0]",
        ),
    ],
)
def test_list_guarded_pool_without_unguarded_pool_warns_like_singular(
    tmp_path, stack, pools, singular_pools, expected_path
):
    if stack == "dhcp4":
        subnet = f"  subnets:\n    - subnet: 10.0.1.0/24\n      pools:\n{pools}"
        singular_subnet = f"  subnets:\n    - subnet: 10.0.1.0/24\n      pools:\n{singular_pools}"
    else:
        subnet = f'  subnets:\n    - subnet: "2001:db8::/64"\n      pools:\n{pools}'
        singular_subnet = (
            f'  subnets:\n    - subnet: "2001:db8::/64"\n      pools:\n{singular_pools}'
        )
    yaml_text = f"{stack}:\n{subnet}"
    singular_yaml_text = f"{stack}:\n{singular_subnet}"
    errors, warnings = _run_class(tmp_path, yaml_text)
    _, singular_warnings = _run_class(tmp_path, singular_yaml_text)
    assert errors == []
    assert len(warnings) == 1
    assert warnings == singular_warnings
    assert warnings[0].yaml_path == expected_path
    assert warnings[0].message.endswith("every pool is restricted by client-class")


def test_undeclared_spawned_class_reference_is_unknown(tmp_path):
    yaml_text = (
        "dhcp4:\n"
        "  client-classes:\n"
        "    - name: DeviceVendor\n"
        "      template-test: option[60].text\n"
        "  subnets:\n"
        "    - subnet: 10.0.1.0/24\n"
        "      pools:\n"
        "        - range: 10.0.1.10 - 10.0.1.50\n"
        "          client-class: SPAWN_DeviceVendor_camera\n"
    )
    errors, _ = _run_class(tmp_path, yaml_text)
    assert len(errors) == 1
    assert "unknown client-class" in errors[0].message


def test_duplicate_and_builtin_user_classes_are_collected(tmp_path):
    yaml_text = (
        "dhcp4:\n"
        "  client-classes:\n"
        "    - {name: Duplicate, test: 'true'}\n"
        "    - {name: Duplicate, test: 'false'}\n"
        "    - {name: KNOWN, test: 'true'}\n"
    )
    errors, _ = _run_class(tmp_path, yaml_text)
    assert len(errors) == 2
    assert any("duplicate" in error.message for error in errors)
    assert any("built-in" in error.message for error in errors)


@pytest.mark.parametrize("name", ["LocalMAC", "RealMAC"])
def test_filter_rule_declarations_are_rejected(tmp_path, name):
    yaml_text = f"dhcp4:\n  client-classes:\n    - name: {name}\n"
    errors, _ = _run_class(tmp_path, yaml_text)
    assert len(errors) == 1
    error = errors[0]
    assert error.message == (
        f'user-defined client-class "{name}" redeclares an always-included filter rule'
    )
    assert error.yaml_path == "dhcp4.client-classes[0].name"
    assert error.line == 3
    assert error.suggestion == (
        "remove this declaration; rules from filters.yaml are emitted automatically"
    )


def test_non_filter_bundled_rule_declaration_is_allowed(tmp_path):
    library = DHCPFingerprint()
    assert library.lookup("PXE_UEFI_ARM64") is not None
    errors, _ = _run_class(
        tmp_path,
        "dhcp4:\n  client-classes:\n    - name: PXE_UEFI_ARM64\n",
        library=library,
    )
    assert errors == []


def test_unknown_reference_suggests_declared_user_class(tmp_path):
    yaml_text = (
        "dhcp4:\n"
        "  client-classes:\n"
        "    - {name: LocalDevices, test: 'true'}\n"
        "  subnets:\n"
        "    - subnet: 10.0.1.0/24\n"
        "      pools:\n"
        "        - range: auto\n"
        "          client-class: LocalDevice\n"
    )
    errors, _ = _run_class(tmp_path, yaml_text)
    assert len(errors) == 1
    assert errors[0].suggestion == 'did you mean "LocalDevices"?'


def test_no_catch_all_subnet_yields_warning(tmp_path):
    yaml_text = (
        "dhcp4:\n"
        "  subnets:\n"
        "    - subnet: 10.0.1.0/24\n"
        "      pools:\n"
        "        - range: 10.0.1.10 - 10.0.1.50\n"
        "          client-class: Android_12_14\n"
        "        - range: 10.0.1.60 - 10.0.1.100\n"
        "          client-class: macOS\n"
    )
    errors, warnings = _run_class(tmp_path, yaml_text)
    assert errors == []
    assert len(warnings) == 1
    w = warnings[0]
    assert isinstance(w, ConfigWarning)
    assert w.yaml_path == "dhcp4.subnets[0]"
    assert w.line == 3
    assert "catch-all" in w.suggestion
    assert "10.0.1.0/24" in w.message


def test_catch_all_pool_present_no_warning(tmp_path):
    yaml_text = (
        "dhcp4:\n"
        "  subnets:\n"
        "    - subnet: 10.0.1.0/24\n"
        "      pools:\n"
        "        - range: 10.0.1.10 - 10.0.1.50\n"
        "          client-class: Android_12_14\n"
        "        - range: 10.0.1.60 - 10.0.1.100\n"  # no client-class → catch-all
    )
    errors, warnings = _run_class(tmp_path, yaml_text)
    assert warnings == []


def test_empty_pools_no_warning(tmp_path):
    yaml_text = "dhcp4:\n  subnets:\n    - subnet: 10.0.1.0/24\n"
    errors, warnings = _run_class(tmp_path, yaml_text)
    assert warnings == []


def test_single_unrestricted_pool_no_warning(tmp_path):
    yaml_text = (
        "dhcp4:\n  subnets:\n    - subnet: 10.0.1.0/24\n      pools:\n        - range: auto\n"
    )
    errors, warnings = _run_class(tmp_path, yaml_text)
    assert warnings == []


def test_collect_all_classification_findings(tmp_path):
    yaml_text = (
        "dhcp4:\n"
        "  subnets:\n"
        # subnet 0: no catch-all + unknown class
        "    - subnet: 10.0.1.0/24\n"
        "      pools:\n"
        "        - range: 10.0.1.10 - 10.0.1.50\n"
        "          client-class: zZqXX_unknown_a\n"
        "        - range: 10.0.1.60 - 10.0.1.100\n"
        "          client-class: Android_12_14\n"
        # subnet 1: no catch-all + unknown class
        "    - subnet: 10.0.2.0/24\n"
        "      pools:\n"
        "        - range: 10.0.2.10 - 10.0.2.50\n"
        "          client-class: zZqXX_unknown_b\n"
        "        - range: 10.0.2.60 - 10.0.2.100\n"
        "          client-class: macOS\n"
    )
    errors, warnings = _run_class(tmp_path, yaml_text)
    assert len(errors) == 2
    assert len(warnings) == 2


def test_library_none_skips_unknown_check_but_runs_catch_all(tmp_path):
    yaml_text = (
        "dhcp4:\n"
        "  subnets:\n"
        "    - subnet: 10.0.1.0/24\n"
        "      pools:\n"
        "        - range: 10.0.1.10 - 10.0.1.50\n"
        "          client-class: zZqXX_unknown\n"
    )
    cfg_path = tmp_path / "config.yaml"
    cfg_path.write_text(yaml_text)
    raw = loader.load(cfg_path)
    config = input_models.parse(raw)
    errors, warnings = validate_classification(config, raw, None)
    assert errors == []
    assert len(warnings) == 1


def test_dhcp6_only_short_circuit(tmp_path):
    yaml_text = "dhcp6:\n  subnets: []\n"
    errors, warnings = _run_class(tmp_path, yaml_text)
    assert errors == []
    assert warnings == []


# ---- Story 5.3 tests: DHCPv6 semantic validation ----


def test_dhcp6_overlapping_subnets_yields_error(tmp_path):
    yaml_text = (
        'dhcp6:\n  subnets:\n    - subnet: "2001:db8::/32"\n    - subnet: "2001:db8:1::/48"\n'
    )
    errors = _run(tmp_path, yaml_text)
    assert len(errors) == 1
    assert isinstance(errors[0], SubnetConfigError)
    assert errors[0].yaml_path == "dhcp6.subnets[1]"
    assert "overlaps" in errors[0].message
    assert errors[0].line is not None


def test_dhcp6_non_overlapping_subnets_no_error(tmp_path):
    yaml_text = (
        'dhcp6:\n  subnets:\n    - subnet: "2001:db8:1::/64"\n    - subnet: "2001:db8:2::/64"\n'
    )
    assert _run(tmp_path, yaml_text) == []


def test_dhcp6_na_pool_out_of_bounds_yields_error(tmp_path):
    yaml_text = (
        "dhcp6:\n"
        "  subnets:\n"
        '    - subnet: "2001:db8:1::/64"\n'
        "      pools:\n"
        "        - pool-type: na\n"
        '          range: "2001:db8:2::1 - 2001:db8:2::ff"\n'
    )
    errors = _run(tmp_path, yaml_text)
    assert len(errors) == 1
    assert errors[0].yaml_path == "dhcp6.subnets[0].pools[0].range"
    assert "outside subnet" in errors[0].message
    assert "valid range" in (errors[0].suggestion or "")


def test_dhcp6_na_pool_in_bounds_no_error(tmp_path):
    yaml_text = (
        "dhcp6:\n"
        "  subnets:\n"
        '    - subnet: "2001:db8:1::/64"\n'
        "      pools:\n"
        "        - pool-type: na\n"
        '          range: "2001:db8:1::100 - 2001:db8:1::200"\n'
    )
    assert _run(tmp_path, yaml_text) == []


def test_dhcp6_na_pool_out_of_bounds_on_slash128_no_crash(tmp_path):
    """Edge case: a /128 subnet must not crash the suggestion builder (no under/overflow)."""
    yaml_text = (
        "dhcp6:\n"
        "  subnets:\n"
        '    - subnet: "::/128"\n'
        "      pools:\n"
        "        - pool-type: na\n"
        '          range: "2001:db8::1 - 2001:db8::2"\n'
    )
    errors = _run(tmp_path, yaml_text)
    assert len(errors) == 1
    assert "outside subnet" in errors[0].message
    # Suggestion is present and clamped to the prefix bounds (no exception).
    assert errors[0].suggestion is not None
    assert "valid range" in errors[0].suggestion


def test_dhcp6_pd_pool_not_subnet_contained_is_allowed(tmp_path):
    # Kea deliberately does NOT require a PD pool's prefix to be contained in the
    # parent subnet (Subnet::addPool skips inRange() for TYPE_PD). A /48 pool in a
    # /64 subnet is valid Kea config, so we must not flag it.
    yaml_text = (
        "dhcp6:\n"
        "  subnets:\n"
        '    - subnet: "2001:db8:1::/64"\n'
        "      pools:\n"
        "        - pool-type: pd\n"
        '          prefix: "2001:db8:1::"\n'
        "          prefix-len: 48\n"
        "          delegated-len: 64\n"
    )
    assert _run(tmp_path, yaml_text) == []


def test_dhcp6_pd_pool_prefix_outside_parent_is_allowed(tmp_path):
    # An entirely different PD prefix from the subnet is also accepted by Kea.
    yaml_text = (
        "dhcp6:\n"
        "  subnets:\n"
        '    - subnet: "2001:db8:1::/48"\n'
        "      pools:\n"
        "        - pool-type: pd\n"
        '          prefix: "2001:db8:2::"\n'
        "          prefix-len: 48\n"
        "          delegated-len: 64\n"
    )
    assert _run(tmp_path, yaml_text) == []


def test_dhcp6_pd_pool_delegated_len_below_prefix_len_yields_error(tmp_path):
    yaml_text = (
        "dhcp6:\n"
        "  subnets:\n"
        '    - subnet: "2001:db8:1::/48"\n'
        "      pools:\n"
        "        - pool-type: pd\n"
        '          prefix: "2001:db8:1::"\n'
        "          prefix-len: 48\n"
        "          delegated-len: 32\n"
    )
    errors = _run(tmp_path, yaml_text)
    assert len(errors) == 1
    assert errors[0].yaml_path == "dhcp6.subnets[0].pools[0]"
    assert "delegated-len" in errors[0].message


def test_dhcp6_pd_pool_equal_to_parent_is_allowed(tmp_path):
    yaml_text = (
        "dhcp6:\n"
        "  subnets:\n"
        '    - subnet: "2001:db8:1::/48"\n'
        "      pools:\n"
        "        - pool-type: pd\n"
        '          prefix: "2001:db8:1::"\n'
        "          prefix-len: 48\n"
        "          delegated-len: 64\n"
    )
    assert _run(tmp_path, yaml_text) == []


def test_dhcp6_duplicate_duid_yields_error(tmp_path):
    yaml_text = (
        "dhcp6:\n"
        "  subnets:\n"
        '    - subnet: "2001:db8:1::/64"\n'
        "      reservations:\n"
        '        - duid: "00:03:00:01:aa:bb:cc:dd:ee:ff"\n'
        '          ip-address: "2001:db8:1::10"\n'
        '        - duid: "00:03:00:01:aa:bb:cc:dd:ee:ff"\n'
        '          ip-address: "2001:db8:1::11"\n'
    )
    errors = _run(tmp_path, yaml_text)
    assert len(errors) == 1
    assert errors[0].yaml_path == "dhcp6.subnets[0].reservations[1]"
    assert "duplicate reservation duid" in errors[0].message


def test_dhcp6_duplicate_reservation_ip_yields_error(tmp_path):
    yaml_text = (
        "dhcp6:\n"
        "  subnets:\n"
        '    - subnet: "2001:db8:1::/64"\n'
        "      reservations:\n"
        '        - duid: "00:03:00:01:aa:bb:cc:dd:ee:ff"\n'
        '          ip-address: "2001:db8:1::10"\n'
        '        - duid: "00:03:00:01:11:22:33:44:55:66"\n'
        '          ip-address: "2001:db8:1::10"\n'
    )
    errors = _run(tmp_path, yaml_text)
    assert len(errors) == 1
    assert errors[0].yaml_path == "dhcp6.subnets[0].reservations[1]"
    assert "duplicate reservation ip-address" in errors[0].message


def test_dhcp6_duplicate_reservation_ip_omitted_is_allowed(tmp_path):
    yaml_text = (
        "dhcp6:\n"
        "  subnets:\n"
        '    - subnet: "2001:db8:1::/64"\n'
        "      reservations:\n"
        '        - duid: "00:03:00:01:aa:bb:cc:dd:ee:ff"\n'
        '        - duid: "00:03:00:01:11:22:33:44:55:66"\n'
    )
    assert _run(tmp_path, yaml_text) == []


def test_dhcp6_same_duid_different_subnets_no_error(tmp_path):
    yaml_text = (
        "dhcp6:\n"
        "  subnets:\n"
        '    - subnet: "2001:db8:1::/64"\n'
        "      reservations:\n"
        '        - duid: "00:03:00:01:aa:bb:cc:dd:ee:ff"\n'
        '    - subnet: "2001:db8:2::/64"\n'
        "      reservations:\n"
        '        - duid: "00:03:00:01:aa:bb:cc:dd:ee:ff"\n'
    )
    assert _run(tmp_path, yaml_text) == []


def test_dhcp6_all_class_restricted_subnet_yields_warning(tmp_path):
    yaml_text = (
        "dhcp6:\n"
        "  subnets:\n"
        '    - subnet: "2001:db8:1::/64"\n'
        "      pools:\n"
        "        - pool-type: na\n"
        "          range: auto\n"
        "          client-class: Android_12_14\n"
        "        - pool-type: pd\n"
        '          prefix: "2001:db8:1::"\n'
        "          prefix-len: 48\n"
        "          delegated-len: 64\n"
        "          client-class: iOS_14_26\n"
    )
    errors, warnings = _run_class(tmp_path, yaml_text)
    assert errors == []
    assert len(warnings) == 1
    assert warnings[0].yaml_path == "dhcp6.subnets[0]"
    assert "catch-all" in warnings[0].suggestion


def test_dhcp6_one_unrestricted_pool_no_warning(tmp_path):
    yaml_text = (
        "dhcp6:\n"
        "  subnets:\n"
        '    - subnet: "2001:db8:1::/64"\n'
        "      pools:\n"
        "        - pool-type: na\n"
        "          range: auto\n"
        "          client-class: Android_12_14\n"
        "        - pool-type: pd\n"
        '          prefix: "2001:db8:1::"\n'
        "          prefix-len: 48\n"
        "          delegated-len: 64\n"
    )
    errors, warnings = _run_class(tmp_path, yaml_text)
    assert errors == []
    assert warnings == []


def test_dhcp6_unknown_pool_class_yields_error(tmp_path):
    yaml_text = (
        "dhcp6:\n"
        "  subnets:\n"
        '    - subnet: "2001:db8:1::/64"\n'
        "      pools:\n"
        "        - pool-type: na\n"
        "          range: auto\n"
        "          client-class: zZqXX_bogus_class\n"
    )
    errors, warnings = _run_class(tmp_path, yaml_text)
    assert len(errors) == 1
    assert isinstance(errors[0], FingerprintError)
    assert errors[0].yaml_path == "dhcp6.subnets[0].pools[0].client-class"
    assert "unknown client-class" in errors[0].message


def test_dual_stack_collect_all_semantic_errors(tmp_path):
    """Both dhcp4 and dhcp6 errors are returned in a single pass."""
    yaml_text = (
        "dhcp4:\n"
        "  subnets:\n"
        "    - subnet: 10.0.4.0/23\n"
        "    - subnet: 10.0.4.0/24\n"
        "dhcp6:\n"
        "  subnets:\n"
        '    - subnet: "2001:db8::/32"\n'
        '    - subnet: "2001:db8:1::/48"\n'
    )
    errors = _run(tmp_path, yaml_text)
    paths = {e.yaml_path for e in errors}
    assert "dhcp4.subnets[1]" in paths
    assert "dhcp6.subnets[1]" in paths


# ---- codex re-review P2: IPv6 reservation dedupe must canonicalize ----


def test_dhcp6_duplicate_reservation_ip_different_notation_yields_error(tmp_path):
    # The same address in expanded vs compressed notation must be caught as a dup.
    yaml_text = (
        "dhcp6:\n"
        "  subnets:\n"
        '    - subnet: "2001:db8:1::/64"\n'
        "      reservations:\n"
        '        - duid: "00:03:00:01:aa:bb:cc:dd:ee:ff"\n'
        '          ip-address: "2001:db8:1::1"\n'
        '        - duid: "00:03:00:01:11:22:33:44:55:66"\n'
        '          ip-address: "2001:db8:1:0:0:0:0:1"\n'
    )
    errors = _run(tmp_path, yaml_text)
    assert len(errors) == 1
    assert errors[0].yaml_path == "dhcp6.subnets[0].reservations[1]"
    assert "duplicate reservation ip-address" in errors[0].message


# ---- codex re-review P2: option_profile reference validated in semantic pass ----


def test_unknown_option_profile_reference_yields_error_with_suggestion(tmp_path):
    yaml_text = (
        "option_profiles:\n"
        "  corporate:\n"
        "    valid-lifetime: 3600\n"
        "dhcp4:\n"
        "  subnets:\n"
        "    - subnet: 10.0.1.0/24\n"
        "      option_profile: corporat\n"  # typo
    )
    errors = _run(tmp_path, yaml_text)
    assert len(errors) == 1
    assert errors[0].yaml_path == "dhcp4.subnets[0].option_profile"
    assert 'unknown option_profile "corporat"' in errors[0].message
    assert "corporate" in (errors[0].suggestion or "")


def test_known_option_profile_reference_is_allowed(tmp_path):
    yaml_text = (
        "option_profiles:\n"
        "  corporate:\n"
        "    valid-lifetime: 3600\n"
        "dhcp6:\n"
        "  subnets:\n"
        '    - subnet: "2001:db8:1::/64"\n'
        "      option_profile: corporate\n"
    )
    assert _run(tmp_path, yaml_text) == []
