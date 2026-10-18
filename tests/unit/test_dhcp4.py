"""Unit tests for builders/dhcp4.py — Core DHCPv4 Config Builder (Story 2.2).

Tests cover all 7 acceptance criteria:
    AC #1 — global DHCPv4 parameters appear at Dhcp4 top level with Kea hyphenated keys
    AC #2 — each subnet produces a correct subnet4 array entry
    AC #3 — subnets without explicit id receive sequential auto-assigned IDs from 1
    AC #4 — subnets with explicit id preserve that id in output
    AC #5 — pools with range: "auto" are resolved to explicit "start - end" strings
    AC #6 — pool client-class maps to "client-classes": [value] (list); never singular key
    AC #7 — key order matches Kea documentation natural ordering
"""

import json

import pytest

from kea_dhcp_config_generator.builders.dhcp4 import build
from kea_dhcp_config_generator.fingerprints import DHCPFingerprint
from kea_dhcp_config_generator.models.input import GlobalConfig
from kea_dhcp_config_generator.validation.errors import KeaConfigError

# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------


def _cfg(dhcp4_dict: dict) -> GlobalConfig:
    """Build a GlobalConfig from a raw dhcp4 dict."""
    if any(key in dhcp4_dict for key in ("dhcp4", "dhcp6", "fingerprint_library_version")):
        return GlobalConfig.model_validate(dhcp4_dict)
    root = {"dhcp4": {k: v for k, v in dhcp4_dict.items() if k != "option_profiles"}}
    if "option_profiles" in dhcp4_dict:
        root["option_profiles"] = dhcp4_dict["option_profiles"]
    return GlobalConfig.model_validate(root)


def _minimal_subnet(cidr: str = "10.0.1.0/24", **extra) -> dict:
    """Return a minimal valid subnet dict."""
    return {"subnet": cidr, **extra}


# ---------------------------------------------------------------------------
# AC #1 — Global DHCPv4 parameters appear at Dhcp4 top level
# ---------------------------------------------------------------------------


def test_global_timers_appear_with_hyphenated_keys():
    """AC #1: valid-lifetime, renew-timer, rebind-timer use Kea hyphenated keys."""
    config = _cfg(
        {
            "valid-lifetime": 3600,
            "renew-timer": 900,
            "rebind-timer": 1800,
            "subnets": [_minimal_subnet()],
        }
    )
    result = build(config)
    dhcp4 = result["Dhcp4"]

    assert dhcp4["valid-lifetime"] == 3600
    assert dhcp4["renew-timer"] == 900
    assert dhcp4["rebind-timer"] == 1800


def test_global_boot_fields_follow_timers():
    config = _cfg(
        {
            "valid-lifetime": 3600,
            "next-server": "10.0.1.5",
            "server-hostname": "pxe.example.com",
            "boot-file-name": "bootx64.efi",
            "subnets": [_minimal_subnet()],
        }
    )
    dhcp4 = build(config)["Dhcp4"]
    assert [
        key for key in dhcp4 if key in {"next-server", "server-hostname", "boot-file-name"}
    ] == [
        "next-server",
        "server-hostname",
        "boot-file-name",
    ]
    assert dhcp4["next-server"] == "10.0.1.5"


def test_global_dns_servers_appear_in_option_data():
    """AC #1: dns-servers is converted to a domain-name-servers option-data entry."""
    config = _cfg(
        {
            "dns-servers": ["8.8.8.8", "8.8.4.4"],
            "subnets": [_minimal_subnet()],
        }
    )
    result = build(config)
    option_data = result["Dhcp4"]["option-data"]

    assert {"name": "domain-name-servers", "data": "8.8.8.8, 8.8.4.4"} in option_data


def test_global_domain_name_appears_in_option_data():
    """AC #1: domain-name is converted to a domain-name option-data entry."""
    config = _cfg(
        {
            "domain-name": "example.com",
            "subnets": [_minimal_subnet()],
        }
    )
    result = build(config)
    option_data = result["Dhcp4"]["option-data"]

    assert {"name": "domain-name", "data": "example.com"} in option_data


def test_global_ntp_servers_appear_in_option_data():
    """AC #1: ntp-servers is converted to a ntp-servers option-data entry."""
    config = _cfg(
        {
            "ntp-servers": ["10.0.0.1"],
            "subnets": [_minimal_subnet()],
        }
    )
    result = build(config)
    option_data = result["Dhcp4"]["option-data"]

    assert {"name": "ntp-servers", "data": "10.0.0.1"} in option_data


def test_global_routers_appear_in_option_data():
    """AC #1: routers is converted to a routers option-data entry."""
    config = _cfg(
        {
            "routers": ["10.0.1.1"],
            "subnets": [_minimal_subnet()],
        }
    )
    result = build(config)
    option_data = result["Dhcp4"]["option-data"]

    assert {"name": "routers", "data": "10.0.1.1"} in option_data


def test_global_all_params_combined():
    """AC #1: all global parameters together produce correct hyphenated keys + option-data."""
    config = _cfg(
        {
            "valid-lifetime": 86400,
            "renew-timer": 21600,
            "rebind-timer": 43200,
            "dns-servers": ["1.1.1.1"],
            "domain-name": "corp.internal",
            "subnets": [_minimal_subnet()],
        }
    )
    result = build(config)
    dhcp4 = result["Dhcp4"]

    assert dhcp4["valid-lifetime"] == 86400
    assert dhcp4["renew-timer"] == 21600
    assert dhcp4["rebind-timer"] == 43200
    names = [e["name"] for e in dhcp4["option-data"]]
    assert "domain-name-servers" in names
    assert "domain-name" in names


def test_global_none_timers_omitted():
    """AC #1: timers that are not set are omitted from the Dhcp4 dict."""
    config = _cfg(
        {
            "valid-lifetime": 3600,
            "subnets": [_minimal_subnet()],
        }
    )
    result = build(config)
    dhcp4 = result["Dhcp4"]

    assert "valid-lifetime" in dhcp4
    assert "renew-timer" not in dhcp4
    assert "rebind-timer" not in dhcp4


def test_no_option_data_key_when_empty():
    """AC #1: option-data key is omitted when no global options are defined."""
    config = _cfg({"subnets": [_minimal_subnet()]})
    result = build(config)
    dhcp4 = result["Dhcp4"]

    assert "option-data" not in dhcp4


# ---------------------------------------------------------------------------
# AC #2 — Each subnet produces a correct subnet4 entry
# ---------------------------------------------------------------------------


def test_subnet4_array_has_correct_fields():
    """AC #2: subnet4 entry contains subnet, id, pools, and option-data."""
    config = _cfg(
        {
            "subnets": [
                {
                    "subnet": "10.0.1.0/24",
                    "dns-servers": ["8.8.8.8"],
                    "pools": [{"range": "10.0.1.10 - 10.0.1.100"}],
                }
            ]
        }
    )
    result = build(config)
    subnet4 = result["Dhcp4"]["subnet4"]

    assert len(subnet4) == 1
    entry = subnet4[0]
    assert entry["subnet"] == "10.0.1.0/24"
    assert "id" in entry
    assert "pools" in entry
    assert "option-data" in entry


def test_subnet4_pool_range_preserved():
    """AC #2: explicit pool range appears verbatim in the pools entry."""
    config = _cfg(
        {
            "subnets": [
                {
                    "subnet": "192.168.1.0/24",
                    "pools": [{"range": "192.168.1.10 - 192.168.1.200"}],
                }
            ]
        }
    )
    result = build(config)
    pool_entry = result["Dhcp4"]["subnet4"][0]["pools"][0]

    assert pool_entry["pool"] == "192.168.1.10 - 192.168.1.200"


def test_no_subnet4_key_when_no_subnets():
    """AC #2: subnet4 key is omitted when dhcp4 has no subnets."""
    config = _cfg(
        {
            "valid-lifetime": 3600,
            "subnets": [],
        }
    )
    result = build(config)

    assert "subnet4" not in result["Dhcp4"]


def test_multiple_subnets_all_appear():
    """AC #2: all subnets appear in subnet4 in YAML order."""
    config = _cfg(
        {
            "subnets": [
                _minimal_subnet("10.0.1.0/24"),
                _minimal_subnet("10.0.2.0/24"),
                _minimal_subnet("10.0.3.0/24"),
            ]
        }
    )
    result = build(config)
    subnets = result["Dhcp4"]["subnet4"]

    assert len(subnets) == 3
    assert subnets[0]["subnet"] == "10.0.1.0/24"
    assert subnets[1]["subnet"] == "10.0.2.0/24"
    assert subnets[2]["subnet"] == "10.0.3.0/24"


# ---------------------------------------------------------------------------
# AC #3 — Auto-ID assignment: sequential from 1, YAML order
# ---------------------------------------------------------------------------


def test_auto_id_assignment_sequential_from_one():
    """AC #3: subnets without explicit id receive sequential IDs starting from 1."""
    config = _cfg(
        {
            "subnets": [
                _minimal_subnet("10.0.1.0/24"),
                _minimal_subnet("10.0.2.0/24"),
                _minimal_subnet("10.0.3.0/24"),
            ]
        }
    )
    result = build(config)
    subnets = result["Dhcp4"]["subnet4"]

    assert subnets[0]["id"] == 1
    assert subnets[1]["id"] == 2
    assert subnets[2]["id"] == 3


def test_mixed_subnet_ids_raises():
    """AC #3: mixing explicit and auto IDs raises ValueError (all-or-none rule)."""
    config = _cfg(
        {
            "subnets": [
                _minimal_subnet("10.0.1.0/24"),  # no id
                {**_minimal_subnet("10.0.2.0/24"), "id": 99},  # explicit
                _minimal_subnet("10.0.3.0/24"),  # no id
            ]
        }
    )
    with pytest.raises(ValueError, match="Mixed subnet ID assignment"):
        build(config)


def test_all_explicit_ids_accepted():
    """AC #3/#4: when all subnets have explicit IDs, each is used as-is."""
    config = _cfg(
        {
            "subnets": [
                {**_minimal_subnet("10.0.1.0/24"), "id": 10},
                {**_minimal_subnet("10.0.2.0/24"), "id": 20},
                {**_minimal_subnet("10.0.3.0/24"), "id": 30},
            ]
        }
    )
    result = build(config)
    subnets = result["Dhcp4"]["subnet4"]

    assert subnets[0]["id"] == 10
    assert subnets[1]["id"] == 20
    assert subnets[2]["id"] == 30


# ---------------------------------------------------------------------------
# AC #4 — Explicit subnet ID is preserved
# ---------------------------------------------------------------------------


def test_explicit_subnet_id_preserved():
    """AC #4: a subnet with id: 42 uses id 42 in the output."""
    config = _cfg(
        {
            "subnets": [
                {**_minimal_subnet("10.0.5.0/24"), "id": 42},
            ]
        }
    )
    result = build(config)
    assert result["Dhcp4"]["subnet4"][0]["id"] == 42


def test_explicit_id_one():
    """AC #4: explicit id=1 is preserved even though it matches the auto-seq default."""
    config = _cfg(
        {
            "subnets": [
                {**_minimal_subnet("10.0.1.0/24"), "id": 1},
            ]
        }
    )
    result = build(config)
    assert result["Dhcp4"]["subnet4"][0]["id"] == 1


# ---------------------------------------------------------------------------
# AC #5 — Auto pool range resolved from subnet CIDR
# ---------------------------------------------------------------------------


def test_auto_pool_range_slash24_no_skip():
    """AC #5: 'auto' range on /24 resolves to .1 - .254."""
    config = _cfg(
        {
            "subnets": [
                {
                    "subnet": "10.0.1.0/24",
                    "pools": [{"range": "auto"}],
                }
            ]
        }
    )
    result = build(config)
    pool = result["Dhcp4"]["subnet4"][0]["pools"][0]

    assert pool["pool"] == "10.0.1.1 - 10.0.1.254"


def test_auto_pool_range_with_skip():
    """AC #5: 'auto' with skip-start/skip-end adjusts the pool boundaries."""
    config = _cfg(
        {
            "subnets": [
                {
                    "subnet": "10.0.1.0/24",
                    "pools": [{"range": "auto", "skip-start": 5, "skip-end": 2}],
                }
            ]
        }
    )
    result = build(config)
    pool = result["Dhcp4"]["subnet4"][0]["pools"][0]

    assert pool["pool"] == "10.0.1.6 - 10.0.1.252"


def test_explicit_pool_range_passed_through():
    """AC #5: explicit range string is parsed and emitted verbatim as 'start - end'."""
    config = _cfg(
        {
            "subnets": [
                {
                    "subnet": "10.0.1.0/24",
                    "pools": [{"range": "10.0.1.10 - 10.0.1.100"}],
                }
            ]
        }
    )
    result = build(config)
    pool = result["Dhcp4"]["subnet4"][0]["pools"][0]

    assert pool["pool"] == "10.0.1.10 - 10.0.1.100"


def test_multiple_pools_all_resolved():
    """AC #5: multiple pools in a subnet are each resolved independently."""
    config = _cfg(
        {
            "subnets": [
                {
                    "subnet": "10.0.1.0/24",
                    "pools": [
                        {"range": "10.0.1.10 - 10.0.1.50"},
                        {"range": "auto"},
                    ],
                }
            ]
        }
    )
    result = build(config)
    pools = result["Dhcp4"]["subnet4"][0]["pools"]

    assert len(pools) == 2
    assert pools[0]["pool"] == "10.0.1.10 - 10.0.1.50"
    assert pools[1]["pool"] == "10.0.1.1 - 10.0.1.254"


# ---------------------------------------------------------------------------
# block-size / block-count pools
# ---------------------------------------------------------------------------


def test_block_pool_single():
    """A single block-size/block-count pool resolves to the expected /24 span."""
    config = _cfg(
        {
            "subnets": [
                {
                    "subnet": "10.0.0.0/16",
                    "pools": [{"block-size": 24, "block-count": 10}],
                }
            ]
        }
    )
    result = build(config)
    pool = result["Dhcp4"]["subnet4"][0]["pools"][0]

    assert pool["pool"] == "10.0.1.0 - 10.0.10.255"


def test_block_pools_pack_sequentially_no_overlap():
    """Multiple block pools in one subnet pack back-to-back without overlap."""
    config = _cfg(
        {
            "subnets": [
                {
                    "subnet": "10.0.0.0/16",
                    "pools": [
                        {"block-size": 24, "block-count": 10, "client-class": "Windows_10_11"},
                        {"block-size": 24, "block-count": 20, "client-class": "macOS"},
                        {"block-size": 24, "block-count": 100, "client-class": "Android_12_14"},
                    ],
                }
            ]
        }
    )
    result = build(config)
    pools = result["Dhcp4"]["subnet4"][0]["pools"]

    assert pools[0]["pool"] == "10.0.1.0 - 10.0.10.255"
    assert pools[1]["pool"] == "10.0.11.0 - 10.0.30.255"
    assert pools[2]["pool"] == "10.0.31.0 - 10.0.130.255"


def test_auto_pool_after_block_pools_claims_remainder(fp_lib):
    """A trailing 'auto' pool after block pools starts from the cursor, not the
    subnet start — so it becomes a non-overlapping catch-all for whatever the
    block pools didn't claim, instead of re-spanning the whole subnet."""
    config = _cfg(
        {
            "subnets": [
                {
                    "subnet": "10.0.0.0/16",
                    "pools": [
                        {"block-size": 24, "block-count": 10, "client-class": "Windows_10_11"},
                        {"range": "auto"},
                    ],
                }
            ]
        }
    )
    result = build(config, fingerprint_library=fp_lib)
    pools = result["Dhcp4"]["subnet4"][0]["pools"]

    assert pools[0]["pool"] == "10.0.1.0 - 10.0.10.255"
    assert pools[1]["pool"] == "10.0.11.0 - 10.0.255.254"


def test_block_pool_exceeding_subnet_raises():
    """block-count too large for the subnet raises rather than silently wrapping."""
    import pytest

    config = _cfg(
        {
            "subnets": [
                {
                    "subnet": "10.0.0.0/24",
                    "pools": [{"block-size": 24, "block-count": 2}],
                }
            ]
        }
    )
    with pytest.raises(ValueError, match="exceeds the subnet's usable range"):
        build(config)


def test_range_and_block_mutually_exclusive():
    """Pydantic rejects a pool that sets both range and block-size/block-count."""
    import pytest
    from pydantic import ValidationError

    with pytest.raises(ValidationError, match="either 'range' or"):
        _cfg(
            {
                "subnets": [
                    {
                        "subnet": "10.0.0.0/24",
                        "pools": [{"range": "auto", "block-size": 24, "block-count": 1}],
                    }
                ]
            }
        )


def test_pool_neither_range_nor_block_rejected():
    """Pydantic rejects a pool that sets neither range nor block-size/block-count."""
    import pytest
    from pydantic import ValidationError

    with pytest.raises(ValidationError, match="either 'range' or"):
        _cfg({"subnets": [{"subnet": "10.0.0.0/24", "pools": [{}]}]})


# ---------------------------------------------------------------------------
# AC #6 — Pool client-class maps to "client-classes" list form
# ---------------------------------------------------------------------------


def test_pool_client_class_emitted_as_list():
    """AC #6: client-class on a pool becomes "client-classes": ["value"] (list)."""
    config = _cfg(
        {
            "subnets": [
                {
                    "subnet": "10.0.1.0/24",
                    "pools": [{"range": "auto", "client-class": "Windows_11"}],
                }
            ]
        }
    )
    result = build(config)
    pool = result["Dhcp4"]["subnet4"][0]["pools"][0]

    assert pool["client-classes"] == ["Windows_11"]


def test_client_class_and_single_item_list_have_identical_pool_output():
    singular = _cfg(
        {
            "subnets": [
                {
                    "subnet": "10.0.1.0/24",
                    "pools": [{"range": "auto", "client-class": "Windows_11"}],
                }
            ]
        }
    )
    plural = _cfg(
        {
            "subnets": [
                {
                    "subnet": "10.0.1.0/24",
                    "pools": [{"range": "auto", "client-classes": ["Windows_11"]}],
                }
            ]
        }
    )
    assert json.dumps(build(singular)) == json.dumps(build(plural))


def test_client_class_and_single_item_list_have_identical_subnet_output():
    singular = _cfg(
        {
            "subnets": [
                {
                    "subnet": "10.0.1.0/24",
                    "client-class": "KNOWN",
                }
            ]
        }
    )
    plural = _cfg(
        {
            "subnets": [
                {
                    "subnet": "10.0.1.0/24",
                    "client-classes": ["KNOWN"],
                }
            ]
        }
    )
    assert json.dumps(build(singular)) == json.dumps(build(plural))


def test_pool_client_class_singular_key_never_emitted():
    """AC #6: deprecated singular 'client-class' key is never emitted on pools."""
    config = _cfg(
        {
            "subnets": [
                {
                    "subnet": "10.0.1.0/24",
                    "pools": [{"range": "auto", "client-class": "iOS_17"}],
                }
            ]
        }
    )
    result = build(config)
    pool = result["Dhcp4"]["subnet4"][0]["pools"][0]

    assert "client-class" not in pool
    assert pool["client-classes"] == ["iOS_17"]


def test_pool_without_client_class_has_no_client_classes_key():
    """AC #6: pool with no client-class has neither 'client-class' nor 'client-classes'."""
    config = _cfg(
        {
            "subnets": [
                {
                    "subnet": "10.0.1.0/24",
                    "pools": [{"range": "auto"}],
                }
            ]
        }
    )
    result = build(config)
    pool = result["Dhcp4"]["subnet4"][0]["pools"][0]

    assert "client-class" not in pool
    assert "client-classes" not in pool


def test_multiple_pools_mixed_client_class(fp_lib):
    """A guarded pool keeps its class; the unguarded pool is auto-guarded by the
    generated per-subnet CatchAll so it no longer serves matched clients."""
    config = _cfg(
        {
            "subnets": [
                {
                    "subnet": "10.0.1.0/24",
                    "pools": [
                        {"range": "10.0.1.10 - 10.0.1.100", "client-class": "Windows_10_11"},
                        {"range": "10.0.1.101 - 10.0.1.200"},
                    ],
                }
            ]
        }
    )
    # Windows_10_11 resolves in the library, so it gets a top-level definition the
    # generated CatchAll can reference.
    result = build(config, fingerprint_library=fp_lib)
    pools = result["Dhcp4"]["subnet4"][0]["pools"]

    assert pools[0]["client-classes"] == ["Windows_10_11"]
    # The formerly-unguarded pool is now guarded by the synthesized CatchAll class.
    assert pools[1]["client-classes"] == ["CatchAll_1"]


def test_multi_class_pool_preserves_or_guard_and_catchall_exclusions(fp_lib):
    config = _cfg(
        {
            "subnets": [
                {
                    "subnet": "10.0.1.0/24",
                    "pools": [
                        {
                            "range": "10.0.1.10 - 10.0.1.100",
                            "client-classes": ["iOS_14_26", "HomeRouter"],
                        },
                        {"range": "10.0.1.101 - 10.0.1.200"},
                    ],
                }
            ]
        }
    )

    dhcp4 = build(config, fingerprint_library=fp_lib)["Dhcp4"]
    classes = {entry["name"]: entry for entry in dhcp4["client-classes"]}
    pools = dhcp4["subnet4"][0]["pools"]
    assert pools[0]["client-classes"] == ["iOS_14_26", "HomeRouter"]
    assert classes["iOS_14_26"]["test"]
    assert classes["HomeRouter"]["test"]
    assert classes["CatchAll_1"]["test"] == ("not member('iOS_14_26') and not member('HomeRouter')")
    assert pools[1]["client-classes"] == ["CatchAll_1"]


def test_subnet_selector_list_emits_referenced_library_rules(fp_lib):
    config = _cfg(
        {
            "subnets": [
                {
                    "subnet": "10.0.1.0/24",
                    "client-classes": ["iOS_14_26", "HomeRouter"],
                }
            ]
        }
    )

    dhcp4 = build(config, fingerprint_library=fp_lib)["Dhcp4"]
    assert dhcp4["subnet4"][0]["client-classes"] == ["iOS_14_26", "HomeRouter"]
    assert {"iOS_14_26", "HomeRouter"} <= {entry["name"] for entry in dhcp4["client-classes"]}


def test_list_guarded_pool_without_unguarded_pool_is_not_rewritten():
    config = _cfg(
        {
            "subnets": [
                {
                    "subnet": "10.0.1.0/24",
                    "pools": [
                        {
                            "range": "10.0.1.10 - 10.0.1.100",
                            "client-classes": ["iOS_14_26", "HomeRouter"],
                        }
                    ],
                }
            ]
        }
    )

    pool = build(config)["Dhcp4"]["subnet4"][0]["pools"][0]
    assert pool["client-classes"] == ["iOS_14_26", "HomeRouter"]


# ---------------------------------------------------------------------------
# AC #7 — Key order matches Kea-natural ordering
# ---------------------------------------------------------------------------


def test_dhcp4_top_level_key_order():
    """AC #7: Dhcp4 keys follow Kea-natural order: timers then option-data then subnet4."""
    config = _cfg(
        {
            "valid-lifetime": 3600,
            "renew-timer": 900,
            "rebind-timer": 1800,
            "dns-servers": ["8.8.8.8"],
            "subnets": [_minimal_subnet()],
        }
    )
    result = build(config)
    keys = list(result["Dhcp4"].keys())

    expected_order = ["valid-lifetime", "renew-timer", "rebind-timer", "option-data", "subnet4"]
    assert keys == expected_order


def test_subnet_key_order():
    """AC #7: subnet keys follow Kea-natural order: id, subnet, timers, option-data, pools."""
    config = _cfg(
        {
            "subnets": [
                {
                    "subnet": "10.0.1.0/24",
                    "valid-lifetime": 7200,
                    "renew-timer": 1800,
                    "rebind-timer": 3600,
                    "dns-servers": ["1.1.1.1"],
                    "pools": [{"range": "auto"}],
                }
            ]
        }
    )
    result = build(config)
    subnet_keys = list(result["Dhcp4"]["subnet4"][0].keys())

    expected_order = [
        "id",
        "subnet",
        "valid-lifetime",
        "renew-timer",
        "rebind-timer",
        "option-data",
        "pools",
    ]
    assert subnet_keys == expected_order


def test_subnet_and_reservation_boot_fields_are_emitted_in_kea_order():
    config = _cfg(
        {
            "subnets": [
                {
                    "subnet": "10.0.1.0/24",
                    "next-server": "10.0.1.5",
                    "server-hostname": "pxe.example.com",
                    "boot-file-name": "pxelinux.0",
                    "reservations": [
                        {
                            "hw-address": "aa:bb:cc:dd:ee:ff",
                            "ip-address": "10.0.1.10",
                            "hostname": "pxe-client",
                            "next-server": "10.0.1.6",
                            "server-hostname": "client-pxe",
                            "boot-file-name": "client.efi",
                            "option-data": [{"name": "routers", "data": "10.0.1.1"}],
                        }
                    ],
                }
            ]
        }
    )
    subnet = build(config)["Dhcp4"]["subnet4"][0]
    reservation = subnet["reservations"][0]
    assert subnet["next-server"] == "10.0.1.5"
    assert subnet["server-hostname"] == "pxe.example.com"
    assert subnet["boot-file-name"] == "pxelinux.0"
    assert list(subnet)[2:5] == ["next-server", "server-hostname", "boot-file-name"]
    assert reservation["next-server"] == "10.0.1.6"
    assert reservation["server-hostname"] == "client-pxe"
    assert reservation["boot-file-name"] == "client.efi"
    assert list(reservation) == [
        "hw-address",
        "ip-address",
        "hostname",
        "next-server",
        "server-hostname",
        "boot-file-name",
        "option-data",
    ]


def test_next_server_must_be_an_ipv4_address():
    from pydantic import ValidationError

    with pytest.raises(ValidationError, match="IPv4"):
        _cfg({"next-server": "not-an-ip", "subnets": []})


def test_pool_key_order_with_client_class():
    """AC #7: pool entry key order is pool → client-classes."""
    config = _cfg(
        {
            "subnets": [
                {
                    "subnet": "10.0.1.0/24",
                    "pools": [{"range": "auto", "client-class": "Windows_11"}],
                }
            ]
        }
    )
    result = build(config)
    pool_keys = list(result["Dhcp4"]["subnet4"][0]["pools"][0].keys())

    assert pool_keys == ["pool", "client-classes"]


def test_subnet_key_order_with_client_class():
    """AC #7: when a class is set, the list-form client-classes selector appears
    after rebind-timer and before option-data."""
    config = _cfg(
        {
            "subnets": [
                {
                    "subnet": "10.0.1.0/24",
                    "valid-lifetime": 7200,
                    "client-class": "VoIP",
                    "dns-servers": ["1.1.1.1"],
                }
            ]
        }
    )
    result = build(config)
    subnet = result["Dhcp4"]["subnet4"][0]
    subnet_keys = list(subnet.keys())

    # Subnet selector is emitted in Kea 3.0 list form, never the deprecated singular.
    assert subnet["client-classes"] == ["VoIP"]
    assert "client-class" not in subnet
    # client-classes sits between rebind-timer (absent here) and option-data
    assert subnet_keys.index("client-classes") < subnet_keys.index("option-data")
    # id and subnet always lead
    assert subnet_keys[0] == "id"
    assert subnet_keys[1] == "subnet"


def test_pool_key_order_without_client_class():
    """AC #7: pool entry without client-class has only the 'pool' key."""
    config = _cfg(
        {
            "subnets": [
                {
                    "subnet": "10.0.1.0/24",
                    "pools": [{"range": "auto"}],
                }
            ]
        }
    )
    result = build(config)
    pool_keys = list(result["Dhcp4"]["subnet4"][0]["pools"][0].keys())

    assert pool_keys == ["pool"]


# ---------------------------------------------------------------------------
# Pool-level option-data
# ---------------------------------------------------------------------------


def test_pool_option_data_emitted():
    """A pool's explicit option-data appears in the built pool entry."""
    config = _cfg(
        {
            "subnets": [
                {
                    "subnet": "10.0.1.0/24",
                    "pools": [
                        {
                            "range": "auto",
                            "option-data": [
                                {"name": "boot-file-name", "data": "bootx64.efi"},
                                {"name": "tftp-server-name", "data": "10.0.1.5"},
                            ],
                        }
                    ],
                }
            ]
        }
    )
    result = build(config)
    pool = result["Dhcp4"]["subnet4"][0]["pools"][0]

    assert pool["option-data"] == [
        {"name": "boot-file-name", "data": "bootx64.efi"},
        {"name": "tftp-server-name", "data": "10.0.1.5"},
    ]


def test_pool_without_option_data_has_no_key():
    """A pool with no option-data omits the key entirely."""
    config = _cfg(
        {
            "subnets": [
                {
                    "subnet": "10.0.1.0/24",
                    "pools": [{"range": "auto"}],
                }
            ]
        }
    )
    result = build(config)
    pool = result["Dhcp4"]["subnet4"][0]["pools"][0]

    assert "option-data" not in pool


def test_pool_key_order_with_option_data_and_client_class():
    """Key order is pool -> client-classes -> option-data, matching the
    bundled schema's poolEntry property order."""
    config = _cfg(
        {
            "subnets": [
                {
                    "subnet": "10.0.1.0/24",
                    "pools": [
                        {
                            "range": "auto",
                            "client-class": "Windows_10_11",
                            "option-data": [{"name": "boot-file-name", "data": "pxelinux.0"}],
                        }
                    ],
                }
            ]
        }
    )
    result = build(config)
    pool_keys = list(result["Dhcp4"]["subnet4"][0]["pools"][0].keys())

    assert pool_keys == ["pool", "client-classes", "option-data"]


def test_pool_key_order_with_option_data_and_synthesized_catchall(fp_lib):
    """Key order stays pool -> client-classes -> option-data even when the
    client-classes entry is a synthesized CatchAll (inserted after the pool
    entry is already built), not a user-supplied client-class."""
    config = _cfg(
        {
            "subnets": [
                {
                    "subnet": "10.0.1.0/24",
                    "pools": [
                        {"range": "10.0.1.10 - 10.0.1.100", "client-class": "Windows_10_11"},
                        {
                            "range": "10.0.1.101 - 10.0.1.200",
                            "option-data": [{"name": "boot-file-name", "data": "pxelinux.0"}],
                        },
                    ],
                }
            ]
        }
    )
    result = build(config, fingerprint_library=fp_lib)
    catchall_pool = result["Dhcp4"]["subnet4"][0]["pools"][1]

    assert list(catchall_pool.keys()) == ["pool", "client-classes", "option-data"]
    assert catchall_pool["client-classes"] == ["CatchAll_1"]
    assert catchall_pool["option-data"] == [{"name": "boot-file-name", "data": "pxelinux.0"}]


def test_different_pools_have_different_option_data():
    """Per-class PXE scenario: different pools in the same subnet each carry
    their own boot-file-name/tftp-server-name via option-data."""
    config = _cfg(
        {
            "subnets": [
                {
                    "subnet": "10.20.0.0/24",
                    "pools": [
                        {
                            "range": "10.20.0.10 - 10.20.0.49",
                            "client-class": "PXE_UEFI_x64",
                            "option-data": [
                                {"name": "boot-file-name", "data": "bootx64.efi"},
                                {"name": "tftp-server-name", "data": "10.20.0.5"},
                            ],
                        },
                        {
                            "range": "10.20.0.50 - 10.20.0.89",
                            "client-class": "PXE_UEFI_ARM64",
                            "option-data": [
                                {"name": "boot-file-name", "data": "bootaa64.efi"},
                                {"name": "tftp-server-name", "data": "10.20.0.6"},
                            ],
                        },
                    ],
                }
            ]
        }
    )
    result = build(config)
    pools = result["Dhcp4"]["subnet4"][0]["pools"]

    assert pools[0]["option-data"] == [
        {"name": "boot-file-name", "data": "bootx64.efi"},
        {"name": "tftp-server-name", "data": "10.20.0.5"},
    ]
    assert pools[1]["option-data"] == [
        {"name": "boot-file-name", "data": "bootaa64.efi"},
        {"name": "tftp-server-name", "data": "10.20.0.6"},
    ]


# ---------------------------------------------------------------------------
# Additional integration-style tests
# ---------------------------------------------------------------------------


def test_build_raises_when_no_dhcp4():
    """build() raises ValueError if GlobalConfig has no dhcp4 section."""
    config = GlobalConfig.model_validate({"dhcp6": {"subnets": []}})
    with pytest.raises(ValueError, match="no dhcp4 section"):
        build(config)


def test_result_top_level_key_is_Dhcp4():
    """build() always returns a dict with exactly one key: 'Dhcp4'."""
    config = _cfg({"subnets": [_minimal_subnet()]})
    result = build(config)

    assert list(result.keys()) == ["Dhcp4"]


def test_subnet_option_data_from_scalar_fields():
    """Subnet-level scalar option fields are converted to option-data at subnet scope."""
    config = _cfg(
        {
            "subnets": [
                {
                    "subnet": "10.0.1.0/24",
                    "dns-servers": ["1.1.1.1"],
                    "routers": ["10.0.1.1"],
                }
            ]
        }
    )
    result = build(config)
    option_data = result["Dhcp4"]["subnet4"][0]["option-data"]

    names = {e["name"] for e in option_data}
    assert "domain-name-servers" in names
    assert "routers" in names


def test_global_explicit_option_data_included():
    """Explicit option-data entries at global scope appear in Dhcp4 option-data."""
    config = _cfg(
        {
            "option-data": [{"name": "boot-file-name", "data": "pxelinux.0"}],
            "subnets": [_minimal_subnet()],
        }
    )
    result = build(config)
    option_data = result["Dhcp4"]["option-data"]

    assert {"name": "boot-file-name", "data": "pxelinux.0"} in option_data


def test_explicit_option_data_overrides_scalar_same_name():
    """Explicit option-data entry with same name overrides scalar-derived entry."""
    config = _cfg(
        {
            "dns-servers": ["8.8.8.8"],
            "option-data": [{"name": "domain-name-servers", "data": "1.1.1.1"}],
            "subnets": [_minimal_subnet()],
        }
    )
    result = build(config)
    option_data = result["Dhcp4"]["option-data"]

    # Only one entry for domain-name-servers; explicit wins
    dns_entries = [e for e in option_data if e["name"] == "domain-name-servers"]
    assert len(dns_entries) == 1
    assert dns_entries[0]["data"] == "1.1.1.1"


def test_subnet_with_no_pools_has_no_pools_key():
    """Subnet with no pools list has no 'pools' key in output."""
    config = _cfg({"subnets": [_minimal_subnet()]})
    result = build(config)
    subnet = result["Dhcp4"]["subnet4"][0]

    assert "pools" not in subnet


def test_subnet_with_no_options_has_no_option_data_key():
    """Subnet with no option overrides has no 'option-data' key."""
    config = _cfg({"subnets": [_minimal_subnet()]})
    result = build(config)
    subnet = result["Dhcp4"]["subnet4"][0]

    assert "option-data" not in subnet


# ---------------------------------------------------------------------------
# Story 2.3 — MAC-based Host Reservations (AC #1–#5 + edge cases)
# ---------------------------------------------------------------------------


def test_reservations_array_present_when_defined():
    """AC #1: subnet entry contains 'reservations' array when reservations defined."""
    config = _cfg(
        {
            "subnets": [
                {
                    "subnet": "192.168.1.0/24",
                    "reservations": [
                        {"hw-address": "aa:bb:cc:dd:ee:ff", "ip-address": "192.168.1.100"},
                    ],
                }
            ]
        }
    )
    result = build(config)
    subnet = result["Dhcp4"]["subnet4"][0]

    assert "reservations" in subnet
    assert len(subnet["reservations"]) == 1


def test_reservation_kea_keys_hw_address_ip_address_hostname():
    """AC #2: hw-address, ip-address, hostname all appear with Kea hyphenated key names."""
    config = _cfg(
        {
            "subnets": [
                {
                    "subnet": "192.168.1.0/24",
                    "reservations": [
                        {
                            "hw-address": "1a:1b:1c:1d:1e:1f",
                            "ip-address": "192.168.1.100",
                            "hostname": "printer",
                        },
                    ],
                }
            ]
        }
    )
    result = build(config)
    entry = result["Dhcp4"]["subnet4"][0]["reservations"][0]

    assert entry["hw-address"] == "1a:1b:1c:1d:1e:1f"
    assert entry["ip-address"] == "192.168.1.100"
    assert entry["hostname"] == "printer"


def test_reservation_per_host_option_data_merge_by_name():
    """AC #3: per-host option-data is processed via merge_option_data (merge-by-name).

    Two entries with the same name collapse to one (most-specific wins), proving
    that merge_option_data is actually exercised rather than acting as a pass-through.
    """
    config = _cfg(
        {
            "subnets": [
                {
                    "subnet": "192.168.1.0/24",
                    "reservations": [
                        {
                            "hw-address": "aa:bb:cc:dd:ee:ff",
                            "ip-address": "192.168.1.100",
                            "option-data": [
                                {"name": "domain-name-servers", "data": "8.8.8.8"},
                                {
                                    "name": "domain-name-servers",
                                    "data": "1.1.1.1",
                                },  # duplicate name
                            ],
                        },
                    ],
                }
            ]
        }
    )
    result = build(config)
    entry = result["Dhcp4"]["subnet4"][0]["reservations"][0]

    assert "option-data" in entry
    dns_entries = [e for e in entry["option-data"] if e["name"] == "domain-name-servers"]
    assert len(dns_entries) == 1  # merge-by-name deduplicated
    assert dns_entries[0]["data"] == "1.1.1.1"  # last-wins (most-specific)


def test_no_reservations_key_when_empty():
    """AC #4: no 'reservations' key in subnet output when subnet has no reservations."""
    config = _cfg({"subnets": [{"subnet": "10.0.0.0/24"}]})
    result = build(config)
    subnet = result["Dhcp4"]["subnet4"][0]

    assert "reservations" not in subnet


def test_multiple_reservations_in_yaml_order():
    """AC #5: multiple reservations appear as separate entries in YAML order."""
    config = _cfg(
        {
            "subnets": [
                {
                    "subnet": "192.168.1.0/24",
                    "reservations": [
                        {"hw-address": "aa:bb:cc:dd:ee:01", "ip-address": "192.168.1.101"},
                        {"hw-address": "aa:bb:cc:dd:ee:02", "ip-address": "192.168.1.102"},
                        {"hw-address": "aa:bb:cc:dd:ee:03", "ip-address": "192.168.1.103"},
                    ],
                }
            ]
        }
    )
    result = build(config)
    reservations = result["Dhcp4"]["subnet4"][0]["reservations"]

    assert len(reservations) == 3
    assert reservations[0]["ip-address"] == "192.168.1.101"
    assert reservations[1]["ip-address"] == "192.168.1.102"
    assert reservations[2]["ip-address"] == "192.168.1.103"


def test_reservation_hostname_omitted_when_none():
    """Edge case: hostname is omitted from reservation entry when not provided."""
    config = _cfg(
        {
            "subnets": [
                {
                    "subnet": "192.168.1.0/24",
                    "reservations": [
                        {"hw-address": "aa:bb:cc:dd:ee:ff", "ip-address": "192.168.1.100"},
                    ],
                }
            ]
        }
    )
    result = build(config)
    entry = result["Dhcp4"]["subnet4"][0]["reservations"][0]

    assert "hostname" not in entry


def test_reservation_option_data_omitted_when_empty():
    """Edge case: option-data key omitted when reservation has no option overrides."""
    config = _cfg(
        {
            "subnets": [
                {
                    "subnet": "192.168.1.0/24",
                    "reservations": [
                        {"hw-address": "aa:bb:cc:dd:ee:ff", "ip-address": "192.168.1.100"},
                    ],
                }
            ]
        }
    )
    result = build(config)
    entry = result["Dhcp4"]["subnet4"][0]["reservations"][0]

    assert "option-data" not in entry


def test_reservation_key_order():
    """Key order: hw-address → ip-address → hostname → option-data (Kea-natural)."""
    config = _cfg(
        {
            "subnets": [
                {
                    "subnet": "192.168.1.0/24",
                    "reservations": [
                        {
                            "hw-address": "1a:1b:1c:1d:1e:1f",
                            "ip-address": "192.168.1.100",
                            "hostname": "printer",
                            "option-data": [{"name": "domain-name-servers", "data": "8.8.4.4"}],
                        },
                    ],
                }
            ]
        }
    )
    result = build(config)
    entry_keys = list(result["Dhcp4"]["subnet4"][0]["reservations"][0].keys())

    assert entry_keys == ["hw-address", "ip-address", "hostname", "option-data"]


def test_reservations_appear_after_pools_in_subnet():
    """Subnet key order: reservations appears after pools."""
    config = _cfg(
        {
            "subnets": [
                {
                    "subnet": "192.168.1.0/24",
                    "pools": [{"range": "192.168.1.10 - 192.168.1.50"}],
                    "reservations": [
                        {"hw-address": "aa:bb:cc:dd:ee:ff", "ip-address": "192.168.1.100"},
                    ],
                }
            ]
        }
    )
    result = build(config)
    subnet_keys = list(result["Dhcp4"]["subnet4"][0].keys())

    assert "pools" in subnet_keys
    assert "reservations" in subnet_keys
    assert subnet_keys.index("pools") < subnet_keys.index("reservations")


def test_reservation_does_not_inherit_subnet_options():
    """Reservation with no option-data emits no option-data even when subnet has options.

    Kea handles option inheritance at runtime; the builder must emit only
    reservation-scope options (scope-isolation rule).
    """
    config = _cfg(
        {
            "subnets": [
                {
                    "subnet": "192.168.1.0/24",
                    "dns-servers": ["8.8.8.8"],
                    "reservations": [
                        {"hw-address": "aa:bb:cc:dd:ee:ff", "ip-address": "192.168.1.100"},
                    ],
                }
            ]
        }
    )
    result = build(config)
    subnet = result["Dhcp4"]["subnet4"][0]

    # Subnet has option-data at its own scope
    assert "option-data" in subnet
    # Reservation must NOT inherit it
    reservation = subnet["reservations"][0]
    assert "option-data" not in reservation


# ---------------------------------------------------------------------------
# Option profile inheritance
# ---------------------------------------------------------------------------


def test_option_profile_supplies_subnet_option_data_and_timer():
    config = _cfg(
        {
            "dns-servers": ["8.8.8.8"],
            "option_profiles": {
                "corporate": {
                    "dns-servers": ["1.1.1.1"],
                    "valid-lifetime": 7200,
                }
            },
            "subnets": [{"subnet": "192.168.1.0/24", "option_profile": "corporate"}],
        }
    )
    subnet = build(config)["Dhcp4"]["subnet4"][0]
    assert subnet["option-data"] == [{"name": "domain-name-servers", "data": "1.1.1.1"}]
    assert subnet["valid-lifetime"] == 7200


def test_inline_subnet_values_override_option_profile():
    config = _cfg(
        {
            "option_profiles": {
                "corporate": {
                    "dns-servers": ["1.1.1.1"],
                    "valid-lifetime": 7200,
                }
            },
            "subnets": [
                {
                    "subnet": "192.168.1.0/24",
                    "option_profile": "corporate",
                    "dns-servers": ["2.2.2.2"],
                    "valid-lifetime": 3600,
                }
            ],
        }
    )
    subnet = build(config)["Dhcp4"]["subnet4"][0]
    assert subnet["option-data"] == [{"name": "domain-name-servers", "data": "2.2.2.2"}]
    assert subnet["valid-lifetime"] == 3600


def test_unknown_option_profile_raises():
    config = _cfg(
        {
            "option_profiles": {"corporate": {"dns-servers": ["1.1.1.1"]}},
            "subnets": [{"subnet": "192.168.1.0/24", "option_profile": "corp"}],
        }
    )
    with pytest.raises(KeaConfigError, match="corp"):
        build(config)


# ---------------------------------------------------------------------------
# Story 3.3 — DHCPv4 Builder Integration with DHCPFingerprint (AC #1–#8)
# ---------------------------------------------------------------------------


@pytest.fixture(scope="module")
def fp_lib() -> DHCPFingerprint:
    """Shared DHCPFingerprint for Story 3.3 tests — loads once per module."""
    return DHCPFingerprint()


def _pool_with_class(class_name: str) -> dict:
    """Minimal pool dict with a client-class."""
    return {"range": "10.0.1.10 - 10.0.1.200", "client-class": class_name}


def test_build_accepts_fingerprint_library_kwarg(fp_lib):
    """AC #1: build() accepts fingerprint_library kwarg without TypeError."""
    config = _cfg({"subnets": [_minimal_subnet(pools=[_pool_with_class("iOS_14_26")])]})
    result = build(config, fingerprint_library=fp_lib)
    assert "Dhcp4" in result


def test_test_expression_class_emits_test_field(fp_lib):
    """AC #2: test-expression rule → client-classes entry has 'test', no 'template-test'."""
    config = _cfg({"subnets": [_minimal_subnet(pools=[_pool_with_class("iOS_14_26")])]})
    result = build(config, fingerprint_library=fp_lib)
    classes = result["Dhcp4"]["client-classes"]
    ios_entry = next(e for e in classes if e["name"] == "iOS_14_26")
    assert "test" in ios_entry
    assert "template-test" not in ios_entry


def test_template_test_class_emits_template_test_field(fp_lib):
    """AC #3: template-test rule → client-classes entry has 'template-test', no 'test'."""
    config = _cfg({"subnets": [_minimal_subnet(pools=[_pool_with_class("IoT_Generic")])]})
    result = build(config, fingerprint_library=fp_lib)
    classes = result["Dhcp4"]["client-classes"]
    iot_entry = next(e for e in classes if e["name"] == "IoT_Generic")
    assert "template-test" in iot_entry
    assert "test" not in iot_entry


def test_deduplication_across_subnets(fp_lib):
    """AC #4: same class referenced in two subnets → one top-level entry."""
    config = _cfg(
        {
            "subnets": [
                {"subnet": "10.0.1.0/24", "pools": [_pool_with_class("Windows_10_11")]},
                {"subnet": "10.0.2.0/24", "pools": [_pool_with_class("Windows_10_11")]},
            ]
        }
    )
    result = build(config, fingerprint_library=fp_lib)
    classes = result["Dhcp4"]["client-classes"]
    windows_entries = [e for e in classes if e["name"] == "Windows_10_11"]
    assert len(windows_entries) == 1


def test_class_order_first_occurrence_yaml_order(fp_lib):
    """Filters precede referenced rules, which retain first-occurrence YAML order."""
    config = _cfg(
        {
            "subnets": [
                {"subnet": "10.0.1.0/24", "pools": [_pool_with_class("iOS_14_26")]},
                {"subnet": "10.0.2.0/24", "pools": [_pool_with_class("Windows_10_11")]},
            ]
        }
    )
    result = build(config, fingerprint_library=fp_lib)
    names = [e["name"] for e in result["Dhcp4"]["client-classes"]]
    assert names[: len(fp_lib.filter_names())] == fp_lib.filter_names()
    assert names.index("iOS_14_26") < names.index("Windows_10_11")


def test_filters_emitted_without_references_or_subnets(fp_lib):
    result = build(_cfg({"subnets": []}), fingerprint_library=fp_lib)
    classes = result["Dhcp4"]["client-classes"]
    assert [entry["name"] for entry in classes] == fp_lib.filter_names()
    assert all(
        entry == _library_entry(fp_lib, name)
        for entry, name in zip(classes, fp_lib.filter_names(), strict=True)
    )


def _library_entry(fp_lib, name: str) -> dict:
    rule = fp_lib.lookup(name)
    assert rule is not None
    expression_key = "test" if "test" in rule else "template-test"
    return {"name": name, expression_key: rule[expression_key]}


def test_filters_precede_references_user_classes_and_catchall(fp_lib):
    config = _cfg(
        {
            "client-classes": [{"name": "UserClass", "test": "option[60].text"}],
            "subnets": [
                {
                    "subnet": "10.0.1.0/24",
                    "pools": [
                        _pool_with_class("LocalMAC"),
                        _pool_with_class("iOS_14_26"),
                        {"range": "10.0.1.60 - 10.0.1.200"},
                    ],
                }
            ],
        }
    )
    classes = build(config, fingerprint_library=fp_lib)["Dhcp4"]["client-classes"]
    names = [entry["name"] for entry in classes]
    expected_filters = fp_lib.filter_names()
    assert names[: len(expected_filters)] == expected_filters
    assert names[len(expected_filters) :] == [
        "iOS_14_26",
        "UserClass",
        "CatchAll_1",
    ]
    assert names.count("LocalMAC") == 1
    assert classes[-1]["name"] == "CatchAll_1"


def test_subnet_client_class_emitted_as_top_level_entry(fp_lib):
    """Subnet-level client-class is emitted ahead of pools in encounter order."""
    config = _cfg(
        {
            "subnets": [
                {"subnet": "10.0.1.0/24", "client-class": "Windows_10_11"},
            ]
        }
    )
    result = build(config, fingerprint_library=fp_lib)
    names = [entry["name"] for entry in result["Dhcp4"]["client-classes"]]
    assert names[: len(fp_lib.filter_names())] == fp_lib.filter_names()
    assert "Windows_10_11" in names
    # Subnet selector uses the Kea 3.0 list form, not the deprecated singular key.
    subnet = result["Dhcp4"]["subnet4"][0]
    assert subnet["client-classes"] == ["Windows_10_11"]
    assert "client-class" not in subnet


def test_subnet_client_class_precedes_later_pool_class(fp_lib):
    """Subnet selector is scanned before that subnet's pools."""
    config = _cfg(
        {
            "subnets": [
                {
                    "subnet": "10.0.1.0/24",
                    "client-class": "Windows_10_11",
                    "pools": [_pool_with_class("iOS_14_26")],
                }
            ]
        }
    )
    result = build(config, fingerprint_library=fp_lib)
    names = [e["name"] for e in result["Dhcp4"]["client-classes"]]
    assert names == [*fp_lib.filter_names(), "Windows_10_11", "iOS_14_26"]


def test_custom_subnet_client_class_does_not_emit_top_level_entry(fp_lib):
    """Custom subnet selector stays inline; bundled filters remain top-level."""
    config = _cfg(
        {
            "subnets": [
                {"subnet": "10.0.1.0/24", "client-class": "MyCustomClass"},
            ]
        }
    )
    result = build(config, fingerprint_library=fp_lib)
    assert [entry["name"] for entry in result["Dhcp4"]["client-classes"]] == fp_lib.filter_names()
    # ...but the subnet still carries the selector, in Kea 3.0 list form.
    subnet = result["Dhcp4"]["subnet4"][0]
    assert subnet["client-classes"] == ["MyCustomClass"]
    assert "client-class" not in subnet


def test_subnet_client_class_never_emits_deprecated_singular_key():
    """Regression: Kea 3.0 deprecates the singular subnet "client-class" string
    (BaseNetworkParser logs DHCPSRV_CLIENT_CLASS_DEPRECATED and rejects setting
    both forms). The builder must emit only the list-form "client-classes"."""
    config = _cfg(
        {
            "subnets": [
                {"subnet": "10.0.1.0/24", "client-class": "CableModem"},
            ]
        }
    )
    subnet = build(config)["Dhcp4"]["subnet4"][0]
    assert subnet["client-classes"] == ["CableModem"]
    assert "client-class" not in subnet


# ---------------------------------------------------------------------------
# Generated per-subnet CatchAll class (KB understanding-client-classification.md)
# ---------------------------------------------------------------------------


def _catchall_entries(result: dict) -> list[dict]:
    return [
        c for c in result["Dhcp4"].get("client-classes", []) if c["name"].startswith("CatchAll_")
    ]


def test_catchall_generated_for_mixed_subnet(fp_lib):
    """A subnet with a guarded pool + an unguarded pool gets a CatchAll class
    appended last, and the unguarded pool is guarded by it."""
    config = _cfg(
        {
            "subnets": [
                {
                    "subnet": "10.0.1.0/24",
                    "pools": [
                        {"range": "10.0.1.10 - 10.0.1.50", "client-class": "iOS_14_26"},
                        {"range": "10.0.1.60 - 10.0.1.200"},
                    ],
                }
            ]
        }
    )
    result = build(config, fingerprint_library=fp_lib)
    classes = result["Dhcp4"]["client-classes"]
    # CatchAll is the LAST entry (member() needs its referents evaluated first).
    assert classes[-1] == {"name": "CatchAll_1", "test": "not member('iOS_14_26')"}
    pools = result["Dhcp4"]["subnet4"][0]["pools"]
    assert pools[1]["client-classes"] == ["CatchAll_1"]


def test_catchall_test_lists_all_used_classes_in_order(fp_lib):
    config = _cfg(
        {
            "subnets": [
                {
                    "subnet": "10.0.1.0/24",
                    "pools": [
                        {"range": "10.0.1.10 - 10.0.1.50", "client-class": "Android_12_14"},
                        {"range": "10.0.1.60 - 10.0.1.100", "client-class": "macOS"},
                        {"range": "10.0.1.110 - 10.0.1.200"},
                    ],
                }
            ]
        }
    )
    catchalls = _catchall_entries(build(config, fingerprint_library=fp_lib))
    assert len(catchalls) == 1
    assert catchalls[0]["test"] == "not member('Android_12_14') and not member('macOS')"


def test_catchall_rejects_undefined_custom_guard_class():
    """A generated CatchAll emits `not member('<guard>')`. If the guard class is
    not defined anywhere in the output (no fingerprint-library rule resolves it
    and it is not a Kea built-in), the reference is undefined and `kea-dhcp4 -t`
    rejects the config. Reject at build time with a clear error instead of
    emitting an invalid config (NFR4)."""
    config = _cfg(
        {
            "subnets": [
                {
                    "subnet": "10.0.1.0/24",
                    "pools": [
                        {"range": "10.0.1.10 - 10.0.1.50", "client-class": "MyCustomClass"},
                        {"range": "10.0.1.60 - 10.0.1.200"},
                    ],
                }
            ]
        }
    )
    with pytest.raises(KeaConfigError, match="MyCustomClass"):
        build(config)  # no fingerprint_library → MyCustomClass is undefined


def test_catchall_allows_library_resolved_guard_class(fp_lib):
    """A guard class that resolves in the fingerprint library gets a top-level
    definition, so the generated `not member(...)` reference is valid."""
    config = _cfg(
        {
            "subnets": [
                {
                    "subnet": "10.0.1.0/24",
                    "pools": [
                        {"range": "10.0.1.10 - 10.0.1.50", "client-class": "iOS_14_26"},
                        {"range": "10.0.1.60 - 10.0.1.200"},
                    ],
                }
            ]
        }
    )
    result = build(config, fingerprint_library=fp_lib)
    # iOS_14_26 is defined (library rule) and referenced by the CatchAll.
    names = [c["name"] for c in result["Dhcp4"]["client-classes"]]
    assert "iOS_14_26" in names
    assert _catchall_entries(result) == [{"name": "CatchAll_1", "test": "not member('iOS_14_26')"}]


def test_catchall_allows_builtin_guard_class():
    """Kea built-in classes (KNOWN/UNKNOWN/DROP/ALL/...) need no definition, so a
    CatchAll may reference one without a library and without an explicit
    definition."""
    config = _cfg(
        {
            "subnets": [
                {
                    "subnet": "10.0.1.0/24",
                    "pools": [
                        {"range": "10.0.1.10 - 10.0.1.50", "client-class": "KNOWN"},
                        {"range": "10.0.1.60 - 10.0.1.200"},
                    ],
                }
            ]
        }
    )
    result = build(config)  # no library; KNOWN is built-in
    assert _catchall_entries(result) == [{"name": "CatchAll_1", "test": "not member('KNOWN')"}]
    assert result["Dhcp4"]["subnet4"][0]["pools"][1]["client-classes"] == ["CatchAll_1"]


def test_catchall_allows_user_defined_guard_class():
    config = _cfg(
        {
            "client-classes": [{"name": "LocalClass", "test": "option[60].text"}],
            "subnets": [
                {
                    "subnet": "10.0.1.0/24",
                    "pools": [
                        {"range": "10.0.1.10 - 10.0.1.50", "client-class": "LocalClass"},
                        {"range": "10.0.1.60 - 10.0.1.100"},
                    ],
                }
            ],
        }
    )
    result = build(config)
    assert result["Dhcp4"]["client-classes"][-1] == {
        "name": "CatchAll_1",
        "test": "not member('LocalClass')",
    }


def test_no_catchall_when_all_pools_guarded():
    """No unguarded pool means no CatchAll can be attached — none is generated."""
    config = _cfg(
        {
            "subnets": [
                {
                    "subnet": "10.0.1.0/24",
                    "pools": [
                        {"range": "10.0.1.10 - 10.0.1.50", "client-class": "Windows_11"},
                        {"range": "10.0.1.60 - 10.0.1.100", "client-class": "macOS"},
                    ],
                }
            ]
        }
    )
    assert _catchall_entries(build(config)) == []


def test_no_catchall_when_no_guarded_pools():
    """A subnet with only unguarded pools has nothing to exclude — no CatchAll."""
    config = _cfg({"subnets": [{"subnet": "10.0.1.0/24", "pools": [{"range": "auto"}]}]})
    result = build(config)
    assert _catchall_entries(result) == []
    assert "client-classes" not in result["Dhcp4"]["subnet4"][0]["pools"][0]


def test_catchall_per_subnet_named_by_assigned_id(fp_lib):
    """Each qualifying subnet gets its own CatchAll_<id>; names track assigned ids."""
    config = _cfg(
        {
            "subnets": [
                {
                    "subnet": "10.0.1.0/24",
                    "pools": [
                        {"range": "10.0.1.10 - 10.0.1.50", "client-class": "iOS_14_26"},
                        {"range": "10.0.1.60 - 10.0.1.200"},
                    ],
                },
                {
                    "subnet": "10.0.2.0/24",
                    "pools": [
                        {"range": "10.0.2.10 - 10.0.2.50", "client-class": "Android_12_14"},
                        {"range": "10.0.2.60 - 10.0.2.200"},
                    ],
                },
            ]
        }
    )
    result = build(config, fingerprint_library=fp_lib)
    names = [c["name"] for c in _catchall_entries(result)]
    assert names == ["CatchAll_1", "CatchAll_2"]
    assert result["Dhcp4"]["subnet4"][0]["pools"][1]["client-classes"] == ["CatchAll_1"]
    assert result["Dhcp4"]["subnet4"][1]["pools"][1]["client-classes"] == ["CatchAll_2"]


def test_catchall_reserved_name_conflict_is_rejected():
    """`CatchAll_<id>` is a reserved name the tool owns. If the user manually
    defines a class with that exact name in a subnet that would generate one,
    reject rather than silently rebind their selector to the generated class."""
    config = _cfg(
        {
            "subnets": [
                {
                    "subnet": "10.0.1.0/24",
                    "pools": [
                        # subnet id 1 → reserved name CatchAll_1; user collides.
                        {"range": "10.0.1.10 - 10.0.1.50", "client-class": "CatchAll_1"},
                        {"range": "10.0.1.60 - 10.0.1.200"},
                    ],
                }
            ]
        }
    )
    with pytest.raises(KeaConfigError, match="reserved"):
        build(config)


def test_catchall_reserved_name_in_class_list_is_rejected():
    config = _cfg(
        {
            "subnets": [
                {
                    "subnet": "10.0.1.0/24",
                    "pools": [
                        {
                            "range": "10.0.1.10 - 10.0.1.50",
                            "client-classes": ["iOS_14_26", "CatchAll_1"],
                        },
                        {"range": "10.0.1.60 - 10.0.1.200"},
                    ],
                }
            ]
        }
    )
    with pytest.raises(KeaConfigError, match="reserved"):
        build(config)


def test_catchall_reserved_name_unused_subnet_does_not_conflict():
    """A user class named CatchAll_<n> is only rejected when subnet <n> actually
    generates a catch-all; an unrelated CatchAll_<n> elsewhere is left alone."""
    config = _cfg(
        {
            "subnets": [
                # subnet id 1 is fully guarded → no CatchAll_1 generated, so a
                # user class named CatchAll_1 here is fine.
                {
                    "subnet": "10.0.1.0/24",
                    "pools": [
                        {"range": "10.0.1.10 - 10.0.1.50", "client-class": "CatchAll_1"},
                        {"range": "10.0.1.60 - 10.0.1.100", "client-class": "macOS"},
                    ],
                },
            ]
        }
    )
    # No unguarded pool in subnet 1 → no CatchAll generated → no conflict.
    assert _catchall_entries(build(config)) == []


def test_catchall_rejects_class_name_with_single_quote():
    """Regression (codex P2): Kea class-expression string literals have no escape,
    so a class name with a single quote cannot be embedded in a generated
    `member('...')` test — reject it with a clear error instead of emitting an
    unparseable config."""
    config = _cfg(
        {
            "subnets": [
                {
                    "subnet": "10.0.1.0/24",
                    "pools": [
                        {"range": "10.0.1.10 - 10.0.1.50", "client-class": "Bob's"},
                        {"range": "10.0.1.60 - 10.0.1.200"},
                    ],
                }
            ]
        }
    )
    with pytest.raises(KeaConfigError, match="single quote"):
        build(config)


def test_catchall_generation_is_deterministic(fp_lib):
    config = _cfg(
        {
            "subnets": [
                {
                    "subnet": "10.0.1.0/24",
                    "pools": [
                        {"range": "10.0.1.10 - 10.0.1.50", "client-class": "iOS_14_26"},
                        {"range": "10.0.1.60 - 10.0.1.100", "client-class": "macOS"},
                        {"range": "10.0.1.110 - 10.0.1.200"},
                    ],
                }
            ]
        }
    )
    first = build(config, fingerprint_library=fp_lib)
    second = build(config, fingerprint_library=fp_lib)
    assert json.dumps(first, sort_keys=False) == json.dumps(second, sort_keys=False)


def test_pool_emits_list_form_not_singular_client_class(fp_lib):
    """AC #6: pool entry uses "client-classes": [name] (list form, Kea 3.x);
    the deprecated singular "client-class" field is never emitted on pools."""
    config = _cfg({"subnets": [_minimal_subnet(pools=[_pool_with_class("Windows_10_11")])]})
    result = build(config, fingerprint_library=fp_lib)
    pool_entry = result["Dhcp4"]["subnet4"][0]["pools"][0]
    assert pool_entry["client-classes"] == ["Windows_10_11"]
    assert "client-class" not in pool_entry


def test_custom_class_absent_from_library_no_top_level_entry(fp_lib):
    """AC #7: custom class not in library → pool still has it; no top-level entry."""
    config = _cfg({"subnets": [_minimal_subnet(pools=[_pool_with_class("MyCustomClass")])]})
    result = build(config, fingerprint_library=fp_lib)
    dhcp4 = result["Dhcp4"]
    assert [entry["name"] for entry in dhcp4["client-classes"]] == fp_lib.filter_names()
    pool_entry = dhcp4["subnet4"][0]["pools"][0]
    assert pool_entry["client-classes"] == ["MyCustomClass"]


def test_no_client_classes_key_when_no_pool_has_client_class(fp_lib):
    """AC #8: no referenced classes are added beyond the always-included filters."""
    config = _cfg({"subnets": [_minimal_subnet(pools=[{"range": "10.0.1.10 - 10.0.1.200"}])]})
    result = build(config, fingerprint_library=fp_lib)
    assert [entry["name"] for entry in result["Dhcp4"]["client-classes"]] == fp_lib.filter_names()


def test_no_filters_emitted_without_fingerprint_library():
    config = _cfg({"subnets": [_minimal_subnet(pools=[_pool_with_class("LocalMAC")])]})
    result = build(config)
    assert "client-classes" not in result["Dhcp4"]


def test_backward_compatibility_no_fingerprint_library():
    """Backward compat: build(config) without fingerprint_library — no top-level client-classes;
    pool client-classes list form still emitted (pre-existing Story 2.2 behavior)."""
    config = _cfg({"subnets": [_minimal_subnet(pools=[_pool_with_class("iOS_14_26")])]})
    result = build(config)  # no fingerprint_library kwarg
    dhcp4 = result["Dhcp4"]
    assert "client-classes" not in dhcp4
    pool = dhcp4["subnet4"][0]["pools"][0]
    assert pool["client-classes"] == ["iOS_14_26"]


def test_key_order_client_classes_before_subnet4(fp_lib):
    """Key ordering: client-classes appears before subnet4 in Dhcp4 dict."""
    config = _cfg({"subnets": [_minimal_subnet(pools=[_pool_with_class("iOS_14_26")])]})
    result = build(config, fingerprint_library=fp_lib)
    keys = list(result["Dhcp4"].keys())
    assert keys.index("client-classes") < keys.index("subnet4")


# ---------------------------------------------------------------------------
# Task 7 — Control Sockets, Interfaces Config, Lease Database, Hooks Libraries
# ---------------------------------------------------------------------------


def test_build_dhcp4_with_control_socket():
    """Control socket appears in output."""
    from kea_dhcp_config_generator.models.input import (
        GlobalConfig,
    )

    config = GlobalConfig.model_validate(
        {
            "dhcp4": {
                "valid-lifetime": 3600,
                "control-sockets": [
                    {
                        "socket-type": "http",
                        "socket-address": "127.0.0.1",
                        "socket-port": 8004,
                        "authentication": {
                            "type": "basic",
                            "clients": [{"password-file": "kea-api-credentials"}],
                        },
                    }
                ],
                "subnets": [{"subnet": "10.0.0.0/24"}],
            }
        }
    )
    result = build(config)
    assert "control-sockets" in result["Dhcp4"]
    assert result["Dhcp4"]["control-sockets"][0]["socket-type"] == "http"
    assert result["Dhcp4"]["control-sockets"][0]["socket-address"] == "127.0.0.1"


def test_build_dhcp4_with_lease_database():
    """Lease database appears in output."""
    config = GlobalConfig.model_validate(
        {
            "dhcp4": {
                "valid-lifetime": 3600,
                "lease-database": {
                    "type": "postgresql",
                    "name": "kea",
                    "host": "db.example.com",
                    "port": 5432,
                    "user": "kea",
                    "password": "secret",
                },
                "subnets": [{"subnet": "10.0.0.0/24"}],
            }
        }
    )
    result = build(config)
    assert "lease-database" in result["Dhcp4"]
    assert result["Dhcp4"]["lease-database"]["type"] == "postgresql"
    assert result["Dhcp4"]["lease-database"]["host"] == "db.example.com"


def test_control_socket_with_only_socket_type():
    """Control socket with only socket-type and required socket-name."""
    config = _cfg(
        {
            "control-sockets": [{"socket-type": "unix", "socket-name": "/run/kea/control"}],
            "subnets": [_minimal_subnet()],
        }
    )
    result = build(config)
    cs = result["Dhcp4"]["control-sockets"][0]
    assert cs["socket-type"] == "unix"
    assert cs["socket-name"] == "/run/kea/control"
    assert "socket-address" not in cs
    assert "socket-port" not in cs


def test_control_socket_with_socket_name():
    """Control socket with socket-name (unix domain socket)."""
    config = _cfg(
        {
            "control-sockets": [{"socket-type": "unix", "socket-name": "/run/kea/control"}],
            "subnets": [_minimal_subnet()],
        }
    )
    result = build(config)
    cs = result["Dhcp4"]["control-sockets"][0]
    assert cs["socket-type"] == "unix"
    assert cs["socket-name"] == "/run/kea/control"
    assert "socket-address" not in cs


def test_multiple_control_sockets():
    """Multiple control sockets all appear."""
    config = _cfg(
        {
            "control-sockets": [
                {
                    "socket-type": "http",
                    "socket-address": "127.0.0.1",
                    "socket-port": 8004,
                    "authentication": {
                        "type": "basic",
                        "clients": [{"password-file": "kea-api-credentials"}],
                    },
                },
                {"socket-type": "unix", "socket-name": "/run/kea/control"},
            ],
            "subnets": [_minimal_subnet()],
        }
    )
    result = build(config)
    assert len(result["Dhcp4"]["control-sockets"]) == 2
    assert result["Dhcp4"]["control-sockets"][0]["socket-type"] == "http"
    assert result["Dhcp4"]["control-sockets"][1]["socket-type"] == "unix"


def test_interfaces_config_with_all_fields():
    """Interfaces config with all optional fields."""
    config = _cfg(
        {
            "interfaces-config": {
                "interfaces": ["eth0", "eth1"],
                "dhcp-socket-type": "udp",
                "outbound-interface": "eth0",
            },
            "subnets": [_minimal_subnet()],
        }
    )
    result = build(config)
    iface_cfg = result["Dhcp4"]["interfaces-config"]
    assert iface_cfg["interfaces"] == ["eth0", "eth1"]
    assert iface_cfg["dhcp-socket-type"] == "udp"
    assert iface_cfg["outbound-interface"] == "eth0"


def test_interfaces_config_minimal():
    """Interfaces config with only required interfaces field."""
    config = _cfg(
        {
            "interfaces-config": {
                "interfaces": ["eth0"],
            },
            "subnets": [_minimal_subnet()],
        }
    )
    result = build(config)
    iface_cfg = result["Dhcp4"]["interfaces-config"]
    assert iface_cfg["interfaces"] == ["eth0"]
    assert "dhcp-socket-type" not in iface_cfg
    assert "outbound-interface" not in iface_cfg


def test_lease_database_sqlite():
    """Lease database with SQLite (minimal type)."""
    config = _cfg(
        {
            "lease-database": {
                "type": "memfile",
            },
            "subnets": [_minimal_subnet()],
        }
    )
    result = build(config)
    db = result["Dhcp4"]["lease-database"]
    assert db["type"] == "memfile"
    assert "persist" not in db
    assert "name" not in db


def test_lease_database_with_persist():
    """Lease database with persist flag."""
    config = _cfg(
        {
            "lease-database": {
                "type": "memfile",
                "persist": True,
            },
            "subnets": [_minimal_subnet()],
        }
    )
    result = build(config)
    db = result["Dhcp4"]["lease-database"]
    assert db["type"] == "memfile"
    assert db["persist"] is True


def test_lease_database_mysql():
    """Lease database with MySQL connection parameters."""
    config = _cfg(
        {
            "lease-database": {
                "type": "mysql",
                "name": "kea_db",
                "host": "db.example.com",
                "port": 3306,
                "user": "kea_user",
                "password": "secret_pass",
            },
            "subnets": [_minimal_subnet()],
        }
    )
    result = build(config)
    db = result["Dhcp4"]["lease-database"]
    assert db["type"] == "mysql"
    assert db["name"] == "kea_db"
    assert db["host"] == "db.example.com"
    assert db["port"] == 3306
    assert db["user"] == "kea_user"
    assert db["password"] == "secret_pass"


def test_hooks_libraries_with_parameters():
    """Hooks libraries with parameters."""
    config = _cfg(
        {
            "hooks-libraries": [
                {
                    "library": "/usr/lib/kea/hooks/libdhcp_lease_query.so",
                    "parameters": {"key": "value"},
                }
            ],
            "subnets": [_minimal_subnet()],
        }
    )
    result = build(config)
    assert "hooks-libraries" in result["Dhcp4"]
    hl = result["Dhcp4"]["hooks-libraries"][0]
    assert hl["library"] == "/usr/lib/kea/hooks/libdhcp_lease_query.so"
    assert hl["parameters"] == {"key": "value"}


def test_hooks_libraries_without_parameters():
    """Hooks libraries without parameters."""
    config = _cfg(
        {
            "hooks-libraries": [
                {
                    "library": "/usr/lib/kea/hooks/libdhcp_ha.so",
                }
            ],
            "subnets": [_minimal_subnet()],
        }
    )
    result = build(config)
    hl = result["Dhcp4"]["hooks-libraries"][0]
    assert hl["library"] == "/usr/lib/kea/hooks/libdhcp_ha.so"
    assert "parameters" not in hl


def test_multiple_hooks_libraries():
    """Multiple hooks libraries all appear."""
    config = _cfg(
        {
            "hooks-libraries": [
                {
                    "library": "/usr/lib/kea/hooks/libdhcp_ha.so",
                    "parameters": {"mode": "hot-standby"},
                },
                {
                    "library": "/usr/lib/kea/hooks/libdhcp_lease_query.so",
                },
            ],
            "subnets": [_minimal_subnet()],
        }
    )
    result = build(config)
    hooks = result["Dhcp4"]["hooks-libraries"]
    assert len(hooks) == 2
    assert hooks[0]["library"] == "/usr/lib/kea/hooks/libdhcp_ha.so"
    assert hooks[1]["library"] == "/usr/lib/kea/hooks/libdhcp_lease_query.so"


def test_key_order_with_new_sections():
    """Key ordering follows Kea-natural order: timers → control-sockets →
    interfaces-config → lease-database → option-data → hooks-libraries → subnet4."""
    config = _cfg(
        {
            "valid-lifetime": 3600,
            "renew-timer": 900,
            "rebind-timer": 1800,
            "control-sockets": [
                {
                    "socket-type": "http",
                    "socket-address": "127.0.0.1",
                    "socket-port": 8004,
                    "authentication": {
                        "type": "basic",
                        "clients": [{"password-file": "kea-api-credentials"}],
                    },
                }
            ],
            "interfaces-config": {"interfaces": ["eth0"]},
            "lease-database": {"type": "memfile"},
            "dns-servers": ["8.8.8.8"],
            "hooks-libraries": [{"library": "/usr/lib/kea/hooks/libdhcp_ha.so"}],
            "subnets": [_minimal_subnet()],
        }
    )
    result = build(config)
    keys = list(result["Dhcp4"].keys())

    # Verify ordering
    assert keys[0] == "valid-lifetime"
    assert keys[1] == "renew-timer"
    assert keys[2] == "rebind-timer"
    assert "control-sockets" in keys
    assert "interfaces-config" in keys
    assert "lease-database" in keys
    assert "option-data" in keys
    assert "hooks-libraries" in keys
    assert "subnet4" in keys

    # Verify relative ordering
    assert keys.index("control-sockets") < keys.index("interfaces-config")
    assert keys.index("interfaces-config") < keys.index("lease-database")
    assert keys.index("lease-database") < keys.index("option-data")
    assert keys.index("option-data") < keys.index("hooks-libraries")
    assert keys.index("hooks-libraries") < keys.index("subnet4")


def test_dhcp4_wp23_fields_emit_in_specified_order():
    config = _cfg(
        {
            "user-context": {"owner": "test"},
            "valid-lifetime": 3600,
            "renew-timer": 900,
            "rebind-timer": 1800,
            "next-server": "10.0.1.2",
            "server-hostname": "server.example.net",
            "boot-file-name": "bootx64.efi",
            "authoritative": True,
            "multi-threading": {"enable-multi-threading": False, "thread-pool-size": 0},
            "compatibility": {"exclude-first-last-24": True},
            "control-sockets": [{"socket-type": "unix", "socket-name": "/run/kea.sock"}],
            "interfaces-config": {"interfaces": []},
            "lease-database": {"type": "memfile"},
            "option-def": [{"name": "site-id", "code": 224, "type": "string"}],
            "option-data": [{"name": "site-id", "data": "lab"}],
            "hooks-libraries": [{"library": "/usr/lib/kea/hooks.so"}],
            "client-classes": [{"name": "Custom", "test": "option[60].text == 'custom'"}],
            "subnets": [
                {
                    "subnet": "10.0.1.0/24",
                    "comment": "branch",
                    "interface": "eth0",
                    "allocator": "flq",
                    "valid-lifetime": 7200,
                    "renew-timer": 1200,
                    "rebind-timer": 2400,
                    "next-server": "10.0.1.3",
                    "server-hostname": "subnet.example.net",
                    "boot-file-name": "subnet.efi",
                    "client-class": "KNOWN",
                    "option-data": [{"name": "site-id", "data": "subnet"}],
                    "pools": [
                        {
                            "range": "10.0.1.0 - 10.0.1.255",
                            "pool-id": 0,
                            "comment": "compatibility endpoints",
                            "client-class": "ALL",
                            "option-data": [{"name": "site-id", "data": "pool"}],
                        }
                    ],
                    "reservations": [
                        {"hw-address": "aa:bb:cc:dd:ee:ff", "ip-address": "10.0.1.10"}
                    ],
                }
            ],
            "loggers": [{"name": "kea-dhcp4", "severity": "INFO"}],
        }
    )
    dhcp4 = build(config)["Dhcp4"]
    assert list(dhcp4) == [
        "user-context",
        "valid-lifetime",
        "renew-timer",
        "rebind-timer",
        "next-server",
        "server-hostname",
        "boot-file-name",
        "authoritative",
        "multi-threading",
        "compatibility",
        "control-sockets",
        "interfaces-config",
        "lease-database",
        "option-def",
        "option-data",
        "hooks-libraries",
        "client-classes",
        "subnet4",
        "loggers",
    ]
    subnet = dhcp4["subnet4"][0]
    assert list(subnet) == [
        "id",
        "comment",
        "subnet",
        "interface",
        "allocator",
        "valid-lifetime",
        "renew-timer",
        "rebind-timer",
        "next-server",
        "server-hostname",
        "boot-file-name",
        "client-classes",
        "option-data",
        "pools",
        "reservations",
    ]
    assert list(subnet["pools"][0]) == [
        "pool",
        "pool-id",
        "comment",
        "client-classes",
        "option-data",
    ]
    assert subnet["pools"][0]["pool"] == "10.0.1.0 - 10.0.1.255"


def test_class_overrides_inherit_or_replace_library_expressions(fp_lib):
    config = _cfg(
        {
            "client-classes": [
                {"name": "Windows_10_11"},
                {"name": "iOS_14_26", "test": "option[60].text == 'override'"},
                {"name": "Custom", "template-test": "option[60].text"},
            ],
            "subnets": [
                {
                    "subnet": "10.0.1.0/24",
                    "client-class": "Android_12_14",
                    "pools": [{"range": "10.0.1.10 - 10.0.1.20", "client-class": "macOS"}],
                }
            ],
        }
    )
    classes = build(config, fingerprint_library=fp_lib)["Dhcp4"]["client-classes"]
    assert [entry["name"] for entry in classes] == [
        *fp_lib.filter_names(),
        "Android_12_14",
        "macOS",
        "Windows_10_11",
        "iOS_14_26",
        "Custom",
    ]
    windows = next(entry for entry in classes if entry["name"] == "Windows_10_11")
    assert windows["test"] == fp_lib.lookup("Windows_10_11")["test"]
    ios = next(entry for entry in classes if entry["name"] == "iOS_14_26")
    assert ios == {"name": "iOS_14_26", "test": "option[60].text == 'override'"}
    assert list(classes[-1]) == ["name", "template-test"]


def test_custom_class_output_field_order_and_options():
    config = _cfg(
        {
            "client-classes": [
                {
                    "name": "PXE_Custom",
                    "comment": "boot class",
                    "test": "option[60].text == 'PXE'",
                    "next-server": "10.0.1.5",
                    "server-hostname": "boot.example.net",
                    "boot-file-name": "bootx64.efi",
                    "option-data": [{"name": "routers", "data": "10.0.1.1"}],
                    "user-context": {"site": "lab"},
                }
            ],
            "subnets": [],
        }
    )
    client_class = build(config)["Dhcp4"]["client-classes"][0]
    assert list(client_class) == [
        "name",
        "comment",
        "test",
        "next-server",
        "server-hostname",
        "boot-file-name",
        "option-data",
        "user-context",
    ]


def test_no_new_sections_when_not_provided():
    """When new sections are not provided, they don't appear in output."""
    config = _cfg(
        {
            "valid-lifetime": 3600,
            "subnets": [_minimal_subnet()],
        }
    )
    result = build(config)
    dhcp4 = result["Dhcp4"]

    assert "control-sockets" not in dhcp4
    assert "interfaces-config" not in dhcp4
    assert "lease-database" not in dhcp4
    assert "hooks-libraries" not in dhcp4
