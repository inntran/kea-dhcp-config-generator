"""Unit tests for include_family fingerprint rules (loader, builders, validation)."""

from pathlib import Path

import pytest

from kea_dhcp_config_generator import loader
from kea_dhcp_config_generator.builders import dhcp4, dhcp6
from kea_dhcp_config_generator.fingerprints import DHCPFingerprint
from kea_dhcp_config_generator.models import input as input_models
from kea_dhcp_config_generator.models.input import GlobalConfig
from kea_dhcp_config_generator.validation.semantic import validate_classification

BUNDLED_RULES = Path(__file__).parents[2] / "src/kea_dhcp_config_generator/fingerprints/rules"
FAMILY_FILE = """\
- name: Fam
  include_family: true
- name: A
  test: "option[60].text == 'a'"
- name: B
  test: "option[60].text == 'b'"
"""


def _rules_dir(tmp_path: Path, text: str = FAMILY_FILE, name: str = "fam.yaml") -> Path:
    rules = tmp_path / "rules"
    rules.mkdir(exist_ok=True)
    (rules / name).write_text(text, encoding="utf-8")
    (rules / "filters.yaml").write_text(
        (BUNDLED_RULES / "filters.yaml").read_text(encoding="utf-8"), encoding="utf-8"
    )
    return rules


@pytest.fixture
def fam_lib(tmp_path) -> DHCPFingerprint:
    return DHCPFingerprint(rules_dir=_rules_dir(tmp_path))


def _v4(pools: list[dict], classes: list[dict] | None = None) -> GlobalConfig:
    dhcp4_dict: dict = {"subnets": [{"subnet": "10.0.1.0/24", "pools": pools}]}
    if classes is not None:
        dhcp4_dict["client-classes"] = classes
    return GlobalConfig.model_validate({"dhcp4": dhcp4_dict})


def _pool(rng: str, *classes: str) -> dict:
    pool: dict = {"range": rng}
    if classes:
        pool["client-classes"] = list(classes)
    return pool


def _names(config: GlobalConfig, lib: DHCPFingerprint) -> list[str]:
    classes = dhcp4.build(config, fingerprint_library=lib)["Dhcp4"]["client-classes"]
    return [entry["name"] for entry in classes if entry["name"] not in lib.filter_names()]


# ---- Loader ----


def test_family_generated_when_family_rule_precedes_members(fam_lib):
    assert fam_lib.lookup("Fam")["test"] == "member('A') or member('B')"
    assert fam_lib.family_members("Fam") == ["A", "B"]
    assert fam_lib.family_members("A") == []
    assert fam_lib.family_members("missing") == []


def test_family_with_one_member_has_bare_member_test(tmp_path):
    text = "- name: Only\n  test: x\n- name: Fam\n  include_family: true\n"
    lib = DHCPFingerprint(rules_dir=_rules_dir(tmp_path, text))
    assert lib.lookup("Fam")["test"] == "member('Only')"


def test_family_members_returns_a_copy(fam_lib):
    fam_lib.family_members("Fam").clear()
    assert fam_lib.family_members("Fam") == ["A", "B"]


def test_include_family_false_behaves_like_absent(tmp_path):
    text = "- name: Plain\n  include_family: false\n  test: x\n"
    lib = DHCPFingerprint(rules_dir=_rules_dir(tmp_path, text))
    assert lib.lookup("Plain")["test"] == "x"
    assert lib.family_members("Plain") == []


@pytest.mark.parametrize(
    ("text", "fragment"),
    [
        ("- name: Fam\n  include_family: 'yes'\n- name: A\n  test: x\n", "must be a boolean"),
        ("- name: Fam\n  include_family: 1\n- name: A\n  test: x\n", "must be a boolean"),
        ("- name: Fam\n  include_family: true\n  test: y\n- name: A\n  test: x\n", "'test'"),
        (
            "- name: Fam\n  include_family: true\n  template-test: y\n- name: A\n  test: x\n",
            "template-test",
        ),
        (
            "- name: Fam\n  include_family: true\n  test_conditions: y\n- name: A\n  test: x\n",
            "test_conditions",
        ),
        (
            "- name: F1\n  include_family: true\n- name: F2\n  include_family: true\n"
            "- name: A\n  test: x\n",
            "at most one",
        ),
        ("- name: Fam\n  include_family: true\n", "at least one"),
    ],
)
def test_invalid_family_rules_raise_naming_file_and_rule(tmp_path, text, fragment):
    with pytest.raises(ValueError, match="fam.yaml") as exc_info:
        DHCPFingerprint(rules_dir=_rules_dir(tmp_path, text))
    assert fragment in str(exc_info.value)
    assert "Fam" in str(exc_info.value) or "F1" in str(exc_info.value)


def test_family_rule_in_filters_file_is_rejected(tmp_path):
    rules = tmp_path / "rules"
    rules.mkdir()
    (rules / "filters.yaml").write_text(
        "- name: Fam\n  include_family: true\n- name: A\n  test: x\n", encoding="utf-8"
    )
    with pytest.raises(ValueError, match="filters.yaml.*Fam.*not allowed"):
        DHCPFingerprint(rules_dir=rules)


# ---- DHCPv4 builder ----


def test_pool_guarded_by_family_emits_members_then_family(fam_lib):
    config = _v4([_pool("10.0.1.10 - 10.0.1.50", "Fam")])
    assert _names(config, fam_lib) == ["A", "B", "Fam"]
    classes = dhcp4.build(config, fingerprint_library=fam_lib)["Dhcp4"]["client-classes"]
    assert classes[-1] == {"name": "Fam", "test": "member('A') or member('B')"}


@pytest.mark.parametrize(
    ("first", "second", "expected"),
    [
        (("A",), ("Fam",), ["A", "B", "Fam"]),
        (("Fam",), ("B",), ["A", "B", "Fam"]),
        (("B",), ("Fam",), ["B", "A", "Fam"]),
    ],
)
def test_direct_member_references_do_not_duplicate(fam_lib, first, second, expected):
    config = _v4(
        [
            _pool("10.0.1.10 - 10.0.1.50", *first),
            _pool("10.0.1.51 - 10.0.1.90", *second),
        ]
    )
    assert _names(config, fam_lib) == expected


def test_member_referenced_before_and_after_family(fam_lib):
    config = _v4(
        [
            _pool("10.0.1.10 - 10.0.1.30", "B"),
            _pool("10.0.1.31 - 10.0.1.50", "Fam"),
            _pool("10.0.1.51 - 10.0.1.70", "A"),
        ]
    )
    assert _names(config, fam_lib) == ["B", "A", "Fam"]


def test_user_declared_member_is_skipped_in_library_section(fam_lib):
    config = _v4(
        [_pool("10.0.1.10 - 10.0.1.50", "Fam")],
        classes=[{"name": "A", "test": "option[60].text == 'mine'"}],
    )
    assert _names(config, fam_lib) == ["B", "Fam", "A"]


def test_name_only_family_declaration_emits_members_in_library_section(fam_lib):
    config = _v4([_pool("10.0.1.10 - 10.0.1.50")], classes=[{"name": "Fam"}])
    classes = dhcp4.build(config, fingerprint_library=fam_lib)["Dhcp4"]["client-classes"]
    names = [entry["name"] for entry in classes if entry["name"] not in fam_lib.filter_names()]
    assert names == ["A", "B", "Fam"]
    assert classes[-1]["test"] == "member('A') or member('B')"


def test_family_with_own_test_does_not_emit_members(fam_lib):
    config = _v4(
        [_pool("10.0.1.10 - 10.0.1.50", "Fam")],
        classes=[{"name": "Fam", "test": "option[60].text == 'x'"}],
    )
    assert _names(config, fam_lib) == ["Fam"]


def test_catchall_excludes_family_by_member(fam_lib):
    config = _v4([_pool("10.0.1.10 - 10.0.1.50", "Fam"), _pool("10.0.1.51 - 10.0.1.90")])
    classes = dhcp4.build(config, fingerprint_library=fam_lib)["Dhcp4"]["client-classes"]
    assert classes[-1]["test"] == "not member('Fam')"


# ---- DHCPv6 builder ----


def test_dhcpv6_na_and_pd_pools_emit_members_first(fam_lib):
    for pool in (
        {"pool-type": "na", "range": "auto", "client-classes": ["Fam"]},
        {
            "pool-type": "pd",
            "prefix": "2001:db8:100::",
            "prefix-len": 56,
            "delegated-len": 64,
            "client-classes": ["Fam"],
        },
    ):
        config = GlobalConfig.model_validate(
            {"dhcp6": {"subnets": [{"subnet": "2001:db8:1::/64", "pools": [pool]}]}}
        )
        classes = dhcp6.build(config, fingerprint_library=fam_lib)["Dhcp6"]["client-classes"]
        assert [entry["name"] for entry in classes] == ["A", "B", "Fam"]
        assert classes[-1]["test"] == "member('A') or member('B')"


# ---- Bundled LinuxDesktop ----


@pytest.fixture(scope="module")
def bundled() -> DHCPFingerprint:
    return DHCPFingerprint()


def test_bundled_linux_desktop_is_family_of_linux_rules(bundled):
    assert bundled.family_members("LinuxDesktop") == ["Fedora"]
    assert bundled.lookup("LinuxDesktop")["test"] == "member('Fedora')"


def test_bundled_pool_guarded_by_linux_desktop(bundled):
    config = _v4([_pool("10.0.1.10 - 10.0.1.50", "LinuxDesktop"), _pool("10.0.1.51 - 10.0.1.90")])
    classes = dhcp4.build(config, fingerprint_library=bundled)["Dhcp4"]["client-classes"]
    by_name = {entry["name"]: entry for entry in classes}
    names = [entry["name"] for entry in classes]
    assert names[names.index("Fedora") + 1] == "LinuxDesktop"
    assert by_name["LinuxDesktop"]["test"] == "member('Fedora')"
    assert by_name["CatchAll_1"]["test"] == "not member('LinuxDesktop')"


def test_bundled_name_only_linux_desktop_declaration(bundled):
    config = _v4([_pool("10.0.1.10 - 10.0.1.50")], classes=[{"name": "LinuxDesktop"}])
    classes = dhcp4.build(config, fingerprint_library=bundled)["Dhcp4"]["client-classes"]
    names = [entry["name"] for entry in classes]
    assert names[-2:] == ["Fedora", "LinuxDesktop"]
    assert classes[-1]["test"] == "member('Fedora')"


# ---- Validation ----


def _validate(tmp_path: Path, lib: DHCPFingerprint, classes_yaml: str, pool_class: str = ""):
    class_line = f"          client-class: {pool_class}\n" if pool_class else ""
    text = (
        "dhcp4:\n"
        f"  client-classes:\n{classes_yaml}"
        "  subnets:\n"
        "    - subnet: 10.0.1.0/24\n"
        "      pools:\n"
        "        - range: 10.0.1.10 - 10.0.1.50\n"
        f"{class_line}"
    )
    path = tmp_path / "config.yaml"
    path.write_text(text)
    raw = loader.load(path)
    errors, _ = validate_classification(input_models.parse(raw), raw, lib)
    return errors


def test_library_family_with_user_declared_member_is_an_error(tmp_path, fam_lib):
    errors = _validate(
        tmp_path,
        fam_lib,
        "    - name: A\n      test: \"option[60].text == 'x'\"\n",
        pool_class="Fam",
    )
    assert len(errors) == 1
    assert '"A"' in errors[0].message and '"Fam"' in errors[0].message
    assert errors[0].yaml_path == "dhcp4.client-classes[0].name"
    assert "declare" in errors[0].suggestion


def test_family_not_used_is_not_checked(tmp_path, fam_lib):
    assert _validate(tmp_path, fam_lib, "    - name: A\n      test: x\n") == []


def test_name_only_family_after_members_is_ok(tmp_path, bundled):
    assert _validate(tmp_path, bundled, "    - name: Fedora\n    - name: LinuxDesktop\n") == []


def test_name_only_family_before_member_is_an_error(tmp_path, bundled):
    errors = _validate(tmp_path, bundled, "    - name: LinuxDesktop\n    - name: Fedora\n")
    assert len(errors) == 1
    assert errors[0].yaml_path == "dhcp4.client-classes[1].name"
    assert "move" in errors[0].suggestion


def test_family_with_own_test_is_never_checked(tmp_path, bundled):
    classes = (
        "    - name: LinuxDesktop\n      test: \"option[60].text == 'x'\"\n    - name: Fedora\n"
    )
    assert _validate(tmp_path, bundled, classes) == []
