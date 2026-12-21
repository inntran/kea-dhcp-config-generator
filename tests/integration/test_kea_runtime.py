"""Validate every bundled sample with the pinned Kea runtime image."""

from __future__ import annotations

import json
import logging
import os
import shutil
import subprocess
from pathlib import Path

import pytest

from kea_dhcp_config_generator import generate
from kea_dhcp_config_generator.fingerprints import DHCPFingerprint
from kea_dhcp_config_generator.fingerprints.match import render_match

IMAGE = "localhost/kea-test:3.2"
SAMPLES_DIR = Path(__file__).resolve().parents[2] / "samples"
SAMPLES = sorted(SAMPLES_DIR.glob("*.yaml"))
VALID_FIXTURES_DIR = Path(__file__).resolve().parent / "fixtures" / "valid"
VALID_FIXTURES = sorted(VALID_FIXTURES_DIR.glob("*.yaml"))
RUNTIME_CONFIGS = [*SAMPLES, *VALID_FIXTURES]
SECRETS_DIR = Path(__file__).resolve().parent / "kea" / "secrets"
logger = logging.getLogger(__name__)


def _runtime_unavailable(reason: str) -> None:
    if os.environ.get("KEA_RUNTIME_REQUIRED") == "1":
        pytest.fail(reason)
    pytest.skip(reason)


def _runtime_check_config(config_path: Path, protocol: str) -> Path:
    """Copy a config and remove host-specific interfaces for container validation."""
    config = json.loads(config_path.read_text(encoding="utf-8"))
    protocol_config = config[protocol]
    if "interfaces-config" in protocol_config:
        protocol_config["interfaces-config"]["interfaces"] = []
    for subnet_key in ("subnet4", "subnet6"):
        for subnet in protocol_config.get(subnet_key, []):
            if isinstance(subnet, dict):
                subnet.pop("interface", None)
    runtime_path = config_path.with_name(f"{config_path.stem}-runtime-check{config_path.suffix}")
    runtime_path.write_text(json.dumps(config, indent=2) + "\n", encoding="utf-8")
    return runtime_path


@pytest.fixture(scope="module")
def kea_runtime_available() -> None:
    """Check runtime prerequisites and log the Kea version exactly once."""
    if shutil.which("podman") is None:
        _runtime_unavailable("podman is not on PATH")

    image_check = subprocess.run(
        ["podman", "image", "exists", IMAGE],
        capture_output=True,
        text=True,
        check=False,
    )
    if image_check.returncode != 0:
        detail = (image_check.stdout + image_check.stderr).strip()
        _runtime_unavailable(f"required Kea image {IMAGE} is unavailable: {detail}")

    version = subprocess.run(
        [
            "podman",
            "run",
            "--rm",
            "--cap-add=NET_BIND_SERVICE,NET_RAW",
            "-v",
            f"{SECRETS_DIR}:/etc/kea/secrets:ro,Z",
            IMAGE,
            "kea-dhcp4",
            "-V",
        ],
        capture_output=True,
        text=True,
        check=False,
    )
    version_output = version.stdout + version.stderr
    assert version.returncode == 0, f"kea-dhcp4 -V failed:\n{version_output}"
    assert "3.2.1" in version_output, f"expected Kea 3.2.1, got:\n{version_output}"
    logger.info("Kea runtime version:\n%s", version_output.strip())


@pytest.mark.parametrize("sample", RUNTIME_CONFIGS, ids=lambda path: path.stem)
@pytest.mark.kea
def test_samples_pass_kea_config_check(
    tmp_path: Path, sample: Path, kea_runtime_available: None
) -> None:
    """Generate each sample/valid fixture and ask Kea to parse every output protocol."""
    result = generate(sample, output_dir=tmp_path, overwrite=True)
    configs = (
        ("kea-dhcp4", "Dhcp4", result.dhcp4_path),
        ("kea-dhcp6", "Dhcp6", result.dhcp6_path),
    )
    for daemon, protocol, config_path in configs:
        if config_path is None:
            continue
        # Rootless container interfaces differ from the target host's interfaces.
        runtime_config_path = _runtime_check_config(config_path, protocol)
        command = [
            "podman",
            "run",
            "--rm",
            "--cap-add=NET_BIND_SERVICE,NET_RAW",
            "-v",
            f"{tmp_path}:/cfg:ro,Z",
            "-v",
            f"{SECRETS_DIR}:/etc/kea/secrets:ro,Z",
            IMAGE,
            daemon,
            "-t",
            f"/cfg/{runtime_config_path.name}",
        ]
        checked = subprocess.run(command, capture_output=True, text=True, check=False)
        output = checked.stdout + checked.stderr
        assert checked.returncode == 0, f"{daemon} rejected {sample.name}:\n{output}"
        assert "ERROR" not in output, f"{daemon} logged ERROR for {sample.name}:\n{output}"
        assert "DEPRECATED" not in output, (
            f"{daemon} logged DEPRECATED for {sample.name}:\n{output}"
        )


@pytest.mark.kea
def test_name_only_overrides_for_all_fingerprint_rules_pass_kea_config_check(
    tmp_path: Path, kea_runtime_available: None
) -> None:
    """Kea validates bundled rules through overrides and automatic filter emission."""
    library = DHCPFingerprint()
    filter_names = set(library.filter_names())
    names = [
        name
        for name in library.names()
        if name not in filter_names and not library.family_members(name)
    ]
    declarations = "\n".join(f"    - name: {name}" for name in names)
    source = tmp_path / "all-rule-overrides.yaml"
    source.write_text(
        f"dhcp4:\n  client-classes:\n{declarations}\n  subnets:\n    - subnet: 192.0.2.0/24\n",
        encoding="utf-8",
    )
    result = generate(source, output_dir=tmp_path, overwrite=True)
    assert result.dhcp4_path is not None
    runtime_config_path = _runtime_check_config(result.dhcp4_path, "Dhcp4")
    checked = subprocess.run(
        [
            "podman",
            "run",
            "--rm",
            "--cap-add=NET_BIND_SERVICE,NET_RAW",
            "-v",
            f"{tmp_path}:/cfg:ro,Z",
            "-v",
            f"{SECRETS_DIR}:/etc/kea/secrets:ro,Z",
            IMAGE,
            "kea-dhcp4",
            "-t",
            f"/cfg/{runtime_config_path.name}",
        ],
        capture_output=True,
        text=True,
        check=False,
    )
    output = checked.stdout + checked.stderr
    assert checked.returncode == 0, f"kea-dhcp4 rejected bundled rule overrides:\n{output}"
    assert "ERROR" not in output
    assert "DEPRECATED" not in output


def _assert_dhcp4_config_passes_kea(tmp_path: Path, yaml_text: str) -> None:
    source = tmp_path / "family.yaml"
    source.write_text(yaml_text, encoding="utf-8")
    result = generate(source, output_dir=tmp_path, overwrite=True)
    assert result.dhcp4_path is not None
    runtime_config_path = _runtime_check_config(result.dhcp4_path, "Dhcp4")
    checked = subprocess.run(
        [
            "podman",
            "run",
            "--rm",
            "--cap-add=NET_BIND_SERVICE,NET_RAW",
            "-v",
            f"{tmp_path}:/cfg:ro,Z",
            "-v",
            f"{SECRETS_DIR}:/etc/kea/secrets:ro,Z",
            IMAGE,
            "kea-dhcp4",
            "-t",
            f"/cfg/{runtime_config_path.name}",
        ],
        capture_output=True,
        text=True,
        check=False,
    )
    output = checked.stdout + checked.stderr
    assert checked.returncode == 0, f"kea-dhcp4 rejected family config:\n{output}"
    assert "ERROR" not in output
    assert "DEPRECATED" not in output


@pytest.mark.kea
def test_family_rule_guarding_a_pool_passes_kea_config_check(
    tmp_path: Path, kea_runtime_available: None
) -> None:
    _assert_dhcp4_config_passes_kea(
        tmp_path,
        "dhcp4:\n"
        "  subnets:\n"
        "    - subnet: 192.0.2.0/24\n"
        "      pools:\n"
        "        - range: 192.0.2.10 - 192.0.2.50\n"
        "          client-class: LinuxDesktop\n"
        "        - range: 192.0.2.51 - 192.0.2.90\n",
    )


@pytest.mark.kea
def test_name_only_family_declaration_passes_kea_config_check(
    tmp_path: Path, kea_runtime_available: None
) -> None:
    _assert_dhcp4_config_passes_kea(
        tmp_path,
        "dhcp4:\n"
        "  client-classes:\n"
        "    - name: LinuxDesktop\n"
        "    - name: VoIP\n"
        "  subnets:\n"
        "    - subnet: 192.0.2.0/24\n",
    )


@pytest.mark.kea
def test_rendered_test_conditions_tree_passes_kea_config_check(
    tmp_path: Path, kea_runtime_available: None
) -> None:
    """A nested all_of/any_of/not/expression-equals_any_of tree renders for Kea."""
    test = render_match(
        {
            "all_of": [
                "substring(option[61].hex, 0, 1) == 0x01",
                {
                    "any_of": [
                        {
                            "expression": "option[55].hex",
                            "equals_any_of": ["0x0103060f", "0x0103060c"],
                        }
                    ]
                },
                {"not": "option[60].text == 'test'"},
            ]
        },
        where="runtime test_conditions",
    )
    source = tmp_path / "test-conditions-tree.yaml"
    source.write_text(
        "dhcp4:\n  client-classes:\n    - name: MatchTree\n"
        f'      test: "{test}"\n'
        "  subnets:\n    - subnet: 192.0.2.0/24\n",
        encoding="utf-8",
    )
    result = generate(source, output_dir=tmp_path, overwrite=True)
    assert result.dhcp4_path is not None
    runtime_config_path = _runtime_check_config(result.dhcp4_path, "Dhcp4")
    checked = subprocess.run(
        [
            "podman",
            "run",
            "--rm",
            "--cap-add=NET_BIND_SERVICE,NET_RAW",
            "-v",
            f"{tmp_path}:/cfg:ro,Z",
            "-v",
            f"{SECRETS_DIR}:/etc/kea/secrets:ro,Z",
            IMAGE,
            "kea-dhcp4",
            "-t",
            f"/cfg/{runtime_config_path.name}",
        ],
        capture_output=True,
        text=True,
        check=False,
    )
    output = checked.stdout + checked.stderr
    assert checked.returncode == 0, f"kea-dhcp4 rejected rendered test_conditions tree:\n{output}"
    assert "ERROR" not in output
    assert "DEPRECATED" not in output


@pytest.mark.parametrize(
    ("config", "expected_interfaces"),
    [
        ({"Dhcp4": {"interfaces-config": {"interfaces": ["eth0"]}}}, []),
        ({"Dhcp6": {"valid-lifetime": 7200}}, None),
    ],
)
def test_runtime_check_config_copies_and_adjusts_interfaces(
    tmp_path: Path, config: dict, expected_interfaces: list[str] | None
) -> None:
    source = tmp_path / "kea-config.json"
    source.write_text(json.dumps(config), encoding="utf-8")

    runtime_copy = _runtime_check_config(source, next(iter(config)))

    assert runtime_copy != source
    assert json.loads(source.read_text(encoding="utf-8")) == config
    copied_config = json.loads(runtime_copy.read_text(encoding="utf-8"))
    if expected_interfaces is not None:
        assert copied_config["Dhcp4"]["interfaces-config"]["interfaces"] == expected_interfaces
    else:
        assert copied_config == config


def test_runtime_check_config_removes_host_specific_subnet_interface(tmp_path: Path) -> None:
    config = {"Dhcp4": {"subnet4": [{"subnet": "10.0.0.0/24", "interface": "eth0"}]}}
    source = tmp_path / "kea-config.json"
    source.write_text(json.dumps(config), encoding="utf-8")

    runtime_copy = _runtime_check_config(source, "Dhcp4")

    assert json.loads(source.read_text(encoding="utf-8")) == config
    assert json.loads(runtime_copy.read_text(encoding="utf-8")) == {
        "Dhcp4": {"subnet4": [{"subnet": "10.0.0.0/24"}]}
    }
