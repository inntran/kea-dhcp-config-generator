"""Fingerprint rule catalog for Kea client classification.

DHCPFingerprint loads bundled YAML rule files and provides name-based lookup,
fuzzy matching for typo correction, and version pinning validation.
Rules may author a YAML condition tree under 'test_conditions'; it is rendered to the
one-line Kea 'test' string at load time (see match.py).

Story scope:
  3.1: rule files + lookup()
  3.2 (this story): version() + fuzzy_match() + version pinning check in __init__()
  3.3: builder integration (passed as dependency to builders.dhcp4.build())
"""

import difflib
import importlib.metadata
import re
from pathlib import Path
from typing import Any

from ruamel.yaml import YAML

from kea_dhcp_config_generator.fingerprints.match import render_match
from kea_dhcp_config_generator.validation.errors import ConfigWarning

FILTERS_FILE_NAME = "filters.yaml"


def _normalize_rule(rule: dict, source: str) -> dict:
    """Render a 'test_conditions' tree into rule['test'] in place; source is the rule file name."""
    if "test_conditions" in rule:
        name = rule.get("name")
        if "test" in rule or "template-test" in rule:
            raise ValueError(
                f"{source}: rule '{name}' must not combine 'test_conditions' "
                "with 'test' or 'template-test'"
            )
        rule["test"] = render_match(
            rule["test_conditions"], where=f"{source}: rule '{name}' test_conditions"
        )
    return rule


class DHCPFingerprint:
    """Catalog of named DHCP fingerprint rules for Kea client classification.

    Rules are loaded from fingerprints/rules/*.yaml in alphabetical filename order.
    Within each file, rules are loaded in YAML file order (preserving definition order
    for Kea class priority — first match wins when classes are evaluated). A rule with
    include_family carries its own expression and causes its same-file rules to be
    emitted first.
    """

    def __init__(self, pinned_version: str | None = None, *, rules_dir: Path | None = None) -> None:
        self._rules: dict[str, dict[str, Any]] = {}
        self._family_members: dict[str, list[str]] = {}
        self._family_rule_sources: dict[str, str] = {}
        self._filter_names: list[str] = []
        self.warnings: list[ConfigWarning] = []
        self._load_rules(rules_dir if rules_dir is not None else Path(__file__).parent / "rules")
        if pinned_version is not None:
            self._check_version(pinned_version)

    def _load_rules(self, rules_dir: Path) -> None:
        """Load all *.yaml rule files from rules_dir in alphabetical order."""
        yaml = YAML(typ="safe")
        for rule_file in sorted(rules_dir.glob("*.yaml")):
            with rule_file.open(encoding="utf-8") as f:
                rules = yaml.load(f)
            if rules:
                file_rules: list[dict] = []
                for rule in rules:
                    _normalize_rule(rule, rule_file.name)
                    self._rules[rule["name"]] = rule
                    file_rules.append(rule)
                    if rule_file.name == FILTERS_FILE_NAME:
                        self._filter_names.append(rule["name"])
                self._apply_family(file_rules, rule_file.name)
        self._validate_family_references()

    def _apply_family(self, file_rules: list[dict], source: str) -> None:
        """Record the same-file members of an include_family rule."""
        family_rules = []
        for rule in file_rules:
            name = rule.get("name")
            flag = rule.get("include_family")
            if flag is None:
                continue
            if not isinstance(flag, bool):
                raise ValueError(f"{source}: rule '{name}' include_family must be a boolean")
            if not flag:
                continue
            if source == FILTERS_FILE_NAME:
                raise ValueError(
                    f"{source}: rule '{name}' include_family is not allowed in {FILTERS_FILE_NAME}"
                )
            family_rules.append(rule)
        if not family_rules:
            return
        if len(family_rules) > 1:
            names = ", ".join(f"'{rule['name']}'" for rule in family_rules)
            raise ValueError(
                f"{source}: at most one include_family rule is allowed per file (found {names})"
            )
        family_rule = family_rules[0]
        name = family_rule["name"]
        if not any(key in family_rule for key in ("test", "template-test", "test_conditions")):
            raise ValueError(
                f"{source}: rule '{name}' include_family requires an explicit "
                "'test', 'template-test' or 'test_conditions' expression"
            )
        members = [rule["name"] for rule in file_rules if rule is not family_rule]
        if not members:
            raise ValueError(
                f"{source}: rule '{name}' include_family requires at least one other rule "
                "in the file"
            )
        self._family_members[name] = members
        self._family_rule_sources[name] = source

    def _validate_family_references(self) -> None:
        """Require bundled rules referenced by family expressions to share their file."""
        for name, members in self._family_members.items():
            rule = self._rules[name]
            source = self._family_rule_sources[name]
            for expression in (rule.get("test"), rule.get("template-test")):
                if not isinstance(expression, str):
                    continue
                for referenced_name in re.findall(r"member\s*\(\s*'([^']+)'\s*\)", expression):
                    if referenced_name in self._rules and referenced_name not in members:
                        raise ValueError(
                            f"{source}: rule '{name}' references bundled rule "
                            f"'{referenced_name}' from another file; a family rule may only "
                            "reference rules in its own file"
                        )

    def family_members(self, name: str) -> list[str]:
        """Return same-file rules emitted before an include_family rule ([] for others)."""
        return list(self._family_members.get(name, []))

    def lookup(self, name: str) -> dict[str, Any] | None:
        """Look up a rule by name.

        Returns the rule dict if found, None otherwise (never raises).
        """
        return self._rules.get(name)

    def names(self) -> list[str]:
        """Return rule names in load order."""
        return list(self._rules)

    def filter_names(self) -> list[str]:
        """Return names from filters.yaml in file order."""
        return list(self._filter_names)

    def version(self) -> str:
        """Return the installed package version (used as fingerprint library version)."""
        return importlib.metadata.version("kea-dhcp-config-generator")

    def _check_version(self, pinned_version: str) -> None:
        """Compare pinned_version against installed; append ConfigWarning if different."""
        installed = self.version()
        if pinned_version != installed:
            self.warnings.append(
                ConfigWarning(
                    message=(
                        f"Fingerprint library version mismatch: "
                        f"pinned={pinned_version!r}, installed={installed!r}"
                    ),
                    yaml_path="fingerprint_library_version",
                    line=None,
                    suggestion=(
                        f"Update fingerprint_library_version to {installed!r} "
                        f"or pin to the version you validated against"
                    ),
                )
            )

    def fuzzy_match(self, name: str, *, n: int = 5, cutoff: float = 0.6) -> list[str]:
        """Return up to n rule names that are close matches to name.

        Uses difflib.get_close_matches (Ratcliff/Obershelp algorithm).
        Returns empty list if no close matches found (never raises).

        Args:
            name: The rule name to look up (potentially misspelled).
            n: Maximum number of suggestions to return (default 5).
            cutoff: Minimum similarity ratio 0–1 (default 0.6).
        """
        return difflib.get_close_matches(name, self._rules.keys(), n=n, cutoff=cutoff)
