"""Semantic validation: subnet/pool/reservation checks and client-class checks.

This module is intentionally separate from validation/errors.py (types) and from
models/input.py (structural validation). It runs AFTER structural validation
succeeds, against a fully validated GlobalConfig.

Story 4.3 added `validate_classification()`; subnet/pool/reservation checks live
in `validate_semantic()`.
"""

from __future__ import annotations

import ipaddress
from difflib import get_close_matches

from ruamel.yaml.comments import CommentedMap

from kea_dhcp_config_generator.builders import pools as pool_utils
from kea_dhcp_config_generator.fingerprints import DHCPFingerprint
from kea_dhcp_config_generator.models.input import (
    GlobalConfig,
    PoolV6NaModel,
    PoolV6PdModel,
    SubnetV4Model,
    SubnetV6Model,
    _extract_line,
)
from kea_dhcp_config_generator.validation.errors import (
    ConfigWarning,
    FingerprintError,
    SubnetConfigError,
)

KEA_BUILTIN_CLASS_NAMES: frozenset[str] = frozenset(
    {"ALL", "KNOWN", "UNKNOWN", "DROP", "SKIP_DDNS"}
)
KEA_BUILTIN_CLASS_PREFIXES: tuple[str, ...] = (
    "VENDOR_CLASS_",
    "HA_",
    "AFTER_",
    "EXTERNAL_",
)


def _is_builtin_class(name: str) -> bool:
    return name in KEA_BUILTIN_CLASS_NAMES or name.startswith(KEA_BUILTIN_CLASS_PREFIXES)


def validate_semantic(
    config: GlobalConfig,
    raw: CommentedMap,
) -> list[SubnetConfigError]:
    """Run all subnet/pool/reservation semantic checks. Returns a flat error list.

    Collect-all: never raises; concatenates results from each check across both
    the DHCPv4 (Story 4.2) and DHCPv6 (Story 5.3) stacks.
    """
    errors: list[SubnetConfigError] = []
    profile_names = set(config.option_profiles)
    if config.dhcp4 is not None:
        subnets = config.dhcp4.subnets
        errors.extend(_check_subnet_overlaps(subnets, raw))
        exclude_24_endpoints = bool(
            config.dhcp4.compatibility and config.dhcp4.compatibility.exclude_first_last_24
        )
        errors.extend(_check_pool_bounds(subnets, raw, exclude_24_endpoints))
        errors.extend(_check_pool_overlaps_v4(subnets, raw))
        errors.extend(_check_duplicate_reservation_ips(subnets, raw))
        errors.extend(_check_option_profile_refs(subnets, "dhcp4", profile_names, raw))
        errors.extend(_check_next_server_option_data(raw))
    if config.dhcp6 is not None:
        subnets6 = config.dhcp6.subnets
        errors.extend(_check_subnet_overlaps_v6(subnets6, raw))
        errors.extend(_check_pool_bounds_v6(subnets6, raw))
        errors.extend(_check_pool_overlaps_v6(subnets6, raw))
        errors.extend(_check_duplicate_reservation_duids_v6(subnets6, raw))
        errors.extend(_check_duplicate_reservation_ips_v6(subnets6, raw))
        errors.extend(_check_option_profile_refs(subnets6, "dhcp6", profile_names, raw))
    return errors


def _check_next_server_option_data(raw: CommentedMap) -> list[SubnetConfigError]:
    """Reject the IPv4 header field when it is incorrectly configured as an option."""
    dhcp4 = raw.get("dhcp4", {})
    if not isinstance(dhcp4, dict):
        return []

    scopes: list[tuple[tuple, object]] = [(("dhcp4", "option-data"), dhcp4.get("option-data", []))]
    raw_subnets = dhcp4.get("subnets", [])
    if isinstance(raw_subnets, list):
        for i, subnet in enumerate(raw_subnets):
            if not isinstance(subnet, dict):
                continue
            subnet_loc = ("dhcp4", "subnets", i)
            scopes.append(((*subnet_loc, "option-data"), subnet.get("option-data", [])))
            for field in ("pools", "reservations"):
                raw_entries = subnet.get(field, [])
                if not isinstance(raw_entries, list):
                    continue
                for j, item in enumerate(raw_entries):
                    if isinstance(item, dict):
                        scopes.append(
                            ((*subnet_loc, field, j, "option-data"), item.get("option-data", []))
                        )
    raw_classes = dhcp4.get("client-classes", [])
    if isinstance(raw_classes, list):
        for i, client_class in enumerate(raw_classes):
            if isinstance(client_class, dict):
                scopes.append(
                    (
                        ("dhcp4", "client-classes", i, "option-data"),
                        client_class.get("option-data", []),
                    )
                )

    errors: list[SubnetConfigError] = []
    suggestion = (
        "next-server is a DHCPv4 header field, not an option: use the `next-server` key on dhcp4, "
        "the subnet, the host reservation or a client class (pools cannot set it)"
    )
    for option_loc, raw_options in scopes:
        if not isinstance(raw_options, list):
            continue
        for i, option in enumerate(raw_options):
            if not isinstance(option, dict) or option.get("name") != "next-server":
                continue
            name_loc = (*option_loc, i, "name")
            errors.append(
                SubnetConfigError(
                    message=(
                        "option-data entry 'next-server' is invalid: it is a DHCPv4 header field"
                    ),
                    yaml_path=".".join(
                        f"[{part}]" if isinstance(part, int) else str(part) for part in name_loc
                    ).replace(".[", "["),
                    line=_extract_line(raw, name_loc),
                    suggestion=suggestion,
                )
            )
    return errors


def _check_option_profile_refs(
    subnets: list[SubnetV4Model] | list[SubnetV6Model],
    stack: str,
    profile_names: set[str],
    raw: CommentedMap,
) -> list[SubnetConfigError]:
    """Verify every subnet's `option_profile` names a defined profile.

    Resolving this here (rather than only in the builder) means a typoed
    reference surfaces through the collect-all validate() path with a YAML line
    and a fuzzy suggestion, instead of raising a bare KeaConfigError at build
    time and bypassing --analysis-only / validate().
    """
    errors: list[SubnetConfigError] = []
    for i, subnet in enumerate(subnets):
        name = subnet.option_profile
        if name is None or name in profile_names:
            continue
        matches = get_close_matches(name, profile_names, n=1)
        suggestion = (
            f'did you mean "{matches[0]}"?'
            if matches
            else "define it under top-level option_profiles"
        )
        errors.append(
            SubnetConfigError(
                message=f'unknown option_profile "{name}"',
                yaml_path=f"{stack}.subnets[{i}].option_profile",
                line=_extract_line(raw, (stack, "subnets", i, "option_profile")),
                suggestion=suggestion,
            )
        )
    return errors


def _check_subnet_overlaps(
    subnets: list[SubnetV4Model],
    raw: CommentedMap,
) -> list[SubnetConfigError]:
    errors: list[SubnetConfigError] = []
    networks: list[ipaddress.IPv4Network | ipaddress.IPv6Network | None] = []
    for subnet in subnets:
        try:
            networks.append(ipaddress.ip_network(subnet.subnet, strict=False))
        except ValueError:
            networks.append(None)

    for i in range(len(subnets)):
        net_i = networks[i]
        if net_i is None:
            continue
        for j in range(i + 1, len(subnets)):
            net_j = networks[j]
            if net_j is None:
                continue
            if net_i.overlaps(net_j):
                errors.append(
                    SubnetConfigError(
                        message=(
                            f"subnet {subnets[j].subnet} overlaps with "
                            f"earlier subnet {subnets[i].subnet}"
                        ),
                        yaml_path=f"dhcp4.subnets[{j}]",
                        line=_extract_line(raw, ("dhcp4", "subnets", j)),
                        suggestion=(f"change {subnets[j].subnet} to a non-overlapping prefix"),
                    )
                )
    return errors


def _check_pool_bounds(
    subnets: list[SubnetV4Model],
    raw: CommentedMap,
    exclude_first_last_24: bool = False,
) -> list[SubnetConfigError]:
    errors: list[SubnetConfigError] = []
    for i, subnet in enumerate(subnets):
        try:
            network = ipaddress.ip_network(subnet.subnet, strict=False)
        except ValueError:
            continue
        has_reserved_endpoints = network.prefixlen <= 30
        if has_reserved_endpoints:
            first_usable = network.network_address + 1
            last_usable = network.broadcast_address - 1
            if exclude_first_last_24 and network.prefixlen == 24:
                first_usable = network.network_address
                last_usable = network.broadcast_address
        else:
            # RFC 3021 (/31) and /32: endpoint addresses are usable.
            first_usable = network.network_address
            last_usable = network.broadcast_address
        broadcast = network.broadcast_address
        cursor: ipaddress.IPv4Address | None = None

        for k, pool in enumerate(subnet.pools):
            if pool.range is None or pool.range == "auto":
                try:
                    _, cursor = pool_utils.resolve_pool_range_v4(pool, subnet.subnet, cursor)
                except ValueError as exc:
                    pool_loc = ("dhcp4", "subnets", i, "pools", k)
                    range_yaml_path = (
                        f"dhcp4.subnets[{i}].pools[{k}].range"
                        if pool.range is not None
                        else f"dhcp4.subnets[{i}].pools[{k}]"
                    )
                    line_loc = (*pool_loc, "range") if pool.range is not None else pool_loc
                    errors.append(
                        SubnetConfigError(
                            message=f"invalid pool range: {exc}",
                            yaml_path=range_yaml_path,
                            line=_extract_line(raw, line_loc),
                            suggestion=None,
                        )
                    )
                continue
            range_path = ("dhcp4", "subnets", i, "pools", k, "range")
            range_yaml_path = f"dhcp4.subnets[{i}].pools[{k}].range"
            try:
                start_str, end_str = pool_utils.parse_pool_range(pool.range)
            except ValueError as exc:
                errors.append(
                    SubnetConfigError(
                        message=f"invalid pool range: {exc}",
                        yaml_path=range_yaml_path,
                        line=_extract_line(raw, range_path),
                        suggestion=None,
                    )
                )
                continue

            try:
                start = ipaddress.ip_address(start_str)
                end = ipaddress.ip_address(end_str)
            except ValueError as exc:
                errors.append(
                    SubnetConfigError(
                        message=f"invalid pool range: {exc}",
                        yaml_path=range_yaml_path,
                        line=_extract_line(raw, range_path),
                        suggestion=None,
                    )
                )
                continue

            if (
                has_reserved_endpoints
                and end == broadcast
                and not (exclude_first_last_24 and network.prefixlen == 24)
            ):
                errors.append(
                    SubnetConfigError(
                        message=(f"pool end {end} is the broadcast address of {subnet.subnet}"),
                        yaml_path=range_yaml_path,
                        line=_extract_line(raw, range_path),
                        suggestion=f"use {broadcast - 1} instead",
                    )
                )
                continue

            if start < first_usable or end > last_usable or start > end:
                errors.append(
                    SubnetConfigError(
                        message=(f"pool range {start} - {end} is outside subnet {subnet.subnet}"),
                        yaml_path=range_yaml_path,
                        line=_extract_line(raw, range_path),
                        suggestion=(
                            f"valid range for {subnet.subnet} is {first_usable} - {last_usable}"
                        ),
                    )
                )
    return errors


def _check_pool_overlaps_v4(
    subnets: list[SubnetV4Model],
    raw: CommentedMap,
) -> list[SubnetConfigError]:
    """Reject intersecting DHCPv4 pool ranges after builder-equivalent resolution."""
    errors: list[SubnetConfigError] = []
    for i, subnet in enumerate(subnets):
        resolved: list[tuple[int, str, ipaddress.IPv4Address, ipaddress.IPv4Address]] = []
        cursor: ipaddress.IPv4Address | None = None
        try:
            for k, pool in enumerate(subnet.pools):
                pool_range, cursor = pool_utils.resolve_pool_range_v4(pool, subnet.subnet, cursor)
                start_text, end_text = pool_utils.parse_pool_range(pool_range)
                start = ipaddress.IPv4Address(start_text)
                end = ipaddress.IPv4Address(end_text)
                if start > end:
                    raise ValueError(f"pool range {pool_range!r} is inverted")
                resolved.append((k, pool_range, start, end))
        except ValueError:
            # Existing bound and pool-resolution diagnostics are more specific.
            continue

        for pos, (first_index, first_range, first_start, first_end) in enumerate(resolved):
            for later_index, later_range, later_start, later_end in resolved[pos + 1 :]:
                if first_start <= later_end and later_start <= first_end:
                    errors.append(
                        SubnetConfigError(
                            message=(
                                f"DHCPv4 pool {first_index + 1} range {first_range} overlaps "
                                f"pool {later_index + 1} range {later_range}"
                            ),
                            yaml_path=f"dhcp4.subnets[{i}].pools[{later_index}]",
                            line=_extract_line(raw, ("dhcp4", "subnets", i, "pools", later_index)),
                            suggestion="adjust the pool ranges so they do not overlap",
                        )
                    )
    return errors


def _check_duplicate_reservation_ips(
    subnets: list[SubnetV4Model],
    raw: CommentedMap,
) -> list[SubnetConfigError]:
    errors: list[SubnetConfigError] = []
    for i, subnet in enumerate(subnets):
        seen: dict[str, int | None] = {}
        for k, res in enumerate(subnet.reservations):
            ip = res.ip_address
            if ip is None:
                continue
            line_k = _extract_line(raw, ("dhcp4", "subnets", i, "reservations", k))
            if ip in seen:
                first_line = seen[ip]
                errors.append(
                    SubnetConfigError(
                        message=(
                            f"duplicate reservation ip-address {ip} "
                            f"at lines {first_line} and {line_k}"
                        ),
                        yaml_path=f"dhcp4.subnets[{i}].reservations[{k}]",
                        line=line_k,
                        suggestion=(
                            "each host reservation in a subnet must have a unique ip-address"
                        ),
                    )
                )
            else:
                seen[ip] = line_k
    return errors


# ---------------------------------------------------------------------------
# DHCPv6 semantic checks (Story 5.3)
# ---------------------------------------------------------------------------


def _check_subnet_overlaps_v6(
    subnets: list[SubnetV6Model],
    raw: CommentedMap,
) -> list[SubnetConfigError]:
    """Detect overlapping IPv6 prefixes among dhcp6 subnets.

    subnet.subnet is already an IPv6Network (parsed in models.input), so no
    string parsing is needed here.
    """
    errors: list[SubnetConfigError] = []
    for i in range(len(subnets)):
        net_i = subnets[i].subnet
        for j in range(i + 1, len(subnets)):
            net_j = subnets[j].subnet
            if net_i.overlaps(net_j):
                errors.append(
                    SubnetConfigError(
                        message=(f"subnet {net_j} overlaps with earlier subnet {net_i}"),
                        yaml_path=f"dhcp6.subnets[{j}]",
                        line=_extract_line(raw, ("dhcp6", "subnets", j)),
                        suggestion=f"change {net_j} to a non-overlapping prefix",
                    )
                )
    return errors


def _check_pool_bounds_v6(
    subnets: list[SubnetV6Model],
    raw: CommentedMap,
) -> list[SubnetConfigError]:
    """Verify each NA pool's explicit range falls within its parent IPv6 prefix.

    PD pools are not range-checked here (they delegate prefixes, not addresses);
    auto ranges are computed from the prefix and are in-bounds by construction.
    """
    errors: list[SubnetConfigError] = []
    for i, subnet in enumerate(subnets):
        network = subnet.subnet
        first = network.network_address
        last = network.broadcast_address  # all-ones host address of the prefix
        for k, pool in enumerate(subnet.pools):
            if isinstance(pool, PoolV6NaModel):
                if pool.range == "auto":
                    continue
                range_path = ("dhcp6", "subnets", i, "pools", k, "range")
                range_yaml_path = f"dhcp6.subnets[{i}].pools[{k}].range"
                try:
                    start_str, end_str = pool_utils.parse_pool_range(pool.range)
                    start = ipaddress.IPv6Address(start_str)
                    end = ipaddress.IPv6Address(end_str)
                except ValueError as exc:
                    errors.append(
                        SubnetConfigError(
                            message=f"invalid pool range: {exc}",
                            yaml_path=range_yaml_path,
                            line=_extract_line(raw, range_path),
                            suggestion=None,
                        )
                    )
                    continue

                if start < first or end > last or start > end:
                    # Suggest the conventional usable window (excluding the subnet-router
                    # anycast address and the all-ones host), but never step outside the
                    # prefix — for tiny prefixes like ::/128 first+1/last-1 would under/
                    # overflow the address space, so clamp to the prefix bounds.
                    lo = first + 1 if first < last else first
                    hi = last - 1 if last > first else last
                    errors.append(
                        SubnetConfigError(
                            message=(f"pool range {start} - {end} is outside subnet {network}"),
                            yaml_path=range_yaml_path,
                            line=_extract_line(raw, range_path),
                            suggestion=f"valid range for {network} is {lo} - {hi}",
                        )
                    )
                continue

            if isinstance(pool, PoolV6PdModel):
                pool_path = ("dhcp6", "subnets", i, "pools", k)
                pool_yaml_path = f"dhcp6.subnets[{i}].pools[{k}]"
                prefix_line = _extract_line(raw, pool_path)

                # NOTE: Kea deliberately does NOT require a PD pool's prefix to be
                # contained within the parent subnet — "the IPv6 prefixes delegated
                # for the particular subnet don't need to match the prefix of the
                # subnet" (Kea src/lib/dhcpsrv/subnet.cc Subnet::addPool, which skips
                # inRange() for Lease::TYPE_PD). So we validate only that the prefix
                # parses and that delegated-len is a sane delegation of prefix-len;
                # we must NOT reject an out-of-subnet PD prefix or we would flag
                # valid Kea configs.
                try:
                    ipaddress.IPv6Network(
                        f"{pool.prefix}/{pool.prefix_len}",
                        strict=False,
                    )
                except ValueError as exc:
                    errors.append(
                        SubnetConfigError(
                            message=f"invalid pd-pool prefix: {exc}",
                            yaml_path=f"{pool_yaml_path}.prefix",
                            line=_extract_line(raw, (*pool_path, "prefix")),
                            suggestion=None,
                        )
                    )

                if pool.delegated_len < pool.prefix_len or pool.delegated_len > 128:
                    errors.append(
                        SubnetConfigError(
                            message=(
                                f"delegated-len {pool.delegated_len} must be between "
                                f"prefix-len {pool.prefix_len} and 128"
                            ),
                            yaml_path=pool_yaml_path,
                            line=prefix_line,
                            suggestion=None,
                        )
                    )
    return errors


def _check_pool_overlaps_v6(
    subnets: list[SubnetV6Model],
    raw: CommentedMap,
) -> list[SubnetConfigError]:
    """Reject overlaps among IPv6 NA ranges and delegated-prefix spans."""
    errors: list[SubnetConfigError] = []
    for i, subnet in enumerate(subnets):
        resolved: list[tuple[int, str, ipaddress.IPv6Address, ipaddress.IPv6Address]] = []
        try:
            for k, pool in enumerate(subnet.pools):
                if isinstance(pool, PoolV6NaModel):
                    if pool.range == "auto":
                        start_text, end_text = pool_utils.calculate_pool_range(str(subnet.subnet))
                    else:
                        start_text, end_text = pool_utils.parse_pool_range(pool.range)
                    start = ipaddress.IPv6Address(start_text)
                    end = ipaddress.IPv6Address(end_text)
                    pool_range = f"{start} - {end}"
                    if start > end:
                        raise ValueError(f"NA pool range {pool_range!r} is inverted")
                elif isinstance(pool, PoolV6PdModel):
                    network = ipaddress.IPv6Network(
                        f"{pool.prefix}/{pool.prefix_len}", strict=False
                    )
                    start, end = network.network_address, network.broadcast_address
                    pool_range = str(network)
                else:
                    continue
                resolved.append((k, pool_range, start, end))
        except ValueError:
            # Existing range/prefix diagnostics own malformed pool findings.
            continue

        for pos, (first_index, first_range, first_start, first_end) in enumerate(resolved):
            for later_index, later_range, later_start, later_end in resolved[pos + 1 :]:
                if first_start <= later_end and later_start <= first_end:
                    errors.append(
                        SubnetConfigError(
                            message=(
                                f"DHCPv6 pool {first_index + 1} range {first_range} overlaps "
                                f"pool {later_index + 1} range {later_range}"
                            ),
                            yaml_path=f"dhcp6.subnets[{i}].pools[{later_index}]",
                            line=_extract_line(raw, ("dhcp6", "subnets", i, "pools", later_index)),
                            suggestion=(
                                "adjust the NA ranges and PD prefixes so they do not overlap"
                            ),
                        )
                    )
    return errors


def _check_duplicate_reservation_duids_v6(
    subnets: list[SubnetV6Model],
    raw: CommentedMap,
) -> list[SubnetConfigError]:
    """Detect duplicate DUIDs among reservations within the same dhcp6 subnet."""
    errors: list[SubnetConfigError] = []
    for i, subnet in enumerate(subnets):
        seen: dict[str, int | None] = {}
        for k, res in enumerate(subnet.reservations):
            duid = res.duid
            line_k = _extract_line(raw, ("dhcp6", "subnets", i, "reservations", k))
            if duid in seen:
                first_line = seen[duid]
                errors.append(
                    SubnetConfigError(
                        message=(
                            f"duplicate reservation duid {duid} at lines {first_line} and {line_k}"
                        ),
                        yaml_path=f"dhcp6.subnets[{i}].reservations[{k}]",
                        line=line_k,
                        suggestion=("each host reservation in a subnet must have a unique duid"),
                    )
                )
            else:
                seen[duid] = line_k
    return errors


def _check_duplicate_reservation_ips_v6(
    subnets: list[SubnetV6Model],
    raw: CommentedMap,
) -> list[SubnetConfigError]:
    errors: list[SubnetConfigError] = []
    for i, subnet in enumerate(subnets):
        seen: dict[str, int | None] = {}
        for k, res in enumerate(subnet.reservations):
            if res.ip_address is None:
                continue
            # Canonicalize so the same address written in different notations
            # (e.g. "2001:db8::1" vs "2001:db8:0:0:0:0:0:1") is treated as a
            # duplicate. A malformed address is left to the schema layer; skip it
            # here rather than raise, to keep this check focused on duplicates.
            try:
                ip = str(ipaddress.IPv6Address(res.ip_address))
            except ValueError:
                continue
            line_k = _extract_line(raw, ("dhcp6", "subnets", i, "reservations", k))
            if ip in seen:
                first_line = seen[ip]
                errors.append(
                    SubnetConfigError(
                        message=(
                            f"duplicate reservation ip-address {ip} "
                            f"at lines {first_line} and {line_k}"
                        ),
                        yaml_path=f"dhcp6.subnets[{i}].reservations[{k}]",
                        line=line_k,
                        suggestion=(
                            "each host reservation in a subnet must have a unique ip-address"
                        ),
                    )
                )
            else:
                seen[ip] = line_k
    return errors


def validate_classification(
    config: GlobalConfig,
    raw: CommentedMap,
    library: DHCPFingerprint | None,
) -> tuple[list[FingerprintError], list[ConfigWarning]]:
    """Run client-class semantic checks. Returns (errors, warnings).

    Collect-all: never raises. If library is None, unknown-class checks are
    skipped (catch-all check still runs). Covers both DHCPv4 (Story 4.3) and
    DHCPv6 (Story 5.3) pool/subnet client-class references.
    """
    errors: list[FingerprintError] = []
    warnings: list[ConfigWarning] = []
    if config.dhcp4 is not None:
        subnets = config.dhcp4.subnets
        errors.extend(_check_user_class_declarations(config.dhcp4.client_classes, raw, library))
        declared_names = {client_class.name for client_class in config.dhcp4.client_classes}
        errors.extend(_check_unknown_class_names(subnets, raw, library, declared_names))
        errors.extend(_check_family_member_order(config.dhcp4, raw, library))
        warnings.extend(_check_no_catch_all_subnets(subnets, raw))
    if config.dhcp6 is not None:
        errors.extend(_check_unknown_class_names_v6(config.dhcp6.subnets, raw, library))
        warnings.extend(_check_no_catch_all_subnets_v6(config.dhcp6.subnets, raw))
    return errors, warnings


def _check_unknown_class_names(
    subnets: list[SubnetV4Model],
    raw: CommentedMap,
    library: DHCPFingerprint | None,
    declared_names: set[str] | None = None,
) -> list[FingerprintError]:
    if library is None:
        return []
    declared_names = declared_names or set()
    errors: list[FingerprintError] = []
    for i, subnet in enumerate(subnets):
        raw_subnets = raw.get("dhcp4", {}).get("subnets", [])
        raw_subnet = (
            raw_subnets[i] if isinstance(raw_subnets, list) and i < len(raw_subnets) else {}
        )
        for name, yaml_path, line_loc in _guard_class_references(
            subnet.guard_classes,
            raw_subnet,
            ("dhcp4", "subnets", i),
            f"dhcp4.subnets[{i}]",
        ):
            err = _classify_name(
                name,
                library,
                declared_names=declared_names,
                yaml_path=yaml_path,
                line_loc=line_loc,
                raw=raw,
            )
            if err is not None:
                errors.append(err)
        for k, pool in enumerate(subnet.pools):
            raw_pools = raw_subnet.get("pools", []) if isinstance(raw_subnet, dict) else []
            raw_pool = raw_pools[k] if isinstance(raw_pools, list) and k < len(raw_pools) else {}
            for name, yaml_path, line_loc in _guard_class_references(
                pool.guard_classes,
                raw_pool,
                ("dhcp4", "subnets", i, "pools", k),
                f"dhcp4.subnets[{i}].pools[{k}]",
            ):
                err = _classify_name(
                    name,
                    library,
                    declared_names=declared_names,
                    yaml_path=yaml_path,
                    line_loc=line_loc,
                    raw=raw,
                )
                if err is not None:
                    errors.append(err)
    return errors


def _check_unknown_class_names_v6(
    subnets: list[SubnetV6Model],
    raw: CommentedMap,
    library: DHCPFingerprint | None,
) -> list[FingerprintError]:
    """Validate pool client-class references on dhcp6 subnets.

    DHCPv6 subnets carry no subnet-level client-class selector; only NA and PD
    pools reference fingerprint rules.
    """
    if library is None:
        return []
    errors: list[FingerprintError] = []
    for i, subnet in enumerate(subnets):
        raw_subnets = raw.get("dhcp6", {}).get("subnets", [])
        raw_subnet = (
            raw_subnets[i] if isinstance(raw_subnets, list) and i < len(raw_subnets) else {}
        )
        for k, pool in enumerate(subnet.pools):
            raw_pools = raw_subnet.get("pools", []) if isinstance(raw_subnet, dict) else []
            raw_pool = raw_pools[k] if isinstance(raw_pools, list) and k < len(raw_pools) else {}
            for name, yaml_path, line_loc in _guard_class_references(
                pool.guard_classes,
                raw_pool,
                ("dhcp6", "subnets", i, "pools", k),
                f"dhcp6.subnets[{i}].pools[{k}]",
            ):
                err = _classify_name(
                    name,
                    library,
                    yaml_path=yaml_path,
                    line_loc=line_loc,
                    raw=raw,
                )
                if err is not None:
                    errors.append(err)
    return errors


def _check_no_catch_all_subnets_v6(
    subnets: list[SubnetV6Model],
    raw: CommentedMap,
) -> list[ConfigWarning]:
    warnings: list[ConfigWarning] = []
    for i, subnet in enumerate(subnets):
        if not subnet.pools:
            continue
        if any(not pool.guard_classes for pool in subnet.pools):
            continue
        warnings.append(
            ConfigWarning(
                message=(
                    f"subnet {subnet.subnet} has no catch-all pool: "
                    f"every pool is restricted by client-class"
                ),
                yaml_path=f"dhcp6.subnets[{i}]",
                line=_extract_line(raw, ("dhcp6", "subnets", i)),
                suggestion=(
                    "add a pool with no client-class to act as a catch-all; "
                    "clients matching none of the defined classes will receive "
                    "no address"
                ),
            )
        )
    return warnings


def _classify_name(
    name: str,
    library: DHCPFingerprint,
    declared_names: set[str] | None = None,
    *,
    yaml_path: str,
    line_loc: tuple,
    raw: CommentedMap,
) -> FingerprintError | None:
    declared_names = declared_names or set()
    if _is_builtin_class(name) or name in declared_names:
        return None
    if library.lookup(name) is not None:
        return None
    candidates = list(dict.fromkeys([*library._rules, *declared_names]))
    matches = get_close_matches(name, candidates, n=1)
    suggestion = f'did you mean "{matches[0]}"?' if matches else None
    return FingerprintError(
        message=f'unknown client-class "{name}"',
        yaml_path=yaml_path,
        line=_extract_line(raw, line_loc),
        suggestion=suggestion,
    )


def _guard_class_references(
    guard_classes: list[str],
    raw_entry: object,
    line_loc: tuple,
    yaml_path: str,
) -> list[tuple[str, str, tuple]]:
    """Pair every guard name with a path matching the input spelling.

    Models also accept the snake_case field names (populate_by_name), so both
    spellings are recognized; a list is always validated name by name.
    """
    if not guard_classes:
        return []
    raw_keys = raw_entry if isinstance(raw_entry, dict) else {}
    list_key = next((key for key in ("client-classes", "client_classes") if key in raw_keys), None)
    if list_key is None and len(guard_classes) == 1:
        single_key = "client_class" if "client_class" in raw_keys else "client-class"
        return [(guard_classes[0], f"{yaml_path}.{single_key}", (*line_loc, single_key))]
    list_key = list_key or "client-classes"
    return [
        (name, f"{yaml_path}.{list_key}[{index}]", (*line_loc, list_key, index))
        for index, name in enumerate(guard_classes)
    ]


def _check_user_class_declarations(
    client_classes,
    raw: CommentedMap,
    library: DHCPFingerprint | None = None,
) -> list[FingerprintError]:
    errors: list[FingerprintError] = []
    seen: set[str] = set()
    for index, client_class in enumerate(client_classes):
        name = client_class.name
        path = f"dhcp4.client-classes[{index}].name"
        line_loc = ("dhcp4", "client-classes", index, "name")
        if library is not None and name in library.filter_names():
            errors.append(
                FingerprintError(
                    message=(
                        f'user-defined client-class "{name}" redeclares an '
                        "always-included filter rule"
                    ),
                    yaml_path=path,
                    line=_extract_line(raw, line_loc),
                    suggestion=(
                        "remove this declaration; rules from filters.yaml are emitted automatically"
                    ),
                )
            )
        if _is_builtin_class(name):
            errors.append(
                FingerprintError(
                    message=f'user-defined client-class "{name}" collides with a Kea built-in',
                    yaml_path=path,
                    line=_extract_line(raw, line_loc),
                    suggestion="rename the user-defined class",
                )
            )
        if name in seen:
            errors.append(
                FingerprintError(
                    message=f'duplicate user-defined client-class "{name}"',
                    yaml_path=path,
                    line=_extract_line(raw, line_loc),
                    suggestion="declare each client-class name only once",
                )
            )
        seen.add(name)
    return errors


def _check_family_member_order(
    dhcp4,
    raw: CommentedMap,
    library: DHCPFingerprint | None,
) -> list[FingerprintError]:
    """Reject user-declared family members that would be defined after their family rule.

    Kea requires a class to be defined before member() references it. A family rule
    whose generated expression is emitted from the library section precedes every
    user declaration; a name-only user declaration of it is ordered by YAML position.
    """
    if library is None:
        return []
    user_index = {client_class.name: i for i, client_class in enumerate(dhcp4.client_classes)}
    used: dict[str, int | None] = {}  # family rule -> user declaration index, if any
    for client_class in dhcp4.client_classes:
        if (
            client_class.test is None
            and client_class.template_test is None
            and library.family_members(client_class.name)
        ):
            used[client_class.name] = user_index[client_class.name]
    for subnet in dhcp4.subnets:
        referenced = [
            *subnet.guard_classes,
            *(name for pool in subnet.pools for name in pool.guard_classes),
        ]
        for name in referenced:
            if name not in user_index and library.family_members(name):
                used[name] = None
    errors: list[FingerprintError] = []
    for family, family_index in used.items():
        for member in library.family_members(family):
            member_index = user_index.get(member)
            if member_index is None or (family_index is not None and member_index < family_index):
                continue
            if family_index is None:
                suggestion = (
                    f'remove the "{member}" declaration (it is emitted automatically), or '
                    f'declare "{family}" after it'
                )
            else:
                suggestion = f'move the "{member}" declaration above "{family}"'
            errors.append(
                FingerprintError(
                    message=(
                        f'client-class "{member}" is a member of family rule "{family}" '
                        f'but would be defined after it; "{family}" requires its members '
                        "to be defined first"
                    ),
                    yaml_path=f"dhcp4.client-classes[{member_index}].name",
                    line=_extract_line(raw, ("dhcp4", "client-classes", member_index, "name")),
                    suggestion=suggestion,
                )
            )
    return errors


def _check_no_catch_all_subnets(
    subnets: list[SubnetV4Model],
    raw: CommentedMap,
) -> list[ConfigWarning]:
    warnings: list[ConfigWarning] = []
    for i, subnet in enumerate(subnets):
        if not subnet.pools:
            continue
        if any(not pool.guard_classes for pool in subnet.pools):
            continue
        warnings.append(
            ConfigWarning(
                message=(
                    f"subnet {subnet.subnet} has no catch-all pool: "
                    f"every pool is restricted by client-class"
                ),
                yaml_path=f"dhcp4.subnets[{i}]",
                line=_extract_line(raw, ("dhcp4", "subnets", i)),
                suggestion=(
                    "add a pool with no client-class to act as a catch-all; "
                    "clients matching none of the defined classes will receive "
                    "no address"
                ),
            )
        )
    return warnings
