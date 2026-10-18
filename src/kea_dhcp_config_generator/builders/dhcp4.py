"""DHCPv4 JSON builder — assembles a Kea-ready Dhcp4 JSON dict.

Public API:
    build(config: GlobalConfig, fingerprint_library: DHCPFingerprint | None = None) -> dict
        Returns {"Dhcp4": {...}} suitable for json.dumps(..., indent=2, ensure_ascii=False).

Key ordering follows Kea documentation examples (not alphabetical):
    Dhcp4 level:  user-context → timers → boot fields → authoritative → multi-threading
                  → compatibility → control sockets → interfaces → lease database
                  → option-def → option-data → hooks → client-classes → subnet4 → loggers
    Subnet level: id → comment → subnet → interface → allocator → timers → boot fields
                  → client-classes → option-data → pools → reservations
    Pool level:   pool → pool-id → comment → client-classes → option-data
    Reservation:  hw-address → ip-address → [hostname] → [option-data]

Option fields on models (dns_servers, domain_name, ntp_servers, routers) are converted to
Kea option-data format at their respective scope; explicit option_data fields are merged
using merge-by-name semantics (most-specific wins).
"""

import ipaddress
from difflib import get_close_matches

from kea_dhcp_config_generator.builders.control_sockets import build_control_socket_entry
from kea_dhcp_config_generator.builders.options import merge_option_data
from kea_dhcp_config_generator.builders.pools import resolve_pool_range_v4
from kea_dhcp_config_generator.fingerprints import DHCPFingerprint
from kea_dhcp_config_generator.models.input import (
    Dhcp4Config,
    GlobalConfig,
    HostReservationV4Model,
    OptionProfileModel,
    PoolV4Model,
    SubnetV4Model,
)
from kea_dhcp_config_generator.validation.errors import KeaConfigError
from kea_dhcp_config_generator.validation.semantic import _is_builtin_class


def build(config: GlobalConfig, fingerprint_library: DHCPFingerprint | None = None) -> dict:
    """Assemble a Kea-ready Dhcp4 JSON dict from a validated GlobalConfig.

    Args:
        config: Fully validated GlobalConfig (from models.input.parse()).
        fingerprint_library: Optional DHCPFingerprint instance. When provided,
            filters.yaml rules are emitted first, followed by referenced
            library-only rules and user-declared classes.
            Never instantiated internally — always passed as a dependency.

    Returns:
        dict with structure {"Dhcp4": {...}}.
        Serialize with: json.dumps(result, indent=2, ensure_ascii=False)

    Raises:
        ValueError: if config.dhcp4 is None.
    """
    if config.dhcp4 is None:
        raise ValueError("GlobalConfig has no dhcp4 section; cannot build DHCPv4 config")

    dhcp4 = config.dhcp4
    dhcp4_dict: dict = {}

    if dhcp4.user_context is not None:
        dhcp4_dict["user-context"] = dhcp4.user_context

    # --- Timers (Kea-natural order) ---
    if dhcp4.valid_lifetime is not None:
        dhcp4_dict["valid-lifetime"] = dhcp4.valid_lifetime
    if dhcp4.renew_timer is not None:
        dhcp4_dict["renew-timer"] = dhcp4.renew_timer
    if dhcp4.rebind_timer is not None:
        dhcp4_dict["rebind-timer"] = dhcp4.rebind_timer
    if dhcp4.next_server is not None:
        dhcp4_dict["next-server"] = dhcp4.next_server
    if dhcp4.server_hostname is not None:
        dhcp4_dict["server-hostname"] = dhcp4.server_hostname
    if dhcp4.boot_file_name is not None:
        dhcp4_dict["boot-file-name"] = dhcp4.boot_file_name

    if dhcp4.authoritative is not None:
        dhcp4_dict["authoritative"] = dhcp4.authoritative
    if dhcp4.multi_threading is not None:
        dhcp4_dict["multi-threading"] = {
            key: value
            for key, value in (
                ("enable-multi-threading", dhcp4.multi_threading.enable_multi_threading),
                ("thread-pool-size", dhcp4.multi_threading.thread_pool_size),
                ("packet-queue-size", dhcp4.multi_threading.packet_queue_size),
            )
            if value is not None
        }
    if dhcp4.compatibility is not None:
        compatibility = {
            "lenient-option-parsing": dhcp4.compatibility.lenient_option_parsing,
            "ignore-rai-link-selection": dhcp4.compatibility.ignore_rai_link_selection,
            "ignore-dhcp-server-identifier": dhcp4.compatibility.ignore_dhcp_server_identifier,
            "exclude-first-last-24": dhcp4.compatibility.exclude_first_last_24,
        }
        dhcp4_dict["compatibility"] = {
            key: value for key, value in compatibility.items() if value is not None
        }

    # --- Control sockets (optional) ---
    if dhcp4.control_sockets:
        dhcp4_dict["control-sockets"] = [
            build_control_socket_entry(cs) for cs in dhcp4.control_sockets
        ]

    # --- Interfaces config (optional) ---
    if dhcp4.interfaces_config:
        interfaces_dict = {
            "interfaces": dhcp4.interfaces_config.interfaces,
        }
        if dhcp4.interfaces_config.dhcp_socket_type is not None:
            interfaces_dict["dhcp-socket-type"] = dhcp4.interfaces_config.dhcp_socket_type
        if dhcp4.interfaces_config.outbound_interface is not None:
            interfaces_dict["outbound-interface"] = dhcp4.interfaces_config.outbound_interface
        dhcp4_dict["interfaces-config"] = interfaces_dict

    # --- Lease database (optional) ---
    if dhcp4.lease_database:
        db_dict = {"type": dhcp4.lease_database.type}
        if dhcp4.lease_database.persist is not None:
            db_dict["persist"] = dhcp4.lease_database.persist
        if dhcp4.lease_database.name is not None:
            db_dict["name"] = dhcp4.lease_database.name
        if dhcp4.lease_database.host is not None:
            db_dict["host"] = dhcp4.lease_database.host
        if dhcp4.lease_database.port is not None:
            db_dict["port"] = dhcp4.lease_database.port
        if dhcp4.lease_database.user is not None:
            db_dict["user"] = dhcp4.lease_database.user
        if dhcp4.lease_database.password is not None:
            db_dict["password"] = dhcp4.lease_database.password
        dhcp4_dict["lease-database"] = db_dict

    if dhcp4.option_def:
        dhcp4_dict["option-def"] = [
            {
                key: value
                for key, value in (
                    ("name", option.name),
                    ("code", option.code),
                    ("type", option.type),
                    ("space", option.space),
                    ("array", option.array),
                    ("record-types", option.record_types),
                    ("encapsulate", option.encapsulate),
                )
                if value is not None
            }
            for option in dhcp4.option_def
        ]

    # --- Global option-data (scalar fields merged with explicit option-data) ---
    global_option_data = _scope_option_data(dhcp4)
    if global_option_data:
        dhcp4_dict["option-data"] = global_option_data

    # --- Subnet list (client-classes immediately before subnet4, Kea-natural order) ---
    # --- Hooks libraries (optional) --- (must come before subnet4)
    if dhcp4.hooks_libraries:
        dhcp4_dict["hooks-libraries"] = [
            {
                "library": hl.library,
                **({"parameters": hl.parameters} if hl.parameters else {}),
            }
            for hl in dhcp4.hooks_libraries
        ]

    client_classes = _collect_client_classes(dhcp4, fingerprint_library)
    catchall_classes: list[dict] = []
    if dhcp4.subnets:
        # Names that will exist as top-level client-class definitions in the
        # output. A generated CatchAll may safely reference these (plus Kea
        # built-ins) via member(); an undefined reference is rejected in
        # _make_catchall_test.
        defined_classes = {c["name"] for c in client_classes}
        subnet4, catchall_classes = _build_subnet4(dhcp4, config.option_profiles, defined_classes)
    else:
        subnet4 = []

    # Generated CatchAll classes use member() and must follow their referents.
    all_classes = client_classes + catchall_classes
    if all_classes:
        dhcp4_dict["client-classes"] = all_classes
    if subnet4:
        dhcp4_dict["subnet4"] = subnet4
    if dhcp4.loggers is not None:
        dhcp4_dict["loggers"] = dhcp4.loggers

    return {"Dhcp4": dhcp4_dict}


# ---------------------------------------------------------------------------
# Private helpers
# ---------------------------------------------------------------------------


def _collect_client_classes(
    dhcp4: Dhcp4Config,
    fingerprint_library: DHCPFingerprint | None,
) -> list[dict]:
    """Build the top-level client-classes array for Kea Dhcp4 output.

    filters.yaml rules come first in file order. Referenced library-only rules
    follow in first-reference order, then user-defined classes in YAML order; a
    declaration without an expression inherits its matching library expression.
    """
    entries: list[dict] = []
    emitted_names: set[str] = set()
    user_classes = dhcp4.client_classes
    user_names = {client_class.name for client_class in user_classes}
    if fingerprint_library is not None:

        def emit_library_entry(name: str) -> None:
            rule = fingerprint_library.lookup(name)
            if rule is None or name in emitted_names:
                return
            # Kea requires a class to be defined before member() references it.
            for member in fingerprint_library.family_members(name):
                if member not in user_names:
                    emit_library_entry(member)
            entry = _library_class_entry(name, rule)
            if entry is not None:
                entries.append(entry)
                emitted_names.add(name)

        for name in fingerprint_library.filter_names():
            emit_library_entry(name)
        for name in _referenced_class_names_in_order(dhcp4):
            if name not in user_names:
                emit_library_entry(name)
        for client_class in user_classes:
            if client_class.test is None and client_class.template_test is None:
                for member in fingerprint_library.family_members(client_class.name):
                    if member not in user_names:
                        emit_library_entry(member)

    for client_class in user_classes:
        rule = (
            fingerprint_library.lookup(client_class.name)
            if fingerprint_library is not None
            else None
        )
        entry: dict = {"name": client_class.name}
        if client_class.comment is not None:
            entry["comment"] = client_class.comment
        if client_class.test is not None:
            entry["test"] = client_class.test
        elif client_class.template_test is not None:
            entry["template-test"] = client_class.template_test
        elif rule is not None:
            if rule.get("test") is not None:
                entry["test"] = rule["test"]
            elif rule.get("template-test") is not None:
                entry["template-test"] = rule["template-test"]
        if client_class.next_server is not None:
            entry["next-server"] = client_class.next_server
        if client_class.server_hostname is not None:
            entry["server-hostname"] = client_class.server_hostname
        if client_class.boot_file_name is not None:
            entry["boot-file-name"] = client_class.boot_file_name
        option_data = merge_option_data([], client_class.option_data)
        if option_data:
            entry["option-data"] = option_data
        if client_class.user_context is not None:
            entry["user-context"] = client_class.user_context
        entries.append(entry)
    return entries


def _library_class_entry(name: str, rule: dict) -> dict | None:
    if rule.get("test") is not None:
        return {"name": name, "test": rule["test"]}
    if rule.get("template-test") is not None:
        return {"name": name, "template-test": rule["template-test"]}
    return None


def _referenced_class_names_in_order(dhcp4: Dhcp4Config) -> list[str]:
    names: list[str] = []
    seen: set[str] = set()
    for subnet in dhcp4.subnets:
        referenced = [
            *subnet.guard_classes,
            *(name for pool in subnet.pools for name in pool.guard_classes),
        ]
        for name in referenced:
            if name and name not in seen:
                names.append(name)
                seen.add(name)
    return names


def _scalar_to_option_data(model: Dhcp4Config | SubnetV4Model) -> list[dict]:
    """Convert scalar option fields to a list of Kea option-data entries.

    Scalar fields and their Kea option names:
        dns_servers  → domain-name-servers  (option 6)
        domain_name  → domain-name          (option 15)
        ntp_servers  → ntp-servers          (option 42)
        routers      → routers              (option 3)

    Multiple values are joined as a comma-separated string per Kea conventions.
    """
    entries: list[dict] = []
    if model.dns_servers:
        entries.append({"name": "domain-name-servers", "data": ", ".join(model.dns_servers)})
    if model.domain_name:
        entries.append({"name": "domain-name", "data": model.domain_name})
    if model.ntp_servers:
        entries.append({"name": "ntp-servers", "data": ", ".join(model.ntp_servers)})
    if model.routers:
        entries.append({"name": "routers", "data": ", ".join(model.routers)})
    return entries


def _scope_option_data(model: Dhcp4Config | SubnetV4Model) -> list[dict]:
    """Merge a model's scalar option fields with its explicit option-data list.

    Scalar-derived entries are the base; explicit option-data entries override
    by name (most-specific-wins via merge_option_data).
    """
    scalar = _scalar_to_option_data(model)
    return merge_option_data(scalar, model.option_data)


def _resolve_option_profile(
    name: str,
    profiles: dict[str, OptionProfileModel],
) -> OptionProfileModel:
    profile = profiles.get(name)
    if profile is not None:
        return profile
    suggestion = None
    if profiles:
        matches = get_close_matches(name, profiles.keys(), n=1)
        if matches:
            suggestion = f'did you mean "{matches[0]}"?'
    message = f'unknown option_profile "{name}"'
    if suggestion:
        message = f"{message} ({suggestion})"
    raise KeaConfigError(message)


def _build_pool_entry(
    pool: PoolV4Model, subnet_cidr: str, cursor: ipaddress.IPv4Address | None
) -> tuple[dict, ipaddress.IPv4Address | None]:
    """Build a single Kea pool entry dict.

    Pool key order: pool → pool-id → comment → client-classes → option-data (Kea-natural, matches
    the bundled schema's poolEntry property order).
    Either input guard form maps to Kea's "client-classes" list; a singular
    "client-class" becomes a one-item list. The singular key is never emitted.

    Returns (entry, next_cursor) — see _resolve_pool_range for cursor semantics.
    """
    pool_range, next_cursor = resolve_pool_range_v4(pool, subnet_cidr, cursor)
    entry: dict = {"pool": pool_range}
    if pool.pool_id is not None:
        entry["pool-id"] = pool.pool_id
    if pool.comment is not None:
        entry["comment"] = pool.comment
    if pool.guard_classes:
        entry["client-classes"] = pool.guard_classes
    option_data = merge_option_data([], pool.option_data)
    if option_data:
        entry["option-data"] = option_data
    return entry, next_cursor


def _build_reservation_entry(reservation: HostReservationV4Model) -> dict:
    """Build a single Kea host reservation dict.

    Key order (Kea-natural): hw-address → ip-address → hostname → option-data
    Omit hostname if None; omit option-data if empty.
    """
    entry: dict = {
        "hw-address": reservation.hw_address,
        "ip-address": reservation.ip_address,
    }
    if reservation.hostname is not None:
        entry["hostname"] = reservation.hostname
    if reservation.next_server is not None:
        entry["next-server"] = reservation.next_server
    if reservation.server_hostname is not None:
        entry["server-hostname"] = reservation.server_hostname
    if reservation.boot_file_name is not None:
        entry["boot-file-name"] = reservation.boot_file_name
    option_data = merge_option_data([], reservation.option_data)
    if option_data:
        entry["option-data"] = option_data
    return entry


def _subnet_used_pool_classes(subnet: SubnetV4Model) -> list[str]:
    """Distinct pool-guard class names in a subnet, in first-encounter YAML order.

    Custom (non-library) names are included — they are still classes a catch-all
    must exclude. The subnet-level client-class selector is intentionally excluded;
    only pool guards participate in pool-level catch-all coverage.
    """
    seen: set[str] = set()
    used: list[str] = []
    for pool in subnet.pools or []:
        for name in pool.guard_classes:
            if name not in seen:
                seen.add(name)
                used.append(name)
    return used


def _make_catchall_test(used_classes: list[str], defined_classes: set[str]) -> str:
    """Build the CatchAll test expression: `not member('A') and not member('B')`.

    Mirrors the Kea KB catch-all pattern (understanding-client-classification.md):
    the synthesized class matches exactly the clients that belong to none of the
    subnet's guarded classes.

    `defined_classes` is the set of class names that will exist as top-level
    `client-classes` definitions in the output (library-resolved and user-declared names).
    A `member('X')` reference is only valid in Kea when X is a defined class or a
    Kea built-in (KNOWN/UNKNOWN/DROP/ALL/... — see `_is_builtin_class`); referencing
    an undefined class makes `kea-dhcp4 -t` reject the config. A guard that is
    neither is rejected here with a clear error rather than emitting an invalid
    config (NFR4).

    Class names are embedded inside single-quoted Kea expression string literals.
    Kea's eval lexer string rule is `'[^'\n]*'` with NO escape mechanism, so a
    name containing a single quote or newline cannot be represented and would
    produce an unparseable config. Reject such names with a clear error too.
    """
    for name in used_classes:
        if "'" in name or "\n" in name:
            raise KeaConfigError(
                f"client-class name {name!r} cannot be used in a generated catch-all "
                "expression: Kea class-expression string literals cannot contain a "
                "single quote or newline. Rename the class."
            )
        if name not in defined_classes and not _is_builtin_class(name):
            raise KeaConfigError(
                f"client-class {name!r} guards a pool but is not defined: a generated "
                "catch-all references it with member(), which Kea rejects for an "
                "undefined class. Declare it under dhcp4.client-classes, add a "
                "fingerprint-library rule, or use a Kea built-in class."
            )
    return " and ".join(f"not member('{name}')" for name in used_classes)


def _referenced_class_names(dhcp4: Dhcp4Config) -> set[str]:
    """Every client-class name the user references anywhere in the dhcp4 config.

    Used to keep generated CatchAll names from colliding with a user's own class
    (e.g. a custom class literally named `CatchAll_1`), which would otherwise
    rebind the user's pool selector to the synthesized `not member(...)` class.
    """
    names: set[str] = set()
    for subnet in dhcp4.subnets:
        names.update(subnet.guard_classes)
        for pool in subnet.pools or []:
            names.update(pool.guard_classes)
    return names


def _catchall_name(assigned_id: int | str, referenced: set[str]) -> str:
    """Return the reserved CatchAll class name for a subnet: `CatchAll_<id>`.

    `CatchAll_<id>` is a reserved name the builder owns. The subnet id makes it
    unique across subnets (Kea's client-class namespace is global). If the user
    has manually defined a class with this exact reserved name, reject the config
    rather than silently rebinding their selector to the generated class.
    """
    name = f"CatchAll_{assigned_id}"
    if name in referenced:
        raise KeaConfigError(
            f"client-class name {name!r} is reserved: the tool generates a "
            f"catch-all class named {name!r} for subnet id {assigned_id}. "
            "Rename your class."
        )
    return name


def _build_subnet4(
    dhcp4: Dhcp4Config,
    option_profiles: dict[str, OptionProfileModel],
    defined_classes: set[str],
) -> tuple[list[dict], list[dict]]:
    """Build the subnet4 list and any generated per-subnet CatchAll classes.

    Subnet ID rules (all-or-none):
        - If ANY subnet has an explicit id, ALL subnets must have explicit IDs.
          Raises ValueError if the mix is detected (would cause collisions).
        - If NO subnet has an explicit id, IDs are auto-assigned sequentially
          from 1 in YAML order.

    CatchAll generation (DHCPv4): when a subnet has both class-restricted pools
    and at least one unguarded pool, a per-subnet `CatchAll_<id>` class is
    synthesized with test `not member(<each used class>)` and attached to the
    formerly-unguarded pool(s). This stops the catch-all pool from also serving
    clients that match a restricted class (Kea KB
    understanding-client-classification.md:188-235). The generated class dicts are
    returned for the caller to append AFTER the device classes (member() requires
    its referents to be evaluated first). `defined_classes` is the set of names
    that will exist as top-level client-class definitions (library-resolved or
    user-declared names); a CatchAll guard outside this set and not a Kea built-in is rejected,
    since member() on an undefined class makes kea-dhcp4 -t fail.

    Subnet key order (Kea-natural):
        id → subnet → valid-lifetime → renew-timer → rebind-timer → client-classes
        → option-data → pools → reservations

    Returns:
        (subnet4_list, catchall_class_dicts)
    """
    # Validate all-or-none ID consistency.
    # If any subnet has an explicit id, all must — mixing is not allowed because
    # auto-assigned IDs starting from 1 would collide with user-assigned IDs.
    has_any_explicit = any(s.id is not None for s in dhcp4.subnets)
    if has_any_explicit:
        missing = [i + 1 for i, s in enumerate(dhcp4.subnets) if s.id is None]
        if missing:
            raise ValueError(
                f"Mixed subnet ID assignment: subnet(s) at position(s) {missing} "
                "lack an explicit 'id' while other subnets define one. "
                "Either assign explicit IDs to all subnets or to none."
            )

    subnets: list[dict] = []
    catchall_classes: list[dict] = []
    next_id = 1
    # Names the user references anywhere — used to reject a config that manually
    # uses a reserved `CatchAll_<id>` name (which the builder owns) rather than
    # silently rebinding the user's selector to the generated class.
    referenced_class_names = _referenced_class_names(dhcp4)
    referenced_class_names.update(client_class.name for client_class in dhcp4.client_classes)

    for subnet in dhcp4.subnets:
        profile: OptionProfileModel | None = None
        if subnet.option_profile is not None:
            profile = _resolve_option_profile(subnet.option_profile, option_profiles)

        if subnet.id is not None:
            assigned_id = subnet.id
        else:
            assigned_id = next_id
            next_id += 1

        # Decide whether this subnet qualifies for a generated CatchAll: it must
        # have at least one guarded pool AND at least one unguarded pool. The
        # unguarded pool(s) then get guarded by the synthesized CatchAll class.
        used_classes = _subnet_used_pool_classes(subnet)
        has_unguarded_pool = any(not pool.guard_classes for pool in (subnet.pools or []))
        catchall_name: str | None = None
        if used_classes and has_unguarded_pool:
            catchall_name = _catchall_name(assigned_id, referenced_class_names)
            catchall_classes.append(
                {
                    "name": catchall_name,
                    "test": _make_catchall_test(used_classes, defined_classes),
                }
            )

        subnet_dict: dict = {"id": assigned_id}
        if subnet.comment is not None:
            subnet_dict["comment"] = subnet.comment
        subnet_dict["subnet"] = subnet.subnet
        if subnet.interface is not None:
            subnet_dict["interface"] = subnet.interface
        if subnet.allocator is not None:
            subnet_dict["allocator"] = subnet.allocator

        # Per-subnet timers (omit if not set)
        valid_lifetime = subnet.valid_lifetime
        renew_timer = subnet.renew_timer
        rebind_timer = subnet.rebind_timer
        if profile is not None:
            if valid_lifetime is None:
                valid_lifetime = profile.valid_lifetime
            if renew_timer is None:
                renew_timer = profile.renew_timer
            if rebind_timer is None:
                rebind_timer = profile.rebind_timer
        if valid_lifetime is not None:
            subnet_dict["valid-lifetime"] = valid_lifetime
        if renew_timer is not None:
            subnet_dict["renew-timer"] = renew_timer
        if rebind_timer is not None:
            subnet_dict["rebind-timer"] = rebind_timer
        if subnet.next_server is not None:
            subnet_dict["next-server"] = subnet.next_server
        if subnet.server_hostname is not None:
            subnet_dict["server-hostname"] = subnet.server_hostname
        if subnet.boot_file_name is not None:
            subnet_dict["boot-file-name"] = subnet.boot_file_name

        # Kea accepts only the list-form "client-classes" key; a singular input
        # guard becomes a one-item list, consistent with pool output.
        if subnet.guard_classes:
            subnet_dict["client-classes"] = subnet.guard_classes

        # Subnet-specific option-data; option profiles contribute the base.
        subnet_option_data = _scope_option_data(subnet)
        if profile is not None:
            subnet_option_data = merge_option_data(
                _scalar_to_option_data(profile),
                subnet_option_data,
            )
        if subnet_option_data:
            subnet_dict["option-data"] = subnet_option_data

        # Pools. When a CatchAll class was synthesized for this subnet, attach it
        # to each unguarded pool so the catch-all range serves only unmatched
        # clients (Kea evaluates the generated `not member(...)` test).
        if subnet.pools:
            pool_entries = []
            cursor: ipaddress.IPv4Address | None = None
            for pool in subnet.pools:
                entry, cursor = _build_pool_entry(pool, subnet.subnet, cursor)
                if catchall_name is not None and not pool.guard_classes:
                    # Insert before option-data (if present) to preserve
                    # Kea-natural order: pool → pool-id → comment → client-classes
                    # → option-data.
                    option_data = entry.pop("option-data", None)
                    entry["client-classes"] = [catchall_name]
                    if option_data is not None:
                        entry["option-data"] = option_data
                pool_entries.append(entry)
            subnet_dict["pools"] = pool_entries

        # Reservations (after pools, Kea-natural order)
        if subnet.reservations:
            subnet_dict["reservations"] = [_build_reservation_entry(r) for r in subnet.reservations]

        subnets.append(subnet_dict)

    return subnets, catchall_classes
