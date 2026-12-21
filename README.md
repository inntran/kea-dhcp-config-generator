# kea-dhcp-config-generator

Generate [Kea DHCP](https://kea.readthedocs.io/) server configuration (`Dhcp4` /
`Dhcp6` JSON) from a small, declarative YAML service definition.

Generated configurations target **Kea 3.2.1**.

Instead of hand-writing verbose Kea JSON — option codes, pool boundary math,
client-class test expressions — you describe your network in a compact YAML file
and `kea-confgen` produces the Kea config for you, deterministically and with
validation.

```
                     kea-confgen
   service.yaml  ───────────────────▶  kea-dhcp4-<ts>.conf
  (declarative)    load → validate         kea-dhcp6-<ts>.conf
                   → build → write          (Kea-ready JSON)
```

## What it does

- **DHCPv4 and DHCPv6** from one file. A single run with both `dhcp4:` and
  `dhcp6:` sections writes both config files.
- **Pool math.** `range: auto` expands to the usable address span (network and
  broadcast excluded for IPv4); explicit ranges and `skip-start` / `skip-end`
  offsets are honoured. `block-size` / `block-count` carves N consecutive
  blocks of a given prefix length (e.g. ten /24s) without hand-computing
  octets — pools in a subnet pack back-to-back in declaration order, and a
  trailing `range: auto` picks up whatever's left as a catch-all. IPv6 NA
  pools and PD (prefix delegation) pools are supported.
- **Friendly options.** Convenience fields like `dns-servers`, `domain-name`,
  `routers`, and `ntp-servers` are translated into the correct Kea
  `option-data` entries. Options inherit most-specific-wins (host > pool >
  subnet > global).
- **Client classification by fingerprint.** Reference a named rule (e.g.
  `iOS_14_26`) on a pool and the tool emits the matching top-level Kea
  `client-classes` entry with its `test` expression. Define custom classes or
  override bundled rules with `client-classes`; the always-included filter
  rules cannot be redeclared. Unknown names are caught, with "did you mean…"
  suggestions.
- **Multi-layer validation.** Structural (types/shape), semantic (overlapping
  subnets, pools out of bounds, duplicate reservations), and output-schema
  checks run before anything is written. All errors are collected and reported
  in one pass, each with the offending YAML line number.
- **Deterministic output.** The same input yields byte-identical JSON across
  runs.
- **Analysis report.** `--analysis` produces a human-readable summary of your
  configuration (subnet inventory, pool sizes, classification coverage,
  reservations, validation results).
- **Library API.** Everything the CLI does is available as a Python library —
  `generate()` and `validate()` — for use in Ansible, CI, and other tooling.
- **Control sockets for API access.** Configure HTTP/HTTPS API listeners (`control-sockets`) for remote management.
- **Hook libraries for extensions.** Load plugins (`hooks-libraries`) for High Availability, RADIUS, DDNS, and other features.
- **Network interface binding.** Explicitly specify which interfaces to listen on (`interfaces-config`) and socket types.
- **Persistent lease storage.** Configure databases (`lease-database`) using memfile, MySQL, or PostgreSQL backends.

## Installation

Requires Python 3.15+. The project uses [uv](https://docs.astral.sh/uv/).

```bash
# From a checkout of this repo
uv sync                      # create the venv and install deps
uv run kea-confgen --help    # run the CLI

# Or install into the current environment
pip install -e .
kea-confgen --help
```

This installs the `kea-confgen` console command.

For an end-to-end explanation of processing order, supported configuration
forms, sample selection, validation boundaries, and test coverage, see the
[Configuration Processing Guide](docs/configuration-processing-guide.md).

## Quick start

```bash
# Generate from one of the bundled samples.
# Files are written to ./output/ by default (created if missing), with a
# timestamped filename; the path is printed to stdout.
kea-confgen -c samples/office-dhcp4.yaml
# -> output/kea-dhcp4-20260610-0042.conf

# Write to a stable, canonical filename instead of a timestamped one,
# into a directory of your choosing.
kea-confgen -c samples/dual-stack.yaml --output out/ --overwrite
# -> out/kea-dhcp4.conf
# -> out/kea-dhcp6.conf

# Validate the generated file with Kea itself (Kea 3.2.1)
kea-dhcp4 -t out/kea-dhcp4.conf
```

Generated file paths are written to **stdout**, one per line (pipeline-friendly);
errors and warnings go to **stderr**.

## Usage

```
kea-confgen --config <file.yaml> [options]
```

| Option | Description |
|--------|-------------|
| `-c`, `--config PATH` | Path to the YAML service definition (required unless `--list-fingerprints`). |
| `-o`, `--output PATH` | Directory to write generated files into (created if missing; default: `./output`). |
| `--list-fingerprints` | Print the names of all bundled fingerprint rules and exit. |
| `--overwrite` | Write the canonical `kea-<protocol>.conf` (overwriting it) instead of a timestamped filename. |
| `--strict` | Promote warnings (e.g. a subnet with no catch-all pool) to errors. |
| `--analysis` | Also write a human-readable analysis report to `kea-analysis-<ts>.txt`; its path is printed to stdout alongside the JSON paths. |
| `--analysis-only` | Print the analysis report to stdout and skip JSON generation. |

**Exit codes:** `0` success · `1` validation error · `2` fatal error (file not
found, YAML syntax error).

### Analysis report

```bash
kea-confgen -c samples/office-dhcp4.yaml --analysis-only
```

```
Configuration Analysis Report

Subnet Inventory
----------------------------------------
DHCPv4 subnets: 1
  10.0.10.0/24: pools 2, total IPs: 294
DHCPv6 subnets: 0
  (none)

Client Classification
----------------------------------------
fingerprint_library_version: 0.1.0
rules in use: iOS_14_26
subnets with no catch-all pool: none

Host Reservations
----------------------------------------
  10.0.10.0/24: 1 MAC (DHCPv4)

Validation Results
----------------------------------------
PASS
```

## Input format

The YAML mirrors Kea's vocabulary (hyphenated keys) with a few conveniences.

### Top level

| Key | Meaning |
|-----|---------|
| `dhcp4` | DHCPv4 configuration section (optional). |
| `dhcp6` | DHCPv6 configuration section (optional). |
| `fingerprint_library_version` | Pin the fingerprint rule library version you validated against; a mismatch warns. |

At least one of `dhcp4` / `dhcp6` must be present.

### Common fields (global or per-subnet)

- `valid-lifetime`, `renew-timer`, `rebind-timer` — durations. Accept raw
  seconds (`3600`) or a unit suffix: `d`, `h`, `m`, `s` (e.g. `24h`, `30m`).
  DHCPv6 also accepts `preferred-lifetime`.
- `dns-servers`, `ntp-servers`, `routers` — lists; rendered into the right Kea
  `option-data`. `domain-name` — a single string.
- `option-data` — an explicit Kea `option-data` list when you need full control;
  merged by option name over the convenience fields (most-specific wins).
- DHCPv4-only global fields include `authoritative`, `user-context`,
  `multi-threading` (`enable-multi-threading`, `thread-pool-size`,
  `packet-queue-size`), and `compatibility` (`lenient-option-parsing`,
  `ignore-rai-link-selection`, `ignore-dhcp-server-identifier`,
  `exclude-first-last-24`). Thread and packet sizes are non-negative integers.
  With `exclude-first-last-24: true`, explicit pools in a `/24` may include
  the network and/or broadcast address; other subnet-bound checks still apply.
- DHCPv4 `option-def` accepts custom options with required `name`, `code`
  (1–254), and `type`, plus optional `space`, `array`, `record-types`, and
  `encapsulate`. `loggers` is passed through as a list of Kea logger objects;
  use protected paths such as `/var/log/kea/dhcp4.log` for file outputs.
- DHCPv4 `next-server`, `server-hostname`, and `boot-file-name` are header
  fields, not options. They are supported at global, subnet, and host
  reservation scope; `next-server` must be an IPv4 address.

### Control and API Configuration (optional, global or per-protocol)

- `control-sockets` — list of control socket configurations for API access
  (HTTP/HTTPS/Unix). Kea 3.2.1 requires HTTP control channels to use basic
  authentication or TLS; HTTPS requires TLS files. Do not expose an unsecured
  HTTP control socket.
- `hooks-libraries` — list of hook library plugins to load
- `interfaces-config` — network interfaces to listen on
- `lease-database` — persistent lease storage configuration (memfile/mysql/postgresql)

All are optional; omit if using defaults or file-only configuration. Do not
commit real control API passwords; use a secret store or protected runtime
configuration instead.

```yaml
control-sockets:
  - socket-type: http
    socket-address: 127.0.0.1
    socket-port: 8004
    authentication:
      type: basic
      realm: kea-api
      directory: /etc/kea/secrets
      clients:
        # File contains one line "user:password"; keep it out of git, mode 0600.
        - password-file: kea-api-credentials
```

Kea 3.2 rejects clear-text `user` and `password` fields. Use `password-file`
alone (its file contains one `user:password` line) or provide both `user-file`
and `password-file`. File names resolve under `directory`; keep credential
files out of git and restrict them to mode `0600`.

### Subnets

```yaml
subnets:
  - subnet: 10.0.10.0/24      # IPv4 CIDR  (IPv6 CIDR under dhcp6)
    id: 10                    # optional; auto-assigned 1,2,3… in YAML order if omitted
    comment: branch office    # optional Kea comment
    interface: eth0            # optional subnet interface
    allocator: flq             # iterative, random, or flq
    client-class: KNOWN       # optional subnet-level class guard
    # Or use client-classes: [KNOWN, HomeRouter]
    pools: [ ... ]
    reservations: [ ... ]
```

> Subnet `id` is **all-or-none**: assign explicit IDs to every subnet in a stack
> or to none. DHCPv4 and DHCPv6 IDs are independent sequences.

### Pools

DHCPv4 pool:

```yaml
pools:
  - range: auto                       # or "10.0.10.20 - 10.0.10.200"
    skip-start: 10                    # leave the first N usable addresses free
    skip-end: 0
    client-class: iOS_14_26           # optional fingerprint rule name
    # Or use client-classes: [iOS_14_26, HomeRouter]
    pool-id: 12                       # optional non-negative Kea pool id
    comment: phones                   # optional Kea comment
    option-data:                      # optional; overrides subnet/global for this pool
      - name: boot-file-name
        data: "bootx64.efi"
```

Pool-level `option-data` is the way to give each client class its own
options — e.g. a different `boot-file-name`/`tftp-server-name` per PXE
architecture pool in the same subnet (see
[`samples/pxe-multiboot.yaml`](samples/pxe-multiboot.yaml)).

A pool can instead claim N consecutive blocks of a given prefix length
(`block-size` + `block-count`, mutually exclusive with `range`) — useful when
carving a large subnet into per-class chunks without computing octets by
hand. Pools in the same subnet pack back-to-back in declaration order:

```yaml
subnets:
  - subnet: 10.0.0.0/16
    pools:
      - block-size: 24                # ten /24s: 10.0.1.0/24 - 10.0.10.0/24
        block-count: 10
        client-class: Windows_10_11
      - block-size: 24                # next 20 /24s: 10.0.11.0/24 - 10.0.30.0/24
        block-count: 20
        client-class: macOS
      - range: auto                   # everything left over: 10.0.31.0 - 10.0.255.254
```

DHCPv6 pools use a `pool-type` discriminator:

```yaml
pools:
  - pool-type: na                     # non-temporary address pool
    range: auto                       # or "2001:db8:1::100 - 2001:db8:1::200"
    client-classes: [iOS_14_26, HomeRouter] # optional; matches either class
  - pool-type: pd                     # prefix-delegation pool
    prefix: "2001:db8:1::"
    prefix-len: 48
    delegated-len: 64
    client-classes: [HomeRouter, macOS]
```

Use either `client-class` with one name or `client-classes` with a non-empty,
duplicate-free list, never both. Kea treats a list as an OR: a guarded pool or
subnet admits clients matching at least one listed class. On DHCPv4, when a
subnet has both guarded and unguarded pools, the generated `CatchAll_<id>` class
excludes clients matching any class used by any guarded pool. A list-guarded
pool remains guarded as-is; it is not converted to the generated catch-all.
Subnet selectors do not contribute to that pool catch-all test. If every pool
is guarded (including list-guarded pools), validation warns that clients
matching none of their classes receive no address. DHCPv6 does not synthesize
a `CatchAll` class.

### Reservations

```yaml
# DHCPv4 — MAC-based
reservations:
  - hw-address: "aa:bb:cc:dd:ee:ff"
    ip-address: 10.0.10.50
    hostname: printer-01

# DHCPv6 — DUID-based
reservations:
  - duid: "00:03:00:01:aa:bb:cc:dd:ee:ff"
    ip-address: "2001:db8:1::100"
    hostname: nas-01
```

> All user-supplied string fields are restricted to ASCII.

### DHCPv4 client classes

Declare classes under `dhcp4.client-classes`. A class requires an ASCII
`name` (without apostrophes or newlines); optional fields are `test`,
`template-test` (mutually exclusive), `comment`, `user-context`, `option-data`,
`next-server`, `server-hostname`, and `boot-file-name`. Classes may omit an
expression. A declaration matching a bundled rule inherits that rule's
expression when neither expression field is supplied; an explicit expression
replaces the bundled rule. The `filters.yaml` rules are always emitted first in
the DHCPv4 top-level `client-classes` when a fingerprint library is supplied
and cannot be declared here. Duplicate names and Kea built-in names cannot be
declared.

```yaml
dhcp4:
  client-classes:
    - name: PXE_UEFI_ARM64
      next-server: 10.20.0.6
      boot-file-name: bootaa64.efi
    - name: MyDevices
      test: "option[60].text == 'my-device'"
```

Template classes used directly as guards match any client with a non-empty
template expression. To segregate a specific spawned value, use the generated
`SPAWN_<template>_<value>` class name as the pool or subnet guard.

## Example: input → output

`samples/office-dhcp4.yaml` (abridged):

```yaml
fingerprint_library_version: "0.1.0"
dhcp4:
  valid-lifetime: 24h
  dns-servers: ["10.0.0.1", "8.8.8.8"]
  routers: ["10.0.0.1"]
  subnets:
    - subnet: 10.0.10.0/24
      pools:
        - range: 10.0.10.50 - 10.0.10.99
          client-class: iOS_14_26
        - range: auto
          skip-start: 10
      reservations:
        - hw-address: "aa:bb:cc:dd:ee:ff"
          ip-address: 10.0.10.50
          hostname: printer-01
```

produces (abridged):

```json
{
  "Dhcp4": {
    "valid-lifetime": 86400,
    "option-data": [
      { "name": "domain-name-servers", "data": "10.0.0.1, 8.8.8.8" },
      { "name": "routers", "data": "10.0.0.1" }
    ],
    "client-classes": [
      { "name": "iOS_14_26", "test": "..." }
    ],
    "subnet4": [
      {
        "id": 1,
        "subnet": "10.0.10.0/24",
        "pools": [
          { "pool": "10.0.10.50 - 10.0.10.99", "client-classes": ["iOS_14_26"] },
          { "pool": "10.0.10.11 - 10.0.10.254" }
        ],
        "reservations": [
          { "hw-address": "aa:bb:cc:dd:ee:ff", "ip-address": "10.0.10.50", "hostname": "printer-01" }
        ]
      }
    ]
  }
}
```

(The real output also carries generator provenance in the first `Dhcp4` /
`Dhcp6` key, `user-context.kea-dhcp-config-generator`.)

## Sample files

The [`samples/`](samples/) directory contains ready-to-run service definitions:

| File | Demonstrates |
|------|--------------|
| [`minimal-dhcp4.yaml`](samples/minimal-dhcp4.yaml) | The smallest useful config: one subnet, one `auto` pool. |
| [`office-dhcp4.yaml`](samples/office-dhcp4.yaml) | Timers, options, a fingerprint-classified pool, a catch-all pool, a MAC reservation. |
| [`dual-stack.yaml`](samples/dual-stack.yaml) | DHCPv4 + DHCPv6 in one run, with NA + PD pools and a DUID reservation. |
| [`control-api.yaml`](samples/control-api.yaml) | HTTP API socket for remote management. |
| [`production-ha.yaml`](samples/production-ha.yaml) | High Availability setup with HA hook library and control socket. |
| [`persistent-db.yaml`](samples/persistent-db.yaml) | PostgreSQL lease database backend for both DHCPv4 and DHCPv6. |

```bash
kea-confgen -c samples/dual-stack.yaml --overwrite
```

## Available fingerprint rules

Reference these names in a pool or subnet's `client-class` or `client-classes`:

`Android_12_14`, `CiscoAP`, `Cisco_SPA122`, `Fedora`, `HomeRouter`, `HuaweiAndroid`,
`IoT_Generic`, `InvalidMAC`, `LinuxDesktop`, `LocalMAC`, `OldAndroid`, `RealMAC`, `Tesla`,
`Ubuntu_Netplan`, `VivoAndroid`, `VoIP`, `WRT`, `Windows_10_11`, `Windows_10_Old`, `Windows_7`,
`Yealink_T46S`, `iOS_9_13`, `iOS_14_26`, `macOS`.

`VoIP` includes `Cisco_SPA122` and `Yealink_T46S`. Both rules require the
exact option 55 sequence observed for the device. For option 60,
`Cisco_SPA122` matches the case-sensitive prefix `CISCO SPA`, while
`Yealink_T46S` requires the exact string `yealink`. Other models with the
same vendor pattern and request sequence may also match.

`Ubuntu_Netplan` belongs to `LinuxDesktop` and matches the exact option 55
sequence `0103060c0f1a212a727879a2` observed on Ubuntu 26.04 with Netplan and
systemd-networkd. Other clients may send the same sequence.

The three `filters.yaml` rules (`LocalMAC`, `RealMAC`, and `InvalidMAC`) are
always emitted first in the DHCPv4 top-level `client-classes` when a fingerprint
library is supplied; do not declare them under `dhcp4.client-classes`. All
three use the MAC in option 61 for type `0x01`. For RFC 4361 identifiers
(type `0xff`, IAID plus DUID), as sent by Ubuntu Netplan with networkd,
they use the packet's six-byte Ethernet hardware address (`pkt4.mac`).
Missing and other identifier types remain unclassified by these filters.

All three are template classes. A matching client joins the base class and
a spawned class named `SPAWN_<class>_PRL_<hex>`, where `<hex>` is the full
lowercase option 55 value. For example, a multicast MAC with PRL `010306`
joins `InvalidMAC` and `SPAWN_InvalidMAC_PRL_010306`. An absent or empty
option 55 produces the suffix `PRL_none`.

### Authoring fingerprint rules

A bundled rule has either a one-line `test` string (or `template-test`) or a
`test_conditions` condition tree. The tree is rendered to the one-line Kea
`test` string when the library loads; a rule may not combine `test_conditions`
with `test` or `template-test`.

Node forms:

- `"expr"`: a Kea expression, used verbatim.
- `{all_of: [node, ...]}` / `{any_of: [node, ...]}`: terms joined with `and` / `or`.
- `{not: node}`: `not (...)`.
- `{expression: expr, equals_any_of: [item, ...]}`: `expr == item` terms joined with `or`.

```yaml
test_conditions:
  all_of:
    - "substring(option[61].hex, 0, 1) == 0x01"
    - expression: option[55].hex
      equals_any_of:
        - "0x0103060f"  # comment on one pattern
        - "0x0103060c"
    - not: "option[60].text == 'test'"
```

renders to `substring(option[61].hex, 0, 1) == 0x01 and (option[55].hex ==
0x0103060f or option[55].hex == 0x0103060c) and not (option[60].text ==
'test')`. Nested multi-term groups are parenthesized automatically.

Quote hex values (`"0x0103"`): unquoted, YAML parses them as integers and
rendering fails. YAML comments are allowed anywhere in the tree.

A rule may set `include_family: true` (as `LinuxDesktop` does in `linux.yaml`)
to make the generator emit every other rule in the same file before the family
rule. The family rule still needs its own `test`, `template-test` or
`test_conditions` expression, and must list its children explicitly with
`member()`. A family rule may reference bundled rules only from its own file.
A file may have at most one family rule, it needs at least one other rule, and
`include_family` is not allowed in `filters.yaml`. Declaring `LinuxDesktop`
name-only under `dhcp4.client-classes` also emits its members. A member you
declare yourself must come before the family rule in `dhcp4.client-classes`; if
the family rule is only referenced (not declared), declaring a member is an
error.

## Use as a Python library

```python
from pathlib import Path
from kea_dhcp_config_generator import generate, validate

# Validate without writing anything; never raises for validation failures.
result = validate(Path("service.yaml"))
if not result.is_valid:
    for err in result.errors:
        print(err.line, err.yaml_path, err.message)

# Generate files; raises a typed error (ConfigError subclass / KeaConfigError)
# on failure.
gen = generate(Path("service.yaml"), output_dir=Path("out/"), overwrite=True)
print(gen.dhcp4_path, gen.dhcp6_path)
```

Exported API: `generate`, `validate`, `GenerationResult`, `ValidationResult`,
`ConfigError`, `ConfigWarning`, `KeaConfigError`, `SubnetConfigError`,
`OptionDataError`, `FingerprintError`.

## Development

```bash
uv sync
uv run pytest          # run the test suite
uv run ruff check      # lint
```

### Kea runtime checks

The default test suite excludes tests that need Podman. Build the Kea 3.2.1
image and run the sample configuration checks with:

```bash
podman build -t localhost/kea-test:3.2 tests/integration/kea
uv run pytest -m kea
```

Set `KEA_RUNTIME_REQUIRED=1` to make missing Podman or the image fail rather
than skip the runtime tests.

## License

See the repository for license details.
