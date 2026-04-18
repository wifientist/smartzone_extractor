# SmartZone Configuration Extractor

A single-file, read-only tool that connects to a Ruckus SmartZone controller
and writes a per-zone configuration snapshot to JSON. No database, no queue,
no side effects on the controller — just authenticated GETs.

## Requirements

- Python 3.10+
- [`httpx`](https://www.python-httpx.org/)
- [`python-dotenv`](https://github.com/theskumar/python-dotenv) (optional,
  for `.env` support)
- Network access to the controller's WSG API (default `https://<host>:8443`)
- A SmartZone account with read access to the target zone(s)

## Install

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
```

`python-dotenv` is pinned in [requirements.txt](requirements.txt) but
optional at runtime — if it isn't installed the script silently skips the
`.env` step and reads directly from the process environment.

## Configuration

Every CLI flag has an `SZ_*` environment variable equivalent, and a `.env`
file in the working directory is loaded automatically at startup via
`python-dotenv`'s `load_dotenv()`. CLI flags always win over env vars,
which win over `.env` values. Copy [.env.example](.env.example) to `.env`
as a starting point — the example file is committed; `.env` itself is
gitignored.

| Env var | CLI flag | Purpose |
|---|---|---|
| `SZ_HOST` | `--host` | Controller hostname or IP |
| `SZ_PORT` | `--port` | WSG API port (default `8443`) |
| `SZ_USERNAME` | `--username` | SmartZone account (prompted if missing) |
| `SZ_PASSWORD` | `--password` | Password (prompted if missing) |
| `SZ_API_VERSION` | `--api-version` | Starting API version (default `v13_1`) |
| `SZ_VERIFY_SSL` | `--verify-ssl` | Validate TLS certs (`true`/`false`) |
| `SZ_RATE_LIMIT` | `--rate-limit` | Max API requests/sec |
| `SZ_SNAPSHOT_DIR` | `--snapshot-dir` | Auto-named snapshot directory |
| `SZ_OUTPUT_DIR` | `--output-dir` | Output directory for `--all-zones` |
| `SZ_KEEP` | `--keep` | Snapshots retained per zone |
| `SZ_VERBOSE` | `-v` / `--verbose` | Debug logging |
| `SZ_ENV_FILE` | — | Path to an alternate `.env` file |

## Usage

With a populated `.env` the invocations collapse down to the mode flag:

```bash
# What zones does this controller have?
python sz_extract.py --host sz.example.com --list-zones

# One zone → snapshot file
python sz_extract.py --host sz.example.com --zone-id <zone-uuid>

# Every zone on the controller
python sz_extract.py --host sz.example.com --all-zones
```

### Common flags

| Flag | Purpose | Default |
|---|---|---|
| `--host` | Controller hostname or IP (required) | — |
| `--port` | WSG API port | `8443` |
| `--api-version` | Starting API version (auto-negotiated against `/apiInfo`) | `v13_1` |
| `--verify-ssl` | Validate TLS certificates | off |
| `--rate-limit` | Max API requests/sec | `100` |
| `--output PATH` | Write snapshot to an explicit path (single-zone only) | — |
| `--snapshot-dir DIR` | Auto-named snapshot directory; `-` prints to stdout | `./snapshots` |
| `--output-dir DIR` | Output directory for `--all-zones` | falls back to `--snapshot-dir` |
| `--keep N` | Retain only the `N` most recent snapshots per zone (`0` = no pruning) | `5` |
| `-v, --verbose` | Debug logging | off |

### Output file naming and rotation

When `--output` is not provided, the extractor writes to:

```
<snapshot-dir>/<host>__<zone-name>__<YYYYMMDD_HHMMSS>.json
```

After each write, older files matching the same `<host>__<zone>__` prefix
are pruned so that only the `--keep` most recent remain. Pruning is
per-zone, so running `--all-zones` keeps the last 5 of each zone
independently. Pass `--output` to bypass auto-naming and rotation entirely.

## API version handling

SmartZone exposes an unauthenticated `/wsg/api/public/apiInfo` endpoint that
lists supported API versions. On login, the client:

1. Queries `/apiInfo` and, if the requested `--api-version` isn't in the
   supported list, falls back to the highest supported version.
2. If the serviceTicket POST still returns 404, re-queries `/apiInfo` and
   retries against the highest supported version as a second safety net.
3. On each zone extraction, the client's API version is temporarily
   switched to match that zone's firmware (zone firmware → API version map
   lives in [FIRMWARE_TO_API](sz_extract.py#L53)) and restored afterwards.

This means the default `--api-version v13_1` works on controllers that
only advertise `v11_1`, `v10_0`, etc. — a log warning is emitted when the
fallback kicks in.

## Snapshot contents

Each snapshot is a single JSON document with these top-level keys:

| Key | Contents |
|---|---|
| `zone` | Zone detail (id, name, country code, plus the raw response) |
| `wlans` | Every WLAN with full detail and a derived `auth_type` classifier |
| `wlan_groups` | List of WLAN groups in the zone |
| `ap_groups` | AP groups with full detail and per-group AP counts |
| `aps` | AP inventory (from `POST /query/ap`, falling back to `GET /aps`) |
| `referenced_objects` | Shared objects reachable from the WLANs (see below) |
| `extraction_metadata` | Timing, counts, API version used, API call stats |
| `warnings` | Non-fatal issues encountered during extraction |

### What is captured

**Zone-scoped list + detail**
- `rkszones`, `rkszones/{id}`
- `rkszones/{id}/wlans` (+ per-WLAN detail)
- `rkszones/{id}/wlangroups` (list only)
- `rkszones/{id}/apgroups` (+ per-group detail)
- APs via `POST /query/ap` with zone filter

**WLAN-referenced objects** — extracted from each WLAN, deduplicated, then
fetched once each:
- Auth service (tries profile → RADIUS → AD → LDAP)
- Accounting service (tries profile → RADIUS)
- Device policy, L2 ACL, DiffServ
- Firewall profile, firewall L2 / L3 / device / URL-filtering policies
- User traffic profile
- IPsec, SoftGRE, split-tunnel profiles
- Portal service profile (guest portals)
- Hotspot 2.0 profile
- VLAN pooling, DNS server profile, precedence profile

### What is **not** captured

This tool deliberately stops at the WLAN-reachable graph. It does **not**
fetch:

- Per-AP detail beyond what `/query/ap` returns
- Ethernet port profiles, LBS/location, scheduler profiles, Bonjour policies
- Role policies, client isolation allowlists
- Rogue/WIPS policies, mesh config, AP model defaults / templates
- Switches and switch groups
- Certificates, admin AAA, cluster / system / license config
- DPSK user lists, guest user databases
- Zone-level references (e.g. zone-level SoftGRE, DHCP relay) not also
  referenced by a WLAN
- Firewall application policies — IDs are extracted from WLANs but the
  lookup path isn't mapped, so these surface as warnings rather than
  resolved objects.
- Portal types other than `guest` (hotspot, webauth, hotspot20-open) —
  IDs resolve against `/portals/guest/` only.

## Logging

Logs go to stderr. Use `-v` for debug output (every HTTP request is
visible). The `warnings` array in the snapshot captures non-fatal API
failures (e.g. a reference that wouldn't resolve) so you can diff across
runs without losing context.

## Rate limiting

A token-bucket limiter defaults to 100 requests/sec, well under
SmartZone's typical ~120 req/s tolerance. Override with `--rate-limit` if
you hit 429s or need to be gentler on a busy controller.

## Troubleshooting

- **`404` on `/serviceTicket`** — the controller doesn't support the API
  version you passed. Recent builds of this script auto-fall-back via
  `/apiInfo`; if you see it anyway, check the controller is reachable and
  `/apiInfo` returns JSON.
- **`401` on login** — credentials are wrong or the account lacks API
  permissions. The error is re-raised as `Invalid SmartZone credentials`.
- **TLS errors** — SmartZone installs often use self-signed certs; by
  default `--verify-ssl` is off. Enable it when running against a
  controller with a trusted cert chain.

## Layout

```
sz_extract.py          # the whole tool
specs/                 # OpenAPI specs for reference (v11_1, v13_1)
snapshots/             # default output dir (gitignored)
```
