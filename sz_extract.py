#!/usr/bin/env python3
"""
SmartZone Configuration Extractor (standalone)

Connects to a Ruckus SmartZone controller, pulls a full configuration snapshot
for one zone (or all zones), and writes the result as JSON.

Extracted from rtools2's api/services/sz_migration/extractor.py. Contains only
the read/parse path — no DB credential plumbing, no Redis job state, no SSE.
You can wire in your own credential source and call extract_zone(...) directly,
or run this as a CLI against a single controller.

Usage:
    python sz_extract.py \\
        --host sz.example.com \\
        --username admin \\
        --password 'secret' \\
        --api-version v13_1 \\
        --zone-id <zone-uuid> \\
        --output snapshot.json

    # Or extract every zone on the controller:
    python sz_extract.py --host ... --all-zones --output-dir ./snapshots/

Requires: httpx
"""

from __future__ import annotations

import argparse
import asyncio
import getpass
import json
import logging
import os
import sys
import time
from dataclasses import dataclass, field, asdict
from datetime import datetime, timedelta
from typing import Any, Dict, List, Optional, Tuple

import httpx


logger = logging.getLogger("sz_extract")


# ── Firmware → API version map ───────────────────────────────────────────────
# Zone firmware is reported as major.minor.patch.build.hotfix (e.g. "7.1.1.0.123").
# The zone-scoped calls must use the API version that matches the zone's firmware,
# which may differ from the controller's API version.
FIRMWARE_TO_API: Dict[str, str] = {
    "7.1": "v13_1",
    "7.0": "v13_0",
    "6.1": "v11_1",
    "6.0": "v11_0",
    "5.2": "v9_1",
    "5.1": "v8_0",
}


def detect_zone_api_version(zone_firmware: Optional[str], fallback: Optional[str]) -> Optional[str]:
    if not zone_firmware:
        return fallback
    parts = zone_firmware.strip().split(".")
    if len(parts) < 2:
        return fallback
    return FIRMWARE_TO_API.get(f"{parts[0]}.{parts[1]}", fallback)


# ── Referenced-object endpoint map ───────────────────────────────────────────
# WLANs reference shared objects (RADIUS, ACLs, policies, portals…). These are
# fetched once per unique (type, id) after the WLAN scan.
REFERENCE_TYPE_PATHS: Dict[str, str] = {
    "device_policy": "/rkszones/{zoneId}/devicePolicy/{id}",
    "l2_acl": "/rkszones/{zoneId}/l2ACL/{id}",
    "firewall_profile": "/firewallProfiles/{id}",
    "firewall_l2_policy": "/rkszones/{zoneId}/l2ACL/{id}",
    "firewall_l3_policy": "/l3AccessControlPolicies/{id}",
    "firewall_device_policy": "/devicePolicy/{id}",
    "firewall_url_filtering_policy": "/urlFiltering/urlFilteringPolicy/{id}",
    "user_traffic_profile": "/profiles/utp/{id}",
    "diff_serv_profile": "/rkszones/{zoneId}/diffserv/{id}",
    "ipsec_profile": "/profiles/tunnel/ipsec/{id}",
    "tunnel_profile": "/profiles/tunnel/softgre/{id}",
    "split_tunnel_profile": "/rkszones/{zoneId}/splitTunnelProfiles/{id}",
    "portal_service_profile": "/rkszones/{zoneId}/portals/guest/{id}",
    "hotspot20_profile": "/rkszones/{zoneId}/hs20s/{id}",
    "vlan_pooling": "/vlanpoolings/{id}",
    "dns_server_profile": "/profiles/dnsserver/{id}",
    "precedence_profile": "/precedence/{id}",
}

# Auth / accounting service lookup tries several endpoints since the ID could
# be any of: zone-scoped profile, RADIUS service, AD, LDAP.
AUTH_SERVICE_PATHS = [
    "/profiles/auth/{id}",
    "/services/auth/radius/{id}",
    "/services/auth/ad/{id}",
    "/services/auth/ldap/{id}",
]
ACCOUNTING_SERVICE_PATHS = [
    "/profiles/acct/{id}",
    "/services/acct/radius/{id}",
]


# ── Rate limiter ─────────────────────────────────────────────────────────────
class AsyncRateLimiter:
    """Token bucket. SmartZone tolerates ~120 req/s; default to 100 for headroom."""

    def __init__(self, rate: float = 100.0, per: float = 1.0):
        self.rate = rate
        self.per = per
        self.allowance = rate
        self.last_check = time.monotonic()
        self._lock = asyncio.Lock()

    async def acquire(self) -> None:
        async with self._lock:
            now = time.monotonic()
            elapsed = now - self.last_check
            self.last_check = now
            self.allowance = min(self.rate, self.allowance + elapsed * (self.rate / self.per))
            if self.allowance < 1.0:
                wait = (1.0 - self.allowance) * (self.per / self.rate)
                await asyncio.sleep(wait)
                self.allowance = 0
            else:
                self.allowance -= 1.0


# ── SZ client (auth + raw request) ───────────────────────────────────────────
class SZClient:
    def __init__(
        self,
        host: str,
        username: str,
        password: str,
        api_version: str,
        port: int = 8443,
        verify_ssl: bool = False,
        rate_limit: float = 100.0,
    ):
        self.host = host
        self.port = port
        self.username = username
        self.password = password
        self.api_version = api_version
        self.base_url = f"https://{host}:{port}/wsg/api/public"

        self.session_id: Optional[str] = None
        self.session_expiry: Optional[datetime] = None

        self._limiter = AsyncRateLimiter(rate=rate_limit)
        self.client = httpx.AsyncClient(
            verify=verify_ssl,
            timeout=30.0,
            headers={"Content-Type": "application/json"},
        )

        self.stats = {"total_calls": 0, "errors": 0, "start": None}

    async def __aenter__(self) -> "SZClient":
        await self.login()
        return self

    async def __aexit__(self, exc_type, exc_val, exc_tb) -> None:
        await self.logout()
        await self.client.aclose()

    async def _discover_api_versions(self) -> List[str]:
        """Ask the controller which API versions it actually supports."""
        try:
            resp = await self.client.get(f"{self.base_url}/apiInfo")
            resp.raise_for_status()
            versions = resp.json().get("apiSupportVersions") or []
            return [v for v in versions if isinstance(v, str)]
        except Exception as e:
            logger.debug("apiInfo discovery failed: %s", e)
            return []

    @staticmethod
    def _version_key(v: str) -> Tuple[int, int]:
        # "v13_1" -> (13, 1); unparseable -> (-1, -1) so it sorts last.
        try:
            major, _, minor = v.lstrip("v").partition("_")
            return (int(major), int(minor) if minor else 0)
        except Exception:
            return (-1, -1)

    async def _negotiate_api_version(self) -> None:
        """If the requested API version isn't supported, fall back to the highest that is."""
        supported = await self._discover_api_versions()
        if not supported:
            return  # apiInfo unreachable — try the configured version anyway
        if self.api_version in supported:
            return
        best = max(supported, key=self._version_key)
        logger.warning(
            "API version %s not supported by %s; falling back to %s (supported: %s)",
            self.api_version, self.host, best, ", ".join(supported),
        )
        self.api_version = best

    async def login(self) -> None:
        await self._negotiate_api_version()
        url = f"{self.base_url}/{self.api_version}/serviceTicket"
        resp = await self.client.post(url, json={"username": self.username, "password": self.password})
        if resp.status_code == 404:
            # apiInfo was unavailable or lied; try once more against the highest advertised version.
            supported = await self._discover_api_versions()
            if supported:
                best = max(supported, key=self._version_key)
                if best != self.api_version:
                    logger.warning("serviceTicket 404 at %s; retrying with %s", self.api_version, best)
                    self.api_version = best
                    url = f"{self.base_url}/{self.api_version}/serviceTicket"
                    resp = await self.client.post(url, json={"username": self.username, "password": self.password})
        if resp.status_code == 401:
            raise ValueError(f"Invalid SmartZone credentials for {self.username}@{self.host}")
        resp.raise_for_status()
        self.session_id = resp.json().get("serviceTicket")
        # SZ sessions default to 30 min; refresh a bit early.
        self.session_expiry = datetime.now() + timedelta(minutes=25)
        logger.info("Authenticated to SmartZone at %s (api=%s)", self.host, self.api_version)

    async def logout(self) -> None:
        if not self.session_id:
            return
        try:
            await self.client.delete(
                f"{self.base_url}/{self.api_version}/serviceTicket",
                params={"serviceTicket": self.session_id},
            )
        except Exception as e:
            logger.warning("Logout error (ignored): %s", e)
        finally:
            self.session_id = None
            self.session_expiry = None

    async def _ensure_auth(self) -> None:
        if not self.session_id or (self.session_expiry and datetime.now() >= self.session_expiry):
            await self.login()

    async def request(self, method: str, endpoint: str, **kwargs) -> Dict[str, Any]:
        await self._limiter.acquire()
        await self._ensure_auth()

        if self.stats["start"] is None:
            self.stats["start"] = time.time()
        self.stats["total_calls"] += 1

        params = kwargs.get("params", {}) or {}
        params["serviceTicket"] = self.session_id
        kwargs["params"] = params

        url = f"{self.base_url}{endpoint}"
        try:
            resp = await self.client.request(method, url, **kwargs)
            resp.raise_for_status()
            return resp.json()
        except httpx.HTTPStatusError as e:
            self.stats["errors"] += 1
            msg = f"HTTP {e.response.status_code}"
            try:
                body = e.response.json()
                if body.get("message"):
                    msg = f"{msg}: {body['message']}"
            except Exception:
                pass
            raise ValueError(f"SZ API error on {method} {endpoint} — {msg}") from e

    # ── Paginated list helpers ──────────────────────────────────────────────
    async def list_paginated(self, endpoint: str, limit: int = 1000, max_pages: int = 100) -> List[Dict[str, Any]]:
        """Walk SZ's index/listSize pagination. SZ lists normally cap at 1000 items/page."""
        results: List[Dict[str, Any]] = []
        page = 0
        while page < max_pages:
            data = await self.request(
                "GET", endpoint, params={"index": page * limit, "listSize": min(limit, 1000)}
            )
            items = data.get("list", [])
            if not items:
                break
            results.extend(items)
            total = data.get("totalCount")
            if total is not None and len(results) >= total:
                break
            page += 1
        return results


# ── WLAN auth-type classifier ────────────────────────────────────────────────
def classify_auth_type(wlan: Dict[str, Any]) -> str:
    """Derive a human-readable auth type from a WLAN detail response."""
    encryption = wlan.get("encryption") or {}
    method = (encryption.get("method") or "").upper()
    dpsk_cfg = wlan.get("dpsk") or {}
    auth_service = wlan.get("authServiceOrProfile") or {}

    if dpsk_cfg.get("enabled") or dpsk_cfg.get("dpskEnabled") or wlan.get("dpskEnabled"):
        return "DPSK"
    if "DPSK" in method:
        return "DPSK"

    if method in ("", "NONE", "OPEN"):
        portal = wlan.get("portalServiceProfile") or {}
        if portal.get("id") or portal.get("name"):
            return "Open + Portal"
        return "Open"

    if "WPA3" in method:
        sae = encryption.get("sae") or {}
        if sae.get("enabled") or encryption.get("saePassphrase"):
            return "WPA3-SAE"
        if auth_service.get("id") or auth_service.get("name"):
            return "WPA3-Enterprise"
        return "WPA3"

    if "WPA2" in method or method == "WPA_MIXED":
        if auth_service.get("id") or auth_service.get("name"):
            return "WPA2-Enterprise"
        return "WPA2-PSK"

    if "WPA" in method:
        return "WPA-Enterprise" if auth_service.get("id") else "WPA-PSK"
    if "WEP" in method:
        return "WEP"
    return method or "Unknown"


# ── Reference extraction from a WLAN ─────────────────────────────────────────
def _ref_id(obj: Any) -> Optional[str]:
    if isinstance(obj, dict):
        return obj.get("id")
    return None


def extract_wlan_references(wlan: Dict[str, Any]) -> List[Tuple[str, str]]:
    """Return list of (ref_type, ref_id) pointers embedded in a WLAN detail."""
    vlan = wlan.get("vlan") or {}
    candidates: List[Tuple[str, Optional[str]]] = [
        ("auth_service", _ref_id(wlan.get("authServiceOrProfile"))),
        ("accounting_service", _ref_id(wlan.get("accountingServiceOrProfile"))),
        ("device_policy", _ref_id(wlan.get("devicePolicy"))),
        ("l2_acl", _ref_id(wlan.get("l2ACL"))),
        ("firewall_profile", wlan.get("firewallProfileId")),
        ("firewall_l2_policy", wlan.get("firewallL2AccessControlPolicyId")),
        ("firewall_l3_policy", wlan.get("firewallL3AccessControlPolicyId")),
        ("firewall_app_policy", wlan.get("firewallAppPolicyId")),
        ("firewall_device_policy", wlan.get("firewallDevicePolicyId")),
        ("firewall_url_filtering_policy", wlan.get("firewallUrlFilteringPolicyId")),
        ("user_traffic_profile", _ref_id(wlan.get("defaultUserTrafficProfile"))),
        ("diff_serv_profile", _ref_id(wlan.get("diffServProfile"))),
        ("ipsec_profile", _ref_id(wlan.get("accessIpsecProfile"))),
        ("tunnel_profile", _ref_id(wlan.get("accessTunnelProfile"))),
        ("split_tunnel_profile", wlan.get("splitTunnelProfileId")),
        ("portal_service_profile", _ref_id(wlan.get("portalServiceProfile"))),
        ("hotspot20_profile", _ref_id(wlan.get("hotspot20Profile"))),
        ("vlan_pooling", _ref_id(vlan.get("vlanPooling"))),
        ("dns_server_profile", _ref_id(wlan.get("dnsServerProfile"))),
        ("precedence_profile", wlan.get("precedenceProfileId")),
    ]
    return [(t, i) for (t, i) in candidates if i]


# ── Reference chaser ─────────────────────────────────────────────────────────
async def fetch_auth_service(client: SZClient, service_id: str) -> Dict[str, Any]:
    """Try profile → RADIUS → AD → LDAP. Return the first successful hit."""
    last_err: Optional[Exception] = None
    for tpl in AUTH_SERVICE_PATHS:
        try:
            return await client.request("GET", f"/{client.api_version}{tpl.replace('{id}', service_id)}")
        except Exception as e:
            last_err = e
    return {"id": service_id, "_error": f"Could not resolve auth service: {last_err}"}


async def fetch_accounting_service(client: SZClient, service_id: str) -> Dict[str, Any]:
    last_err: Optional[Exception] = None
    for tpl in ACCOUNTING_SERVICE_PATHS:
        try:
            return await client.request("GET", f"/{client.api_version}{tpl.replace('{id}', service_id)}")
        except Exception as e:
            last_err = e
    return {"id": service_id, "_error": f"Could not resolve accounting service: {last_err}"}


async def fetch_referenced_object(client: SZClient, zone_id: str, ref_type: str, ref_id: str) -> Dict[str, Any]:
    if ref_type == "auth_service":
        return await fetch_auth_service(client, ref_id)
    if ref_type == "accounting_service":
        return await fetch_accounting_service(client, ref_id)

    tpl = REFERENCE_TYPE_PATHS.get(ref_type)
    if not tpl:
        return {"id": ref_id, "ref_type": ref_type, "_error": f"No mapping for ref_type '{ref_type}'"}
    path = tpl.replace("{zoneId}", zone_id).replace("{id}", ref_id)
    try:
        return await client.request("GET", f"/{client.api_version}{path}")
    except Exception as e:
        return {"id": ref_id, "ref_type": ref_type, "_error": str(e)}


# ── AP fetch (uses POST /query/ap for full detail, falls back to GET /aps) ───
async def fetch_all_aps(client: SZClient, zone_id: str, limit: int = 1000) -> List[Dict[str, Any]]:
    all_aps: List[Dict[str, Any]] = []
    page = 0  # query/ap is 1-indexed internally; we convert below
    while True:
        try:
            body = {
                "filters": [{"type": "ZONE", "value": zone_id}],
                "fullTextSearch": {"type": "AND", "value": ""},
                "sortInfo": {"sortColumn": "apMac", "dir": "ASC"},
                "page": page + 1,
                "limit": min(limit, 1000),
            }
            data = await client.request("POST", f"/{client.api_version}/query/ap", json=body)
            items = data.get("list") or data.get("data") or []
        except Exception as e:
            logger.debug("query/ap failed (page %s), falling back to GET /aps: %s", page, e)
            data = await client.request(
                "GET",
                f"/{client.api_version}/aps",
                params={"index": page * limit, "listSize": min(limit, 1000), "zoneId": zone_id},
            )
            items = data.get("list", [])

        if not items:
            break
        all_aps.extend(items)
        total = data.get("totalCount")
        if total is not None and len(all_aps) >= total:
            break
        page += 1
        if page > 100:
            logger.warning("AP pagination stopped at page 100 for zone %s", zone_id)
            break
    return all_aps


# ── Main extractor ───────────────────────────────────────────────────────────
@dataclass
class ExtractionWarning:
    phase: str
    message: str
    details: Dict[str, Any] = field(default_factory=dict)


async def extract_zone(client: SZClient, zone_id: str) -> Dict[str, Any]:
    """
    Pull a complete configuration snapshot for one SZ zone.

    Returns a JSON-serializable dict with:
        zone, wlans, wlan_groups, ap_groups, aps, referenced_objects,
        extraction_metadata, warnings
    """
    t0 = time.time()
    warnings: List[ExtractionWarning] = []
    controller_api_version = client.api_version

    # 1. Zone detail
    logger.info("[%s] fetching zone detail", zone_id[:8])
    zone_raw = await client.request("GET", f"/{client.api_version}/rkszones/{zone_id}")
    zone_firmware = zone_raw.get("version")

    # Switch the client's API version to match zone firmware for zone-scoped calls.
    zone_api = detect_zone_api_version(zone_firmware, fallback=controller_api_version)
    if zone_api and zone_api != controller_api_version:
        logger.info("[%s] firmware %s → switching API to %s", zone_id[:8], zone_firmware, zone_api)
        client.api_version = zone_api

    # 2. WLANs (list then detail)
    logger.info("[%s] fetching WLAN list", zone_id[:8])
    wlan_list = await client.list_paginated(f"/{client.api_version}/rkszones/{zone_id}/wlans")
    logger.info("[%s] %d WLANs; fetching details", zone_id[:8], len(wlan_list))

    wlans: List[Dict[str, Any]] = []
    for w in wlan_list:
        wid = w["id"]
        try:
            detail = await client.request("GET", f"/{client.api_version}/rkszones/{zone_id}/wlans/{wid}")
            wlans.append({
                "id": detail["id"],
                "name": detail.get("name", ""),
                "ssid": detail.get("ssid", ""),
                "description": detail.get("description"),
                "auth_type": classify_auth_type(detail),
                "raw": detail,
            })
        except Exception as e:
            logger.warning("[%s] WLAN %s detail failed: %s", zone_id[:8], wid, e)
            warnings.append(ExtractionWarning("wlans", f"WLAN '{w.get('name', wid)}': {e}", {"wlan_id": wid}))

    # 3. WLAN groups
    logger.info("[%s] fetching WLAN groups", zone_id[:8])
    wlan_groups = await client.list_paginated(f"/{client.api_version}/rkszones/{zone_id}/wlangroups")

    # 4. AP groups (list then detail for radioConfig)
    logger.info("[%s] fetching AP groups", zone_id[:8])
    apg_list = await client.list_paginated(f"/{client.api_version}/rkszones/{zone_id}/apgroups")

    # 5. APs — fetch first so we can count APs per group
    logger.info("[%s] fetching APs", zone_id[:8])
    aps = await fetch_all_aps(client, zone_id)
    ap_counts: Dict[str, int] = {}
    for ap in aps:
        gid = ap.get("apGroupId")
        if gid:
            ap_counts[gid] = ap_counts.get(gid, 0) + 1

    ap_groups: List[Dict[str, Any]] = []
    for apg in apg_list:
        apg_id = apg["id"]
        try:
            detail = await client.request("GET", f"/{client.api_version}/rkszones/{zone_id}/apgroups/{apg_id}")
            ap_groups.append({
                "id": detail["id"],
                "name": detail.get("name", ""),
                "description": detail.get("description"),
                "ap_count": ap_counts.get(apg_id, 0),
                "raw": detail,
            })
        except Exception as e:
            logger.warning("[%s] AP group %s detail failed: %s", zone_id[:8], apg_id, e)
            warnings.append(ExtractionWarning("ap_groups", f"AP group '{apg.get('name', apg_id)}': {e}", {"ap_group_id": apg_id}))

    # 6. Chase referenced objects (dedupe first)
    unique_refs: Dict[str, Tuple[str, str]] = {}
    for wlan in wlans:
        for ref_type, ref_id in extract_wlan_references(wlan["raw"]):
            unique_refs[f"{ref_type}:{ref_id}"] = (ref_type, ref_id)

    logger.info("[%s] chasing %d referenced objects", zone_id[:8], len(unique_refs))
    referenced_objects: Dict[str, Dict[str, Any]] = {}
    for key, (ref_type, ref_id) in unique_refs.items():
        raw = await fetch_referenced_object(client, zone_id, ref_type, ref_id)
        referenced_objects[key] = {
            "ref_type": ref_type,
            "id": ref_id,
            "name": raw.get("name"),
            "raw": raw,
        }
        if "_error" in raw:
            warnings.append(ExtractionWarning(
                "references", f"Failed to resolve {ref_type} {ref_id}: {raw['_error']}",
                {"ref_type": ref_type, "ref_id": ref_id},
            ))

    elapsed = round(time.time() - t0, 2)
    metadata = {
        "extracted_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "duration_seconds": elapsed,
        "zone_id": zone_id,
        "zone_firmware_version": zone_firmware,
        "api_version_used": client.api_version,
        "controller_api_version": controller_api_version,
        "counts": {
            "wlans": len(wlans),
            "wlan_groups": len(wlan_groups),
            "ap_groups": len(ap_groups),
            "aps": len(aps),
            "referenced_objects": len(referenced_objects),
            "warnings": len(warnings),
        },
        "api_stats": {
            "total_calls": client.stats["total_calls"],
            "errors": client.stats["errors"],
        },
    }

    snapshot = {
        "zone": {
            "id": zone_raw["id"],
            "name": zone_raw.get("name", ""),
            "description": zone_raw.get("description"),
            "country_code": zone_raw.get("countryCode"),
            "raw": zone_raw,
        },
        "wlans": wlans,
        "wlan_groups": wlan_groups,
        "ap_groups": ap_groups,
        "aps": aps,
        "referenced_objects": referenced_objects,
        "extraction_metadata": metadata,
        "warnings": [asdict(w) for w in warnings],
    }

    # Restore controller-level API version in case the same client extracts more zones.
    client.api_version = controller_api_version

    logger.info("[%s] done in %.2fs — %d WLANs, %d AP groups, %d APs, %d refs",
                zone_id[:8], elapsed, len(wlans), len(ap_groups), len(aps), len(referenced_objects))
    return snapshot


async def list_zones(client: SZClient) -> List[Dict[str, Any]]:
    data = await client.request("GET", f"/{client.api_version}/rkszones", params={"listSize": 1000})
    return data.get("list", [])


def _env_bool(name: str) -> bool:
    return os.environ.get(name, "").strip().lower() in ("1", "true", "yes", "on")


# ── CLI ──────────────────────────────────────────────────────────────────────
def _parse_args() -> argparse.Namespace:
    try:
        from dotenv import load_dotenv
    except ImportError:
        pass
    else:
        load_dotenv(os.environ.get("SZ_ENV_FILE", ".env"))

    p = argparse.ArgumentParser(description="Standalone SmartZone configuration extractor")
    p.add_argument("--host", default=os.environ.get("SZ_HOST"), help="SZ hostname or IP (env: SZ_HOST)")
    p.add_argument("--port", type=int, default=int(os.environ.get("SZ_PORT", "8443")),
                   help="(env: SZ_PORT)")
    p.add_argument("--username", default=os.environ.get("SZ_USERNAME"),
                   help="(env: SZ_USERNAME; will prompt if neither)")
    p.add_argument("--password", default=os.environ.get("SZ_PASSWORD"),
                   help="Password (env: SZ_PASSWORD; will prompt if neither)")
    p.add_argument("--api-version", default=os.environ.get("SZ_API_VERSION", "v13_1"),
                   help="Controller API version — zone-scoped calls auto-switch based on firmware (env: SZ_API_VERSION)")
    p.add_argument("--verify-ssl", action="store_true", default=_env_bool("SZ_VERIFY_SSL"),
                   help="Verify TLS certificates (env: SZ_VERIFY_SSL)")
    p.add_argument("--rate-limit", type=float, default=float(os.environ.get("SZ_RATE_LIMIT", "100")),
                   help="Max requests per second (env: SZ_RATE_LIMIT)")

    mode = p.add_mutually_exclusive_group()
    mode.add_argument("--zone-id", help="Extract a single zone by UUID")
    mode.add_argument("--all-zones", action="store_true", help="Extract every zone on the controller")
    mode.add_argument("--list-zones", action="store_true",
                      help="List zones and exit (default when no mode flag is given)")

    p.add_argument("--output", help="Output file path (single-zone mode). Default: auto-named file in --snapshot-dir")
    p.add_argument("--output-dir", default=os.environ.get("SZ_OUTPUT_DIR"),
                   help="Output directory for --all-zones (env: SZ_OUTPUT_DIR)")
    p.add_argument("--snapshot-dir", default=os.environ.get("SZ_SNAPSHOT_DIR", "snapshots"),
                   help="Directory for auto-named snapshots; '-' prints to stdout (env: SZ_SNAPSHOT_DIR)")
    p.add_argument("--keep", type=int, default=int(os.environ.get("SZ_KEEP", "5")),
                   help="Retain only this many most-recent snapshots per zone; 0 disables pruning (env: SZ_KEEP)")
    p.add_argument("-v", "--verbose", action="store_true", default=_env_bool("SZ_VERBOSE"),
                   help="(env: SZ_VERBOSE)")

    args = p.parse_args()
    if not args.host:
        p.error("--host is required (or set SZ_HOST in the environment or .env)")
    if not (args.zone_id or args.all_zones or args.list_zones):
        args.list_zones = True
    return args


def _safe_name(s: str) -> str:
    return "".join(c if c.isalnum() or c in "-_." else "_" for c in (s or ""))


def _prune_snapshots(directory: str, prefix: str, keep: int) -> None:
    """Keep the `keep` most recent files starting with `prefix` in `directory`."""
    if keep <= 0:
        return
    try:
        matches = [
            os.path.join(directory, f)
            for f in os.listdir(directory)
            if f.startswith(prefix) and f.endswith(".json")
        ]
    except FileNotFoundError:
        return
    matches.sort(key=os.path.getmtime, reverse=True)
    for stale in matches[keep:]:
        try:
            os.remove(stale)
            logger.debug("Pruned old snapshot %s", stale)
        except OSError as e:
            logger.debug("Could not remove %s: %s", stale, e)


def _write_snapshot(directory: str, host: str, zone_id: str, zone_name: str,
                    payload: str, keep: int) -> str:
    os.makedirs(directory, exist_ok=True)
    prefix = f"{_safe_name(host)}__{_safe_name(zone_name or zone_id)}__"
    path = os.path.join(directory, f"{prefix}{time.strftime('%Y%m%d_%H%M%S')}.json")
    with open(path, "w") as f:
        f.write(payload)
    _prune_snapshots(directory, prefix, keep)
    return path


async def _run(args: argparse.Namespace) -> int:
    if not args.username:
        args.username = input("SmartZone username: ").strip()
    if not args.password:
        args.password = getpass.getpass("SmartZone password: ")

    async with SZClient(
        host=args.host,
        port=args.port,
        username=args.username,
        password=args.password,
        api_version=args.api_version,
        verify_ssl=args.verify_ssl,
        rate_limit=args.rate_limit,
    ) as client:
        if args.list_zones:
            zones = await list_zones(client)
            for z in zones:
                print(f"{z.get('id')}\t{z.get('name')}")
            return 0

        if args.zone_id:
            snap = await extract_zone(client, args.zone_id)
            payload = json.dumps(snap, indent=2, default=str)
            if args.output:
                with open(args.output, "w") as f:
                    f.write(payload)
                logger.info("Wrote snapshot to %s (%d bytes)", args.output, len(payload))
            elif args.snapshot_dir == "-":
                sys.stdout.write(payload)
            else:
                zname = snap.get("zone", {}).get("name") or args.zone_id
                path = _write_snapshot(args.snapshot_dir, args.host, args.zone_id, zname, payload, args.keep)
                logger.info("Wrote snapshot to %s (%d bytes)", path, len(payload))
            return 0

        # --all-zones
        out_dir = args.output_dir or args.snapshot_dir
        zones = await list_zones(client)
        logger.info("Extracting %d zones into %s/", len(zones), out_dir)
        for z in zones:
            zid = z.get("id")
            zname = z.get("name") or "zone"
            try:
                snap = await extract_zone(client, zid)
                payload = json.dumps(snap, indent=2, default=str)
                path = _write_snapshot(out_dir, args.host, zid, zname, payload, args.keep)
                logger.info("  → %s", path)
            except Exception as e:
                logger.error("Zone %s (%s) failed: %s", zname, zid, e)
        return 0


def main() -> None:
    args = _parse_args()
    logging.basicConfig(
        level=logging.DEBUG if args.verbose else logging.INFO,
        format="%(asctime)s %(levelname)s %(name)s: %(message)s",
    )
    try:
        sys.exit(asyncio.run(_run(args)))
    except KeyboardInterrupt:
        logger.error("Interrupted")
        sys.exit(130)
    except ValueError as e:
        logger.error("%s", e)
        sys.exit(1)


if __name__ == "__main__":
    main()
