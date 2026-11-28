#!/usr/bin/env python3
# /// script
# requires-python = ">=3.11"
# dependencies = [
#   "bleak>=0.22.0",
#   "cryptography>=42.0.0",
#   "glocaltokens>=0.7.0",
#   "python-dotenv>=1.0.0",
# ]
# ///
"""CLI utility for Google Cast / Google Home / Nest BLE + Local Setup API workflows.

Subcommands:
  - scan             : Discover nearby Cast BLE (0xFEA0/0xFE9F) setup beacons & extract RSA-2048 public_key
  - auth-init        : Interactive hidden-input helper to exchange EmbeddedSetup oauth_token -> ~/.env GOOGLE_MASTER_TOKEN
  - homegraph-tokens : Match a speaker's local_authorization_token_hash in Google HomeGraph (zero secret leaks in JSON)
  - set-country      : Set ISO-3166 country code (e.g. GB) via BLE GATT 0128fe40 to unlock 5 GHz indoor channels
  - verify           : Query a provisioned speaker's LAN :8443/setup/eureka_info status and speaker groups
"""

import argparse
import asyncio
import base64
import getpass
import gzip
import hashlib
import json
import os
import pathlib
import re
import ssl
import sys
import tempfile
import time
from urllib import error as urllib_error
from urllib import parse as urllib_parse
from urllib import request as urllib_request

CHAR_NAME = "017c6160-fab2-11e4-9fbb-0002a5d5c51b"
CHAR_SETUP_STATE = "0c7c6160-fab2-11e4-9fbb-0002a5d5c51b"
CHAR_DEVICE_INFO_INDEX = "1a6c6160-fab2-11e4-9fbb-0002a5d5c51b"
CHAR_DEVICE_INFO_DATA = "1a7c6160-fab2-11e4-9fbb-0002a5d5c51b"
CHAR_COUNTRY_CODE = "0128fe40-002f-11e5-87d0-0002a5d5c51b"

SETUP_STATE_NAMES = {
    10: "disconnected",
    11: "disconnectedExternalClientAccessed",
    20: "scanning",
    21: "scanningWrongSsid",
    22: "scanningHasResults",
    30: "beingConfigured",
    31: "beingConfiguredWrongPassword",
    32: "beingConfiguredProbablyWrongPassword",
    40: "obtainingIpAddress",
    41: "obtainingIpAddressBadAp",
    50: "checkingGlobalConnectivity",
    51: "checkingGlobalConnectivityBadRouterWifiNotSaved",
    52: "checkingGlobalConnectivityBadRouter",
    60: "connected",
    61: "connectedNotWifiSaved",
    64: "connectedGaiaRequired",
    70: "oobeSuccess",
}


class RateLimitError(Exception):
    """Raised when an API rate limit (HTTP 429) is exceeded."""


class CrossProcessRateLimiter:
    """Cross-process rate limiter backed by time.monotonic() and a temp state file."""

    REQUESTS_PER_SECOND = 1.0

    def __init__(self, requests_per_second: float = 1.0):
        self.requests_per_second = requests_per_second
        self.delay = 1.0 / requests_per_second
        self.last_mono = 0.0
        self.lock_path = pathlib.Path(tempfile.gettempdir()) / "google_cast_wifi_setup_ratelimit.lock"

    def wait(self) -> None:
        now_mono = time.monotonic()
        if self.last_mono > 0:
            elapsed = now_mono - self.last_mono
            if elapsed < self.delay:
                time.sleep(self.delay - elapsed)

        # Coordinate across concurrent sub-agents via lock file mtime
        try:
            if self.lock_path.exists():
                age = time.time() - self.lock_path.stat().st_mtime
                if 0 <= age < self.delay:
                    time.sleep(self.delay - age)
            self.lock_path.write_text(str(time.monotonic()), encoding="utf-8")
        except OSError:
            pass
        self.last_mono = time.monotonic()


class CastLocalAPIClient:
    """Stdlib urllib client for Google Cast local HTTPS (:8443) endpoints with rate limiting."""

    REQUESTS_PER_SECOND = 1.0

    def __init__(self, host: str, port: int = 8443):
        self.base_url = f"https://{host}:{port}"
        self.limiter = CrossProcessRateLimiter(self.REQUESTS_PER_SECOND)
        self.ssl_ctx = ssl.create_default_context()
        self.ssl_ctx.check_hostname = False
        self.ssl_ctx.verify_mode = ssl.CERT_NONE

    def request_json(self, path: str, params: dict | None = None, headers: dict | None = None, retries: int = 3) -> dict:
        url = f"{self.base_url}{path}"
        if params:
            url = f"{url}?{urllib_parse.urlencode(params, safe=',')}"

        for attempt in range(retries):
            self.limiter.wait()
            req = urllib_request.Request(url, method="GET")
            req.add_header("Accept", "application/json")
            if headers:
                for k, v in headers.items():
                    req.add_header(k, v)
            try:
                with urllib_request.urlopen(req, timeout=10, context=self.ssl_ctx) as resp:
                    raw = resp.read().decode("utf-8")
                    return json.loads(raw) if raw.strip() else {}
            except urllib_error.HTTPError as e:
                if e.code == 429:
                    wait = 2 ** attempt
                    print(
                        f"Rate limited (429) from {url}, retrying in {wait}s (attempt {attempt + 1}/{retries})...",
                        file=sys.stderr,
                    )
                    if attempt == retries - 1:
                        raise RateLimitError(
                            f"HTTP 429 Too Many Requests from {url} (limit: {self.REQUESTS_PER_SECOND} req/s)."
                        ) from e
                    time.sleep(wait)
                    continue
                if e.code >= 500:
                    wait = 2 ** attempt
                    print(
                        f"Server error {e.code} from {url}, retrying in {wait}s (attempt {attempt + 1}/{retries})...",
                        file=sys.stderr,
                    )
                    if attempt == retries - 1:
                        raise RuntimeError(
                            f"Server error {e.code} from {url} (limit: {self.REQUESTS_PER_SECOND} req/s) after {retries} retries."
                        ) from e
                    time.sleep(wait)
                    continue
                try:
                    body = e.read().decode("utf-8", errors="replace")[:1000]
                except OSError:
                    body = str(e.reason)
                raise RuntimeError(
                    f"HTTP {e.code} from {url} (rate limit {self.REQUESTS_PER_SECOND} req/s): {body}"
                ) from e
            except urllib_error.URLError as e:
                if attempt == retries - 1:
                    raise RuntimeError(f"Failed to connect to {url} after {retries} attempts: {e}") from e
                time.sleep(2 ** attempt)
        raise RuntimeError(f"Exhausted retries for {url}")


def write_output(data: dict | list, output_file: str) -> None:
    out_path = pathlib.Path(output_file)
    try:
        out_path.parent.mkdir(parents=True, exist_ok=True)
        with out_path.open("w", encoding="utf-8") as f:
            json.dump(data, f, indent=2)
        print(f"Success! Data written to: {out_path}")
    except (OSError, TypeError) as exc:
        print(f"Error writing to file {output_file}: {exc}", file=sys.stderr)
        sys.exit(1)


async def _cmd_scan_async(timeout: float, limit: int, name_filter: str | None, pubkey_dir: str | None) -> dict:
    from bleak import BleakClient, BleakScanner

    discovered = await BleakScanner.discover(timeout=timeout, return_adv=True)
    results = []
    pk_dir = pathlib.Path(pubkey_dir) if pubkey_dir else None
    if pk_dir:
        pk_dir.mkdir(parents=True, exist_ok=True)

    sorted_items = sorted(discovered.items(), key=lambda x: x[1][1].rssi if x[1][1].rssi is not None else -127, reverse=True)
    for addr, (dev, adv) in sorted_items:
        if len(results) >= limit:
            break
        uuids = [u.lower() for u in (adv.service_uuids or [])]
        svc_data = adv.service_data or {}
        is_fea0 = any("fea0" in u for u in uuids) or any("fea0" in k.lower() for k in svc_data)
        is_fe9f = any("fe9f" in u for u in uuids) or any("fe9f" in k.lower() for k in svc_data)
        if not (is_fea0 or is_fe9f):
            continue

        adv_name = (dev.name or adv.local_name or "").strip()
        if name_filter and name_filter.lower() not in adv_name.lower():
            # Still connect if adv_name is empty because scan response may not have arrived yet
            if adv_name:
                continue

        hotspot_bssid = None
        ssid_suffix = None
        wpa_configured_flag = None
        for k, v in svc_data.items():
            if "fea0" in k.lower() and len(v) >= 7:
                hotspot_bssid = "-".join(f"{b:02X}" for b in v[1:7])
                if len(v) >= 11:
                    ssid_suffix = v[7:11].decode("ascii", errors="ignore").strip()
                if len(v) >= 13:
                    wpa_configured_flag = bool(v[-1] != 0)

        entry = {
            "ble_address": addr,
            "advertised_name": adv_name or None,
            "rssi_dbm": adv.rssi,
            "in_provisioning_range": bool(adv.rssi is not None and adv.rssi > -80),
            "service_type": "0xFEA0_setup" if is_fea0 else "0xFE9F_far_beacon",
            "hotspot_bssid": hotspot_bssid,
            "ssid_suffix": ssid_suffix,
            "ble_wpa_configured_flag": wpa_configured_flag,
            "gatt_name": None,
            "country_code": None,
            "setup_state": None,
            "has_public_key": False,
            "pubkey_file": None,
            "gatt_error": None,
        }

        if is_fea0 and adv.rssi is not None and adv.rssi > -85:
            try:
                async with BleakClient(dev, timeout=10.0) as client:
                    gatt_name = (await client.read_gatt_char(CHAR_NAME)).decode("utf-8", errors="replace").strip()
                    entry["gatt_name"] = gatt_name
                    if name_filter and name_filter.lower() not in gatt_name.lower():
                        continue
                    try:
                        cc_raw = await client.read_gatt_char(CHAR_COUNTRY_CODE)
                        entry["country_code"] = cc_raw.decode("ascii", errors="replace").strip()
                    except Exception:
                        pass
                    try:
                        st_raw = await client.read_gatt_char(CHAR_SETUP_STATE)
                        if st_raw:
                            entry["setup_state"] = st_raw[0]
                            entry["setup_state_name"] = SETUP_STATE_NAMES.get(st_raw[0], f"unknown_{st_raw[0]}")
                    except Exception:
                        pass

                    gzip_buf = bytearray()
                    info_obj = None
                    for idx in range(32):
                        await client.write_gatt_char(CHAR_DEVICE_INFO_INDEX, bytes([idx]), response=True)
                        chunk = await client.read_gatt_char(CHAR_DEVICE_INFO_DATA)
                        if not chunk:
                            break
                        gzip_buf.extend(chunk)
                        try:
                            info_obj = json.loads(gzip.decompress(bytes(gzip_buf)).decode("utf-8"))
                            break
                        except Exception:
                            if len(chunk) < 512 and idx > 0:
                                break
                    if isinstance(info_obj, dict):
                        pk = info_obj.get("device_info", {}).get("public_key") or info_obj.get("public_key")
                        if pk:
                            entry["has_public_key"] = True
                            if pk_dir:
                                tag = (hotspot_bssid or addr).replace(":", "-")
                                pk_file = pk_dir / f"pubkey_{tag}.txt"
                                pk_file.write_text(pk, encoding="utf-8")
                                entry["pubkey_file"] = str(pk_file)
            except Exception as exc:
                entry["gatt_error"] = str(exc)

        results.append(entry)

    return {"count": len(results), "devices": results}


async def _cmd_set_country_async(ble_address: str, country: str) -> dict:
    from bleak import BleakClient, BleakScanner

    dev = await BleakScanner.find_device_by_address(ble_address, timeout=6.0)
    if not dev:
        raise RuntimeError(f"BLE device {ble_address} not found within scan timeout.")

    country_bytes = country.strip().upper().encode("ascii")
    if len(country_bytes) != 2:
        raise ValueError("--country must be a 2-letter ISO-3166 code such as 'GB' or 'US'.")

    states_observed = []
    async with BleakClient(dev, timeout=10.0) as client:
        prev_cc = (await client.read_gatt_char(CHAR_COUNTRY_CODE)).decode("ascii", errors="replace")
        await client.write_gatt_char(CHAR_COUNTRY_CODE, country_bytes, response=True)
        new_cc = (await client.read_gatt_char(CHAR_COUNTRY_CODE)).decode("ascii", errors="replace")
        for _ in range(5):
            await asyncio.sleep(2.0)
            try:
                st = await client.read_gatt_char(CHAR_SETUP_STATE)
                if st:
                    code = st[0]
                    states_observed.append({"code": code, "name": SETUP_STATE_NAMES.get(code, f"unknown_{code}")})
                    if code in (60, 64, 70):
                        break
            except Exception:
                # BLE GATT often drops right as the speaker finishes joining Wi-Fi
                states_observed.append({"code": -1, "name": "ble_closed_joining_wifi"})
                break

    return {
        "ble_address": ble_address,
        "previous_country": prev_cc,
        "new_country": new_cc,
        "states_observed": states_observed,
    }


def cmd_auth_init(output_file: str) -> None:
    from glocaltokens.client import GLocalAuthenticationTokens

    limiter = CrossProcessRateLimiter(1.0)
    print("1. Open https://accounts.google.com/EmbeddedSetup in an Incognito browser window and sign in.")
    print("2. Press F12 -> Application -> Cookies -> https://accounts.google.com -> copy 'oauth_token' (starts with oauth2_4/...).")
    oauth_tok = getpass.getpass("Paste oauth_token (typing hidden): ").strip()
    if not oauth_tok:
        print("Error: Empty oauth_token.", file=sys.stderr)
        sys.exit(1)

    limiter.wait()
    client = GLocalAuthenticationTokens(oauth_token=oauth_tok)
    master = client.get_master_token()
    android_id = client.get_android_id()
    if not master:
        print("Error: Failed to exchange oauth_token for GOOGLE_MASTER_TOKEN.", file=sys.stderr)
        sys.exit(1)

    env_path = pathlib.Path.home() / ".env"
    existing_lines = []
    if env_path.exists():
        existing_lines = [
            ln for ln in env_path.read_text(encoding="utf-8").splitlines()
            if not ln.startswith("GOOGLE_MASTER_TOKEN=") and not ln.startswith("GOOGLE_ANDROID_ID=")
        ]
    existing_lines.append(f"GOOGLE_MASTER_TOKEN={master}")
    if android_id:
        existing_lines.append(f"GOOGLE_ANDROID_ID={android_id}")
    env_path.write_text("\n".join(existing_lines) + "\n", encoding="utf-8")

    limiter.wait()
    raw = client.get_google_devices_json(disable_discovery=True)
    devs = json.loads(raw) if isinstance(raw, str) else raw
    summary = {
        "env_file": str(env_path),
        "saved_variable": "GOOGLE_MASTER_TOKEN",
        "device_count": len(devs),
        "device_names": [d.get("device_name") for d in devs],
    }
    write_output(summary, output_file)


def _read_env_var_raw(name: str) -> str:
    """Reads a variable from ~/.env without truncating on '#' or interpolating '$'."""
    env_path = pathlib.Path.home() / ".env"
    if env_path.exists():
        for ln in env_path.read_text(encoding="utf-8").splitlines():
            if ln.startswith(f"{name}="):
                val = ln.split("=", 1)[1].strip()
                if len(val) >= 2 and val[0] == val[-1] and val[0] in ("'", '"'):
                    val = val[1:-1]
                return val
    return os.environ.get(name, "").strip()


def cmd_homegraph_tokens(limit: int, want_hash: str | None, token_out: str | None, output_file: str) -> None:
    from glocaltokens.client import GLocalAuthenticationTokens

    master = _read_env_var_raw("GOOGLE_MASTER_TOKEN")
    android_id = _read_env_var_raw("GOOGLE_ANDROID_ID") or None
    if not master:
        print(
            "Error: GOOGLE_MASTER_TOKEN not found in ~/.env. Follow the credentials skill or run 'auth-init'.",
            file=sys.stderr,
        )
        sys.exit(1)

    limiter = CrossProcessRateLimiter(1.0)
    limiter.wait()
    try:
        client = GLocalAuthenticationTokens(master_token=master, android_id=android_id)
        raw = client.get_google_devices_json(disable_discovery=True)
    except Exception as exc:
        raise RuntimeError(
            f"Google HomeGraph authentication failed ({exc}). Re-run 'auth-init' to refresh GOOGLE_MASTER_TOKEN and GOOGLE_ANDROID_ID in ~/.env."
        ) from exc
    devs = json.loads(raw) if isinstance(raw, str) else raw

    matched_device = None
    sanitized_devices = []
    for d in devs[:limit]:
        name = d.get("device_name")
        hw = d.get("hardware")
        tok = d.get("local_auth_token") or ""
        tok_hash = (
            base64.b64encode(hashlib.sha256(tok.encode("utf-8")).digest()).decode("ascii")
            if tok
            else None
        )
        is_match = bool(want_hash and tok_hash == want_hash)
        item = {
            "device_name": name,
            "hardware": hw,
            "local_authorization_token_hash": tok_hash,
            "matched_want_hash": is_match,
        }
        sanitized_devices.append(item)
        if is_match:
            matched_device = item
            if token_out and tok:
                tok_path = pathlib.Path(token_out)
                tok_path.parent.mkdir(parents=True, exist_ok=True)
                tok_path.write_text(tok, encoding="utf-8")

    # Also extract speaker group names from raw HomeGraph without exposing tokens
    limiter.wait()
    hg_str = str(client.get_homegraph())
    speaker_groups = sorted(set(re.findall(r'group_name:\s*"([^"]+)"', hg_str)))

    result = {
        "total_returned": len(sanitized_devices),
        "want_hash": want_hash,
        "hash_matched": bool(matched_device),
        "matched_device": matched_device,
        "token_written_to": token_out if (matched_device and token_out) else None,
        "orphaned_hint": (
            "Hash not found in HomeGraph: if this speaker has wpa_configured=true, it was likely removed from the Google Home app while offline and requires a 15s hardware factory reset."
            if (want_hash and not matched_device)
            else None
        ),
        "speaker_groups_in_homegraph": speaker_groups,
        "devices": sanitized_devices,
    }
    write_output(result, output_file)


def cmd_verify(ip_addr: str, output_file: str) -> None:
    client = CastLocalAPIClient(ip_addr, port=8443)
    info = client.request_json(
        "/setup/eureka_info",
        params={"params": "version,name,setup,wifi,net,multizone,device_info", "options": "detail"},
    )
    setup_state = info.get("setup", {}).get("setup_state")
    wifi = info.get("wifi", {})
    groups = info.get("multizone", {}).get("groups", [])
    result = {
        "ip_address": ip_addr,
        "name": info.get("name"),
        "model_name": info.get("device_info", {}).get("model_name"),
        "mac_address": info.get("device_info", {}).get("mac_address") or info.get("mac_address"),
        "ssdp_udn": info.get("device_info", {}).get("ssdp_udn"),
        "ssid": wifi.get("ssid"),
        "bssid": wifi.get("bssid"),
        "signal_level_dbm": wifi.get("signal_level"),
        "wpa_configured": wifi.get("wpa_configured"),
        "wpa_state": wifi.get("wpa_state"),
        "wifi_connected": wifi.get("wpa_state") == 10,
        "setup_state": setup_state,
        "setup_state_name": SETUP_STATE_NAMES.get(setup_state, f"unknown_{setup_state}"),
        "google_home_linked": setup_state == 60,
        "speaker_groups": [{"name": g.get("name"), "uuid": g.get("uuid")} for g in groups],
    }
    write_output(result, output_file)


def main() -> None:
    parser = argparse.ArgumentParser(description="Google Cast BLE + Local Setup Wi-Fi CLI")
    sub = parser.add_subparsers(dest="command", required=True)

    p_scan = sub.add_parser("scan", help="Scan nearby Cast BLE setup beacons and extract RSA-2048 public keys")
    p_scan.add_argument("--timeout", type=float, required=True, help="BLE scan duration in seconds (e.g. 6)")
    p_scan.add_argument("--limit", type=int, required=True, help="Maximum number of Cast devices to return")
    p_scan.add_argument("--name-filter", help="Optional case-insensitive device name substring filter")
    p_scan.add_argument("--pubkey-dir", help="Optional directory to write extracted pubkey_<BSSID>.txt files")
    p_scan.add_argument("--output", required=True, help="Output JSON file path")

    p_auth = sub.add_parser("auth-init", help="Interactive hidden prompt to exchange oauth_token -> ~/.env GOOGLE_MASTER_TOKEN")
    p_auth.add_argument("--output", required=True, help="Output JSON summary file path")

    p_hg = sub.add_parser("homegraph-tokens", help="Check HomeGraph local_authorization_token_hash matches via ~/.env GOOGLE_MASTER_TOKEN")
    p_hg.add_argument("--limit", type=int, required=True, help="Maximum number of HomeGraph devices to inspect")
    p_hg.add_argument("--want-hash", help="Optional Base64 SHA-256 local_authorization_token_hash from eureka_info")
    p_hg.add_argument("--token-out", help="Optional file path to save the matched cast-local-authorization-token")
    p_hg.add_argument("--output", required=True, help="Output JSON file path")

    p_cc = sub.add_parser("set-country", help="Write 2-letter ISO country code to BLE GATT 0128fe40 (unlocks 5 GHz on WW units)")
    p_cc.add_argument("--ble-address", required=True, help="BLE MAC address from 'scan'")
    p_cc.add_argument("--country", required=True, help="2-letter country code (e.g. GB)")
    p_cc.add_argument("--output", required=True, help="Output JSON file path")

    p_ver = sub.add_parser("verify", help="Verify a provisioned Cast device on the LAN via :8443/setup/eureka_info")
    p_ver.add_argument("--ip", required=True, dest="ip_addr", help="Device LAN IPv4 address")
    p_ver.add_argument("--output", required=True, help="Output JSON file path")

    args = parser.parse_args()
    try:
        if args.command == "scan":
            data = asyncio.run(_cmd_scan_async(args.timeout, args.limit, args.name_filter, args.pubkey_dir))
            write_output(data, args.output)
        elif args.command == "auth-init":
            cmd_auth_init(args.output)
        elif args.command == "homegraph-tokens":
            cmd_homegraph_tokens(args.limit, args.want_hash, args.token_out, args.output)
        elif args.command == "set-country":
            data = asyncio.run(_cmd_set_country_async(args.ble_address, args.country))
            write_output(data, args.output)
        elif args.command == "verify":
            cmd_verify(args.ip_addr, args.output)
        else:
            print(f"Unknown command: {args.command}", file=sys.stderr)
            sys.exit(1)
    except Exception as exc:
        print(f"Error ({args.command}): {exc}", file=sys.stderr)
        sys.exit(1)


if __name__ == "__main__":
    main()
