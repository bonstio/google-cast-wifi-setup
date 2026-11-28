---
name: google-cast-wifi-setup
description: >-
  Provision, migrate, or troubleshoot Wi-Fi credentials on Google Home, Google
  Nest, and Chromecast devices directly from a Windows machine using Bluetooth
  Low Energy (0xFEA0) and the local Cast setup hotspot API (:8443/setup/).
  Supports both factory-reset devices and HomeGraph-linked devices (preserving
  rooms and speaker groups via GOOGLE_MASTER_TOKEN), unlocks 5 GHz regulatory
  channels (WW to GB) over BLE, manages Windows wlanapi profiles safely without
  dropping Ethernet, and verifies post-setup LAN and HomeGraph status.
---

# Google Cast Wi-Fi Setup

## Overview

Provisions or migrates Wi-Fi credentials on **Google Home Mini**, **Google Nest Mini**, **Google Home**, **Nest Hub**, and **Chromecast** devices directly from a Windows PC — without requiring a mobile phone.

Modern Google Cast firmware (`1.68+` / `eureka_info` v10) introduced three changes that break legacy Chromecast setup scripts (`castanet`, etc.):
1. **Ephemeral RSA-2048 `public_key` moved to BLE GATT:** Unauthenticated HTTPS `/setup/eureka_info` no longer includes `public_key`; it must be read from gzip-compressed BLE GATT characteristic `1a7c6160-fab2-11e4-9fbb-0002a5d5c51b` (paged via `1a6c6160`) under service `0xFEA0`.
2. **`cast-local-authorization-token` enforcement on linked devices:** Speakers with `"wpa_configured": true` reject `/setup/connect_wifi` with `401 Unauthorized` unless passed a valid `cast-local-authorization-token` matching their `local_authorization_token_hash` from Google HomeGraph (`glocaltokens`).
3. **Worldwide (`WW`) 5 GHz regulatory lock:** Factory-reset `WW`-SKU Nest/Home speakers disable 5 GHz indoor channels (`36–48`, `5180–5240 MHz`) until `country_code` (e.g., `GB`) is written via `/setup/set_eureka_info` or BLE GATT `0128fe40-002f-11e5-87d0-0002a5d5c51b`.

## Dependencies

- **`uv`**: Required to run `scripts/cast_wifi_cli.py` reproducibly via `uv run` (dependencies `bleak`, `cryptography`, `glocaltokens`, and `python-dotenv` are declared in PEP 723 script metadata).
- **`credentials`**: Required before running `homegraph-tokens` to safely check whether `GOOGLE_MASTER_TOKEN` is present in `~/.env` without printing secret values to stdout or chat history.

## Quick Start

```powershell
# 1. Scan nearby Cast setup BLE beacons (0xFEA0) and extract per-boot RSA-2048 public keys
uv run "C:\Users\bonst\.gemini\config\skills\google-cast-wifi-setup\scripts\cast_wifi_cli.py" scan `
  --timeout 6 --limit 10 `
  --pubkey-dir "$env:TEMP\cast_keys" `
  --output "$env:TEMP\cast_scan.json"

# 2. Join the speaker's setup hotspot and provision target Wi-Fi
pwsh -NoProfile -ExecutionPolicy Bypass -File "C:\Users\bonst\.gemini\config\skills\google-cast-wifi-setup\scripts\provision_cast_hotspot.ps1" `
  -HotspotBssid "FA-8F-CA-XX-XX-XX" `
  -PubKeyFile "$env:TEMP\cast_keys\pubkey_FA-8F-CA-XX-XX-XX.txt" `
  -TargetSsid "<TARGET_SSID>" `
  -TargetPassword "<TARGET_PASSWORD>" `
  -CountryCode "GB" `
  -Output "$env:TEMP\provision_result.json"

# 3. Verify speaker is online on LAN
uv run "C:\Users\bonst\.gemini\config\skills\google-cast-wifi-setup\scripts\cast_wifi_cli.py" verify `
  --ip "<NEW_LAN_IP>" `
  --output "$env:TEMP\verify.json"
```

## Utility Scripts

All commands write structured JSON (`indent=2`) to `--output` / `-Output` and print only short status summaries to stdout.

### 1. `scripts/cast_wifi_cli.py` (always run via `uv run`)

- **`scan`**: Scans BLE (`0xFEA0` / `0xFE9F`), checks signal strength (`rssi > -80 dBm` required for reliable GATT + Wi-Fi association), decodes the 6-byte hotspot BSSID and `wpa_configured` flag from `0xFEA0` service data, reads the gzip-compressed `1a7c6160` payload, and saves each speaker's RSA-2048 `public_key` to `--pubkey-dir`.
  ```powershell
  uv run "...\scripts\cast_wifi_cli.py" scan --timeout 6 --limit 10 --pubkey-dir "$env:TEMP\cast_keys" --output "$env:TEMP\scan.json"
  ```
- **`auth-init`**: Interactive terminal helper (run by the user in their own terminal; input hidden via `getpass`) that exchanges a one-time `https://accounts.google.com/EmbeddedSetup` `oauth_token` cookie for a long-lived `GOOGLE_MASTER_TOKEN` in `~/.env`.
  ```powershell
  uv run "...\scripts\cast_wifi_cli.py" auth-init --output "$env:TEMP\auth_init.json"
  ```
- **`homegraph-tokens`**: Loads `GOOGLE_MASTER_TOKEN` from `~/.env` via `dotenv`, queries Google HomeGraph (`disable_discovery=True`) plus raw HomeGraph speaker-group references, and matches `--want-hash` (`local_authorization_token_hash` from `eureka_info`). Never writes raw tokens to `--output`; writes a matched token exclusively to `--token-out`.
  ```powershell
  uv run "...\scripts\cast_wifi_cli.py" homegraph-tokens --limit 50 --want-hash "<B64_SHA256>" --token-out "$env:TEMP\local_auth.tok" --output "$env:TEMP\hg.json"
  ```
- **`set-country`**: Reads/writes ISO-3166 country code (e.g. `GB`) to BLE GATT characteristic `0128fe40-002f-11e5-87d0-0002a5d5c51b` to unlock 5 GHz channels and polls `0c7c6160` (`setup_state`).
  ```powershell
  uv run "...\scripts\cast_wifi_cli.py" set-country --ble-address "AA:BB:CC:DD:EE:FF" --country "GB" --output "$env:TEMP\country.json"
  ```
- **`verify`**: Queries `https://<ip>:8443/setup/eureka_info?params=name,setup,wifi,multizone&options=detail` on the LAN to confirm `wpa_state == 10`, `setup_state` (`60` linked vs `64` unlinked under "Local devices"), and active `multizone.groups`.
  ```powershell
  uv run "...\scripts\cast_wifi_cli.py" verify --ip "192.168.2.86" --output "$env:TEMP\verify.json"
  ```

### 2. `scripts/provision_cast_hotspot.ps1`

Automates Windows Native Wi-Fi (`wlanapi.dll`) hotspot association and `:8443/setup/` Wi-Fi provisioning:
- Records all `Connect automatically` profiles on `-InterfaceName` (auto-detected if omitted) and sets them to `manual` inside a `try / finally` block so Windows AutoConfig cannot yank the adapter back to home Wi-Fi mid-setup.
- Connects using a `<nonBroadcast>true</nonBroadcast>` hidden-probe profile (`GHSetupTemp`) + explicit BSSID (resolves Broadcom/Windows `ReasonCode 163851` join timeouts on open Cast SoftAPs).
- Binds `curl.exe --interface <hotspot_client_ip>` to `192.168.255.x` so wired Ethernet stays online throughout setup.
- Sets `country_code` via `/setup/set_eureka_info` **before** `/setup/scan_wifi`, encrypts `-TargetPassword` with RSA-2048 PKCS#1 v1.5 (`enc_passwd`), attaches `cast-local-authorization-token` when `-LocalAuthTokenFile` is provided, posts `/setup/connect_wifi` + `/setup/save_wifi`, and restores host Wi-Fi in `finally`.

## Workflow

1. **Range & Discovery Check (`scan`):** Run `cast_wifi_cli.py scan`. If a speaker appears only on `0xFE9F` at `<= -85 dBm` (or Wi-Fi `<= -72 dBm` failing with `Event 8002 / RSSI: 255`), ask the user to temporarily plug the speaker in near the PC — external PC antennas hear 1 Mbps beacons much farther than the speaker's internal antenna hears Probe/Auth frames.
2. **Linked vs. Factory-Reset Branch:**
   - Look at `ble_wpa_configured_flag` from `scan` (or `wifi.wpa_configured` from `eureka_info`):
   - **If `false` (factory-reset):** Proceed directly to `provision_cast_hotspot.ps1` without `-LocalAuthTokenFile`. After provisioning, tell the user the speaker will appear at the bottom of **Google Home → Devices → Local devices** (`setup_state: 64`) ready to add to a room and speaker groups.
   - **If `true` (linked to Google Home):** Follow the `credentials` skill to verify `GOOGLE_MASTER_TOKEN` exists in `~/.env` (`Select-String -Path "$HOME\.env" -Pattern "^GOOGLE_MASTER_TOKEN=" -Quiet`). Run `homegraph-tokens --want-hash <hash> --token-out <tok_file>` and pass `-LocalAuthTokenFile <tok_file>` to `provision_cast_hotspot.ps1` (preserves room & speaker groups!).
   - **If `true` AND absent from HomeGraph (Orphaned):** Happens when the user tapped **Remove device** in the Google Home app while the speaker was offline (cloud token deleted, speaker never got reset push). Tell the user a 15-second hardware reset is required:
     - *Google Home Mini (1st gen):* Press and hold the small circular factory-reset button on the bottom underside below the power cord for ~15s.
     - *Google Nest Mini (2nd gen):* Slide the back mic switch to **orange (off)**, then press and hold the **center top fabric** over the 4 LEDs for ~15s until the second confirmation tone.
3. **5 GHz Stuck-Scan Fallback (`set-country`):** If `provision_cast_hotspot.ps1` reports `setup_state: 20` or `21` (`scanningWrongSsid`) on a 5 GHz target network, run `cast_wifi_cli.py set-country --ble-address <addr> --country GB` — Worldwide (`WW`) units join immediately once `0128fe40` is set to `GB`.
4. **LAN & Home Assistant Verification (`verify`):** Confirm the new IP via Home Assistant / UniFi `device_tracker` (if available) and run `cast_wifi_cli.py verify --ip <ip>`. Clean up any temporary token files in `$env:TEMP`.

## Rate Limiting

`scripts/cast_wifi_cli.py` enforces a cross-process **1 request/second** rate limit using `time.monotonic()` and a lock/timestamp file (`$TEMP/google_cast_wifi_setup_ratelimit.lock`), with exponential backoff (`1s, 2s, 4s`) on transient `5xx` errors and `RateLimitError` on HTTP `429`.

## Common Mistakes

1. **Renaming the speaker mid-hotspot right before `/setup/connect_wifi`:** Calling `/setup/set_eureka_info` with `{"name": "..."}` while connected to `<OldName>.<suffix>,` immediately restarts `hostapd` with `<NewName>.<suffix>,`, dropping the Wi-Fi connection before `connect_wifi` executes. Rename **after** the speaker joins the LAN (or reconnect to the new hotspot SSID after renaming).
2. **Scanning 2.4 GHz setup hotspots while associated on 5 GHz:** Broadcom/Windows Wi-Fi drivers often miss open 2.4 GHz Cast SoftAPs during background scans while associated on 5 GHz, and Windows AutoConfig immediately yanks manual connections back to saved `Connect automatically` networks unless they are temporarily set to `manual` inside a `try / finally` block.
3. **PowerShell `curl.exe -i` array matching:** Capturing `curl.exe -i` output in PowerShell produces a `string[]` of lines; always join with `-join "`n"` before testing `-notmatch "HTTP/\d\.\d 200"`, otherwise non-status header lines evaluate truthy and abort before `/setup/save_wifi`.
