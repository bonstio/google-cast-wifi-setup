# Google Cast Wi-Fi Setup (`google-cast-wifi-setup`)

Provision, migrate, and verify Wi-Fi credentials on **Google Home**, **Google Nest**, and **Chromecast** devices directly from a Windows machine using Bluetooth Low Energy (`0xFEA0`) and the local Cast setup hotspot API (`:8443/setup/`) — without needing a phone or losing host Ethernet connectivity.

Also packaged as an [Antigravity Skill](./SKILL.md).

---

## Key Capabilities

- **Cast Firmware `1.68+` (`v10`) Support:** Extracts the device's per-boot RSA-2048 `public_key` from its gzip-compressed BLE GATT characteristic (`1a6c6160` / `1a7c6160` under service `0xFEA0`), which modern Cast firmware omits from unauthenticated `/setup/eureka_info`.
- **Zero-Reset Wi-Fi Migration for Linked Speakers:** Uses `glocaltokens` (`GOOGLE_MASTER_TOKEN` in `~/.env`) to match a linked device's `local_authorization_token_hash` (`SHA-256`) and pass `cast-local-authorization-token` to `/setup/connect_wifi`, preserving Google Home rooms, names, and speaker groups.
- **Orphaned Device Detection:** Detects when an offline speaker was removed from the Google Home app (leaving it locked to a deleted HomeGraph token) and surfaces model-specific hardware reset instructions.
- **5 GHz Regulatory Domain Unlock (`WW` → `GB`/ISO2):** Unlocks 5 GHz UNII-1 indoor channels (`36–48`) on Worldwide (`WW`) Nest/Home units via both BLE GATT (`0128fe40`) and `/setup/set_eureka_info`.
- **Safe Windows `wlanapi` Hotspot Switching:** Temporarily sets existing `Connect automatically` Wi-Fi profiles to `manual` inside a `try / finally` block, associates via a `<nonBroadcast>true</nonBroadcast>` hidden-probe profile + explicit BSSID, binds `curl.exe --interface <hotspot_ip>` so wired Ethernet stays online, and unconditionally restores all profiles afterward.

---

## Prerequisites

- **Windows 10/11** with Bluetooth LE and a Wi-Fi adapter (plus Ethernet recommended if running remotely)
- **[`uv`](https://docs.astral.sh/uv/)** Python package runner (dependencies are declared inline via PEP 723 metadata and resolved automatically on `uv run`)
- **PowerShell 7 (`pwsh`)**

---

## Quick Start

### 1. Scan Nearby Cast Devices in Setup Mode (BLE `0xFEA0`)

```powershell
uv run scripts/cast_wifi_cli.py scan --timeout 6 --limit 10 --pubkey-dir "$env:TEMP\cast_keys" --output "$env:TEMP\cast_scan.json"
```

### 2. *(Optional)* Match `cast-local-authorization-token` for Already-Linked Speakers

First save a reusable `GOOGLE_MASTER_TOKEN` in `~/.env` (hidden terminal prompt):

```powershell
uv run scripts/cast_wifi_cli.py auth-init --output "$env:TEMP\auth_init.json"
```

Then check whether a speaker's `local_authorization_token_hash` is active in your HomeGraph:

```powershell
uv run scripts/cast_wifi_cli.py homegraph-tokens --limit 50 --want-hash "<B64_SHA256_FROM_EUREKA_INFO>" --token-out "$env:TEMP\cast_local.tok" --output "$env:TEMP\homegraph.json"
```

### 3. Join Setup Hotspot & Provision Target Wi-Fi

```powershell
pwsh -NoProfile -ExecutionPolicy Bypass -File scripts/provision_cast_hotspot.ps1 `
  -HotspotBssid "FA-8F-CA-XX-XX-XX" `
  -PubKeyFile "$env:TEMP\cast_keys\pubkey_FA-8F-CA-XX-XX-XX.txt" `
  -TargetSsid "MyNetwork-5G" `
  -TargetPassword "MyWifiPassword" `
  -CountryCode "GB" `
  -Output "$env:TEMP\provision_result.json"
```

*(Pass `-LocalAuthTokenFile "$env:TEMP\cast_local.tok"` when migrating a linked speaker without factory reset.)*

### 4. Verify Speaker on LAN

```powershell
uv run scripts/cast_wifi_cli.py verify --ip "192.168.2.86" --output "$env:TEMP\verify.json"
```

---

## License

MIT
