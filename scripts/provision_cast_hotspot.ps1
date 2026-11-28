<#
.SYNOPSIS
    Safely switches a Windows Wi-Fi interface to a Google Cast setup hotspot, provisions
    target Wi-Fi credentials over HTTPS :8443, and restores host Wi-Fi profiles.
#>
param(
    [Parameter(Mandatory = $false)]
    [string]$HotspotBssid = "",

    [Parameter(Mandatory = $false)]
    [string]$SsidKeyword = "",

    [Parameter(Mandatory = $true)]
    [string]$PubKeyFile,

    [Parameter(Mandatory = $true)]
    [string]$TargetSsid,

    [Parameter(Mandatory = $true)]
    [string]$TargetPassword,

    [Parameter(Mandatory = $false)]
    [string]$LocalAuthTokenFile = "",

    [Parameter(Mandatory = $false)]
    [string]$CountryCode = "GB",

    [Parameter(Mandatory = $false)]
    [string]$Locale = "en-GB",

    [Parameter(Mandatory = $false)]
    [string]$InterfaceName = "",

    [Parameter(Mandatory = $false)]
    [string]$FallbackProfile = "",

    [Parameter(Mandatory = $true)]
    [string]$Output
)

$ErrorActionPreference = "Stop"

# Auto-detect active Wi-Fi interface & current profile when not explicitly passed
$ifaceRaw = (netsh wlan show interfaces) -join "`n"
if (-not $InterfaceName) {
    if ($ifaceRaw -match "Name\s*:\s*(.+)") {
        $InterfaceName = $Matches[1].Trim()
    } else {
        throw "Could not auto-detect a wireless interface via 'netsh wlan show interfaces'."
    }
}
if ($ifaceRaw -match "GUID\s*:\s*([0-9a-fA-F-]{36})") {
    $ifaceGuid = [Guid]$Matches[1].Trim()
} else {
    throw "Could not parse interface GUID for '$InterfaceName'."
}
if (-not $FallbackProfile -and ($ifaceRaw -match "Profile\s*:\s*(.+)")) {
    $FallbackProfile = $Matches[1].Trim()
}

$pubKeyB64 = (Get-Content -Path $PubKeyFile -Raw).Trim()
if (-not $pubKeyB64) {
    throw "Empty RSA public key in $PubKeyFile"
}

$localAuthToken = ""
if ($LocalAuthTokenFile -and (Test-Path $LocalAuthTokenFile)) {
    $localAuthToken = (Get-Content -Path $LocalAuthTokenFile -Raw).Trim()
}

Add-Type -IgnoreWarnings -TypeDefinition @"
using System;
using System.Runtime.InteropServices;

public class CastHotspotWlan {
    [DllImport("wlanapi.dll")]
    public static extern uint WlanOpenHandle(uint dwClientVersion, IntPtr pReserved, out uint pdwNegotiatedVersion, out IntPtr phClientHandle);
    [DllImport("wlanapi.dll")]
    public static extern uint WlanCloseHandle(IntPtr hClientHandle, IntPtr pReserved);
    [DllImport("wlanapi.dll")]
    public static extern uint WlanScan(IntPtr hClientHandle, ref Guid pInterfaceGuid, IntPtr pDot11Ssid, IntPtr pIeData, IntPtr pReserved);
    [DllImport("wlanapi.dll")]
    public static extern uint WlanGetNetworkBssList(IntPtr hClientHandle, ref Guid pInterfaceGuid, IntPtr pDot11Ssid, int dot11BssType, bool bSecurityEnabled, IntPtr pReserved, out IntPtr ppWlanBssList);
    [DllImport("wlanapi.dll")]
    public static extern uint WlanConnect(IntPtr hClientHandle, ref Guid pInterfaceGuid, ref WLAN_CONNECTION_PARAMETERS pConnectionParameters, IntPtr pReserved);
    [DllImport("wlanapi.dll")]
    public static extern void WlanFreeMemory(IntPtr pMemory);

    [StructLayout(LayoutKind.Sequential)]
    public struct DOT11_SSID {
        public uint uSSIDLength;
        [MarshalAs(UnmanagedType.ByValArray, SizeConst = 32)]
        public byte[] ucSSID;
    }

    [StructLayout(LayoutKind.Sequential)]
    public struct DOT11_BSSID_LIST {
        public uint HeaderTypeAndRevAndSize;
        public uint uNumOfEntries;
        public uint uTotalNumOfEntries;
        [MarshalAs(UnmanagedType.ByValArray, SizeConst = 6)]
        public byte[] Bssid;
    }

    [StructLayout(LayoutKind.Sequential)]
    public struct WLAN_RATE_SET {
        public uint uRateSetLength;
        [MarshalAs(UnmanagedType.ByValArray, SizeConst = 126)]
        public ushort[] usRateSet;
    }

    [StructLayout(LayoutKind.Sequential)]
    public struct WLAN_BSS_ENTRY {
        public uint uSSIDLength;
        [MarshalAs(UnmanagedType.ByValArray, SizeConst = 32)]
        public byte[] ucSSID;
        public uint uPhyId;
        [MarshalAs(UnmanagedType.ByValArray, SizeConst = 6)]
        public byte[] dot11Bssid;
        public int dot11BssType;
        public int dot11BssPhyType;
        public int lRssi;
        public uint uLinkQuality;
        public byte bInRegDomain;
        public ushort usBeaconPeriod;
        public ulong ullTimestamp;
        public ulong ullHostTimestamp;
        public ushort usCapabilityInformation;
        public uint ulChCenterFrequency;
        public WLAN_RATE_SET wlanRateSet;
        public uint ulIeOffset;
        public uint ulIeSize;
    }

    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    public struct WLAN_CONNECTION_PARAMETERS {
        public int wlanConnectionMode;
        public string strProfile;
        public IntPtr pDot11Ssid;
        public IntPtr pDesiredBssidList;
        public int dot11BssType;
        public uint dwFlags;
    }

    public static string[] ScanForCastHotspot(Guid guid, string wantBssid, string keyword) {
        uint ver; IntPtr h;
        WlanOpenHandle(2, IntPtr.Zero, out ver, out h);
        WlanScan(h, ref guid, IntPtr.Zero, IntPtr.Zero, IntPtr.Zero);
        System.Threading.Thread.Sleep(4000);

        IntPtr pBssList;
        string foundSsid = null;
        string foundHex = null;
        string foundBssid = null;
        int foundRssi = -127;
        uint res = WlanGetNetworkBssList(h, ref guid, IntPtr.Zero, 1, false, IntPtr.Zero, out pBssList);
        if (res == 0) {
            uint count = (uint)Marshal.ReadInt32(pBssList, 4);
            int entrySize = Marshal.SizeOf(typeof(WLAN_BSS_ENTRY));
            for (int i = 0; i < count; i++) {
                IntPtr pEntry = new IntPtr(pBssList.ToInt64() + 8 + i * entrySize);
                WLAN_BSS_ENTRY e = Marshal.PtrToStructure<WLAN_BSS_ENTRY>(pEntry);
                bool privacy = (e.usCapabilityInformation & 0x0010) != 0;
                string bssidStr = BitConverter.ToString(e.dot11Bssid);
                string ssid = System.Text.Encoding.UTF8.GetString(e.ucSSID, 0, (int)e.uSSIDLength);
                string hex = BitConverter.ToString(e.ucSSID, 0, (int)e.uSSIDLength).Replace("-", "");

                bool bssidMatch = !string.IsNullOrEmpty(wantBssid) && bssidStr.Equals(wantBssid, StringComparison.OrdinalIgnoreCase);
                bool kwMatch = !privacy && !string.IsNullOrEmpty(keyword) && ssid.IndexOf(keyword, StringComparison.OrdinalIgnoreCase) >= 0;
                bool defaultCastMatch = string.IsNullOrEmpty(wantBssid) && string.IsNullOrEmpty(keyword) && !privacy &&
                    (ssid.StartsWith("GoogleHome") || ssid.StartsWith("NestMini") || ssid.StartsWith("Chromecast"));

                if (bssidMatch || kwMatch || defaultCastMatch) {
                    foundSsid = ssid;
                    foundHex = hex;
                    foundBssid = bssidStr;
                    foundRssi = e.lRssi;
                }
            }
            WlanFreeMemory(pBssList);
        }
        WlanCloseHandle(h, IntPtr.Zero);
        if (foundHex == null) return null;
        return new string[] { foundSsid, foundHex, foundBssid, foundRssi.ToString() };
    }

    public static uint ConnectWithHex(Guid guid, string profileName, string ssidHex, string bssidHex, uint flags) {
        uint ver; IntPtr h;
        WlanOpenHandle(2, IntPtr.Zero, out ver, out h);

        int len = ssidHex.Length / 2;
        byte[] sb = new byte[len];
        for (int i = 0; i < len; i++) sb[i] = Convert.ToByte(ssidHex.Substring(i * 2, 2), 16);
        DOT11_SSID ds = new DOT11_SSID { uSSIDLength = (uint)len, ucSSID = new byte[32] };
        Array.Copy(sb, ds.ucSSID, len);
        IntPtr pSsid = Marshal.AllocHGlobal(Marshal.SizeOf(ds));
        Marshal.StructureToPtr(ds, pSsid, false);

        IntPtr pBssid = IntPtr.Zero;
        if (!string.IsNullOrEmpty(bssidHex)) {
            string[] parts = bssidHex.Split('-');
            byte[] bb = new byte[6];
            for (int i = 0; i < 6; i++) bb[i] = Convert.ToByte(parts[i], 16);
            DOT11_BSSID_LIST bl = new DOT11_BSSID_LIST {
                HeaderTypeAndRevAndSize = 0x00140180,
                uNumOfEntries = 1,
                uTotalNumOfEntries = 1,
                Bssid = bb
            };
            pBssid = Marshal.AllocHGlobal(Marshal.SizeOf(bl));
            Marshal.StructureToPtr(bl, pBssid, false);
        }

        WLAN_CONNECTION_PARAMETERS cp = new WLAN_CONNECTION_PARAMETERS {
            wlanConnectionMode = 0,
            strProfile = profileName,
            pDot11Ssid = pSsid,
            pDesiredBssidList = pBssid,
            dot11BssType = 1,
            dwFlags = flags
        };

        uint res = WlanConnect(h, ref guid, ref cp, IntPtr.Zero);
        Marshal.FreeHGlobal(pSsid);
        if (pBssid != IntPtr.Zero) Marshal.FreeHGlobal(pBssid);
        WlanCloseHandle(h, IntPtr.Zero);
        return res;
    }
}
"@

$autoProfiles = @()
$profLines = netsh wlan show profiles interface="$InterfaceName" | Select-String "All User Profile\s*:\s*(.+)$"
foreach ($m in $profLines) {
    $pName = $m.Matches[0].Groups[1].Value.Trim()
    if ($pName -eq "GHSetupTemp") { continue }
    $detail = (netsh wlan show profile name="$pName" interface="$InterfaceName") -join "`n"
    if ($detail -match "Connection mode\s*:\s*Connect automatically") {
        $autoProfiles += $pName
    }
}

$tempDir = [System.IO.Path]::GetTempPath()
$profilePath = Join-Path $tempDir "gh_setup_temp.xml"
$connectFile = Join-Path $tempDir "cast_connect_payload_$([Guid]::NewGuid().ToString('N')).json"
$ccFile = Join-Path $tempDir "cast_cc_payload.json"
$saveFile = Join-Path $tempDir "cast_save_payload.json"

$resultData = [ordered]@{
    success = $false
    hotspot_ssid = $null
    hotspot_bssid = $null
    hotspot_rssi_dbm = $null
    device_name = $null
    device_mac = $null
    target_ssid = $TargetSsid
    connect_http_status = $null
    save_http_status = $null
    final_poll = $null
    error = $null
}

try {
    foreach ($pName in $autoProfiles) {
        netsh wlan set profileparameter name="$pName" interface="$InterfaceName" connectionmode=manual | Out-Null
    }
    netsh wlan disconnect interface="$InterfaceName" | Out-Null
    Start-Sleep -Seconds 2

    $found = $null
    for ($s = 1; $s -le 3; $s++) {
        $found = [CastHotspotWlan]::ScanForCastHotspot($ifaceGuid, $HotspotBssid, $SsidKeyword)
        if ($found) { break }
    }
    if (-not $found) {
        throw "Cast setup hotspot not found in unassociated 2.4 GHz scan (BSSID='$HotspotBssid', Keyword='$SsidKeyword')."
    }

    $ghSsid = $found[0]
    $ghHex = $found[1]
    $ghBssid = $found[2]
    $ghRssi = [int]$found[3]
    $resultData.hotspot_ssid = $ghSsid
    $resultData.hotspot_bssid = $ghBssid
    $resultData.hotspot_rssi_dbm = $ghRssi

    $escapedSsid = [System.Security.SecurityElement]::Escape($ghSsid)
    $connectedIp = $null
    $gwIp = $null

    foreach ($mode in @(2, 4, 1)) {
        $nonBcast = if ($mode -in @(2, 4)) { "true" } else { "false" }
        $xml = @"
<?xml version="1.0"?>
<WLANProfile xmlns="http://www.microsoft.com/networking/WLAN/profile/v1">
    <name>GHSetupTemp</name>
    <SSIDConfig>
        <SSID>
            <hex>$ghHex</hex>
            <name>$escapedSsid</name>
        </SSID>
        <nonBroadcast>$nonBcast</nonBroadcast>
    </SSIDConfig>
    <connectionType>ESS</connectionType>
    <connectionMode>manual</connectionMode>
    <MSM>
        <security>
            <authEncryption>
                <authentication>open</authentication>
                <encryption>none</encryption>
                <useOneX>false</useOneX>
            </authEncryption>
        </security>
    </MSM>
</WLANProfile>
"@
        Set-Content -Path $profilePath -Value $xml -Encoding UTF8
        netsh wlan add profile filename="$profilePath" interface="$InterfaceName" | Out-Null

        if ($mode -eq 2) {
            [CastHotspotWlan]::ConnectWithHex($ifaceGuid, "GHSetupTemp", $ghHex, $ghBssid, 1) | Out-Null
        } elseif ($mode -eq 4) {
            [CastHotspotWlan]::ScanForCastHotspot($ifaceGuid, $HotspotBssid, $SsidKeyword) | Out-Null
            [CastHotspotWlan]::ConnectWithHex($ifaceGuid, "GHSetupTemp", $ghHex, $null, 1) | Out-Null
        } else {
            [CastHotspotWlan]::ScanForCastHotspot($ifaceGuid, $HotspotBssid, $SsidKeyword) | Out-Null
            [CastHotspotWlan]::ConnectWithHex($ifaceGuid, "GHSetupTemp", $ghHex, $ghBssid, 0) | Out-Null
        }

        for ($w = 1; $w -le 12; $w++) {
            Start-Sleep -Seconds 1
            $wState = (netsh wlan show interfaces) -join "`n"
            if ($wState -match "State\s*:\s*connected" -and $wState -match "Profile\s*:\s*GHSetupTemp") {
                $ipObj = Get-NetIPAddress -InterfaceAlias $InterfaceName -AddressFamily IPv4 -ErrorAction SilentlyContinue |
                    Where-Object { $_.IPAddress -like "192.168.255.*" }
                if ($ipObj) {
                    $connectedIp = $ipObj[0].IPAddress
                    $cfg = Get-NetIPConfiguration -InterfaceAlias $InterfaceName
                    $gwIp = $cfg.IPv4DefaultGateway.NextHop
                    if (-not $gwIp) { $gwIp = "192.168.255.249" }
                    break
                }
            }
        }
        if ($connectedIp) { break }
    }

    if (-not $connectedIp) {
        throw "Failed to associate and get 192.168.255.x lease from '$ghSsid' (RSSI=${ghRssi}dBm). Move speaker closer to PC."
    }

    $baseUrl = "https://${gwIp}:8443/setup"
    $authArgs = @()
    if ($localAuthToken) {
        $authArgs = @("-H", "cast-local-authorization-token: $localAuthToken")
    }

    $rawInfo = (curl.exe -sk --interface $connectedIp --max-time 6 @authArgs "${baseUrl}/eureka_info?params=version,name,device_info,net,wifi,setup,settings&options=detail") -join "`n"
    if ($rawInfo) {
        $infoObj = $rawInfo | ConvertFrom-Json
        $resultData.device_name = $infoObj.name
        $resultData.device_mac = $infoObj.device_info.mac_address
    }

    if ($CountryCode) {
        $ccJson = (@{ settings = @{ country_code = $CountryCode; locale = $Locale } }) | ConvertTo-Json -Compress
        [System.IO.File]::WriteAllText($ccFile, $ccJson)
        Start-Sleep -Seconds 1
        curl.exe -sk --interface $connectedIp --max-time 6 @authArgs -X POST "${baseUrl}/set_eureka_info" -H "Content-Type: application/json" --data-binary "@$ccFile" | Out-Null
        Start-Sleep -Seconds 2
    }

    curl.exe -sk --interface $connectedIp --max-time 6 @authArgs -X POST "${baseUrl}/scan_wifi" -H "Content-Type: application/json" -d "{}" | Out-Null
    $targetNet = $null
    for ($s = 1; $s -le 4; $s++) {
        Start-Sleep -Seconds 3
        $rawScan = (curl.exe -sk --interface $connectedIp --max-time 6 @authArgs "${baseUrl}/scan_results") -join "`n"
        if ($rawScan -and $rawScan.Trim().StartsWith("[")) {
            $scanList = $rawScan | ConvertFrom-Json
            $matches = $scanList | Where-Object { $_.ssid -eq $TargetSsid } | Sort-Object signal_level -Descending
            if ($matches) {
                $targetNet = $matches | Select-Object -First 1
                break
            }
        }
    }

    $wpaAuth = if ($targetNet) { [int]$targetNet.wpa_auth } else { 7 }
    $wpaCipher = if ($targetNet) { [int]$targetNet.wpa_cipher } else { 4 }

    $rsa = [System.Security.Cryptography.RSA]::Create()
    $bytesRead = 0
    $keyBytes = [Convert]::FromBase64String($pubKeyB64)
    try {
        $rsa.ImportSubjectPublicKeyInfo($keyBytes, [ref]$bytesRead)
    } catch {
        $rsa.ImportRSAPublicKey($keyBytes, [ref]$bytesRead)
    }
    $encBytes = $rsa.Encrypt([System.Text.Encoding]::UTF8.GetBytes($TargetPassword), [System.Security.Cryptography.RSAEncryptionPadding]::Pkcs1)
    $encPasswd = [Convert]::ToBase64String($encBytes)

    $payloadObj = [ordered]@{
        ssid       = $TargetSsid
        wpa_auth   = $wpaAuth
        wpa_cipher = $wpaCipher
        enc_passwd = $encPasswd
    }
    if ($targetNet -and $targetNet.bssid) {
        $payloadObj["bssid"] = $targetNet.bssid
        $payloadObj["signal_level"] = [int]$targetNet.signal_level
    }
    [System.IO.File]::WriteAllText($connectFile, ($payloadObj | ConvertTo-Json -Compress))

    Start-Sleep -Seconds 1
    $connResp = (curl.exe -sk -i --interface $connectedIp --max-time 15 @authArgs -X POST "${baseUrl}/connect_wifi" -H "Content-Type: application/json" --data-binary "@$connectFile") -join "`n"
    Remove-Item $connectFile -Force -ErrorAction SilentlyContinue

    if ($connResp -match "(HTTP/\d\.\d \d+[^\r\n]*)") {
        $resultData.connect_http_status = $Matches[1].Trim()
    }
    if ($connResp -notmatch "HTTP/\d\.\d 200") {
        throw "POST /setup/connect_wifi failed: $($resultData.connect_http_status). (If 401 Unauthorized, device has wpa_configured=true and requires -LocalAuthTokenFile or 15s hardware reset.)"
    }

    [System.IO.File]::WriteAllText($saveFile, '{"keep_hotspot_until_connected":true}')
    Start-Sleep -Seconds 1
    $saveResp = (curl.exe -sk -i --interface $connectedIp --max-time 10 @authArgs -X POST "${baseUrl}/save_wifi" -H "Content-Type: application/json" --data-binary "@$saveFile") -join "`n"
    if ($saveResp -match "(HTTP/\d\.\d \d+[^\r\n]*)") {
        $resultData.save_http_status = $Matches[1].Trim()
    }

    for ($p = 1; $p -le 6; $p++) {
        Start-Sleep -Seconds 3
        $checkRaw = (curl.exe -sk --interface $connectedIp --max-time 4 @authArgs "${baseUrl}/eureka_info?params=net,wifi,setup&options=detail") -join "`n"
        if ($checkRaw) {
            $resultData.final_poll = ($checkRaw | ConvertFrom-Json)
        } else {
            $resultData.final_poll = "hotspot_closed_joined_target_wifi"
            break
        }
    }

    $resultData.success = $true
} catch {
    $resultData.error = $_.Exception.Message
} finally {
    Remove-Item $connectFile, $ccFile, $saveFile, $profilePath -Force -ErrorAction SilentlyContinue
    netsh wlan delete profile name="GHSetupTemp" interface="$InterfaceName" 2>$null | Out-Null
    foreach ($pName in $autoProfiles) {
        netsh wlan set profileparameter name="$pName" interface="$InterfaceName" connectionmode=auto | Out-Null
    }
    if ($FallbackProfile) {
        netsh wlan connect name="$FallbackProfile" interface="$InterfaceName" | Out-Null
        Start-Sleep -Seconds 3
    }
}

$outDir = Split-Path -Parent $Output
if ($outDir -and -not (Test-Path $outDir)) {
    New-Item -ItemType Directory -Force -Path $outDir | Out-Null
}
$resultData | ConvertTo-Json -Depth 6 | Set-Content -Path $Output -Encoding UTF8

if (-not $resultData.success) {
    [Console]::Error.WriteLine("Error: $($resultData.error)")
    exit 1
}
Write-Host "Success! Data written to: $Output"
