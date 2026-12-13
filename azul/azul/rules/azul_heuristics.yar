/*
 * AZUL starter heuristic YARA rules.
 *
 * These are intentionally conservative, behaviour-shaped rules. A match is a
 * lead for review, NOT proof of malware — several legitimate admin/installer
 * scripts share these patterns. Keep rules you trust, tune or delete the rest.
 * Put your own .yar files in ~/.azul/rules/ to extend them.
 */

rule AZUL_PowerShell_Download_Exec
{
    meta:
        description = "PowerShell download-and-execute pattern (WebClient/DownloadString + IEX)"
        confidence = 70
        severity = "medium"
    strings:
        $wc1 = "Net.WebClient" wide ascii nocase
        $wc2 = "DownloadString" wide ascii nocase
        $iex1 = "Invoke-Expression" wide ascii nocase
        $iex2 = "IEX" wide ascii
        $dl = "DownloadData" wide ascii nocase
    condition:
        ($wc1 or $wc2 or $dl) and ($iex1 or $iex2)
}

rule AZUL_Encoded_PowerShell
{
    meta:
        description = "Encoded/obfuscated PowerShell invocation (-EncodedCommand or FromBase64String)"
        confidence = 60
        severity = "low"
    strings:
        $enc1 = "-EncodedCommand" wide ascii nocase
        $enc2 = "-Encoded" wide ascii nocase
        $b64 = "FromBase64String" wide ascii nocase
    condition:
        $enc1 or ($b64 and $enc2)
}

rule AZUL_Suspicious_Script_Exec
{
    meta:
        description = "Script interpreter abuse pattern (hidden window / LOLBin download)"
        confidence = 65
        severity = "medium"
    strings:
        $hidden = "-WindowStyle Hidden" wide ascii nocase
        $bypass = "-ExecutionPolicy Bypass" wide ascii nocase
        $mshta = "mshta" wide ascii nocase
        $url = "http://" wide ascii
        $urls = "https://" wide ascii
        $schtasks = "schtasks" wide ascii nocase
    condition:
        ($hidden and ($bypass or $mshta)) or ($schtasks and ($url or $urls))
}

rule AZUL_Browser_Credential_Access
{
    meta:
        description = "Browser credential-store access pattern (Login Data / Local State / master key)"
        confidence = 80
        severity = "high"
    strings:
        $login = "Login Data" wide ascii
        $state = "Local State" wide ascii
        $cookies = "Cookies" wide ascii
        $master = "masterkey" wide ascii nocase
        $dpapi = "CryptUnprotectData" wide ascii
        $wallet = "wallet.dat" wide ascii nocase
    condition:
        ($login or $state) and ($cookies or $master or $dpapi or $wallet)
}
