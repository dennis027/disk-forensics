/*
  Built-in starter rules. Heuristic indicators only: a match is a lead for an
  analyst, not a verdict. Each rule documents why it matters.
*/

rule Embedded_PowerShell_Download_Cradle
{
    meta:
        description = "Contains a PowerShell download-and-execute pattern (Net.WebClient / DownloadString / IEX)"
        severity = "high"
    strings:
        $a = "DownloadString" ascii wide nocase
        $b = "Net.WebClient" ascii wide nocase
        $c = "IEX" ascii wide
        $d = "Invoke-Expression" ascii wide nocase
    condition:
        ($a and $b) or ($a and ($c or $d))
}

rule Run_Key_Persistence_String
{
    meta:
        description = "References the Windows Run key path, commonly written by software establishing autostart persistence"
        severity = "medium"
    strings:
        $run = "Software\\Microsoft\\Windows\\CurrentVersion\\Run" ascii wide nocase
    condition:
        $run
}

rule Raw_IP_URL
{
    meta:
        description = "Embeds an HTTP URL with a literal IPv4 address instead of a domain name, typical of hard-coded staging/C2 servers"
        severity = "medium"
    strings:
        $url = /https?:\/\/[0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,3}(:[0-9]{1,5})?\// ascii wide
    condition:
        $url
}

rule Anti_Forensic_Tool_Strings
{
    meta:
        description = "Mentions tools or commands used to wipe evidence (log clearing, shadow-copy deletion, secure delete)"
        severity = "high"
    strings:
        $a = "wevtutil cl" ascii wide nocase
        $b = "vssadmin delete shadows" ascii wide nocase
        $c = "sdelete" ascii wide nocase
        $d = "cipher /w" ascii wide nocase
        $e = "fsutil usn deletejournal" ascii wide nocase
    condition:
        any of them
}

rule Exfiltration_Staging_Strings
{
    meta:
        description = "Contains multipart upload / archive staging strings seen in data-exfiltration utilities"
        severity = "medium"
    strings:
        $a = "multipart/form-data" ascii wide nocase
        $b = "Content-Disposition: form-data" ascii wide nocase
        $c = ".zip" ascii wide nocase
        $d = "upload" ascii wide nocase
    condition:
        ($a or $b) and $c and $d
}
