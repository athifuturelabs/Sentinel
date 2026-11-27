/*
  Sentinel bundled YARA rules - generic, behaviour-oriented detections.
  Add your own or community rule sets (e.g. YARA-Forge) via yara.rule_dirs.
  Meta "severity" (low|medium|high|critical) sets the alert severity.
*/

rule EICAR_Test_File
{
    meta:
        description = "EICAR anti-malware test file"
        severity = "high"
    strings:
        $e = "X5O!P%@AP[4\\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*"
    condition:
        $e at 0 or ($e and filesize < 256)
}

rule Shell_Reverse_Shell_Script
{
    meta:
        description = "Script containing reverse-shell one-liners"
        severity = "critical"
    strings:
        $a = /bash -i\s*>&\s*\/dev\/tcp\/[0-9.]+\/[0-9]+/
        $b = /\/dev\/tcp\/[0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,3}\/[0-9]{2,5}/
        $c = /nc(at)?\s+(-[a-z]+\s+)*-e\s+\/bin\/(ba)?sh/
        $d = /mkfifo\s+\/tmp\/[a-z0-9]+;\s*nc\s/
        $e = "socket.socket(socket.AF_INET,socket.SOCK_STREAM)" nocase
        $f = "os.dup2(s.fileno()" nocase
        $g = "pty.spawn(\"/bin/" nocase
    condition:
        filesize < 1MB and (any of ($a, $b, $c, $d) or ($e and $f) or ($f and $g))
}

rule PHP_Webshell_Generic
{
    meta:
        description = "PHP webshell: eval/exec of request or decoded data"
        severity = "critical"
    strings:
        $php = "<?php" nocase
        $e1 = /eval\s*\(\s*(base64_decode|gzinflate|str_rot13|gzuncompress)\s*\(/ nocase
        $e2 = /(system|passthru|shell_exec|exec|popen|proc_open)\s*\(\s*\$_(GET|POST|REQUEST|COOKIE)/ nocase
        $e3 = /assert\s*\(\s*\$_(GET|POST|REQUEST)/ nocase
        $e4 = /eval\s*\(\s*\$_(GET|POST|REQUEST|COOKIE)/ nocase
        $e5 = /preg_replace\s*\(\s*['"].*\/e['"]/ nocase
    condition:
        $php and filesize < 2MB and any of ($e*)
}

rule JSP_ASPX_Webshell_Generic
{
    meta:
        description = "JSP/ASPX webshell executing request parameters"
        severity = "critical"
    strings:
        $j = /Runtime\.getRuntime\(\)\.exec\(\s*request\.getParameter/
        $a1 = /Process\.Start\(\s*Request(\.Form|\.QueryString)?\[/ nocase
        $a2 = "eval(Request.Item[" nocase
    condition:
        filesize < 2MB and any of them
}

rule Coinminer_XMRig_Like
{
    meta:
        description = "Cryptocurrency miner binary or config"
        severity = "high"
    strings:
        $s1 = "stratum+tcp://" ascii wide
        $s2 = "stratum+ssl://" ascii wide
        $s3 = "\"donate-level\"" ascii
        $s4 = "randomx" ascii nocase
        $s5 = "cryptonight" ascii nocase
        $s6 = "--cpu-priority" ascii
        $s7 = "mining.subscribe" ascii
    condition:
        2 of them
}

rule Credential_Dumper_Strings
{
    meta:
        description = "Strings associated with credential-dumping tools"
        severity = "critical"
    strings:
        $m1 = "sekurlsa::logonpasswords" ascii wide nocase
        $m2 = "lsadump::sam" ascii wide nocase
        $m3 = "privilege::debug" ascii wide nocase
        $m4 = "gentilkiwi" ascii wide
        $l1 = "lazagne.config" ascii wide
        $l2 = "lazagne.softwares" ascii wide
    condition:
        2 of ($m*) or all of ($l*)
}

rule PowerShell_Download_Cradle
{
    meta:
        description = "PowerShell download-and-execute or encoded payload"
        severity = "high"
    strings:
        $d1 = "DownloadString(" ascii wide nocase
        $d2 = "DownloadFile(" ascii wide nocase
        $d3 = "Invoke-WebRequest" ascii wide nocase
        $x1 = "IEX" ascii wide
        $x2 = "Invoke-Expression" ascii wide nocase
        $h1 = "-WindowStyle Hidden" ascii wide nocase
        $h2 = "-w hidden" ascii wide nocase
        $b1 = "FromBase64String" ascii wide nocase
        $b2 = "-EncodedCommand" ascii wide nocase
        $amsi = "AmsiUtils" ascii wide nocase
    condition:
        filesize < 5MB and (
            (any of ($d*) and any of ($x*)) or
            (any of ($b*) and any of ($x*) and any of ($h*)) or
            $amsi
        )
}

rule Linux_Persistence_Script
{
    meta:
        description = "Script installing cron/systemd/ssh-key persistence and hiding traces"
        severity = "high"
    strings:
        $p1 = "crontab -" ascii
        $p2 = "/etc/cron.d/" ascii
        $p3 = ">> ~/.ssh/authorized_keys" ascii
        $p4 = ">>/root/.ssh/authorized_keys" ascii
        $p5 = "systemctl enable" ascii
        $h1 = "history -c" ascii
        $h2 = "unset HISTFILE" ascii
        $h3 = "chattr +i" ascii
        $h4 = "rm -rf /var/log" ascii
        $k1 = "pkill -f kdevtmpfsi" ascii
        $k2 = "kill -9 $(pgrep" ascii
    condition:
        filesize < 1MB and (1 of ($p*)) and (1 of ($h*) or 1 of ($k*))
}

rule ELF_Packed_UPX_In_Unusual_Place
{
    meta:
        description = "UPX-packed ELF (common for Linux malware droppers)"
        severity = "medium"
    strings:
        $upx1 = "UPX!" ascii
        $upx2 = "$Info: This file is packed with the UPX" ascii
    condition:
        uint32(0) == 0x464c457f and any of them
}

rule Ransomware_Note_Generic
{
    meta:
        description = "Ransom note text"
        severity = "critical"
    strings:
        $r1 = "your files have been encrypted" ascii wide nocase
        $r2 = "all your files are encrypted" ascii wide nocase
        $b1 = "bitcoin" ascii wide nocase
        $b2 = "monero" ascii wide nocase
        $b3 = ".onion" ascii wide nocase
        $d = "decrypt" ascii wide nocase
    condition:
        filesize < 200KB and any of ($r*) and $d and any of ($b*)
}

rule Windows_Shadow_Copy_Deletion
{
    meta:
        description = "Deletes Volume Shadow Copies / disables recovery (ransomware precursor)"
        severity = "critical"
    strings:
        $v1 = "vssadmin delete shadows" ascii wide nocase
        $v2 = "vssadmin.exe delete shadows" ascii wide nocase
        $w1 = "wmic shadowcopy delete" ascii wide nocase
        $b1 = "bcdedit /set {default} recoveryenabled no" ascii wide nocase
        $b2 = "wbadmin delete catalog" ascii wide nocase
    condition:
        any of them
}
