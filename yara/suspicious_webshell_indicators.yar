/*
   Rule:        Suspicious_WebShell_Indicators
   Description: Generic indicators often found in web shells: server-side scripts that read request
                parameters and pass them to dynamic code execution or command execution functions.
                Detection strings only; this file contains no payload.
   MITRE ATT&CK: TA0003 Persistence, T1505.003 Web Shell
   Severity:    High
   Author:      Cyber Simplified
   Note:        Hunt for candidate files, then review each hit manually. Legitimate admin tools can match.
*/

rule Suspicious_WebShell_Indicators
{
    meta:
        description = "Server-side script that evaluates or executes attacker-controlled request input"
        author = "Cyber Simplified"
        date = "2026-12-21"
        reference = "https://attack.mitre.org/techniques/T1505/003/"
        severity = "high"

    strings:
        $php_open   = "<?php" ascii nocase
        $asp_tag    = "<%" ascii

        $req1 = /\$_(POST|GET|REQUEST|COOKIE)\s*\[/ ascii nocase
        $req2 = /Request\.(Form|QueryString|Item)\s*[\[\(]/ ascii nocase

        $exec_php1 = /\beval\s*\(/ ascii nocase
        $exec_php2 = /\bassert\s*\(/ ascii nocase
        $exec_php3 = /\b(system|passthru|shell_exec|popen|proc_open)\s*\(/ ascii nocase
        $exec_php4 = /\bcreate_function\s*\(/ ascii nocase
        $exec_asp1 = /\bExecute\s*\(/ ascii nocase
        $exec_asp2 = /\beval\s*\(/ ascii nocase

        $decode1 = /\bbase64_decode\s*\(/ ascii nocase
        $decode2 = /\bgzinflate\s*\(/ ascii nocase

    condition:
        filesize < 2MB and
        (
            ($php_open and $req1 and (1 of ($exec_php*) or 1 of ($decode*))) or
            ($asp_tag and $req2 and 1 of ($exec_asp*))
        )
}
