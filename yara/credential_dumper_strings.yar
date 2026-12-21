/*
   Rule:        Credential_Dumper_Strings_Generic
   Description: Generic strings associated with tools that read LSASS memory or dump credential stores,
                such as debug privilege names, LSASS process references and minidump API names.
                Detection strings only; this file contains no payload or tool binary.
   MITRE ATT&CK: TA0006 Credential Access, T1003.001 LSASS Memory
   Severity:    High
   Author:      Cyber Simplified
   Note:        Security and diagnostic software may contain some of these strings; triage hits in context.
*/

rule Credential_Dumper_Strings_Generic
{
    meta:
        description = "Combination of LSASS access, minidump and privilege strings"
        author = "Cyber Simplified"
        date = "2026-12-21"
        reference = "https://attack.mitre.org/techniques/T1003/001/"
        severity = "high"

    strings:
        $lsass1   = "lsass.exe" ascii wide nocase
        $lsass2   = "lsass" ascii wide nocase
        $priv     = "SeDebugPrivilege" ascii wide
        $dump1    = "MiniDumpWriteDump" ascii
        $dump2    = "MiniDumpWriteDump" wide
        $api1     = "OpenProcess" ascii
        $api2     = "ReadProcessMemory" ascii
        $dbghelp  = "dbghelp.dll" ascii wide nocase
        $outfile  = ".dmp" ascii wide nocase

    condition:
        uint16(0) == 0x5A4D and filesize < 20MB and
        $priv and
        ($lsass1 or $lsass2) and
        (1 of ($dump*) or ($api1 and $api2)) and
        ($dbghelp or $outfile or $lsass1)
}
