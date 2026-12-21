# Rule Index

Starter pack of 11 defensive detections. Severity is the suggested starting point before tuning.

| Rule | Format | MITRE ATT&CK tactic | MITRE ATT&CK technique | Severity | Data source |
|---|---|---|---|---|---|
| [Suspicious PowerShell Encoded Command Execution](sigma/proc_creation_powershell_encoded_command.yml) | Sigma | Execution, Defense Evasion | [T1059.001 PowerShell](https://attack.mitre.org/techniques/T1059/001/), [T1027.010 Command Obfuscation](https://attack.mitre.org/techniques/T1027/010/) | Medium | Windows process creation (Sysmon Event ID 1 or Security 4688 with command line) |
| [Suspicious Process Access to LSASS Memory](sigma/proc_access_lsass_memory_access.yml) | Sigma | Credential Access | [T1003.001 LSASS Memory](https://attack.mitre.org/techniques/T1003/001/) | High | Sysmon Event ID 10 (ProcessAccess) |
| [Possible Kerberoasting - RC4 Service Ticket Request](sigma/win_security_kerberoasting_rc4_service_ticket.yml) | Sigma | Credential Access | [T1558.003 Kerberoasting](https://attack.mitre.org/techniques/T1558/003/) | Medium | Windows Security Event ID 4769 |
| [Office Application Spawns Script Interpreter or LOLBin](sigma/proc_creation_office_spawns_script_interpreter.yml) | Sigma | Initial Access, Execution | [T1566.001 Spearphishing Attachment](https://attack.mitre.org/techniques/T1566/001/), [T1204.002 Malicious File](https://attack.mitre.org/techniques/T1204/002/) | High | Windows process creation |
| [Possible Impossible Travel Sign-ins](kql/entra_impossible_travel.kql) | KQL | Initial Access | [T1078 Valid Accounts](https://attack.mitre.org/techniques/T1078/) | Medium | Microsoft Entra ID SigninLogs |
| [OAuth Consent to High-Risk Graph Permissions](kql/entra_risky_oauth_app_consent.kql) | KQL | Persistence | [T1528 Steal Application Access Token](https://attack.mitre.org/techniques/T1528/) | High | Microsoft Entra ID AuditLogs |
| [MFA, Conditional Access or Security Settings Weakened](kql/entra_mfa_or_security_settings_disabled.kql) | KQL | Defense Evasion, Persistence | [T1556 Modify Authentication Process](https://attack.mitre.org/techniques/T1556/) | High | Microsoft Entra ID AuditLogs |
| [Brute-Force Failures Followed by Success](splunk/windows_bruteforce_followed_by_success.spl) | Splunk SPL | Credential Access | [T1110 Brute Force](https://attack.mitre.org/techniques/T1110/) | High | Windows Security Event IDs 4625 and 4624 |
| [Suspicious Scheduled Task Creation](splunk/windows_suspicious_scheduled_task_creation.spl) | Splunk SPL | Persistence, Privilege Escalation | [T1053.005 Scheduled Task](https://attack.mitre.org/techniques/T1053/005/) | Medium | Windows Security Event ID 4698, Sysmon Event ID 1 |
| [Suspicious Web Shell Indicators](yara/suspicious_webshell_indicators.yar) | YARA | Persistence | [T1505.003 Web Shell](https://attack.mitre.org/techniques/T1505/003/) | High | Web server files (PHP, ASP, ASPX) |
| [Generic Credential Dumper Strings](yara/credential_dumper_strings.yar) | YARA | Credential Access | [T1003.001 LSASS Memory](https://attack.mitre.org/techniques/T1003/001/) | High | Windows PE files and memory |
