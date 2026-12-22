# Threat Hunting Queries

The public detection-engineering companion to **[Cyber Simplified](https://getcybersimplified.com)**.

This repository holds a curated starter pack of **defensive** hunting queries and detection rules for common attacker behaviors. Every rule is written for defenders, contains detection logic only (no malware, payloads or exploit code), and is mapped to [MITRE ATT&CK](https://attack.mitre.org/).

Cyber Simplified also publishes a much larger hunting query library built from public rule sets (SigmaHQ, YARA Forge and Emerging Threats Open), searchable by CVE and ATT&CK technique: [hunting query catalog (JSON)](https://getcybersimplified.com/data/feeds/hunt/catalog.json) and [summary](https://getcybersimplified.com/data/feeds/hunt/meta.json).

## Contents

| Folder | Format | Platform |
|---|---|---|
| [sigma/](sigma/) | [Sigma](https://sigmahq.io/) YAML (vendor-neutral) | Any SIEM with a Sigma converter (Microsoft Sentinel, Splunk, Elastic, and others) |
| [kql/](kql/) | Kusto Query Language | Microsoft Sentinel and Microsoft Defender XDR advanced hunting |
| [splunk/](splunk/) | Splunk SPL | Splunk Enterprise and Splunk Cloud |
| [yara/](yara/) | [YARA](https://virustotal.github.io/yara/) | File and memory scanning |

See [INDEX.md](INDEX.md) for every rule with its ATT&CK tactic and technique, severity and data source.

## How rules map to MITRE ATT&CK

- **Sigma** rules carry ATT&CK tags such as *attack.credential-access* and *attack.t1003.001*.
- **KQL**, **SPL** and **YARA** files include the tactic and technique in a header comment or metadata section.
- [INDEX.md](INDEX.md) links each technique to its official ATT&CK page.

Technique IDs describe the behavior a rule looks for. A match is a lead to investigate, not proof of compromise.

## Using the rules

1. **Test first in a non-production environment.** Field names, sourcetypes and log collection differ between environments.
2. **Baseline normal activity.** Administration tools, software deployment, EDR agents and legacy applications can match these rules.
3. **Tune before alerting.** Add allow-lists for known-good hosts, accounts and service accounts, then promote a tuned hunt to a scheduled alert.
4. **Convert Sigma** with [sigma-cli](https://github.com/SigmaHQ/sigma-cli) if you prefer a native query for your SIEM.
5. **Scan with YARA**, for example: yara -r yara/suspicious_webshell_indicators.yar /var/www

## Contributing

Contributions of defensive detections are welcome:

1. Open an issue or pull request describing the behavior, the data source and the ATT&CK technique.
2. Put the rule in the folder for its format and add a row to [INDEX.md](INDEX.md).
3. Include a title, description, ATT&CK mapping, data source, severity, status and known false positives.
4. Do not submit malware samples, payloads, exploit code or secrets.

## License

Released under the MIT License. See [LICENSE](LICENSE).

## Disclaimer

These rules are provided for defensive security and education, "as is", without warranty. Always validate detections in your own environment.

## Support & Tips

Enjoying this open-source work? Your support helps keep it growing. Thank you!

[![Sponsor on GitHub](https://img.shields.io/badge/Sponsor_on_GitHub-EA4AAA?style=for-the-badge&logo=githubsponsors&logoColor=white)](https://github.com/sponsors/cybersimplified)
[![Buy Me a Coffee](https://img.shields.io/badge/Buy_Me_a_Coffee-FFDD00?style=for-the-badge&logo=buymeacoffee&logoColor=black)](https://buymeacoffee.com/cybersimplified)
[![Base / ETH Tips](https://img.shields.io/badge/Base_%2F_ETH_Tips-0052FF?style=for-the-badge&logo=coinbase&logoColor=white)](https://basescan.org/address/0x2F302eF0f38771854b1519b580d50a0437775809)

Base / ETH (USDC / ETH): `0x2F302eF0f38771854b1519b580d50a0437775809` (`npbar.cb.id`) — double-check the network (Base) before sending.
