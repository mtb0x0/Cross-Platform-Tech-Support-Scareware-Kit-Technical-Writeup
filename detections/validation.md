# Validation record

## Original private test runs (historical)

The researcher used Suricata 8.0.9 to process six synthetic offline PCAPs. Original PCAP packet counts/bytes and EVE/engine logs were subsequently reconciled against expected individual cases.

| Original signature | Positive alerts / cases | Negative alerts / cases |
| --- | ---: | ---: |
| DNS (SID 1000001 rev 2) | 23/23 | 0/6 |
| TLS SNI (SID 1000002 rev 2) | 23/23 | 0/6 |
| Scoped HTTP (SID 1000003 rev 1; withheld) | 2/2 | 0/4 |
| Total | 48/48 | 0/16 |

All 64 designed synthetic cases met expectations. DNS and TLS reuse the same hostname set. These are not sensitivity/specificity measurements on real-world traffic. The original incident PCAP was unavailable for replay. No new live status or takedown verification is implied.

Original Sigma CLI validation and Splunk CIM / Falcon conversion were reported successful. Neither platform was runtime-tested against actual platform telemetry.

## Public derivative (this directory)

- 18/18 archive-backed public hostnames are consistent across the DNS and proxy Sigma rules, SPL and CQL, and Suricata plaintext/base64 datasets.
- All YAML files parse; the proxy path and parameter logic agrees with the public case study.
- DNS/TLS signatures remain alert-only and retain exact dataset match logic. The reduced dataset and changed revisions have not been independently engine-tested.
- The private HTTP signature is not included. The public proxy pattern is a revised hunting hypothesis, not a tested Suricata HTTP rule.
- Fresh Sigma CLI validation, backend conversion, Suricata syntax validation and replay, and platform runtime validation are still required.

Do not interpret the original 64-case result as a new test of these public files.
