# Experimental detections — CTI-2026-1218

Public subset, 29 December 2026. Companion to the [case study](../README.md) and its linked Medium article. These are historical exposure-hunting indicators, not a current blocklist or proof of compromise.

## Contents

| Directory | Purpose |
| --- | --- |
| sigma/ | DNS, proxy exact-host and proxy path-plus-parameter rules |
| splunk/ | Corresponding SPL/CIM query fragments |
| crowdstrike/ | Falcon/LogScale DNS query |
| suricata/ | Alert-only DNS and TLS SNI signatures, plain source list and base64 string dataset |

The exact-host list contains 18 historical archive-backed hostnames previously published in the companion article. Five additional private register entries and the shared object-storage host/path are omitted. The plaintext hostname list and encoded dataset are identical in scope. Never use these indicators to visit, scan or contact suspect infrastructure. Do not block provider domains or shared IPs.

## Testing and provenance

The original, broader private rules were tested on synthetic offline traffic in Suricata 8.0.9 on 29 December 2026. See [validation.md](validation.md). The public derivative removes five hostname entries, omits the private HTTP signature, changes DNS/TLS rule revisions to 3, and aligns the proxy pattern with the public write-up (/wcdbcd/index.html rather than /mcbcd/index.html). Original Sigma IDs are retained. The public derivative has undergone offline content consistency checks only; it has not been independently replayed or passed through Sigma CLI. SPL and CQL are adaptations of prior successful conversions, not new converter output.

## Use

Review hostname normalization, proxy schema, query fields and telemetry coverage first. Run Sigma CLI validation and conversion for the target pipeline where available. The SPL fragments require the appropriate Web data model or mapped fields; the Falcon query requires Windows DNS events with the specified fields. Test in an authorized offline lab, then use alert-only hunting with representative benign data before deployment.

For Suricata, keep domains.lst with scareware.rules in the configured rule directory; configure dataset loading according to your local engine configuration. Check SID collisions, dataset path resolution, rule loading and offline replay before use. The TLS rule depends on visible SNI; DNS over HTTPS/TLS and encrypted ClientHello may reduce coverage. The proxy path-plus-parameter rule needs full URL visibility or normalized path/query telemetry. Ordinary encrypted HTTPS does not expose the URL path to a passive network sensor.

A historical match may reflect legitimate research, automated reputation checks or a repurposed hostname. Correlate with endpoint telemetry and user actions. A closed tab alone does not establish compromise. No broader blocking or production changes are implied.

No raw captures, phone values, victim details, account IDs, provider case references, private logs or lower-confidence unpublished leads are included. No new live infrastructure assessment is claimed. Attribution: mtb0, CTI-2026-1218; see the repository license.
