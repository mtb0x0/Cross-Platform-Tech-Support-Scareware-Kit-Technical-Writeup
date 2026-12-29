# Historical IOC exports — CTI-2026-1218

Public research subset, generated 2026-12-29T21:41:00.237Z. Source revision: [a3d2539](https://github.com/mtb0x0/Cross-Platform-Tech-Support-Scareware-Kit-Technical-Writeup/commit/a3d2539dda3444fd7eb6e93a2575e149469edae3).

These are historical exposure-hunting indicators. They are not confirmed current malicious infrastructure, a feed of active threats, a blocklist, evidence of a compromised endpoint, or proof of common ownership. Do not open, resolve, scan, or contact suspect infrastructure to test the files.

| Export | Contents |
| --- | --- |
| [indicators.csv](indicators.csv) | Canonical 28 records with raw machine values, defanged display values, context, stable UUIDs and sources |
| [stix-2.1.json](stix-2.1.json) | STIX 2.1 bundle of 28 indicator objects using exact domain-name and SHA-256 patterns |
| [misp-event.json](misp-event.json) | MISP event creation/import candidate; 28 attributes, unpublished, organisation-only distribution and all `to_ids: false` |
| [validate.py](validate.py) | Offline structural and cross-format consistency checks |
| [SHA256SUMS.txt](SHA256SUMS.txt) | Integrity checks for the release files |

## Scope

- 18 exact historical archive-backed hostnames, the same published set used by [defender rules](../detections/).
- 10 SHA-256 digests of archived JavaScript/CSS responses from the [case study](../README.md). These are web response bytes; file-hash pattern syntax describes exact bytes and does not establish a native executable, file drop, or endpoint execution.
- The third-party tracking script, weak Cluster C script association, image leads, shared IPs and shared provider domains, scoped private object-storage path, unpublished leads, private callback values and reporting information are deliberately excluded. Generic URL patterns stay in the detection rules, not as fabricated exact URLs.
- Per-indicator first/last seen timestamps are not asserted. The STIX timestamps identify export creation and the beginning of the historical-hunting validity period, not the first sighting; no claim of current maliciousness is made. MISP date is the case reference date (18 Dec 2026). The archived research spans Dec 2025–Dec 2026; this is not a continuous campaign duration.
- Stable UUIDs are minted for this release and shared across formats for reconciliation. Preserve them in subsequent revisions. Numeric confidence is not assigned; MISP threat level is undefined and analysis ongoing.
- Raw values are provided only to support controlled ingestion. Use the CSV display_value column for human-readable sharing. MISP IDs and organisation details are omitted from the creation payload because the importing instance assigns local metadata. Review the event before sharing or enabling IDS flags.

## Validation and use

Run `python3 validate.py` locally to reproduce the checks (standard library only; no network operations). The generated files pass parse, format, UUID, pattern-shape, exact set, duplicate and safety-default checks. The hash values are copied from the published source, not a new hash analysis. This is not full official STIX schema/grammar validation or a MISP import test. The official validators and a MISP instance were unavailable in the export environment. Validate with your platform/version before importing; keep detections in hunt-only mode and investigate contextual matches.

Format references: [OASIS STIX 2.1](https://docs.oasis-open.org/cti/stix/v2.1/os/stix-v2.1-os.html), [MISP core format](https://misp-standard.org/rfc/misp-standard-core.html), [MISP attribute categories](https://www.misp-project.org/datamodels/). See repository license for attribution (mtb0, CTI-2026-1218).
