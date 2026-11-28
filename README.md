# n8n-hubspot-field-level-pii-encryption-redaction-proxy

**Zero-trust compliance middleware in n8n that intercepts inbound form and API intake payloads, encrypts sensitive PII/PHI/legal fields using AES-256-GCM + HMAC-SHA256 tokenization, masks values prior to HubSpot CRM persistence, and streams SHA-256 integrity-verified events to an immutable audit trail.**

```
+-------------------+      +-----------------------------+      +-----------------------------------+
|  Inbound Form /   | ---> |  n8n Compliance Proxy       | ---> |  HubSpot CRM (Contacts Upsert)    |
|  Intake API       |      |  1. Timing-Safe Auth Check  |      |  - Masked previews (***-**-1234)  |
|  (Raw SSN, EIN,   |      |  2. Fail-Closed Key Gate    |      |  - HMAC-SHA256 lookup tokens      |
|   PHI, Legal)     |      |  3. AES-256-GCM Encryption  |      |  - Zero raw PII persisted         |
+-------------------+      |  4. Cleartext Memory Purge  |      +-----------------------------------+
                           +--------------+--------------+
                                          |
                                          v
                           +-----------------------------+      +-----------------------------------+
                           |  Immutable Audit Sink       | ---> |  Slack Compliance Escalation      |
                           |  (SIEM / WORM Storage)      |      |  (Fires only on CRM/Audit error)  |
                           +-----------------------------+      +-----------------------------------+
```

---

## Contents

- [Why This Design](#why-this-design)
- [Architecture & Node Breakdown](#architecture--node-breakdown)
- [Prerequisites & Required Scopes / Credentials](#prerequisites--required-scopes--credentials)
- [Quick Start & Staged Go-Live Steps](#quick-start--staged-go-live-steps)
- [Configuration / Environment Variables & Parameters](#configuration--environment-variables--parameters)
- [Data / Payload / Field / Assertion Reference](#data--payload--field--assertion-reference)
- [Error Handling, Rate Limits & Edge Cases](#error-handling-rate-limits--edge-cases)
- [Troubleshooting](#troubleshooting)
- [Repository Layout](#repository-layout)
- [Author](#author)
- [⚠️ Disclaimer & Liability Limitation](#️-disclaimer--liability-limitation)
- [License](#license)

---

## Why This Design

Standard CRM intake integrations pipe raw web form and API submissions directly into HubSpot properties. When intake workflows capture Social Security Numbers (SSNs), Employer Identification Numbers (EINs), dates of birth, health intake notes (PHI), or privileged legal matter descriptions, storing cleartext in a general-purpose CRM exposes sensitive data to every sales rep, marketing workflow, integration webhook, and browser extension with CRM read access.

| Engineering Challenge | Naive Integration Failure Mode | Architectural Solution in This Workflow |
| :--- | :--- | :--- |
| **Cleartext CRM Exposure** | Raw SSNs, EINs, and PHI sit unencrypted in HubSpot contact properties and activity timelines. | Intercepts payloads before HubSpot ingestion, replaces values with format-preserving masks (`***-**-6789`) or redaction banners, and purges raw fields from n8n execution state prior to CRM calls. |
| **Key Misconfiguration** | Missing or truncated encryption keys silently fall back to weak encoding or pass cleartext through. | **Fail-Closed Crypto Gate** enforces strict 64-character hex validation (256-bit key + 256-bit HMAC pepper) and aborts with HTTP `503` before any CRM touch occurs. |
| **Duplicate / Deduplication Loss** | Masking all SSNs or EINs prevents ops teams from matching repeat applicants across submissions. | Generates deterministic **HMAC-SHA256** lookup tokens (`pii_token_ssn`) using a secret server-side pepper, enabling exact-match deduplication in HubSpot without exposing raw identifiers. |
| **Ciphertext Tampering & Context Swapping** | Encrypted blobs copied between records could be replayed under a different contact identity. | Uses **AES-256-GCM** with 96-bit random IVs and **Additional Authenticated Data (AAD)** bound to `key_version:field_name:normalized_email`. |
| **Non-Repudiation & Auditability** | Standard n8n execution logs are mutable and expire under retention limits. | Emits a canonical JSON audit event sealed with an `integrity_sha256` digest to an external append-only SIEM/WORM endpoint on every intake event. |
| **Accidental Production Writes** | Importing and testing a workflow immediately mutates live HubSpot records. | Ships with `SANDBOX_MODE=true` by default, routing traffic through a deterministic dry-run simulator until explicitly promoted. |

---

## Architecture & Node Breakdown

![Workflow Overview](assets/workflow-overview.png)

### Visual Flow Diagram (Mermaid)

```mermaid
flowchart TD
    A["Inbound PII Intake Webhook (POST)"] --> B["Normalize Config & Validate Ingress"]
    B --> C{"Gate: Ingress & Crypto Ready?"}
    C -- "No (400/401/503)" --> D["Build Fail-Closed Rejection Payload"]
    D --> E["Respond Fail-Closed (400/401/503)"]
    C -- "Yes" --> F["Encrypt PII (AES-256-GCM) & Mask Fields"]
    F --> G{"Gate: SANDBOX_MODE Active?"}
    G -- "True (Default)" --> H["Simulate HubSpot Upsert (Sandbox)"]
    G -- "False (Live)" --> I["HubSpot Contacts Batch Upsert (Masked)"]
    I -- "200 OK" --> J["Normalize HubSpot Upsert Result"]
    I -- "Error Output" --> K["Handle HubSpot Upsert Failure"]
    H --> L{"Gate: Dispatch Live Audit Event?"}
    J --> L
    K --> L
    L -- "Yes" --> M["Write Immutable Audit Log (SIEM/WORM)"]
    L -- "No (Sandbox / Disabled)" --> N["Consolidate Compliance & Audit State"]
    M --> N
    N --> O{"Gate: Critical Compliance Alert?"}
    O -- "Yes" --> P["Notify Compliance Channel (Slack)"]
    O -- "No" --> Q["Respond to Client (200/502 Sanitized)"]
    P --> Q
```

### Stage-by-Stage Node Breakdown

1. **Stage 1 — Ingress & Policy Configuration**
   - **`Inbound PII Intake Webhook`**: Listens for `POST` requests at `/webhook/pii-intake-proxy` with `responseMode: responseNode` so callers receive deterministic HTTP status codes (`200`, `400`, `401`, `502`, `503`).
   - **`Normalize Config & Validate Ingress`**: Parses environment flags, performs constant-time (`crypto.timingSafeEqual`) verification of the `X-Proxy-Secret` header, validates that `PII_ENCRYPTION_KEY_HEX` and `PII_HMAC_PEPPER_HEX` are valid 64-character hexadecimal strings, normalizes `email`, and hashes the client IP (`ip_hash`) so raw IP addresses are not stored in audit logs.
   - **`Gate: Ingress & Crypto Ready?`**: Branches invalid or unauthenticated requests to **`Build Fail-Closed Rejection Payload`** and **`Respond Fail-Closed (400/401/503)`**, guaranteeing zero HubSpot writes when security preconditions fail.

2. **Stage 2 — Cryptographic Engine & Redaction**
   - **`Encrypt PII (AES-256-GCM) & Mask Fields`**:
     - Encrypts each populated sensitive field (`ssn`, `ein_tax_id`, `date_of_birth`, `health_intake_notes`, `legal_matter_summary`) using `aes-256-gcm` with a fresh 12-byte random IV (`crypto.randomBytes(12)`) and AAD bound to `${key_version}:${fieldName}:${email}`.
     - Computes deterministic HMAC-SHA256 tokens for `ssn` and `ein_tax_id` after stripping non-alphanumeric formatting characters.
     - Applies format-preserving masks (`***-**-1234` for SSN, `**-***6789` for EIN, `YYYY-**-**` for DOB) and length-annotated redaction markers for unstructured health/legal text.
     - Explicitly executes `delete item.normalized_payload.sensitive_fields` so raw cleartext never propagates into downstream CRM or alerting nodes.

3. **Stage 3 — CRM Upsert, Immutable Audit & Alerting**
   - **`Gate: SANDBOX_MODE Active?`**: Routes `true` to **`Simulate HubSpot Upsert (Sandbox)`** and `false` to **`HubSpot Contacts Batch Upsert (Masked)`** (`POST https://api.hubapi.com/crm/v3/objects/contacts/batch/upsert` keyed by `idProperty: "email"`).
   - **`Normalize HubSpot Upsert Result` / `Handle HubSpot Upsert Failure`**: Captures CRM sync status without halting audit logging—even if HubSpot returns a `4xx`/`5xx` error, the compliance audit event is still recorded.
   - **`Gate: Dispatch Live Audit Event?` & `Write Immutable Audit Log (SIEM/WORM)`**: Dispatches the tamper-evident audit payload (`integrity_sha256` header + JSON body) to your configured SIEM, WORM storage ingest endpoint, or compliance log collector.
   - **`Consolidate Compliance & Audit State` & `Notify Compliance Channel (Slack)`**: Evaluates whether either the HubSpot upsert or the audit sink delivery failed, and dispatches a zero-PII operational alert to Slack if `ENABLE_SLACK_ALERTS=true`.
   - **`Respond to Client (200/502 Sanitized)`**: Returns a clean JSON receipt containing masked previews and the `audit_integrity_sha256` digest.

---

## Prerequisites & Required Scopes / Credentials

### Software & Runtime Requirements
- **n8n Version:** `v1.65.0` or later (self-hosted or n8n Cloud with `crypto` module enabled in Code nodes).
- **Node.js Runtime:** Node `18.x` or `20.x` (built-in `node:crypto` module is used; zero external npm packages required).

### Required HubSpot Scopes & Custom Contact Properties
Create a HubSpot Private App (or OAuth credential) with the following minimum scopes:
- `crm.objects.contacts.read`
- `crm.objects.contacts.write`
- `crm.schemas.contacts.read`

Before switching `SANDBOX_MODE=false`, create these custom single-line text properties on the **Contact** object in HubSpot:

| HubSpot Internal Property Name | Field Type | Purpose |
| :--- | :--- | :--- |
| `pii_redaction_status` | Single-line text | Records `MASKED_AND_ENCRYPTED` compliance state |
| `pii_policy_version` | Single-line text | Tracks encryption key version (e.g., `v1-2026-01`) |
| `pii_last_intercepted_at` | Single-line text | ISO-8601 UTC timestamp of last proxy ingestion |
| `pii_masked_ssn` | Single-line text | Stores `***-**-1234` only |
| `pii_token_ssn` | Single-line text | Stores 64-char HMAC-SHA256 lookup token for deduplication |
| `pii_masked_ein_tax_id` | Single-line text | Stores `**-***6789` only |
| `pii_token_ein_tax_id` | Single-line text | Stores 64-char HMAC-SHA256 lookup token for deduplication |
| `pii_masked_date_of_birth` | Single-line text | Stores year-only mask (`1988-**-**`) |
| `pii_masked_health_intake_notes` | Single-line text | Stores `[REDACTED_PHI_HEALTH \| len=142 \| key=v1-2026-01]` |
| `pii_masked_legal_matter_summary` | Single-line text | Stores `[REDACTED_LEGAL_PRIVILEGED \| len=210 \| key=v1-2026-01]` |

---

## Quick Start & Staged Go-Live Steps

### Step 1: Generate Cryptographic Keys
Generate two independent 256-bit (32-byte) hex keys on a secure workstation:

```bash
# Generate PII_ENCRYPTION_KEY_HEX (64 hex chars)
openssl rand -hex 32

# Generate PII_HMAC_PEPPER_HEX (64 hex chars)
openssl rand -hex 32

# Generate INGRESS_SHARED_SECRET (48 hex chars)
openssl rand -hex 24
```

### Step 2: Configure Environment Variables
Copy `.env.example` to `.env` in your n8n host environment and populate the generated values while keeping `SANDBOX_MODE=true`.

### Step 3: Import & Activate in Sandbox Mode
1. In n8n, open **Workflows → Import from File** and select `workflow.json`.
2. Attach your placeholder credentials (`YOUR_HUBSPOT_CREDENTIAL` and optionally `YOUR_SLACK_CREDENTIAL`).
3. Keep `SANDBOX_MODE=true` and activate the workflow.

### Step 4: Execute Sandbox Verification Test
Send a synthetic test payload using `zzz_TEST_` markers and `.invalid` domains (or pass `@examples/sample-intake-payload.json`):

```bash
curl -X POST "https://your-n8n-instance.example/webhook/pii-intake-proxy" \
  -H "Content-Type: application/json" \
  -H "X-Proxy-Secret: YOUR_INGRESS_SHARED_SECRET" \
  -H "X-Source-System: web_intake_portal_staging" \
  --data-binary @examples/sample-intake-payload.json
```

Verify that the HTTP `200` response returns `"sandbox_mode": true`, `"crm_mutation_executed": false`, and masked previews (`***-**-6789`, `**-***4321`) with zero cleartext values.

### Step 5: Controlled Production Cutover
1. Verify all 10 custom HubSpot contact properties exist in your production portal.
2. Verify your `IMMUTABLE_AUDIT_SINK_URL` accepts `POST` JSON events and returns `200`/`202`.
3. Set `SANDBOX_MODE=false` in n8n environment variables and restart/reload n8n.
4. Run one synthetic smoke test (`zzz_TEST_smoke@example.invalid`), verify the masked contact in HubSpot and the matching `integrity_sha256` record in your audit sink, and then delete the synthetic test contact from HubSpot.

---

## Configuration / Environment Variables & Parameters

| Variable Name | Type | Default | Required | Operational Behavior |
| :--- | :--- | :--- | :--- | :--- |
| `SANDBOX_MODE` | Boolean | `true` | Yes | When `true`, bypasses live HubSpot API writes and live audit sink HTTP calls, returning simulated dry-run telemetry. |
| `PII_ENCRYPTION_KEY_HEX` | Hex String (64 chars) | — | Yes | 256-bit symmetric key for AES-256-GCM field encryption. Must be exactly 64 hexadecimal characters. |
| `PII_HMAC_PEPPER_HEX` | Hex String (64 chars) | — | Yes | 256-bit secret pepper for deterministic HMAC-SHA256 tokenization of SSN and EIN identifiers. |
| `PII_KEY_VERSION` | String | `v1-2026-01` | Yes | Embedded into ciphertext envelopes and AAD tags to support zero-downtime key rotation. |
| `FAIL_CLOSED_ON_CRYPTO_ERROR` | Boolean | `true` | Yes | Rejects requests with HTTP `503` if encryption keys are missing or malformed. Never disable in production. |
| `INGRESS_SHARED_SECRET` | String | — | Recommended | Expected value of the `X-Proxy-Secret` HTTP request header. Checked via `crypto.timingSafeEqual`. |
| `ENABLE_IMMUTABLE_AUDIT_SINK` | Boolean | `true` | Yes | Controls whether compliance audit events are transmitted to `IMMUTABLE_AUDIT_SINK_URL` when `SANDBOX_MODE=false`. |
| `IMMUTABLE_AUDIT_SINK_URL` | URL | `https://audit-sink.example.invalid/v1/events` | Conditional | HTTPS endpoint for your SIEM, WORM storage ingest API, or compliance log collector. |
| `IMMUTABLE_AUDIT_SINK_TOKEN` | String | — | Conditional | Bearer token sent in the `Authorization` header to the immutable audit sink. |
| `ENABLE_SLACK_ALERTS` | Boolean | `false` | No | When `true`, sends zero-PII escalation alerts to `YOUR_SLACK_CHANNEL_NAME` on CRM or audit sink failures. |

---

## Data / Payload / Field / Assertion Reference

### Ciphertext Envelope Format
Each encrypted field in `encrypted_vault_envelope.ciphertexts` uses a colon-delimited, self-describing envelope:

```text
<key_version>:<iv_base64>:<gcm_auth_tag_base64>:<ciphertext_base64>
```

- **Algorithm:** `aes-256-gcm`
- **IV Length:** 96 bits (12 bytes) cryptographically random per field per request
- **Auth Tag Length:** 128 bits (16 bytes)
- **Additional Authenticated Data (AAD):** `<key_version>:<field_name>:<normalized_lowercase_email>`

### Field Redaction & Masking Matrix

| Inbound Field | Classification | HubSpot Output Property | Masking Rule Applied | Deterministic Token |
| :--- | :--- | :--- | :--- | :--- |
| `ssn` | `RESTRICTED_GOV_ID` | `pii_masked_ssn` | Strips non-digits; preserves last 4 (`***-**-6789`) | `pii_token_ssn` (HMAC-SHA256) |
| `ein_tax_id` | `RESTRICTED_TAX_ID` | `pii_masked_ein_tax_id` | Strips non-digits; preserves last 4 (`**-***4321`) | `pii_token_ein_tax_id` (HMAC-SHA256) |
| `date_of_birth` | `CONFIDENTIAL_PII` | `pii_masked_date_of_birth` | Preserves 4-digit birth year only (`1984-**-**`) | None |
| `health_intake_notes` | `RESTRICTED_PHI` | `pii_masked_health_intake_notes` | Full text replaced with character length & key ID banner | None |
| `legal_matter_summary` | `RESTRICTED_LEGAL` | `pii_masked_legal_matter_summary` | Full text replaced with character length & key ID banner | None |

---

## Error Handling, Rate Limits & Edge Cases

- **HubSpot API Rate Limits (`429 Too Many Requests` & `5xx`):** The `HubSpot Contacts Batch Upsert (Masked)` node uses `/crm/v3/objects/contacts/batch/upsert` with built-in retry backoff (`maxTries: 4`, `waitBetweenTries: 1500ms`).
- **Partial Failure Isolation (CRM Down vs. Audit Up):** `HubSpot Contacts Batch Upsert (Masked)` is configured with `onError: continueErrorOutput`. If HubSpot rejects a batch upsert (e.g., missing custom property definition or transient outage), the workflow transitions to `PII_REDACT_SUCCESS_CRM_SYNC_FAILED`, still writes the immutable audit record, triggers a Slack compliance alert, and returns HTTP `502` to the upstream caller so the caller can safely retry without losing audit continuity.
- **Malformed or Missing Identifiers:** Payloads missing a syntactically valid `email` (the HubSpot upsert key) are rejected at Stage 1 with HTTP `400` (`MISSING_OR_INVALID_PRIMARY_EMAIL`) and logged with a `PII_INGRESS_REJECTED_FAIL_CLOSED` audit digest.
- **Empty Optional Sensitive Fields:** If an applicant submits only `ssn` and omits `health_intake_notes` or `ein_tax_id`, empty fields are skipped cleanly without generating bogus masks or empty ciphertexts.

---

## Troubleshooting

| Symptom | Likely Cause | Resolution |
| :--- | :--- | :--- |
| Webhook returns HTTP `503` with `CRYPTO_KEY_CONFIGURATION_INVALID` | `PII_ENCRYPTION_KEY_HEX` or `PII_HMAC_PEPPER_HEX` is unset, contains whitespace, or is not 64 hex characters. | Regenerate keys using `openssl rand -hex 32`, verify exact 64-character length, and restart n8n so `$env` reloads. |
| Webhook returns HTTP `401` with `UNAUTHORIZED_INGRESS_SECRET` | Upstream caller omitted `X-Proxy-Secret` or sent a mismatched value compared to `INGRESS_SHARED_SECRET`. | Align the `X-Proxy-Secret` header in your form/API gateway with `INGRESS_SHARED_SECRET`. |
| HubSpot upsert fails with `400 PROPERTY_DOESNT_EXIST` | One or more `pii_masked_*` or `pii_token_*` custom properties have not been created in HubSpot. | Create all 10 custom contact properties listed in the Prerequisites table using exact internal names. |
| Workflow executes cleanly but HubSpot shows no new contact | `SANDBOX_MODE` is still set to `true` (the safe default). | Confirm sandbox validation succeeded, then set `SANDBOX_MODE=false` in your environment variables. |
| `audit_delivery_status` reports `AUDIT_SINK_DELIVERY_FAILED` | `IMMUTABLE_AUDIT_SINK_URL` is unreachable, still set to `example.invalid`, or rejected `IMMUTABLE_AUDIT_SINK_TOKEN`. | Verify network egress from n8n to your SIEM/audit endpoint and validate the Bearer token. |

---

## Repository Layout

```text
n8n-hubspot-field-level-pii-encryption-redaction-proxy/
├── workflow.json                         # Importable n8n workflow with fail-closed gates, AES-256-GCM crypto & audit routing
├── README.md                             # Complete architectural documentation, schemas, setup & operations runbook
├── DISCLAIMER.md                         # Standalone legal, regulatory & CRM automation liability disclaimer
├── LICENSE                               # MIT License (© 2026 dhRobin Systems)
├── CHANGELOG.md                          # Semantic version history in Keep a Changelog format
├── .env.example                          # Sanitized environment variable template with safe defaults
├── .gitignore                            # Ignores local secrets, .env files, n8n exports & OS artifacts
└── examples/
    ├── sample-output.md                  # Sanitized end-to-end walkthrough of request, HubSpot upsert, audit & response
    ├── sample-intake-payload.json        # Synthetic inbound form/API payload fixture (zzz_TEST_ / .invalid)
    ├── sample-hubspot-upsert.json        # Sanitized HubSpot Contacts batch upsert payload with masked/tokenized fields
    ├── sample-audit-event.json           # SHA-256 integrity-sealed audit event payload for SIEM/WORM sinks
    └── sample-webhook-response.json      # Sanitized synchronous HTTP response payload returned to callers
```

---

## Author

**DH Robin Systems**
- Website: [https://dhrobinsystems.com](https://dhrobinsystems.com)
- GitHub: [https://github.com/dhrobinsystems](https://github.com/dhrobinsystems)
- LinkedIn: [https://linkedin.com/in/dhrobin](https://linkedin.com/in/dhrobin)
- Portfolio: [https://behance.net/dhrobinsystems](https://behance.net/dhrobinsystems)
- Contact: [robin@dhrobinsystems.com](mailto:robin@dhrobinsystems.com)

---

## ⚠️ Disclaimer & Liability Limitation

Use at your own risk. The code, workflows, and scripts provided in this repository (`n8n-hubspot-field-level-pii-encryption-redaction-proxy`) are for educational and architectural demonstration purposes.

- **No Liability:** The author and dhRobin Systems assume no responsibility or liability for any direct, indirect, incidental, or consequential damages resulting from the use, misuse, or deployment of these scripts and workflows.
- **CRM Data, Lead Routing & Alerting Risks:** CRM automation carries inherent risks. Misconfigured filters, incorrect property mappings, bad API calls, or aggressive polling can produce wrong SLA alerts, reassign lead ownership to the wrong people, overwrite CRM data, exhaust API rate limits, flood Slack channels, or cause leads to be missed or mis-routed. Always verify write/mutation behavior and test safely before running against live records.
- **User Responsibility:** You are solely responsible for compliance with applicable laws, regulations, and contracts, including data-protection and privacy rules (such as GDPR, CCPA, and CASL), employment and workplace-monitoring rules that may apply to rep-level performance reporting, API rate limits, and the terms of service of HubSpot, Slack, n8n, and any other provider you connect. You are also solely responsible for proper testing in a safe/staging environment before connecting any scripts to production environments, live CRM data, or live notification channels.

Full text: [DISCLAIMER.md](DISCLAIMER.md) · Licensed under the MIT License.

---

## License

MIT © 2026 dhRobin Systems · Provided as-is, see the disclaimer.
