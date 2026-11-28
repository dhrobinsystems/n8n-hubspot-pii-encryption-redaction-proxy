```markdown
# Disclaimer & Limitation of Liability

**Repository:** `n8n-hubspot-field-level-pii-encryption-redaction-proxy`  
**Maintainer:** dhRobin Systems ([https://dhrobinsystems.com](https://dhrobinsystems.com))

---

## 1. Educational & Architectural Reference Purpose

Use at your own risk. All n8n workflow definitions (`workflow.json`), inline JavaScript cryptographic routines, configuration templates, and documentation in this repository are provided strictly for educational, architectural demonstration, and engineering reference purposes. Nothing in this repository constitutes legal, regulatory, compliance, HIPAA, PCI-DSS, or cybersecurity certification advice.

## 2. No Warranty & No Liability

To the maximum extent permitted by applicable law, the author and dhRobin Systems provide this software **"AS IS"** and **"AS AVAILABLE"**, without warranties of any kind, whether express, implied, or statutory, including but not limited to implied warranties of merchantability, fitness for a particular purpose, data security, non-infringement, or uninterrupted operation.

In no event shall the author or dhRobin Systems be held liable for any direct, indirect, incidental, special, exemplary, punitive, or consequential damages—including, without limitation, unauthorized disclosure of Personally Identifiable Information (PII) or Protected Health Information (PHI), loss of encryption keys, data corruption, CRM record overwrites, regulatory fines, audit failures, business interruption, or loss of profits—arising out of or in any way connected with the use, misuse, modification, or deployment of these workflows and scripts.

## 3. Cryptographic & Key Management Risks

Field-level encryption (`AES-256-GCM`) and deterministic HMAC-SHA256 tokenization depend entirely on proper secret generation, key rotation, hardware/KMS protection, and host runtime isolation:

- **n8n Execution History:** Depending on your n8n instance configuration (`EXECUTIONS_DATA_SAVE_ON_SUCCESS`, `EXECUTIONS_DATA_SAVE_ON_ERROR`), webhook input payloads may be persisted by n8n's internal database prior to node-level redaction. You are solely responsible for configuring n8n execution pruning, database encryption-at-rest, and memory sanitization policies to prevent cleartext retention in n8n's execution logs.
- **Key Loss & Rotation:** Loss of `PII_ENCRYPTION_KEY_HEX` renders encrypted ciphertexts permanently unrecoverable. Exposure of `PII_ENCRYPTION_KEY_HEX` or `PII_HMAC_PEPPER_HEX` compromises confidentiality and lookup token resistance.
- **Ciphertext Storage:** This workflow generates `encrypted_vault_envelope` objects in memory for forwarding to an isolated secrets/vault datastore; you must explicitly wire and secure any long-term vault persistence according to your organization's security architecture.

## 4. CRM Data, Lead Routing & Alerting Risks

CRM automation carries inherent operational risks. Misconfigured property mappings, malformed webhook payloads, disabled fail-closed gates, bad API calls, or aggressive retries can overwrite HubSpot contact properties, exhaust HubSpot API rate limits, drop audit events, flood Slack channels, or disrupt downstream lead routing. Always keep `SANDBOX_MODE=true` during initial setup and validate behavior against synthetic test records (`zzz_TEST_`) before connecting to live production systems.

## 5. Sole User Responsibility & Regulatory Compliance

You are solely responsible for:

1. Reviewing and auditing all code and n8n node configurations with qualified legal, privacy, and information security counsel prior to handling real personal, financial, medical, or legal data.
2. Ensuring full compliance with all applicable laws, industry frameworks, and contractual obligations, including **GDPR**, **CCPA/CPRA**, **HIPAA/HITECH**, **GLBA**, **PIPEDA**, **CASL**, state breach-notification statutes, and Business Associate Agreements (BAAs).
3. Verifying that your n8n hosting environment, HubSpot tier/contracts, SIEM/audit sink, and Slack workspace meet the regulatory standards required for your data classification.
4. Adhering to the API rate limits, acceptable use policies, and terms of service of HubSpot, Slack, n8n, and all connected infrastructure providers.