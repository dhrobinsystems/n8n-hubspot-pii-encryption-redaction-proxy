# Changelog

All notable changes to `n8n-hubspot-field-level-pii-encryption-redaction-proxy` will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [v1.0.0] - 2026-11-28

### Added
- **Inbound Compliance Proxy Webhook (`workflow.json`):** Added `POST /webhook/pii-intake-proxy` entry point with synchronous HTTP response handling (`200`, `400`, `401`, `502`, `503`).
- **Fail-Closed Validation & Auth Gate:** Implemented constant-time shared secret validation (`crypto.timingSafeEqual`) and strict 256-bit hex key verification (`FAIL_CLOSED_ON_CRYPTO_ERROR=true`).
- **Field-Level AES-256-GCM Encryption & Masking:** Added authenticated encryption bound with record-specific Additional Authenticated Data (`key_version:field_name:email`), format-preserving masks for SSN/EIN/DOB, length-annotated redaction markers for PHI/legal intake narratives, and explicit cleartext purging before CRM routing.
- **Deterministic HMAC-SHA256 Tokenization:** Added peppered HMAC-SHA256 lookup token generation for SSN and EIN fields to support duplicate detection in HubSpot without storing raw identifiers.
- **Sandbox Dry-Run Gate:** Added `SANDBOX_MODE=true` default gate to prevent accidental mutations against live HubSpot portals during deployment.
- **Immutable Audit Sink & Slack Escalation:** Added SHA-256 integrity-sealed audit event dispatching to external SIEM/WORM endpoints and zero-PII Slack failure notifications.
- **Documentation & Governance Suite:** Added comprehensive `README.md`, `DISCLAIMER.md`, `LICENSE` (MIT), `.env.example`, `.gitignore`, and `examples/sample-output.md`.