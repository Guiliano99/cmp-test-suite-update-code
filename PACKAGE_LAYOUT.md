<!--
SPDX-FileCopyrightText: Copyright 2026 Siemens AG

SPDX-License-Identifier: Apache-2.0
-->

# Package Layout

This document summarizes the target multi-package layout, dependency direction,
constraints, and requirements for splitting shared PKIX and cryptographic logic
out of `cmp-test-suite`.

## Dependency Overview

```mermaid
flowchart TD
    KU["keyutils-py (L0: keys, alg IDs, crypto ops; no robot)"]
    PU["pkixutils-py (ASN.1, X.509, CSR, CMS, OCSP, crypto facade; no robot / no direct cryptography)"]
    CA["pkixca-py (shared CA / reference CA)"]
    XV["x509verbose-testing (reusable CA-issuing / verbose X.509 tests via adapter keyword)"]
    CMP["cmp-test-suite (CMP protocol, Mock CA integration, RF suites)"]
    OTH["Other protocol suites (OCSP / CMS / EST / ACME / CMC)"]

    PU --> KU
    CA --> PU
    CA --> KU
    CMP --> PU
    CMP --> KU
    CMP -.->|"adapter keyword (planned)"| XV
    OTH --> PU
    OTH --> CA
    OTH -.->|"adapter keyword (planned)"| XV
```

## Package Constraints and Requirements

| Package | Role & Ownership | Constraints & Requirements |
|---|---|---|
| **`keyutils-py` (`keyutils_py`)** | L0 cryptography and key layer: reusable key algorithms, key wrapper classes (single source of truth), generation/loading/serialization, algorithm identifiers, and low-level cryptographic operations (e.g. LMS/HSS, FrodoKEM, hybrid/composite, KARI/KDF, hash lookup). | Must not import `robot` (Robot Framework). Must be the canonical source of wrapper key classes to avoid `isinstance` identity mismatches. `[pq]` git-URL dependency currently blocks PyPI publishing; `no-liboqs` fallback contract must be explicitly defined. |
| **`pkixutils-py` (`pkixutils`)** | Generic PKIX/ASN.1 layer: X.509, CSR, Name/GeneralName, CMS, OCSP helpers, and `pkixutils.crypto` facade over `keyutils-py`. | Must not import `robot`. Intended to avoid direct `cryptography` imports (enforced via `[tool.pkix-devtools.import-boundaries]`). Currently a private repository (requires deploy-key access or public visibility before upstream `cmp-test-suite` CI can depend on it). |
| **`pkixca-py` (`pkixca`)** | Shared reference CA / certificate-issuance logic reused across protocol test suites (e.g. EST). | Separate private repository (`Guiliano99/pkixca-py`); depends on `pkixutils-py` and `keyutils-py`. Downstream CI requires read-only deploy-key access while private. |
| **`x509verbose-testing`** | Reusable CA-issuing and verbose X.509 certificate compliance tests shared across protocol test suites. | Intended as a separate public repository wired into protocol suites (CMP, EST, ACME, CMC, etc.) via an adapter keyword. |
| **`cmp-test-suite`** | CMP-specific layer: protocol policy, CMP message construction and validation, Mock CA integration, fixtures, and Robot Framework test suites. | Keeps CMP-only logic (~360 functions). Defects in shared code owned by or migrating to `pkixutils-py` / `keyutils-py` are fixed in those packages rather than upstream `cmp-test-suite` (DEC-01), except temporary `pq_logic/hybrid_sig` fixes until `pkixutils` slice S4 exists (DEC-02). |

## Cross-Cutting Rules

- **No Robot Framework in shared libraries:** Neither `keyutils-py` nor `pkixutils-py` may import `robot`.
- **Import boundaries:** Cryptographic primitives live in `keyutils-py`; `pkixutils-py` exposes a `pkixutils.crypto` facade rather than importing `cryptography` directly.
- **Single-source key types:** `cmp-test-suite` should consume wrapper key types from `keyutils-py` rather than maintaining duplicate class hierarchies.
- **Upstream CI readiness:** Any `cmp-test-suite` PR adding a `pkixutils-py` or `keyutils-py` dependency must use pinned, upstream-CI-accessible releases or immutable commits (no floating branch pins or `file://` URLs).
