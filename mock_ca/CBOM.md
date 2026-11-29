<!--
SPDX-FileCopyrightText: Copyright 2026 Siemens AG

SPDX-License-Identifier: Apache-2.0
-->

# MockCA Cryptography Bill of Materials (CBOM)

MockCA generates **CycloneDX 1.7 (ECMA-424)** Cryptography Bills of Materials covering classical, post-quantum (PQC), and hybrid CMP constructions across all four CycloneDX cryptographic asset types (`algorithm`, `certificate`, `protocol`, `related-crypto-material`).

## Quick Start

Install the optional `cbom` extra (`cyclonedx-python-lib[validation]`):

```bash
uv sync --extra cbom --extra pq
```

Generate and strictly validate `mock_ca_cbom.cdx.json`:

```bash
make generate-cbom
# or active-only / custom output:
make generate-cbom CBOM_MODE=active CBOM_OUTPUT=mock_ca_active_cbom.cdx.json
# alias:
make cbom-mock-ca
# or directly:
PYTHONPATH=./resources python3 scripts/generate_mock_ca_cbom.py --mode full --validate -o mock_ca_cbom.cdx.json
```

Use `--mode active` to emit only operational certificates, keys, and runtime-exercised algorithms, or `--no-handler` for offline fixture + catalog generation without instantiating `CAHandler`.

## Live Endpoint (`GET /cbom`)

When MockCA is running (`make start-mock-ca`), query its live CBOM reflecting active operational keys, issued/revoked certificate states, and runtime-exercised endpoints and algorithms:

```bash
curl -s "http://127.0.0.1:5000/cbom?mode=active&validate=true"
```

- Returns `application/vnd.cyclonedx+json` (HTTP `200`).
- Returns HTTP `501` with installation instructions if the optional `cbom` dependency is not installed.

## Layered CBOM Workflow & External Tool Merging

Static scanners do not cover every component in `mock_ca/` and `pq_logic/`:
- **`sonar-cryptography` / `cbomkit-action`**: Captures Python `pyca/cryptography` calls statically, but lacks AST rules for `liboqs-python` and `pq_logic/` composite wrappers.
- **`cbomkit-theia`**: Scans X.509 PEM files and container images, but skips newer PQC/hybrid OIDs such as ML-DSA or X-Wing (tracked upstream in `cbomkit-theia` issues #227 and #235). `mock_ca/cbom/artifact_scanner.py` closes this gap using `pyasn1` + `pq_logic` OID mappings without ever serializing private keys or pre-shared secrets.
- **`uv export` / `cdxgen` / `tracebom`**: Captures full Python dependency SBOMs and runtime traces.

You can merge external CycloneDX JSON outputs into the MockCA CBOM with deduplication and preserved dependency edges:

```bash
PYTHONPATH=./resources python3 scripts/generate_mock_ca_cbom.py \
  --mode full \
  --merge-bom sbom.cdx.json \
  --merge-bom theia-cbom.cdx.json \
  --validate \
  -o mock_ca_cbom.cdx.json
```

## `bom-ref` Naming & Graph Structure

- **Application**: `app:siemens-cmp-mock-ca`
- **Software libraries**: `pkg:pypi/...`, `pkg:generic/openssl`, `pkg:generic/cmp-test-suite-pq-logic`
- **Protocols (`assetType: protocol`)**: `proto:cmp-v2-v3:issuing`, `proto:cmp-hybrid:{chameleon,catalyst,multi-auth,related-cert,cert-discovery}`, `proto:ocsp:v1`, `proto:crl-http:v2`
- **Algorithms (`assetType: algorithm`)**: `alg:<name>` with CycloneDX 1.7 `algorithmFamily` and `ellipticCurve` registries; hybrid mechanisms (X-Wing, Composite Sig, Composite KEM, Chempat) use `primitive: "combiner"` with `dependsOn` edges pointing to their PQ, classical, and hash/KDF components.
- **Certificates (`assetType: certificate`)**: `cert:<role>:<sha256-12>` with `serialNumber`, SHA-256 `fingerprint`, NIST SP 800-57 `certificateState`, `signatureAlgorithmRef`, and `subjectPublicKeyRef`.
- **Keys & secrets (`assetType: related-crypto-material`)**: `key:pub:...`, `key:priv:...`, and `secret:cmp-preshared-mac` (metadata only — secret values and private key bytes are never emitted).
