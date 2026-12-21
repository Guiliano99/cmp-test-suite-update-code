<!--
SPDX-FileCopyrightText: Copyright 2025 Siemens AG

SPDX-License-Identifier: Apache-2.0
-->

# Test Coverage

## Table of Contents

- [Test Coverage Client](#test-coverage-client)
  - [RFC 9483 LwCMP](#rfc-9483-lwcmp)
    - [PKIHeader Section 3.1](#pkiheader-section-31)
    - [PKIProtection Section 3.2](#pkiprotection-section-32)
    - [3.3 Section Handling `extraCerts`](#33-section-handling-extracerts)
    - [3.5 Section Generic `PKIMessage` Validation](#35-section-generic-pkimessage-validation)
    - [3.6 Section Error Handling](#36-section-error-handling)
    - [Certificate Request Validation (Section 4.1-4.1.4)](#certificate-request-validation-section-41-414)
  - [Individual Test Cases](#individual-test-cases)
  - [Section 4.1.1](#section-411)
  - [Section 4.1.4](#section-414)
    - [Section 4.1.5 MAC-Based Enrollment](#section-415-mac-based-enrollment)
  - [Enrollment Scenarios](#enrollment-scenarios)
  - [Section 4.1.6](#section-416)
    - [Section 4.1.6.1](#section-4161-key-transport-ktri)
    - [Section 4.1.6.2](#section-4162-key-agreement-kari)
    - [Section 4.1.6.3](#section-4163-password-based-encryption-pwri)
- [Certificate Confirmation and PKI Confirmation Test Coverage](#certificate-confirmation-and-pki-confirmation-test-coverage)
  - [RFC 9483 Section 4.2 Revocation Coverage](#rfc-9483-section-42-revocation-coverage)
  - [Coverage Section 4.3](#coverage-section-43)
  - [Coverage Section 4.4](#coverage-section-44)
  - [Coverage Section 6](#coverage-section-6)

# Test Coverage Client

## RFC 9483 LwCMP

> **Note**: The client tests run a CMP client (by default `openssl cmp`) against the Mock CA. They check the exit
> code, the client output and the certificate file, but do not inspect the PKIMessages.

### PKIHeader Section 3.1

| Header field        | Validation checks covered | Body types **covered** | Body types **missing**                   | Files |
| ------------------- | ------------------------- | ---------------------- | ---------------------------------------- | ----- |
| **pvno**            | —                         | —                      | `ir`, `cr`, `kur`, `p10cr`, `rr`, `genm` | —     |
| **sender**          | —                         | —                      | `ir`, `cr`, `kur`, `p10cr`, `rr`, `genm` | —     |
| **senderKID**       | —                         | —                      | `ir`, `cr`, `kur`, `p10cr`, `rr`, `genm` | —     |
| **recipient**       | —                         | —                      | `ir`, `cr`, `kur`, `p10cr`, `rr`, `genm` | —     |
| **transactionID**   | —                         | —                      | `ir`, `cr`, `kur`, `p10cr`, `rr`, `genm` | —     |
| **senderNonce**     | —                         | —                      | `ir`, `cr`, `kur`, `p10cr`, `rr`, `genm` | —     |
| **recipNonce**      | —                         | —                      | `ir`, `cr`, `kur`, `p10cr`, `rr`, `genm` | —     |
| **implicitConfirm** | —                         | —                      | `ir`, `cr`, `kur`, `p10cr`               | —     |

______________________________________________________________________

### PKIProtection Section 3.2

| Check area                                   | Validation checks covered                         | File                                 |
| -------------------------------------------- | ------------------------------------------------- | ------------------------------------ |
| Missing protection                           | • An unprotected `p10cr` ends with a client error | `client_tests/cmp_tests_jinja.robot` |
| Same protection kind for the whole operation | —                                                 | —                                    |

______________________________________________________________________

### 3.3 Section Handling `extraCerts`

| Check area                              | Validation checks covered | File |
| --------------------------------------- | ------------------------- | ---- |
| Certificate chain in `extraCerts`       | —                         | —    |
| Self-signed certificate in `extraCerts` | —                         | —    |

______________________________________________________________________

### 3.5 Section Generic `PKIMessage` Validation

| Check area                                        | Validation checks covered                                | File                                 |
| ------------------------------------------------- | -------------------------------------------------------- | ------------------------------------ |
| Invalid response protection                       | • The client fails on an `ir` with a wrong shared secret | `client_tests/cmp_tests_jinja.robot` |
| Invalid response header, nonce, sender or body    | —                                                        | —                                    |
| Protection certificate without `digitalSignature` | —                                                        | —                                    |

______________________________________________________________________

### 3.6 Section Error Handling

| Check area                                      | Validation checks covered | File |
| ----------------------------------------------- | ------------------------- | ---- |
| New transaction after `transactionIdInUse`      | —                         | —    |
| Resend after `systemUnavail` or `systemFailure` | —                         | —    |

______________________________________________________________________

### Certificate Request Validation (Section 4.1-4.1.4)

| Covered Scenario                       | Body Types Covered | Body Types Missing         | File                                 |
| -------------------------------------- | ------------------ | -------------------------- | ------------------------------------ |
| Successful MAC-protected enrollment    | `ir`, `p10cr`      | `cr`                       | `client_tests/cmp_tests_jinja.robot` |
| Successful SIG-protected enrollment    | —                  | `ir`, `cr`, `kur`, `p10cr` | —                                    |
| Wrong shared secret                    | `ir`               | `cr`, `p10cr`              | `client_tests/cmp_tests_jinja.robot` |
| Unprotected request                    | `p10cr`            | `ir`, `cr`, `kur`          | `client_tests/cmp_tests_jinja.robot` |
| Missing input rejected by the client   | `p10cr`            | `ir`, `cr`, `kur`          | `client_tests/cmp_tests_jinja.robot` |
| Certificate for a different public key | —                  | `ir`, `cr`, `kur`, `p10cr` | —                                    |
| MAC-protected key update rejected      | —                  | `kur`                      | —                                    |

## Individual Test Cases

## Section 4.1.1

| Test Case                                | File                                 |
| ---------------------------------------- | ------------------------------------ |
| IR 01 - Valid IR CMP Request Should Pass | `client_tests/cmp_tests_jinja.robot` |

## Section 4.1.4

| Test Case                                        | File                                 |
| ------------------------------------------------ | ------------------------------------ |
| P10CR 01 - P10CR Unprotected Request Should Fail | `client_tests/cmp_tests_jinja.robot` |
| P10CR 02 - P10CR With Missing CSR Should Fail    | `client_tests/cmp_tests_jinja.robot` |
| P10CR 03 - Valid P10CR With CSR Should Pass      | `client_tests/cmp_tests_jinja.robot` |

### Section 4.1.5 MAC-Based Enrollment

| MAC Algorithm                    | Validation Checks      | Body Types Covered | Specification Reference | Test File                            |
| -------------------------------- | ---------------------- | ------------------ | ----------------------- | ------------------------------------ |
| **PBM**                          | Valid MAC, Invalid MAC | `ir`, `p10cr`      | RFC 9481                | `client_tests/cmp_tests_jinja.robot` |
| **PBMAC1**                       | —                      | —                  | RFC 9481                | —                                    |
| **HMAC**, **KMAC**, **AES-GMAC** | —                      | —                  | RFC 9481, RFC 9688      | —                                    |

| Test Case                                        | File                                 |
| ------------------------------------------------ | ------------------------------------ |
| IR 02 - IR Request With Wrong Secret Should Fail | `client_tests/cmp_tests_jinja.robot` |

______________________________________________________________________

## Enrollment Scenarios

| Test Case                                 | RFC 9483 Section | Test File                            |
| ----------------------------------------- | ---------------- | ------------------------------------ |
| Client enrolls with a MAC-protected IR    | 4.1.1            | `client_tests/cmp_tests_jinja.robot` |
| Client enrolls with a MAC-protected P10CR | 4.1.4            | `client_tests/cmp_tests_jinja.robot` |

## Section 4.1.6

### Section 4.1.6.1 Key Transport (KTRI)

| Covered Scenario                                  | Body Types Covered | Body Types Missing | File |
| ------------------------------------------------- | ------------------ | ------------------ | ---- |
| Decrypt the centrally generated key with KTRI     | —                  | `ir`, `cr`, `kur`  | —    |
| Check that the signer is allowed to generate keys | —                  | `ir`, `cr`, `kur`  | —    |

### Section 4.1.6.2 Key Agreement (KARI)

| Covered Scenario                              | Body Types Covered | Body Types Missing | File |
| --------------------------------------------- | ------------------ | ------------------ | ---- |
| Decrypt the centrally generated key with KARI | —                  | `ir`, `cr`, `kur`  | —    |

### Section 4.1.6.3 Password-Based Encryption (PWRI)

| Covered Scenario                              | Body Types Covered | Body Types Missing | File |
| --------------------------------------------- | ------------------ | ------------------ | ---- |
| Decrypt the centrally generated key with PWRI | —                  | `ir`, `cr`         | —    |

## Certificate Confirmation and PKI Confirmation Test Coverage

| Check Area                           | Validation Checks Covered | Body Types *covered* | Files |
| ------------------------------------ | ------------------------- | -------------------- | ----- |
| `certConf` without `implicitConfirm` | —                         | —                    | —     |
| No `certConf` with `implicitConfirm` | —                         | —                    | —     |
| Validation of the received `pkiconf` | —                         | —                    | —     |

______________________________________________________________________

## RFC 9483 Section 4.2 Revocation Coverage

| Check                                             | Validation checks covered | Body types **covered** | Body types missing | Files |
| ------------------------------------------------- | ------------------------- | ---------------------- | ------------------ | ----- |
| Signed with the certificate that is to be revoked | —                         | —                      | `rr`               | —     |
| `CRLReason` extension                             | —                         | —                      | `rr`               | —     |
| Rejected revocation                               | —                         | —                      | `rr`               | —     |

______________________________________________________________________

## Coverage Section 4.3

| Section                                | Validation Checks Covered | Body Type | Files |
| -------------------------------------- | ------------------------- | --------- | ----- |
| **4.3.1** Get CA Certificates          | —                         | `genm`    | —     |
| **4.3.2** Root CA Certificate Update   | —                         | `genm`    | —     |
| **4.3.3** Certificate Request Template | —                         | `genm`    | —     |
| **4.3.4** Current CRL and CRL Updates  | —                         | `genm`    | —     |

______________________________________________________________________

## Coverage Section 4.4

| Check area                  | Validation checks covered | File |
| --------------------------- | ------------------------- | ---- |
| Poll for a delayed response | —                         | —    |

______________________________________________________________________

## Coverage Section 6

| Check area                              | Validation checks covered       | File                                 |
| --------------------------------------- | ------------------------------- | ------------------------------------ |
| HTTP transfer                           | • The enrollment tests use HTTP | `client_tests/cmp_tests_jinja.robot` |
| CoAP, piggybacking and offline transfer | —                               | —                                    |
