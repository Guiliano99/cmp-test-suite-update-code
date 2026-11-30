<!--
SPDX-FileCopyrightText: Copyright 2026 Siemens AG

SPDX-License-Identifier: Apache-2.0
-->

# Open issues of the CMP test suite

Take one entry, make one small pull request, and touch only the files that its scope names. The original audit used `upstream/main` at `a35b1f79`; historical locations and results stay pinned to their stated commits. Check them again before starting work. Entries with route `CMP PR` can be started unless their scope names a prerequisite. Entries with route `needs user decision` wait for the named decision. Entries with route `pkixutils` get no change in this repository. Update the entry (status, pull request number) when the work is merged.

Words used in the entries:

- Evidence: `VERIFIED` = a run or a direct measurement on the named commit; the entry says how. `READ` = the code or text was read, not run. `CLAIMED` = only the source says so.
- "audit probe" = a small script run on 2026-11-24 against an export of `upstream/main` with the pinned package versions. Mock CA probes used the Flask test client in one process, without a network port. No Robot suite was run against a Mock CA or a real CA for this file, except the runs named in an entry.
- "Port commit X" = the fix exists on a branch that is based on the keyutils migration. `git cherry-pick` may conflict; then re-create the change by hand on `upstream/main`, with the regression test, and without imports of `keyutils_py`. The commits of `extract-shared-packages` are contained in the fork branch `origin/use-pkixutils-cms`. `shared-crypto` and `worktree-key-usage-fuzz` exist only locally.
- "Mock CA run" = `make start-mock-ca` in one shell, `make test env=mock_ca` in another, and a comparison of the per-test results with a run on the base commit.
- All routes obey these rules: no masking of logged secrets, no test of a Docker image, no duplicated tests, tests cite RFC section and quote (`CONTRIBUTING.md`).
- RFC sections were checked against the RFC texts of 9483, 9810, 9811, 9763, 5280, 6960, 5652, 5753, 4211 and the errata list. Others say "section not verified".

Source labels: "defect search 2026-11-25" = finders per algorithm or protocol area on a35b1f79, each finding refuted or confirmed by an RFC lens and an independent reproduction (2026-11-25/26), entries re-checked with a fresh probe on 2026-11-26; "step3" = report, per-group results, specs and decisions of the bug-fix round (BUG-1 to BUG-29); "layout plan" = issue catalogue of the package split plan; "step4 map", "step4 H1", "step4 static bind check" = reports of the crypto switch; "csr-names" = defect list D1 to D26; "key-usage-rf", "keyutils-types", "shared-packages", "cms-suite", "csr-slice", "openssl-pbm" = working notes; "TODO_TESTS" = untracked checklist; "lwcmp client work" = uncommitted client worktree; "hermes 2026-10-30" = agent setup audit; "session 2026-11-24" = candidates of the day; "audit 2026-11-24" = found while writing this file; "in-code TODO" = comments at `upstream/main`.

## Decisions for the user

- **DEC-01**: DECIDED 2026-11-25 by the user: option B, keep the rule of 2026-11-24. Defects of code that pkixutils or keyutils-py has or gets are fixed only there. The fixes written on `extract-shared-packages` for CMP-025, CMP-036, CMP-037, CMP-038, CMP-040, CMP-041, CMP-042 and CMP-043 are not sent upstream as CMP pull requests; they and their tests are the source for the port. CMP-048 gets no extra CMP fix. The commits stay on their branches (all are in `origin/use-pkixutils-cms`), so a pull request of a whole branch would carry them (see DEC-03). Measured 2026-11-25 on upstream/main a35b1f79: 2b56ade8 (CMP-025), fe7c9ab4 (CMP-036), fa8da1ad (CMP-037), c700df0b (CMP-038), 35cd7b53 (CMP-040), a530242c and 2e6475de (CMP-041) apply cleanly, their tests fail without and pass with the fix. c419d92e, 0df50527, c13e06f3 conflict in test files on their own (they follow the commit before them); 2ce12af8 (CMP-042) and 96009416 (CMP-043) need a port by hand. No pkixutils branch has a counterpart of these functions yet. The keyword of CMP-038 is used by no Robot suite.
- **DEC-02**: Open upstream pull requests of another contributor change shared code: #84, #86, #87, #92, #112, #116, and #32. Leave them and repeat the fix in pkixutils, or comment there? Also: is `pq_logic/hybrid_sig` still open for CMP work (CMP-117)? Second question DECIDED 2026-11-27 by the user: yes, `pq_logic/hybrid_sig` stays open for CMP fixes until pkixutils slice S4 exists (port later); first question still open.
- **DEC-03**: How to send the work of `remove-host-frodokem`, `extract-shared-packages` and `shared-crypto` upstream (CMP-115)? One option is what this file assumes: port single fixes onto `upstream/main` now. `use-pkixutils-cms` (CMP-044) also waits until the pkixutils repository can be read by upstream CI.
- **DEC-04**: Generated keyUsage suite (CMP-077): take it with the dependency on the private fuzzing project, publish the vectors first, or leave it out? Delete the stub `tests/ca_issuing_test_cases.tests` and its generator?
- **DEC-05**: Shall the suite trust the root certificate that the server under test delivers (CMP-058)? Options: never, only for a MAC-protected first enrolment, or as today but limited to one run.
- **DEC-06**: Shall the Mock CA apply the extensions of a PKCS#10 request (CMP-016)? `include_csr_extensions=False` is there since the first version, the readme says otherwise.
- **DEC-07**: KEMBASEDMAC reuse (CMP-066): remove the test, or change it so that the second use is a new operation with a new transactionID?
- **DEC-08**: Uncommitted work: which copy of the pvno and header suite is the source (CMP-070), may the client worktree be committed in parts (CMP-093, CMP-068), and what happens to the shim and the untracked files (CMP-113)?
- **DEC-09**: May the default `sender` and `recipient` forms become directoryName (CMP-034)? Many Robot tests rely on the present form.
- **DEC-10**: Do pure X.509 checks of issued certificates (SKI and AKI) belong in this suite (CMP-076)?
- **DEC-11**: Open the pull request of `update-dependencies` (CMP-098, CMP-100, parts of CMP-104)? The branch is pushed to the fork.
- **DEC-12**: GitLab pipeline: update or delete (CMP-103)?
- **DEC-13**: Default environment: `local`, `mock_ca` or `cloudpki` (CMP-110)?
- **DEC-14**: Semgrep files: pull request or local only (CMP-114)?
- **DEC-15**: Old fork branches with unmerged commits (remote attestation, RFC 9883, other certificate formats, key strength, SBOM, release pipeline, key export, minimal profile and others): keep, rebase or close? CMP-119 is one of them.

## Index

| ID | Title | Type | Severity | Evidence | Status | Route |
|---|---|---|---|---|---|---|
| CMP-001 | Mock CA accepts a revocation request from any signer | security | high | VERIFIED | open | CMP PR |
| CMP-002 | Mock CA signs CMP messages with a certificate without digitalSignature | bug | high | VERIFIED | fixed on branch origin/FixRootCAKU | CMP PR |
| CMP-003 | Revoked certificates are missing from /crl and their keys can be reused | bug | high | VERIFIED | fixed on branch extract-shared-packages | CMP PR |
| CMP-004 | OCSP: no `unknown` status, and the issuer hashes are not compared | bug | medium | VERIFIED | partly fixed on branch extract-shared-packages | CMP PR |
| CMP-005 | Issued certificates carry the CRL-only IssuingDistributionPoint extension | bug | medium | VERIFIED | fixed on branch extract-shared-packages (bcc65bd9) | CMP PR |
| CMP-006 | Hybrid routes ignore the result of the revocation check | bug | medium | READ | partly fixed on branch extract-shared-packages | CMP PR |
| CMP-007 | Rejected revocation entries lose their own failInfo and details | bug | low | READ | partly fixed on branch extract-shared-packages | CMP PR |
| CMP-008 | GET routes answer errors with an HTML 500 and /cert has the wrong media type | bug | low | VERIFIED | partly fixed on branch extract-shared-packages | CMP PR |
| CMP-009 | Hybrid routes answer an undecodable body with an HTML 500 | bug | medium | VERIFIED | fixed on branch extract-shared-packages (e6d8a260) | CMP PR |
| CMP-010 | Mock CA error responses always have pvno 2 | bug | high | VERIFIED | fixed on branch origin/fix/mockca-error-pvno (18baa41d), no PR yet | CMP PR |
| CMP-011 | pvno 1 is checked differently per message type | bug | medium | VERIFIED | fixed on branch origin/fix/mockca-pvno-gate (8f4420b0), no PR yet | CMP PR |
| CMP-012 | A DH-based-MAC `rr` can never be verified | bug | low | READ | fixed on branch extract-shared-packages | CMP PR |
| CMP-013 | Inner requests of nested messages skip the compromised-key check | bug | medium | READ | open | CMP PR |
| CMP-014 | Cross-certification body is spelled `crr` instead of `ccr` | bug | high | VERIFIED | fixed on branch extract-shared-packages (7b39b6cb) | CMP PR |
| CMP-015 | Error text of `transactionIdInUse` is empty | bug | low | VERIFIED | open | CMP PR |
| CMP-016 | Extensions of a PKCS#10 request are dropped | bug | medium | VERIFIED | open | needs user decision |
| CMP-017 | Wrong or malformed keyUsage in a CertTemplate is issued | bug | medium | VERIFIED | open | CMP PR |
| CMP-018 | Nested responses: wrong secret for KEM, nested list for DH | bug | low | READ | open | CMP PR |
| CMP-019 | Logging calls have arguments but no placeholder | bug | low | VERIFIED | fixed on branch extract-shared-packages (8a6b1f63) | CMP PR |
| CMP-020 | The Mock CA always runs the Flask debugger, also in the container | security | medium | READ | open | CMP PR |
| CMP-021 | CAHandler ignores its use_openssl setting; dead configuration | bug | low | READ | partly fixed on branch extract-shared-packages | CMP PR |
| CMP-022 | The Mock CA certificates in the repository expire on 2027-03-08 | bug | medium | VERIFIED | open | CMP PR |
| CMP-023 | Production code imports the unit test package | bug | medium | VERIFIED | fixed on branch extract-shared-packages | CMP PR |
| CMP-024 | Delayed delivery is not supported by the Mock CA | todo | low | READ | open | CMP PR |
| CMP-025 | Only the POP of the first CertReqMsg is verified; p10cr POP raises KeyError | bug | high | VERIFIED | fixed on branch extract-shared-packages | pkixutils |
| CMP-026 | Request builders ignore unknown arguments | bug | high | VERIFIED | partly fixed on branch extract-shared-packages | CMP PR |
| CMP-027 | `Build Cr From CSR` ignores bad_pop | bug | medium | VERIFIED | open | CMP PR |
| CMP-028 | `Validate certReqId` is registered twice | bug | low | VERIFIED | fixed on branch extract-shared-packages (7318b3f7) | CMP PR |
| CMP-029 | Exception classes declare wrong failInfo bits and split strings | bug | low | VERIFIED | fixed on branch extract-shared-packages | CMP PR |
| CMP-030 | Catalyst request with bad_pop can have a valid POP | bug | medium | READ | fixed on branch extract-shared-packages (dee6b91a) | CMP PR |
| CMP-031 | Composite signature protection: verify fails and PSS defaults differ | bug | medium | VERIFIED | open | CMP PR |
| CMP-032 | A POPO with the wrong key type gives systemFailure instead of badPOP | bug | medium | VERIFIED | open | pkixutils |
| CMP-033 | prepare_cert_req_msg ignores ra_verified for KEM keys and builds no POPO for DH | bug | low | VERIFIED | open | pkixutils |
| CMP-034 | DistributionPointName and header names are written as rfc822Name | bug | low | VERIFIED | open | needs user decision |
| CMP-035 | Dead code in CMP-only modules | todo | low | VERIFIED | partly fixed on branch extract-shared-packages | CMP PR |
| CMP-036 | is_ca_cert returns True for cA FALSE | bug | high | VERIFIED | fixed on branch extract-shared-packages (fe7c9ab4) | pkixutils |
| CMP-037 | verify_ca_basic_constraints has wrong pathLenConstraint rules | bug | medium | VERIFIED | partly fixed on branch extract-shared-packages | pkixutils |
| CMP-038 | The migration keyUsage check rejects every PQ signature certificate with keyUsage | bug | medium | VERIFIED | fixed on branch extract-shared-packages (c700df0b) | pkixutils |
| CMP-039 | Cross-certificate key identifiers are compared the wrong way | bug | medium | VERIFIED | open | pkixutils |
| CMP-040 | OpenSSL chain verification shares one temporary directory | bug | medium | READ | fixed on branch extract-shared-packages | pkixutils |
| CMP-041 | POPO builders: OID branch raises, default choice differs | bug | medium | VERIFIED | fixed on branch extract-shared-packages | pkixutils |
| CMP-042 | ECC-CMS-SharedInfo carries the KEK length in octets | bug | medium | VERIFIED | fixed on branch extract-shared-packages | pkixutils |
| CMP-043 | modify_random_str ignores index 0 and may change only the case | bug | low | VERIFIED | fixed on branch extract-shared-packages (96009416) | pkixutils |
| CMP-044 | KGA SignedData is signed over the wrong bytes | bug | high | READ | fixed on branch origin/use-pkixutils-cms | pkixutils |
| CMP-045 | recipientInfos index is ignored; KARI KDF hash is fixed to SHA-256 | bug | medium | READ | fixed on branch shared-crypto | pkixutils |
| CMP-046 | RSA-KEM, HKDF-SHA3, PBKDF2, OAEP, PSS-SHAKE and ECMQV defects of the host crypto copies | bug | medium | VERIFIED | fixed on branch shared-crypto | pkixutils |
| CMP-047 | DHBasedMac and PasswordBasedMac derive the key wrongly in some cases | bug | medium | READ | fixed on branch shared-crypto | pkixutils |
| CMP-048 | protectionAlg check accepts Ed448 for an Ed25519 certificate | bug | medium | VERIFIED | fixed on branch shared-crypto | pkixutils |
| CMP-049 | Certificates from a template are always signed with SHA-256 | bug | low | VERIFIED | open | pkixutils |
| CMP-050 | Distinguished names: parsing, value types and bounds | bug | medium | VERIFIED | open | pkixutils |
| CMP-051 | Names as text lose order, RDNs and UID | bug | medium | VERIFIED | PR #84, PR #87, PR #112; rest open | pkixutils |
| CMP-052 | GeneralName and SubjectAltName builders | bug | low | VERIFIED | open | pkixutils |
| CMP-053 | PKCS#10 builders and reader | bug | medium | VERIFIED | open | pkixutils |
| CMP-054 | Lookup of names in GeneralNames and RDNs | bug | low | VERIFIED | open | pkixutils |
| CMP-055 | AuthorityKeyIdentifier builder | bug | medium | VERIFIED | open | pkixutils |
| CMP-056 | CRL and OCSP helpers: repeated downloads, leaked files, unreachable check | bug | low | READ | open | pkixutils |
| CMP-057 | Traditional signature suite: keys are never loaded | bug | high | VERIFIED | open | CMP PR |
| CMP-058 | Suite setup trusts the root certificate of the server under test | security | medium | READ | open | needs user decision |
| CMP-059 | Config templates lack variables that the suites use | bug | high | VERIFIED | open | CMP PR |
| CMP-060 | KEM tests use an undefined ${key} | bug | high | VERIFIED | fixed on branch origin/fix/kem-mac-ir-key (fb610e1a, on main 003237d7), no PR yet; no open PR fixes it | CMP PR |
| CMP-061 | Related certificate tests post to a URL that does not exist | bug | high | READ | fixed on branch extract-shared-packages | CMP PR |
| CMP-062 | Named arguments that do not exist are passed as text | bug | medium | VERIFIED | PR #105, PR #114; rest open | CMP PR |
| CMP-063 | Keywords that cannot run | bug | low | VERIFIED | 3 of 4 fixed on branch origin/fix/remove-unrunnable-keywords (2c94cd2a, no PR); HSS keyword: CMP-146 | CMP PR |
| CMP-064 | Two marked defects: unprotected certConf and undefined return variable | bug | medium | READ | open | CMP PR |
| CMP-065 | RFC 9763 tests carry the number 9783 and wrong descriptions | docs | low | VERIFIED | partly fixed on branch extract-shared-packages; GitHub issue #20 | CMP PR |
| CMP-066 | KEMBASEDMAC reuse test is stricter than RFC 9810 | bug | low | READ | open | needs user decision |
| CMP-067 | References to drafts that are RFCs now | docs | low | VERIFIED | open; GitHub issues #28 and #26 | CMP PR |
| CMP-068 | SERVER_TEST_COVERAGE.md claims tests that do not exist | docs | medium | VERIFIED | open | CMP PR |
| CMP-069 | No negative test for the signer of an `rr` | test gap | high | VERIFIED | open | CMP PR |
| CMP-070 | pvno values per body type | test gap | medium | VERIFIED | fixed on branch origin/UpdatePVNOTests | CMP PR |
| CMP-071 | implicitConfirm and confirmWaitTime per body type | test gap | low | READ | open | CMP PR |
| CMP-072 | certProfile in certificate requests, confirmWaitTime in responses | test gap | medium | READ | open; certProfile cases belong to CMP-152 | CMP PR |
| CMP-073 | Protection certificate without a SubjectKeyIdentifier | test gap | low | READ | open | CMP PR |
| CMP-074 | Validity boundary tests | test gap | low | READ | open | CMP PR |
| CMP-075 | Contradictory BasicConstraints and unknown extended key usage | test gap | low | READ | open | CMP PR |
| CMP-076 | SKI and AKI of issued certificates | test gap | low | READ | open | needs user decision |
| CMP-077 | Generated keyUsage tests and the stub `ca_issuing_test_cases.tests` | test gap | medium | VERIFIED | fixed on branch worktree-key-usage-fuzz (ae963525, local) | needs user decision |
| CMP-078 | Revocation and certConf inside nested messages | test gap | medium | READ | open | CMP PR |
| CMP-079 | Error handling of batches | test gap | low | READ | open | CMP PR |
| CMP-080 | Add polling tests for delayed delivery | test gap | medium | VERIFIED | open; Mock CA prerequisite CMP-024 | CMP PR |
| CMP-081 | Central key generation with raVerified and nested protection | test gap | low | READ | open | CMP PR |
| CMP-082 | Key pair parameters request | test gap | low | READ | open | CMP PR |
| CMP-083 | Revocation request variants | test gap | low | READ | open | CMP PR |
| CMP-084 | MAC algorithms for cr and p10cr | test gap | low | READ | open | CMP PR |
| CMP-085 | HTTP transfer checks | test gap | low | READ | fixed on branch origin/feature/http-wrong-content-type-test | CMP PR |
| CMP-086 | certConf hash algorithm per signature algorithm | test gap | medium | READ | open; GitHub issue #29 | CMP PR |
| CMP-087 | Central key generation for more key types | test gap | low | READ | open | CMP PR |
| CMP-088 | `tests_todo.robot` holds only comments | todo | low | VERIFIED | open | CMP PR |
| CMP-089 | PQ KEM verbose tests | test gap | medium | READ | PR #53 | CMP PR |
| CMP-090 | Chain verification of PQ certificates with OpenSSL | test gap | medium | READ | PR #32 | CMP PR |
| CMP-091 | Old p10cr helper calls in lwcmp.robot | todo | low | READ | open | CMP PR |
| CMP-092 | Unit test gaps | test gap | low | READ | open | CMP PR |
| CMP-093 | Client test suites exist only as uncommitted files | todo | high | VERIFIED | open (uncommitted) | needs user decision |
| CMP-094 | Client requirements without a test | test gap | medium | CLAIMED | open | CMP PR |
| CMP-095 | No make target or CI job runs the client tests | CI | low | READ | open | CMP PR |
| CMP-096 | Docker entry point hangs on long output and hides failures | bug | high | VERIFIED | open | CMP PR |
| CMP-097 | `--customconfig` can never find the configuration; help text is wrong | bug | high | VERIFIED | open | CMP PR |
| CMP-098 | Base image uses Ubuntu 25.10, which is out of support | CI | medium | VERIFIED | fixed on branch origin/update-dependencies | needs user decision |
| CMP-099 | A push to any branch overwrites the published base and dev images | CI | high | READ | open | CMP PR |
| CMP-100 | GitHub Actions are pinned by tag; no permissions block | CI | medium | READ | fixed on branch origin/update-dependencies | needs user decision |
| CMP-101 | `.dockerignore` does not exclude .venv, worktrees and caches | CI | medium | READ | open | CMP PR |
| CMP-102 | CI runs no Robot dry run and no Mock CA suites | CI | high | READ | fixed on branch extract-shared-packages | CMP PR |
| CMP-103 | The GitLab pipeline cannot work | CI | low | READ | open | needs user decision |
| CMP-104 | Builds are not reproducible: no lock file, unpinned liboqs and uv | CI | medium | READ | partly fixed on branch origin/update-dependencies | CMP PR |
| CMP-105 | requests and certifi are imported but not declared | bug | low | VERIFIED | open | CMP PR |
| CMP-106 | Unit tests bind the fixed port 6002 | bug | low | READ | open | CMP PR |
| CMP-107 | Generator and statistic scripts are dead or write on import | bug | low | VERIFIED | open | CMP PR |
| CMP-108 | Setup instructions activate an environment that uv does not use | docs | medium | READ | open (SETUP.md and AGENTS.md are handled on llm-friendly) | CMP PR |
| CMP-109 | `docker run ... --mockca 5000` publishes no port | docs | medium | READ | open | CMP PR |
| CMP-110 | Default environment: text says local, the Makefile uses cloudpki | docs | medium | READ | open | needs user decision |
| CMP-111 | Makefile checks differ from CI; generated documentation and change log are stale | docs | low | READ | open | CMP PR |
| CMP-112 | Agent skills: broken links, wrong paths, bare robot commands | docs | medium | VERIFIED | open | CMP PR |
| CMP-113 | Uncommitted keyutils shim and other untracked files | todo | low | VERIFIED | open (uncommitted) | needs user decision |
| CMP-114 | Semgrep configuration branch has no pull request | todo | low | READ | open | needs user decision |
| CMP-115 | Keyutils migration and package split | todo | high | VERIFIED | open | needs user decision |
| CMP-116 | HSS support issue | todo | low | READ | open; GitHub issue #27 | CMP PR |
| CMP-117 | Update certificate discovery to draft-ietf-lamps-certdiscovery-06 | todo | medium | VERIFIED | open; GitHub issue #47 | CMP PR |
| CMP-118 | Own ASN.1 classes that pyasn1-alt-modules has now | todo | low | VERIFIED | open; GitHub issue #55 | CMP PR |
| CMP-119 | Remote attestation | todo | low | READ | open; GitHub issue #59 | needs user decision |
| CMP-120 | Remaining TODO comments without an owner | todo | low | READ | open | CMP PR |
| CMP-121 | Mock CA error builder fails for a DHBasedMac request without an ECDH certificate | bug | low | VERIFIED | open | CMP PR |
| CMP-122 | Mock CA accepts a batched certConf with a wrong MAC or signature | bug | medium | VERIFIED | open | CMP PR |
| CMP-123 | `MAC Protection Algorithms Must Match` ignores the pkiconf; same_salt=True rejects a valid one | bug | high | VERIFIED | open | CMP PR |
| CMP-124 | KemOtherInfo.kemContext is tagged IMPLICIT, so KEMBasedMac with a context is wrong | bug | high | VERIFIED | open | CMP PR |
| CMP-125 | KGA rid of KTRI and KARI is checked against the response certificate, not the request certificate | bug | high | VERIFIED | open | CMP PR |
| CMP-126 | Root CA update check accepts a newWithOld that certifies another key than newWithNew | bug | high | VERIFIED | open | CMP PR |
| CMP-127 | Signature protection with the key from extraCerts does not check the protectionAlg parameters | bug | medium | VERIFIED | open | CMP PR |
| CMP-128 | KGA check rejects a SignedData chain that leaves out the self-signed root | bug | medium | VERIFIED | open | CMP PR |
| CMP-129 | Batch response check matches only the last request of each body type and accepts pollReq | bug | medium | VERIFIED | open | CMP PR |
| CMP-130 | AES-GMAC protection ignores the GMACParameters length: 12 announced, 16 octets sent | bug | high | VERIFIED | open | pkixutils |
| CMP-131 | validate_ku_and_eku_related_cert rejects every EKU and compares KU names by letter | bug | high | VERIFIED | open | pkixutils |
| CMP-132 | relatedCertRequest signature is built and checked over requestTime before certID | bug | high | VERIFIED | open | pkixutils |
| CMP-133 | prepare_pki_publication_information_control always sends pubMethod x500 | bug | high | VERIFIED | open | pkixutils |
| CMP-134 | PasswordRecipientInfo version must be 0, and EnvelopedData.version is never checked (erratum 7833 misapplied) | bug | high | VERIFIED | open | pkixutils |
| CMP-135 | OCSP client check accepts a response for another certificate | bug | medium | VERIFIED | open | pkixutils |
| CMP-136 | `Verify CRL Signature` rejects a conforming CRL that has no alternative signature | bug | medium | VERIFIED | open | pkixutils |
| CMP-137 | prepare_pkiarchiveoptions_controls ignores the password and sends the key in clear | bug | medium | VERIFIED | open | pkixutils |
| CMP-138 | verify_signature_with_cert checks every RSASSA-PSS signature as PKCS #1 v1.5 | bug | medium | VERIFIED | open | pkixutils |
| CMP-139 | Hash of id-RSASSA-PSS is always sha256: wrong certHash and wrong KGA digest check | bug | medium | VERIFIED | open | pkixutils |
| CMP-140 | KARI ignores originatorKey and always takes the ECDH peer key from a certificate | bug | medium | VERIFIED | open | pkixutils |
| CMP-141 | Mock CA CRL revocationDate and Sun hybrid notBefore use local time written as UTC | bug | low | VERIFIED | fixed on branch origin/fix/utc-mockca-times (rebased on main 003237d7 as 9b6f1088 without the Sun part, force-pushed by the user 2026-11-27; stacked on PR #83 fix/utc-current-date), no PR yet | CMP PR |
| CMP-142 | server_side_validate_cert_binding_for_multi_auth fails on every call | bug | low | VERIFIED | fixed on branch fix/related-cert-validity-check (rebased on main 003237d7 as 7f89e3d5, force-pushed by the user 2026-11-27), no PR yet | CMP PR |
| CMP-143 | Mock CA CRL update retrieval raises TypeError on a thisUpdate without Z | bug | low | READ | open | CMP PR |
| CMP-144 | Mock CA does not report unsupported general-message OIDs correctly | bug | low | VERIFIED | open | CMP PR |
| CMP-145 | Report unsupported genp OIDs by name in test diagnostics | todo | low | VERIFIED | local changes, no PR | CMP PR |
| CMP-146 | Generate HSS keys, then wire the HSS test cases in | todo | low | VERIFIED | open | CMP PR |
| CMP-147 | Two lwcmp protection tests name the wrong request body | docs | low | VERIFIED | fixed on branch origin/fix/lwcmp-protection-test-docs (6d444614, no PR) | CMP PR |
| CMP-148 | Enable ruff flake8-datetimez (DTZ) so every datetime carries a time zone | tooling | low | VERIFIED | fixed on branch chore/ruff-datetimez (rebased as eb4eb86b on the rebased fix/utc-mockca-times, force-pushed by the user 2026-11-27), no PR yet | CMP PR |
| CMP-149 | A unit test writes into data/unittest while parallel tests read it | bug | low | VERIFIED | open | CMP PR |
| CMP-150 | Add optional RFC 9883 interoperability coverage (`p10cr` only) | feature | medium | READ | open; disabled by default; two stale fork branches | CMP PR |
| CMP-151 | Add an agent skill for planning CMP features and mapping coverage | tooling | low | READ | drafted in an isolated `llm-friendly` checkout; uncommitted | CMP PR |
| CMP-152 | Add CMP profile support, including an Algorithm Profile | feature | medium | READ | open; shared YAML configuration planned; reuses CMP-072 profile cases | CMP PR |
| CMP-153 | Update algorithm test cases and complete algorithm coverage | test gap | medium | READ | open; starter coverage inventory added | CMP PR |
| CMP-154 | Integrate the keyutils-py dependency for future key algorithms | feature | medium | READ | open; migration candidates exist | CMP PR |
| CMP-155 | Restore and update `REFERENCES.md` with relevant RFCs | docs | low | READ | open | CMP PR |
| CMP-156 | Remove experimental Chameleon certificate support | todo | low | READ | open | CMP PR |
| CMP-157 | Add opt-in 3GPP and ERTMS/ETCS CMP profiles | feature | medium | READ | open; depends on CMP-152 | CMP PR |
| CMP-158 | Update the CMP client tests, then contribute to bc-rust | todo | medium | READ | open; client baseline depends on DEC-08 | CMP PR |
| CMP-159 | Add reusable verbose signing-key enrollment and protection tests | test gap | medium | READ | open; coordinate with CMP-153 | CMP PR |
| CMP-160 | Test missing intermediates separately from omitted roots | test gap | medium | READ | open; follow-up after PR #104 | CMP PR |

## Upstream issues and branch status (2026-11-28)

At the 2026-11-28 check, `siemens/cmp-test-suite:main` was at `003237d7`. GitHub issues are repository-wide: all 8 open issues at that check are mapped below. GitHub also had 34 open pull requests targeting `main`. [#117](https://github.com/siemens/cmp-test-suite/pull/117) is the Mock CA follow-up to the test-only #93. [#53](https://github.com/siemens/cmp-test-suite/pull/53) already updates verbose PQ KEM cases; avoid duplicating those changes in CMP-153. No open PR targeting `main` was found for certificate discovery, HSS expansion, RFC 9883, polling, CMP profiles or keyutils-py integration.

| Open upstream issue | Backlog follow-up |
|---|---|
| [#20](https://github.com/siemens/cmp-test-suite/issues/20) Related certificate documentation and coverage (RFC 9763) | CMP-065; keep separate from certificate discovery. |
| [#26](https://github.com/siemens/cmp-test-suite/issues/26) NIST PQC in X.509 and CMS | CMP-067, CMP-153. |
| [#27](https://github.com/siemens/cmp-test-suite/issues/27) HSS signatures | CMP-116, CMP-146, CMP-153. |
| [#28](https://github.com/siemens/cmp-test-suite/issues/28) CMP v3 / RFC 9810 | CMP-067, CMP-068; related profile and polling coverage in CMP-152 and CMP-080. |
| [#29](https://github.com/siemens/cmp-test-suite/issues/29) Certificate confirmation hash validation | CMP-086. |
| [#47](https://github.com/siemens/cmp-test-suite/issues/47) Certificate discovery | CMP-117. |
| [#55](https://github.com/siemens/cmp-test-suite/issues/55) Replace local CMP ASN.1 structures | CMP-118. |
| [#59](https://github.com/siemens/cmp-test-suite/issues/59) Remote attestation | CMP-119. |

Counts below are commits unique to the live `upstream/main` (behind) and to the candidate (ahead), respectively. Fork heads shown were checked live. An old branch is evidence to review, not a merge or rebase recommendation.

| Area | Local / fork branches | Behind / ahead |
|---|---|---:|
| Baselines | Local `main` at `003237d7`; active `bump-deps` at `10d4739a` (matches `origin/bump-deps`) | `main` 0 / 0; `bump-deps` 7 / 2 |
| Certificate discovery | Local `worktree-cert-discovery` and `worktree-cert-discovery-review` both at `e918ccb5`; neither has unique work | both 35 / 0 |
| HSS | No dedicated local or fork head found; original PR #34 is already an ancestor of `main` | — |
| RFC 9883 | No dedicated local head. Fork `AddInitialRFC9883` (`ab0425f7`) and `AddRFC9883` (`a9edc4f2`) have prototype work | initial 194 / 7; full 431 / 61 |
| Polling and CMP profile | No dedicated local or fork head found; reusable code already exists on `main` | — |
| Algorithm coverage | No dedicated local head. Fork `AddAlgoCoverage` (`6d2f6d07`) changes `MISSING_SUPPORT_TEMPLATE.md`, not an algorithm coverage matrix | 431 / 2 |
| keyutils-py | Local `MigrateGenerateKey` and `keyutils-generate-key-only` both at `a298031f`, each one behind its own fork counterpart; local `remove-host-frodokem` (`72f22237`) matches its fork counterpart | migration heads 11 / 5; `remove-host-frodokem` 11 / 10 |
| Agent skills | Local `llm-friendly` at `6d372025` matches `origin/llm-friendly`; still diverges from upstream `main` | 11 / 16 |

2026-11-30 follow-up to the CMP profile row: the fork still has `UpdateMinimal2` (`b38a2778`) and `claude/refactor-checkutils-rf-mkfey` (`4cb4f175`). Both carry the same profile prototype. See CMP-152 for the reusable code and CMP-157 for sector-specific coverage.

## Recommended order, dependencies and file overlaps

1. Merge the open pull requests first, at least those on `tests/lwcmp.robot`, `tests/basic.robot`, `tests/revocation_tests.robot`, `resources/keywords.resource`, `resources/cmputils.py` and `resources/general_msg_utils.py`. Other work there conflicts with them.
   - UTC stack: review and land the narrow #83 test fix first. Then rebase `fix/utc-mockca-times` (CMP-141) on the resulting upstream `main`, omitting the patch-equivalent copy `915c735f`. Restack `chore/ruff-datetimez` (CMP-148) on the rebased branch. Rerun focused timestamp checks in UTC and a non-UTC time zone, plus Ruff `DTZ`, before proposing the follow-ups. Keep CMP-143 separate: the stack does not fix malformed incoming times.
2. Independent of every open pull request, start now:
   - CI and image: CMP-099, CMP-096, CMP-097, CMP-101, CMP-105, then CMP-102 (dry run part).
   - Mock CA correctness: CMP-001 (with CMP-069), CMP-002 with CMP-022, CMP-010 then CMP-011, CMP-009, CMP-005, CMP-014.
   - Robot suites that always fail: CMP-057, CMP-059, CMP-060, CMP-061.
   - Documentation: CMP-108, CMP-109 (one pull request, both change `readme.md` and `MockCA_readme.md`).
3. Mock CA chain, in this order because the same functions change: CMP-003, CMP-004, CMP-006, CMP-013; CMP-001 before CMP-012; CMP-014 before CMP-013.
4. Library: CMP-026, CMP-027, CMP-028, CMP-029, CMP-030, then CMP-031 after #95, #96 and #97.
5. Test gaps: CMP-070 after CMP-010 and CMP-011; CMP-071 after CMP-070; CMP-080 after CMP-024; CMP-068 last.
6. Client tests after DEC-08: CMP-093, CMP-094, CMP-095, coordinated under CMP-158. Start the `bc-rust` contribution after the updated client baseline is verified.
7. Defect search 2026-11-25: CMP-123 after #97; CMP-124 before CMP-118; CMP-127 after #95, #96 and #97; CMP-129 before CMP-078; CMP-125 and CMP-140 split their KARI half to pkixutils.cms (wait for CMP-044).

Files that several entries change:

| File | Entries | Open pull requests |
|---|---|---|
| `mock_ca/ca_handler.py` | CMP-001, 003, 005, 006, 008, 009, 010, 011, 012, 014, 018, 019, 020, 021, 023, 024, 085 | none |
| `mock_ca/mock_fun.py` | CMP-003, 004, 013, 014, 019, 021, 023 | none |
| `mock_ca/rev_handler.py` | CMP-001, 007, 012, 019 | none |
| `mock_ca/cert_req_handler.py` | CMP-003, 011, 015, 016, 023, 150, 152 | none |
| `mock_ca/cert_conf_handler.py` | CMP-122 (interaction only) | #117 |
| `resources/ca_ra_utils.py` | CMP-007, 014, 017, 025, 028, 092, 120, 125 | none |
| `resources/cmputils.py` | CMP-014, 026, 027, 034, 041, 043 | #85, #86, #87, #105, #112 |
| `resources/keywords.resource` | CMP-014, 026, 058, 061, 063, 110, 120 | #88, #110, #111 |
| `resources/protectionutils.py` | CMP-026, 031, 123, 124, 127 | #95, #96, #97 |
| `resources/certutils.py` | CMP-004, 036, 038, 040 | #32, #92 |
| `resources/certbuildutils.py` | CMP-014, 037 | #84, #86 |
| `resources/ca_kga_logic.py` | CMP-125, 128 | none |
| `resources/checkutils.py` | CMP-129 | #102, #115 |
| `resources/general_msg_utils.py` | CMP-126, 144, 145 | #98, #99, #100, #101, #103 |
| `mock_ca/nested_handler.py` | CMP-013, 122 | none |
| `tests/kga.robot` | CMP-125 | none |
| `tests/lwcmp.robot` | CMP-072, 073, 088, 091, 110, 147 | #83, #94, #104, #105, #107, #111, #113 |
| `tests/basic.robot` | CMP-058, 074, 075, 085, 088 | #83, #106, #110, #111 |
| `tests/revocation_tests.robot` | CMP-069, 083 | #89, #90, #92, #109, #114 |
| `tests/pki_mgmt_entity_op.robot` | CMP-062, 078, 079, 081 | none |
| `tests_pq_and_hybrid/kem_tests.robot` | CMP-060, 066 | #32 |
| `SERVER_TEST_COVERAGE.md` | CMP-065, 068 and every new test | none |
| `.github/workflows/`, `Dockerfile.base`, `pyproject.toml` | CMP-098, 099, 100, 102, 104, 105 | none (branch update-dependencies) |
| `readme.md` | CMP-097, 108, 109, 110 | #32 |
| `scripts/docker_entrypoint.py` | CMP-096, 097 | none |
| `scripts/generate_pq_stfl_test_cases.py` | CMP-116, 146 | none |

### Defects that an open pull request already covers

Do not duplicate work already covered by a PR. Entries through #116 (and #32/#53) are from the 2026-11-24 inventory; #117 was added from the 2026-11-28 check. The table is historical; some PRs have since merged. Historical CI results are not current CI results. See the live list for current status.

| PR | Defect | Files (without unit tests) |
|---|---|---|
| [#83](https://github.com/siemens/cmp-test-suite/pull/83) | Time tests use local time instead of UTC. Original head: `misiektoja:fix/utc-current-date` (`2776191b`), still open. [`Guiliano99:fix/utc-mockca-times`](https://github.com/Guiliano99/cmp-test-suite-update-code/tree/fix/utc-mockca-times) (`9b6f1088`, pushed) contains a patch-equivalent rebased copy (`915c735f`) plus the broader UTC fixes (CMP-141). [`Guiliano99:chore/ruff-datetimez`](https://github.com/Guiliano99/cmp-test-suite-update-code/tree/chore/ruff-datetimez) (`eb4eb86b`, pushed) is stacked on it and adds further datetime fixes and Ruff `DTZ` (CMP-148). The stack has not formally superseded #83. | `tests/basic.robot`, `tests/lwcmp.robot` |
| #84 | CertTemplate names lose their RDN order | `resources/certbuildutils.py` |
| #85 | statusString is checked although it is optional | `resources/cmputils.py` |
| #86 | `kur` template does not take the subject of the certificate (contains #84) | `resources/certbuildutils.py`, `resources/cmputils.py` |
| #87 | `oldCertId` issuer loses its RDN order | `resources/cmputils.py` |
| #88 | Absent failInfo is not handled; also corrects the `PKIStatusInfo failinfo Bit Must Be` documentation (`exclusive` defaults to `False`, `AssertionError`) | `resources/keywords.resource` |
| #89 | Protection and header failures of `rr` must be an error message | `tests/revocation_tests.robot` |
| #90 | failInfo of requests signed with a revoked certificate | `tests/revocation_tests.robot` |
| #92 | Revocation check without CRL or OCSP source | `resources/certutils.py`, `tests/revocation_tests.robot` |
| #93 | `certConf` without transactionID: badDataFormat | `tests/cert_conf_tests.robot` |
| #94 | transactionIdInUse test closes the first transaction | `tests/lwcmp.robot` |
| #95 | NULL parameters for RSA PKCS #1 v1.5 protection | `resources/protectionutils.py` |
| #96 | NULL and absent parameters of the PBM owf | `resources/protectionutils.py` |
| #97 | Same MAC salt in the response | `resources/protectionutils.py` |
| #98 | `genp` with an unexpected number of elements | `resources/general_msg_utils.py` |
| #99 | Absent infoValue in caCerts and certReqTemplate responses | `resources/general_msg_utils.py` |
| [#100](https://github.com/siemens/cmp-test-suite/pull/100) | Absent or several `keySpec` entries. PR head: `misiektoja:fix/cert-req-template-keyspec`. Proposed replacement: `fix/pr-100-keyspec-validation` (local, uncommitted, not pushed). The upstream PR is still open. | `resources/general_msg_utils.py` |
| #101 | Inverted parameter check for Ed25519 and Ed448 | `resources/general_msg_utils.py` |
| #102 | messageTime check with an absent field | `resources/checkutils.py` |
| [#103](https://github.com/siemens/cmp-test-suite/pull/103) | OID and section in two `genp` error texts (merged 2026-11-27, `eab9af01`) | `resources/general_msg_utils.py` |
| #104 | Incomplete chain test | `tests/lwcmp.robot` |
| #105 | Protection certificate position test only with STRICT | `resources/cmputils.py`, `tests/lwcmp.robot` |
| [#106](https://github.com/siemens/cmp-test-suite/pull/106) | Always-true condition in the `keyCertSign` test. Original PR head: `misiektoja:fix/keycertsign-condition` (`a4f10b25`). Proposed replacement: [`Guiliano99:fix/pr106-certtemplate-failinfo`](https://github.com/Guiliano99/cmp-test-suite-update-code/tree/fix/pr106-certtemplate-failinfo) (`3004f5c3`, pushed). It preserves the original commits and adds the `badCertTemplate` check for a rejected `ip`. The upstream PR is still open and points to the original branch. | `tests/basic.robot` |
| #107 | Documentation of the invalid certReqId test | `tests/lwcmp.robot` |
| [#109](https://github.com/siemens/cmp-test-suite/pull/109) | Revive tests with LWCMP. Original PR head: `misiektoja:fix/revive-outside-lwcmp` (`8b7101f3`). Proposed replacement: [`Guiliano99:fix/pr109-revive-tag-selection`](https://github.com/Guiliano99/cmp-test-suite-update-code/tree/fix/pr109-revive-tag-selection) (`c41b9298`, pushed). It preserves the original commit and replaces the in-test skips with documented, opt-in `--exclude revive` selection. The upstream PR is still open on its original branch. | `tests/revocation_tests.robot`, `CONTRIBUTING.md` |
| #110 | grantedWithMods in the validity tests; also corrects the `PKIStatus Must Be` documentation (`status` argument, `rejection` example, `AssertionError`) | `resources/keywords.resource`, `tests/basic.robot` |
| #111 | grantedWithMods in the positive enrolment tests; also documents the `status` argument of `PKIStatus Must Be` | `resources/keywords.resource`, `tests/basic.robot`, `tests/lwcmp.robot` |
| #112 | MAC senderKID with the "CN=" prefix | `resources/cmputils.py` |
| #113 | Sender and protectionAlg in three header tests | `tests/lwcmp.robot` |
| #114 | senderKID in the issuer-as-sender test | `tests/revocation_tests.robot` |
| #115 | MAC sender without commonName passes | `resources/checkutils.py` |
| #116 | `is_bit_set` depends on the order of the names | `resources/asn1utils.py` |
| #117 | Mock CA must return `badDataFormat` for `certConf` without `transactionID` | `mock_ca/cert_conf_handler.py` |
| #53 | PQ KEM verbose tests (CMP-089) | `scripts/generate_alg_test_cases.py`, `tests_pq_and_hybrid/kem_alg.robot` |
| #32 | PQ chain verification with OpenSSL (CMP-090) | 12 files, among them `readme.md`, `resources/certutils.py`, `resources/ca_kga_logic.py` |

### Upstream PR reviews by Guiliano99 (2026-11-27 to 2026-11-30)

Checked against GitHub on 2026-11-30. Review decisions apply to the reviewed revision. An approval is not a merge; a comment asking for a change is not a formal changes-requested review.

| PR | GitHub review and PR state | Feedback |
|---|---|---|
| [#83](https://github.com/siemens/cmp-test-suite/pull/83) | PR open at `2776191b`; pushed follow-up stack (tracker note, not a GitHub review) | The stack listed above already carries the UTC test patch and extends it to Mock CA and Python datetime handling. Land #83 first, then rebase the follow-ups without duplicating its patch. See the recommended order and CMP-141/CMP-148. |
| [#84](https://github.com/siemens/cmp-test-suite/pull/84) | [Approved](https://github.com/siemens/cmp-test-suite/pull/84#pullrequestreview-6108390961) at `96f296a1`; open | Verified on PR #84 (`96f296a1`): 1200/1200 unit tests passed locally (Python 3.14.3, `bitstring 4.4.0`). |
| [#85](https://github.com/siemens/cmp-test-suite/pull/85) | [Approved](https://github.com/siemens/cmp-test-suite/pull/85#pullrequestreview-6106878520) at `c8c3e9b1`; open | No review comment. |
| [#86](https://github.com/siemens/cmp-test-suite/pull/86) | [Approved](https://github.com/siemens/cmp-test-suite/pull/86#pullrequestreview-6108388593) at `06913118`; open | Verified on PR #86 (`06913118`): 1201/1201 unit tests passed locally (Python 3.14.3, `bitstring 4.4.0`). Stacks on PR #84's first two commits (`95d95319`, `31413efa`), so merge #84 first or rebase #86 onto #84 to keep `96f296a1`. |
| [#87](https://github.com/siemens/cmp-test-suite/pull/87) | [Approved](https://github.com/siemens/cmp-test-suite/pull/87#pullrequestreview-6108017722) at `65d5706f`; open | No review comment. |
| [#88](https://github.com/siemens/cmp-test-suite/pull/88) | [Commented](https://github.com/siemens/cmp-test-suite/pull/88#discussion_r4735846129) and [changes requested](https://github.com/siemens/cmp-test-suite/pull/88#pullrequestreview-6107976338) at `e63861ba`; PR open. Earlier [approval](https://github.com/siemens/cmp-test-suite/pull/88#pullrequestreview-6107782558) is historical. | Change the log message to `The failInfo bit was not set correctly or absent`. |
| [#89](https://github.com/siemens/cmp-test-suite/pull/89) | Open for discussion (tracker note); PR open at `9fd11d46` | The PR is correct, but Alex must decide whether he likes the new comments. |
| [#90](https://github.com/siemens/cmp-test-suite/pull/90) | Open for discussion (tracker note); PR open at `3cb622eb` | For `ir` and `kur` signed with a revoked certificate, decide whether `badMessageCheck` should also be accepted or whether `signerNotTrusted` should be the only additional protection-related `failInfo` besides `certRevoked`. Keep the separate `rr` expectation out of this decision. |
| [#92](https://github.com/siemens/cmp-test-suite/pull/92) | [Review comment](https://github.com/siemens/cmp-test-suite/pull/92#discussion_r4735545800); PR open at `14f4e7f6`; awaiting change | Add `must_check_revocation` so strict tests can fail when neither a CRL nor an OCSP source is available, rather than silently passing without a check. |
| [#93](https://github.com/siemens/cmp-test-suite/pull/93) | [Changes requested](https://github.com/siemens/cmp-test-suite/pull/93#pullrequestreview-6089696946) at `cf8f6413`; PR open; awaiting change | For a `certConf` without `transactionID`, expect only `badDataFormat`; the current test still accepts `badRequest` too. #117 tracks the separate Mock CA change. |
| [#94](https://github.com/siemens/cmp-test-suite/pull/94) | [Approved](https://github.com/siemens/cmp-test-suite/pull/94#pullrequestreview-6089657193) at `ada98078`; open | Remove the unnecessary `${ir}= Patch TransactionID ${ir}` line. |
| [#95](https://github.com/siemens/cmp-test-suite/pull/95) | [Changes requested](https://github.com/siemens/cmp-test-suite/pull/95#pullrequestreview-6106993324) at `05d13840`; PR open; awaiting change | [Compare all `id_RSASSA_PSS` parameters for equality](https://github.com/siemens/cmp-test-suite/pull/95#discussion_r4735057518). [Check for the expected ASN.1 value](https://github.com/siemens/cmp-test-suite/pull/95#discussion_r4735065033) rather than accepting absent and `NULL` interchangeably. |
| [#96](https://github.com/siemens/cmp-test-suite/pull/96) | [Comment only](https://github.com/siemens/cmp-test-suite/pull/96#issuecomment-7269084975); PR open at `d0d9b558`; awaiting change | Require the expected parameter value instead of accepting `NULL` and absent interchangeably. |
| [#97](https://github.com/siemens/cmp-test-suite/pull/97) | [Comment only](https://github.com/siemens/cmp-test-suite/pull/97#issuecomment-7219846550); PR open at `2f4ca1aa`; open for discussion | Decide whether to permit the same MAC salt in the request and response within one PKI management operation. The PR permits equality; it does not require reuse. See RFC 9483 Section 4.1.5. |
| [#98](https://github.com/siemens/cmp-test-suite/pull/98) | [Approved](https://github.com/siemens/cmp-test-suite/pull/98#pullrequestreview-6089617914) at `a5269086`; merged 2026-11-29 (`37984e99`) | No review comment. |
| [#99](https://github.com/siemens/cmp-test-suite/pull/99) | [Changes requested](https://github.com/siemens/cmp-test-suite/pull/99#pullrequestreview-6106910980) at `62f86b4c`; PR open; awaiting change | [Make the log message identify `CertReqTemplate` and say that it was absent and optional](https://github.com/siemens/cmp-test-suite/pull/99#discussion_r4734994363). |
| [#101](https://github.com/siemens/cmp-test-suite/pull/101) | [Approved](https://github.com/siemens/cmp-test-suite/pull/101#pullrequestreview-6089652472) at `b431d60b`; merged 2026-11-29 (`66d2684c`) | No review comment. |
| [#102](https://github.com/siemens/cmp-test-suite/pull/102) | Open for discussion (tracker note); PR open at `149b566a` | Guiliano99's expectation: an explicitly requested time window means the test expects a `messageTime` value and expects it to be within that window, not that a missing value counts as a successful check. The PR skips when the field is absent, even with `allowed_interval` set; `Validate PKIMessage Header` also supplies a default `time_interval=200`. [RFC 9483 Section 3.1](https://www.rfc-editor.org/rfc/rfc9483.html#section-3.1) makes the field optional unless `confirmWaitTime` is present, and [Section 3.5](https://www.rfc-editor.org/rfc/rfc9483.html#section-3.5) applies its freshness check to a present value when the receiver has reliable time. Discuss keeping the general check permissive on omission and adding an explicit presence requirement for tests that need to assert an in-window value. |
| [#104](https://github.com/siemens/cmp-test-suite/pull/104) | [Approved](https://github.com/siemens/cmp-test-suite/pull/104#pullrequestreview-6107844070) at `291090ac`; open | The skip and explicit rejection check fix the false failure for directly issued leaf certificates. [CMP-160](#cmp-160-test-missing-intermediates-separately-from-omitted-roots) tracks the stronger fixture and response checks as a non-blocking follow-up. |
| [#105](https://github.com/siemens/cmp-test-suite/pull/105) | [Comment only](https://github.com/siemens/cmp-test-suite/pull/105#issuecomment-7271837506); PR open at `40013d05`; open for discussion | Discussed RFC 9483 Section 3.3: sender MUST place the protection certificate at index 0, whereas receiver interoperability says SHOULD handle arbitrary orderings (RFC may need clarification). Regardless of the `STRICT` decision, the wrong argument name `negative=True` → `swap_certs=True` in `tests/lwcmp.robot:707` and `resources/cmputils.py:4272` is a definite bug and must be fixed (see [CMP-062](#cmp-062-named-arguments-that-do-not-exist-are-passed-as-text)). |
| [#107](https://github.com/siemens/cmp-test-suite/pull/107) | [Approved](https://github.com/siemens/cmp-test-suite/pull/107#pullrequestreview-6107216585) at `9b487fc2`; open | [Supported `badRequest` for the invalid `ir` `certReqId`](https://github.com/siemens/cmp-test-suite/pull/107#issuecomment-7269577379), citing the CRMF `INTEGER` syntax and RFC 9483 Section 3.5. The related change to the order of `failInfo` names is tracked in #116. |
| [#109](https://github.com/siemens/cmp-test-suite/pull/109) | `Disskusion_points` (tracker note); PR open at `8b7101f3`; proposed replacement pushed | [ralienpp](https://github.com/siemens/cmp-test-suite/pull/109#issuecomment-6577161532) asked to keep Lightweight CMP policy out of the revocation tests. [misiektoja](https://github.com/siemens/cmp-test-suite/pull/109#issuecomment-6582316280) pointed out that `Test Setup` in `lwcmp.robot` cannot affect `revocation_tests.robot` and proposed excluding the existing `revive` tag at run time instead. The original PR still adds `Skip If    ${LWCMP}`. The replacement listed above drops those guards and the corresponding skip wording, retains the documentation corrections and tags, and documents `--exclude revive` for Lightweight CMP-only runs. Robot parser validation confirmed that only the five `revive` cases are excluded; no live Mock CA run was performed. |
| [#110](https://github.com/siemens/cmp-test-suite/pull/110) | [Approved](https://github.com/siemens/cmp-test-suite/pull/110#pullrequestreview-6108595686) at `e174ea31`; open | No review comment. |
| [#112](https://github.com/siemens/cmp-test-suite/pull/112) | Open for discussion (tracker note); PR open at `e3cb76a4` | [RFC 9483 Sections 3.1](https://www.rfc-editor.org/rfc/rfc9483.html#section-3.1) and [4.1.5](https://www.rfc-editor.org/rfc/rfc9483.html#section-4.1.5) require MAC `sender` (`directoryName`) to place the shared-secret identifier in "the commonName field" and `senderKID` to "contain the same name as in the commonName field of the sender field", without forbidding multiple `commonName` RDNs or specifying which value to pick. [RFC 5280 Sections 4.1.2.4](https://www.rfc-editor.org/rfc/rfc5280.html#section-4.1.2.4), [4.1.2.6](https://www.rfc-editor.org/rfc/rfc5280.html#section-4.1.2.6), and Appendix A.1 (`RDNSequence` / `RelativeDistinguishedName`, `id-at-commonName` `2.5.4.3`) place no limit of one `commonName` per `Name`, and [RFC 4519 Section 2.3](https://www.rfc-editor.org/rfc/rfc4519.html#section-2.3) (citing X.520) explicitly defines `cn` as a multi-valued attribute (no `SINGLE-VALUE` constraint). [RFC 9810 Section 5.1.1](https://www.rfc-editor.org/rfc/rfc9810.html#section-5.1.1) does not require `commonName` in `sender` at all (allows `NULL-DN` `0x3000` with `senderKID` carrying a reference number). No RFC 9483, RFC 9810, or RFC 5280 errata clarify multiple `commonName` attributes in `sender`. For comparison (TLS server identity), [RFC 6125 Sections 2.3.1](https://www.rfc-editor.org/rfc/rfc6125.html#section-2.3.1), [4.1](https://www.rfc-editor.org/rfc/rfc6125.html#section-4.1), and [7.4](https://www.rfc-editor.org/rfc/rfc6125.html#section-7.4) note that multiple `CN` attributes occur in practice, warn that "first", "last", and "most specific" CN are ambiguous due to DN ordering/encoding differences, and only use `SHOULD NOT` (not `MUST NOT`) for multiple `CN-ID`s. Decide how multiple `commonName` RDNs should be handled here: PR #112's `get_common_name_from_str` (`resources/cmputils.py`) returns the first `CN=`, `_patch_senderkid_for_mac` (`resources/cmputils.py`) calls `utils.get_openssl_name_notation(..., return_dict=True)` (`resources/utils.py:426-446`) which overwrites `dict_data["CN"]` in loop order and picks the last `CN` in DER order, and `_verify_senderkid_for_mac` (`resources/checkutils.py:615-624`) calls `get_openssl_name_notation(..., oids=[rfc5280.id_at_commonName])` and `.removeprefix("CN=")`, leaving `"a,CN=b"` when multiple `CN`s are present. |
| [#113](https://github.com/siemens/cmp-test-suite/pull/113) | [Review comment](https://github.com/siemens/cmp-test-suite/pull/113#discussion_r4736211752); PR open at `275504e9`; awaiting change | Please remove this variable. |
| [#114](https://github.com/siemens/cmp-test-suite/pull/114) | [Approved](https://github.com/siemens/cmp-test-suite/pull/114#pullrequestreview-6107799181) at `a5d4ba0f`; open | No review comment. |
| [#115](https://github.com/siemens/cmp-test-suite/pull/115) | [Approved](https://github.com/siemens/cmp-test-suite/pull/115#pullrequestreview-6107265422) at `cc6402f7`; open | No review comment. |
| [#116](https://github.com/siemens/cmp-test-suite/pull/116) | [Approved](https://github.com/siemens/cmp-test-suite/pull/116#pullrequestreview-6107241321) at `7ea6fddf`; open | No review comment. The order-only fix follows [the discussion in #107](https://github.com/siemens/cmp-test-suite/pull/107#issuecomment-6581458104). |

## Entries

### Mock CA

#### CMP-001: Mock CA accepts a revocation request from any signer

- Type: security. Severity: high, any key can revoke any issued certificate, so the Mock CA gives the wrong verdict for a MUST of the profile.
- Location (upstream/main a35b1f79): `mock_ca/rev_handler.py:415` (`verify_protection`), `mock_ca/ca_handler.py:868` (`process_rr`), `mock_ca/cert_req_handler.py:566` (`check_signer`)
- Wrong: The signature of an `rr` is checked, but the signer is neither tied to the certificate in `certDetails` nor checked against the trust anchors. `check_signer` only requires that the last certificate of the sent chain is self-signed. The same foreign chain is refused for an `ir`.
- Expected: RFC 9483 Section 4.2: the `rr` MUST be signed with the certificate that is to be revoked. Section 5.3.2: an authorised PKI management entity may act for the EE. Section 3.5: the protection certificate MUST be validated to a trust anchor and authorised.
- Evidence: VERIFIED: audit probe: an `rr` for a victim certificate was answered `accepted` when it was signed (a) by a certificate from a self-made root and (b) by another issued end-entity certificate; the control `ir` with the same foreign chain was rejected.
- Status: open.
- Fix route: CMP PR.
- Branch: `fix/mockca-rr-signer-authorization`. Scope: Change `mock_ca/rev_handler.py`, at most one call in `mock_ca/ca_handler.py`, and a new unit test under `unit_tests/tests_experimental_and_mock_ca/tests_mock_ca/`. Accept the signer if its certificate is the one to be revoked, or if it is a trusted RA of `trusted_ras_dir`. Leave the DH-MAC path (CMP-012) and the hybrid routes alone.
- Check: New unit test with three cases: own certificate accepted, trusted RA accepted, foreign chain and other EE rejected. `make test env=mock_ca` still passes the two "From Trusted PKI Management Entity" revocation tests.
- Source: audit 2026-11-24; step3 report ("signature-protected rr gets no check_signer_is_trusted").

#### CMP-002: Mock CA signs CMP messages with a certificate without digitalSignature

- Type: bug. Severity: high, a conforming client must refuse every signature-protected response of the Mock CA.
- Location (upstream/main a35b1f79): `unit_tests/utils_for_test.py:1307` (`load_ca_cert_and_key`), `data/unittest/root_cert_ed25519.pem`, `data/trustanchors/root_cert_ed25519.pem`
- Wrong: The root certificate is also the CMP protection certificate. Its keyUsage is keyCertSign and cRLSign only. The client suite has to skip its positive `kur` test because of it.
- Expected: RFC 9483 Section 3.5: if keyUsage is present in the CMP protection certificate, digitalSignature MUST be set.
- Evidence: VERIFIED: `openssl x509 -ext keyUsage` on both files.
- Status: fixed on branch origin/FixRootCAKU (head 9065555c, no PR; mixed with unrelated commits).
- Fix route: CMP PR.
- Branch: `fix/mockca-root-ca-digital-signature`. Scope: Regenerate only the root certificate and the files that contain it (`data/unittest/root_cert_ed25519.pem`, `data/trustanchors/root_cert_ed25519.pem`, `data/unittest/test_cert_chain_len6.pem`) and the generator in `unit_tests/utils_for_test.py`. Leave the other commits of that branch out. Do it together with CMP-022 so that the files change once.
- Check: `openssl x509 -in data/unittest/root_cert_ed25519.pem -noout -ext keyUsage` lists Digital Signature; `openssl cmp -cmd kur` against the Mock CA passes without `-ignore_keyusage`; unit tests pass.
- Source: lwcmp client work; audit 2026-11-24.

#### CMP-003: Revoked certificates are missing from /crl and their keys can be reused

- Type: bug. Severity: high, revocation tests against the Mock CA cannot see a revocation.
- Location (upstream/main a35b1f79): `mock_ca/mock_fun.py:411`, `mock_ca/mock_fun.py:1465`, `mock_ca/ca_handler.py:892`, `mock_ca/ca_handler.py:1403`, `mock_ca/mock_fun.py:376-397`, `mock_ca/cert_req_handler.py:435`
- Wrong: `rr` writes to the certificate database, but `/crl` and the compromised-key check read another, empty store. OCSP reports a made-up revocation time and no reason. The CRL entry date is the naive local time and thisUpdate is set 60 s back, so a fresh revocation can be later than thisUpdate. `p10cr` ignores the return value of the check.
- Expected: One store for CRL, OCSP and the compromised-key check, with the stored date and reason (RFC 5280 Section 5.3.1 for the reason code).
- Evidence: VERIFIED: audit probe: after an accepted `rr` with keyCompromise the serial number was not in `/crl`, OCSP said revoked without a reason, and a new `ir` and `p10cr` with the same key were accepted.
- Status: fixed on branch extract-shared-packages (dc25afcd, b66dd6a0, 5b6c5d14); the 60 s thisUpdate offset is still open.
- Fix route: CMP PR.
- Branch: `fix/mockca-revocation-store`. Scope: Port the three commits with their tests, in that order: `mock_ca/mock_fun.py`, `mock_ca/ca_handler.py`, `mock_ca/cert_req_handler.py`, unit tests. Leave OCSP status `unknown` (CMP-004) and the hybrid checks (CMP-006) alone.
- Check: Unit test: issue, revoke, then the serial is in `/crl` with the stored date and reason, and a request with the same key is rejected. `make test env=mock_ca` unchanged.
- Source: step3 BUG-23; layout plan ALG-3; in-code TODO `mock_ca/mock_fun.py:342`.

#### CMP-004: OCSP: no `unknown` status, and the issuer hashes are not compared

- Type: bug. Severity: medium, an OCSP client test gets an error or a wrong status.
- Location (upstream/main a35b1f79): `mock_ca/mock_fun.py:284-317`, `mock_ca/mock_fun.py:328-338`
- Wrong: A request for a serial number the CA never issued is answered `unauthorized`. A request with foreign issuerNameHash and issuerKeyHash but a known serial number is answered `good`.
- Expected: RFC 6960 Section 2.2: `unknown` if the responder does not know the certificate. The CertID identifies the issuer too.
- Evidence: VERIFIED: audit probe with two hand-built OCSP requests.
- Status: partly fixed on branch extract-shared-packages (cac07ed2: `unknown`); the issuer comparison is open.
- Fix route: CMP PR.
- Branch: `fix/mockca-ocsp-certid`. Scope: Port cac07ed2, then compare issuerNameHash and issuerKeyHash with the CA. Files: `mock_ca/mock_fun.py`, its unit test, and the `build_ocsp_response` change in `resources/certutils.py` only as far as cac07ed2 needs it. Depends on CMP-003 (same functions).
- Check: Unit tests: unknown serial gives `unknown`; foreign issuer hashes give `unknown`; known certificate gives `good`.
- Source: step3 BUG-23 and new findings; audit 2026-11-24.

#### CMP-005: Issued certificates carry the CRL-only IssuingDistributionPoint extension

- Type: bug. Severity: medium, every issued certificate has an extension that RFC 5280 defines only for CRLs.
- Location (upstream/main a35b1f79): `mock_ca/ca_handler.py:225-238` (extension list), import at `mock_ca/ca_handler.py:67`
- Wrong: Each issued certificate contains OID 2.5.29.28.
- Expected: RFC 5280 Section 5.2.5: issuing distribution point is a CRL extension. It must not be in the certificate.
- Evidence: VERIFIED: audit probe: extension list of an issued certificate.
- Status: fixed on branch extract-shared-packages (bcc65bd9).
- Fix route: CMP PR.
- Branch: `fix/mockca-no-idp-in-certificates`. Scope: Port bcc65bd9: `mock_ca/ca_handler.py` and its unit test. Nothing else.
- Check: Unit test: the issued certificate has no 2.5.29.28; `make test env=mock_ca` unchanged.
- Source: step3 BUG-23.

#### CMP-006: Hybrid routes ignore the result of the revocation check

- Type: bug. Severity: medium, a revoked certificate can be used on the hybrid routes.
- Location (upstream/main a35b1f79): `mock_ca/hybrid_handler.py:397-441`, `mock_ca/ca_handler.py:976`, `mock_ca/ca_handler.py:1070`
- Wrong: `is_revoked` returns a bool; the related-cert, composite and cert-discovery branches discard it. The branch names `related_cert` and `cert_discovery` do not match the values of `is_hybrid_cert`. The catalyst branch is `pass`. `/sun-hybrid` and `/chameleon` never check the signer for revocation.
- Expected: Every hybrid route rejects a revoked protection certificate with `certRevoked`.
- Evidence: READ: the code at upstream/main; the branch commit has a failing-first test.
- Status: partly fixed on branch extract-shared-packages (d244da43); catalyst, `/sun-hybrid` and `/chameleon` are open.
- Fix route: CMP PR.
- Branch: `fix/mockca-hybrid-revocation-check`. Scope: Port d244da43, then add the missing checks. Files: `mock_ca/hybrid_handler.py`, `mock_ca/ca_handler.py`, unit tests. Depends on CMP-003.
- Check: Unit test per hybrid type: revoked certificate in `extraCerts[0]` gives `certRevoked`.
- Source: step3 BUG-23 and new findings.

#### CMP-007: Rejected revocation entries lose their own failInfo and details

- Type: bug. Severity: low, the response shows a generic error instead of the real reason.
- Location (upstream/main a35b1f79): `resources/ca_ra_utils.py:3644-3673`, `mock_ca/rev_handler.py:69`
- Wrong: `e.failinfo` reads the class attribute, not the value given to the exception. `get_error_details()` is dropped. With `enforce_lwcmp=False` the loop variable is overwritten and `entry["certDetails"]` raises KeyError. `crls` are added inside the entry loop.
- Expected: Use `get_failinfo()` and `get_error_details()` like the sibling builders; keep the request entry in its own variable.
- Evidence: READ: the code at upstream/main.
- Status: partly fixed on branch extract-shared-packages (a976e5a1: failInfo); the rest is open.
- Fix route: CMP PR.
- Branch: `fix/mockca-rr-error-details`. Scope: Files: `resources/ca_ra_utils.py` (`build_rp_from_rr` only), `mock_ca/rev_handler.py`, `unit_tests/tests_revocation_related/test_build_rp_from_rr.py`.
- Check: Unit tests: failInfo of the instance is sent; two `rr` entries with `enforce_lwcmp=False` do not raise.
- Source: step3 BUG-23 and new findings; in-code TODO `resources/ca_ra_utils.py:3560`, `unit_tests/tests_revocation_related/test_build_rp_from_rr.py:16`.

#### CMP-008: GET routes answer errors with an HTML 500 and /cert has the wrong media type

- Type: bug. Severity: low, only helper routes are affected.
- Location (upstream/main a35b1f79): `mock_ca/ca_handler.py:1507-1545`, `mock_ca/ca_handler.py:1512`
- Wrong: `/cert/<unknown>`, `/cert/abc`, `/pubkey/<unknown>` and `/sig/<unknown>` give an HTML 500 page. `/cert/<known>` is served as `application/pkixcmp`.
- Expected: 404 for an unknown serial number, 400 for a non-number, `application/pkix-cert` for a certificate (RFC 2585 Section 4.1, section not verified).
- Evidence: VERIFIED: audit probe with the Flask test client.
- Status: partly fixed on branch extract-shared-packages (7004ee40: media type); the error handling is open.
- Fix route: CMP PR.
- Branch: `fix/mockca-get-routes`. Scope: Files: `mock_ca/ca_handler.py` (the three GET routes) and one unit test. No global Flask error handler.
- Check: Unit test with the Flask test client: 404 / 400 / 200 and the media type.
- Source: step3 BUG-25 and new findings; step4 map M08.

#### CMP-009: Hybrid routes answer an undecodable body with an HTML 500

- Type: bug. Severity: medium, a negative test gets no PKIMessage.
- Location (upstream/main a35b1f79): `mock_ca/ca_handler.py:1554-1680`
- Wrong: Junk sent to `/chameleon`, `/sun-hybrid`, `/related-cert` or `/catalyst-issuing` gives an HTML 500. `/issuing` answers with a CMP error message.
- Expected: An error PKIMessage with badDataFormat on every POST route (RFC 9483 Section 3.5).
- Evidence: VERIFIED: audit probe with the Flask test client.
- Status: fixed on branch extract-shared-packages (e6d8a260).
- Fix route: CMP PR.
- Branch: `fix/mockca-hybrid-bad-data-format`. Scope: Port e6d8a260: `mock_ca/ca_handler.py` and its unit test.
- Check: Unit test: junk on each POST route returns `application/pkixcmp` with failInfo badDataFormat.
- Conflict note: CMP-011 (`fix/mockca-pvno-gate`) replaces the seven views with one-line calls of `_process_hybrid`. After CMP-011 the port is one change in `_process_hybrid`: parse with `_check_pkimessage_can_be_parsed` and return status 400. Merging e6d8a260 with CMP-011 gives seven conflict hunks: take the CMP-011 side and make that one change, otherwise either the version gate or badDataFormat is lost.
- Source: step3 BUG-15.

#### CMP-010: Mock CA error responses always have pvno 2

- Type: bug. Severity: high, violates a MUST and hides pvno bugs of clients.
- Location (upstream/main a35b1f79): `mock_ca/ca_handler.py:125-160` (`_build_error_from_exception`)
- Wrong: Every error message has pvno 2, also for requests with pvno 3 and 4.
- Expected: RFC 9810 Section 7: the response version MUST be the received version if it is supported; for an unsupported version the error carries the highest (or lowest) supported version.
- Evidence: VERIFIED: audit probe: pvno 1, 2, 3 and 4 in the request all gave an error message with pvno 2. For 3 it must be 3, for 4 it must be 3.
- Status: fixed on branch `fix/mockca-error-pvno` of the fork (origin, 18baa41d, pushed 2026-11-25, one commit on upstream/main a35b1f79), no PR yet. Unit suite 1195 -> 1200 passed. Mock CA run (2026-11-25, base against fix): the status of all 448 Robot tests is the same (tests + tests_mock_ca 290 passed, 5 skipped; tests_pq_and_hybrid 136 passed, 14 failed, 3 skipped, the same 14 on the base); over HTTP only the pvno of the errors for pvno 3, 4 and 2^64 changed from 2 to 3.
- Fix route: CMP PR.
- Branch: `fix/mockca-error-pvno`. Scope: Files: `mock_ca/ca_handler.py` (`_build_error_from_exception` and the callers without a request), one unit test. Leave the gate for pvno 1 to CMP-011.
- Check: Unit test: request pvno 2, 3, 4 gives error pvno 2, 3, 3.
- Source: step3 report; TODO_TESTS 3.1.

#### CMP-011: pvno 1 is checked differently per message type

- Type: bug. Severity: medium, `genm`, `certConf` and `rr` take other paths than `ir`.
- Location (upstream/main a35b1f79): `mock_ca/ca_handler.py:717`, `mock_ca/cert_req_handler.py:592`
- Wrong: The entry check allows (1,2,3), `validate_header` allows (2,3). The `certConf` path and the hybrid routes have no check: `/chameleon` and `/catalyst-sig` issue a certificate for pvno 0, 1 and 4.
- Expected: One check at the entry: 2 or 3, else `unsupportedVersion` (RFC 9483 Section 3.5: "The pvno MUST be cmp2000(2) or cmp2021(3)").
- Evidence: VERIFIED for the hybrid routes (2026-11-25, Flask test client on a35b1f79: `cp` accepted for pvno 0, 1, 4). READ: the two conditions at upstream/main; the branch commit has tests, including an inner message of a nested request.
- Status: partly fixed on branch extract-shared-packages (881bf37e); the hybrid routes are open (not only the `certConf`). Fixed on branch `fix/mockca-pvno-gate` of the fork (origin, 8f4420b0, pushed 2026-11-26, one commit on upstream/main a35b1f79), no PR yet. One recursive rule `CertReqHandler.validate_pvno` (also inner messages of nested bodies) at the entry, in `validate_header` and in one helper for the seven hybrid routes. Checked 2026-11-26: 67 of the new subtests fail on a35b1f79, all 111 pass; 17 of 18 mutants killed (the survivor removes the pre-existing call in `validate_header`, which no server path needs); unit suite 1195 -> 1208 passed, only the new tests differ; Mock CA run: same status for all 448 Robot tests, over HTTP only the answers to unsupported versions changed. Also closed: certConf inside nested messages and batches that issue a certificate before rejecting a later inner message. An outer nested pvno 1 was already rejected on the base. Merge note: with 881bf37e the two validate_pvno definitions conflict visibly; take this branch's version.
- Duplicates: checked 2026-11-25 over all 12 issues and 104 pull requests of siemens/cmp-test-suite (the fork has issues disabled) and all local and remote branches: no issue and no open pull request covers it. #28 (RFC 9810 update) does not name the version check. PR #81 (merged, commit b1ae961b) introduced the (1, 2, 3) check. Only 881bf37e fixes a part; it is in `extract-shared-packages`, `shared-crypto`, `use-pkixutils-cms` and `origin/use-pkixutils-cms`. No branch checks the version on the hybrid routes.
- Fix route: CMP PR.
- Branch: `fix/mockca-pvno-gate`. Scope: Port 881bf37e: `mock_ca/ca_handler.py`, `mock_ca/cert_req_handler.py`, tests. Do it after CMP-010, the same lines are touched.
- Check: Unit test: pvno 0, 1, 4 rejected with unsupportedVersion for `ir`, `genm`, `certConf` and for an inner nested message.
- Source: step3 BUG-14.

#### CMP-012: A DH-based-MAC `rr` can never be verified

- Type: bug. Severity: low, outside the Lightweight profile, which needs a signature for `rr`.
- Location (upstream/main a35b1f79): `mock_ca/rev_handler.py:397-413`, `mock_ca/rev_handler.py:435-446`
- Wrong: `_get_ecdh_shared_secret` compares the client's public key with private-key classes, so no key is found. The DH branch also falls through to the signature check. A P-384 key gives an HTTP 500 (step3 report).
- Expected: Use the CA key-agreement key as the other body types do, check the signer, protect the `rp` with id-DHBasedMac (RFC 9810 Section 5.1.3.2).
- Evidence: READ: the code at upstream/main; the branch commit has a failing-first test.
- Status: fixed on branch extract-shared-packages (acb14feb); P-384 and the LwCMP question are open.
- Fix route: CMP PR.
- Branch: `fix/mockca-dhmac-rr`. Scope: Port acb14feb: `mock_ca/ca_handler.py`, `mock_ca/rev_handler.py`, test. Depends on CMP-001 (same function). An LwCMP-enforcing CA should refuse it (RFC 9483 Section 4.2).
- Check: Unit test of acb14feb, plus a P-384 case that gives a CMP rejection and no HTTP 500.
- Source: step3 BUG-1; layout plan BUG-1.

#### CMP-013: Inner requests of nested messages skip the compromised-key check

- Type: bug. Severity: medium, added protection and batching bypass a CA check.
- Location (upstream/main a35b1f79): `mock_ca/nested_handler.py:98`, `mock_ca/nested_handler.py:288`, `mock_ca/nested_handler.py:299`, `mock_ca/mock_fun.py:426-432`
- Wrong: Inner `ir`, `cr` and `kur` go directly to `process_cert_request`. Also, `check_request_for_compromised_key` returns at the first CertReqMsg without a public key, so later entries are not checked.
- Expected: Run the check for inner messages too; continue with the next entry instead of returning.
- Evidence: READ: the code at upstream/main; `nested_handler.py` has no reference to the check.
- Status: open.
- Fix route: CMP PR.
- Branch: `fix/mockca-nested-compromised-key`. Scope: Files: `mock_ca/nested_handler.py`, `mock_ca/mock_fun.py`, one unit test. Depends on CMP-003 and CMP-014 (the body name list in `mock_fun.py`).
- Check: Unit test: nested `ir` with the key of a certificate revoked for keyCompromise is rejected.
- Source: step3 new findings.

#### CMP-014: Cross-certification body is spelled `crr` instead of `ccr`

- Type: bug. Severity: high, a real `ccr` raises ValueError in five functions.
- Location (upstream/main a35b1f79): `resources/ca_ra_utils.py:435`, `:484`, `:1289`, `:2156`, `:2481`, `:2698`, `:4711`, `pq_logic/hybrid_issuing.py:159`, `pq_logic/hybrid_issuing.py:1076`, `mock_ca/ca_handler.py:730`, `mock_ca/mock_fun.py:425`, `resources/certbuildutils.py:1701`, `resources/cmputils.py:2663-2705`, `resources/keywords.resource:202`
- Wrong: The PKIBody choice is `ccr` (RFC 9810 Section 5.1.2). Checks for `crr` never match, and `ccr` is refused as unknown.
- Expected: Use `ccr` everywhere in code, messages and docstrings; delete the drifted copy `get_response_body_type`.
- Evidence: VERIFIED: audit probe: `get_response_body_type`, `verify_popo_for_cert_request` and `enforce_lwcmp_for_ca` raise for a `ccr`.
- Status: fixed on branch extract-shared-packages (7b39b6cb).
- Fix route: CMP PR.
- Branch: `fix/ccr-body-name`. Scope: Port 7b39b6cb with its tests. Leave POP index handling (CMP-025) alone.
- Check: The eight tests of 7b39b6cb; `git grep -n "crr"` finds only private identifier names.
- Source: step3 BUG-14; layout plan BUG-14.

#### CMP-015: Error text of `transactionIdInUse` is empty

- Type: bug. Severity: low, only the human-readable text is lost.
- Location (upstream/main a35b1f79): `mock_ca/cert_req_handler.py:635-650`
- Wrong: `error_body` passes `request=` and `text=` to `build_cmp_error_message`. The parameter is `texts`; both unknown names vanish in `**params`.
- Expected: `texts=` and no `request=`.
- Evidence: VERIFIED: audit probe: second `ir` with the same transactionID gave an error message with an empty statusString.
- Status: open.
- Fix route: CMP PR.
- Branch: `fix/mockca-error-text`. Scope: File: `mock_ca/cert_req_handler.py` and one unit test. The silent `**params` is CMP-026.
- Check: Unit test: the statusString of the error message is not empty.
- Source: step4 map M08 (D1).

#### CMP-016: Extensions of a PKCS#10 request are dropped

- Type: bug. Severity: medium, 138 of 276 keyUsage tests must be skipped because of it.
- Location (upstream/main a35b1f79): `mock_ca/cert_req_handler.py:449` (`include_csr_extensions=False`)
- Wrong: A `p10cr` with a keyUsage extensionRequest gets a certificate without keyUsage. `MockCA_readme.md` says that the extensions attribute is supported. The value has been False since the first Mock CA commit.
- Expected: Either apply the requested extensions under the same policy as for a CertTemplate, or document that they are ignored.
- Evidence: VERIFIED: audit probe: `ir` with keyUsage returns it, `p10cr` with the same keyUsage returns none.
- Status: open.
- Fix route: needs user decision.
- Branch: `fix/mockca-csr-extensions`. Scope: Question: DEC-06. If yes: `mock_ca/cert_req_handler.py` and unit tests; use one extension policy for CertTemplate and CSR.
- Check: Unit test: `p10cr` with digitalSignature keyUsage returns a certificate with exactly that keyUsage.
- Source: key-usage-rf; layout plan BUG-9.

#### CMP-017: Wrong or malformed keyUsage in a CertTemplate is issued

- Type: bug. Severity: medium, a CA test for keyUsage cannot pass against the Mock CA.
- Location (upstream/main a35b1f79): `resources/ca_ra_utils.py:4415`, `resources/ca_ra_utils.py:4494` (`_ensure_key_usage`), `resources/certbuildutils.py:2754`
- Wrong: RSA with keyAgreement is accepted without change. In the 276 generated keyUsage tests, 14 CertTemplate cases failed: 12 wrong bits issued (9 RSA, 3 non-critical), 2 malformed extensions accepted (empty BIT STRING, non-zero padding bits).
- Expected: Reject with badCertTemplate or answer grantedWithMods (RFC 9483 Section 5.1.1, RFC 5280 Section 4.2.1.3). The non-critical case rests on a SHOULD.
- Evidence: VERIFIED: audit probe for RSA plus keyAgreement only; the other 13 cases are CLAIMED by key-usage-rf.
- Status: open.
- Fix route: CMP PR.
- Branch: `fix/mockca-key-usage-policy`. Scope: Files: `resources/ca_ra_utils.py` (`_ensure_key_usage` and its caller), unit tests. Leave the shared extension builders in `certbuildutils.py` alone.
- Check: Unit test per wrong bit and for the two malformed encodings; then `tests/verbose_key_usage_tests.robot` of CMP-077 if it exists.
- Source: key-usage-rf.

#### CMP-018: Nested responses: wrong secret for KEM, nested list for DH

- Type: bug. Severity: low, only nested messages with KEM or DH protection.
- Location (upstream/main a35b1f79): `mock_ca/ca_handler.py:589-636`
- Wrong: The KEM branch fetches the shared secret `ss` but protects with the pre-shared secret. The DH branch puts the chain list inside the certificate list.
- Expected: Use `ss`; pass a flat list.
- Evidence: READ: the code at upstream/main.
- Status: open.
- Fix route: CMP PR.
- Branch: `fix/mockca-nested-response-protection`. Scope: File: `mock_ca/ca_handler.py` (`_sign_nested_response`) and unit tests.
- Check: Unit test: the nested response verifies with the KEM-derived key, and extraCerts of the DH response decode.
- Source: step3 new findings.

#### CMP-019: Logging calls have arguments but no placeholder

- Type: bug. Severity: low, the message is lost and a traceback goes to stderr.
- Location (upstream/main a35b1f79): `mock_ca/ca_handler.py:1111`, `mock_ca/mock_fun.py:1108`, `:1162`, `:1163`, `mock_ca/nested_handler.py:179`, `mock_ca/prot_handler.py:507`, `mock_ca/rev_handler.py:269`
- Wrong: Example: `logging.debug("Using the default password.", name)`.
- Expected: One `%s` per argument. Do not remove logged secrets (user rule).
- Evidence: VERIFIED: grep at upstream/main shows all seven calls.
- Status: fixed on branch extract-shared-packages (8a6b1f63).
- Fix route: CMP PR.
- Branch: `fix/logging-placeholders`. Scope: Port 8a6b1f63 with `unit_tests/test_logging_calls.py` (AST check). Do not reword or drop other log messages.
- Check: `unit_tests/test_logging_calls.py` passes and fails on upstream/main.
- Source: step3 BUG-26.

#### CMP-020: The Mock CA always runs the Flask debugger, also in the container

- Type: security. Severity: medium, the Werkzeug debugger executes code and the container binds 0.0.0.0.
- Location (upstream/main a35b1f79): `mock_ca/ca_handler.py:1768` (`app.run(..., debug=True)`), `scripts/docker_entrypoint.py:84-92` (`--host 0.0.0.0`)
- Wrong: The debugger and the reloader are on by default. The console has a PIN, but the traceback pages show code and local values to everyone who can reach the port.
- Expected: Off by default; a `--debug` option for developers.
- Evidence: READ: the two calls at upstream/main.
- Status: open.
- Fix route: CMP PR.
- Branch: `fix/mockca-no-debug-by-default`. Scope: Files: `mock_ca/ca_handler.py`, `MockCA_readme.md` (one line). Also fix the `# noqa: T201` spacing in the line above (`ruff format` finding). Leave the host option alone.
- Check: `python mock_ca/ca_handler.py` prints no "Debugger is active"; with `--debug` it does; `ruff format --check mock_ca/ca_handler.py` passes.
- Source: session 2026-11-24; step3 new findings.

#### CMP-021: CAHandler ignores its use_openssl setting; dead configuration

- Type: bug. Severity: low, a setting without effect.
- Location (upstream/main a35b1f79): `mock_ca/ca_handler.py:264`, `:278`, `:405`, `mock_ca/ca_handler.py:374` (VerifyState), `mock_ca/mock_fun.py:977` (`treat_update_as_revoked`), `mock_ca/mock_fun.py:267`, `mock_ca/ca_handler.py:697-705` (`process_cert_request`), `mock_ca/mock_fun.py:608` (typo "certificateor")
- Wrong: `use_openssl=True` is hard-coded for the ProtectionHandler. `VerifyState` and `treat_update_as_revoked` are never read. `CAHandler.process_cert_request` has no caller.
- Expected: Pass the setting on; delete what nothing reads.
- Evidence: READ: grep and code at upstream/main.
- Status: partly fixed on branch extract-shared-packages (fd56a36f: use_openssl, db0f2179: process_cert_request); the rest is open.
- Fix route: CMP PR.
- Branch: `chore/mockca-dead-config`. Scope: Files: `mock_ca/ca_handler.py`, `mock_ca/mock_fun.py`, `mock_ca/db_config_vars.py`, the test of fd56a36f.
- Check: Test of fd56a36f; `make unittest` and `make test env=mock_ca` unchanged.
- Source: step3 BUG-16, BUG-28 and new findings.

#### CMP-022: The Mock CA certificates in the repository expire on 2027-03-08

- Type: bug. Severity: medium, all Mock CA runs and CI break on one day.
- Location (upstream/main a35b1f79): `data/trustanchors/root_cert_ed25519.pem`, `data/unittest/root_cert_ed25519.pem`, `data/mock_ca/device_cert_ecdsa_cert_chain.pem`, `data/trusted_ras/ra_cms_cert_ecdsa.pem`
- Wrong: The certificates are valid for one year. This broke the suite before (merged #64 and #67).
- Expected: A validity of several years, or generation at start instead of files in git.
- Evidence: VERIFIED: `openssl x509 -enddate` on the files.
- Status: open.
- Fix route: CMP PR.
- Branch: `fix/mockca-cert-validity`. Scope: Change the generator in `unit_tests/utils_for_test.py` (`load_or_generate_cert_chain` and helpers) and regenerate the files. Combine with CMP-002. Leave expired fixtures that tests use on purpose.
- Check: `openssl x509 -checkend` for two years passes on the four files; unit tests pass with the system date moved to 2027-04-01 (`faketime`).
- Source: audit 2026-11-24.

#### CMP-023: Production code imports the unit test package

- Type: bug. Severity: medium, the Mock CA cannot run from an image without `unit_tests/`.
- Location (upstream/main a35b1f79): `mock_ca/mock_fun.py:40`, `mock_ca/general_msg_handler.py:57`, `mock_ca/cert_req_handler.py:84`, `mock_ca/prot_handler.py:68`, `mock_ca/ca_handler.py:122`, `resources/general_msg_utils.py:67`
- Wrong: `resources/` and `mock_ca/` import helpers from `unit_tests.utils_for_test`.
- Expected: Move the helpers into production modules; tests import them from there.
- Evidence: VERIFIED: grep at upstream/main.
- Status: fixed on branch extract-shared-packages (937959f3, 7fda0dbd; part of a longer refactoring).
- Fix route: CMP PR.
- Branch: `refactor/no-unit-test-imports`. Scope: Port only the moves needed to remove the six imports. Files: the six modules, `resources/asn1utils.py`, a new `mock_ca` helper module, `unit_tests/utils_for_test.py`.
- Check: `git grep -n unit_tests -- resources mock_ca pq_logic` finds nothing; unit tests pass.
- Source: layout plan ARC-2.

#### CMP-024: Delayed delivery is not supported by the Mock CA

- Type: todo. Severity: low, missing feature, no wrong answer.
- Location (upstream/main a35b1f79): `mock_ca/ca_handler.py:724-770`
- Wrong: `pollReq` gives the generic "Method not implemented" error. No request is ever answered with `waiting`. So the polling tests of CMP-080 cannot run.
- Expected: An optional mode that answers the first request with `waiting` and then serves `pollRep` (RFC 9483 Section 4.4 and Section 5.1.5).
- Evidence: READ: body names handled in `process_normal_request`; no match for poll in `mock_ca/` and `tests/`.
- Status: open.
- Fix route: CMP PR.
- Branch: `feat/mockca-delayed-delivery`. Scope: New handler file in `mock_ca/`, a small branch in `mock_ca/ca_handler.py`, unit tests. Off by default.
- Check: Unit test of one full flow: `ir` -> `waiting` -> `pollReq` -> `pollRep` -> `pollReq` -> `ip`.
- Source: TODO_TESTS 4.4; in-code TODO `resources/checkutils.py:1737`.

#### CMP-122: Mock CA accepts a batched certConf with a wrong MAC or signature

- Type: bug. Severity: medium, the Mock CA confirms certificates for a batched certConf with a wrong MAC; no suite test sends one today (CMP-078), so no current verdict is wrong.
- Location (upstream/main a35b1f79): `mock_ca/nested_handler.py:261-272` (certConf branch of `NestedHandler.process_batched_request`), compare `:274-282` (the other bodies), `mock_ca/cert_conf_handler.py:287-328` (`CertConfHandler._verify_protection`)
- Wrong: The certConf branch calls `process_cert_conf` directly. The other inner bodies first go through `check_is_protection_present` and `verify_inner_batch_pkimessage`. `_verify_protection` compares only the protection type, the algorithm name and the certificate, not the MAC or signature value. A batch of certConf messages with a wrong pbmac1 password is answered with pkiConf, and the certificates become CONFIRMED. This holds for a wrong first, second or both inner certConf. A direct certConf and a certConf with added protection are verified.
- Expected: Each inner certConf is verified like a direct one: error with badMessageCheck, the certificate stays NOT_CONFIRMED. RFC 9483 Section 3.5: "The message protection MUST be validated when present, and messages with an invalid protection MUST be rejected." RFC 9483 Section 5.2.2.2: "The upstream PKI management entity that unbundles it MUST handle each of the included request messages as usual." and "The protection of the nested messages MUST NOT be regarded as an indication of verification or approval of the bundled PKI request messages."
- Evidence: VERIFIED: probe 2026-11-26 on a writable copy of the a35b1f79 export, in one process with `CAHandler.process_normal_request`, no network. The certificates come from a batched ir with pbmac1. The outer nested message is signed with `data/trusted_ras/ra_cms_cert_ecdsa.pem`. Direct certConf with a wrong password: error, badMessageCheck, NOT_CONFIRMED. Batch of two certConf with the wrong password in the first, the second or both: nested [pkiconf, pkiconf], all CONFIRMED. Control: a batched ir with a wrong MAC gives error "Invalid inner batch PKIMessage protection at index 1.". Two verifiers reproduced it with their own probes.
- Status: open.
- Fix route: CMP PR.
- Branch: `fix/mockca-batch-certconf-protection`. Scope: `mock_ca/nested_handler.py` (certConf branch of `process_batched_request`) and one unit test. Call `check_is_protection_present` and `prot_handler.verify_inner_batch_pkimessage` before `process_cert_conf`, with the same arguments as the other branch. Do not add the check in `CertConfHandler`: the direct and added-protection paths verify before it, so a stateful hash signature would be counted twice. A wrong second certConf still leaves the first one confirmed, as for ir today; verifying all inner messages before processing any is a separate change. Same function as CMP-013.
- Check: Unit test: a batch of two certConf, the second protected with a wrong pbmac1 password, gives error with badMessageCheck and the second certificate stays NOT_CONFIRMED; with correct MACs both become CONFIRMED.
- Source: defect search 2026-11-25 (CMP protocol), verified 2026-11-26 (RFC and reproduction lens).

#### CMP-144: Mock CA does not report unsupported general-message OIDs correctly

- Type: bug. Severity: low, affects unsupported `genm` operations and the Mock CA's optional unsupported-OID response.
- Location (upstream/main a35b1f79): `mock_ca/general_msg_handler.py:195-208,234-237,269,321-329` (dispatch and special case), `resources/general_msg_utils.py:1174-1182` (response builder), `mock_ca/ca_handler.py:795-805` (maps the exception to `systemFailure`).
- Wrong: An unrecognized `genm.infoType` raises `NotImplementedError` and becomes a CMP `error` with `rejection` and `systemFailure`. The only branch returning `id-it-unsupportedOIDs` requires the client to send that response-type OID and supply its own list. The builder filters the list against `ALL_KNOWN_OIDS_2_NAME`, not the `genm` operations the responder supports. If filtering removes every entry, the response is encoded with an absent `infoValue`.
- Expected: [RFC 9810 Section 5.3.19.7](https://www.rfc-editor.org/rfc/rfc9810.html#section-5.3.19.7): "This is used by the server to return a list of object identifiers that it does not recognize or support from the list submitted by the client." The wire form is `GenRep: {id-it 7}, SEQUENCE SIZE (1..MAX) OF OBJECT IDENTIFIER`. If the Mock CA sends this `genp`, derive the nonempty list from the submitted unsupported `infoType` OIDs. [Sections 5.3.20 and 5.3.21](https://www.rfc-editor.org/rfc/rfc9810.html#section-5.3.20) make the response type optional and permit a CMP `error`; do not require all responders to return `genp`. If rejecting an unsupported operation with an `error`, use a request-level error (e.g., `badRequest`), not `systemFailure`.
- Evidence: VERIFIED 2026-11-27 on `bump-deps` (`10d4739a`) with the local Flask test client, no network port. PBMAC1-protected DER POSTs to `/issuing`: `id-it-caCerts` returns the expected `genp`; an unrecognized `infoType` returns `error/rejection/systemFailure`; an explicit `id-it-unsupportedOIDs` request containing an unknown OID returns a `genp` listing it; the same request containing only `rsaEncryption` returns a `genp` with `{id-it 7}` and no `infoValue`. The three cited implementation files match a35b1f79. No dedicated Robot or unit test was found.
- Status: open.
- Fix route: CMP PR.
- Branch: `fix/mockca-unsupported-genm-oids`. Scope: `mock_ca/general_msg_handler.py`, `resources/general_msg_utils.py`, and a focused Mock CA regression test. Remove the request-only special case and handle unsupported request OIDs during dispatch. Keep malformed requests on the normal CMP error path.
- Check: A valid `genm` with an unknown `infoType` returns the defined nonempty unsupported-OID list if reporting is enabled, or a request-level CMP error otherwise. A client-supplied `{id-it 7}` must not produce a `{id-it 7}` response with an absent or empty list. Supported requests still return their normal `genp`.
- Source: Mock CA protocol check against RFC 9810 Sections 5.3.19.7, 5.3.20 and 5.3.21, 2026-11-27.

### CMP library

#### CMP-025: Only the POP of the first CertReqMsg is verified; p10cr POP raises KeyError

- Type: bug. Severity: high, a bad proof-of-possession in the second request is accepted.
- Location (upstream/main a35b1f79): `resources/ca_ra_utils.py:1312`, `resources/ca_ra_utils.py:2168-2169`
- Wrong: `verify_sig_pop_for_pki_request` is called without the index. Its p10cr branch reads `pki_message["p10cr"]`.
- Expected: Pass the index; read `pki_message["body"]["p10cr"]`.
- Evidence: VERIFIED: audit probe: `cr` with a bad POP in request 1 passes for index 1; a p10cr raises KeyError.
- Status: fixed on branch extract-shared-packages (2b56ade8, c419d92e).
- Fix route: pkixutils.
- Branch: none. Scope: POP verification goes to pkixutils.crmf (slice S7, not written). Take the behavior of 2b56ade8 and c419d92e. No CMP change (DEC-01).
- Check: the tests of both commits (`test_verify_signature_popo_index.py`), ported to pkixutils.
- Source: step3 BUG-10; layout plan BUG-10.

#### CMP-026: Request builders ignore unknown arguments

- Type: bug. Severity: high, a misspelled Robot argument turns a negative test into a positive one.
- Location (upstream/main a35b1f79): `resources/cmputils.py:2376` (`_prepare_build_cert_req_msgs_pkimessage` and the builders before it) and the 19 other `**params` keywords (11 in `resources/cmputils.py`, 5 in `resources/certbuildutils.py`, 3 in `resources/protectionutils.py`)
- Wrong: `Build Ir From Key ... bad_popp=True` builds a valid request without an error.
- Expected: Raise ValueError for a name the builder does not know.
- Evidence: VERIFIED: audit probe: `build_ir_from_key(..., bad_popp=True)` returns a normal `ir`.
- Status: partly fixed on branch extract-shared-packages (6564e04b with test helper fix 4134ac6a: the certificate request builders); the 19 others are open.
- Fix route: CMP PR.
- Branch: `fix/reject-unknown-builder-arguments`. Scope: First PR: port 6564e04b and 4134ac6a (`resources/cmputils.py`, `resources/keywords.resource`, `resources/rf_verbose_keywords.resource`, the Robot call sites, tests). Second PR: the 11 remaining keywords of `cmputils.py`. Leave `certbuildutils.py` alone (shared code).
- Check: Unit test: unknown key raises; every documented key is accepted. Real run of `tests/verbose_cert_request_tests.robot` and `tests/verbose_gen_msg_checks.robot` against the Mock CA (526 tests pass).
- Source: step3 BUG-22; layout plan BUG-22.

#### CMP-027: `Build Cr From CSR` ignores bad_pop

- Type: bug. Severity: medium, the negative test sends a valid request.
- Location (upstream/main a35b1f79): `resources/cmputils.py:2814` (`build_cr_from_csr`)
- Wrong: `bad_pop=True` is not forwarded to `prepare_cert_req_msg`. It is the only builder that does not read it.
- Expected: Forward it.
- Evidence: VERIFIED: audit probe: the POP of `build_cr_from_csr(..., bad_pop=True)` verifies.
- Status: open.
- Fix route: CMP PR.
- Branch: `fix/cr-from-csr-bad-pop`. Scope: File: `resources/cmputils.py` (one call) and one unit test. Overlap: PR #85, #86, #87, #105 and #112 also change `cmputils.py`, in other functions.
- Check: Unit test: the POP verification raises BadPOP.
- Source: step3 new findings.

#### CMP-028: `Validate certReqId` is registered twice

- Type: bug. Severity: low, `Multiple keywords with name` as soon as both libraries are loaded.
- Location (upstream/main a35b1f79): `resources/checkutils.py:1699`, `resources/ca_ra_utils.py:451`
- Wrong: Two functions have the same keyword name.
- Expected: Register it only in `checkutils`.
- Evidence: VERIFIED: audit probe over the `robot_name` attributes.
- Status: fixed on branch extract-shared-packages (7318b3f7).
- Fix route: CMP PR.
- Branch: `fix/duplicate-keyword-name`. Scope: Port 7318b3f7 (`resources/ca_ra_utils.py` and the libdoc-based test).
- Check: The test of 7318b3f7: only `checkutils` offers the keyword.
- Source: step3 BUG-22; layout plan ARC-4.

#### CMP-029: Exception classes declare wrong failInfo bits and split strings

- Type: bug. Severity: low, the wire value is built from the name, so it is right today.
- Location (upstream/main a35b1f79): `resources/exceptions.py:25-94`
- Wrong: `systemFailure` has bit 26 (RFC: 25), `badDataFormat` has bit 0 (RFC: 5), `badRelevantError` is no PKIFailureInfo name, `AlgorithmProfileError` is unused. `error_details="abc"` becomes four entries.
- Expected: Names and bits of PKIFailureInfo (RFC 9810 Section 5.2.3); one string is one entry.
- Evidence: VERIFIED: audit probe over all classes.
- Status: fixed on branch extract-shared-packages (db05ff1a; that branch takes the base class from keyutils-py).
- Fix route: CMP PR.
- Branch: `fix/exception-failinfo-bits`. Scope: File: `resources/exceptions.py` and the unit test. On upstream/main the base class is in this file too, so fix it there (bit 25 and the string handling).
- Check: Unit test of db05ff1a, extended to the base class.
- Source: step3 BUG-15.

#### CMP-030: Catalyst request with bad_pop can have a valid POP

- Type: bug. Severity: medium, about 1 % of the runs of a negative test are wrong.
- Location (upstream/main a35b1f79): `pq_logic/hybrid_issuing.py:449`, `pq_logic/hybrid_issuing.py:719`
- Wrong: The caller and the builder both flip the first byte. If the first byte is 0x00 or 0x01, the second flip restores it.
- Expected: Flip once.
- Evidence: READ: the code at upstream/main; the branch commit has a deterministic failing-first test.
- Status: fixed on branch extract-shared-packages (dee6b91a).
- Fix route: CMP PR.
- Branch: `fix/catalyst-bad-pop`. Scope: Port dee6b91a: `pq_logic/hybrid_issuing.py` and its test. Also delete `_prepare_sig_popo` (`pq_logic/hybrid_issuing.py:404`), it has no caller.
- Check: The test of dee6b91a.
- Source: step3 BUG-12; layout plan BUG-12.

#### CMP-031: Composite signature protection: verify fails and PSS defaults differ

- Type: bug. Severity: medium, the same key gives two different composite OIDs.
- Location (upstream/main a35b1f79): `resources/protectionutils.py:1291-1300`, `resources/protectionutils.py:2708`, `resources/protectionutils.py:894`
- Wrong: `verify_pkimessage_protection` has no composite branch. `Protect Hybrid PKIMessage` defaults to `use_rsa_pss=True`, `Protect PKIMessage` to False. Line 894 reads `params["certificate"]`, but the argument is `cert`.
- Expected: One default; verify what the suite can produce; read the right argument.
- Evidence: VERIFIED: audit probe: ML-DSA-44 with RSA gave OID ...6.38 and ...6.37; verifying raised ValueError.
- Status: open.
- Fix route: CMP PR.
- Branch: `fix/composite-protection-verify`. Scope: File: `resources/protectionutils.py` and unit tests. Overlap: PR #95, #96, #97 change the same file in other functions; merge them first. Ask before changing the default, Robot tests depend on it.
- Check: Unit test: round trip of both keywords, both verify, same OID.
- Source: layout plan BUG-21.

#### CMP-032: A POPO with the wrong key type gives systemFailure instead of badPOP

- Type: bug. Severity: medium, the CA answers a client error as a server error.
- Location (upstream/main a35b1f79): `resources/ca_ra_utils.py:1308-1330`
- Wrong: A keyEncipherment or keyAgreement POPO with another key type raises a plain ValueError. RSA keys are refused for keyEncipherment.
- Expected: BadPOP; RSA allowed (RFC 4211 Section 4.2).
- Evidence: VERIFIED: audit probe with X25519 and RSA: both ValueError.
- Status: open.
- Fix route: pkixutils.
- Branch: none. Scope: POP verification goes to pkixutils.crmf (slice S7, not written). Record it there; no CMP change.
- Check: pkixutils test when S7 exists.
- Source: step3 new findings.

#### CMP-033: prepare_cert_req_msg ignores ra_verified for KEM keys and builds no POPO for DH

- Type: bug. Severity: low, the test must build the POPO itself.
- Location (upstream/main a35b1f79): `resources/cmputils.py:2201-2223`
- Wrong: `ra_verified=True` with ML-KEM or X25519 gives keyEncipherment or keyAgreement. A DH key gets no POPO at all. `prepare_popo` and `prepare_cert_req_msg` decide separately.
- Expected: One decision function for both.
- Evidence: VERIFIED: audit probe.
- Status: open.
- Fix route: pkixutils.
- Branch: none. Scope: CRMF builders go to pkixutils.crmf (S7). No CMP change.
- Check: pkixutils test when S7 exists.
- Source: step3 new findings; layout plan C3.

#### CMP-034: DistributionPointName and header names are written as rfc822Name

- Type: bug. Severity: low, only the encoding of test input, some peers are strict.
- Location (upstream/main a35b1f79): `resources/general_msg_utils.py:492-512`, `resources/cmputils.py:95`, `resources/cmputils.py:98`
- Wrong: `ca_name="CN=CA"` becomes an rfc822Name with the text `CN=CA`. A header `sender="CN=User"` becomes rfc822Name too.
- Expected: A distinguished name is a directoryName (RFC 5280 Section 4.2.1.6: rfc822Name is a Mailbox). RFC 9483 Section 3.1 wants a directoryName in `sender`.
- Evidence: VERIFIED: csr-names probe run again on upstream/main: `a009a0078105434e3d4341`.
- Status: open.
- Fix route: needs user decision.
- Branch: `fix/distribution-point-directory-name`. Scope: Question: DEC-09 (tests rely on the default sender form). If yes: `resources/general_msg_utils.py` first, the header default separately. Overlap: PR #98-#101 and #103 change `general_msg_utils.py`.
- Check: Unit test: `[4] directoryName` in the encoding.
- Source: csr-names D15.

#### CMP-035: Dead code in CMP-only modules

- Type: todo. Severity: low, maintenance only.
- Location (upstream/main a35b1f79): `resources/data_objects.py:8-252` (algorithm profile classes), `resources/cmputils.py:5105`, `resources/general_msg_utils.py:1555`, `resources/deprecatedutils.py` (used by unit tests and one Mock CA import only)
- Wrong: The profile classes have no user. `deprecatedutils.generate_csr()` always raises ValueError with its own default name.
- Expected: Delete the unused classes and functions with the tests that only test them.
- Evidence: VERIFIED: grep for users; audit probe of `generate_csr()` (ValueError).
- Status: partly fixed on branch extract-shared-packages (a448f2c9: profile classes).
- Fix route: CMP PR.
- Branch: `chore/remove-dead-cmp-code`. Scope: Port a448f2c9; then `resources/deprecatedutils.py`: keep `_sign_crl_builder` (used by `mock_ca/mock_fun.py:27`) and what unit tests need, delete `generate_csr`. No absence tests.
- Check: `make unittest` and `make dryrun env=mock_ca` pass.
- Source: step3 BUG-22c; csr-names D6; layout plan DEAD-1.

#### CMP-123: `MAC Protection Algorithms Must Match` ignores the pkiconf; same_salt=True rejects a valid one

- Type: bug. Severity: high, a signature-protected or unprotected pkiconf passes the 12 verbose MAC tests.
- Location (upstream/main a35b1f79): `resources/protectionutils.py:1636-1645` (`mac_protection_algorithms_must_match`), callers `tests/verbose_cert_request_tests.robot:654` (`Validate Protection MUST Match`) and `resources/checkutils.py:1910` (`validate_pki_confirmation_message`)
- Wrong: With the default same_salt=False the pkiconf branch calls `_compare_mac_params(request_algo, response_algo, ...)` a second time. The pkiconf protectionAlg is read but never compared. A pkiconf that is signature-protected, unprotected, PBMAC1-protected, or PBM with another iterationCount or hash passes. With same_salt=True, `_compare_alg_id(pki_conf_id, response_algo, allow_null=False)` returns False as soon as the response has parameters. Then three identical PBM protectionAlg fields fail.
- Expected: RFC 9483 Section 3.2: "If present, the same kind of protection MUST be used for all messages of that PKI management operation." RFC 9483 Section 4.1.5: "The protection of all messages MUST be MAC-based." So an absent or non-MAC pkiconf protection must raise ValueError. Section 4.1.5 also says the parameters "should remain constant for message protection throughout this PKI management operation". The docstring promises a ValueError "if the `pkiconf` algorithm does not match the response algorithm when provided". So another algorithm or other parameters must raise ValueError too. Identical protectionAlg with same_salt=True must pass.
- Evidence: VERIFIED: new probe 2026-11-26 on an export of a35b1f79, keyword called directly. Controls: valid request, response and pkiconf pass; same_salt=True without pkiconf passes. A signature, unprotected, PBMAC1, PBM iterationCount=1 and PBM SHA-512 pkiconf all pass. Three identical protectionAlg with same_salt=True fail with "Protection algorithm mismatch between PKI Confirmation and CA response.". The 12 verbose tests tagged for_mac=True call the keyword with strict=${STRICT}, which is True in `config/mock_ca.resource:85`. No Robot file passes same_salt, so the false fail needs a direct call. `tests/cert_conf_tests.robot:535` passes the CA pkiconf as `response`, so that test is not affected.
- Status: open.
- Fix route: CMP PR.
- Branch: `fix/mac-pkiconf-check`. Scope: `mac_protection_algorithms_must_match` in `resources/protectionutils.py` and `unit_tests/tests_protection_misc/test_mac_protection_algorithms_must_match.py`. Check that the pkiconf has a MAC protectionAlg with the request OID. Then call `_compare_mac_params(request_algo, pki_conf_id, ...)`, also for same_salt=True. Keep the in-memory request as first operand: the decoded response as first operand raises TypeError for every valid PBM pkiconf (checked 2026-11-26). Overlap: PR #97 changes the salt rule and the docstring of the same function; merge it first. CMP-124 and CMP-127 change other functions of the same file.
- Check: Unit test: a signature-protected, unprotected, PBMAC1 and PBM iterationCount=1 pkiconf each raise ValueError; three identical PBM protectionAlg with same_salt=True pass.
- Source: defect search 2026-11-25 (MAC protection), verified 2026-11-25 (RFC and reproduction lens).

#### CMP-124: KemOtherInfo.kemContext is tagged IMPLICIT, so KEMBasedMac with a context is wrong

- Type: bug. Severity: high, a conforming peer that sets kemContext fails the KEMBasedMac check, and a suite message with a context carries a wrong MAC.
- Location (upstream/main a35b1f79): `resources/asn1_structures.py:86` (`KemOtherInfoAsn1`), `resources/protectionutils.py:2138-2140` (`compute_kem_based_mac_from_alg_id`), `resources/protectionutils.py:2224-2226` (`prepare_kem_other_info`)
- Wrong: kemContext is encoded as `[0] IMPLICIT`. The value "ctx" gives `80 03 637478`. The DER of KemOtherInfo is the KDF info, so the MAC key and the MAC are wrong whenever kemContext is present. Without kemContext the output is correct. `KemBMParameterAsn1` in the same file uses an explicit tag. Reachable through the argument `context` of `Protect PKIMessage KEMBasedMAC` (the argument `kem_context` is unused) and through `verify_kem_based_mac_protection`, which the Mock CA calls at `mock_ca/mock_fun.py:601`, `:609` and `mock_ca/prot_handler.py:744`.
- Expected: `[0] EXPLICIT`, so "ctx" gives `a0 05 04 03 637478`, as `pyasn1_alt_modules.rfc9810.KemOtherInfo` encodes it. RFC 9810 Appendix F, module PKIXCMP-2023: "DEFINITIONS EXPLICIT TAGS ::=" and "kemContext   [0] OCTET STRING OPTIONAL". RFC 9810 Section 5.1.3.4: "info is an additional input to the KDF, is called "context" in this document, and contains the DER-encoded KemOtherInfo structure".
- Evidence: VERIFIED: probe re-run 2026-11-26 on an export of a35b1f79. The reference is `rfc9810.KemOtherInfo`, cross-checked with hand-written DER, with HKDF-SHA256 and HMAC-SHA256 written with hashlib and hmac. Suite DER ends in `8003637478`, the reference in `a0050403637478`. Without a context the MAC is equal and a conforming message is accepted (positive control). A wrong MAC is rejected (negative control). With a context the MAC differs, and `verify_kem_based_mac_protection` rejects the conforming message with BadMessageCheck. No Robot test passes a context today. The unit test `test_compute_kem_based_mac_with_context` (`test_kem_based_mac.py:61`) uses `prepare_kem_other_info` as its reference, so it passes with the defect.
- Status: open.
- Fix route: CMP PR.
- Branch: `fix/kem-other-info-explicit-tag`. Scope: `resources/protectionutils.py`, `resources/asn1_structures.py` and `unit_tests/tests_pqc_and_hybrids/test_kem_related/test_kem_logic/test_kem_based_mac.py`. `prepare_kem_other_info` builds `rfc9810.KemOtherInfo` of pyasn1-alt-modules and assigns plain bytes to kemContext. `compute_kem_based_mac_from_alg_id` calls `prepare_kem_other_info`, so one builder is left. Delete `KemOtherInfoAsn1` and change the type of `kem_context` (`protectionutils.py:2251`); no other module imports the class. This takes the class out of the first class group of CMP-118, whose check "DER of old and new classes is equal" does not hold for this class with a context. Changing only the class is not enough: an IMPLICIT-tagged value assigned to `rfc9810.KemOtherInfo` raises KeyError (checked 2026-11-26). The module map keeps the KEMBasedMac builders in the CMP suite. No pushed pkixutils branch has the class. An uncommitted copy in the pkixutils-py working tree (branch feat/pkixutils-migration, `src/asn1_def.py:100-115`) has the same tag. Overlap: CMP-123 and CMP-127 change other functions of `protectionutils.py`.
- Check: Unit test with a fixed vector, quoting RFC 9810 Section 5.1.3.4 and Appendix F: KemOtherInfo with kemContext "ctx" encodes to hand-written DER that ends in `a0 05 04 03 637478`, and `compute_kem_based_mac_from_alg_id` with HKDF-SHA256 gives the MAC computed with hashlib and hmac. The test fails on a35b1f79.
- Source: defect search 2026-11-25 (MAC protection), verified 2026-11-25 (RFC lens) and 2026-11-26 (reproduction lens).

#### CMP-125: KGA rid of KTRI and KARI is checked against the response certificate, not the request certificate

- Type: bug. Severity: high, a server that follows errata 8183 and 8184 fails the six KTRI and KARI tests of `tests/kga.robot`, and a server that names its own certificate in rid passes them.
- Location (upstream/main a35b1f79): `resources/ca_kga_logic.py:279` and `:289-298` (`validate_not_local_key_gen` takes `extraCerts[cert_index]` of the response and passes it on), `:1968-1999` (`_check_recipient_identifier`, KTRI rid), `:1672-1736` (`validate_key_agree_recipient_info`: one `cmp_cert` for the originator check at `:1705` and the rid check at `:1734`), `:1768-1817` (`check_recip_enc_key`); Mock CA `resources/ca_ra_utils.py:966` (KTRI) and `:973-986` (KARI), through `:529` and `:535-541` (`_prepare_recip_info_for_kga`); callers `tests/kga.robot:57`, `:84`, `:108`, `:142` (KTRI), `:200`, `:230` (KARI)
- Wrong: The rid of KTRI and of the KARI RecipientEncryptedKey is compared with the certificate that `validate_not_local_key_gen` takes from the response: `extraCerts[0]`, the CA's protection certificate. A rid that names the request's protection certificate raises ValueError. A rid that names the CA certificate passes. `validate_not_local_key_gen` has no argument for the request certificate. `cert_index` only selects another certificate of the response: with the EE certificate in extraCerts and `cert_index=1` the KTRI check passes, but a server need not send that certificate. For KARI one certificate feeds the originator check and the rid check, so passing the EE certificate there breaks the originator check. The Mock CA puts its own certificate into rid for KTRI and KARI, so the suite and the Mock CA agree with each other. The same one-certificate KARI check also runs for encryptedCert (`resources/extra_issuing_logic.py:895`) and for the Mock CA POP encryptedKey (`resources/ca_ra_utils.py:2961`); `for_pop=True` skips the rid check and the originator check together.
- Expected: The rid identifies the request's protection certificate. The KARI originator stays the response's protection certificate; the errata do not change it. RFC 9483 Section 4.1.6.1, Verified erratum 8183: "MUST contain the subjectKeyIdentifier of the CMP protection certificate of the request message, if available. The subjectKeyIdentifier is equal the senderKID in the PKIHeader of that message." RFC 9483 Section 4.1.6.2, Verified erratum 8184: "MUST contain the subjectKeyIdentifier of the CMP protection certificate of the request message, if available, in the rKeyId choice." RFC 5652 Section 6.2.1: "rid specifies the recipient's certificate or key that was used by the sender to protect the content-encryption key." RFC 5753 Section 3.1.1: "The RecipientEncryptedKey KeyAgreeRecipientIdentifier MUST contain either the issuerAndSerialNumber identifying the recipient's certificate or the RecipientKeyIdentifier containing the subject key identifier from the recipient's certificate." The original text of both RFC 9483 sections says only "the CMP protection certificate". The code follows that wording; the errata correct it.
- Evidence: VERIFIED: three saved verifier probes re-run 2026-11-26 on an export of a35b1f79. `verify/H14-repro/probe_h14.py` builds the certificates with cryptography and the EnvelopedData with pyasn1, with a real RSA CEK (KTRI) and a real stdDH-sha256 + AES-256 key wrap (KARI); response extraCerts = [CA certificate]. rid = CA SKI: the CEK is found and the content decrypts in `validate_enveloped_data`, and `validate_not_local_key_gen` passes the rid check (it then stops at the placeholder SignedData). rid = EE SKI (the request certificate): ValueError "The `subjectKeyIdentifier` in the CMP protection certificate does not match the recipient identifier", for KTRI and KARI, in both functions. A third-party SKI gives the same ValueError. extraCerts = [CA, EE] with `cert_index=1` and rid = EE SKI passes the KTRI rid check. A KARI originator of a third party is rejected, so the originator check works. `verify/H18-repro/probe.py` (three EC certificates with their own SKI) and `verify/H18-rfc/w_kari_rid.py` (`data/unittest/ecc_cert_ski.pem`, `rsa_cert_ski.pem`) call the KARI check with `cmp_cert` = response certificate and give the same result. READ: the Mock CA sets the KTRI rid certificate to `cmp_protection_cert` (`ca_ra_utils.py:966`) and passes `ca_cert` to `prepare_kari`, which derives originator and rid from it (`:984`, `:535-541`). `tests/kga.robot` protects the requests with `KGA_KTRI_CERT` and `KGA_KARI_CERT` and has no way to pass them to the check. Erratum texts checked with the RFC Editor errata list.
- Status: open.
- Fix route: CMP PR.
- Branch: `fix/kga-rid-request-cert`. Scope: `validate_not_local_key_gen` (KGA profile rule, stays in CMP) gets the request's protection certificate as a new argument and uses it for the rid. The response certificate stays for the KARI originator, the key agreement and the KGA checks (`:312`). `tests/kga.robot` passes `${KGA_KTRI_CERT}` and `${KGA_KARI_CERT}`. Mock CA (`ca_ra_utils`, goes to mock_ca/): rid from `client_cert` for KTRI and KARI; `prepare_kari` already has a `rid` argument, so `envdatautils` needs no change. Adapt `unit_tests/tests_ca_ra_utils/test_build_kga_for_ktri.py` and `test_build_kga_for_kari.py`. Suite and Mock CA change in the same PR, or the Mock CA run fails. The KARI validator (`validate_key_agree_recipient_info`, `check_recip_enc_key`) is the CMS part of `ca_kga_logic` and goes to pkixutils.cms (slice S6a/S6b cms_enveloped, not written) by the module map. There it gets a separate recipient certificate for the rid and keeps the originator check on the sender certificate; no change of the CMP copy (DEC-01). No pkixutils branch has a KARI check yet (grep of origin/main, integrate-main, cms-first-slice). So the KARI half of this PR waits for the switch to pkixutils.cms (CMP-044). Overlap: CMP-128 changes `_validate_kga_certificate` in the same file. Related: CMP-087 only asks to quote the errata in `kga.robot`.
- Check: Unit test: a KTRI response whose rid is the SKI of the request certificate passes `validate_not_local_key_gen`; a rid of the response certificate or of a third party fails. A Mock CA KGA response has rid = SKI of the client certificate. KARI, once pkixutils.cms has the rid argument: a pkixutils.cms test where originator = SKI of the response certificate and rid = SKI of the request certificate passes, rid = SKI of the response certificate is refused, the same pair passes and fails for issuerAndSerialNumber, and a third-party originator fails. Mock CA run: the six KTRI and KARI tests of `kga.robot` pass.
- Source: defect search 2026-11-25 (CMS and EC), verified 2026-11-26 (RFC and reproduction lens). Related: CMP-134 and CMP-140 touch the same KGA validators.

#### CMP-126: Root CA update check accepts a newWithOld that certifies another key than newWithNew

- Type: bug. Severity: high, the positive root CA update test passes when the CA sends a newWithOld for a wrong key.
- Location (upstream/main a35b1f79): `resources/general_msg_utils.py:269-298` (`validate_root_ca_key_update_value_structure`), callers `resources/general_msg_utils.py:236-264` (`process_root_ca_update`) and `:185-232` (`validate_get_root_ca_cert_update`), Robot callers `tests/support_messages.robot:72` and `:88`
- Wrong: Line 286 checks only the issuer name and the signature of newWithOld against the old root. Nothing compares the public key of newWithOld with the public key of newWithNew. A newWithOld that certifies an unrelated key passes, with and without oldWithNew. The old root certificate itself passes as newWithOld. The only public key comparison (lines 293-296) is old root against oldWithNew, inside `if old_with_new is not None`.
- Expected: ValueError when the public key of newWithOld differs from the public key of newWithNew. The check must run also when oldWithNew is absent. RFC 9483 Section 4.3.2: "newWithOld REQUIRED -- MUST be present if infoValue is present -- MUST contain a certificate containing the new public root CA key signed with the old private root CA key".
- Evidence: VERIFIED: probe re-run 2026-11-26 on an export of a35b1f79. It builds EC P-256 roots with the cryptography library and calls `validate_root_ca_key_update_value_structure`. A correct update passes, with and without oldWithNew (positive controls). A newWithOld signed by a foreign key fails (negative control). A newWithOld for an unrelated key signed by the old root passes, with and without oldWithNew. The old root as newWithOld passes. `process_root_ca_update` with a RootCaKeyUpdateValue decoded from hand-built DER gives the same results. The Robot tests were not run.
- Status: open.
- Fix route: CMP PR.
- Branch: `fix/root-ca-update-new-with-old-key`. Scope: `validate_root_ca_key_update_value_structure` in `resources/general_msg_utils.py` compares `load_public_key_from_cert(new_with_old)` with `load_public_key_from_cert(new_with_new)`, outside the `if old_with_new is not None` block. Plus `unit_tests/tests_protocol_related/test_support_messages/test_validate_get_root_ca_cert_update.py`. A check of subject or subjectKeyIdentifier is not enough, because a wrong certificate can copy both. Same file as PR #98-#101 and #103, other function. The module map keeps `general_msg_utils` in the CMP suite.
- Check: Unit test quoting RFC 9483 Section 4.3.2: a newWithOld for an unrelated key, signed by the old root, raises ValueError with and without oldWithNew. A correct update still passes. The test fails on a35b1f79.
- Source: defect search 2026-11-25 (CMP protocol), verified 2026-11-26 (RFC and reproduction lens).

#### CMP-127: Signature protection with the key from extraCerts does not check the protectionAlg parameters

- Type: bug. Severity: medium, a server response with wrong protectionAlg parameters passes the signature protection checks; the signature itself is still verified.
- Location (upstream/main a35b1f79): `resources/protectionutils.py:1308-1339` (`_verify_pki_message_sig`, route without `public_key` at `:1336-1338`), `resources/protectionutils.py:2563` (`_validate_ecc_alg_id`, reached only through `verify_signature_with_alg_id`), `resources/checkutils.py:980` and `:1035` (`check_protection_alg_conform_to_spki`, `check_protection_alg_field`: they compare OIDs only); callers without `public_key`: `mock_ca/prot_handler.py:666`, `resources/checkutils.py:488`, `:490`, `:772`, `tests/lwcmp.robot:1399` (`Verify PKIMessage Protection`)
- Wrong: Without `public_key` (the normal case) the key comes from extraCerts[0]. The function takes only the hash name from the OID and calls `certutils.verify_signature_with_cert`. It never reads `protectionAlg.parameters`. So sha256WithRSAEncryption with an OCTET STRING or with RSASSA-PSS-params is accepted. ecdsa-with-SHA256, ecdsa-with-SHA384, id-ecdsa-with-shake128, id-ecdsa-with-shake256 and id-Ed25519 with NULL or with an OCTET STRING are accepted too. With `public_key` the function calls `verify_signature_with_alg_id`, which raises BadSigAlgIDParams for the same messages. So one message gets two verdicts. Only `check_signature_alg_is_consistent` (`protectionutils.py:1649`) rejects parameters. It runs only in `Signature Protection Must Match`, with a pkiConf or pollRep. The Mock CA verifies requests with the same function. On the same path an ECDSA signature under sha256WithRSAEncryption also verifies; only `check_protection_alg_field` catches that.
- Expected: The parameters are checked also when the key comes from extraCerts. sha*WithRSAEncryption accepts NULL and absent and refuses anything else. ecdsa-with-SHA2, id-ecdsa-with-shake128/256 and id-Ed25519 refuse any parameters. RFC 9481 Section 3 lists the "protectionAlg field of PKIHeader" as a place for these identifiers. Sections 3.1 and 3.2 point to RFC 5754 Sections 3.2 and 3.3. RFC 5754 Section 3.2 (same text in RFC 4055 Section 5): "When any of these four object identifiers appears within an AlgorithmIdentifier, the parameters MUST be NULL.  Implementations MUST accept the parameters being absent as well as present." RFC 5754 Section 3.3: "When any of these four object identifiers appears within an AlgorithmIdentifier, the parameters field MUST be absent." RFC 8702 Section 3.2.2 for the SHAKE OIDs: "The encoding MUST omit the parameters field." RFC 8410 Section 6 for Ed25519: "When used to identify signature algorithms, the parameters MUST be absent."
- Evidence: VERIFIED: two probes 2026-11-26 on an export of a35b1f79: `entries/H11/probe.py` (re-run again in the consistency pass) and `entries/H17/probe.py` (extends `verify/H17-repro/probe.py`, which was also re-run). Both sign a pkiconf, put the certificate in extraCerts[0] and round-trip the message through DER. Without `public_key`, `verify_pkimessage_protection` accepts RSA PKCS #1 v1.5 with an OCTET STRING or RSASSA-PSS-params. It also accepts the four ECDSA OIDs and id-Ed25519 with NULL or an OCTET STRING, and so does `check_pkimessage_signature_protection`. With `public_key=` the same messages raise BadSigAlgIDParams. Controls: RSA with NULL and ECDSA or Ed25519 without parameters are accepted on both routes; a broken signature gives InvalidSignature on both routes. The sha256WithRSAEncryption side effect comes from the re-run of `verify/H17-repro/probe.py`. The Mock CA call at `prot_handler.py:666` passes no `public_key`; it was read, not run. The RFC 5754, 8702 and 9481 quotes were checked against the fetched texts and no erratum touches them; RFC 8410 Section 6 was checked against the fetched text in the consistency pass.
- Status: open.
- Fix route: CMP PR.
- Branch: `fix/verify-sig-prot-alg-params`. Scope: `_verify_pki_message_sig` in `resources/protectionutils.py` and one unit test. Before `certutils.verify_signature_with_cert`, call the existing `_validate_ecc_alg_id(prot_alg_id)` for ECDSA and EdDSA OIDs, and accept only NULL or absent parameters for sha*WithRSAEncryption. Do not call `_validate_sig_alg_id` or `_validate_rsa_sig_alg_id` unchanged: they refuse absent RSA parameters. That refusal is a separate defect of the generic validator (also seen on the `public_key` route); by the module map it goes to keyutils-py. Do not change `_validate_ecc_alg_id` or `checkutils.check_protection_alg_conform_to_spki`; both go to keyutils-py by the module map. Overlap: PR #95, #96, #97, CMP-031, CMP-123 and CMP-124 change other functions of the same file. PR #95 checks the same parameters in `check_signature_alg_is_consistent` only.
- Check: Unit test in `unit_tests/tests_protection_misc/test_pkimessage_protection.py`, with the key in extraCerts: sha256WithRSAEncryption with an OCTET STRING, and ecdsa-with-SHA256, id-ecdsa-with-shake128 and id-Ed25519 with NULL parameters raise BadSigAlgIDParams. sha256WithRSAEncryption with NULL or absent parameters and ECDSA without parameters still pass. Mock CA run: no changed result.
- Source: defect search 2026-11-25 (RSA and EC), verified 2026-11-26 (RFC and reproduction lens).

#### CMP-128: KGA check rejects a SignedData chain that leaves out the self-signed root

- Type: bug. Severity: medium, a server that leaves out the self-signed root, as RFC 9483 advises in non-normative words ("should not"), fails every positive KGA test; no untrusted chain is accepted.
- Location (upstream/main a35b1f79): `resources/ca_kga_logic.py:1281-1282` (`_validate_kga_certificate`, `certificates_are_trustanchors([certs[-1]])`) and `:1297` (`verify_cert_chain_openssl(cert_chain=certs)`). The caller is `validate_signed_data_structure` at `:1236`. It is reached from `validate_not_local_key_gen` (`:303`), which `tests/kga.robot` calls 8 times as `Validate Not Local Key Gen`.
- Wrong: The check requires the last certificate of SignedData.certificates to be a trust anchor. `cert_in_list` compares DER bytes. So a chain [KGA] or [KGA, intermediate] that the configured anchor issued raises SignerNotTrusted ("Certificates are not trust anchors!"). The OpenSSL step after it uses the last certificate of the given chain as the trust anchor, so it also needs the root in the chain. The PQ/hybrid branch runs only after the anchor check, so it has the same limit.
- Expected: RFC 9483 Section 4.1.6: "certificates REQUIRED -- MUST contain the certificate for the private key used to sign the signedData content, together with its chain -- The first certificate in this field MUST be the KGA certificate used for protecting this content -- Self-signed certificates should not be included and MUST NOT be trusted based on their inclusion in any case". Accept the chain when its last certificate is a trust anchor or is issued by one. Complete the chain with that anchor from the trust store before the OpenSSL step. A chain to an unknown CA stays rejected, also when that CA has the same name as an anchor.
- Evidence: VERIFIED: probe run on 2026-11-26 on an export of a35b1f79. It builds P-256 chains with cryptography, puts only the root in the trust store and calls `_validate_kga_certificate` directly. [KGA, root] and [KGA, intermediate, root] are accepted. [KGA] and [KGA, intermediate] without the root raise SignerNotTrusted. A foreign root with the same name stays rejected, and so does an untrusted issuer. The RFC text was checked, and so were errata 7833, 8183, 8184, 8663, 8806 and 9052. None of them touches this field.
- Status: open.
- Fix route: CMP PR.
- Branch: `fix/kga-chain-without-root`. Scope: `_validate_kga_certificate` in `resources/ca_kga_logic.py` and one unit test. The certificate rules of RFC 9483 Section 4.1.6 are a KGA profile rule. By the module map that rule stays in the CMP suite. `pkixutils.cms.verify_cms_signed_data` leaves trust to the caller. Use the existing certutils helpers `load_truststore` and `build_chain_from_list`. No certutils change. Overlap: CMP-125 changes `validate_not_local_key_gen` in the same file; CMP-090 (PR #32) changes the PQ/hybrid branch of this function.
- Check: Unit test in `unit_tests/tests_protocol_related/test_kga_logic/`. [KGA] issued by the anchor is accepted. [KGA, foreign root with the same name] raises SignerNotTrusted, and so does [KGA] from an unknown issuer.
- Source: defect search 2026-11-25 (CMS), verified 2026-11-26 (RFC and reproduction lens).

#### CMP-129: Batch response check matches only the last request of each body type and accepts pollReq

- Type: bug. Severity: medium, the test "CA MUST Accept Valid Nested Batch Message" passes when the answers to two of its three ir are lost and other messages take their place.
- Location (upstream/main a35b1f79): `resources/checkutils.py:2038` (`validate_ids_and_nonces_for_nested_response`, `req_pair[body_name] = ...`), `resources/checkutils.py:2040-2041` (`allowed_answer_bodies`, `always_allowed`), caller `tests/pki_mgmt_entity_op.robot:188`
- Wrong: `req_pair` is a dict keyed by the body name. A later request of the same type overwrites an earlier one, so only the last request of each type is matched. The Robot test sends three inner ir (`Generate Protected Nested PKIMessage`, `FOR ${i} IN RANGE 3`), so two of them are never matched. The length check runs first, so a plain drop fails. A lost answer that is replaced by a copy of another answer or by an unrelated error passes. `always_allowed` holds `pollReq`, a message only the EE sends, so an ir answered with pollReq passes. The docstring says pollReq is a valid answer to a p10cr. `allowed_answer_bodies` has no rr, certConf or pollReq, so a conformant answer to these raises KeyError instead of passing.
- Expected: Every inner request is matched by its senderNonce and transactionID. ir->ip, cr/p10cr->cp, kur->kup, genm->genp, rr->rp, certConf->pkiconf, pollReq->pollRep or the final response. error is allowed for every request. pollReq is never an answer. RFC 9483 Section 5.2.2.2: "An upstream nested message may contain request messages, e.g., ir, cr, p10cr, kur, pollReq, certConf, rr, or genm." and "The downstream nested message MUST bundle all available individual response messages (e.g., ip, cp, kup, pollRep, pkiConf, rp, genp, or error) for all original request messages of the upstream nested message. While unbundling the downstream nested message, the former PKI management entity must determine lost and unexpected responses based on the previously stored transactionIDs." RFC 9483 Section 4.4: "In response to an ir/cr/kur/p10cr message, it must place the status "waiting" in an ip/cp/kup message and for responses to other request message types in an error message."
- Evidence: VERIFIED: two probes re-run 2026-11-26 on an export of a35b1f79. They build the nested messages with pyasn1 and `rfc9480`, not with the suite helpers. Positive controls pass: ir+genm answered ip+genp, three ir answered ip, ir answered error. Negative controls fail: ir answered genp, ir+ir with the second answer lost, ir+genm with the ir answer lost. Defects: ir+ir with the first answer lost passes. Three ir with only the third answered passes. ir+ir with the first answer replaced by an unrelated error or ip passes. ir answered pollReq passes. rr->rp, certConf->pkiconf and pollReq->pollRep raise KeyError. No Robot test sends rr, certConf or pollReq inside a nested message today (CMP-078), so the KeyError is not reached yet. The unit tests in `test_validate_batching_response.py` use one p10cr only. No erratum on RFC 9483 Section 4.4 or 5.2.2.2.
- Status: open.
- Fix route: CMP PR.
- Branch: `fix/nested-response-id-match`. Scope: `validate_ids_and_nonces_for_nested_response` in `resources/checkutils.py` and `unit_tests/tests_protocol_related/test_nested_related/test_validate_batching_response.py`. Loop over the inner requests, not over a dict keyed by body name. Look up (senderNonce, transactionID) in the response dict. Extend the map with rr, certConf and pollReq. Keep only error in `always_allowed`. An unknown request type raises ValueError, not KeyError. Fix the docstring. Adding the missing types alone removes the KeyError but keeps the lost answers. Putting pollRep in `always_allowed` accepts pollRep as the answer to an ir, which RFC 9483 Section 4.4 does not allow. Do this before CMP-078, which adds rr and certConf to the batches.
- Check: Unit test quoting RFC 9483 Section 5.2.2.2: three ir where the first two answers are replaced by copies of the third answer give ValueError. ir answered with pollReq gives ValueError. rr->rp, certConf->pkiconf and pollReq->pollRep pass. Three ir answered ip pass. On a35b1f79 the first two cases pass instead of failing, and the third raises KeyError.
- Source: defect search 2026-11-25 (CMP protocol), verified 2026-11-26 (RFC and reproduction lens).

#### CMP-145: Report unsupported genp OIDs by name in test diagnostics

- Type: todo. Severity: low, improve the diagnostic when a server reports unsupported request OIDs; no conformance rule changes.
- Location (upstream/main a35b1f79): `resources/general_msg_utils.py:836-863` (`validate_general_response`).
- Current behavior: Generic `genp` validation checks the body and its entry count but does not decode `id-it-unsupportedOIDs` for the test log. Operation-specific validators can report a missing expected response OID without identifying which OIDs the server declined.
- Expected: When a `genp` includes `id-it-unsupportedOIDs`, decode the nonempty OID list described in [RFC 9810 Section 5.3.19.7](https://www.rfc-editor.org/rfc/rfc9810.html#section-5.3.19.7). Log every entry in order: use the known name and dotted OID when a name is available, for example `id-it-caCerts (1.3.6.1.5.5.7.4.17)`, and the dotted OID alone otherwise. Warn explicitly on an absent or malformed list. Do not count list members as extra `genp` entries or accept a report in place of the expected operation-specific response.
- Evidence: VERIFIED: 198 protocol unit tests pass in the local follow-up, including a mixed list of named and unnamed OIDs, malformed reports, and an ordinary response without a warning. A Robot Framework smoke test confirms the named diagnostic appears in its log and the operation-specific validator still rejects the response.
- Status: local changes, no PR.
- Fix route: CMP PR, separate from #98 (response entry count) and CMP-144 (Mock CA generation).
- Branch: `feat/genp-unsupported-oid-diagnostics`. Scope: `resources/general_msg_utils.py` and `unit_tests/tests_protocol_related/test_support_messages/test_unsupported_oid_diagnostics.py`.
- Check: Assert the exact diagnostic for several OIDs in one response entry and that `validate_get_ca_certs` still rejects a report instead of its expected response. Verify a malformed list logs a warning and an ordinary `genp` is unchanged.
- Source: follow-up to CMP-144 and PR #98.

### Shared code (X.509, CMS, CRMF, crypto)

#### CMP-036: is_ca_cert returns True for cA FALSE

- Type: bug. Severity: high, the cross-certificate check "is not a CA" never fires.
- Location (upstream/main a35b1f79): `resources/certutils.py:2363`, callers `resources/certutils.py:2405` and `:2412`
- Wrong: The function returns `basic_constraints["cA"].isValue`. cA is a DEFAULT field and always has a value.
- Expected: `bool(basic_constraints["cA"])` (RFC 5280 Section 4.2.1.9).
- Evidence: VERIFIED: audit probe: certificate with cA FALSE gives True; without the extension it gives None. The two callers use the result directly.
- Status: fixed on branch extract-shared-packages (fe7c9ab4).
- Fix route: pkixutils.
- Branch: none. Scope: certutils goes to pkixutils.x509 (slice S4, not written). Return `bool(basic_constraints["cA"])` as in fe7c9ab4. No CMP change (DEC-01).
- Check: `test_is_ca_cert.py` of fe7c9ab4, ported to pkixutils.
- Source: session 2026-11-24; step3 BUG-18; layout plan BUG-18; llm-friendly memory.

#### CMP-037: verify_ca_basic_constraints has wrong pathLenConstraint rules

- Type: bug. Severity: medium, wrong CA verdicts in both directions.
- Location (upstream/main a35b1f79): `resources/certbuildutils.py:2513-2581`
- Wrong: The `cA is False` test is never true for a pyasn1 Boolean. cA FALSE with pathLen 0 is accepted. cA TRUE with pathLen 0 is rejected.
- Expected: RFC 5280 Section 4.2.1.9: pathLenConstraint only with cA TRUE, value 0 is allowed.
- Evidence: VERIFIED: audit probe for pathLen 0 and 5; the Mock CA issues a certificate for cA FALSE with pathLen 0.
- Status: partly fixed on branch extract-shared-packages (fa8da1ad, 0df50527); cA TRUE with pathLen 0 is open.
- Fix route: pkixutils.
- Branch: none. Scope: The function checks a CertTemplate, so it goes to pkixutils.crmf (slice S7, not written). Take fa8da1ad and 0df50527 and also allow cA TRUE with pathLen 0. No CMP change (DEC-01).
- Check: four cases in pkixutils: cA TRUE and pathLen 0 or 1 accepted, cA FALSE and pathLen 0 or 1 rejected.
- Source: step3 BUG-18 and review; layout plan BUG-18.

#### CMP-038: The migration keyUsage check rejects every PQ signature certificate with keyUsage

- Type: bug. Severity: medium, a positive PQ test fails.
- Location (upstream/main a35b1f79): `resources/certutils.py:2085`
- Wrong: `if` instead of `elif` before the KEM branch, so signature keys run into the final `else`.
- Expected: `elif`.
- Evidence: VERIFIED: audit probe: ML-DSA-44 with digitalSignature raises "Unsupported public key type".
- Status: fixed on branch extract-shared-packages (c700df0b).
- Fix route: pkixutils.
- Branch: none. Scope: certutils goes to pkixutils.x509 (slice S4, not written). Use `elif` as in c700df0b. No Robot suite of upstream/main uses the keyword. No CMP change (DEC-01).
- Check: the three tests of c700df0b, ported to pkixutils.
- Source: step3 BUG-18c.

#### CMP-039: Cross-certificate key identifiers are compared the wrong way

- Type: bug. Severity: medium, an AKI that does not match the issuer SKI is accepted.
- Location (upstream/main a35b1f79): `resources/certutils.py:2366-2391` (`_validate_key_identifiers`)
- Wrong: `ski_issuer_cert == aki_cert` compares bytes with a pyasn1 structure, and it raises on equality. A missing AKI is not rejected.
- Expected: Decode the AKI and raise if keyIdentifier differs (RFC 5280 Section 4.2.1.1).
- Evidence: VERIFIED: audit probe: a cross certificate with a foreign AKI passes.
- Status: open.
- Fix route: pkixutils.
- Branch: none. Scope: certutils moves to pkixutils.x509. Check that pkixutils has the right comparison; no CMP change.
- Check: pkixutils unit test with a foreign AKI.
- Source: step3 new findings.

#### CMP-040: OpenSSL chain verification shares one temporary directory

- Type: bug. Severity: medium, parallel unit tests race; a missing openssl binary looks like an untrusted signer.
- Location (upstream/main a35b1f79): `resources/certutils.py:791-894`, `resources/certutils.py:830-831`, `resources/certutils.py:979`
- Wrong: The function deletes the shared `data/tmp_crl`. Every exception becomes SignerNotTrusted.
- Expected: One temporary directory per call; BadConfig if openssl cannot be started.
- Evidence: READ: the code at upstream/main; branch commits have tests.
- Status: fixed on branch extract-shared-packages (35cd7b53, c13e06f3).
- Fix route: pkixutils.
- Branch: none. Scope: certutils goes to pkixutils.x509 (slice S4, not written). One temporary directory per call and BadConfig, as in 35cd7b53 and c13e06f3. No CMP change (DEC-01).
- Check: the tests of both commits, ported to pkixutils.
- Source: step3 BUG-16; layout plan BUG-16.

#### CMP-041: POPO builders: OID branch raises, default choice differs

- Type: bug. Severity: medium, X25519 and X448 requests get keyEncipherment instead of keyAgreement.
- Location (upstream/main a35b1f79): `resources/cmputils.py:2024`, `resources/cmputils.py:1858`, `resources/cmputils.py:1882`
- Wrong: `prepare_sig_popo_structure` assigns the AlgorithmIdentifier to itself when it gets an OID. `prepare_popo` defaults `use_key_enc` to True.
- Expected: Keep the OID; default None.
- Evidence: VERIFIED: audit probe: KeyError for the OID; keyEncipherment and keyAgreement from the two builders.
- Status: fixed on branch extract-shared-packages (a530242c, 2e6475de).
- Fix route: pkixutils.
- Branch: none. Scope: POPO builders go to pkixutils.crmf (slice S7, not written). Take a530242c and 2e6475de. No CMP change (DEC-01).
- Check: the tests of both commits, ported to pkixutils.
- Source: step3 BUG-11, BUG-13.

#### CMP-042: ECC-CMS-SharedInfo carries the KEK length in octets

- Type: bug. Severity: medium, key agreement with a peer that follows the RFC fails.
- Location (upstream/main a35b1f79): `resources/envdatautils.py:1656`
- Wrong: `supp_pub_info=None` writes 16, 24 or 32. The default 256 ignores `key_wrap_oid`. `get_aes_keywrap_length` documents `aes128-wrap`, but only `aes128_wrap` works.
- Expected: RFC 5753 Section 7.2: length of the KEK in bits.
- Evidence: VERIFIED: audit probe: suppPubInfo 00000010 for AES-128; the hyphen name raises ValueError.
- Status: fixed on branch extract-shared-packages (2ce12af8: the `None` case); the default and the docstring are open.
- Fix route: pkixutils.
- Branch: none. Scope: Key agreement is owned by keyutils-py: `_kari.py` on its branch `algorithm-provider` writes the KEK length in bits and `tests/test_kari.py` checks it against bytes written by hand (read 2026-11-25, not run). Nothing to port. No CMP change (DEC-01).
- Check: `tests/test_kari.py` of keyutils-py.
- Source: step3 BUG-24 and new findings.

#### CMP-043: modify_random_str ignores index 0 and may change only the case

- Type: bug. Severity: low, a negative test can send an equal name.
- Location (upstream/main a35b1f79): `resources/cmputils.py:5686-5703`
- Wrong: `index or random` treats 0 as not given. `a` to `A` is no change for a name (RFC 5280 Section 7.1).
- Expected: `index if index is not None else ...`; skip case-only changes.
- Evidence: VERIFIED: audit probe over many runs.
- Status: fixed on branch extract-shared-packages (96009416).
- Fix route: pkixutils.
- Branch: none. Scope: By the module map the function goes to pkixutils.mutate (not written). Take 96009416. No CMP change (DEC-01).
- Check: the two tests of 96009416, ported to pkixutils.
- Source: step3 BUG-27.

#### CMP-044: KGA SignedData is signed over the wrong bytes

- Type: bug. Severity: high, no other CMS implementation can verify it.
- Location (upstream/main a35b1f79): `resources/envdatautils.py:515-518`, `resources/ca_kga_logic.py:1227-1240`
- Wrong: The signature covers DER(encapContentInfo), although signedAttrs are present. Signer and verifier share the mistake.
- Expected: RFC 5652 Section 5.4: the signature covers DER(signedAttrs).
- Evidence: READ: the code at upstream/main; on the branch an OpenSSL-made SignedData failed before and passes after (cms-suite).
- Status: fixed on branch origin/use-pkixutils-cms (874b21c2, uses pkixutils.cms); a fix inside the CMP copy is on origin/claude/signeddata-structure-tests-dba577 (117244e9).
- Fix route: pkixutils.
- Branch: none. Scope: Approved plan: the CMP suite switches to pkixutils.cms and deletes its copy. Blocked: the pkixutils repository is private, so upstream CI cannot install it (DEC-03).
- Check: `unit_tests` test with OpenSSL-made SignedData from 874b21c2.
- Source: cms-suite BUG-24.

#### CMP-045: recipientInfos index is ignored; KARI KDF hash is fixed to SHA-256

- Type: bug. Severity: medium, only the first recipient is ever opened.
- Location (upstream/main a35b1f79): `resources/ca_kga_logic.py:1018-1036`, `resources/ca_kga_logic.py:183-190`
- Wrong: `recip_info_index` is checked but not passed on.
- Expected: Open the recipient that was asked for; take the hash from the algorithm identifier.
- Evidence: READ: the code at upstream/main; shared-crypto has expected-failure tests for both.
- Status: fixed on branch shared-crypto (local, not pushed; 88ae113b, 0c3b5606).
- Fix route: pkixutils.
- Branch: none. Scope: CMS part; crypto goes to keyutils-py. No CMP change outside the planned switch.
- Check: Tests b9f4e459 and a9959a58 of shared-crypto pass as normal tests.
- Source: layout plan BUG-19; in-code TODO `resources/ca_kga_logic.py:183`.

#### CMP-046: RSA-KEM, HKDF-SHA3, PBKDF2, OAEP, PSS-SHAKE and ECMQV defects of the host crypto copies

- Type: bug. Severity: medium, interoperability with other implementations fails for these algorithms.
- Location (upstream/main a35b1f79): `resources/cryptoutils.py`, `resources/envdatautils.py`, `resources/protectionutils.py:2094`, `resources/ca_kga_logic.py:2292`, `resources/prepare_alg_ids.py`, `resources/oid_mapping.py`, `pq_logic/pq_utils.py`
- Wrong: The differential test against keyutils-py lists 71 decisions of class host-bug. Examples: PBKDF2 parameters decoded as AlgorithmIdentifier, RSA-KEM sender uses OAEP, PSS with salt length 0 is invalid, SHAKE-PSS uses MGF1, `SLH-DSA` with `hash_alg="sha256"` silently selects the pre-hash OID.
- Expected: One implementation in keyutils-py.
- Evidence: VERIFIED: audit probe for PBKDF2 after DER decoding (PyAsn1Error) and for the SLH-DSA OID (...3.35 instead of ...3.20); the others are CLAIMED by step4 H1.
- Status: fixed on branch shared-crypto (local, not pushed; head b74d2e6e).
- Fix route: pkixutils.
- Branch: none. Scope: Target package is keyutils-py. The switch of the CMP suite is one planned series; do not fix single defects in the copy.
- Check: The suite's unit and Mock CA gates of shared-crypto; differences in the H1 inventory are explained there.
- Source: step4 H1; layout plan BUG-3, BUG-4, BUG-5, BUG-20, BUG-21.

#### CMP-047: DHBasedMac and PasswordBasedMac derive the key wrongly in some cases

- Type: bug. Severity: medium, fails against a conforming peer if owf and MAC hash differ, or with GMAC/KMAC.
- Location (upstream/main a35b1f79): `resources/protectionutils.py:485-507`, `resources/protectionutils.py:566-571`
- Wrong: DHBasedMac keys AES-GMAC and KMAC with the raw DH result. PasswordBasedMac iterates the hash of the MAC, not the `owf` field.
- Expected: RFC 9810 Section 5.1.3.2 and Section 5.1.3.1: OWF of the DH result; iterate the OWF of the parameters.
- Evidence: READ: the code at upstream/main.
- Status: fixed on branch shared-crypto (local, not pushed; a645d43c, 8097f81a).
- Fix route: pkixutils.
- Branch: none. Scope: User decision 2026-11-22: no separate upstream fix, the suite inherits the pkixutils facade.
- Check: Vectors of pkixutils.crypto.
- Source: openssl-pbm memory (D9); csr-slice memory.

#### CMP-048: protectionAlg check accepts Ed448 for an Ed25519 certificate

- Type: bug. Severity: medium, a wrong response of a server passes.
- Location (upstream/main a35b1f79): `resources/checkutils.py:999-1000`
- Wrong: Both EdDSA OIDs are accepted for both key types.
- Expected: Equal OIDs.
- Evidence: VERIFIED: audit probe: Ed448 identifier with an Ed25519 certificate returns True.
- Status: fixed on branch shared-crypto (local, not pushed; 1849fc85, 4e728c97).
- Fix route: pkixutils.
- Branch: none. Scope: By the module map this function goes to keyutils-py. No CMP change (DEC-01).
- Check: Unit test with swapped EdDSA types.
- Source: layout plan BUG-2.

#### CMP-049: Certificates from a template are always signed with SHA-256

- Type: bug. Severity: low, `hash_alg` has no effect.
- Location (upstream/main a35b1f79): `resources/certbuildutils.py:1751`, `resources/certbuildutils.py:1858-1893`
- Wrong: `build_cert_from_cert_template(..., hash_alg="sha512")` gives ecdsa-with-SHA256. A duplicate SKI is possible (template plus `prepare_extensions`).
- Expected: Use the requested hash.
- Evidence: VERIFIED: audit probe: signature OID 1.2.840.10045.4.3.2.
- Status: open.
- Fix route: pkixutils.
- Branch: none. Scope: Goes to pkixutils.x509. No CMP change.
- Check: pkixutils unit test.
- Source: layout plan BUG-17.

#### CMP-050: Distinguished names: parsing, value types and bounds

- Type: bug. Severity: medium, names with escapes, commas or other characters are built wrong.
- Location (upstream/main a35b1f79): `resources/prepareutils.py:48-98`, `:357-390`, `:439-443`, `:473`, `resources/oidutils.py:862`, `resources/utils.py:417`
- Wrong: Escaped spaces are lost, hexstrings are taken as text, wrong characters in PrintableString and IA5String, no upper bounds, the documented example raises, `SN` means serialNumber, multi-valued RDN and `CN=a=b` raise.
- Expected: RFC 4514 and RFC 5280 Appendix A (sections not verified).
- Evidence: VERIFIED: csr-names probe run again on upstream/main, all outputs as reported.
- Status: open.
- Fix route: pkixutils.
- Branch: none. Scope: User rule: fix only in pkixutils. No CMP change.
- Check: pkixutils tests of the csr-names branch.
- Source: csr-names D1, D2, D3, D4, D5, D10, D11, D12, D22.

#### CMP-051: Names as text lose order, RDNs and UID

- Type: bug. Severity: medium, template subject, issuer and oldCertId differ from the certificate.
- Location (upstream/main a35b1f79): `resources/utils.py:407`, `resources/certbuildutils.py:1174`, `:1239`, `:1607`, `resources/cmputils.py:542`
- Wrong: `get_openssl_name_notation` reverses the RDN order, does not escape, drops UID and one of two OUs, and returns `NULL-DN` instead of None.
- Expected: Copy Name structures instead of text.
- Evidence: VERIFIED: csr-names probe run again on upstream/main.
- Status: PR #84, #86 (template names), PR #87 (oldCertId), PR #112 and #115 (MAC sender checks); the helper itself is open.
- Fix route: pkixutils.
- Branch: none. Scope: The callers are covered by the PRs. The helper is fixed only in pkixutils. See DEC-02.
- Check: Tests of the PRs.
- Source: csr-names D7, D8, D9.

#### CMP-052: GeneralName and SubjectAltName builders

- Type: bug. Severity: low, only four of nine choices; empty values are built.
- Location (upstream/main a35b1f79): `resources/prepareutils.py:106`, `resources/prepareutils.py:256`, `resources/certbuildutils.py:603`
- Wrong: `rfc822Name` and `uri` can be empty, a space stays in a dNSName of a list, a tuple raises.
- Expected: RFC 5280 Section 4.2.1.6.
- Evidence: VERIFIED: csr-names probe run again on upstream/main.
- Status: open.
- Fix route: pkixutils.
- Branch: none. Scope: Fix only in pkixutils.
- Check: pkixutils tests.
- Source: csr-names D13, D14, D16.

#### CMP-053: PKCS#10 builders and reader

- Type: bug. Severity: medium, CSR with two subjectAltName or a second extensionRequest, wrong hash, stale signature.
- Location (upstream/main a35b1f79): `resources/certbuildutils.py:166-178`, `:282`, `:1530`, `:1601`, `resources/certextractutils.py:294-296`, `resources/compareutils.py:397`
- Wrong: `build_csr` changes the caller's Extensions; `csr_add_extensions` appends a second attribute that no reader sees; `sign_csr` ignores the hash of `sig_alg_id`; trailing data is accepted; a challengePassword raises NotImplementedError.
- Expected: One extensionRequest, no change of arguments, a signature that verifies.
- Evidence: VERIFIED: csr-names probe run again on upstream/main.
- Status: open.
- Fix route: pkixutils.
- Branch: none. Scope: Fix only in pkixutils.csr; the CMP suite switches to it later.
- Check: pkixutils tests.
- Source: csr-names D17, D18, D19, D20, D21, D25.

#### CMP-054: Lookup of names in GeneralNames and RDNs

- Type: bug. Severity: low, lookups raise or miss.
- Location (upstream/main a35b1f79): `resources/compareutils.py:522`, `resources/compareutils.py:547`
- Wrong: A dNSName before the directoryName raises. An RDN from nameRelativeToCRLIssuer is never found because the tags are compared.
- Expected: Skip other choices; compare values.
- Evidence: VERIFIED: csr-names probe run again on upstream/main.
- Status: open.
- Fix route: pkixutils.
- Branch: none. Scope: Fix only in pkixutils.
- Check: pkixutils tests.
- Source: csr-names D23, D24.

#### CMP-055: AuthorityKeyIdentifier builder

- Type: bug. Severity: medium, wrong issuer; two documented inputs raise.
- Location (upstream/main a35b1f79): `resources/certbuildutils.py:434-510`
- Wrong: authorityCertIssuer is the subject of the CA certificate, not its issuer. A CMPCertificate as `ca_key` reads a CSR field (KeyError). The documented example with a private key raises.
- Expected: RFC 5280 Section 4.2.1.1.
- Evidence: VERIFIED: csr-names probe and audit probe.
- Status: open.
- Fix route: pkixutils.
- Branch: none. Scope: Fix only in pkixutils.
- Check: pkixutils tests.
- Source: csr-names D26; step3 new findings.

#### CMP-056: CRL and OCSP helpers: repeated downloads, leaked files, unreachable check

- Type: bug. Severity: low, slow and leaves files.
- Location (upstream/main a35b1f79): `resources/certutils.py:1775-1850`, `resources/certutils.py:2240-2330`
- Wrong: For N distribution points the CRL is downloaded N times. Temporary files stay if the openssl call fails. A return code check cannot be reached. Docstring arguments are stale.
- Expected: Download once, clean up in `finally`.
- Evidence: READ: the code at upstream/main; N downloads is CLAIMED by step3.
- Status: open.
- Fix route: pkixutils.
- Branch: none. Scope: CRL goes to pkixutils.crl (slice S5), OCSP to pkixutils.ocsp. PR #92 changes the calling keyword. No CMP change.
- Check: pkixutils tests when S5 exists.
- Source: step3 new findings; in-code TODO `resources/certutils.py:1687`.

#### CMP-130: AES-GMAC protection ignores the GMACParameters length: 12 announced, 16 octets sent

- Type: bug. Severity: high, the GMAC positive tests fail against a CA that follows the announced length, and a correct 12-octet MAC from a CA is rejected.
- Location (upstream/main a35b1f79): `resources/cryptoutils.py:248-261` (`compute_gmac`), `resources/prepare_alg_ids.py:400-416` (`prepare_aes_gmac_prot_alg_id`), callers `resources/protectionutils.py:492-501`, `:572-574` and `:661-668`, comparison `resources/protectionutils.py:1302`
- Wrong: `prepare_aes_gmac_prot_alg_id` sets only the nonce, so `length` is the DEFAULT 12. `compute_gmac` always returns the full 16-octet tag. No caller reads `length`. So the suite announces 12 octets and sends 16. Verification compares with the 16-octet tag. It accepts 16 octets under length 12 and rejects a correct 12-octet MAC with BadMacProtection. The Mock CA (`validate_mac_protection`) uses the same code.
- Expected: The MAC has `length` octets, the leftmost octets of the tag, when it is built and when it is verified. RFC 9044 Section 3.1: "The GMACParameters length field tells the size of the message authentication code.  It MUST match the size in octets of the value in the AuthenticatedData mac field." RFC 9481 Section 6.2.2 applies this to CMP: "Specific conventions to be considered for the AES-GMAC are specified in [RFC9044]." Both sections checked against the RFC texts.
- Evidence: VERIFIED: probe of 2026-11-26 on an export of a35b1f79. `Protect PKIMessage` with aes128_gmac gives length 12 (DEFAULT) and a 16-octet PKIProtection. `Verify PKIMessage Protection` rejects a correct 12-octet MAC under length 12 and accepts the full 16-octet tag under length 12. The tags were computed independently with cryptography AES-GCM. Controls: length 16 with the full tag is accepted, a changed tag is rejected.
- Status: open.
- Fix route: pkixutils.
- Branch: none. Scope: `cryptoutils.compute_gmac` and the GMAC builder of `prepare_alg_ids` go to keyutils-py by the module map. The protection callers get the fix with the planned switch to the pkixutils.crypto facade (slice S1), as for CMP-047. keyutils-py branch `pkix-crypto-api` (533edf6) already cuts the tag to `length` (`_mac_gmac`) and can write `length` (`_build_gmac`, `tag_length`). No CMP change (DEC-01).
- Check: `TestGmac` in `tests/test_mac.py` of keyutils-py (default length 12, lengths 12 to 16 cut the tag); it passes on `pkix-crypto-api` 533edf6 (7 tests, run 2026-11-26). Add a pkixutils.crypto test: `verify_mac` refuses the full 16-octet tag under length 12 and accepts the 12-octet MAC.
- Source: defect search 2026-11-25 (MAC protection), verified 2026-11-25 (RFC and reproduction lens).

#### CMP-131: validate_ku_and_eku_related_cert rejects every EKU and compares KU names by letter

- Type: bug. Severity: high, a CA that issues a correct certificate with an EKU fails the RFC 9763 test, and a certificate with a KU bit that the related certificate lacks can pass.
- Location (upstream/main a35b1f79): `pq_logic/hybrid_sig/cert_binding_for_multi_auth.py:293-340` (`validate_ku_and_eku_related_cert`), lines 319, 329 and 336-339. Callers: `:241` (`validate_related_cert_extension`, Robot keyword `Validate Related Cert Extension` in `tests_pq_and_hybrid/rfc9783_related_certs.robot:77` and `tests_mock_ca/migration.robot:588`) and `:610` (`server_side_validate_cert_binding_for_multi_auth`, no caller).
- Wrong: (1) Line 319 reads the second EKU from `cert_a`, not from `related_cert`. Line 329 tests each OID with `not in related_cert`. `in` on the certificate compares with its field names, so the test is always true. Every issued certificate with an EKU is rejected, also when both certificates have the same EKU. The message "does not contain the EKU extension" is never reached. (2) `get_set_bitstring_names` returns one comma-separated string, so `set()` gives a set of letters. Issued dataEncipherment with related digitalSignature and keyEncipherment is accepted. (3) A related certificate without keyUsage raises AttributeError at line 337. The None test comes later, at line 339. The docstring promises ValueError.
- Expected: RFC 9763 Section 4.1: "MUST ensure that the related certificate contains the key usage (KU) bits and extended key usage (EKU) OIDs [RFC5280] being asserted in the certificate being issued." Accept when every KU bit and every EKU OID of the issued certificate is in the related certificate. A superset is fine. Otherwise raise ValueError with a text.
- Evidence: VERIFIED: new probe 2026-11-26 on an export of a35b1f79 (`harvest-work/entries/H06/probe_h06.py`). It builds eight pairs of self-signed P-256 certificates with `cryptography` and calls the function. Same KU, KU superset and KU disjoint give the right result. Same KU with the same serverAuth EKU: rejected. Related EKU is a superset: rejected. Issued dataEncipherment, related digitalSignature+keyEncipherment: accepted. Related certificate without keyUsage: AttributeError. A related certificate without EKU is rejected, but by the membership test, not by the missing-extension test.
- Status: open.
- Fix route: pkixutils.
- Branch: none. Scope: `pq_logic/hybrid_sig/*` goes to pkixutils.x509 (slice S4, not written) by the module map. Read the second EKU from `related_cert` and compare sets of OIDs. Build the KU sets with `get_set_bitstring_names(x).split(", ")`. Test for None before use. A change of line 319 alone still rejects every EKU. An equality test rejects a correct superset. No CMP change (DEC-01). DEC-02 asks whether `hybrid_sig` stays open for CMP work.
- Check: pkixutils.x509 test with the pairs of the probe: same EKU and an EKU superset are accepted. A missing EKU OID, a missing KU bit (dataEncipherment against digitalSignature+keyEncipherment) and a related certificate without keyUsage give ValueError.
- Source: defect search 2026-11-25 (X.509), verified 2026-11-25 (RFC and reproduction lens). Related: CMP-132 (same file, signed-data order), CMP-065 and CMP-092 (same suite and file, other defects).

#### CMP-132: relatedCertRequest signature is built and checked over requestTime before certID

- Type: bug. Severity: high, a conforming RFC 9763 CA rejects every relatedCertRequest of the suite, and the Mock CA rejects a conforming one with badPOP.
- Location (upstream/main a35b1f79): `pq_logic/hybrid_sig/cert_binding_for_multi_auth.py:50-60` (`_prepare_related_data_to_sign`), callers `:122` (`prepare_requester_certificate`, keyword `Prepare RequesterCertificate`) and `:435` (`_verify_related_cert_pop`); Mock CA reach `mock_ca/ca_handler.py:1277`, `pq_logic/hybrid_issuing.py:1171`
- Wrong: The signed data is DER(requestTime) || DER(certID). The code comment at lines 57-58 gives the same order (older draft wording). Client and Mock CA use the same helper, so the round trip of the suite passes.
- Expected: DER(certID) || DER(requestTime). RFC 9763 Section 3.1: "Specifically, the signature field contains a digital signature over the concatenation of DER-encoded IssuerAndSerialNumber and BinaryTime." Section 5 names the same order. RequesterCertificate also lists certID before requestTime.
- Evidence: VERIFIED: probe 2026-11-26 on an export of a35b1f79. Cert A (EC P-256) and the signature come from cryptography, IssuerAndSerialNumber from pyasn1-alt-modules rfc5652; the probe calls `_verify_related_cert_pop` directly. A signature over certID || requestTime is rejected with BadPOP. A signature over requestTime || certID is accepted. The signature of `prepare_requester_certificate` verifies only over requestTime || certID. A tampered signature and garbage data are rejected (controls). The RFC gives no example; the order follows the text and the field order. Erratum 8750 does not touch it. The Mock CA HTTP route was not run.
- Status: open.
- Fix route: pkixutils.
- Branch: none. Scope: `pq_logic/hybrid_sig` goes to pkixutils.x509 (slice S4, not written) by the module map. One helper for both sides: `encoder.encode(certID) + encoder.encode(requestTime)`, and correct the comment. Do not swap only one side. Do not wrap the two fields in a SEQUENCE. No CMP change (DEC-01). DEC-02 asks whether `hybrid_sig` stays open for CMP work.
- Check: pkixutils test: a signature built with cryptography over DER(certID) || DER(requestTime) is accepted; one over the old order is rejected with BadPOP.
- Source: defect search 2026-11-25 (X.509), verified 2026-11-25 (RFC lens) and 2026-11-26 (reproduction lens). Related: CMP-131 (same file), CMP-065 and CMP-092 (same suite and file, other defects).

#### CMP-133: prepare_pki_publication_information_control always sends pubMethod x500

- Type: bug. Severity: high, the dontCare and badMethod negative tests send a permitted x500 entry, so a CA that accepts it fails them.
- Location (upstream/main a35b1f79): `resources/cmputils.py:1291-1295` (`prepare_pki_publication_information_control`), callers `tests/extra_issuing.robot:664` (`pub_method=dontCare`) and `:718` (`pub_method=badMethod`)
- Wrong: The builder calls `prepare_single_publication_info` with the literal `pub_method="x500"`. The `pub_method` argument is ignored. dontCare, web, ldap and badMethod all give pubMethod 1 (x500) on the wire. The two negative tests therefore send x500 without pubLocation. pubLocation is OPTIONAL in SinglePubInfo, so a conforming CA can accept the request, and the test then reports a CA failure.
- Expected: The builder sends the requested value: dontCare 0, x500 1, web 2, ldap 3, badMethod 4. RFC 4211 Section 6.3: "pubMethod indicates the address type for the location at which the requestor desires the certificate to be placed by the CA/RA." Whether a CA must reject dontCare is open: erratum 2345 (Held for Document Update) reads the rule as "the pubLocation field MUST be omitted".
- Evidence: VERIFIED: new probe 2026-11-26 on the a35b1f79 export (`entries/H08/probe_pub_method.py`), DER round trip of the control value. dontCare, web, ldap and badMethod give `[1]`. Only x500 is right (4 of 5 wrong). The Robot tests reach the builder only through `pub_method=`. Erratum 2345 was read in the RFC Editor errata list.
- Status: open.
- Fix route: pkixutils.
- Branch: none. Scope: the CRMF part of cmputils (control builders) goes to pkixutils.crmf (slice S7, not written) by the module map. Pass `pub_method=pub_method` there. Do not add the check that the Raises section of the docstring names: the negative tests need badMethod and dontCare. No CMP change (DEC-01).
- Check: pkixutils test when S7 exists: each of dontCare, x500, web, ldap and badMethod gives its own pubMethod value after a DER round trip.
- Source: defect search 2026-11-25 (X.509), verified 2026-11-25 (RFC and reproduction lens). Related: CMP-137 (another control builder of the same slice).

#### CMP-134: PasswordRecipientInfo version must be 0, and EnvelopedData.version is never checked (erratum 7833 misapplied)

- Type: bug. Severity: high, a server that sends PasswordRecipientInfo version 0 as RFC 5652 requires fails the KGA PWRI tests, a server that sends 3 passes, and a wrong EnvelopedData.version in server output passes unnoticed.
- Location (upstream/main a35b1f79): validators `resources/ca_kga_logic.py:1572-1577` (`validate_password_recipient_info`, PWRI version), `:774-797` (`_validate_recip_info_size`, called by all four EnvelopedData validators), `:800` (`validate_kemri_enveloped_data`), `:873` (`validate_pwri_enveloped_data`), `:951` (`validate_enveloped_data`), `:2316` (`validate_kari_env_data`); builders `resources/envdatautils.py:2017` (`prepare_password_recipient_info`, default `version=3`), `:212` (`prepare_enveloped_data_with_pwri`, EnvelopedData version 0), `:223` (`prepare_enveloped_data`, default 2), `:1325-1326` (`prepare_enc_key_for_popo`, 0 for ori and pwri), `:1445` (`build_env_data_for_exchange`, KEMRI with the default 2); callers that send these values: `resources/ca_ra_utils.py:553` and `:748` (Mock CA KGA response), `:3106` (KEMRI encrypted certificate), `resources/general_msg_utils.py:1390` and `:1396` (revPassphrase), `resources/cmputils.py:907` (archive options), `tests/extra_issuing.robot:339` and `:494` (PWRI POPO); PWRI tests `tests/kga.robot:286` and `:312`
- Wrong: Two version fields are wrong. (1) The validator requires PasswordRecipientInfo.version 3 and cites erratum 7833. A PWRI with version 0 raises ValueError "must be 3". A PWRI with version 3 is accepted. `Prepare PasswordRecipientInfo` writes 3 by default, so the Mock CA KGA response, the revocation passphrase and the PWRI POPO tests send 3. (2) No code reads EnvelopedData.version. The validators accept 0, 1, 2, 3, 4 and 99 for ktri, kari, pwri and kemri. The docstring of `validate_enveloped_data` says it verifies the version. The pwri and kemri branches of `validate_enveloped_data` return before the generic path. The builders write 0 for pwri and ori (POPO, `prepare_enveloped_data_with_pwri`, archive options). They write 2 for KEMRI and for pwri in the Mock CA KGA response and in revPassphrase. Erratum 7833 changes the EnvelopedData.version line of RFC 9483 Section 4.1.6, not the PWRI; PR #41 applied it to the PWRI field.
- Expected: PasswordRecipientInfo.version is 0. RFC 5652 Section 6.2.4: "version is the syntax version number.  It MUST always be 0." RFC 9483 Section 4.1.6.3: "version REQUIRED -- MUST be 0". EnvelopedData.version is 2 for ktri and kari and 3 for pwri and ori; any other value is an error. RFC 5652 Section 6.1: "(any RecipientInfo structures include pwri) OR (any RecipientInfo structures include ori) THEN version is 3". RFC 9483 Section 4.1.6: "-- MUST be 2 for recipientInfo type KeyAgreeRecipientInfo and KeyTransRecipientInfo". Erratum 7833 (Verified) corrects the next line to "-- MUST be 3 for recipientInfo type PasswordRecipientInfo". Its notes cite the RFC 5652 Section 6.1 rule. KEMRecipientInfo travels in ori (RFC 9629). The code already requires ktri version 2; with that, the RFC 5652 Section 6.1 rule gives the RFC 9483 values, so one rule covers both.
- Evidence: VERIFIED: probes re-run 2026-11-26 on the export of a35b1f79. PWRI (`verify/H13-repro/probe.py`): the PWRI is built with hashlib PBKDF2, cryptography AES key wrap and pyasn1, not with the suite builder. Version 0 gives ValueError "must be 3". Versions 1 and 2 give the same. Version 3 is accepted. Control: a version 3 PWRI with a wrong KDF OID is rejected, so the validator runs. The builder default is 3 (DER `020103`). EnvelopedData (`verify/H16-repro/probe.py`, `verify/H16-rfc/probe.py` and the new `entries/H16/probe_kari_kemri.py`): pwri and ktri EnvelopedData are built by hand and round-tripped through DER; kari (ECDH) and kemri (ML-KEM-768) are built with `build_env_data_for_exchange`. All four are accepted with versions 0, 1, 2, 3, 4 and 99. Controls: a wrong recipient key or password gives InvalidUnwrap, and ktri RecipientInfo version 0 gives ValueError. Measured builder versions: `prepare_enveloped_data_with_pwri` 0, `prepare_enc_key_for_popo` 0 for pwri and ori, `build_env_data_for_exchange` 2 for kemri, `prepare_enveloped_data` 2 with pwri. Erratum 7833 was read in the RFC Editor errata list. The finder's witness `openssl cms -pwri_password` wrote EnvelopedData.version 3 and PWRI.version 0 (not re-run). The Mock CA and revPassphrase call sites were read, not run.
- Status: open.
- Fix route: pkixutils.
- Branch: none. Scope: `envdatautils` and the CMS part of `ca_kga_logic` go to pkixutils.cms (slice S6a/S6b cms_enveloped, not written) by the module map. The POPO builder `prepare_enc_key_for_popo` goes to pkixutils.crmf (slice S7, not written). There, builder and validator use PWRI version 0. One helper computes the EnvelopedData version of RFC 5652 Section 6.1. The builders use it when no version is given. The validators compare with it inside the shared size helper, which every validator calls. Do not require 0 for an EnvelopedData with pwri: that is the uncorrected RFC 9483 text. Do not check only in `validate_enveloped_data`. The Mock CA and revPassphrase callers pass no version, so they need no change of their own. The old pkixutils branch `feat/pkixutils-migration` (093fdb5, `src/cms.py:1422`, `:1768`) copied the "must be 3" check; do not port that copy. The closed row "PasswordRecipientInfo version 3 (erratum 7833) | Merged: #41." needs a correction note. No CMP change (DEC-01).
- Check: pkixutils.cms test quoting RFC 5652 Sections 6.1 and 6.2.4: a PWRI with version 0 is accepted, versions 1 and 3 are rejected. With ktri, kari, pwri and ori recipients the builder writes EnvelopedData version 2, 2, 3 and 3, and the validator rejects 0 for pwri and ori and 3 for ktri. A message from `openssl cms -encrypt -pwri_password` passes. A pkixutils.crmf test for the POPO builder when S7 exists.
- Source: defect search 2026-11-25 (CMS), verified 2026-11-26 (RFC and reproduction lens). Related: CMP-125 and CMP-140 touch the same KGA validators.

#### CMP-135: OCSP client check accepts a response for another certificate

- Type: bug. Severity: medium, a "revoked" answer for a foreign CertID passes a revocation test and skips the CRL check, but only a faulty responder sends such an answer.
- Location (upstream/main a35b1f79): `resources/certutils.py:1493-1526` (`check_ocsp_response`), `:1510` (the status is read from the whole response), caller `_handel_single_ocsp_request` `:1594`, `check_ocsp_response_for_cert` (keyword "Check OCSP Response For Cert") `:1645-1663`, `validate_if_certificate_is_revoked` `:1966-1977`, Robot uses `tests/revocation_tests.robot:378`, `:403`, `:496`
- Wrong: `check_ocsp_response` reads only `responseStatus` and `certificate_status`. The argument `cert` is used only for logging. The CertID of the SingleResponse is never compared with the CertID of the request. A response for another serial number of the same CA decides the verdict. So does a response for the same serial number of another CA. "Validate If Certificate Is Revoked" asks for status `good` and turns a `revoked` answer into CertRevoked. With `expected_to_be_revoked=True` a foreign `revoked` answer passes the test, and the CRL is never read. With `expected_to_be_revoked=False` the same answer gives a false failure.
- Expected: RFC 6960 Section 3.2: "Prior to accepting a signed response for a particular certificate as valid, OCSP clients SHALL confirm that: 1. The certificate identified in a received response corresponds to the certificate that was identified in the corresponding request;". The check finds the SingleResponse whose serialNumber, issuerNameHash and issuerKeyHash match the requested certificate. It computes the hashes with the hashAlgorithm of that SingleResponse. It raises ValueError if none matches and takes the status from the match.
- Evidence: VERIFIED: probe re-run 2026-11-26 on an export of a35b1f79. Responses were built with cryptography's OCSPResponseBuilder and passed to the real `check_ocsp_response` with the certificate of serial 1001 under CA1. Own certificate `revoked`: accepted. Own certificate `good` with `revoked` expected: ValueError. Serial 2002 of CA1 `revoked`: accepted. Serial 1001 of CA2 `revoked`: accepted. The unit tests in `unit_tests/tests_revocation_related/test_process_ocsp_response.py` never use a foreign CertID. The same probe shows that a response signed by an unrelated key and a response with nextUpdate in the past are accepted too. These are separate gaps (RFC 6960 Section 3.2 point 2 and Section 4.2.2.1), not part of this entry.
- Status: open.
- Fix route: pkixutils.
- Branch: none. Scope: certutils goes to pkixutils by the module map; the OCSP part goes to pkixutils.ocsp, as in CMP-056. `pkixutils.ocsp.verify_ocsp_basic_response` (integrate-main 3edd97f) checks the signature but leaves the CertID to the caller. Add the CertID match there and take the status of the matching SingleResponse. A match on serialNumber alone is not enough. No CMP change (DEC-01).
- Check: pkixutils test in `tests/ocsp/test_responses.py`: a response for the requested certificate passes; a response for another serial number of the same issuer and for the same serial number of another issuer raise ValueError; a SingleResponse with a SHA-256 CertID matches a request with SHA-1.
- Source: defect search 2026-11-25 (X.509), verified 2026-11-25 (reproduction lens) and 2026-11-26 (RFC lens). Related: CMP-004 is the Mock CA responder side, which answers `good` for foreign issuer hashes.

#### CMP-136: `Verify CRL Signature` rejects a conforming CRL that has no alternative signature

- Type: bug. Severity: medium, the keyword fails a conforming CRL with a valid signature; no current suite calls it.
- Location (upstream/main a35b1f79): `pq_logic/pq_verify_logic.py:613-703` (`verify_crl_signature`, keyword "Verify CRL Signature"), `:648` (the `crlExtensions.isValue` branch), `:679` (overwrite of the caller's `crlExtensions`), `:680-687` (the raises), `:702` (`elif must_be_catalyst_signed`)
- Wrong: If `crlExtensions` is present, the function requires altSignatureAlgorithm, an alternative public key and altSignatureValue. It raises ValueError without looking at `must_be_catalyst_signed`, which is False by default. A CRL with AKI and cRLNumber and a correct signature is rejected. Only a CRL without any extension passes. The `must_be_catalyst_signed` branch is reached only when `crlExtensions` is absent. Line 679 also writes a rebuilt extension list into the caller's CRL object, which drops an altSignatureValue extension.
- Expected: RFC 5280 Section 5.2: "Conforming CRL issuers are REQUIRED to include the authority key identifier (Section 5.2.1) and the CRL number (Section 5.2.3) extensions in all CRLs issued." Such a CRL with a valid signature passes when `must_be_catalyst_signed` is False. With `must_be_catalyst_signed` True, or when an alternative signature extension is present, the alternative signature is required and checked. The caller's object stays unchanged.
- Evidence: VERIFIED: probe re-run 2026-11-26 on an export of a35b1f79. An RSA-2048 CA and its CRLs were built with cryptography, and each signature was checked with `is_signature_valid`. A CRL with AKI and cRLNumber and the right key gives ValueError "The CRL does not contain an alternative signature algorithm.". The same CRL without extensions passes. The wrong key gives InvalidSignature in both cases. A CRL with cRLNumber and an altSignatureValue extension has 2 extensions before the call and 1 after it. No Robot file uses the keyword. `unit_tests/tests_pqc_and_hybrids/test_hybrid_sig/test_verify_catalyst_crl_sig.py` tests only catalyst CRLs.
- Status: open.
- Fix route: pkixutils.
- Branch: none. Scope: the non-CMP part of `pq_verify_logic` goes to pkixutils.x509 by the module map; CMP-056 plans CRL code for pkixutils.crl (slice S5, not written). Read the alternative extensions from a copy of the CRL. If neither altSignatureAlgorithm nor altSignatureValue is present, raise only when `must_be_catalyst_signed` is True. Do not return early before that check: a CRL that must be catalyst signed would then pass. No CMP change (DEC-01).
- Check: pkixutils test: a CRL with AKI and cRLNumber and a valid signature passes with `must_be_catalyst_signed` False and fails with True; a catalyst CRL with a wrong alternative signature fails; the caller's CRL encodes the same before and after the call.
- Source: defect search 2026-11-25 (X.509), verified 2026-11-25 (RFC lens) and 2026-11-26 (reproduction lens).

#### CMP-137: prepare_pkiarchiveoptions_controls ignores the password and sends the key in clear

- Type: bug. Severity: medium, the positive archive test sends undefined keyGenParameters content, and the encryptedPrivKey path is never tested.
- Location (upstream/main a35b1f79): `resources/cmputils.py:893-910` (`prepare_pkiarchiveoptions_controls`, defined at `:856`), caller `tests/extra_issuing.robot:736`, helper default `resources/envdatautils.py:158` (`oid` = id-signedData)
- Wrong: The branch `elif key_gen_params is not None or private_key is not None` comes before `elif password is not None and private_key is not None`. The password branch can never run. With password and private_key the function builds keyGenParameters with the raw private value and drops the password. The Robot test "CA Could Accept Valid Archive Options Control" passes exactly these two arguments. The Mock CA accepts keyGenParameters, so the test passes and hides the defect.
- Expected: With password and private_key: encryptedPrivKey with envelopedData, the key encrypted under PWRI, and an EncKeyWithID as the encrypted content. RFC 4211 Section 6.4: "encryptedPrivKey contains an encrypted version of the private key." and "The encrypted content MUST be an id-ct-encKeyWithID."
- Evidence: VERIFIED: probe re-run 2026-11-26 on an export of a35b1f79 with an EC P-256 key. password + private_key gives keyGenParameters, and the 32 scalar bytes appear in the DER. enc_key gives encryptedPrivKey without the scalar in the DER. The helper's encryptedContentInfo contentType is 1.2.840.113549.1.7.2. password alone raises ValueError. The unit test `test_prepare_pkiarchiveoptions_with_password_and_key` checks only that the DER decodes, not the CHOICE.
- Status: open.
- Fix route: pkixutils.
- Branch: none. Scope: the CRMF part of cmputils goes to pkixutils.crmf (slice S7, not written) by the module map. Test password before private_key, wrap the key in an EncKeyWithID (as `extra_issuing_logic.prepare_enc_key_with_id` does), and pass id-ct-encKeyWithID as the content type. A swap of the two branches is not enough: the helper then encrypts a raw PKCS#8 under its default content type id-signedData. Also fix the dead guard at `:875`: it tests `use_archive_flag is None`, but the default is False. No CMP change (DEC-01).
- Check: pkixutils test: password + private_key gives encryptedPrivKey/envelopedData with content type id-ct-encKeyWithID, the private key bytes are not in the DER, and decryption with the password gives the same key.
- Source: defect search 2026-11-25 (X.509), verified 2026-11-26 (RFC and reproduction lens). Related: CMP-133 (another control builder of the same slice).

#### CMP-138: verify_signature_with_cert checks every RSASSA-PSS signature as PKCS #1 v1.5

- Type: bug. Severity: medium, a CA that signs correctly with RSASSA-PSS gets a false FAIL; there is no false PASS.
- Location (upstream/main a35b1f79): `resources/certutils.py:1221-1239` (`verify_signature_with_cert`), `resources/cryptoutils.py:720-721`; callers `resources/checkutils.py:766-769` and `:902` (`find_right_cert_pos`), `resources/certutils.py:1351` (`find_crl_signer_cert`), `resources/protectionutils.py:1779`, `:1793`, `:1808` (`signature_protection_must_match`), `pq_logic/pq_verify_logic.py:645`, `resources/ca_kga_logic.py:1169` and `:1298`
- Wrong: The function takes a hash name, not the AlgorithmIdentifier. It calls `cryptoutils.verify_signature` without `use_rsa_pss`, so every RSA signature is checked as PKCS #1 v1.5. The callers get the hash from `get_hash_from_oid`, which gives "sha256" for every id-RSASSA-PSS. A valid PSS-protected PKIMessage fails `Check PKIMessage Signature Protection` with "CMP-Protection certificate was not present.". A wrong signature gives the same text. A valid PSS-signed CRL fails `Find CRL Signer Cert` with "No matching certificate found to verify the CRL.". This path runs in `Validate CRL Update Retrieval` (`tests/support_messages.robot:185` and `:201`). id-RSASSA-PSS-SHAKE128 leaks `cryptography.exceptions.UnsupportedAlgorithm`, also in `Signature Protection Must Match`. For id-RSASSA-PSS with parameters, `Signature Protection Must Match` stops earlier at `protectionutils.py:1696` (the check PR #95 changes).
- Expected: The signature is checked with the algorithm that its AlgorithmIdentifier names. For id-RSASSA-PSS that is the hash, MGF1 hash and salt length of RSASSA-PSS-params; for the SHAKE OIDs the rules of RFC 8702 Section 3.2.1. RFC 9481 Section 3.1: "The RSA (RSASSA-PSS and PKCS #1 version 1.5) signature algorithm is defined in [RFC8017]." and "Specific conventions to be considered are specified in [RFC4056]." RFC 4056 Section 2.2: "When the id-RSASSA-PSS algorithm identifier is used for a signature, the AlgorithmIdentifier parameters field MUST contain RSASSA-PSS-params." The suite allows id-RSASSA-PSS in MSG_SIG_ALG (`resources/oidutils.py:234`). `protectionutils.verify_signature_with_alg_id` (`:2622`) and `verify_rsassa_pss_from_alg_id` (`:1821`) already do this.
- Evidence: VERIFIED: reproduction probe 2026-11-26 on an export of a35b1f79. RSA-2048 self-signed certificate; signatures made with `cryptography` and checked by it. PKCS #1 v1.5 message and CRL pass (controls). The PSS-sha256 message fails `check_pkimessage_signature_protection`, while `protectionutils.verify_pkimessage_protection` accepts it. PSS-sha256 and PSS-sha384 CRLs fail `find_crl_signer_cert`. PSS-SHAKE128 raises UnsupportedAlgorithm in `check_pkimessage_signature_protection` and `signature_protection_must_match`. The SHAKE case used a garbage signature, because the backend cannot sign RSA-PSS-SHAKE. The KGA and `pq_verify_logic` callers were READ, not run. Not part of this entry: `protect_pkimessage(protection="rsassa_pss", hash_alg="sha384")` gave a message that `verify_pkimessage_protection` rejects; not investigated. RFC 9481 text fetched; errata of RFC 9481 and RFC 4056 change nothing here.
- Status: open.
- Fix route: pkixutils.
- Branch: none. Scope: certutils goes to pkixutils.x509 (slice S4, not written) by the module map. The verify function takes the AlgorithmIdentifier and uses its parameters. The CRL caller goes to pkixutils.x509, the KGA SignedData caller to pkixutils.cms. Do not pass `use_rsa_pss=True` with the hash name: the hash stays sha256 and the salt the digest size. The CMP callers in `checkutils` and `protectionutils` pass `protectionAlg` when the suite switches to pkixutils. No CMP change (DEC-01).
- Check: pkixutils test when S4 exists: a valid id-RSASSA-PSS signature (sha256, MGF1-sha256, salt 32) on a CRL verifies with the issuer certificate; PKCS #1 v1.5 and ECDSA still verify; id-RSASSA-PSS-SHAKE128 does not leak UnsupportedAlgorithm.
- Source: defect search 2026-11-25 (RSA), verified 2026-11-26 (RFC and reproduction lens). Related: CMP-139 (the hash of id-RSASSA-PSS is always sha256), CMP-046 (other PSS-SHAKE defects of the host crypto copies), CMP-031 (composite PSS defaults).

#### CMP-139: Hash of id-RSASSA-PSS is always sha256: wrong certHash and wrong KGA digest check

- Type: bug. Severity: medium, a valid certConf for an RSASSA-PSS certificate with SHA-384 or SHA-512 carries a SHA-256 certHash, so a conforming CA fails the test.
- Location (upstream/main a35b1f79): `resources/oidutils.py:106-110` (`RSASSA_PSS_OID_2_NAME`, merged into `OID_HASH_MAP` at `:221`), `resources/oid_mapping.py:138` (`get_hash_from_oid`), `resources/oid_mapping.py:276-308` (`get_digest_hash_alg_from_alg_id`), `resources/keyutils.py:1406` (`get_digest_alg_for_cmp`), `resources/cmputils.py:2973-3021` (`calculate_cert_hash`, callers `:3337-3339`, `:3365`, `:3646`), `resources/ca_kga_logic.py:1424-1437` (`validate_signature_and_digest_alg`), `tests/cert_conf_tests.robot:221`
- Wrong: The OID id-RSASSA-PSS maps to the one name "rsassa_pss-sha256". No function reads RSASSA-PSS-params. So every PSS certificate is hashed with SHA-256 in `Build Cert Conf` and `Build Cert Conf From Resp`. The negative test at `tests/cert_conf_tests.robot:221` uses `different_hash=True`. For PSS/SHA-512 this gives the correct SHA-512 hash, so the test sends a valid certConf. The KGA check refuses a SignerInfo with PSS/SHA-512 and digestAlgorithm sha512. It accepts PSS/SHA-512 with sha256.
- Expected: For id-RSASSA-PSS take the hash from RSASSA-PSS-params.hashAlgorithm. An absent field means SHA-1. RFC 9810 Section 5.3.18: "The hashAlg field SHOULD be used only in exceptional cases where the signatureAlgorithm of the certificate to be confirmed does not specify a hash algorithm in the OID or in the parameters" and "Otherwise, the certHash value SHALL be computed using the same hash algorithm as used to create and verify the certificate signature". RFC 4055 Section 3.1: "The hashAlgorithm field identifies the hash function. It MUST be one of the algorithm identifiers listed in Section 2.1, and the default hash function is SHA-1." The equality of digestAlgorithm and signature hash is the suite's own rule (RFC 4056 Section 3 says SHOULD). The defect is the wrong hash on the signature side.
- Evidence: VERIFIED: probe re-run 2026-11-26 on the a35b1f79 export (`verify/H12-repro/probe.py`). Certificates made with `cryptography` and decoded as CMPCertificate. PSS/SHA-512 and PSS/SHA-384: certHash uses sha256 ("default certHash correct: False"), `different_hash` uses sha512. Control sha512WithRSAEncryption: certHash uses sha512. SignerInfo PSS/SHA-512 + sha512: ValueError "(sha256) and `digestAlgorithm` (sha512) must be the same". PSS/SHA-512 + sha256: accepted. Both sha512WithRSAEncryption controls behave right. A second probe (`verify/H12-rfc/probe.py`, re-run 2026-11-26) gives sha256 for all three PSS hashes through `get_hash_from_oid`, `get_digest_hash_alg_from_alg_id` and `keyutils.get_digest_alg_for_cmp`. Not run through Robot. READ: on the local branch shared-crypto (b74d2e6e, CMP-046) `calculate_cert_hash` (now `resources/certutils.py:2483`) still passes only the OID to `kp.get_sig_alg_info`.
- Status: open.
- Fix route: pkixutils.
- Branch: none. Scope: `oid_mapping` and the hash lookup of `keyutils.get_digest_alg_for_cmp` go to keyutils-py. `cmputils.calculate_cert_hash` goes to pkixutils.x509 (slice S4, not written). `validate_signature_and_digest_alg` (CMS part of `ca_kga_logic`) goes to pkixutils.cms. All by the module map. One function that reads the hash from the whole AlgorithmIdentifier serves all three, also the `different_hash` branch. New names in `RSASSA_PSS_OID_2_NAME` do not help: all PSS hashes share one OID. No CMP change (DEC-01).
- Check: keyutils-py test: the hash of an id-RSASSA-PSS AlgorithmIdentifier with SHA-384, with SHA-512 and without hashAlgorithm (SHA-1). pkixutils.x509 test: the certHash of a PSS/SHA-512 certificate equals SHA-512 over its DER, and the `different_hash` value differs from it. pkixutils.cms test: PSS/SHA-512 with digestAlgorithm sha512 is accepted, with sha256 rejected.
- Source: defect search 2026-11-25 (RSA), verified 2026-11-26 (RFC and reproduction lens). Related: CMP-138 (PSS verified as PKCS #1 v1.5), CMP-046 (names `resources/oid_mapping.py`, not this defect), CMP-086 (certConf hash matrix).

#### CMP-140: KARI ignores originatorKey and always takes the ECDH peer key from a certificate

- Type: bug. Severity: medium, an RFC-conform ephemeral-static ECDH response fails, and a static-static response with a false originatorKey passes.
- Location (upstream/main a35b1f79): `resources/ca_kga_logic.py:420-455` (`_extract_kari_content_enc_key`), `resources/ca_kga_logic.py:2316-2370` (`validate_kari_env_data`), `resources/ca_kga_logic.py:186` and `:200` (`process_kari`: `perform_static_dh(public_key=cmp_prot_cert)`), `resources/ca_kga_logic.py:1704-1705` (originator not checked when `for_pop=True`)
- Wrong: The peer key is always the key of `kari_cert` or `cmp_protection_cert`. No code reads the originatorKey choice. With `for_pop=True` (encryptedRand, `Get EncCert From PKIMessage` with `exclude_rid_check=True`, `Validate KARI EnvelopedData` with for_pop), an ephemeral originatorKey ends in InvalidUnwrap. A message wrapped with the static certificate key is opened, even when its originatorKey names an unrelated key. With `for_pop=False`, `validate_originator_in_kari` rejects originatorKey with a ValueError. That is correct only for central key generation.
- Expected: RFC 5753 Section 3.1.1: "originator MUST be the alternative originatorKey. [...] which represents the sending agent's ephemeral EC public key." Section 3.1.3: "The receiving agent retrieves the ephemeral EC public key from the bit string KeyAgreeRecipientInfo originator". RFC 9481 Section 4.1.2: ECDH "SHALL be used in the ephemeral-static variant [...] Static-static variants SHALL NOT be used." Take the peer key from originatorKey (parameters absent, NULL or namedCurve equal to the recipient curve). Keep the SKI rule of RFC 9483 Section 4.1.6.2 for central key generation only.
- Evidence: VERIFIED: probe 2026-11-26 on an export of a35b1f79 (P-256, stdDH-sha256kdf, aes256-wrap, KARI built with cryptography and hand-written DER). Positive control (static key, SKI originator) opens. Tampered key, wrong recipient, version 2 and SKI mismatch are rejected. Ephemeral sender with originatorKey, namedCurve and absent parameters: InvalidUnwrap in both functions. Static key with an unrelated originatorKey: opened (`b'secret data'`). The BouncyCastle test `test_kari_env_data_bc.py` passes only because it gives the sender private key and the recipient certificate; with another certificate it raises InvalidUnwrap. `grep originatorKey` over `*.py`, `*.robot` and `*.resource` finds no code. RFC texts and errata 4777, 7800, 8018, 8183 and 8184 checked; none changes the rule.
- Status: open.
- Fix route: pkixutils.
- Branch: none. Scope: the CMS part of `ca_kga_logic` (KARI receiver) goes to pkixutils.cms (slice S6a/S6b cms_enveloped, not written) by the module map. The key agreement goes to keyutils-py (`_kari.py`). Handle the publicKey bit string as a raw X9.62 point (erratum 4777). No CMP change (DEC-01). The Mock CA writes the SKI as originator for its ephemeral key (`ca_ra_utils.py:1879-1905`, read, not run); that is a separate CMP PR in `mock_ca/`.
- Check: pkixutils.cms test: an OpenSSL-made ephemeral-static KARI (originatorKey, namedCurve and absent parameters) opens with only the recipient key. A static-static KARI with an unrelated originatorKey is refused.
- Source: defect search 2026-11-25 (EC), verified 2026-11-26 (RFC and reproduction lens). Related: CMP-125 (KARI rid) and CMP-134 touch the same KGA validators; CMP-042 (KEK length) and CMP-045 (KDF hash, recipient index) touch the same KARI code, not this defect.

#### CMP-141: Mock CA CRL revocationDate and Sun hybrid notBefore use local time written as UTC

- Type: bug. Severity: low, no current test checks either time against the clock; a strict validator or relying party on a machine east of UTC sees a time in the future.
- Location (upstream/main a35b1f79): `mock_ca/mock_fun.py:397` (`get_crl_response`, `revocation_date=datetime.now()`), `pq_logic/hybrid_sig/sun_lamps_hybrid_scheme_00.py:412-413` (`sun_csr_to_cert`, Mock CA reach `pq_logic/hybrid_issuing.py:148`).
- Wrong: a naive `datetime.now()` is local time; cryptography and pyasn1 `fromDateTime` encode a datetime without a time zone as UTC. CET: 1 h in the future, UTC+9: 9 h. lastUpdate of the same CRL is correct (`datetime.now(timezone.utc)`).
- Expected: RFC 5280 Sections 4.1.2.5 and 5.1.2.4: times in UTC (Z).
- Evidence: VERIFIED 2026-11-27: unit test with `TZ=Asia/Tokyo` fails before the fix (revocationDate and notBefore 22:13Z at 13:13Z) and passes after.
- Status: fixed on branch `fix/utc-mockca-times` (history rewritten 2026-11-27, helper renamed `get_date` -> `utc_now`, force-pushed by the user 2026-11-27 (2bade001 -> ef29dcac): 07feda58 = PR #83; 6bc0a0d6 fix: revocationDate = thisUpdate, Sun notBefore in UTC, `utc_now()` in `unit_tests/utils_for_test.py`, test with TZ `JST-9` and an offset assert (a zone name silently falls back to UTC without zone data); 7863fdfc `utc_now()` for every current time in the unit tests and `tzinfo=timezone.utc` for the fixed dates of the DCD test; ef29dcac docs; on main a35b1f79, worktree `.claude/worktrees/utc-mockca-times`), stacked on upstream PR #83 (branch `fix/utc-current-date` of misiektoja, original 2776191b, rebased copy 07feda58; local ref `pr-83`), no PR yet. Same branch: `Patch MessageTime` and `Load And Refresh PKIMessage From File` docs say the time is UTC (`Get Current Date    UTC`).
- Rebase 2026-11-27: upstream main moved to 003237d7; #118 removed Sun hybrid (`sun_lamps_hybrid_scheme_00.py`, `build_sun_hybrid_composite_csr`), so the Sun part and its test are dropped. Local commits: 915c735f (#83, same patch-id as 2776191b), 0ca13f20 (CRL fix, `utc_now()`, CRL test), 07d290a5 (unit tests UTC only), 9b6f1088 (docs). Force-pushed by the user 2026-11-27 (the auto-mode classifier refuses force pushes). Unit suite 1181 passed under Asia/Tokyo and America/New_York (main 1180); under Pacific/Kiritimati one run hit the race of {N}. Robot under Asia/Tokyo against a fresh Mock CA: identical per test to main (tests 250/5, PQ 136/14/3, mock CA 32).
- Fix route: CMP PR (mock_ca stays in CMP; `pq_logic/hybrid_sig` open for CMP work by DEC-02, 2026-11-27).
- Branch: `fix/utc-mockca-times`. Scope: `mock_ca/mock_fun.py`, `pq_logic/hybrid_sig/sun_lamps_hybrid_scheme_00.py`, `resources/cmputils.py`, `resources/keywords.resource`, `unit_tests/tests_experimental_and_mock_ca/test_mock_ca_times_in_utc.py`; commit 7863fdfc uses `utc_now()` (added to `unit_tests/utils_for_test.py` in 6bc0a0d6) in `unit_tests/tests_pqc_and_hybrids/test_hybrid_sig/test_hybrid_chameleon/test_prepare_dcd_extension_from_delta.py` (fixed dates with tzinfo), `unit_tests/tests_copy_and_convert/test_optional_validity.py`, `unit_tests/tests_protocol_related/test_support_messages/test_build_genm_strutcure.py`, `unit_tests/tests_protocol_related/test_support_messages/test_validate_get_cert_req_template.py`, `unit_tests/tests_revocation_related/test_check_if_cert_is_revoked_crl.py`, `unit_tests/tests_revocation_related/test_check_ocsp_response_for_cert.py`, `unit_tests/tests_revocation_related/test_validate_if_certificate_is_revoked.py`. PR base `main`, note "depends on #83"; rebase if #83 is squashed.
- Not changed here: `resources/prepareutils.py:164` (`datetime.fromtimestamp` without tz) is fixed on `chore/ruff-datetimez` (CMP-148), an exception to DEC-01 after the user's request of 2026-11-27 that only UTC is used. Still not changed (DEC-01): `_prepare_date_time_object` (no conversion of aware datetimes, so `+0100` is written). pkixutils `x509._in_utc` (branches csr-negative, csr-names, agents-md) already rejects naive and converts aware datetimes.
- Source: review of upstream PR #83, 2026-11-27.

#### CMP-142: server_side_validate_cert_binding_for_multi_auth fails on every call

- Type: bug. Severity: low, the keyword has no caller.
- Location (upstream/main a35b1f79): `pq_logic/hybrid_sig/cert_binding_for_multi_auth.py:595-631`.
- Wrong: `ee_cert["extensions"]` instead of `ee_cert["tbsCertificate"]["extensions"]` (KeyError on every call), then `["cA"]` on the raw Extension; notBefore/notAfter of Cert A swapped (`rel_after <= now <= rel_before`), so a valid related certificate is always rejected; the overlap check compares Cert A with itself.
- Expected: RFC 9763 Section 4.1: "SHOULD determine that the related certificate is valid at the time of issuance. The usable overlap with the validity period of the newly issued certificate is a Subscriber concern." and "this extension MUST only be included in the end-entity certificate." No validity check of the issued certificate (Cert B).
- Evidence: VERIFIED 2026-11-27: five unit tests (valid pair, expired and not-yet-valid Cert A, future-dated Cert B accepted, CA certificate as Cert B); on main 5 of 10 tests of the file fail, with the fix all pass; mutants (no notBefore bound, swapped bounds, cA check on Cert A) each fail a test.
- Status: fixed on branch `fix/related-cert-validity-check` (1623f975, one commit after the history rewrite of 2026-11-27: drops the Cert B validity check, reuses `_validate_is_ca_cert` and quotes the RFC; pushed to the fork origin 2026-11-27, worktree `.claude/worktrees/related-cert-validity`) off upstream/main a35b1f79, no PR yet. The overlap check is removed: two certificates valid now always overlap.
- Rebase 2026-11-27: rebased on main 003237d7 as 7f89e3d5 (the two files are unchanged upstream), force-pushed by the user 2026-11-27; unit suite 1185 passed under Asia/Tokyo and with an empty TZ (main 1180).
- Fix route: CMP PR (DEC-02, 2026-11-27). Still open: CMP-131 in the KU/EKU check it calls.
- Branch: `fix/related-cert-validity-check`. Scope: `pq_logic/hybrid_sig/cert_binding_for_multi_auth.py`, `unit_tests/tests_pqc_and_hybrids/test_hybrid_sig/test_cert_binding_multi_auth.py`. Independent of `fix/utc-mockca-times`.
- Source: review of upstream PR #83, 2026-11-27.

#### CMP-143: Mock CA CRL update retrieval raises TypeError on a thisUpdate without Z

- Type: bug. Severity: low, only a malformed client request is affected; the Mock CA should answer with a CMP error (badDataFormat), not with an exception.
- Location (upstream/main a35b1f79): `mock_ca/general_msg_handler.py:615-616` (CRL update retrieval: `datetime.now(timezone.utc) - pyasn1_time_obj_to_py_datetime(time)`); same pattern in `pq_logic/hybrid_sig/cert_binding_for_multi_auth.py` (`server_side_validate_cert_binding_for_multi_auth`, Cert A validity), `resources/checkutils.py:1201` (confirmWaitTime against now), `:1415` and `:1637` (messageTime of request and response), `resources/certbuildutils.py:3497` and `:3502` (template times against validity; TypeError when exactly one of the two lacks `Z`). Found by the UTC audit of 2026-11-27.
- Wrong: pyasn1 `asDateTime` of a GeneralizedTime/UTCTime without `Z` gives a naive datetime; subtracting it from an aware UTC time raises `TypeError: can't subtract offset-naive and offset-aware datetimes`.
- Expected: RFC 5280 Sections 4.1.2.5.1/4.1.2.5.2: times MUST be expressed in UTC with `Z`. Reject such a time as badDataFormat.
- Evidence: READ + probe 2026-11-27: `pyasn1_time_obj_to_py_datetime` of generalTime `20261127000000` returns tzinfo None, the subtraction raises TypeError. The HTTP answer of the Mock CA was not checked.
- Status: open. Found by the independent review of `fix/utc-mockca-times`, 2026-11-27.
- Fix route: CMP PR (mock_ca). Branch: none.

#### CMP-148: Enable ruff flake8-datetimez (DTZ) so every datetime carries a time zone

- Type: tooling. Severity: low, prevents a regression of CMP-141: tests cannot see local time written as UTC, because the CI runners run in UTC.
- Location (upstream/main a35b1f79): `ruff.toml` (`select`), `resources/prepareutils.py:164` (`datetime.fromtimestamp(date)`), `resources/deprecatedutils.py:65` (`datetime.datetime.now()` in the unused `_build_certificate`).
- Wrong: no rule reports a `datetime` without a time zone; on main `ruff check --select DTZ resources mock_ca pq_logic` finds 5 calls (3 fixed by CMP-141, the 2 above).
- Expected: every created `datetime` is UTC-aware; pyasn1 `fromDateTime` and `cryptography` then write the right UTC time.
- Evidence: VERIFIED 2026-11-27: DTZ on all tracked Python finds exactly the 5 calls of the manual search (plus 5 DTZ001 fixed dates in a unit test, fixed in CMP-141's branch). New test `test_prepare_generalized_time.py` (TZ `JST-9`, epoch 0.0) fails without the fix (`19700101090000Z`) and passes with it. Full unit suite 1198 passed under Asia/Tokyo and America/New_York; with an empty TZ 2 of 4 runs had one known order-dependent Mock CA test fail (`test_added_protection_extra_certs_add_sig`: race on `data/unittest/test_write.pem`; `test_process_added_prot_req_ra_verified`).
- Status: fixed on branch `chore/ruff-datetimez` (8e6d3867), stacked on `fix/utc-mockca-times` (the DTZ rules report its calls on main); pushed to the fork origin by the user 2026-11-27 (the auto-mode classifier had refused the force push of the base branch), no PR yet.
- Rebase 2026-11-27: on main 003237d7 DTZ reports 3 calls (`mock_fun.py:396`, `prepareutils.py:164`, `deprecatedutils.py:65`). Rebased as eb4eb86b on the rebased `fix/utc-mockca-times`, force-pushed by the user 2026-11-27; unit suite 1182 passed under Asia/Tokyo and with an empty TZ; Robot of the stack under Asia/Tokyo identical per test to main.
- Fix route: CMP PR. The `prepareutils.py:164` change is an exception to DEC-01 (user request 2026-11-27: only UTC); pkixutils already has the strict `x509._in_utc`.
- Branch: `chore/ruff-datetimez`. Scope: `ruff.toml`, `resources/prepareutils.py`, `resources/deprecatedutils.py`, `unit_tests/tests_prepare_cert_related_structures/test_prepare_generalized_time.py`. `unit_tests/` stays excluded from ruff.
- Source: UTC audit after the review of PR #83, 2026-11-27. Related: CMP-141, CMP-143.

#### CMP-149: A unit test writes into data/unittest while parallel tests read it

- Type: bug (test isolation). Severity: low, flaky unit runs with `pytest -n 12 --dist loadfile`.
- Location (upstream/main 003237d7): `unit_tests/tests_cert_related/tests_cert_logic/test_load_and_write_cert.py:26-34` writes and removes `data/unittest/test_write.pem`. Readers of the directory: `mock_ca/prot_handler.py:112`, `:397`, `:453` and `mock_ca/operation_dbs.py:102` (Mock CA set-up in unit tests), `unit_tests/tests_cert_related/test_verify_crl.py:38`, `:47`, `unit_tests/tests_ca_ra_utils/test_build_ip_for_kga_pwri.py:42`, `:60`.
- Wrong: the writer runs in another xdist worker; a reader that lists the directory while the file exists and opens it after the removal raises `FileNotFoundError: 'data/unittest/test_write.pem'`.
- Expected: a test writes into a temporary directory (`tempfile.TemporaryDirectory`), never into a shared fixture directory.
- Evidence: VERIFIED 2026-11-27: two failures in the full unit runs of the day, each in a different reader (`test_added_protection_extra_certs_add_sig`, `test_verify_crl.py::test_find_crl`), both with this FileNotFoundError; each test passes alone, on main and on the branches.
- Status: open.
- Fix route: CMP PR. Branch: none. Scope: `test_load_and_write_cert.py` only.
- Source: unit runs for CMP-141/148, 2026-11-27.

### Robot Framework suites

#### CMP-057: Traditional signature suite: keys are never loaded

- Type: bug. Severity: high, all 48 tests fail when the suite runs alone, 4 always.
- Location (upstream/main a35b1f79): `tests/trad_alg_pki_prot_tests.robot:26-170`, keys set at `tests/lwcmp.robot:1074` and `tests/lwcmp.robot:1154`
- Wrong: The suite has no Suite Setup. `${RSA_KEY}` and `${ECDSA_KEY}` exist only after two tests of `lwcmp.robot`. `${ED25519_KEY}`, `${ED448_KEY}` and their certificates are set nowhere. The tag `verbose-tests` hides it in `make test`.
- Expected: A Suite Setup that issues the four certificates, or a skip with a reason.
- Evidence: VERIFIED: real robot run with `environment:mock_ca` and a dead URL: all 48 tests stop with "Variable ... not found" before any network use (44 FAIL, and 4 RSA-PSS-SHAKE tests are SKIP because of `robot:skip-on-failure`).
- Status: open.
- Fix route: CMP PR.
- Branch: `fix/trad-sig-suite-setup`. Scope: Files: `tests/trad_alg_pki_prot_tests.robot`, one keyword in `resources/setup_keywords.resource`. Leave `lwcmp.robot` alone (PR #83, #94, #104, #105, #107, #111, #113).
- Check: Run only this suite against a fresh Mock CA: no "Variable ... not found".
- Source: audit 2026-11-24.

#### CMP-058: Suite setup trusts the root certificate of the server under test

- Type: security. Severity: medium, trust checks of responses cannot fail, and the trust stays for the next server.
- Location (upstream/main a35b1f79): `resources/keywords.resource:91`, `tests/basic.robot:1113`
- Wrong: The last certificate of the chain in the first `ip` is written to `data/trustanchors/issued_cert_root.pem` (or `root.pem`). All trust checks read that directory. The file is left in the working tree and is not in `.gitignore`.
- Expected: RFC 9483 Section 4.1.1: a trust anchor from `caPubs` needs an authorised sender. Write to a directory of the run and pass it as `trustanchors`.
- Evidence: READ: the keyword and the `trustanchors` defaults at upstream/main; an untracked copy exists in a working tree.
- Status: open.
- Fix route: needs user decision.
- Branch: `fix/run-scoped-trust-anchors`. Scope: Question: DEC-05. Files: `resources/keywords.resource`, `tests/basic.robot` (setup keyword), config variable for the directory.
- Check: After a run `git status --short data` is empty; a run against a second CA does not trust the first root.
- Source: audit 2026-11-24.

#### CMP-059: Config templates lack variables that the suites use

- Type: bug. Severity: high, `environment:local`, the documented default, cannot run.
- Location (upstream/main a35b1f79): `config/local.resource` (28 missing), `config/ejbca.resource` (26), `config/localak.resource` (24), `config/cloudpki.resource` (6)
- Wrong: each template lacks different variables. `local.resource` lacks `SENDER` and `PRESHARED_SECRET`, which the other four define; `STRICT` exists only in `mock_ca.resource` and `cloudpki.resource`. Robot reports `Setting variable '&{CERT_CONF_DEF_VALS}' failed`.
- Expected: Every template defines every variable, or defaults live in one common resource.
- Evidence: VERIFIED: `robot --dryrun` per environment, and a script that compares used and defined variables.
- Status: open.
- Fix route: CMP PR.
- Branch: `fix/config-template-variables`. Scope: Files: `config/*.resource`; best one `config/defaults.resource` imported by all. Leave `config/mock_ca.resource` values as they are. Related unmerged idea: origin/UpdateMinimal2.
- Check: `robot --dryrun` without `[ ERROR ]` lines for local and ejbca (15 lines each over `tests` today). localak and cloudpki have none today, so for them compare used and defined variables with a script; the missing counts above come from such a script.
- Source: audit 2026-11-24.

#### CMP-060: KEM tests use an undefined ${key}

- Type: bug. Severity: high, six KEMBasedMAC tests always fail.
- Location (upstream/main a35b1f79): `tests_pq_and_hybrid/kem_tests.robot:284-292`
- Wrong: `Build IR Request KEMBasedMac Protected` uses `${key}` without creating it.
- Expected: `${key}=    Generate Default Key`.
- Evidence: VERIFIED 2026-11-27 on main 003237d7 against a fresh Mock CA: tests_pq_and_hybrid 136/14/3 before, 142/8/3 after; only the six KEMBasedMAC tests change (FAIL -> PASS), the 8 left are CMP-061. The new unit test fails without the fix (`Variable '${key}' not found`). Before: READ, step3 runs.
- Status: fixed on branch `fix/kem-mac-ir-key` (fb610e1a, on main 003237d7, pushed to the fork origin 2026-11-27): the restored line plus the unit test `unit_tests/tests_protocol_related/tests_kem_based_mac_workflows/test_build_ir_request_kem_based_mac_protected.py`, a port of 0bf1132a without the `known-issue` tag lines (main has none). Cause: 1d1c1677 (robocop style changes) removed the line. No open upstream PR fixes it (checked 2026-11-27: #32 touches kem_tests.robot only to add `Verify Cert Chain OpenSSL`, #53 changes only kem_alg.robot). Also fixed on extract-shared-packages (0bf1132a).
- Fix route: CMP PR.
- Branch: `fix/kem-mac-ir-key`. Scope: Port 0bf1132a without the `known-issue` tag lines: one line in `tests_pq_and_hybrid/kem_tests.robot` and the unit test.
- Check: `make test-pq-hybrid env=mock_ca`: the six tests pass.
- Source: step3 BUG-8; layout plan BUG-8; keyutils-types.

#### CMP-061: Related certificate tests post to a URL that does not exist

- Type: bug. Severity: high, eight tests always fail against the Mock CA.
- Location (upstream/main a35b1f79): `resources/keywords.resource:655-672`, `resources/setup_keywords.resource:76-86`, `config/mock_ca.resource:18`
- Wrong: With `APPEND_PKIBODY_URL_SUFFIX` True the suite posts to `/related-cert/p10cr` (404). `Exchange PKIMessage` ignores its `add_pkibody_prefix` argument. Its documentation example passes `cr` as the URL.
- Expected: Use the argument; set the suffix to False for the suite; `pkibody_type=cr` in the example.
- Evidence: READ: the keywords at upstream/main; step3 real runs show FAIL to PASS.
- Status: fixed on branch extract-shared-packages (e722d8cc, d94ae443); the documentation example is open.
- Fix route: CMP PR.
- Branch: `fix/related-cert-url`. Scope: Port both commits without the `known-issue` tag lines. Files: `resources/keywords.resource`, `resources/setup_keywords.resource`, unit test. Overlap: PR #88, #110, #111 change `keywords.resource`.
- Check: `make test-pq-hybrid env=mock_ca`: the eight tests pass.
- Source: step3 BUG-8b.

#### CMP-062: Named arguments that do not exist are passed as text

- Type: bug. Severity: medium, the tests do not test what they say.
- Location (upstream/main a35b1f79): `tests/pki_mgmt_entity_op.robot:145` (`lwcmp=`), `tests/extra_issuing.robot:765` (`utf8Pairs=`, and `${extensions}` is undefined at `:762`), `tests/lwcmp.robot:707` (`negative=True`), `resources/cmputils.py:4272` (`Patch extraCerts` docstring example `negative=True`), `tests/revocation_tests.robot:107`
- Wrong: Robot gives `lwcmp=${LWCMP}` as the text `lwcmp=True` to `enforce_lwcmp`, which is always true; `Patch ExtraCerts` receives `"negative=True"` as `swap_certs`.
- Expected: `enforce_lwcmp=${LWCMP}`; build the UTF8Pairs string; use `swap_certs=True` at `tests/lwcmp.robot:707` and `resources/cmputils.py:4272`.
- Evidence: VERIFIED: static bind check run on upstream/main: 11 bind errors, 1 unresolved keyword.
- Status: PR #105 covers `tests/lwcmp.robot:707` and `resources/cmputils.py:4272` (`negative=True` → `swap_certs=True`) but is open for discussion on `STRICT` gating—that wrong-argument-name fix must still be landed regardless (via PR #105 or pulled into CMP-062 if PR #105 is not merged as-is); PR #114 covers `tests/revocation_tests.robot:107`; the first two are open.
- Fix route: CMP PR.
- Branch: `fix/named-argument-misbinding`. Scope: Files: `tests/pki_mgmt_entity_op.robot`, `tests/extra_issuing.robot` (plus `tests/lwcmp.robot:707` and `resources/cmputils.py:4272` if PR #105 is not merged as-is). Leave PR #114's line alone.
- Check: The static bind check reports no NAMED-AS-POSITIONAL row for the two files; `make test env=mock_ca` unchanged.
- Source: step4 static bind check.

#### CMP-063: Keywords that cannot run

- Type: bug. Severity: low, no suite calls them.
- Location (upstream/main a35b1f79): `resources/keywords.resource:536-537` (`Generate Key And CSR`), `resources/keywords.resource:1454` (`Exchange Hybrid PKIMessage`), `resources/rf_verbose_keywords.resource:87-109` (`Build Request With BadPOP`), `tests_pq_and_hybrid/pq_stateful_sig_alg.robot:3147-3150` (`Request For Only HSS Stateful Sig Key`)
- Wrong: Missing keyword, removed arguments, wrong argument count.
- Expected: Delete them, or repair the ones with a planned use.
- Evidence: VERIFIED: static bind check run on upstream/main; grep finds no caller. 2026-11-27 on eab9af01: `robot --dryrun` of a suite that calls each of the first three fails with these errors; `robotcode analyze code` reports all four.
- Status: the first three are fixed on branch `fix/remove-unrunnable-keywords` (commit 2c94cd2a off upstream/main eab9af01, pushed to origin 2026-11-27, no PR yet; -129 lines, `make dryrun` 1932/1932; no open PR changes these lines). `Request For Only HSS Stateful Sig Key` has a planned use (the unwired HSS generator) and stays: see CMP-146.
- Fix route: CMP PR.
- Branch: `fix/remove-unrunnable-keywords`. Scope: Files: the three files above. `make docs` uses `keywords.resource`, check the result.
- Check: Static bind check without BIND-ERROR for these lines; `make dryrun env=mock_ca` passes.
- Source: step4 static bind check; layout plan BUG-6.

#### CMP-064: Two marked defects: unprotected certConf and undefined return variable

- Type: bug. Severity: medium, the certConf test for stateful keys sends an unprotected message.
- Location (upstream/main a35b1f79): `tests_pq_and_hybrid/pq_stateful_sig_alg.robot:3262`, `tests/verbose_gen_msg_checks.robot:2570-2573`
- Wrong: `${prot_cert_conf}` is built, but `${cert_conf}` is sent. The MAC branch of `Default Build Inner IR Message` returns `${protected_ir}`, which is not set there.
- Expected: Send the protected message; return `${prot_body}`.
- Evidence: READ: both keywords at upstream/main; the MAC branch has no caller with `use_mac`.
- Status: open.
- Fix route: CMP PR.
- Branch: `fix/cert-conf-protection-stateful`. Scope: Files: the two Robot files; remove the two TODO(robocop VAR02) notes. A result change against the Mock CA must be explained in the PR.
- Check: `robocop check` without the two `off=VAR02`; run the stateful suite against the Mock CA.
- Source: in-code TODO.

#### CMP-065: RFC 9763 tests carry the number 9783 and wrong descriptions

- Type: docs. Severity: low, misleading names and tags.
- Location (upstream/main a35b1f79): `tests_pq_and_hybrid/rfc9783_related_certs.robot:1-200`, `tests/support_messages.robot:27`, `SERVER_TEST_COVERAGE.md:462`
- Wrong: File name and tag say 9783 (an attestation RFC). The non-EE test is documented and tagged as positive. Docs cite Section 3.2 where Section 3.1 has the rule. `CA MUST Reject Protected Genm With Get CA Certs` is a positive test.
- Expected: `rfc9763_related_certs.robot`, tag `rfc9763`, Section 3.1, `negative` tag, `CA MUST Respond To ...`.
- Evidence: VERIFIED: file at upstream/main; RFC 9763 text.
- Status: partly fixed on branch extract-shared-packages (a071f3fe, 04214e2b, 8b08ef23); the file name, tag and section are open; GitHub issue #20.
- Fix route: CMP PR.
- Branch: `docs/rfc9763-related-certs`. Scope: Files: the suite (renamed), `tests/support_messages.robot`, `SERVER_TEST_COVERAGE.md`, `unit_tests/test_rf_reject_tests.py`. After CMP-061 (same suite).
- Check: `git grep -n 9783` finds nothing; the tag test of a071f3fe passes.
- Source: step3 BUG-29 and cleanup; layout plan BUG-7; GitHub #20.

#### CMP-066: KEMBASEDMAC reuse test is stricter than RFC 9810

- Type: bug. Severity: low, a conforming CA may fail it.
- Location (upstream/main a35b1f79): `tests_pq_and_hybrid/kem_tests.robot:177` (`CA MUST not reuse the same ss for KEMBASEDMAC`)
- Wrong: The test cites draft rfc4210bis-16 and wants a rejection when the same key protects a second message. It has a dead line `${_cm}=    Get Next Common Name`.
- Expected: RFC 9810 Section 5.1.3.4: ss and ct MUST NOT be reused for other PKI management operations; the derived key can be reused within the current operation.
- Evidence: READ: the test and the RFC text. The second `ir` uses the same transactionID; whether that is "another operation" is the open point.
- Status: open.
- Fix route: needs user decision.
- Branch: `fix/kem-mac-reuse-test`. Scope: Question: DEC-07. Files: `tests_pq_and_hybrid/kem_tests.robot` only.
- Check: The test text quotes RFC 9810; run against the Mock CA.
- Source: step3 report.

#### CMP-067: References to drafts that are RFCs now

- Type: docs. Severity: low, readers look at old texts.
- Location (upstream/main a35b1f79): `tests/`, `tests_pq_and_hybrid/`, `tests_mock_ca/`, `resources/`, `mock_ca/`, `pq_logic/`
- Wrong: About 60 references to rfc4210bis drafts (9 files), 59 to draft-ietf-lamps-cms-sphincs-plus-17, 26 to draft-ietf-lamps-dilithium-certificates-07, 3 to draft-ietf-lamps-kyber-certificates-07, 1 to draft-ietf-lamps-pq-composite-sigs.
- Expected: RFC 9810, RFC 9814, RFC 9881, RFC 9935, RFC 10073. Composite KEM is at draft -23 (RFC Editor queue), the suite names -14.
- Evidence: VERIFIED: grep counts at upstream/main; document states from the IETF Datatracker on 2026-11-24.
- Status: open; GitHub issues #28 and #26.
- Fix route: CMP PR.
- Branch: `docs/rfc-references`. Scope: Text only, one PR per directory. Do not change OIDs, labels or behaviour; a difference between draft and RFC is a separate entry.
- Check: grep for the draft names finds nothing; unit tests and dry run unchanged.
- Source: GitHub #28, #26; in-code TODO `resources/general_msg_utils.py:69`, `tests/cross_certification.robot:28`.

#### CMP-068: SERVER_TEST_COVERAGE.md claims tests that do not exist

- Type: docs. Severity: medium, gaps look covered.
- Location (upstream/main a35b1f79): `SERVER_TEST_COVERAGE.md:56-68`, `SERVER_TEST_COVERAGE.md:130-528`
- Wrong: pvno, implicitConfirm and confirmWaitTime are listed as covered for all body types in `verbose_gen_msg_checks.robot`. That file has no pvno or implicitConfirm test. About 70 test names in the tables match no test name.
- Expected: Only names that exist; a missing body type is listed as missing.
- Evidence: VERIFIED: script that compares table cells with the 893 test names in `tests/`; some hits are `<BODY>` patterns and markup.
- Status: open.
- Fix route: CMP PR.
- Branch: `docs/server-test-coverage`. Scope: File: `SERVER_TEST_COVERAGE.md`. Do it after CMP-070 and CMP-071, or mark their rows as missing. A larger uncommitted rewrite of the file exists in the client worktree; ask first (DEC-08).
- Check: A script run in the PR description: each name in the tables is a test name.
- Source: audit 2026-11-24; TODO_TESTS.

#### CMP-147: Two lwcmp protection tests name the wrong request body

- Type: docs. Severity: low, the tests are right, their documentation is not.
- Location (upstream/main eab9af01): `tests/lwcmp.robot:607` (`CA MUST Reject PKIMessage With Invalid Signature Protection Value`), `tests/lwcmp.robot:619` (`CA MUST Reject PKIMessage With Invalid MAC Protection Value`)
- Wrong: Both say "We send a `p10cr`". `Generate Default IR Sig Protected` builds an `ir`; `Generate Default MAC Protected PKIMessage` builds an `ir`, `cr` or `p10cr`, depending on the configuration.
- Expected: The documentation names the body the test sends.
- Evidence: VERIFIED: keyword bodies read 2026-11-27 (found by the fresh-agent check of the agent instructions).
- Status: fixed on branch `fix/lwcmp-protection-test-docs` (commit 6d444614 off upstream/main eab9af01, pushed to origin 2026-11-27, no PR yet). No open PR changes these lines.
- Fix route: CMP PR.
- Branch: `fix/lwcmp-protection-test-docs`. Scope: File: `tests/lwcmp.robot`, documentation only.
- Check: `robot --dryrun` of `tests/lwcmp.robot` (57/57), robocop without findings.
- Source: fresh-agent check 2026-11-27. The missing `PKIStatus Must Be` in the first test is not a defect: 37 of the 45 negative lwcmp tests check only the body type and failInfo.

### Test gaps

#### CMP-069: No negative test for the signer of an `rr`

- Type: test gap. Severity: high, a CA that lets anyone revoke passes the suite.
- Location (upstream/main a35b1f79): `tests/revocation_tests.robot:39-540`
- Wrong: There is a positive test for a trusted PKI management entity, but none for an unrelated signer.
- Expected: Two tests: `rr` signed by another end entity's certificate, and by a certificate of an unknown CA. Expected: rejection with notAuthorized, badMessageCheck or signerNotTrusted (RFC 9483 Section 3.5, 4.2, 5.3.2).
- Evidence: VERIFIED: list of the 25 test names; the Mock CA accepts both (CMP-001).
- Status: open.
- Fix route: CMP PR.
- Branch: `test/rr-unauthorized-signer`. Scope: File: `tests/revocation_tests.robot`, `SERVER_TEST_COVERAGE.md` row. Overlap: PR #89, #90, #92, #109, #114. Merge after CMP-001 or the Mock CA run fails.
- Check: `make test env=mock_ca`: the two tests fail before CMP-001 and pass after.
- Source: audit 2026-11-24.

#### CMP-070: pvno values per body type

- Type: test gap. Severity: medium, only pvno 1 for `ir` is tested.
- Location (upstream/main a35b1f79): `tests/lwcmp.robot:134`, `tests/verbose_gen_msg_checks.robot`, `scripts/generate_gen_msg_test_cases.py`
- Wrong: No test for -1, 0, 4 and a very large integer, and none for the other body types. Positive pvno 2 and 3 per body type are missing too.
- Expected: RFC 9483 Section 3.5; RFC 9810 Section 7 for the pvno of the error.
- Evidence: VERIFIED: grep: no `pvno` in the verbose suite, its generator or its data classes.
- Status: fixed on branch origin/UpdatePVNOTests (d372fd9d, old `.robot` config names, no PR); an uncommitted newer copy is `tests/verbose_pkiheader_tests.robot` in the client worktree.
- Fix route: CMP PR.
- Branch: `test/verbose-pvno`. Scope: Generator and generated rows only: `scripts/generate_gen_msg_test_cases.py`, `scripts/verbose_test_dataclasses.py`, `tests/verbose_gen_msg_checks.robot`. Do not rename the suite in the same PR. Ask which copy is the source (DEC-08).
- Check: `make test-verbose` part `verbose_gen_msg_checks.robot` against the Mock CA after CMP-010 and CMP-011.
- Source: TODO_TESTS 3.1 and unsupported values; ca_issuing names 1-3 and 9 per body type.

#### CMP-071: implicitConfirm and confirmWaitTime per body type

- Type: test gap. Severity: low, covered only for one request type.
- Location (upstream/main a35b1f79): `tests/lwcmp.robot:514-595`, `tests/verbose_cert_request_tests.robot`
- Wrong: Invalid value, both present, UTCTime and "present where not allowed" (for example in `rr` or `genm`) are tested for one body type only.
- Expected: RFC 9483 Section 3.1: ImplicitConfirmValue MUST be NULL; confirmWaitTime is prohibited with implicitConfirm.
- Evidence: READ: test names and bodies at upstream/main.
- Status: open.
- Fix route: CMP PR.
- Branch: `test/verbose-general-info`. Scope: Extend the generator as in CMP-070. No unit test and no duplicate of an existing Robot test (user rule).
- Check: Generated rows run against the Mock CA; unsupported cases skip with a reason.
- Source: TODO_TESTS 3.1; in-code TODO `tests/revocation_tests.robot:37`.

#### CMP-072: certProfile in certificate requests, confirmWaitTime in responses

- Type: test gap. Severity: medium, two optional features have no test.
- Location (upstream/main a35b1f79): `tests/lwcmp.robot:599-601`
- Wrong: certProfile is tested only in a `genm`. Nothing checks more than one profile, or that the CA keeps its confirmWaitTime.
- Expected: RFC 9483 Section 3.1: one UTF8String, allowed in ir, cr, kur, p10cr and the template `genm`; omitted elsewhere. confirmWaitTime is recommended in ip, cp, kup without implicitConfirm.
- Evidence: READ: three TODO notes; grep for certProfile in `tests/`.
- Status: open.
- Fix route: CMP PR.
- Scope: Move the `certProfile` cases into CMP-152; keep `confirmWaitTime` as a separate follow-up in `tests/lwcmp.robot` and reuse CMP-071 where applicable. `CERT_PROFILE` already exists in config.
- Check: CMP-152 exercises the configured profile cases. The remaining response tests check the advertised confirmation wait behavior when implicit confirmation is not in use.
- Source: TODO_TESTS 3.1; in-code TODO.

#### CMP-073: Protection certificate without a SubjectKeyIdentifier

- Type: test gap. Severity: low, unusual but valid certificate.
- Location (upstream/main a35b1f79): `tests/lwcmp.robot:280`, `tests_pq_and_hybrid/tests_todo.robot:31`
- Wrong: No test sends a request signed with a certificate that has no SKI (then senderKID is absent).
- Expected: RFC 9483 Section 3.1: senderKID MUST be the SKI if the protection certificate has one.
- Evidence: READ: two TODO notes; test names.
- Status: open.
- Fix route: CMP PR.
- Branch: `test/protection-cert-without-ski`. Scope: File: `tests/lwcmp.robot`. Needs a certificate from the CA without SKI or a configured one, else skip.
- Check: Mock CA run passes or skips with a reason.
- Source: TODO_TESTS 3.3; in-code TODO.

#### CMP-074: Validity boundary tests

- Type: test gap. Severity: low, only positive requests are tested.
- Location (upstream/main a35b1f79): `tests/basic.robot:955-1009`
- Wrong: notAfter in the past, notAfter before notBefore, and very long periods are not tested.
- Expected: Rejection or grantedWithMods (RFC 9483 Section 5.1.1; RFC 5280 Section 4.1.2.5).
- Evidence: READ: test names and the TODO note.
- Status: open.
- Fix route: CMP PR.
- Branch: `test/validity-boundaries`. Scope: File: `tests/basic.robot`. Overlap: PR #83, #106, #110, #111; start after #110 (it defines how grantedWithMods is accepted).
- Check: Mock CA run; accepted statuses are stated in the test documentation.
- Source: TODO_TESTS validity; in-code TODO `tests/basic.robot:959`.

#### CMP-075: Contradictory BasicConstraints and unknown extended key usage

- Type: test gap. Severity: low, parts exist.
- Location (upstream/main a35b1f79): `tests/basic.robot:569-660`, `tests/basic.robot:787-925`
- Wrong: Existing: pathLen with cA FALSE, keyCertSign with cA FALSE, three CMP EKUs. Missing: cA TRUE without keyCertSign, cRLSign with cA FALSE, unknown EKU OID, empty EKU sequence, cA FALSE with pathLen 0.
- Expected: Rejection with badCertTemplate or grantedWithMods (RFC 5280 Section 4.2.1.9 and 4.2.1.3).
- Evidence: READ: test names at upstream/main.
- Status: open.
- Fix route: CMP PR.
- Branch: `test/basic-constraints-eku`. Scope: File: `tests/basic.robot`, only the missing cases. Overlap as CMP-074 plus PR #106 (line 655).
- Check: Mock CA run; depends on CMP-037 for the pathLen 0 case.
- Source: TODO_TESTS extension section; ca_issuing names 7, 8, 10.

#### CMP-076: SKI and AKI of issued certificates

- Type: test gap. Severity: low, other suites cover X.509, this one checks the CMP result.
- Location (upstream/main a35b1f79): `tests/basic.robot:301-330`
- Wrong: No test checks that the AKI of the issued certificate matches the SKI of the issuer in extraCerts.
- Expected: RFC 5280 Section 4.2.1.1.
- Evidence: READ: grep for SKI and AKI in `tests/`.
- Status: open.
- Fix route: needs user decision.
- Branch: `test/issued-cert-key-ids`. Scope: Question: DEC-10 (does a pure X.509 check belong in this suite?). If yes: one keyword in `resources/keywords.resource` used by two existing positive tests.
- Check: Mock CA run passes.
- Source: TODO_TESTS AKI.

#### CMP-077: Generated keyUsage tests and the stub `ca_issuing_test_cases.tests`

- Type: test gap. Severity: medium, 276 tests exist but are not usable by others.
- Location: branch worktree-key-usage-fuzz (local): `tests/verbose_key_usage_tests.robot`; untracked: `tests/ca_issuing_test_cases.tests`, `scripts/generate_ca_issuing_verbose_tests.py`
- Wrong: The suite needs a checkout of a private fuzzing project through `X509_FUZZING_DIR`. The stub has 50 names without bodies; Robot does not read the extension. Most of the 50 names are covered by CMP-070, CMP-075 or existing tests.
- Expected: One of the two, with vectors that are available to everyone.
- Evidence: VERIFIED: commit ae963525 on the local branch; content of the stub and its generator.
- Status: fixed on branch worktree-key-usage-fuzz (ae963525, local).
- Fix route: needs user decision.
- Branch: `test/verbose-key-usage`. Scope: Question: DEC-04. If the suite is taken: only the Robot file and a documented skip if the variable is not set. Then delete the stub and its generator.
- Check: Run against the Mock CA: 124 pass, 138 skip, 14 fail before CMP-016 and CMP-017 (numbers of key-usage-rf).
- Source: key-usage-rf; layout plan RF-2; TODO_TESTS names list.

#### CMP-078: Revocation and certConf inside nested messages

- Type: test gap. Severity: medium, no body type `rr` in the nested tests.
- Location (upstream/main a35b1f79): `tests/verbose_gen_msg_checks.robot`, `tests/pki_mgmt_entity_op.robot`
- Wrong: Added protection and batch are generated for ir, cr, kur, p10cr and ccr, not for rr and certConf. The protection and CertTemplate checks of `rr` are missing there.
- Expected: RFC 9483 Section 5.2.2.1 and 5.2.2.2.
- Evidence: READ: test names; the coverage table lists `added_prot_cert_conf` and `batched_cert_conf` as missing.
- Status: open.
- Fix route: CMP PR.
- Branch: `test/nested-rr-certconf`. Scope: Generator and `tests/verbose_gen_msg_checks.robot`, or hand-written tests in `tests/pki_mgmt_entity_op.robot`. The Mock CA answers an inner `rr` with badRequest today (`mock_ca/nested_handler.py:111`); add that as a skip or extend it in its own PR.
- Check: Mock CA run.
- Source: TODO_TESTS missing verbose coverage; coverage document.

#### CMP-079: Error handling of batches

- Type: test gap. Severity: low, one rule of the profile has no test.
- Location (upstream/main a35b1f79): `tests/pki_mgmt_entity_op.robot:174-345`
- Wrong: No test for an error on the nested message itself.
- Expected: RFC 9483 Section 3.6.3: the error answers the nested message, not its inner requests.
- Evidence: READ: test names at upstream/main.
- Status: open.
- Fix route: CMP PR.
- Branch: `test/batch-error-handling`. Scope: File: `tests/pki_mgmt_entity_op.robot`.
- Check: Mock CA run.
- Source: TODO_TESTS 3.6 and 5.2.2.

#### CMP-080: Add polling tests for delayed delivery

- Type: test gap. Severity: medium. Polling builders and `unit_tests/tests_build_messages/test_build_polling_structure.py` exist on `003237d7`; no dedicated Robot polling exchange was found.
- Standards: [RFC 9810 Section 5.3.22](https://www.rfc-editor.org/rfc/rfc9810.html#section-5.3.22), [RFC 9483 Sections 4.4](https://www.rfc-editor.org/rfc/rfc9483.html#section-4.4) and [5.1.5](https://www.rfc-editor.org/rfc/rfc9483.html#section-5.1.5). Separate CMP polling from HTTP transport behavior.
- Evidence: VERIFIED by a source search; no polling exchange was run for this update.
- Status: open. Fix route: CMP PR. Branch: `test/delayed-delivery`. Proposed suite: `tests/polling_tests.robot`. CMP-024 supplies the opt-in deterministic Mock CA behavior.
  - [ ] Model the waiting, intermediate `pollRep` and final-response branches; reuse `build_polling_request` and the existing protection, nonce and response keywords. Add unit cases only for new validator behavior.
  - [ ] Add one deterministic enrolment flow: `ir` → waiting `ip` → `pollReq` → `pollRep` → `pollReq` → final `ip`; check transaction continuity, protection, `checkAfter`, and the profile's final-response nonce rule. Also exercise the server returning the final response on the first poll.
  - [ ] Add a `p10cr` case and one non-enrolment delayed response. Check `certReqId` according to whether polling a certificate response entry or the whole response; do not reuse the `cp`/`certConf` ID rule as the polling oracle.
  - [ ] Add separate checks for mismatched transaction ID, `certReqId` and nonce. Unit-test the delay and bounded retry logic without long sleeps; assert only RFC-defined outcomes or explicitly configured server policy.
  - [ ] Update `SERVER_TEST_COVERAGE.md` for RFC 9483 §4.4 and §5.1.5, with a separate RFC 9810 mapping for behavior beyond the lightweight profile.
- Check: Targeted Robot suite passes with delayed delivery enabled on the Mock CA; with the capability disabled, tests skip explicitly rather than treating an unobserved `waiting` response as a pass. Run `make unittest` if helpers change.
- Source: TODO_TESTS 4.4; CMP-024.

#### CMP-081: Central key generation with raVerified and nested protection

- Type: test gap. Severity: low, two tests are only comments.
- Location (upstream/main a35b1f79): `tests/pki_mgmt_entity_op.robot:357-366`
- Wrong: `CA MUST Reject Local Key Gen with badPOP From Trusted PKI with raVerified` and the nested variant are commented out.
- Expected: RFC 9483 Section 5.2.3: no adaptation of requests for central key generation.
- Evidence: READ: the comments at upstream/main.
- Status: open.
- Fix route: CMP PR.
- Branch: `test/kga-ra-verified`. Scope: File: `tests/pki_mgmt_entity_op.robot`. Section headings 5.2.3.1 and 5.2.3.2 are in the wrong order there; fix in the same PR.
- Check: Mock CA run passes or skips with a reason.
- Source: TODO_TESTS 3.4; in-code TODO.

#### CMP-082: Key pair parameters request

- Type: test gap. Severity: low, the Mock CA supports it, the suite does not test it.
- Location (upstream/main a35b1f79): `tests/support_messages.robot:361-368`
- Wrong: The test is a comment that cites a draft.
- Expected: RFC 9810 Section 5.3.19.8: AlgorithmIdentifier or absent infoValue.
- Evidence: READ: the comment; `mock_ca/general_msg_handler.py:239` handles the OID.
- Status: open.
- Fix route: CMP PR.
- Branch: `test/key-pair-params`. Scope: File: `tests/support_messages.robot`; a check keyword in `resources/general_msg_utils.py` if none fits (overlap: PR #98-#101, #103).
- Check: Mock CA run.
- Source: in-code TODO.

#### CMP-083: Revocation request variants

- Type: test gap. Severity: low, new erratum and one TODO.
- Location (upstream/main a35b1f79): `tests/revocation_tests.robot:37`, `:72`, `:302`, `:354`
- Wrong: No test sends an `rr` without crlEntryDetails or with implicitConfirm. Four TODO notes are open (failInfo without extraCerts among them).
- Expected: RFC 9483 Section 4.2 with erratum 9052 (verified 2026-10-12): crlEntryDetails is RECOMMENDED and SHOULD be omitted if there is no reason.
- Evidence: READ: test names; RFC errata list.
- Status: open.
- Fix route: CMP PR.
- Branch: `test/rr-variants`. Scope: File: `tests/revocation_tests.robot`. Overlap: PR #89, #90, #92, #109, #114.
- Check: Mock CA run.
- Source: in-code TODO; RFC errata.

#### CMP-084: MAC algorithms for cr and p10cr

- Type: test gap. Severity: low, the matrix uses `ir` only.
- Location (upstream/main a35b1f79): `tests/mac_alg_pki_prot_tests.robot`, `scripts/generate_mac_test_cases.py:254`, `SERVER_TEST_COVERAGE.md:262`
- Wrong: The 64 rows test one body type. The generator writes to `mac_verbose_tests.txt.txt`.
- Expected: RFC 9483 Section 4.1.5 allows MAC protection for ir, cr and p10cr.
- Evidence: READ: template and coverage note.
- Status: open.
- Fix route: CMP PR.
- Branch: `test/mac-alg-body-types`. Scope: The generator, its output and the coverage row. A third column for the body type keeps the row count readable.
- Check: Run the suite against the Mock CA.
- Source: coverage document TODO.

#### CMP-085: HTTP transfer checks

- Type: test gap. Severity: low, wrong media type is not tested.
- Location (upstream/main a35b1f79): `tests/basic.robot`, `resources/httputils.py`, `mock_ca/ca_handler.py:1562`
- Wrong: No test sends a wrong Content-Type or a GET, or checks the status code and media type of the response.
- Expected: RFC 9811 Section 3.1 and 3.2: POST, `application/pkixcmp`; RFC 9483 Section 6.1.
- Evidence: READ: test names; a first version is on a branch.
- Status: fixed on branch origin/feature/http-wrong-content-type-test (6d26a825, mixed with other work).
- Fix route: CMP PR.
- Branch: `test/http-content-type`. Scope: Take only the test `CA Must Reject Request With Wrong HTTP Content-Type` and its Mock CA part. Whether a server must reject it is not stated in RFC 9811; tag it as strict.
- Check: Mock CA run.
- Source: TODO_TESTS 6; fork branch.

#### CMP-086: certConf hash algorithm per signature algorithm

- Type: test gap. Severity: medium, requested in an upstream issue.
- Location (upstream/main a35b1f79): `tests/cert_conf_tests.robot:176-240`, `scripts/generate_alg_test_cases.py`
- Wrong: Two tests with one algorithm exist. The issue lists three generated cases per algorithm.
- Expected: GitHub issue #29; RFC 9810 Section 5.3.18.
- Evidence: READ: issue text and test names.
- Status: open; GitHub issue #29.
- Fix route: CMP PR.
- Branch: `test/cert-conf-hash-matrix`. Scope: New generated suite; the hash table is in the issue. Do traditional algorithms first. Overlap: PR #93 changes `cert_conf_tests.robot`.
- Check: Generated suite against the Mock CA.
- Source: GitHub #29.

#### CMP-087: Central key generation for more key types

- Type: test gap. Severity: low, RSA, EC, ML-DSA, ML-KEM only.
- Location (upstream/main a35b1f79): `tests/kga.robot:27`, `:261`, `:288`
- Wrong: X25519, Ed25519, SLH-DSA and composite keys are not requested. Two tests do not use the default MAC body.
- Expected: RFC 9483 Section 4.1.6.
- Evidence: READ: test names and TODO notes.
- Status: open.
- Fix route: CMP PR.
- Branch: `test/kga-key-types`. Scope: File: `tests/kga.robot`. Errata 8183 and 8184 (rid is taken from the request's protection certificate) should be quoted in the documentation. Depends on CMP-044 for real servers. The rid check itself is wrong today: see CMP-125.
- Check: Mock CA run.
- Source: in-code TODO; RFC errata.

#### CMP-088: `tests_todo.robot` holds only comments

- Type: todo. Severity: low, dead file that the dry run loads.
- Location (upstream/main a35b1f79): `tests_pq_and_hybrid/tests_todo.robot`
- Wrong: The suite has a setup and no test. It describes: malformed request must get a PKIStatusInfo, unprotected error messages, `cr` with poposkInput.
- Expected: Move three cases into `tests/lwcmp.robot` or `tests/basic.robot` (RFC 9483 Section 3.6.2, 3.6.4, 4.1.1) and delete the file.
- Evidence: VERIFIED: file at upstream/main; `basic.robot:32` already covers the plain malformed request.
- Status: open.
- Fix route: CMP PR.
- Branch: `test/resolve-tests-todo`. Scope: The file and the target suite. poposkInput: check first that no existing test has it.
- Check: `make dryrun env=mock_ca`; Mock CA run of the new tests.
- Source: in-code TODO.

#### CMP-089: PQ KEM verbose tests

- Type: test gap. Severity: medium, rows for ML-KEM and others are missing.
- Location (upstream/main a35b1f79): `tests_pq_and_hybrid/kem_alg.robot`, `scripts/generate_alg_test_cases.py`
- Wrong: The generator never calls its PQ writers, so running it does not give these rows.
- Expected: Rows for each PQ KEM.
- Evidence: READ: pull request and generator.
- Status: PR #53 (conflicting with main).
- Fix route: CMP PR.
- Branch: `FixPQCKEMVerboseTests (existing)`. Scope: Rebase the pull request; do not start a new one. Its files: the two above. CMP-107 changes the generator too.
- Check: `make dryrun env=mock_ca`; `kem_alg.robot` against the Mock CA.
- Source: GitHub PR #53.

#### CMP-090: Chain verification of PQ certificates with OpenSSL

- Type: test gap. Severity: medium, PQ chains are not verified by a second implementation.
- Location (upstream/main a35b1f79): `resources/ca_kga_logic.py:1284`, `resources/certutils.py:979`
- Wrong: PQ and hybrid chains are only ordered, not verified, because older OpenSSL cannot.
- Expected: Verify with OpenSSL 3.5 or later.
- Evidence: READ: pull request and code.
- Status: PR #32 (mergeable, behind main); it changes shared code (DEC-02).
- Fix route: CMP PR.
- Branch: `AddPQCCertChainVerify (existing)`. Scope: Rebase and review the pull request. It touches 12 files.
- Check: Its unit tests with OpenSSL 3.5.
- Source: GitHub PR #32; in-code TODO.

#### CMP-091: Old p10cr helper calls in lwcmp.robot

- Type: todo. Severity: low, cleanup.
- Location (upstream/main a35b1f79): `tests/lwcmp.robot:31`, `:102`, `:131-132`, `:154`, `:265`, `:337`, `:768`, `:784`
- Wrong: TODO notes: use `Generate Default MAC Protected PKIMessage`, move tests, fix body types and documentation. Some tests say `p10cr` in variable names and text but send an `ir`.
- Expected: Text and variable names match the sent body.
- Evidence: READ: notes and tests at upstream/main.
- Status: open.
- Fix route: CMP PR.
- Branch: `chore/lwcmp-cleanup`. Scope: File: `tests/lwcmp.robot`. Wait for PR #83, #94, #104, #105, #107, #111, #113. No change of what is sent.
- Check: `make test env=mock_ca` has the same per-test results.
- Source: TODO_TESTS 4.1 and 4.1.5; in-code TODO.

#### CMP-092: Unit test gaps

- Type: test gap. Severity: low, known places without a test.
- Location (upstream/main a35b1f79): `pq_logic/hybrid_sig/cert_binding_for_multi_auth.py:563`, `unit_tests/tests_pqc_and_hybrids/test_hybrid_sig/test_cert_binding_multi_auth.py:128`, `resources/ca_ra_utils.py:343`, `:2937`, `pq_logic/hybrid_sig/chameleon_logic.py:244`, `pq_logic/hybrid_issuing.py:249`
- Wrong: No test for the Cert B end-entity check; a docstring says "correctly verified" while the test expects a rejection; two functions with "add unit tests"; `hybrid_issuing` handles only one request.
- Expected: Tests for code that stays in this repository.
- Evidence: READ: notes at upstream/main; the Cert B gap is CLAIMED by step3.
- Status: open.
- Fix route: CMP PR.
- Branch: `test/unit-test-gaps`. Scope: Only `ca_ra_utils.py` and `hybrid_issuing.py` (they stay). `hybrid_sig` is shared code, no CMP PR. No duplicated tests (user rule).
- Check: `make unittest`.
- Source: step3 new findings; in-code TODO.

#### CMP-160: Test missing intermediates separately from omitted roots

- Type: test gap. Severity: medium, a local certificate count cannot tell whether the responder needs an intermediate that the request omitted.
- Location (PR #104 head `291090ac`): `tests/lwcmp.robot:740-770`.
- Gap: PR #104 avoids a false failure when the trusted root issued the leaf directly. Its length-based skip can still exclude a usable leaf-plus-intermediate fixture if the root is absent locally, or run when the responder already has the intermediate.
- Expected: Use a controlled responder that trusts the root. Verify three cases: (1) directly issued leaf only in `extraCerts` succeeds; (2) intermediate-issued leaf plus its intermediate, without the self-signed root, succeeds; (3) the same intermediate-issued leaf alone gets an `error` body with status `rejection` when the responder cannot obtain the required intermediate. Use a fresh responder state for the negative case so the positive control cannot supply the missing intermediate through a cache.
- Requirements: [RFC 9483 Section 3.3](https://www.rfc-editor.org/rfc/rfc9483.html#section-3.3) says self-signed certificates should be omitted from `extraCerts`. [Section 3.5](https://www.rfc-editor.org/rfc/rfc9483.html#section-3.5) requires path validation, and [Section 3.6.2](https://www.rfc-editor.org/rfc/rfc9483.html#section-3.6.2) requires an `error` body for a detected protection or `extraCerts` failure. Omitted `failInfo` must not by itself fail the profile assertion ([Section 3.6.4](https://www.rfc-editor.org/rfc/rfc9483.html#section-3.6.4)); keep any exact-bit check separate as suite policy.
- Evidence: READ: PR #104 and the relevant RFC 9483 text; the follow-up cases have not been run.
- Status: open; non-blocking follow-up after PR #104.
- Fix route: CMP PR.
- Scope: `tests/lwcmp.robot` and the controlled test fixture. Replace the chain-length heuristic with an explicit prerequisite; skip with a reason if the responder's trust or intermediate availability is unknown. Reuse `PKIMessage Body Type Must Be` and `PKIStatus Must Be`.
- Check: Run the three focused cases against the controlled responder and confirm the negative case does not accept an `ip` carrying `rejection` as a substitute for an `error` body.

### Client tests

#### CMP-093: Client test suites exist only as uncommitted files

- Type: todo. Severity: high, work can be lost; nobody else can use it.
- Location: client worktree (branch lwcmp-pkiheader): `client_tests/basic.robot`, `client_tests/lwcmp.robot`, `client_tests/cmp_client_setup.resource`, `client_tests/cmp_wire_utils.py`, `client_tests/cmp_tests_multi_clients.robot`, `CLIENT_TEST_COVERAGE.md`, changes in `client_tests/cmp_client.py`, `cmp_tests_jinja.robot`, `README.md`, `SERVER_TEST_COVERAGE.md`
- Wrong: On upstream/main there is one experimental suite. Earlier variants are on origin/claude/cmp-test-suite-template-inkg9m and origin/claude/cmp-test-suite-templates-mm3ed7.
- Expected: Small PRs: (1) command templates and wire helpers, (2) basic suite, (3) lwcmp suite, (4) coverage document.
- Evidence: VERIFIED: `git status` and file sizes of the worktree; the tests were not run.
- Status: open (uncommitted).
- Fix route: needs user decision.
- Branch: `feat/client-tests-base`. Scope: Question: DEC-08. Nothing may be deleted in that worktree. Leave Dockerfiles for other clients and `config/cmp_ra.resource` out of the first PR.
- Check: `robot --pythonpath ../ --pythonpath . --variable ENVIRONMENT:mock_ca basic.robot lwcmp.robot` in `client_tests/` against the Mock CA; `--exclude known-defect` is green.
- Source: lwcmp client work.

#### CMP-094: Client requirements without a test

- Type: test gap. Severity: medium, most client MUSTs of the profile are untested.
- Location: client worktree: `rfc9483-client-test-cases.md` (uncommitted)
- Wrong: The list has cases for sections 1 to 7 with RFC quotes, for example V-01 to V-19 (response validation), G-01 (certConf), central key generation and polling. About 15 IDs have a Robot test.
- Expected: RFC 9483 Section 3.5, 3.6.1, 4.1, 4.4.
- Evidence: CLAIMED: the document; quotes and levels were not checked again.
- Status: open.
- Fix route: CMP PR.
- Branch: `test/client-response-validation`. Scope: One PR per group: V-01 to V-08 first (needs a server that sends bad responses: a Mock CA option). Depends on CMP-093. Errata 8663, 8806 and 9052 are newer than the list's check.
- Check: Each test detects a client that accepts the bad response.
- Source: lwcmp client work.

#### CMP-095: No make target or CI job runs the client tests

- Type: CI. Severity: low, the suite can rot.
- Location (upstream/main a35b1f79): `Makefile:125-134`, `client_tests/README.md`
- Wrong: Neither Mock CA target includes `client_tests/`.
- Expected: `make test-client` that starts the Mock CA and runs the suite.
- Evidence: READ: Makefile at upstream/main.
- Status: open.
- Fix route: CMP PR.
- Branch: `ci/client-tests`. Scope: Files: `Makefile`, `client_tests/README.md`. CI only after CMP-002 and CMP-093.
- Check: `make test-client` on a clean checkout with openssl.
- Source: hermes 2026-10-30.

#### CMP-158: Update the CMP client tests, then contribute to bc-rust

- Scope: Bring `client_tests/` up to date before starting a separate contribution to `bc-rust`. Reuse CMP-093 for the client baseline, CMP-094 for missing client cases, and CMP-095 for the test target and CI; do not duplicate their work.
  - [] Compare the tracked experimental client suite with the worktree covered by DEC-08 and CMP-093. Select the baseline and identify reusable tests, fixtures, and client adapters.
  - [] Decide on wrappers for verbose client testing: extend the existing Jinja/CLI adapter or introduce thin client-specific wrappers with a common interface. Specify how they expose test inputs, exit status, and CMP results to Robot; keep conformance assertions in the tests.
  - [] Update the client suites and documentation against the agreed baseline. Verify a repeatable run against the Mock CA with a reference client and document profile coverage and remaining gaps.
  - [] After that baseline is verified, confirm the `bc-rust` upstream repository and contribution guidelines. Pick a concrete contribution informed by the client-test work, add an appropriate regression test in `bc-rust`, and submit it separately.
- Check: Record the client suite command and per-case results, the wrapper decision, and the `bc-rust` issue or pull request when opened. A passing CMP client run is not evidence that the external contribution was submitted or accepted.

### CI, Docker and dependencies

#### CMP-096: Docker entry point hangs on long output and hides failures

- Type: bug. Severity: high, the published image cannot finish a longer run and always exits with 0.
- Location (upstream/main a35b1f79): `scripts/docker_entrypoint.py:46-75` (`run_robot_command`), `scripts/docker_entrypoint.py:301` (call in `main`)
- Wrong: The loop calls `stdout.readline()` and then `stderr.readline()`. If Robot writes only to stdout, the second call blocks, the stdout pipe fills at 64 KiB and both sides wait. `main` ignores the exit code, so failed tests give exit code 0. The command is a shell string built from arguments.
- Expected: Let the child inherit stdout and stderr (`subprocess.run(list)`), and `sys.exit` with its code.
- Evidence: VERIFIED: audit probe: 10 lines of 200 characters return, 2000 lines hang (stopped after 8 s). The exit code part is READ.
- Status: open.
- Fix route: CMP PR.
- Branch: `fix/docker-entrypoint-output`. Scope: File: `scripts/docker_entrypoint.py`. No unit test for the image (user rule); show the probe in the PR text. Related unmerged work on the same file: origin/UpdateMinimal2, origin/AddMinimal.
- Check: Probe: a child with 2000 lines returns; a child with exit code 3 gives 3; `docker run ... --smoke` on a fresh build.
- Source: audit 2026-11-24.

#### CMP-097: `--customconfig` can never find the configuration; help text is wrong

- Type: bug. Severity: high, the documented way to test a real CA with the image does not work.
- Location (upstream/main a35b1f79): `scripts/docker_entrypoint.py:124-155` (help), `:264-300` (code), `tests/*.robot` line `Resource ../config/${ENVIRONMENT}.resource`
- Wrong: The script wants `/config/custom.robot`. The suites import `../config/custom.resource` from `/app/tests`, that is `/app/config/custom.resource`. The help examples put docker options after the image name and speak of SERVER_URL and of tags that the code does not use.
- Expected: Accept `custom.resource` from the mounted directory (copy or link to `/app/config/`), correct the examples.
- Evidence: VERIFIED: `robot --dryrun --variable environment:custom` reports that `../config/custom.resource` does not exist; the rest is READ.
- Status: open.
- Fix route: CMP PR.
- Branch: `fix/docker-customconfig`. Scope: Files: `scripts/docker_entrypoint.py`, `readme.md` if it names the file. After CMP-096. The template problem is CMP-059.
- Check: `docker run -v <dir>:/config ... --customconfig -- --dryrun` finds the resource.
- Source: audit 2026-11-24.

#### CMP-098: Base image uses Ubuntu 25.10, which is out of support

- Type: CI. Severity: medium, no security updates since July 2026.
- Location (upstream/main a35b1f79): `data/dockerfiles/Dockerfile.base:7`
- Wrong: `FROM ubuntu:25.10`. `make` is missing in the image. The workflows run on ubuntu-22.04 and 24.04.
- Expected: An LTS release (26.04).
- Evidence: VERIFIED: end of life 2026-07-01 from endoflife.date, read 2026-11-24.
- Status: fixed on branch origin/update-dependencies (pushed to the fork, no PR; 7fc34e06, ce189394, c25a7b8c).
- Fix route: needs user decision.
- Branch: `update-dependencies (existing)`. Scope: Question: DEC-11 (open the pull request). Files on the branch: three workflows, `Dockerfile.base`, `pyproject.toml`, `.github/dependabot.yml`.
- Check: CI of the pull request.
- Source: session 2026-11-24; shared-packages memory.

#### CMP-099: A push to any branch overwrites the published base and dev images

- Type: CI. Severity: high, an unreviewed branch changes the image that all later CI runs and the public image use.
- Location (upstream/main a35b1f79): `.github/workflows/build_base_images.yml:13-18`, `.github/workflows/build_suite_image.yml:17-22`, `.github/workflows/check_quality.yml:29`
- Wrong: The trigger has paths but no branches. It pushes `cmp-test-base:latest` and `cmp-test-dev:latest`. The suite image is rebuilt after it (`workflow_run`). check_quality runs in that dev image, so a PR that changes dependencies from a fork is checked with the old ones.
- Expected: Publish `latest` only from main; other branches build without push or with a branch tag.
- Evidence: READ: the three workflows at upstream/main.
- Status: open.
- Fix route: CMP PR.
- Branch: `ci/base-image-only-from-main`. Scope: File: `.github/workflows/build_base_images.yml` (add `branches: [main]`, keep `workflow_dispatch`). Overlap: the update-dependencies branch changes the same file.
- Check: A push to a test branch of a fork that touches `pyproject.toml` starts no publishing run.
- Source: session 2026-11-24; cms-suite memory.

#### CMP-100: GitHub Actions are pinned by tag; no permissions block

- Type: CI. Severity: medium, a moved tag runs foreign code with the package token.
- Location (upstream/main a35b1f79): `.github/workflows/*.yml` (`actions/checkout@v6`, `docker/*@v4`)
- Wrong: Tags can move. No workflow sets `permissions`, so the repository default applies.
- Expected: Commit SHAs; `permissions: contents: read`, plus `packages: write` in the two image workflows.
- Evidence: READ: workflows at upstream/main.
- Status: fixed on branch origin/update-dependencies (pushed to the fork, no PR; d3db4d67 pins and adds dependabot); `permissions` is open.
- Fix route: needs user decision.
- Branch: `update-dependencies (existing), then ci/workflow-permissions`. Scope: Question: DEC-11. The permissions change is a small PR after it, same three files.
- Check: `grep -c 'uses: .*@v' .github/workflows/*.yml` is 0; CI passes.
- Source: shared-packages memory.

#### CMP-101: `.dockerignore` does not exclude .venv, worktrees and caches

- Type: CI. Severity: medium, `COPY . /app` puts a local virtual environment and other working files into the image.
- Location (upstream/main a35b1f79): `.dockerignore:5`, `data/dockerfiles/Dockerfile.tests:15`
- Wrong: `venv*` does not match `.venv`. `__pycache__` matches only the top level. `reports`, `.claude`, `worktrees` and `*.db` are not listed.
- Expected: `.venv`, `**/__pycache__`, `reports/*`, tool directories.
- Evidence: READ: the file at upstream/main; Docker matches patterns from the context root.
- Status: open.
- Fix route: CMP PR.
- Branch: `ci/dockerignore`. Scope: File: `.dockerignore` only. No test for the image (user rule).
- Check: `docker build` with a `.venv` in the checkout: context size in the build log stays small.
- Source: session 2026-11-24.

#### CMP-102: CI runs no Robot dry run and no Mock CA suites

- Type: CI. Severity: high, 20 regressions were found only by real runs in the past.
- Location (upstream/main a35b1f79): `.github/workflows/check_quality.yml`, `Makefile`
- Wrong: Only ruff, reuse, robocop, codespell, pylint, pytest and pyright run.
- Expected: A dry run and the three suites against a fresh Mock CA.
- Evidence: READ: workflow at upstream/main.
- Status: fixed on branch extract-shared-packages (c57e9b9f, 90e14f1d).
- Fix route: CMP PR.
- Branch: `ci/robot-dryrun`. Scope: First PR: dry run only (`make dryrun env=mock_ca`). Second PR: the Mock CA job with the script of 90e14f1d, after CMP-060 and CMP-061 so that no known-issue tag is needed. `make` is missing in the image (CMP-098); install it in the job or call robot directly.
- Check: The job fails on a misspelled keyword (try it on a branch).
- Source: layout plan TST-1, TST-2.

#### CMP-103: The GitLab pipeline cannot work

- Type: CI. Severity: low, GitHub Actions is the real gate.
- Location (upstream/main a35b1f79): `.gitlab-ci.yml`
- Wrong: Python 3.11.2 with `requires-python >= 3.13`, robocop 5.4.0 against a 9.x configuration, pyright 1.1.385, unittest discovery instead of pytest.
- Expected: Update or delete.
- Evidence: READ: file at upstream/main and `pyproject.toml`.
- Status: open.
- Fix route: needs user decision.
- Branch: `ci/gitlab`. Scope: Question: DEC-12.
- Check: Pipeline run, or the file is gone.
- Source: audit 2026-11-24.

#### CMP-104: Builds are not reproducible: no lock file, unpinned liboqs and uv

- Type: CI. Severity: medium, the image content depends on the build day.
- Location (upstream/main a35b1f79): `pyproject.toml` (`pq` extra), `data/dockerfiles/Dockerfile.base:19-27`, `scripts/setup_pq.sh`
- Wrong: `uv.lock` is not tracked. The `pq` extra is a git URL without a ref. `pip3 install uv` has no version. `setup_pq.sh` clones the head of the fork. `robotframework-robocop` and ruff appear in two dependency lists.
- Expected: Tracked lock file, `uv sync --locked`, liboqs-python from PyPI, pinned uv.
- Evidence: READ: files at upstream/main.
- Status: partly fixed on branch origin/update-dependencies (4840fb8a: liboqs-python 0.16.0.2 from PyPI) and extract-shared-packages (8315426c: uv.lock, 3dfc0124: codespell skip).
- Fix route: CMP PR.
- Branch: `ci/locked-dependencies`. Scope: After CMP-098. Files: `uv.lock` (new), `Dockerfile.base`, `Dockerfile.dev`, `scripts/setup_pq.sh`, `REUSE.toml`, codespell skip in workflow and Makefile.
- Check: `uv sync --locked --extra pq` in a clean checkout; `reuse lint`; CI.
- Source: hermes 2026-10-30; layout plan PKG-2, PKG-3.

#### CMP-105: requests and certifi are imported but not declared

- Type: bug. Severity: low, they arrive through other packages today.
- Location (upstream/main a35b1f79): `pyproject.toml`, `resources/utils.py:19`, `resources/httputils.py:18`, `resources/certutils.py:16-17`, `mock_ca/client.py:12`
- Wrong: A change in robotframework-requests breaks the suite.
- Expected: Declare both.
- Evidence: VERIFIED: grep of imports against the dependency list.
- Status: open.
- Fix route: CMP PR.
- Branch: `fix/declare-requests-certifi`. Scope: File: `pyproject.toml`. A push that changes this file rebuilds the images (CMP-099); do that one first or use the branch carefully.
- Check: `uv tree --depth 1` lists both.
- Source: layout plan PKG-1.

#### CMP-106: Unit tests bind the fixed port 6002

- Type: bug. Severity: low, 33 tests fail if another service uses it.
- Location (upstream/main a35b1f79): `unit_tests/tests_experimental_and_mock_ca/test_register_routes_mock_ca.py:46`
- Wrong: The test starts a Mock CA process on a fixed port.
- Expected: A free port, or the Flask test client (the audit probes show that it works without a port).
- Evidence: READ: the test at upstream/main; the failure is CLAIMED by keyutils-types.
- Status: open (0864e855 on extract-shared-packages adds in-process tests, the fixed port stays).
- Fix route: CMP PR.
- Branch: `test/mockca-free-port`. Scope: File: that test. Keep its test cases.
- Check: Run it while another process listens on 6002.
- Source: keyutils-types; layout plan TST-3.

#### CMP-107: Generator and statistic scripts are dead or write on import

- Type: bug. Severity: low, developer tools.
- Location (upstream/main a35b1f79): `scripts/write_stats.py:6-8`, `scripts/generate_alg_test_cases.py` (last two lines), `scripts/generate_mac_test_cases.py:254`
- Wrong: `write_stats.py` imports modules that do not exist. `generate_alg_test_cases.py` writes two files into the working directory on import and never calls its PQ writers. The MAC generator writes `.txt.txt`.
- Expected: Delete `write_stats.py`; `if __name__ == "__main__"` with all writers.
- Evidence: VERIFIED: files at upstream/main; `ls pq_logic`.
- Status: open.
- Fix route: CMP PR.
- Branch: `chore/generator-scripts`. Scope: Files: the three scripts. Overlap: PR #53 changes `generate_alg_test_cases.py`; merge it first. CMP-084 fixes the `.txt.txt` if it is done first.
- Check: Importing each script writes nothing; running it writes every table.
- Source: step4 map M09.

### Documentation and developer setup

#### CMP-108: Setup instructions activate an environment that uv does not use

- Type: docs. Severity: medium, new users run robot without the dependencies.
- Location (upstream/main a35b1f79): `readme.md:43-51`, `MockCA_readme.md:131-134`, `MockCA_readme.md:337-340`
- Wrong: The text creates and activates `venv-cmp-tests`, then runs `uv sync`, which installs into `.venv`.
- Expected: `uv sync` and `source .venv/bin/activate`, or `uv run`.
- Evidence: READ: both files at upstream/main; uv uses `.venv` unless told otherwise (`Dockerfile.base` sets UV_PROJECT_ENVIRONMENT for that reason).
- Status: open (SETUP.md and AGENTS.md are handled on llm-friendly).
- Fix route: CMP PR.
- Branch: `docs/uv-environment`. Scope: Files: `readme.md`, `MockCA_readme.md`. Same PR as CMP-109 is fine. Overlap: PR #32 changes `readme.md`.
- Check: Follow the text in a clean checkout: `robot tests/smoke.robot` runs.
- Source: session 2026-11-24; hermes 2026-10-30.

#### CMP-109: `docker run ... --mockca 5000` publishes no port

- Type: docs. Severity: medium, the Mock CA in the container cannot be reached.
- Location (upstream/main a35b1f79): `readme.md:94`, `MockCA_readme.md:208`
- Wrong: Both commands lack `-p`. The help text of the entry point has the right form.
- Expected: `docker run --rm -it -p 127.0.0.1:5000:5000 ... --mockca 5000` (loopback only, see CMP-020).
- Evidence: READ: both files at upstream/main; docker publishes nothing without `-p`.
- Status: open.
- Fix route: CMP PR.
- Branch: `docs/mockca-docker-port`. Scope: Files: `readme.md`, `MockCA_readme.md`.
- Check: `curl http://127.0.0.1:5000/crl` from the host.
- Source: session 2026-11-24.

#### CMP-110: Default environment: text says local, the Makefile uses cloudpki

- Type: docs. Severity: medium, `make test` without arguments talks to an external CA.
- Location (upstream/main a35b1f79): `Makefile:27-29`, `readme.md:75`, `resources/keywords.resource:32`, `tests/lwcmp.robot:27`
- Wrong: The comment and the readme say that `config/local.resource` is the default. `env ?= cloudpki`; the suites default to cloudpki too. The help has the typo `teslog`; results go to `reports/`, the readme says `out/`.
- Expected: One default, stated everywhere.
- Evidence: READ: the files at upstream/main.
- Status: open.
- Fix route: needs user decision.
- Branch: `fix/default-environment`. Scope: Question: DEC-13. Files: `Makefile`, `readme.md`, the `${ENVIRONMENT}` lines of the suites. `local` works only after CMP-059.
- Check: `make -n test` shows the documented environment.
- Source: session 2026-11-24; hermes 2026-10-30.

#### CMP-111: Makefile checks differ from CI; generated documentation and change log are stale

- Type: docs. Severity: low, developers see other results than CI.
- Location (upstream/main a35b1f79): `Makefile` (`verify`, `docs`), `CONTRIBUTING.md:66`, `CHANGELOG.md`, `VERSION`
- Wrong: `make verify` runs pylint on everything and no robocop; CI runs `pylint --fail-under=9.4 resources`. CONTRIBUTING names `make doc`, the target is `docs`. The change log ends at 0.0.2 of April 2025.
- Expected: Same commands as CI; a dated change log entry for the next version.
- Evidence: READ: files at upstream/main.
- Status: open.
- Fix route: CMP PR.
- Branch: `chore/makefile-verify`. Scope: Files: `Makefile`, `CONTRIBUTING.md`. The change log needs a version number from the maintainers; leave it out unless asked.
- Check: `make verify` and the CI commands give the same result.
- Source: hermes 2026-10-30; audit 2026-11-24.

#### CMP-112: Agent skills: broken links, wrong paths, bare robot commands

- Type: docs. Severity: medium, a small model follows them literally and may test an external CA.
- Location: branch llm-friendly: `.agents/skills/prepare-asn1-structure-unit-tests/SKILL.md:16-17`, `reference.md:15-21`; `python-function-documentation/SKILL.md:16-17`, `:114-120`, `examples.md:77-106`; `rf-cmp-test-case-auth/SKILL.md:50`, `:138-139`, `:153`; `auditing-pyasn1/SKILL.md:19`
- Wrong: Five relative links point to skills that are not in the repository. Checker commands use `.github/skills/...`, the files are in `.agents/skills/`. `robot --include <tag> tests/` selects no environment, so cloudpki is used. `asn1obj.py` and `scripts/check_docs_keyword_duplicates.py` are not on the branch. One example fails its own checker (hermes).
- Expected: Working links or none; `.agents/skills/` paths; `--variable environment:mock_ca` in every command.
- Evidence: VERIFIED: link check and grep at llm-friendly head 38611e06; the example result is CLAIMED by hermes.
- Status: open; the pyasn1 isValue text (f3c32bc1) and the SPDX headers (4fb69cdb, pushed) are done.
- Fix route: CMP PR.
- Branch: `docs/agent-skills-links (base llm-friendly)`. Scope: Only files under `.agents/skills/`. Leave SETUP.md and AGENTS.md alone, another session works on them. The branch has no upstream PR.
- Check: A link check over `.agents/**/*.md`; `git grep -n '.github/skills' .agents` finds nothing; `reuse lint`.
- Source: hermes 2026-10-30; session 2026-11-24.

### Todo and upstream issues

#### CMP-113: Uncommitted keyutils shim and other untracked files

- Type: todo. Severity: low, can be committed by accident.
- Location: working tree of branch semgrep: `pq_logic/keys/__init__.py`, `resources/convertutils.py` (modified); `TODO_TESTS.md`, `scripts/check_docs_keyword_duplicates.py`, `data/trustanchors/issued_cert_root.pem`, `mlflow.db`, `uv.lock`, `docs/`
- Wrong: The shim registers keyutils-py classes under host classes and swallows every exception. It is obsolete since the key migration. keyutils-py is not a dependency on upstream/main.
- Expected: Drop the shim; decide about the untracked files.
- Evidence: VERIFIED: `git diff` and `git status`; "obsolete" is CLAIMED by keyutils-types.
- Status: open (uncommitted).
- Fix route: needs user decision.
- Branch: none. Scope: Question: DEC-08. The keyword duplicate check is a small useful script (CMP-028 is what it finds); it could be one PR.
- Check: `git status --short` is clean.
- Source: keyutils-types; keyutils migration handoff.

#### CMP-114: Semgrep configuration branch has no pull request

- Type: todo. Severity: low, local tool only.
- Location: branch origin/semgrep (f8a58584): `semgrep.toml`, `scripts/semgrep_scan.py`, `.semgrepignore`, `docs/adr/0002-...` (untracked)
- Wrong: Three commits. One bumps dependencies and would conflict with update-dependencies. One restores the logging of shared secrets on purpose (user rule).
- Expected: A pull request with the Semgrep files only, or keep it local.
- Evidence: READ: commit list.
- Status: open.
- Fix route: needs user decision.
- Branch: `ci/semgrep-local`. Scope: Question: DEC-14. Never mask logged secrets.
- Check: `make semgrep` runs.
- Source: shared-secrets rule; local ADR.

#### CMP-115: Keyutils migration and package split

- Type: todo. Severity: high, many entries here are fixed only there.
- Location: branches remove-host-frodokem, extract-shared-packages (local; contained in origin/use-pkixutils-cms), shared-crypto (local)
- Wrong: 72, 76 and 140 commits ahead of upstream/main. Nothing is in a pull request. Rebasing conflicts are known: PR #95 and #96 need a helper, pyproject pins differ.
- Expected: A split that upstream can review.
- Evidence: VERIFIED: `git rev-list --count` against upstream/main.
- Status: open.
- Fix route: needs user decision.
- Branch: none. Scope: Question: DEC-03.
- Check: -
- Source: shared-packages memory; step3 report.

#### CMP-116: HSS support issue

- Type: todo. Severity: low, mostly done by merged #17 and #34.
- Location (upstream/main a35b1f79): GitHub #27; `pq_logic/keys/stateful_sig_keys.py:281`, `:289`, `:1042`, `:1067`
- Wrong: Open points in the issue: negative cases for height 9 and more, verbose tests for all combinations, SHAKE. The dead keyword `Request For Only HSS Stateful Sig Key` (CMP-063) was meant for the first. The steps to generate the HSS keys and wire the generated cases in are in CMP-146.
- Expected: Reconcile the remaining test matrix with [RFC 8554](https://www.rfc-editor.org/info/rfc8554), [RFC 9802](https://www.rfc-editor.org/info/rfc9802), [RFC 9858](https://www.rfc-editor.org/info/rfc9858) and each declared profile. Distinguish HSS hierarchy depth from LMS tree height; do not infer a global RFC limit from the issue's height note or a backend limitation. Track key implementation changes under CMP-154.
- Evidence: READ: issue and test names.
- Status: open; GitHub issue #27.
- Fix route: CMP PR.
- Branch: `test/hss-negative`. Scope: Robot rows only, with `scripts/generate_pq_stfl_test_cases.py`. No key class changes.
- Check: Stateful suites against the Mock CA.
- Source: GitHub #27.

#### CMP-117: Update certificate discovery to draft-ietf-lamps-certdiscovery-06

- Type: todo. Severity: medium. On `003237d7`, `pq_logic/hybrid_sig/certdiscovery.py` still cites the replaced [individual draft -05](https://datatracker.ietf.org/doc/draft-lamps-okubo-certdiscovery/05/). The latest verified revision is the active [working-group draft -06](https://datatracker.ietf.org/doc/draft-ietf-lamps-certdiscovery/06/), not an RFC. Recheck the revision before implementation.
- Evidence: VERIFIED via the pinned tree, Datatracker, and [#47](https://github.com/siemens/cmp-test-suite/issues/47). Local `worktree-cert-discovery` and `worktree-cert-discovery-review` have no commits ahead; start from current `main`.
- Status: open. Fix route: CMP PR while DEC-02 allows work in `pq_logic/hybrid_sig`; coordinate the later pkixutils port.
  - [ ] Compare the ASN.1, OIDs, `CertDiscoveryMethod` choices and resolution/binding rules between -05 and -06 before changing code.
  - [ ] Move the existing Robot cases out of `tests_mock_ca/migration.robot` into a dedicated discovery suite and wire its URL/capability configuration, without changing assertions in the move.
  - [ ] Update shared discovery helpers and Mock CA wiring in the approved scope, with DER and resolution unit tests against the pinned revision.
  - [ ] Update the Robot cases for the -06 discovery methods and add focused regression cases for changed behavior.
  - [ ] Add discovery-specific coverage to `PQ_HYBRID_SERVER_TEST_COVERAGE.md` (new unless a current dedicated file covers it); link it from `SERVER_TEST_COVERAGE.md`, update draft references and record the revision in release notes.
- Check: The moved suite runs before behavior changes, then the updated unit and targeted Robot tests pass against the Mock CA; coverage lists only real test names and labels draft scenarios separately.

#### CMP-118: Own ASN.1 classes that pyasn1-alt-modules has now

- Type: todo. Severity: low, duplicate definitions.
- Location (upstream/main a35b1f79): GitHub #55; `resources/asn1_structures.py:15-560`
- Wrong: pyasn1-alt-modules 0.4.10 has rfc9810. Classes such as KemBMParameter, KemCiphertextInfo, CRLSource, CertProfileValue are still defined here.
- Expected: Use the package classes; keep only what the package has wrong (for example the PKIMessage variants that tests patch).
- Evidence: VERIFIED: module list of the installed package; class list of the file.
- Status: open; GitHub issue #55.
- Fix route: CMP PR.
- Branch: `refactor/use-rfc9810-module`. Scope: One class group per PR. Start with `KemBMParameterAsn1`, `KemCiphertextInfoAsn1`. `KemOtherInfoAsn1` is replaced by CMP-124 (its kemContext tag is wrong, so the DER of old and new class differs when kemContext is present). The generic X.520 classes are shared code, leave them.
- Check: Unit tests; DER of old and new classes is equal for the test vectors.
- Source: GitHub #55, #28.

#### CMP-119: Remote attestation

- Type: todo. Severity: low, drafts are not finished.
- Location (upstream/main a35b1f79): GitHub #59; branch origin/AddInitRemoteAttestation (6d28088d)
- Wrong: The maintainers answered: separate directory and branch, no spill into the rest of the repository.
- Expected: Keep the branch; no PR now.
- Evidence: READ: issue comments.
- Status: open; GitHub issue #59.
- Fix route: needs user decision.
- Branch: none. Scope: Question: DEC-15.
- Check: -
- Source: GitHub #59.

#### CMP-120: Remaining TODO comments without an owner

- Type: todo. Severity: low, about 90 notes; those above are excluded.
- Location (upstream/main a35b1f79): `resources/ca_ra_utils.py:771`, `:1729`, `:1755`, `:1782`, `:2784`, `:3028`, `:3946`; `resources/general_msg_utils.py:267`, `:699`, `:793`, `:866`, `:1344`; `resources/cmputils.py:1334`, `:1464`; `resources/checkutils.py:574`, `:640`, `:1005`; `resources/protectionutils.py:696`, `:1532`, `:1731`, `:1732`, `:2455`; `resources/keywords.resource:379`, `:682`, `:687`, `:720`, `:1036`, `:1057`, `:1158`; `mock_ca/cert_req_handler.py:496`; `mock_ca/general_msg_handler.py:562`; `mock_ca/hybrid_handler.py:299`; `mock_ca/mock_fun.py:1501`; `mock_ca/operation_dbs.py:505`; `mock_ca/prot_handler.py:627`; `pq_logic/pq_verify_logic.py:753`; `config/cloudpki.resource:42`; `config/mock_ca.resource:144`
- Wrong: Notes such as "maybe", "decide", "fix". Some describe a missing feature: KEM key choice from a list, intermediate CA as trusted in the root update check, KEM and key agreement keys in `kup`, EKU validation.
- Expected: Per file: do it, turn it into an issue, or delete the note.
- Evidence: READ: grep at upstream/main; the single notes were not analysed.
- Status: open.
- Fix route: CMP PR.
- Branch: `chore/todo-triage`. Scope: One PR per file and no behaviour change. Shared-code files (certutils, certbuildutils, cryptoutils, envdatautils, keyutils, `pq_logic/keys`) are left out.
- Check: `git grep -c TODO` of the file drops; tests unchanged.
- Source: in-code TODO.

#### CMP-121: Mock CA error builder fails for a DHBasedMac request without an ECDH certificate

- Type: bug. Severity: low, a negative test gets an HTML 500 instead of a PKIMessage.
- Location (upstream/main a35b1f79): `mock_ca/ca_handler.py:534-558` (`build_error_from_exception`), `mock_ca/prot_handler.py:385-386` (`get_dh_cert_and_ss(request["extraCerts"][0])`)
- Wrong: The error response copies the protection of the request. For id-DHBasedMac without extraCerts the builder raises PyAsn1Error ('Attempted "__iter__" operation on ASN.1 schema object'); with an Ed25519 certificate in extraCerts it raises BadMessageCheck ("The client public key is not a ECDH key."). Both escape the handler, so Flask answers 500.
- Expected: An error PKIMessage on every path. Fall back to the default signature protection, as the function already does for an unknown protectionAlg OID.
- Evidence: VERIFIED: review probe 2026-11-25 with the Flask test client, p10cr with pvno 1 and id-DHBasedMac on the seven hybrid routes and on /issuing, the same on a35b1f79 and with the CMP-011 change.
- Status: open.
- Fix route: CMP PR.
- Branch: `fix/mockca-error-dh-fallback`. Scope: `build_error_from_exception` (the one place all error paths go through) and one unit test.
- Check: Unit test: id-DHBasedMac request without extraCerts and with an Ed25519 certificate gives an error PKIMessage with HTTP 200.
- Source: review of CMP-011 (2026-11-25).

#### CMP-146: Generate HSS keys, then wire the HSS test cases in

- Type: todo. Severity: low, no generated HSS test runs today; the code for them exists but is not connected.
- Location (upstream/main eab9af01): `scripts/generate_pq_stfl_test_cases.py:576` (`generate_pq_stateful_sig_tests` collects only XMSS and XMSS^MT; `_generate_hss_test_cases` at `:544` is never called), `:511-516` (`make_case` passes `invalid_length` but drops `zero_length`), `:167` (the argument is named `invalid_length`, the keyword's is `${invalid_key_size}`), `tests_pq_and_hybrid/pq_stateful_sig_alg.robot:3147` (`Get PQ Stateful Sig Key Verbose` without `${reason}`), `:3150` (`invalid_key=${zero_length}`), `scripts/generate_xmss_keys.py:31`, `:52-58` (keys only for XMSS and XMSS^MT), `data/keys/xmss_xmssmt_keys_verbose/` (325 files, no HSS key)
- Wrong: The generator's HSS cases call `Request For Only HSS Stateful Sig Key`, but the generator never writes them. The keyword cannot run either: a valid request looks up a verbose key `<alg>_<body>_<reason>` that does not exist for HSS and omits the reason. `invalid_key=` is not an argument of `Prepare SubjectPublicKeyInfo`, so Robot passes the text `invalid_key=False` as `for_kga` (the CMP-062 trap). `invalid_key_size` cannot replace it: it appends one byte; there is no zero-length option.
- Expected: Note: first generate more HSS keys, then wire it in.
  1. Generate HSS keys: extend `scripts/generate_xmss_keys.py` to the `hss` family, one key per algorithm, body (`ir`, `p10cr`) and reason (`bad_pop`, `popo`, `bad_params`, `bad_key_size`, `exhausted`, `cert_conf`, `revoke`), into `data/keys/xmss_xmssmt_keys_verbose/`. First check that HSS private keys save and load through `Load Private Key From File`.
  2. Wire it in: call `_generate_hss_test_cases()` from `generate_pq_stateful_sig_tests()`; pass `zero_length` in `make_case`; give the generator and the keyword the same argument names; in the keyword, look up the key with a reason (or generate it like the other two branches); replace `invalid_key=` with a supported way to build a zero-length key; regenerate the rows into the suite.
- Evidence: VERIFIED: 2026-11-27, the generator writes 594 cases and none for HSS; `robotcode analyze code` reports the DataError at `:3147`; a Robot 7.5 probe shows that a misspelled first `name=value` becomes the next positional argument.
- Status: open.
- Fix route: CMP PR.
- Branch: `test/hss-wire-in`. Scope: the two scripts, the keyword, the HSS key files, and the regenerated rows (regenerated data in its own commit). After CMP-063.
- Check: `robotcode analyze code tests_pq_and_hybrid/pq_stateful_sig_alg.robot` without DataError; `make dryrun`; stateful suites against the Mock CA with the new HSS cases. Record the supported SHA-2/SHAKE parameters, key fixtures and explicit backend skips in `ALGORITHM_TEST_COVERAGE.md` under CMP-153.
- Source: robotcode analysis and the fresh-agent check of the agent instructions (2026-11-27); CMP-063, CMP-116.

### Feature and coverage backlog

#### CMP-150: Add optional RFC 9883 interoperability coverage (`p10cr` only)

- Scope: Support the [RFC 9883 §§3–4](https://www.rfc-editor.org/rfc/rfc9883.html#section-3) statement only in a PKCS #10 request carried in CMP `p10cr`, and only for explicitly enabled interoperability testing under CA policy. Leave it off by default; do not recommend it for normal enrollment or use it as a fallback when proof of possession fails. Its signature asserts possession of the requested key without proving it. Use [RFC 9810 §5.1.2](https://www.rfc-editor.org/rfc/rfc9810.html#section-5.1.2) for CMP carriage and, where applicable, [RFC 9483 §4.1.4](https://www.rfc-editor.org/rfc/rfc9483.html#section-4.1.4) with its verified errata. RFC 9883 also defines CRMF carriage (§5), but this task does not implement it. Linked-certificate revocation (§6, a SHOULD) and unrelated `p10cr` cleanup (CMP-091) are out of scope.
- Preferred mechanisms: For linking certificates, use [RFC 9763 `relatedCertRequest` and `RelatedCertificate`](https://www.rfc-editor.org/rfc/rfc9763.html#section-3) where applicable; the link does not replace proof of possession of the new key. For normal enrollment of an ECDH (Elliptic Curve Diffie–Hellman) or KEM (key encapsulation mechanism) certificate, prefer CMP's key-type-appropriate cryptographic proof of possession ([RFC 9810 §§4.3.3–4.3.4](https://www.rfc-editor.org/rfc/rfc9810.html#section-4.3.3) and [§5.2.8.4](https://www.rfc-editor.org/rfc/rfc9810.html#section-5.2.8.4)). These preferences are suite policy, not an RFC prohibition on the statement.
- Reuse review: No dedicated local branch. Inspect `origin/AddInitialRFC9883` for CSR helpers/unit tests and `origin/AddRFC9883` for the Mock CA prototype. Both diverge substantially from `main`; port only relevant changes, not either branch wholesale.
  - [ ] Inventory the existing `p10cr` builders, validators and Mock CA enrollment path; map each applicable requirement and [erratum 8687](https://www.rfc-editor.org/errata/eid8687) to its owner.
  - [ ] Add/reuse the PKCS #10 statement builder and validator; round-trip DER, check the requested key and statement signer separately, and leave ordinary CSR signing unchanged. Put reusable PKCS #10 logic in its owning library rather than copying it into the Mock CA.
  - [ ] Wire the Mock CA path through `mock_ca/cert_req_handler.py`, gated on both `p10cr` and an explicit opt-in. Verify CMP message protection separately from the CSR signature, validate the signer certificate's path and enforce subject/SAN binding and certificate policy before issuing a key-establishment certificate.
  - [ ] Add an opt-in Robot suite (proposed `tests/rfc9883_p10cr.robot`) for valid enrollment, embedded versus same-issuer lookup of the signer certificate, and rejection when validation or policy fails. Confirm ordinary `p10cr` enrollment is unchanged.
  - [ ] Add a separate RFC 9883 `p10cr` subsection to `SERVER_TEST_COVERAGE.md`, outside the RFC 9483 conformance matrix. List exact tests and gaps, label coverage as opt-in interoperability only, and document the preferred mechanisms and the exclusion of CRMF.
- Check: DER and Mock CA integration tests pass; targeted Robot tests run against the enabled Mock CA and validate the issued key and key usage. Check that disabling the option or using a CRMF request does not select RFC 9883 handling, and that ordinary `p10cr` and existing CMP proof-of-possession flows are unchanged.

#### CMP-151: Add an agent skill for planning CMP features and mapping coverage

- Existing skills cover Robot authoring and ASN.1 testing, but none turns an RFC or draft into reviewable slices across protocol helpers, server/client tests, Mock CA, generators and documentation.
- The draft `.agents/skills/plan-cmp-feature/SKILL.md` is in a separate checkout of `llm-friendly` at `6d372025`, with coverage-placement rules and an RFC 9883 worked example. Review it there before committing. Keep behavioral suites, algorithm coverage and extension-specific coverage distinct; do not count proposals or Mock CA-only checks as external server coverage.
- Check: Start from the pinned branch and verify the skill's checklist yields a suite/config/coverage plan, named acceptance checks and explicit gaps, without running project code or editing the feature itself.

#### CMP-152: Add CMP profile support, including an Algorithm Profile

- Distinguish a suite/deployment CMP profile, a wire `id-it-certProfile` selecting a certificate profile, and algorithm-use policy. On `003237d7`, the Mock CA knows `base`, the header validators exist, and `resources/data_objects.py` has `AlgorithmProfile`/`LwCMPAlgProfile` classes; do not equate those with integrated behavior. Coordinate with CMP-035 before retaining or replacing the unused classes.
- Branch and PR: Implement CMP-152 in a new branch from current `upstream/main` (proposed `feat/cmp-profile-yaml`) and open a dedicated PR that references this entry and the [test task](TODO_TESTS.md#cmp-152-yaml-configuration-for-cmp-and-algorithm-profiles). Keep sector profiles (CMP-157), broad algorithm coverage (CMP-153), and unrelated environment configuration changes out of this PR.
- Reuse review (2026-11-30): `origin/UpdateMinimal2` (`b38a2778`) adds `resources/profile_config.py` (`d7d65b0a`), CLI and Robot selection (`ce1b8a39`, `9dbe6514`), and configurable nonce/transaction ID generation and validation (`7ebf2786`, `f009ecb6`). The fork branch `origin/claude/refactor-checkutils-rf-mkfey` (`4cb4f175`) inherits that work; it is not a second implementation. Review and port the relevant validation and call sites first; replace the prototype's hard-coded preset values with YAML rather than porting them as a second source of defaults.
- Configuration approach: Use the native Robot Framework variable-file import, `Variables    YamlVariables.yaml` under `*** Settings ***`, as shown in the [official Variables documentation](https://docs.robotframework.org/docs/variables#variable-files). The [User Guide](https://robotframework.org/robotframework/latest/RobotFrameworkUserGuide.html#variable-file-as-yaml) specifies a top-level mapping whose keys become Robot variable names and requires PyYAML.
- Implementation references: Read the upstream [Variables.rst](https://github.com/robotframework/robotframework/blob/master/doc/userguide/src/CreatingTestData/Variables.rst) for variable scope and precedence, and [ResourceAndVariableFiles.rst](https://github.com/robotframework/robotframework/blob/master/doc/userguide/src/CreatingTestData/ResourceAndVariableFiles.rst) for the YAML variable-file syntax and import rules. Check both against the Robot Framework version pinned in `pyproject.toml` before coding; the source links track `master`.
  - [ ] Add the proposed `config/YamlVariables.yaml` as the checked-in default for CMP and algorithm profile values, preserving existing behavior when no file is selected. Define a complete file of the same schema for explicit Lightweight CMP selection and declare PyYAML as a runtime dependency in `pyproject.toml`. Keep endpoints and credentials in the existing environment configuration.
  - [ ] In `resources/keywords.resource`, default `${CMP_PROFILE_FILE}` to `${CURDIR}/../config/YamlVariables.yaml` and import it with `Variables    ${CMP_PROFILE_FILE}`. Accept `--variable CMP_PROFILE_FILE:/path/to/profile.yaml` for an explicit Robot selection and pass the resolved path to Python. Remove duplicate definitions for migrated keys and account for [Robot variable precedence](https://robotframework.org/robotframework/latest/RobotFrameworkUserGuide.html#variable-priorities) so a Robot-only override cannot silently give Python a different policy.
  - [ ] Have the Python profile loader (proposed `resources/profile_config.py`) read the selected file via PyYAML's safe loader, validate it, and initialize the CMP and algorithm profile settings. With no explicit path, Python must load the shipped `config/YamlVariables.yaml` without Robot or a particular working directory. A missing or invalid explicitly selected file must fail clearly rather than silently switching profiles.
  - [ ] Wire certificate profile selection and tests from CMP-072 into that model. Contrast [RFC 9810 §5.1.1.4](https://www.rfc-editor.org/rfc/rfc9810.html#section-5.1.1.4) per-message cardinality with [RFC 9483 §3.1](https://www.rfc-editor.org/rfc/rfc9483.html#section-3.1)'s one-name lightweight form. Keep `confirmWaitTime` separate in CMP-072.
  - [] Refactor `AlgorithmProfile` and its subclasses in `resources/data_objects.py`: identify callers and policy sources before deciding what to retain or replace. Map mandatory/recommended/optional algorithms by role and operation from [RFC 9481 §7](https://www.rfc-editor.org/rfc/rfc9481.html#section-7) and the selected CMP profile. Enforce policy at the relevant operation boundaries without conflating profile support, backend availability, or wire `id-it-certProfile` selection.
  - [ ] Add unit and Robot coverage for profile selection, default behavior, one allowed algorithm and one disallowed by the selected profile. Map profile behavior in `SERVER_TEST_COVERAGE.md` and algorithm rows in `ALGORITHM_TEST_COVERAGE.md` (CMP-153).
- Check: Run `make unittest`, a Robot dry run, and targeted Robot tests against the Mock CA for both profiles. Verify Python-only startup uses the default even from another working directory, Robot and Python agree on profile values for the default and an explicit alternate, and missing or malformed overrides fail with clear diagnostics. Confirm the same request has different expected outcomes only where the configured profiles differ.

#### CMP-153: Update algorithm test cases and complete algorithm coverage

- Start with [ALGORITHM_TEST_COVERAGE.md](ALGORITHM_TEST_COVERAGE.md). `origin/AddAlgoCoverage` is old and changes only `MISSING_SUPPORT_TEMPLATE.md` relative to its merge base. Use it as an input, not proof of coverage.
  - [ ] Inventory source suites and generators by algorithm, parameter set, operation (request signing, CMP protection, KEM/Key Agreement, confirmation, or key generation) and DUT role. Reconcile the target matrix with CMP-152 and upcoming keyutils-owned algorithms (CMP-154).
  - [] Move algorithm cases into dedicated new Robot suite files. Organize signing-key cases by operation: enrollment (request signature or proof of possession) separately from CMP message protection, and apart from MAC and KEM cases. Reuse existing templates where suitable, keep generator outputs and test selection aligned, and verify case/tag parity before adding the new coverage in CMP-159.
  - [ ] Review the existing generators in `scripts/` before adding or replacing one; use the signing-key reuse notes and generator caveats in CMP-159. Update the owning generators and regenerate only the affected Robot rows, including HSS after CMP-146. Keep targeted positive/negative cases and record backend prerequisites or expected skips.
  - [ ] Populate `ALGORITHM_TEST_COVERAGE.md` with exact Robot case names/tags, standard and revision, operation, backend and status. Distinguish defined, exercised, skipped, unsupported and planned; link rather than duplicate protocol coverage.
- Check: Regenerated rows are repeatable, cited suites and case filters resolve, and targeted Mock CA runs report per-configuration outcomes. Use package-level tests separately for primitives.

#### CMP-154: Integrate the keyutils-py dependency for future key algorithms

- Scope: Adopt [keyutils-py](https://github.com/Guiliano99/keyutils-py) as the owner of new reusable key algorithms, types, generation/loading/serialization, algorithm identifiers and cryptographic operations. Examples: LMS/HSS (stateful signatures), FrodoKEM (a KEM), and future specified hybrid/composite algorithms, including composite FrodoKEM variants. CMP keeps protocol policy, message construction and validation, Mock CA integration, fixtures and Robot coverage. Keep the broader package split and packaging decisions in CMP-115/DEC-03.
- Evidence: `upstream/main` at `003237d7` has no `keyutils-py` dependency in `pyproject.toml`. Assess the narrow migration and integration report from `MigrateGenerateKey`/`keyutils-generate-key-only`, and the pinned dependency and class migration in `remove-host-frodokem`; compare against current `main` before reusing any slice.
  - [ ] Agree the supported package API, OQS and no-OQS behavior, and upstream CI access. Select a reviewed release or immutable commit; pin it reproducibly in `pyproject.toml` and the dependency workflow. Document upgrades and rollback; avoid floating branch pins.
  - [ ] Port a narrow `resources/keyutils.py` integration slice first. Preserve Robot's `Generate Key` contract and verify existing names, deterministic inputs where supported, class identity and key serialization; replace duplicate key implementations only after parity is shown.
  - [ ] Add future algorithm implementations and primitive/vector tests to keyutils-py first. Consume the approved package pin in CMP, then add protocol-level tests and algorithm coverage rows (CMP-153). Confirm stateful signing keys are not reset or reused during fixtures/runs.
  - [ ] Verify a clean install and baseline-diff unit runs for supported backends, then exercise targeted Mock CA and PQ/Hybrid suites. Record expected skips by backend instead of hiding unsupported algorithms behind silent fallbacks.
- Check: No new baseline failures; CMP uses the pinned package for delegated algorithms, and documented supported and unsupported backend cases are reproducible.

#### CMP-155: Restore and update `REFERENCES.md` with relevant RFCs

- Scope: Restore `REFERENCES.md`, removed by `86671e19`, as a short guide to the specifications used by the CMP test suite. Include RFC 4211 (Certificate Request Message Format, CRMF), RFC 9045 (updates the CRMF password-based MAC requirements), and RFC 4212 (Informational background on alternative certificate formats, not a CMP conformance requirement).
- Inventory other relevant RFCs used by the implementation and tests. Start with RFC 9481 (CMP algorithms), RFC 9811 (CMP over HTTP), RFC 2986 (PKCS#10), and RFC 5652 (Cryptographic Message Syntax). Give each reference an authoritative link and a short note explaining where it applies. Keep replacement of stale draft citations in code and tests under CMP-067.
- Check: Links resolve, document statuses and update relationships match the RFC Editor, and the guide distinguishes governing specifications from optional background.

#### CMP-156: Remove experimental Chameleon certificate support

- Evidence: The Datatracker lists [draft-bonnell-lamps-chameleon-certs-07](https://datatracker.ietf.org/doc/draft-bonnell-lamps-chameleon-certs/07/) as expired. The [IETF 124 LAMPS minutes](https://datatracker.ietf.org/doc/minutes-124-lamps/) record that the working group would not continue with Chameleon, favoring Certificate Discovery.
- Scope: Remove Chameleon-specific code from `pq_logic/` and the `/chameleon` route and handlers from `mock_ca/`. Remove `CHAMELEON_SUFFIX` from `config/`, the dedicated Robot suite and migration cases, Chameleon-only unit tests and fixtures, and stale documentation. Preserve shared hybrid helpers, other certificate modes, and Certificate Discovery (CMP-117).
- Check: No live imports, route registrations, or Robot/config references to the removed support remain. Run the unit tests, a Robot dry run, and targeted Mock CA tests for the remaining hybrid modes.

#### CMP-157: Add opt-in 3GPP and ERTMS/ETCS CMP profiles

- Scope: Reuse CMP-152's profile selection and policy machinery. Add separate profiles for 3GPP network equipment and for the European Rail Traffic Management System / European Train Control System (ERTMS/ETCS). Keep the default CMP and Lightweight CMP behavior unchanged. These are deployment profiles, not wire `id-it-certProfile` values.
- Standards: For 3GPP, start with [3GPP TS 33.310 (ETSI TS 133 310), v18.8.0, §§9.5–9.6](https://www.etsi.org/deliver/etsi_ts/133300_133399/133310/18.08.00_60/ts_133310v180800p.pdf). For rail, [RFC 9483 §1.6](https://www.rfc-editor.org/rfc/rfc9483.html#section-1.6) identifies UNISIG SUBSET-137, *On-line Key Management FFFIS*. For the ERA-published v4.0.0 baseline, review [SUBSET-137](https://www.era.europa.eu/system/files/2023-09/index083_-_SUBSET-137_v400.pdf) together with [SUBSET-146, *ERTMS End-to-End Security*, §5.5.3](https://www.era.europa.eu/system/files/2023-09/index010d_-_SUBSET-146_v400.pdf) for the certificate delivery rules. Pin the target editions and roles before implementing; do not assume Lightweight CMP and either sector profile have identical requirements.
- Branch check (2026-11-30): The fork prototype in CMP-152 contains a partial `gppcmp` preset, not a complete TS 33.310 implementation. No rail preset or branch implementing both profiles was found in the checked fork/upstream heads or available local refs. The host `IdeaProjects` and `Projects` directories were not mounted, so separate host-only clones could not be checked.
- Check: Map applicable clauses to enrollment, key update/renewal, confirmation, protection and transport cases. Add unit and targeted Robot/Mock CA checks for each selected profile and its expected differences from Lightweight CMP; record exact tests, edition and gaps in `SERVER_TEST_COVERAGE.md`.

#### CMP-159: Add reusable verbose signing-key enrollment and protection tests

- Scope: Add data-driven signing-key cases on top of the suite split in CMP-153. Start by reviewing the existing templates in `tests/trad_alg_pki_prot_tests.robot`, `tests_pq_and_hybrid/pq_sig_alg.robot`, and `tests_pq_and_hybrid/pq_sig_pkiprotection.robot`; fill gaps rather than duplicating cases.
  - [] Read the generator and helper inventory below before writing new scripts or keywords. Map existing generated rows to their Robot keyword, actual request body and expected result; reuse the applicable rows and add only missing cases.
  - [] Decide between a Robot `Test Template` and reusable verbose keywords. Decide whether generic X.509/PKCS#10 encoding and signature cases belong in `x509-verbose`; keep CMP-specific enrollment, message protection, and response assertions in the CMP suite.
  - [] Cover valid issuing with a signing key for applicable CRMF `CertTemplate` and PKCS#10 CSR enrollment paths. Verify that the issued certificate contains the requested public key and the expected key usage; check confirmation where required by the selected profile.
  - [] Test invalid or disallowed algorithm parameters independently in the certificate template or CSR (including the requested public-key algorithm and the CSR signature algorithm where applicable) and in the CMP message's `protectionAlg`.
  - [] Test an invalid CMP protection signature separately from an invalid CSR signature or CRMF signing-key proof of possession. A `CertTemplate` has no independent signature; test the proof of possession over the applicable CRMF signed structure.
- Generator reuse inventory (source read at `10d4739a`; generators and suites not run):
  - `scripts/generate_pq_stfl_test_cases.py:276,342` is the closest model: it emits separate XMSS/XMSSMT rows for enrollment (valid request, bad proof of possession, invalid public-key parameters) and protection (valid protection, invalid signature, invalid protection parameters). Follow the matching keywords in `tests_pq_and_hybrid/pq_stateful_sig_alg.robot:3027,3206`. The writer at line 583 emits a Robot test-case section, not a full suite. HSS generation is not called by the default entry point; see CMP-146.
  - `scripts/generate_alg_test_cases.py:20,78` supplies positive and negative enrollment rows and algorithm lists for post-quantum and composite signatures. `scripts/generate_pki_prot_tests.py:172,217` supplies traditional and post-quantum message protection rows. Reuse those inputs and the Robot formatting helpers in `scripts/verbose_test_dataclasses.py:72,147` rather than creating another renderer.
  - `scripts/generate_cert_request_verbose_tests.py:46,274` emits bad-proof-of-possession and other CRMF/CSR request cases. `resources/certbuildutils.py:119` already accepts an explicit CSR signature algorithm identifier (`sig_alg_id`) separately from the invalid-signature flag (`bad_pop`); reuse that seam for independent parameter cases. The untracked `scripts/generate_ca_issuing_verbose_tests.py` only prints candidate names and is not an executable Robot case generator.
- Before regenerating: the stateful generator emits `p10cr`-labelled protection cases, but the receiving keyword builds an `ir` regardless of that label (`tests_pq_and_hybrid/pq_stateful_sig_alg.robot:3235-3241`). The PQ protection writer uses the traditional five-column formatter for its last row instead of the PQ three-column formatter (`scripts/generate_pki_prot_tests.py:301-324`). Verify the actual body type and template argument shape before counting either as coverage. Do not import `scripts/generate_alg_test_cases.py` as a shared helper until its import-time writes are fixed (CMP-107).
- Check: Test one failure at a time against a valid control; verify that the applicable profile's response and issuance outcome match the reason under test. Check generated rows against the Robot template and actual message type, then record exact cases and ownership in `ALGORITHM_TEST_COVERAGE.md` and link CMP-specific coverage from `SERVER_TEST_COVERAGE.md`.

## Closed: rejected, done or out of scope

Nobody needs to look at these again.

| Item | Result |
|---|---|
| step3: "`Default Build Inner IR Message` in `verbose_gen_msg_checks.robot` has no caller" | Rejected for upstream/main: three callers at lines 2670, 2695 and 2729. The undefined variable in its MAC branch is CMP-064. |
| step3 review: "changelog line about accepting `ccr` is backwards" | Refuted there already. |
| Semgrep findings about logged shared secrets | Rejected by user rule: these values must be logged for debugging. |
| SETUP.md and AGENTS.md on llm-friendly: `.venv` mismatch, references to REFERENCES.md, `client_tests/robot.toml`, `pathfix.py` | Handled on that branch (38611e06; the texts say "where present" and "not on this branch yet"). |
| hermes: pyasn1 skill recommends `is None` for optional fields | Fixed on llm-friendly (f3c32bc1). |
| llm-friendly: `.agents/**` without SPDX headers | Fixed on the branch (4fb69cdb, pushed). |
| hermes: CONTEXT.md missing | An untracked copy exists in a working tree; nothing on upstream/main refers to it. |
| TODO_TESTS: transactionID and senderNonce missing, too short, too long; messageTime absent, past, future; recipNonce present; sender, senderKID and protection errors per body type | Tests exist in `tests/verbose_gen_msg_checks.robot`. |
| TODO_TESTS: MAC or signature algorithm outside MSG_MAC_ALG and MSG_SIG_ALG | Tests exist: `tests/lwcmp.robot:267` and `:1250`. |
| TODO_TESTS: protection of error messages | Tests exist: `tests/lwcmp.robot:1371` and `:1385`. |
| TODO_TESTS: enrolment matrix with and without implicitConfirm | Tests exist in `tests/verbose_cert_request_tests.robot`. |
| TODO_TESTS: acting on behalf of other entities (RFC 9483 Section 5.3.1, 5.3.2) | Tests exist: `tests/lwcmp.robot:836`, `tests/revocation_tests.robot:356`, `:531`. |
| TODO_TESTS: CoAP, piggybacking, offline transfer | Out of scope: the suite has only an HTTP transport and these are optional. |
| TODO_TESTS: "audit" boxes for RFC 9483 Sections 1, 2, 7 to 10 | No testable requirement of a single message there. |
| TODO_TESTS: RFC 5280 section numbers (4.1 BasicConstraints, 4.4.3 key identifiers, 4.2.1.11 name constraints) | Wrong numbers. BasicConstraints is 4.2.1.9, the key identifiers are 4.2.1.1 and 4.2.1.2. Do not copy them. |
| TODO_TESTS: unique and unpredictable serial numbers, name constraints, path validation | CA infrastructure, not CMP; no entry. |
| Undefined variable in the MAC-protected `cr` test | Merged: #108. |
| OID and section in two `genp` error texts | Merged: #103 (`eab9af01`). |
| Words in the statusString of an accepted `rp` | Merged: #91. |
| certReqId -1 in `certConf` for `p10cr` (erratum 8806) | Merged: #62. |
| PasswordRecipientInfo version 3 (erratum 7833) | Merged: #41. Correction: erratum 7833 concerns EnvelopedData.version, not the PWRI version; see CMP-134. |
| pvno of batch responses | Merged: #78. |
| Expired Mock CA certificates | Merged: #64, #67. The next expiry is CMP-022. |
| Composite KEM version, FrodoKEM composites, Composite-DHKEM | Merged: #70, #69, #54. |
| Key strength check (#56), hashAlg position (#71) | Pull requests closed without merge; the branches remain (DEC-15). |
| KGA parameter signalling for stateful keys (proposal file in the cert-discovery worktree) | A protocol proposal, not a defect of the suite. The file was removed from the repository later. The worktree branch has no commits ahead of `upstream/main`. |
| Wire effect of wrong failInfo bit numbers | None: the response is built from the name (step4 map). The declarations are CMP-029. |
| FrodoKEM-640 removal, bitstring 5 port, duplicate key classes | Part of the keyutils migration branches (CMP-115), not single issues. |
| pyasn1 quadratic costs | Measured for another project; no slow path of this suite was shown. |
