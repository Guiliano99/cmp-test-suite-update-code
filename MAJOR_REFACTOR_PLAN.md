<!--
SPDX-FileCopyrightText: Copyright 2026 Siemens AG

SPDX-License-Identifier: Apache-2.0
-->

# Master plan: the PKIX packages, their layout, and what moves out of cmp-test-suite

This is the master plan. It gives the big picture and the decisions; section 6 breaks it down into one
sub-plan per repository, each with tasks and subtasks.

## Context

You asked which code of cmp-test-suite is basic PKIX code (certificate and CSR building, names, extensions,
CRL, CMS, CRMF, hybrid certificates, prepare functions) and should live in shared packages. You then asked for
a layout you can read first, package by package, with every public function and where it lives, and you gave
the idea behind it: **a new algorithm changes only a cryptoutils package, a new key type changes only keyutils,
and a suite defines a Profile when it needs one.**

This plan is that layout. It was built from the code, not from memory:

- three inventories of the CMP suite (every function classified with its callers),
- six maps (keyutils API, CMP keyless crypto, pkixutils, x509-fuzzing, CA code, who imports what),
- three independent layout designs, judged by three reviewers who checked the claims in the code.

Nothing has been changed in any repository.

**The numbers.** About 230 CMP functions are generic PKIX and not yet in a shared package. About 90 are already
covered by pkixutils. About 360 are CMP-only and stay. Nobody owns CRL building, CRMF, the CMS recipients, the
hybrid certificate structures or the stateful CA today, outside the CMP suite.

## 1. The layout

An arrow means "imports". Nothing imports upward.

```
   the six suites: CMP, CMC, EST, CMS, OCSP, ACME   (each its own repo)
        |            |            |                      |
        v            v            |                      v
   x509verbose     pkixca         |            pkix_devtools.oracles
        |            |            |            (OpenSSL, pkilint)
        +-----+------+------------+
              v
          pkixutils          PKIX structures (ASN.1); imports only cryptoutils_py
              |
              v
     cryptoutils_py.keyops   key wrappers: sign, verify, load a key, SPKI
              |
              v
         keyutils_py         keys
              |
              v
        cryptoutils_py       algorithms without keys, and the Profile
              |
              v
   pyasn1, pyasn1-alt-modules, cryptography, pycryptodome
```

| Package (import name) | Where it lives | What it owns | It changes when |
|---|---|---|---|
| `cryptoutils_py` (new) | keyutils-py repo, inside the keyutils-py distribution | Hash, MAC, KDF, key wrap, content encryption; the PKIX MACs (PasswordBasedMac, PBMAC1, DHBasedMac, KEM-based MAC); their OIDs and AlgorithmIdentifier builders; the **Algorithm Profile**; and, in the submodule `keyops`, the thin key wrappers that pkixutils and pkixca call | a keyless algorithm or OID is added; a shared Profile is added; a wrapper is added |
| `keyutils_py` | same repo, same distribution | Keys: generate, load, save, SPKI; signature AlgorithmIdentifiers; sign and verify; KEM, ECDH, key transport; the key side of the CMS recipients; key and signature mutators | a key type, a key or signature OID, or key logic changes |
| `pkixutils` | pkixutils-py | PKIX structures: X.509, CSR, CRL, OCSP, CMS, CRMF (later CMC) | a structure, extension or field is added or corrected |
| `pkixca` | pkixca-py | The protocol-independent test CA: policy, issuing, the revocation database, the key-update database, one table from refusal to protocol error | a CA rule or CA state changes |
| `x509verbose` | x509verbose-testing (today x509-fuzzing) | Negative values as reusable scenarios (sizes, string types, bit patterns, undecodable data) | a negative value or scenario is added |
| `pkix_devtools` | keyutils-py repo, distribution pkix-devtools | Tooling and CI workflows; new: the OpenSSL oracles and the pkilint checks | tooling or an oracle changes |
| each suite | its own repo | Protocol messages, transport, the mock front end, Robot tests | protocol tests change |

No new repository, no new distribution, no new pin and no new deploy key are needed.

**pkixutils, pkixca and x509verbose import only `cryptoutils_py`** for everything cryptographic. They never
import `keyutils_py`; a suite does so only for what has no wrapper (key classes, the mutators for negative
tests).

## 2. Which package changes when

| Change | Files touched | Pins that move |
|---|---|---|
| A new KDF, MAC, hash or content cipher with new OIDs | `cryptoutils_py` only: one row, plus primitive / mechanism / builder for a new family, plus tests | the keyutils-py commit in consumers that want it |
| A new key type (for example a post-quantum signature) | `keyutils_py` only, plus one key-usage row in `pkixutils.x509` | keyutils, then pkixutils, pkixca, suites |
| A new Profile for one suite | one file in the suite, about five lines | none |
| A new shared Profile (for example LwCMP+PQC) | `cryptoutils_py/profile.py` and its test | the keyutils-py commit |
| A new or corrected structure | one pkixutils module and its test | pkixutils |
| A CA rule or a new refusal code | pkixca (one row in the failure table) | pkixca |
| New negative values | x509verbose | x509verbose |

**Where the rule has limits** (stated so nobody is surprised later):

1. The split is by package, file and reviewer, not by release. `cryptoutils_py` and `keyutils_py` ship in one
   distribution with one git commit, so a new KDF still moves the keyutils-py pin. They become two
   distributions on the day of the first PyPI release.
2. "A new KDF touches only cryptoutils_py" becomes fully true only after the key classes call the shared
   primitives. Today some call the `cryptography` library directly (listed in section 4.1).
3. Signature algorithms are bound to key types (for ML-DSA the key OID is the signature OID), so a new
   signature OID is a keyutils change.
4. A new key-agreement OID touches a row in `cryptoutils_py` and the recipient code in `keyutils_py`.

## 3. Decisions

All are mine to make after your "use your own metric"; each can be vetoed at approval. The metric was:
one owner per duty, one reason to change per package, no import cycle, least coordination cost (repos, pins,
deploy keys), small reviewable pull requests.

**D1. `cryptoutils_py` is a second import package inside the keyutils-py distribution.**
- Why this form: `keyutils_py/__init__.py` imports all key code, so a subpackage `keyutils_py.algorithms` could
  never be imported without the keys. A sibling package can; a test checks that `import cryptoutils_py` leaves
  `keyutils_py` out of `sys.modules`. Packaging it is two strings in `pyproject.toml`.
- Why not a separate distribution or repo: pins are git commits, so both would move with one commit anyway. A
  second distribution adds a requirement name no index serves; the one pip consumer (remote-attest-e2e) would
  break, and about nine consumers would need a source line.
- The name `cryptoutils_py` does not collide with the CMP module `resources/cryptoutils.py`; a top-level
  `cryptoutils` would (`PYTHONPATH=./resources`, and Robot loads that file by path).
- Four small cuts make the direction hold (exact lines in section 4.1): one constant, the split of
  `get_hash_from_oid`, the split of `list_algorithms`, and the key-transport and key-agreement rows.
- `keyutils_py` keeps re-exporting every moved name, so no consumer import changes.
- The key wrappers live in the submodule `cryptoutils_py.keyops` (your point of 2026-11-30). Keys need hashes
  and KDFs, so the keyless modules sit below `keyutils_py`; the wrappers call `keyutils_py`, so they sit above
  it. Both fit in one package because `cryptoutils_py/__init__` never imports `keyops`: `import
  cryptoutils_py` still loads no key code, and there is no import cycle. Two rules are enforced by the
  boundary check and a test: only `keyops` may import `keyutils_py`, and `keyutils_py` may import only the
  keyless modules.
- The cost, stated plainly: two packages of one distribution depend on each other in both directions, held
  apart by those two rules. The gain: one crypto API for every consumer, and `keyutils_py` can be reorganised
  without touching pkixutils.
- This revises two earlier decisions: "no package named cryptoutils" (2026-11-17) and "the PKIX MAC
  constructions live in the pkixutils.crypto facade" (2026-11-21/22). Reason: with them in the facade, a new
  MAC or cipher needs changes in two repos, which is what you want to avoid.

**D2. One owner for each operation that mixes keys and algorithms.**
- Signature AlgorithmIdentifiers, sign, verify, KEM, ECDH, RSA key transport: `keyutils_py`.
- KARI and KEMRI key derivation: new module `keyutils_py.recipients` (they need key classes; the code exists on
  the local branch algorithm-provider).
- PWRI key derivation and wrap, PasswordBasedMac, PBMAC1, DHBasedMac, KEM-based MAC: `cryptoutils_py` (they
  take the secret as bytes).
- The RecipientInfo ASN.1 itself: `pkixutils.cms_enveloped`.
- `pkixutils.crypto` moves out of pkixutils. Its keyless constructions go to `cryptoutils_py.pkix_macs`, its
  keyed logic (the SPKI check, refusing a bad RSA key, logging the shared secret) to `cryptoutils_py.keyops`,
  with the function names kept. `pkixutils.crypto` stays for one release as a module of re-exports, because
  pkixca and the EST suite import it, and is then deleted. This revises the decision of 2026-11-21 that the
  facade is part of pkixutils; the facade itself is kept, one level down.

**D3. The Algorithm Profile lives in `cryptoutils_py.profile`.**
- A `Profile` holds, per kind (hash, sig, mac, kdf, wrap, content, key_transport, key_agreement, kem,
  public_key), a set of allowed OIDs, or `None` for "not restricted".
- `allows(kind, alg)`, `check(kind, alg)` (raises `ProfileViolation` naming the profile, the kind, the OID and
  the RFC section), `check_alg_id` (also checks nested identifiers, such as the PRF inside PBMAC1),
  `replace(...)`, `outside(kind, universe)`.
- Predefined: `ALL`, `LWCMP` (RFC 9481, taken from the allow-lists the CMP suite has today), `LWCMP_PQC`
  (only pure ML-DSA and ML-KEM as asymmetric algorithms, the symmetric sets of LwCMP, plus the KEM-based MAC).
- A custom profile is a few lines in the suite: `MY = LWCMP.replace(name="my", sig={...})`.
- Receivers enforce it: suite checks on received messages, and `pkixca.Policy(profile=...)`. Builders never
  enforce a profile, so a negative test simply picks an algorithm from `profile.outside(kind, ...)`.
- Key sizes and curves are not in the Profile; they stay in the CA's `Policy`, which already has them.
- The CMP suite's own profile class (`data_objects.py`) is unused and has defects; it is not ported.

**D4. pkixutils keeps strict layers, and large modules become packages.**
- Layers: 0 `exceptions`, `asn1` (and `crypto` as re-exports for one release) · 1 `x509` · 2 `csr`, `ocsp`, `cms`, `crl` ·
  3 `crmf`, `cms_enveloped` · 4 `crmf_enveloped` · 5 `cmc`. The dependency check confirmed that no
  ported function needs a module of its own or a higher layer once the corrections of section 4 are made.
- CRMF is split in two so that `prepare_cert_template` (the most-used function that moves: 49 Python and 36
  Robot uses) does not wait for EnvelopedData. Everything in CRMF that needs encryption is `crmf_enveloped`.
- Size rule: a file stays under 600 lines. A public module over 800 lines becomes a package of private files
  whose `__init__` re-exports the same names, so `from pkixutils import x509` keeps working. `x509.py` (1,531
  lines) and `csr.py` (1,219 lines) are split this way.
- No certificate path validation is written in Python. pkixutils orders chains and checks one issuer link;
  OpenSSL is the oracle for the rest.
- Code with one consumer is not ported (your decision of 2026-11-30, following the rule that a shared home
  needs a second consumer): the hybrid certificate code (Catalyst, RFC 9763 related certificates, certificate
  discovery) and the dotted-path readers written for Robot Framework stay in the CMP suite until a second
  suite needs them. Sun-hybrid and Chameleon are gone for good (section 4.4).

**D5. pkixca becomes the CA you described, and keeps what the EST suite uses.**
- Kept: `validate_csr`, `issue_certificate`, `Refusal(code, section, message)`; `issue()` keeps raising,
  because the EST mock server catches `Refusal`.
- New input: `validate_cert_template(template, policy)` for a CRMF CertTemplate. The front end verifies proof
  of possession with `pkixutils.crmf`.
- New result: `process(request)` returns `Result(status, certificate, refusal, modifications)` with status
  `OK`, `MODIFIED` or `ERROR`. `MODIFIED` lists what the CA changed (dropped extension, criticality, clipped
  validity); today such changes are silent.
- New state: `CertificateStore` (in memory), ported from the protocol-neutral classes of the CMP mock CA with
  their names kept: `RevokedEntryList` is the revocation database, `UpdateCertDB` the key-update database,
  `CertificateDB` the issued certificates. Methods: `revoke`, `revive`, `update`, `state`, `crl`,
  `ocsp_response`.
- One table `FAILURES` maps each refusal code to the CMP failinfo, the CMC failinfo, the EST HTTP status and
  the ACME error type, so `refusal.failinfo` gives the CMP value. A test demands a row for every code and an
  RFC section for every cell. A suite may override a row.
- **Issuing Profile** (your requirement of 2026-11-30): what the CA issues is described by frozen dataclasses,
  `IssuingProfile`, one per kind of certificate (allowed key types and sizes, validity, the extensions it sets,
  copies or refuses, key usage, CA flag, and the Algorithm Profile). A CA holds several by name; a front end
  passes the name (in CMP the `certProfile` of a request). Today's `Policy` becomes the first `IssuingProfile`
  and stays as an alias, because the EST mock server uses it.
- Issuing Profiles and the CA setup are loaded from a YAML file (one new dependency: PyYAML). The package gets
  a command line (your decisions of 2026-11-30):
  - `pkixca check-config config.yaml` checks the file: every Issuing Profile and the CA setup.
  - `pkixca check-request request --profile name` says whether the CA would issue, and why not, without issuing.
  - `pkixca init config.yaml` sets up a test PKI in a directory: root and issuing CA keys and certificates and
    an empty store.
  - `pkixca serve` starts a small HTTP responder for the CRL and the OCSP answers of the store, on the
    standard library's HTTP server. These two are the same for every protocol. The protocol servers (CMP,
    EST, ACME) stay in the suites.
- The store lives in memory and can be saved to and loaded from one file, so a started CA keeps its state
  across restarts. No database server.
- The CMP mock CA never answers "granted with modifications" although it changes requests. That open defect
  is corrected here: `process` reports `MODIFIED` with the list of changes, and the CMP front end turns it
  into grantedWithMods (upstream pull requests #110 and #111 already make the tests accept that status).
- Order inside pkixca: the store with revoke, CRL and OCSP comes first; then `Result` with `MODIFIED`, the
  Issuing Profiles with YAML and the command line; then the CertTemplate input.
- Written to ordinary good practice: typed and frozen dataclasses, no global state, small modules, each
  refusal with its RFC section, the same gates as pkixutils (`make verify`).
- Not ported: the Flask handlers, everything that takes a PKIMessage, key generation for the client (KGA),
  hybrid issuance, KEM and transaction state.

**D6. x509verbose-testing is a reusable package above pkixutils; pkixutils never imports it.**
- One owner for each kind of negative test (decided by me on your instruction that no logic may be written in
  two repositories): pkixutils owns the builders and the negative options that change the structure or the
  signature (`bad_sig`, `bad_pop`, `version`, an omitted field, a flipped key identifier). x509verbose owns
  every negative that changes the content, size or type of a value, and builds on the pkixutils builders
  instead of its own ASN.1 classes. So `bad_min_size`, `bad_max_size` and `invalid_type` leave pkixutils, and
  x509verbose drops its copies of the Name, Extension and CRL classes.
- A `Scenario` is one variant: `id`, `slot` (subject, extensions, validity, spki, crl), `value`, `decodes`,
  `expected` (accept or reject), `reason` (a pkixca code as a plain string), `rule` (the deciding RFC sentence).
- A suite plugs in one carrier function that puts the value into its request. Carriers for CSR, certificate
  and CRL are shipped; the CMP suite writes one for CertTemplate.
- It receives the value-fuzzing parts of the CMP suite and drops its own copies of ASN.1 classes, time
  encoders and helpers in favour of pkixutils.
- The table "which keyUsage bits may a key type have" exists twice today (pkixca and x509-fuzzing). It gets
  one owner: `pkixutils.x509`.

**D7. OpenSSL and pkilint wrappers go to `pkix_devtools`** (`oracles`, and `lint` behind an extra).
They take DER or PEM bytes, so the package needs no pyasn1. A suite's own keyword keeps its name and converts.
Reason: pkixutils and pkixca tests need them too, so the owner must sit below both.

**D8. Mutation helpers.** Key and signature mutators stay where they are in `keyutils_py` and are exported.
String and value mutation (`modify_random_str`) goes to `x509verbose`. pkixutils owns none.

**D9. Exceptions.** `cryptoutils_py` owns the keyless errors (`BadAlg`, `BadAlgParams`, `BadAsn1Data`,
`IntegrityError`, `ProfileViolation`). `KeyUtilsError` becomes an alias of its base class, so existing
`except KeyUtilsError` still works. pkixutils keeps its own tree; ported validators raise pkixutils errors
with the CMP class names (`BadPOP`, `BadCertTemplate`) but without failinfo. Only `Refusal` carries protocol
errors. The CMP failinfo exceptions stay in the CMP suite.

**D10. Robot Framework.** Shared packages never import `robot`. Every public module has `__all__` and typed
arguments, so Robot can load it as a library; a keyword is the function name. One keyword name must come from
one library only (Robot fails on equal names from two libraries), which a test checks. Aliases and argument
conversion live in one shim file per suite.

**D11 and D12.** Order of work and the pin chain: section 6.

**D13. Two points I settled myself; say so if you disagree.**
- A port keeps the name of the CMP function but may narrow its arguments: bytes instead of "0x…" strings, a
  salt instead of a PKIMessage, lists instead of directories, `ValueError` instead of a failinfo exception.
  The CMP suite then needs a thin wrapper per function; those wrappers are what the gate branch of P6 holds.
- pkixutils and pkixca are private and need deploy keys, so the upstream Siemens suite cannot depend on them.
  Publishing them (public repositories or PyPI) is a precondition of any upstream switch and is not part of
  this work. It is also the moment `cryptoutils_py` becomes its own distribution.

## 4. Function map

Every public function, per package and module. How to read it:

- **has** = the name exists today in a shared package (the branch is named where it is not on main);
- **from keyutils / from pkixutils** = existing code that changes its home;
- **from CMP** = ported from the CMP suite, with the CMP file and line (`bump-deps`);
- **new** = no source exists; it has to be written.

Refs: keyutils `main` 2353f45, **P** = `pkix-crypto-api` 8c0d188, **A** = `algorithm-provider` 3222b79 (local);
pkixutils **PX** = `csr-negative` c2f00b4; pkixca 27a6051; x509-fuzzing `main` 3e35a48 and **R** =
`rf-keywords-key-usage` 5e7e77a. Private helpers are not listed.

### 4.1 `cryptoutils_py` (new package; nothing exists yet)

| Module | Public names | Source |
|---|---|---|
| `exceptions` | `CryptoError`, `BadAlg`, `BadAlgParams`, `BadAsn1Data`, `IntegrityError` | from keyutils P `exceptions` (`KeyUtilsError` becomes an alias of `CryptoError`) |
| | `ProfileViolation` | new |
| `asn1utils` | `encode_to_der`, `try_decode_pyasn1`, `prepare_bit_string`, `get_asn1_bytes_value` | from keyutils `asn1utils` |
| | `decode_pem_string` | from keyutils `utils` |
| `hashes` | `compute_hash`, `sha_alg_name_to_oid`, `hash_name_to_instance`, `get_hash_from_oid` (plain hashes), `SHA2_OID_2_NAME`, `SHA2_NAME_2_OID`, `SHA_OID_2_NAME` | from keyutils P `oids` |
| | `FixedSHAKE128`, `FixedSHAKE256` | from keyutils `data_objects` |
| | `HASH_ALG_TO_STRENGTH` | from keyutils `security` |
| `primitives` | `hkdf`, `kdf2`, `kdf3`, `pbkdf2`, `hmac_digest`, `kmac`, `gmac`, `aes_kw_wrap`, `aes_kw_unwrap`, `aes_kwp_wrap`, `aes_kwp_unwrap`, `aes_cbc_encrypt`, `aes_cbc_decrypt`, `aes_cbc_encrypt_no_padding`, `aes_cbc_decrypt_no_padding`, `aes_gcm_encrypt`, `aes_gcm_decrypt` | from keyutils P `primitives` |
| `rows` | `AlgInfo`; the row types `KdfRow`, `MacRow`, `WrapRow`, `ContentRow`, `KariRow`, `KtRow`; the row tables and their OID indexes for KDF, MAC, key wrap, content encryption, key agreement and key transport | from keyutils P `_algs` |
| | the keyless OID tables: HMAC, KMAC, AES-GMAC, HKDF, AES-CBC, AES-GCM, key wrap, `KM_KW_ALG`, `SYMMETRIC_PROT_ALGO`, `id_alg_PWRI_KEK`, `id_KemBasedMac` | from keyutils P `oids` |
| | `list_algorithms(kind)` for kdf, mac, wrap, content, key_transport, key_agreement | from keyutils P and A `algorithms` |
| | `list_algorithms("hash")`; MAC rows for PasswordBasedMac, DHBasedMac, KEM-based MAC; a wrap row for PWRI-KEK | new |
| `alg_ids` | `make_alg_id`, `AlgKind` | from keyutils P `mechanisms` |
| | `prepare_alg_id`, `prepare_hash_alg_id`, `prepare_mgf1_alg_id`, `decode_alg_id_parameters`, `ALG_ID_PARAMETERS_OID_2_SPEC` | from keyutils P `keyutils`, `oids` |
| | `prepare_pwri_kek_alg_id`, `prepare_content_alg_id` | from pkixutils PX `crypto` |
| | `prepare_pbkdf2_alg_id`, `prepare_kdf_alg_id`, `prepare_wrap_alg_id`, `prepare_hmac_alg_id`, `prepare_kmac_alg_id`, `prepare_aes_gmac_prot_alg_id`, `prepare_pbmac1_parameters`, `prepare_password_based_mac_parameters`, `prepare_dh_based_mac_params`, `prepare_dh_based_mac_alg_id`, `prepare_kem_based_mac_alg_id` | from CMP `prepare_alg_ids.py` :131 to :555 |
| `mechanisms` | `kdf_derive`, `compute_mac`, `verify_mac`, `mac_key_length`, `wrap_cek`, `unwrap_cek`, `wrap_key_length`, `encrypt_content`, `decrypt_content`, `Encrypted`, the limits `MIN_PBMAC1_KEY_LENGTH`, `MAX_PBMAC1_KEY_LENGTH`, `MIN_KMAC_OUTPUT_BITS`, `MAX_PBKDF2_WORK`, `MAX_PBKDF2_ITERATIONS` | from keyutils P `mechanisms` |
| | `pwri_derive_kek` | from keyutils A `mechanisms` |
| `pkix_macs` | PasswordBasedMac, DHBasedMac and PWRI-KEK (reached through `compute_mac`, `verify_mac`, `wrap_cek`, `unwrap_cek`); `MIN_PBM_ITERATIONS`, `MAX_PBM_ITERATIONS` | from pkixutils PX `crypto` |
| | `compute_kem_based_mac_from_alg_id`, `prepare_kem_other_info` | from CMP `protectionutils.py` :2108, :2208 |
| `profile` | `Profile`, `ALL`, `LWCMP`, `LWCMP_PQC` | new |
| `primitives` (addition) | `random_bytes` | from pkixutils PX `crypto` |
| `keyops` (the only module that imports `keyutils_py`; not imported by the package itself) | `sign_with_alg_id`, `verify_signature_with_alg_id`, `check_signature_alg_id_matches_spki`, `prepare_sig_alg_id`, `get_sig_alg_info`, `compute_hash_from_alg_id`, `get_hash_from_oid` (knows the pre-hash signature OIDs), `is_hash_ml_dsa`, `cms_digest_algs`, `load_public_key`, `load_private_key`, `generate_key`, `public_key_to_spki`, `get_key_name`, `is_public_key_algorithm`, `derive_shared_secret` | from pkixutils PX `crypto` |
| | wrappers the ports need: `encrypt_data_with_public_key_alg_id`, `decrypt_data_with_public_key_alg_id` (KTRI); `kari_derive_kek`, `kemri_encaps_kek`, `kemri_decaps_kek`, `kem_alg_id` (KARI, KEMRI); `prepare_one_asymmetric_key` (for `cms`); a stateful-signature key check (for pkixca); `require_key(key_or_spki, profile)`; the key type aliases and key errors, re-exported for annotations | new, each a thin call of `keyutils_py` |

Notes on the ports:
- The CMP builders accept "0x…" strings and names; the ports take bytes and OIDs, and a suite's keyword converts.
- Options that write random bytes into parameters (`fill_rand_params`, `add_params_rand_val`) are not ported;
  that is value fuzzing and belongs to x509verbose.
- The KEM-based MAC uses the `rfc9810` classes instead of a local class.
- `compute_and_prepare_mac` and `get_cmp_protection_salt` stay in the CMP suite as thin wrappers.

**What `LWCMP` contains** (taken from the allow-lists in the CMP suite's `oidutils.py`; RFC 9481):

| Kind | Content | CMP source |
|---|---|---|
| sig | 15 OIDs: Ed25519, Ed448, RSA with SHA-224 to SHA-512, RSASSA-PSS (also SHAKE), ECDSA with SHA-224 to SHA-512 and SHAKE | `MSG_SIG_ALG` :232 |
| mac | PasswordBasedMac, PBMAC1 | `LWCMP_MAC_OID_2_NAME` :247 |
| kdf | PBKDF2 | `KM_KD_ALG` :450 |
| wrap | AES-128/192/256 key wrap | `KM_KW_ALG` :451 |
| content | AES-128/192/256-CBC | `PROT_SYM_ALG` :274 |
| key_transport | rsaEncryption, RSAES-OAEP | `KM_KT_ALG` :273 |
| key_agreement | 15 OIDs: ESDH, ECDH (standard and cofactor) with SHA-224 to SHA-512, X25519, X448, ECMQV | `KM_KA_ALG` :363, `ECMQV` :380 |
| hash | SHA-224 to SHA-512 | the enforce checks in `protectionutils.py` |
| kem, public_key | not restricted (the CMP suite has no set) | |

**What `LWCMP_PQC` contains.** It is your own profile, defined by no document; you accepted this default on
2026-11-30 and can adjust the marked lines later: sig = ML-DSA-44/65/87; kem = ML-KEM-512/768/1024; public_key =
those six; key_transport and key_agreement empty; hash, wrap and content as `LWCMP`; kdf = `LWCMP` plus HKDF
(the KEM-based MAC derives its key from a KEM secret, for which PBKDF2 does not fit); mac = `LWCMP` plus the
KEM-based MAC.

**The cuts in keyutils that make `cryptoutils_py` importable without keys** (at P):
1. `mechanisms.py:71` imports the constant `MAX_PBKDF2_ITERATIONS` from `keys/`; the constant moves down.
2. `oids.py:301-314` `get_hash_from_oid`: the plain-hash lines move down; the ML-DSA and SLH-DSA pre-hash lines
   stay as a keyutils wrapper of the same name.
3. `algorithms.py:15` `list_algorithms`: the "sig" branch stays in keyutils; the other kinds move down.
4. `_algs.py`: the key-transport and key-agreement rows are OIDs and strings only, so the file moves whole.
5. `security.py:38` `HASH_ALG_TO_STRENGTH` is lifted out of a module that imports key classes.

Three duplicate hash tables disappear (`primitives.py:44`, `mechanisms.py:105`, `keyutils.py:354`).

**Key classes that still call the `cryptography` library directly** (until these go through `primitives`, a
new KDF or hash can also touch `keyutils_py`): `keys/kem_mechanism.py` (own KDF3 :42, HKDF :194, OAEP :319),
`keys/composite_kem.py:113`, `keys/xwing.py:222`, `keys/chempat_key.py:150`, `keys/composite_sig.py:48`,
`keys/trad_keys.py:31`, `keys/key_pyasn1_utils.py:107` and `keys/serialize_utils.py:73` (PBKDF2), and the hash
chain in `fips/_fips_utils.py:15`.

**CMP functions that need no port, because the shared name already does the job:**

| CMP function | Shared name |
|---|---|
| `cryptoutils.compute_hmac`, `compute_gmac`, `compute_kmac` | `primitives.hmac_digest`, `gmac`, `kmac` |
| `cryptoutils.compute_pbkdf2_from_parameter`; `protectionutils.compute_kdf_from_alg_id` | `mechanisms.kdf_derive` |
| `cryptoutils.compute_pbmac1`, `compute_password_based_mac`, `compute_kmac_from_alg_id`; `protectionutils.compute_dh_based_mac_from_alg_id`, `compute_mac_from_alg_id` | `mechanisms.compute_mac` / `verify_mac` |
| `cryptoutils.compute_aes_cbc`, `decrypt_data_with_alg_id` | `primitives.aes_cbc_*`, `mechanisms.decrypt_content` |
| `cryptoutils.compute_ansi_x9_63_kdf`, `compute_hkdf` | `primitives.kdf2` / `kdf3`, `hkdf` |
| `envdatautils.get_aes_keywrap_length` | `mechanisms.wrap_key_length` |
| `envdatautils.wrap_key_password_based_key_management_technique` | `mechanisms.pwri_derive_kek` with `wrap_cek` |
| `prepare_alg_ids.prepare_alg_id`, `prepare_sha_alg_id`, `prepare_symmetric_encr_alg_id` | `alg_ids.prepare_alg_id`, `prepare_hash_alg_id`, `prepare_content_alg_id` |
| `oid_mapping.sha_alg_name_to_oid`, `hash_name_to_instance`, `compute_hash`, `get_hash_from_oid`; `pq_logic/tmp_fun.hash_name_to_instance` | `hashes` (same names) |
| `asn1utils.encode_to_der`, `try_decode_pyasn1`; `utils.decode_pem_string` | `asn1utils` (same names) |
| the keyless OID tables of `oidutils.py` | `rows`, `hashes` (same names) |

### 4.2 `keyutils_py` (exposed functions only)

**What a consumer can call on `main` today** (`keyutils_py.__all__`, 20 names):

| Purpose | Functions |
|---|---|
| Key lifecycle | `generate_key`, `save_key`, `load_private_key_from_file`, `load_public_key_from_file` |
| Signatures | `sign_data`, `verify_signature`, `sign_with_alg_id`, `verify_signature_with_alg_id`, `validate_sig_alg_id` |
| KEM and ECDH | `compute_encaps`, `compute_decaps`, `compute_ecdh` |
| RSA key transport | `get_rsa_oaep_padding`, `encrypt_data_with_public_key_alg_id`, `decrypt_data_with_public_key_alg_id` |
| SPKI | `prepare_spki` |
| Inspection | `get_key_name`, `estimate_key_security_strength` |
| Negative tests | `manipulate_sig_based_on_key` |
| Error | `MissingOQSDependencyError` |

**The exposed surface once the pending branches land:**

| Module | Public names | State |
|---|---|---|
| `keyutils` | `generate_key`, `generate_key_based_on_alg_id`, `save_key`, `load_private_key_from_file`, `load_public_key_from_file`, `load_pq_stfl_keys_from_dir`, `get_supported_pq_algorithms`, `get_supported_pq_stfl_algorithms`, `get_key_name`, `prepare_spki` (= `prepare_subject_public_key_info`), `subject_public_key_info_from_pubkey`, `validate_sig_alg_id`, `prepare_sig_alg_id`, `prepare_rsa_pss_alg_id`, `manipulate_sig_based_on_key`, `modify_pq_stateful_sig_private_key` | has |
| | `load_public_key_from_spki`, `load_private_key_from_one_asym_key`, `is_public_key_oid`, `check_consistency_sig_alg_id_and_key`, `check_consistency_sig_alg_id_and_spki`, `manipulate_pq_stateful_signature_bytes` | has on P |
| `compute` | `sign_data`, `verify_signature`, `sign_with_alg_id`, `verify_signature_with_alg_id`, `sign_data_rsa_pss`, `verify_rsassa_pss_from_alg_id`, `verify_rsassa_pss_shake`, `compute_encaps`, `compute_decaps`, `compute_ecdh`, `encrypt_data_with_public_key_alg_id`, `decrypt_data_with_public_key_alg_id` | has |
| `oids` | `get_sig_alg_info`, `SigAlgInfo`, `SIG_ALG_OID_2_INFO`, `may_return_oid_to_name`, `get_curve_instance`, `get_hash_from_oid` (pre-hash wrapper); the key and signature tables (ML-DSA, ML-KEM, SLH-DSA, Falcon, McEliece, FrodoKEM, stateful hash signatures, composite signature and KEM, Chempat, RSA, ECDSA, EdDSA, DSA, curves; about 55 tables) | has (three on P) |
| `recipients` (new module) | `kari_derive`, `kari_derive_kek`, `KariSecrets`, `kem_alg_id`, `kemri_encaps`, `kemri_encaps_kek`, `kemri_decaps`, `kemri_decaps_kek`, `KemriSecrets`, `KemriEncapsSecrets`, `mqv_originator`, `mqv_recipient`, `MAX_UKM_LENGTH` | has on A (in `mechanisms`, `_kari`); needs a rebase onto P |
| `cms_algs` | `cms_digest_algs`, `PURE_PQ_SIG_NAME_2_OID` | has on P (seven uncalled names there are deleted; the Profile replaces them) |
| `algorithms` | `list_algorithms("sig")`; hands the keyless kinds to `cryptoutils_py` | has on P |
| `security` | `estimate_key_security_strength` | has |
| `types` | the key type aliases (`PrivateKey`, `PublicKey`, `SignKey`, `VerifyKey`, `KEMPrivateKey`, `KEMPublicKey`, the Trad, EC, ECDH and Hybrid ones, `Strint`); on P also every key class by name | has |
| | `is_traditional_key`, `is_pq_key`, `is_pq_stateful_key` | has on branch cms-digest-profile |
| `exceptions` | `KeyUtilsError` (alias), `BadSigAlgID`, `BadSigAlgIDParams`, `BadDataFormat`, `InvalidKeyData`, `MismatchingKey`, `InvalidKeyCombination`, `MissingOQSDependencyError` | has |
| `utils` | `load_and_decode_pem_file`, `manipulate_first_byte`, `get_random_bytes`, `require_oqs`, `require_oqs_if_needed`, `algorithm_needs_oqs`, `is_xmss_or_xmssmt`, `is_stateful_hash_algorithm`, `is_pq_sig_algorithm`, `is_pq_kem_algorithm`, `is_supported_pq_algorithm`, `is_hybrid_algorithm` | has |
| `jwt` | `JWK`, `key_to_jwk`, `key_from_jwk`, `jwk_thumbprint`, `sign_jwt`, `verify_jwt`, `sign_jws`, `verify_jws`, `dumps`, `loads`, `b64u_encode`, `b64u_decode` | has on the JOSE branch |
| `enums` | `KeySaveType`, `SigAlgParametersSpec` | has |

Every name that leaves for `cryptoutils_py` (section 4.1) stays importable from `keyutils_py`. pkixutils and
pkixca do not call `keyutils_py` directly; they call the wrappers in `cryptoutils_py.keyops`.

**Missing APIs** (what a consumer cannot do today without reaching into internals):

| Proposed function | Why it is needed | Where the CMP suite does it today |
|---|---|---|
| `is_kem_public_key(key)`, `is_kem_private_key(key)` | only a name-based check on strings exists | `pq_logic/pq_utils.py` :41, :47 |
| `ensure_is_sign_key`, `ensure_is_pq_sign_key`, `ensure_is_single_sign_key`, `ensure_is_trad_sign_key`, `ensure_is_verify_key`, `ensure_is_pq_verify_key`, `ensure_is_single_verify_key`, `ensure_is_kem_pub_key`, `ensure_is_kem_priv_key` | narrow a key to a kind, with one clear error | `convertutils.py` :28 to :100 |
| `is_private_key(key)` | the suite imports a private helper for this | none |
| `prepare_one_asymmetric_key(private_key, public_key=None, version="v2", ...)` | build a PKCS #8 / RFC 5958 structure; only an internal factory method exists | CMP `keyutils.py` :947 |
| `generate_different_public_key(key_source, algorithm=None)` | "other key" negative tests | CMP `keyutils.py` :830 |
| `private_key_to_private_numbers(private_key)` | seed or private value across key families | CMP `keyutils.py` :797 |
| `get_pq_stateful_sig_index_from_sig(signature, key)` | the CA must track used indexes of stateful signatures | CMP `keyutils.py` :1410 |
| `get_digest_alg_for_cmp(alg_id, public_key=None)` | the hash of a signature algorithm, also for HSS and XMSS | CMP `keyutils.py` :1360 (argument becomes a key, not a certificate) |
| `is_nist_approved_xmss(name)`, `is_nist_approved_xmssmt(name)` | only `is_xmss_or_xmssmt` exists | `ca_ra_utils.py` :1405, :1398 |
| `check_public_key_is_not_unique(a, b)`, `check_if_private_key_in_list(keys, key)` | compare keys including hybrid halves | `utils.py` :681, :703 |
| `verify_composite_signature_with_keys(...)` | verify a composite signature from two separate keys | `protectionutils.py` :2960 |
| `list_algorithms("kem")`, `list_algorithms("public_key")` | no public list of KEM or key OIDs | none |
| `oids_for_names(kind, names)` | a Profile takes OIDs, configuration files hold names | `oid_mapping.py` :263 |
| `require_key(key_or_spki, profile)` | check a key against a Profile | none |
| `key_capabilities(key_or_spki)` (sign, encipher, agree, kem) | key-usage rules need it, so a new key type needs no change outside keyutils | implicit in `certbuildutils.py` :2360 |
| top-level export of `subject_public_key_info_from_pubkey`, `generate_key_based_on_alg_id`, `prepare_rsa_pss_alg_id` | they exist but are not in `__all__` | |

Checked and not missing: `load_public_key_from_der` is `load_public_key_from_spki(bytes)` on P; the KEM OID of a
key is `kem_alg_id(key)["algorithm"]` on A.

**Changes on P that a consumer will notice:** `generate_key` defaults to "rsa" (was "hss"); `sign_data` and
`verify_signature` take explicit keywords and no default hash; `get_rsa_oaep_padding` is removed;
`prepare_sig_alg_id` has no default hash; SHA-1 needs `allow_sha1=True`.

### 4.3 `pkixutils`, layers 0 to 2

"has" means the name exists on `csr-negative`. Ports accept a plain `rfc5280.Certificate`, take bytes and lists
(a suite keeps reading files and trust stores), take plain strings where the CMP code takes a suite enum, and
raise `ValueError` or a pkixutils error; a suite maps that to its protocol error.

**`exceptions`** (layer 0) — has: `PkixError`, `DigestMismatch`, `SignedAttributesError`,
`SignerCertificateNotFound`, `MissingSignature`, `SignerNotTrusted`. New: `BadPOP`, `BadCertTemplate`,
`BadCertId`, `BadRequest` (CMP class names, no failinfo), raised by the ported validators.

**`asn1`** (layer 0) — DER, TLV, PEM, bit strings and named values
- has: `read_tlv`, `children`, `encode_tlv`, `is_der`, `is_one_der_value`, `decode_der`, `pem_der`, `Tlv`,
  `IndefiniteLengthError`, `PRINTABLE_STRING_ALPHABET`
- from CMP `asn1utils.py`: `is_bit_set` :455, `get_all_asn1_named_value_names` :539, `get_set_bitstring_names`
  :561, `asn1_names_to_bitstring` :579, `asn1_get_named_value` :606, `asn1_compare_named_integer` :628
- new: `der_to_pem` (one function replaces three CMP ones: `pyasn1_cert_to_pem`, `pyasn1_csr_to_pem`,
  `ensure_is_pem_crl`)

**Not ported: the dotted-path readers** (`get_asn1_value`, `set_asn1_value`, `get_asn1_value_as_string` / `_number`
/ `_bytes` / `_datetime` / `_der`, `asn1_must_have_values_set`, `asn1_must_contain_fields`,
`asn1_compare_named_values`; `asn1utils.py` :70 to :644). Only the CMP suite's Robot tests use them, so they
stay there. They need `is_bit_set` and the named-value helpers, which the CMP suite then takes from
`pkixutils.asn1`.

**`crypto`** (layer 0) — moves to `cryptoutils_py`; here it remains for one release as re-exports only

| Names | New home |
|---|---|
| `sign_with_alg_id`, `verify_signature_with_alg_id`, `check_signature_alg_id_matches_spki`, `load_public_key`, `load_private_key`, `generate_key`, `public_key_to_spki`, `derive_shared_secret`, `is_public_key_algorithm`, `get_key_name`, `prepare_sig_alg_id`, `get_sig_alg_info`, `get_hash_from_oid`, `is_hash_ml_dsa`, `compute_hash_from_alg_id`, `cms_digest_algs` | `cryptoutils_py.keyops` (same names) |
| `compute_hash`, `prepare_hash_alg_id`, `compute_hmac`, `compute_mac`, `verify_mac`, `derive_key`, `wrap_key`, `unwrap_key`, `encrypt_content`, `decrypt_content`, `prepare_content_alg_id`, `prepare_pwri_kek_alg_id`, `random_bytes` | the keyless modules of `cryptoutils_py` (`hashes`, `alg_ids`, `primitives`, `mechanisms`) |
| the PasswordBasedMac, DHBasedMac and PWRI-KEK code; `MIN_PBM_ITERATIONS`, `MAX_PBM_ITERATIONS` | `cryptoutils_py.pkix_macs` |

The structure modules of pkixutils then write `from cryptoutils_py import keyops` (and the keyless modules they
need) where they write `from pkixutils import crypto` today. The structure test forbids `keyutils_py` in every
pkixutils module.

**`x509`** (layer 1; a package of private files, all names importable from `pkixutils.x509`)

| File | has | from CMP |
|---|---|---|
| `_names` | `name_from_string`, `prepare_name`, `prepare_rdn_sequence`, `prepare_relative_distinguished_name` | `validate_relative_name_for_correct_data_types` prepareutils:461 · `get_openssl_name_notation` utils:407 (fix: escaping and order) · `get_common_name` utils:455 · `get_common_name_from_str` cmputils:4200 · `is_null_dn` compareutils:556 |
| `_general_names` | `prepare_general_name`, `prepare_general_name_from_name`, `parse_to_general_name`, `parse_to_general_names`, `prepare_general_names`, `prepare_change_subject_name` | none |
| `_validity` | `prepare_generalized_time`, `prepare_time`, `check_time_profile` | `prepare_validity` certbuildutils:66 (options `before_use_utc`, `after_use_utc`; fix: UTCTime only until 2049) · `copy_validity` copyasn1utils:67 · `pyasn1_time_obj_to_py_datetime` convertutils:154 |
| `_extensions` | `prepare_extension`, `prepare_attribute`, `get_extension`, `get_extension_value`, `subject_key_identifier`, `compute_key_hash`, and the builders for basicConstraints, keyUsage, extendedKeyUsage, subjectKeyIdentifier, authorityKeyIdentifier, authorityInfoAccess, subjectAltName | `prepare_crl_distribution_point_extension` certbuildutils:2229 · `prepare_distribution_point` :2968 · `prepare_distribution_point_name` :2922 · `prepare_private_key_usage_period` :3390 · `validate_private_key_usage_period` :3439 · `cert_contains_extension` certextractutils:30 · `extension_must_be_non_critical` :85 · `get_authority_key_identifier` :162 · `get_crl_dpn` :303 · `validate_key_usage` certutils:617 · `must_not_contain_key_usage` :672 · `get_ocsp_url_from_cert` :1416 · `is_ca_cert` :2341 (fix: returns the value of cA) · `validate_migration_certificate_key_usage` :2046 |
| `_certificate` | `certificate_der`, `plain_algorithm_identifier`, `plain_certificate`, `parse_certificate`, `load_public_key_from_cert`, `issuer_name_der`, `subject_name_der`, `verify_certificate_signature`, `certificate_issued_by`, `subject_public_key_bits`, `prepare_signature_alg_id`, `build_certificate` | `sign_cert` certbuildutils:945 (option `bad_sig`) · `prepare_tbs_certificate` :2052 · `copy_subject_public_key_info` copyasn1utils:17 · `verify_signature_with_cert` certutils:1221 · `calculate_cert_hash` cmputils:2973 |
| `_chain` | `distinct_keys` | `build_chain_from_list` certutils:249 · `cert_in_list` :1053 · `load_certificate_chain` utils:371 (takes PEM bytes) · `check_single_chain_is_ordered` checkutils:844 · `find_right_cert_pos` :889 · `build_migration_cert_chain` pq_logic/pq_verify_logic.py:269 |
| `_compare` | none | `compare_pyasn1_names` compareutils:25 · `compare_alg_id_without_tag` :414 · `compare_general_name_and_name` :447 · `find_name_inside_general_names` :501 · `find_rel_dis_name_in_name` :528 · `check_if_alg_id_parameters_is_absent` :584 (fix: honours `allow_null=False`) · `validate_certificate_public_key` :649 · `compare_ski_value` certbuildutils:3533 · `validate_migration_oid_in_certificate` certutils:2125 |

Also in `_extensions`: `allowed_key_usages(key_name, is_ca)`, the one table of key-usage rules. It is taken from
pkixca (`__init__.py:115`) and x509-fuzzing (`validate_key_usage.py:103`), which then both use this one.
Existing builders gain the valid CMP options they lack: `authorityKeyIdentifier` gets issuer and serial number;
`prepare_cms_issuer_and_serial_number` gets issuer and serial without a certificate.

**`csr`** (layer 2; package) — has, in `_attrs`: `prepare_csr_extension_request_attribute`,
`prepare_csr_challenge_password_attribute`, `prepare_csr_change_subject_name_attribute`, `parse_csr_attrs`,
`check_csr_attrs`, `prepare_csr_attrs`, `get_csr_attrs_oids`, `get_csr_attrs_attribute`, `get_csr_template`,
`get_csr_template_attributes`, `CertificationRequestInfoTemplate`; in `_pkcs10`: `prepare_csr`,
`csr_add_extensions`, `csr_extend_subject`, `prepare_csr_signature_input`, `sign_csr`, `build_csr`, `csr_der`,
`parse_csr`, `verify_csr_signature`, `get_csr_attributes`, `get_csr_attribute_value`, `get_csr_extensions`,
`get_csr_extension_value`; in `_template`: `build_csr_from_template`.
From CMP: `copy_csr` copyasn1utils:92, `compare_csr_and_cert` compareutils:356.

**`ocsp`** (layer 2) — has: `prepare_ocsp_cert_id`, `prepare_ocsp_request`, `prepare_ocsp_tbs_request`,
`prepare_ocsp_signature_structure`, `sign_ocsp_request`, `build_ocsp_request`, `verify_ocsp_request`,
`prepare_ocsp_nocheck_extension`, `prepare_ocsp_nonce_extension`, `prepare_ocsp_acceptable_responses_extension`,
`prepare_ocsp_service_locator_extension`, `prepare_ocsp_single_response`, `prepare_ocsp_responder_id`,
`prepare_ocsp_response_data`, `sign_ocsp_basic_response`, `build_ocsp_response`, `parse_ocsp_response`,
`verify_ocsp_basic_response`. From CMP: the nonce check of `cert_linters_utils.py:85`.

**`cms`** (layer 2) — has: `cms_digest_name`, `prepare_cms_attribute`, `prepare_cms_signed_attrs_input`,
`prepare_cms_content_info`, `parse_cms_content_info`, `prepare_cms_issuer_and_serial_number`,
`prepare_cms_signer_identifier`, `prepare_cms_signed_attributes`, `prepare_cms_algorithm_protection`,
`prepare_cms_signer_info`, `compute_cms_signed_data_version`, `build_cms_signed_data`, `build_cms_certs_only`,
`parse_cms_certs_only`, `check_cms_algorithm_protection`, `cms_signed_attrs_der`, `verify_cms_signed_data`.
From CMP: `get_certificates_from_signed_data` ca_kga_logic:1105, `validate_issuer_and_serial_number_field`
:1860, `prepare_asymmetric_key_package` envdatautils:699.

**`crl`** (layer 2; new module)
- from CMP: `parse_crl` certutils:1243 · `find_crl_signer_cert` :1311 · `build_crl_chain_from_list` :1361 ·
  `prepare_issuing_distribution_point` certbuildutils:3072 · `prepare_issuing_distribution_point_extension`
  :3145 (fix: critical by default) · `get_issuing_distribution_point` certextractutils:327 ·
  `prepare_crl_reason_extensions` cmputils:4869 (options `invalid_reason`, `add_bytes`) ·
  `validate_rr_crl_entry_details_reason` ca_ra_utils:3366 · `prepare_dpn_from_cert` general_msg_utils:523
- new, because the CMP suite builds CRLs with the `cryptography` library and has no pyasn1 builder: `build_crl`,
  `prepare_tbs_cert_list`, `prepare_revoked_certificate`, `find_revoked_certificate` (lookup with issuer match)

**CMP functions that need no port** (pkixutils already has the function; the CMP copy is simply deleted later):

| CMP function | pkixutils name | Difference worth knowing |
|---|---|---|
| `prepare_ski_extension`, `_prepare_extended_key_usage`, `prepare_extension_structure`, `prepare_ocsp_extension` (certbuildutils) | `x509.prepare_subject_key_identifier_extension`, `prepare_extended_key_usage_extension`, `prepare_extension`, `prepare_authority_info_access_extension` | CMP marks SKI and EKU critical by default; pkixutils follows RFC 5280 |
| `prepare_authority_key_identifier_extension`, `prepare_basic_constraints_extension`, `prepare_subject_alt_name_extension`, `prepare_key_usage_extension` | same names | the CMP bug at certbuildutils:479 is not carried over |
| `extensions_contains_extn_id`, `cmputils.contains_extension`, `certextractutils.get_extension` | `x509.get_extension` | refuses duplicate extensions |
| `get_subject_key_identifier`, `get_extension_decoded_value` | `x509.subject_key_identifier`, `get_extension_value` | rejects trailing data |
| `prepare_single_value_attr` | `x509.prepare_attribute` | |
| `generate_certificate`, `build_certificate` (certbuildutils) | `x509.build_certificate` | the CMP fixture that also generates the key stays in the suite |
| `prepare_name`, `parse_common_name_from_str`, `copy_name`, `prepare_general_name`, `prepare_general_name_from_name`, `parse_to_general_name(s)`, `prepare_relative_distinguished_name` | `x509.prepare_name`, `name_from_string`, `prepare_rdn_sequence`, and the same names | nine GeneralName choices instead of four |
| `prepare_generalized_time`, `convert_to_generalized_time`, `prepare_utc_time` | `x509.prepare_generalized_time`, `prepare_time` | time zone required |
| `copy_asn1_certificate`, `parse_certificate`, `verify_cert_signature`, `load_public_key_from_cert`, `check_is_cert_signer` | `x509.plain_certificate`, `parse_certificate`, `verify_certificate_signature`, `load_public_key_from_cert`, `certificate_issued_by` | DER only; the signature algorithm fields are compared |
| `sign_csr`, `build_csr`, `csr_add_extensions`, `csr_extend_subject`, `extract_extensions_from_csr`, `verify_csr_signature`, `parse_csr` | `csr.sign_csr`, `build_csr`, `csr_add_extensions`, `csr_extend_subject`, `get_csr_extensions`, `verify_csr_signature`, `parse_csr` | does not raise BadPOP |
| `prepare_ocsp_nocheck_extension`, `create_ocsp_request`, `check_ocsp_response`, `build_ocsp_response` | `ocsp.prepare_ocsp_nocheck_extension`, `build_ocsp_request`, `parse_ocsp_response`, `build_ocsp_response` | pyasn1 instead of `cryptography` builders |
| `prepare_issuer_and_serial_number` | `cms.prepare_cms_issuer_and_serial_number` | |
| the SignedData builders and checks of `envdatautils.py` :368 to :609 and `ca_kga_logic.py` :1145 to :1480 | `cms.build_cms_signed_data`, `prepare_cms_signer_info`, `verify_cms_signed_data` | |
| `decode_pem_string`, `load_and_decode_pem_file`, `strip_armour`, `pem_to_der` | `asn1.pem_der` | the file read stays in the suite |
| `protectionutils.sign_data_with_alg_id`, `verify_signature_with_alg_id`, the RSASSA-PSS verifiers; `checkutils.check_protection_alg_conform_to_spki`; `prepare_alg_ids.prepare_sig_alg_id` | `crypto.sign_with_alg_id`, `verify_signature_with_alg_id`, `check_signature_alg_id_matches_spki`, `prepare_sig_alg_id` | |

Three negative options already in pkixutils go to x509verbose, because they are value data (sizes and string
types): `bad_min_size`, `bad_max_size`, `invalid_type` on `prepare_relative_distinguished_name`. x509-fuzzing
already has them.

### 4.4 `pkixutils`, layers 3 to 5 (all new; nothing exists yet)

Everything here is ported from the CMP suite unless marked **new**. Options in brackets are the negative
options the port keeps. pkixutils does no network access: where a CMP function fetches a URI, the port takes
the fetched bytes and the fetch stays in the suite.

**`crmf`** (layer 3) — CertTemplate, CertRequest, CertReqMsg, signature POP, controls and regInfo that need no
encryption

| Group | Functions (CMP source) |
|---|---|
| Template | `prepare_cert_template` certbuildutils:1309 [`exclude_fields`] · `prepare_cert_template_from_csr` :1607 · `compare_cert_template_and_cert` compareutils:275 · `validity_to_optional_validity` convertutils:165 · `load_public_key_from_cert_template` CMP keyutils:615 · `cert_template_exists` ca_ra_utils:4668 |
| Request | `prepare_cert_request` cmputils:1922 · `prepare_cert_req_msg` :2109 [`bad_pop`, `exclude_popo`] · `get_public_key_from_cert_req_msg` ca_ra_utils:488 |
| Proof of possession | `prepare_popo` cmputils:1850 · `prepare_sig_popo_structure` :2003 [`bad_pop`] · `prepare_signature_popo` :2040 [`bad_pop`] · `prepare_popo_challenge_for_non_signing_key` :5572 · `prepare_pkmac_popo` extra_issuing_logic:45 [`bad_pop`] |
| | **new:** `verify_signature_popo(cert_req_msg, public_key=None)` and `verify_pkmac_popo(cert_req_msg, shared_secret)`. The CMP verifiers all take a PKIMessage; only the kernel of `ca_ra_utils.py:1137-1159` can be reused |
| Controls | `prepare_controls_structure` cmputils:799 · `prepare_old_cert_id_control` :542 [`inc_serial_number`, `bad_issuer`] · `prepare_reg_token_controls` :1021 · `validate_reg_token_control` :1058 · `prepare_authenticator_control` :1115 · `validate_authenticator_control` :1149 · `prepare_single_publication_info` :1206 · `prepare_pki_publication_information_control` :1249 · `validate_pki_publication_information` :1310 · `validate_old_cert_id` ca_ra_utils:3800 · `prepare_cert_id` :3419 (fix: issuer is a GeneralName) |
| regInfo | `prepare_cert_req_req_info` cmputils:1429 · `validate_cert_req_inside_reg_info` :1514 · `prepare_utf8_pairs_req_info` :1568 · `validate_reg_info_utf8_pairs` :1701 · `validate_reg_info_field` :1752 |

`for_kga` (central key generation, RFC 9483) is kept as a normal option of the template and request builders.
Known CMP defects corrected in the port: CMP-033, CMP-041.

**`cms_enveloped`** (layer 3; package)

| File | Functions (CMP source) | Crypto call the port uses |
|---|---|---|
| `content` | `prepare_encrypted_content_info` envdatautils:109 · `validate_encrypted_content_info` ca_kga_logic:1048 · `prepare_enveloped_data` envdatautils:219 [`version`] · `parse_recip_info` :1095 · `prepare_recipient_identifier` :302 [`bad_ski`] · `validate_recip_identifier` ca_kga_logic:2003 | `cryptoutils_py` `encrypt_content`, `decrypt_content` |
| `ktri` | `prepare_ktri` envdatautils:768 · `prepare_key_transport_recipient_info` :806 [`version`, `key_enc_alg_oid`, `bad_ski`] · `validate_key_trans_recipient_info` ca_kga_logic:1886 | `keyutils_py` `encrypt_data_with_public_key_alg_id` |
| `kari` | `prepare_kari` envdatautils:997 · `prepare_key_agreement_recipient_info` :1901 [`version`, `add_another`] · `prepare_originator_identifier_or_key` :1693 [`invalid_ski`] · `prepare_originator_with_rid` :268 · `prepare_recipient_encrypted_key` :1810 · `prepare_mqv_user_keying_material` :1625 · `validate_key_agree_recipient_info` ca_kga_logic:1672 · `check_recip_enc_key` :1768 · `validate_originator_in_kari` :1820 | `keyutils_py.recipients.kari_derive_kek`, then `wrap_cek` |
| `kemri` | `prepare_kem_recip_info` envdatautils:1491 [`version`, `kek_length`, `kemct`, `encrypted_key`, `shared_secret`, `kem_oid`, `bad_ski`] · `process_other_recip_info` ca_kga_logic:515 · `validate_kem_recip_info_structure` :2100 · `process_kem_recip_info` :2210 | `keyutils_py.recipients.kemri_encaps_kek` / `kemri_decaps_kek`, then `wrap_cek` / `unwrap_cek` |
| `pwri` | `prepare_password_recipient_info` envdatautils:2015 [`version`, `bad_encrypted_key`, `exclude_kdf_alg_id`] · `prepare_enveloped_data_with_pwri` :151 · `validate_password_recipient_info` ca_kga_logic:1552 | `cryptoutils_py` `pwri_derive_kek`, `wrap_cek` |
| `validate` | `extract_content_encryption_key` ca_kga_logic:575 · `validate_enveloped_data` :951 · `validate_pwri_enveloped_data` :873 · `validate_kemri_enveloped_data` :800 · `validate_kemri_env_data_for_ca` :699 · `validate_kari_env_data` :2316 | as above, then `unwrap_cek` |
| package level | `prepare_recip_info` envdatautils:1136 · `build_env_data_for_exchange` :1374 | |

The key operations named in the last column are reached through the wrappers of the same name in
`cryptoutils_py.keyops`; pkixutils does not import `keyutils_py`.

Changes the ports make: the three functions that take a PKIMessage today (to read the salt and a certificate)
take those two values as arguments; the CRMF tags that `prepare_enveloped_data_with_pwri` writes move up to
layer 4; the LwCMP checks inside the validators become a keyword-only
`profile`. Known defects corrected: CMP-042, CMP-045, CMP-046.

**`crmf_enveloped`** (layer 4) — the parts of CRMF that need EnvelopedData:
`prepare_enc_key_with_id` extra_issuing_logic:105 · `validate_enc_key_with_id` ca_ra_utils:1603 ·
`prepare_enc_key_for_popo` envdatautils:1249 [`version`] · `parse_encrypted_key_for_popo` :1344 ·
`prepare_kem_env_data_for_popo` extra_issuing_logic:156 · `prepare_key_agreement_popo` :758 [`bad_pop`] ·
`prepare_pkiarchiveoptions_controls` cmputils:856 · `validate_archive_options` :958 ·
`prepare_enc_key` ca_ra_utils:2833. **New:** `verify_encrypted_key_popo(cert_req_msg, ...)`; the CMP function
of that name is dead and reads the wrong field.

**Hybrid certificates: not ported.** Only the CMP suite uses them, so they stay in `pq_logic/` until a second
suite needs them:
- Catalyst (`hybrid_sig/catalyst_logic.py`, 11 functions; the Catalyst CRL check and the two Catalyst CertReqMsg
  functions), RFC 9763 related certificates (`hybrid_sig/cert_binding_for_multi_auth.py`, 7 functions) and
  certificate discovery (`hybrid_sig/certdiscovery.py`, 4 functions), with their ASN.1 classes in
  `hybrid_structures.py`.
- Their open defects (CMP-030, and the RFC 9763 structure and OIDs) are therefore
  corrected in the CMP suite, as CMP pull requests.
- When they do move, the target is a package `pkixutils.hybrid` one layer above `crmf`, with the RFC 9763
  classes of pyasn1-alt-modules and one marked file for draft structures. The dependency check already
  showed that this fits without a cycle.
- Sun-hybrid was removed from the upstream main branch, and Chameleon (delta certificates) is to be removed
  (CMP-156; the draft is expired). Neither is ported, now or later. Functions shared with other code (the
  KEM recipient validators) are ported without their Sun-hybrid branch.

**`cmc`** (layer 5) — an empty slot. The CMP suite has no CMC code. pyasn1-alt-modules has `rfc6402`, but no
`rfc5272`.

### 4.5 `pkixca`

The 847-line `__init__.py` is split into modules; every public name stays importable from `pkixca`. Store
sources are in the CMP suite's `mock_ca/mock_fun.py` (short: mf).

| Module | has | from CMP | new |
|---|---|---|---|
| `policy` | `Policy` (key_types, min_rsa_bits, ec_curves, validity, allow_ca), `DEFAULT_KEY_TYPES` | | `Policy.profile` (default `ALL`), `Policy.max_rsa_bits`, `Policy.max_backdate` |
| `validate` | `validate_csr`, `ValidRequest` | `validate_cert_template_public_key` ca_ra_utils:1469 · `default_validity` certbuildutils:1625 | `validate_cert_template` |
| `issue` | `issue_certificate`, `create_root_ca_certificate`, `create_subordinate_ca_certificate` | | |
| `refusal` | `Code` (14 codes), `Refusal` | | `FAILURES`; new codes for validity, the profile and the store states |
| `store` | | `RevokedEntry` mf:44 · `RevokedEntryList` mf:54 (the revocation database) · `CertStateEnum` mf:716 · `CertDBEntry` mf:741 · `UpdateCertDB` mf:763 (the key-update database) · `CertificateDB` mf:960 · `KeySecurityChecker` mf:631 | `CertificateStore`: one object that owns the three databases and the compromised keys (it takes over `CertRevStateDB` mf:243) |
| `authority` | `CertificateAuthority` with `issue` (raises `Refusal`) | | `Status` (OK, MODIFIED, ERROR), `Result`, `process`, `revoke`, `revive`, `update`, `state`, `crl`, `ocsp_response` |
| `_names` | `name_problem`, `general_name_problem`, `names_match` | | |

Also new, by your decisions of 2026-11-30: `IssuingProfile` dataclasses in `policy` (with `Policy` as an alias),
a `config` module that loads them from YAML, `CertificateStore.save` and `load`, and a `cli` module with
`check-config`, `check-request`, `init` and `serve`.

Store methods that keep their names: `RevokedEntryList` — `build`, `contains_hash`, `get_by_hash`,
`remove_by_hash`, `get_cert_by_serial_number`, `serial_numbers`, `certs`, `remove`, `add_entry`,
`compromised_keys`, `contains_key`, `is_revoked`. `UpdateCertDB` — `get_cert_by_digest`, `get_entry`,
`is_updated`, `build_from_entries`. `CertificateDB` — `get_details`, `update_state`, `issued_certs`,
`not_confirmed_certs`, `check_is_updated`, `revoked_certs`, `updated_certs`, `add_cert`, `change_cert_state`,
`get_cert_state`, `get_cert`, `get_updated_history`. `KeySecurityChecker` — `contains_pub_key`,
`check_cert_status`.

**CMP CA functions that need no port, because pkixca already decides the same thing:** `check_extensions`,
`verify_ca_basic_constraints`, `check_logic_extensions` (certbuildutils :2757, :2513, :2675) are covered by the
checks inside `validate_csr`; `build_cert_from_csr`, `build_cert_from_cert_template`,
`prepare_tbs_certificate_from_template` by validate plus `issue_certificate`; `prepare_new_ca_certificate` and
`prepare_old_with_new_cert` (ca_ra_utils) by the two `create_*_ca_certificate` functions.

**Fixed in the port:** the CRL number never increases; the revocation date is "now" instead of the stored
date; the store imports from `unit_tests`; an unknown serial gets the wrong OCSP answer; two CMP bugs in the
basicConstraints check (a CA with path length 0 is refused, although RFC 5280 allows it).

**What `MODIFIED` reports** (pkixca changes these silently today): requested extensions that were dropped;
criticality that was overwritten; a requested subject or authority key identifier replaced by the CA's own;
validity cut to the end of the CA certificate; a requested serial number or validity that was replaced.

**`FAILURES`, starting values.** A "?" marks a cell not yet confirmed in the RFC text; a "—" means the protocol
has no such operation. EST answers 400 for every refused enrolment, as its mock server does today.

| Code | CMP failinfo | CMC | ACME |
|---|---|---|---|
| bad-encoding | badDataFormat | badRequest ? | badCSR |
| bad-version | badCertTemplate | badRequest ? | badCSR |
| bad-signature | badPOP | popFailed ? | badCSR |
| bad-signature-algorithm | badPOP, badAlg | badAlg ? | badCSR ? |
| bad-key | badCertTemplate, badDataFormat | badRequest ? | badCSR |
| key-not-allowed, profile-violation | badAlg, badCertTemplate | badAlg ? | badCSR |
| key-not-kept, duplicate-extension | badCertTemplate ? | badRequest ? | badCSR |
| bad-subject | badCertTemplate | badIdentity ? | badCSR ? |
| bad-extension | badCertTemplate, badDataFormat | badRequest ? | badCSR |
| unsupported-extension | badCertTemplate | unsupportedExt ? | badCSR |
| bad-key-usage, bad-basic-constraints, ca-not-allowed, bad-validity (new) | badCertTemplate | badRequest ? | badCSR |
| key-reused (new) | badCertTemplate | noKeyReuse ? | badCSR ? |
| key-compromised (new) | badCertTemplate, certRevoked | badRequest ? | badCSR ? |
| unknown-certificate (new) | badCertId | badCertId ? | malformed ? |
| already-revoked (new) | certRevoked | badRequest ? | alreadyRevoked |
| not-revoked (new, for revive) | badCertId | badCertId ? | — |
| already-updated (new) | certRevoked | badRequest ? | — |
| update-not-confirmed (new) | badRequest, certRevoked | tryLater ? | — |
| already-confirmed (new) | certConfirmed | — | — |
| not-confirmed (new) | systemFailure ? | internalCAError ? | — |

**Stays in the CMP suite:** everything that takes a PKIMessage or a transaction ID (`MockCAState`, the KEM
shared-secret state, `check_request_for_compromised_key`, `validate_is_updated`, `respond_to_cert_req_msg`,
the cross-certification rules), and the Flask handlers.

### 4.6 `x509verbose` (today x509-fuzzing)

R is the unmerged branch `rf-keywords-key-usage`; most of the content exists only there.

| Module | has | from CMP | new |
|---|---|---|---|
| `scenario` | on main: `TestCase`, `ExpectedResult`, `TestPolicy`, `TestCaseFactory`, `TestCaseCoverage`, the exception classes; on R: `ExtensionTestCase`, `CRLTestCase`, `ValidationResult` | | `Scenario` and `Expected`, which replace the three test-case classes |
| `names` | on main: factories and validators for country code, serial number and locality; on R: `AttributeSpec`, `StringAttributeFactory`, `validate_string_attribute`, `NameFuzzer` and 19 further attributes (common name, organisation, e-mail address and so on) | none needed: the size and string-type cases of the CMP RDN builder exist here already | |
| `extensions` | on R: `KeyUsageFactory`, `validate_key_usage_ext`, `ExtendedKeyUsageFactory`, `validate_extended_key_usage_ext`, `ExtensionsFuzzer` | `modify_cert_extensions` certbuildutils:880 | |
| `validity` | | | a validity factory (first cases: a notBefore too far in the past; nextUpdate before thisUpdate) |
| `crl` | on R: `CertListFactory`, `validate_cert_list_der`, `algorithm_identifiers_match` | | |
| `carriers` | | | `to_csr`, `to_certificate`, `to_crl` |
| `mutate` | | `modify_random_str` cmputils:5686 · `modify_common_name_cert` certbuildutils:1174 | |
| `vectors` | on R: `TestVector`, `ComposedTestVector`, `to_json`, the key-usage vectors and baselines | | |
| `robot_text` | on main: `RFKeyword`, `RFKeywords`, `RFTestCase`; on R: `render_test_cases`, `rewrite_suite` | | |
| `cli` | on R: `main`, `build_parser`; per-attribute entry points on main | | |

**Duplicates it drops in favour of the shared packages:** its own Name, Extension and CRL classes
(`base_name_asn1.py`, `base_extension_asn1.py`, `base_crl_asn1.py`) for `rfc5280` and the pkixutils builders;
its time encoders; its top-level `asn1utils` (which shadows the CMP module and forces a child interpreter
today); its key-usage rule table (for `pkixutils.x509.allowed_key_usages`); a CRL signing helper without
callers; the unused `descriptors.py`. The CMP failinfo classes and body-name helpers in it go back to the CMP
suite. The CMP verbose-test generators (`scripts/generate_*_verbose_tests.py`) stay in the CMP suite and render
through `robot_text`.

### 4.7 `pkix_devtools`: oracles and lint (both new)

| Module | Function (CMP source) | Arguments here | Side effects |
|---|---|---|---|
| `oracles` | `verify_cert_chain_openssl` certutils:979 | chain and CRLs as bytes | temporary directory only; the CRL download stays in the suite |
| | `verify_openssl_crl` certutils:1264 | CRL and CA chain as bytes | temporary directory |
| | `validate_ocsp_status_openssl` certutils:2225 | certificate and issuer as bytes, the responder URL | reaches the network |
| | `validate_certificate_openssl` certutils:108 | DER bytes | none (today it does not call OpenSSL at all; the port does) |
| `lint` (extra) | `validate_certificate_pkilint` certutils:138 · `validate_crl_pkilint` cert_linters_utils:25 · `validate_ocsp_pkilint` :107 | DER bytes | none |

Each returns a verdict; the suite keyword of the same name converts its pyasn1 object and raises the suite's
error.

### 4.8 What stays in the CMP suite, and what is not ported

**Stays** (about 377 functions, 18,600 lines):

| CMP module | Stays | What it is |
|---|---|---|
| `cmputils.py` | 80 of 116 | PKIMessage builders and parsers (`build_ir_from_key`, `build_p10cr_from_csr`, `build_cert_conf_from_resp`, `parse_pkimessage` ...) |
| `ca_ra_utils.py` | 65 of 91 | CA and RA responses, central key generation, root CA update |
| `checkutils.py` | 40 of 48 | PKIMessage header, body and protection checks |
| `protectionutils.py` | 39 of 62 | PKIMessage protection and the LwCMP protection rules |
| `general_msg_utils.py` | 41 of 45 | general messages (genm, genp) |
| `certbuildutils.py` | 26 of 74 | `prepare_extensions` (CMP extended key usages), the test fixtures, the mock CA issuing wrappers |
| `certutils.py` | 19 of 66 | trust stores, directories, OCSP and CRL network glue, `build_cmp_chain_from_pkimessage` |
| `utils.py` | 24 of 42 | Robot glue, logging, configuration loading |
| `extra_issuing_logic.py`, `ca_kga_logic.py` | 10 of 16, 7 of 48 | challenge-response POP on PKIMessages; the RFC 9483 key generation profile |
| `certextractutils.py`, `convertutils.py` | 1, 2 | `get_field_from_certificate`, `str_to_bytes`, `str_to_int` (Robot conversions) |
| `exceptions.py`, `suiteenums.py`, `typingutils.py`, `asn1_structures.py`, `announcement.py`, `httputils.py`, `deprecatedutils.py` | all | failinfo exceptions, suite enums, type aliases, local CMP ASN.1, announcements, HTTP |
| `pq_logic/hybrid_issuing.py`, `hybrid_structures.py`, `hybrid_sig/` | all | hybrid certificates (one consumer; see section 4.4) |
| `asn1utils.py` (the dotted-path readers) | 10 | Robot helpers with one consumer |
| `pq_logic/pq_verify_logic.py` | 2 of 13 | `verify_hybrid_pkimessage_protection` |
| `mock_ca/` | all handlers | the Flask front end; `mock_fun.py` keeps the CMP state (transactions, KEM secrets) and loses seven classes to `pkixca.store` |

Nothing stays in `prepareutils.py`, `copyasn1utils.py`, `compareutils.py`, `cert_linters_utils.py`,
`envdatautils.py` and `prepare_alg_ids.py`.
`pq_logic/keys`, `fips`, `combined_factory.py`, `kem_mechanism.py`, `pq_utils.py` and `tmp_fun.py` are already
in keyutils.

**Dead code, not ported** (no Python and no Robot caller; 32 items, about 900 lines):
- certbuildutils: `prepare_issuer_alt_name_extension` :622, `csr_extend_subject` :1581,
  `prepare_ocsp_nocheck_extension` :2115
- utils: `strip_armour` :194, `log_data_type` :207, `pem_to_der` :220
- certutils: `load_kem_key_from_cert` :337, `load_verify_key_from_cert` :348, `validate_migration_alg_id` :2006
- convertutils `ensure_is_trad_verify_key`; envdatautils `prepare_recipient_encrypted_keys` :1843,
  `is_cmsori_kem_other_info_decode_able` :2158; ca_kga_logic `compute_decaps_from_asn1` :2273; ca_ra_utils
  `verify_encrypted_key_popo` :2941; protectionutils `sign_rsa_pss_data_with_alg_id` :677; cryptoutils
  `compute_encapsulation` :790; cmputils `prepare_protocol_encryption_key_control` :1382
- data_objects: the three unused profile classes :115, :212, :255
- pq_logic: `verify_cert_hybrid_signature`, `process_mime_message`,
  `server_side_validate_cert_binding_for_multi_auth`, `generate_certs_only_message`,
  `validate_cert_discovery_cert`, `AltSignatureAlgorithmExt`, three functions in
  `fips/fips205.py`, six unused OID tables in `tmp_oids.py`

**Known defects the port corrects:** each is named in the CMP issue list where it has an id (CMP-025,
033, 036 to 038, 040 to 046). The CMP copies are left as they are.

**How much moves** (functions and lines as the inventories counted them; tests not included):

| Target | Functions | Lines |
|---|---|---|
| `cryptoutils_py` and `keyutils_py` (from `resources/`) | 107 | 3,170 |
| `pkixutils`: asn1 | 16 | 410 |
| `pkixutils`: x509 | 90 | 2,990 |
| `pkixutils`: csr, ocsp, cms, crl | 49 | 1,780 |
| `pkixutils`: crmf and crmf_enveloped | 66 | 3,280 |
| `pkixutils`: cms_enveloped | 44 | 2,520 |
| `pkixca` | 10, plus 7 store classes | 470 plus 880 |
| `x509verbose` | 4 | 90 |
| `pkix_devtools` | 18 | 650 |

The x509 and csr figures include the functions pkixutils already covers.

**What a later switch of the CMP suite has to cut** (for your later step; nothing here is done now): 44
`isinstance(..., CMPCertificate)` checks; 31 type aliases used in 51 files; 38 failinfo exception classes used
in 50 files; 73 hard-coded `data/...` paths; `robot` imports in 37 modules; three import cycles among
`certbuildutils`, `compareutils`, `utils`; six production files that import from `unit_tests`.

The complete per-function reports, with every caller count, every defect and every unsettled detail, are in
the workflow journals of this session and go into `docs/LAYOUT.md` in full.

### 4.9 Open issues and open pull requests the packages must take over

Source: `OPEN_ISSUES.md` of the CMP suite (read in full on 2026-11-30) and the upstream pull requests it names.
The rule stays: a defect in code that a shared package has or gets is corrected in the package, with a test;
the CMP copy is left alone. "Fix exists" names the branch that holds a written fix and its test, which is the
source for the port. ESP = branch `extract-shared-packages` (contained in `origin/use-pkixutils-cms`); SC =
branch `shared-crypto` (local).

**`cryptoutils_py`** (2 entries)

| Issue | What the package must do | Fix exists |
|---|---|---|
| CMP-047 | DHBasedMac keys GMAC and KMAC with the one-way function of the DH result; PasswordBasedMac iterates the one-way function | SC a645d43c, 8097f81a; already right in pkixutils `crypto` |
| CMP-048 | `keyops.check_signature_alg_id_matches_spki`: Ed448 must not pass for an Ed25519 key | SC 1849fc85, 4e728c97 |

**`keyutils_py`** (3 entries, plus the key work below)

| Issue | What the package must do | Fix exists |
|---|---|---|
| CMP-042 | KARI: key-encryption-key length in bits | ESP 2ce12af8; `algorithm-provider` `_kari.py` with `tests/test_kari.py` |
| CMP-045 | KARI: the KDF hash comes from the AlgorithmIdentifier, not fixed SHA-256 | SC 88ae113b, 0c3b5606 |
| CMP-046 | 71 host-crypto differences (RSA-KEM, PSS, SHAKE-PSS, PBKDF2, HKDF with SHA-3, ECMQV, SLH-DSA OIDs): one implementation | SC b74d2e6e |
| CMP-115, 154, 146, 116 | keyutils-py as the owner of LMS/HSS, FrodoKEM and the composites; HSS key save and load; the migration branches of the CMP suite | migration branches exist; waits for your decision DEC-03 |

**`pkixutils`** (21 entries)

| Module | Issues (high ones in bold) | Fix exists |
|---|---|---|
| `x509` | **CMP-036** `is_ca_cert` · CMP-038 migration key usage · CMP-039 authority key identifier compared the wrong way (`_validate_key_identifiers`, certutils:2366; added to `_extensions`) · CMP-050, 051 names: RFC 4514 parsing, order, multi-valued RDNs · CMP-052 empty GeneralName values · CMP-054 lookups · CMP-055 authority key identifier takes the CA's issuer · CMP-143 a time without "Z" · **CMP-026** builders must reject unknown argument names | ESP fe7c9ab4 (036), c700df0b (038), 6564e04b (026, part) |
| `csr` | CMP-053 one extensionRequest attribute; arguments not changed | no |
| `crl` | CMP-034 distribution point name as directoryName (waits for DEC-09) | no |
| `cms` | **CMP-044** SignedData signed over the signed attributes | already right in pkixutils `cms` |
| `crmf` | **CMP-025** every POP is verified (new verifier) · CMP-032 a wrong key type is a POP error · CMP-033 one POP decision · CMP-041 | ESP 2b56ade8, c419d92e (025), a530242c, 2e6475de (041) |
| (not ported) hybrid | CMP-030 stays a CMP pull request, because the hybrid code stays in the CMP suite | ESP dee6b91a (030) |

**`pkixca`** (7 entries): **CMP-003** one store for CRL and key check (ESP dc25afcd, b66dd6a0, 5b6c5d14) ·
CMP-004 OCSP answers "unknown" and compares issuer hashes (ESP cac07ed2, part) · CMP-023 no import from
`unit_tests` (ESP 937959f3) · CMP-037 path length rules (ESP fa8da1ad) · CMP-049 the certificate is signed with
the requested hash · CMP-141 revocation date in UTC · CMP-017 a wrong keyUsage is refused or reported as
MODIFIED (`_ensure_key_usage`, ca_ra_utils:4494, joins `validate_cert_template`).

**`x509verbose`**: CMP-043 (`modify_random_str`, ESP 96009416), CMP-077 key-usage vectors (branch
`worktree-key-usage-fuzz`). **`pkix_devtools.oracles`**: CMP-040 one temporary directory per call (ESP
35cd7b53, c13e06f3), CMP-056 clean-up.

**Open upstream pull requests whose logic the ports must carry.** By your decision of 2026-11-30 the approved
ones are ported in their approved state, from the commit the approval names (#84 at 96f296a1, #86 at 06913118,
#87 at 65d5706f, #116 at 7ea6fddf), without waiting for the upstream merge:

| PR | What it changes | Lands in |
|---|---|---|
| #84, #86, #87 (approved) | names in CertTemplate and oldCertId keep their RDN order; the key-update template takes the certificate's subject | `crmf` (`prepare_cert_template`, `prepare_old_cert_id_control`), `x509._names` |
| #116 (approved) | `is_bit_set` no longer depends on the order of names | `pkixutils.asn1` |
| #112 (in discussion) | the common name when a subject has several | `x509._names` (`get_common_name_from_str`) |
| #32 (mergeable) | OpenSSL 3.5 verifies post-quantum chains | `pkix_devtools.oracles` (same function as CMP-040) |
| #96 (comment) | NULL or absent parameters of the PasswordBasedMac one-way function | `cryptoutils_py.pkix_macs` |
| #92 (awaiting change) | revocation check when a certificate names no CRL or OCSP source | stays in the CMP suite; uses the oracles |

**Where the issue list and this layout disagree, and what I decided:**
- The list routes the OpenSSL and name-mutation entries (CMP-040, 056, 043) to pkixutils; here they go to
  `pkix_devtools` and `x509verbose`, because pkixutils runs no subprocess and holds no value fuzzing.
- The KEM-based MAC builders are ported to
  `cryptoutils_py`, following your rule that every MAC lives there.
- CMP-117 moves certificate discovery to draft -06; the port goes to -06 directly.
- CMP-152 and CMP-157 (CMP and sector profiles) and the branch `UpdateMinimal2` (`profile_config.py`) overlap
  `cryptoutils_py.profile`. One mechanism: the `Profile`; those entries then only define profiles.
- CMP-142 has a fix branch for a function with no caller; it is not ported.
- CMP-150 (RFC 9883) would add a statement builder to `pkixutils.csr`; it is not part of this layout yet.

**Decisions of yours that block a package:** DEC-02 (the seven upstream pull requests: merge first, or repeat
the change in the package), DEC-03 (how the migration branches go upstream), DEC-04 (key-usage vectors), DEC-06
(one extension policy for CSR and CertTemplate), DEC-09 (distribution point name), DEC-10 (key identifier
checks), DEC-11 (dependency pins).

## 5. Vocabulary

To be saved as `GLOSSARY.md` after approval.

| Term | Meaning | Avoid |
|---|---|---|
| Keyless algorithm | Takes only bytes, OIDs or AlgorithmIdentifiers; no key object | "crypto function" |
| Key wrapper | A thin function in `cryptoutils_py.keyops` that calls `keyutils_py` for one key operation | "key wrap" |
| Key wrap | Encrypting a key with another key (AES key wrap, PWRI-KEK); a keyless algorithm | "key wrapper" |
| Key operation | Takes or returns a key object, or depends on a key type | |
| Algorithm Profile | A named allow-list of algorithm OIDs per kind; receivers check it, builders do not | "policy" |
| Issuing Profile | What one kind of certificate looks like at the CA: allowed keys, validity, extensions, key usage, CA flag, Algorithm Profile. Selected by name | "policy", "CMP profile" |
| CMP profile | The suite-level choice of CMP rules (for example Lightweight CMP header rules); stays in the CMP suite | "Issuing Profile" |
| Policy | The old name of the single Issuing Profile in pkixca; kept as an alias | |
| Refusal | The CA's reason to reject a request: a stable code, the RFC section, a message | "failinfo" as the general word |
| Failinfo | The CMP name of one column of the failure table | |
| Result | The outcome of a CA request: status, certificate, refusal, modifications | |
| MODIFIED | The CA issued, but changed something that was requested | "granted with mods" outside CMP |
| Revocation database | The store's record of revoked certificates (`RevokedEntryList`) | |
| Key-update database | The store's record of which certificate replaced which (`UpdateCertDB`) | |
| Front end | Protocol code that takes a request out of its message, calls the CA and maps the Result | "the CA" for a mock server |
| Prepare function | `prepare_*`: returns a pyasn1 value, signs nothing | |
| Build function | `build_*`: returns the complete, signed structure | |
| Negative option | Keyword-only, off by default; the result still decodes and is wrong in one named way | "fuzzing" |
| Value fuzzing | Values that are random or may not decode; lives in x509verbose | |
| Scenario | One value variant, the expected verdict and the deciding RFC sentence | "test vector" |
| Carrier | A function that puts a scenario value into a protocol request | |
| Oracle | Another implementation that judges a structure; it never builds a message | |
| Port | Copy a CMP function into a shared package with its name and arguments, fixed and tested | "move" |
| Switch | The later step where the CMP suite imports the shared function and deletes its copy (yours) | |
| Owner | The one package that holds a duty | |

## 6. Order of work

**Pin chain and release order:** keyutils-py repo, then pkixutils, then pkixca and x509verbose, then the suites.

**What already waits to be merged** (measured; it comes before any port):

| Branch | Size | At 400 lines per PR |
|---|---|---|
| keyutils `pkix-crypto-api` | 67 commits, 15,050 inserted lines | about 36 PRs |
| pkixutils `csr-negative` (main is an empty template) | 127 commits, 18,856 lines (5,638 source, 12,373 tests) | about 47 PRs |
| x509-fuzzing `rf-keywords-key-usage` | 251 files, 37,271 inserted lines | re-cut by feature |

Whether these land as verified branch merges or are re-cut into small PRs is your call, to be made at step 0.
My recommendation: merge pkixutils `csr-negative` as it is (it passed its gates and was reviewed in parts), and
re-cut keyutils `pkix-crypto-api` by file, because its keyless files move into `cryptoutils_py` anyway and 79%
of it is new files. The new work below is planned in small PRs either way. Sizes are estimates without tests; every port
also needs tests against another implementation in both directions, which roughly doubles the lines.

| Step | Repo | Content | PRs |
|---|---|---|---|
| 0 | all | **Land what waits (your decision of 2026-11-30: nothing new is ported before this).** Commit 533edf6 is pinned by pkixutils, pkixca and the EST suite, and is on no branch any more; it needs a branch so it cannot disappear. pkixutils `csr-negative` is merged to `main` as it is. keyutils `pkix-crypto-api` is re-cut by file: its keyless files land directly in `cryptoutils_py` (step 1), the rest in `keyutils_py` (step 2). Then the pins converge. | merges |
| 1 | keyutils-py | **`cryptoutils_py`, keyless line** (new files, off main): skeleton with exceptions, asn1utils, hashes, the boundary rule and the `sys.modules` test; primitives; rows and AlgorithmIdentifier builders; mechanisms per kind; the Profile with `LWCMP` and `LWCMP_PQC`; PasswordBasedMac, DHBasedMac and PWRI-KEK taken over from pkixutils with their tests; the KEM-based MAC and the CMP-named builders | about 16 |
| 2 | keyutils-py | **`keyutils_py`, keyed line:** the rest of `pkix-crypto-api`; then `cryptoutils_py.keyops` with the keyed half of `pkixutils.crypto` and its tests; `recipients` from algorithm-provider; the missing APIs of section 4.2; key classes call the shared primitives; JOSE (independent) | about 33 |
| 3 | keyutils-py (pkix-devtools) | Allow-list mode for the import-boundary check; a check that pins converge; `oracles`; `lint` | about 6 |
| 4 | pkixutils | Structure test understands packages; `crypto` becomes re-exports and the modules import `cryptoutils_py` (after steps 1 and 2); `x509` and `csr` become packages (moves only). Then the ports: asn1 helpers, x509 additions, chain and compare, crl, crmf, cms_enveloped, crmf_enveloped | about 30 |
| 5 | pkixca | Split of `__init__`; the store with revoke, CRL and OCSP first (after crl); then `Result` with `MODIFIED` and `FAILURES`; `IssuingProfile` dataclasses, YAML loading and the command line; `validate_cert_template` (after crmf); CRL and OCSP output (after crl) | about 12 |
| 6 | x509verbose | Rename and one import root; duplicates dropped; `Scenario` and carriers; the factories of the unmerged branch re-cut onto pkixutils | about 10 |
| each slice | CMP suite | A thin switch on a CMP branch (not merged, your decision of 2026-11-30): the ported functions are imported from the shared package through small wrappers, and the mock-CA baseline runs against them. The slice counts as done only when that baseline is unchanged. The real switch and the deletion of the copies stay yours | one branch |

Steps 1 and 2 are the re-cut of `pkix-crypto-api` and so belong to step 0's landing. Step 3 can run beside
them. The ports of step 4 start when pkixutils `main` holds `csr-negative` and steps 1 and 2 are merged.

**This is the master plan.** It holds the big picture: the packages, who owns what, the decisions and the
order. It is not implemented directly. It is broken down into one sub-plan per repository, and each sub-plan
into tasks (one task is one pull request) and subtasks (the steps inside it).

| Sub-plan | Repository | Scope | Depends on |
|---|---|---|---|
| P0 Landing | all | branch for commit 533edf6; pkixutils `csr-negative` merged to `main`; pins converge | nothing |
| P1 Crypto and keys | keyutils-py | the re-cut of `pkix-crypto-api`: `cryptoutils_py` keyless modules, `keyops`, `keyutils_py`, `recipients`, the missing APIs, the issue fixes of section 4.9 | P0 |
| P2 Tooling | keyutils-py (pkix-devtools) | boundary check with allow-lists, pin convergence check, `oracles`, `lint` | nothing |
| P3 Structures | pkixutils-py | structure test, `crypto` to re-exports, `x509` and `csr` as packages; the ports by slice: asn1 helpers, x509, crl, crmf, cms_enveloped, crmf_enveloped; the issue fixes of section 4.9 | P0, P1 |
| P4 CA | pkixca-py | store with revoke, CRL, OCSP; `Result` and `MODIFIED`; Issuing Profiles, YAML, command line; CertTemplate input | P3 (crl, crmf) |
| P5 Negative values | x509verbose-testing | rename, one import root, duplicates dropped, `Scenario`, carriers, factories on pkixutils | P3 |
| P6 CMP gate | cmp-test-suite (branch) | the thin switch per slice and the baseline run; the hybrid fixes that stay CMP pull requests | each slice of P1, P3, P4 |

Each sub-plan states for every task: the goal, the files, the source (CMP function with file and line, or the
branch that holds a written fix), the subtasks (failing test first, implementation, interop check, gates),
the acceptance commands, the size against the review budget, and what it depends on. The sub-plans live
outside the implementers' worktrees, in `~/.claude/plans/pkix-layout/`, with this master plan beside them.

**What happens on approval** (your instruction of 2026-11-30: only the `cryptoutils_py` breakdown, its
implementation as far as it can go now, and the GitHub issues):

1. Create the GitHub issues of section 6.2 on `Guiliano99/keyutils-py`.
2. Implement the tasks of section 6.1 in a new keyutils-py worktree off `origin/main`, branch `cryptoutils`,
   one local commit per task. Sonnet agents implement, I verify every task and re-run the gates myself.
3. Record the decisions in memory and remove the reminder line that fell due on 2026-11-29.
4. Report after each group (A to F). Nothing is pushed and no pull request is opened without your word.

The other sub-plans (P0, P2 to P6) and the layout documents are written later, when you ask for them.

### 6.1 Sub-plan `cryptoutils_py`: tasks and subtasks

**Ground rules for every task**
- One task is one commit and later one pull request, at most about 400 changed lines and 10 files, tests
  included. Generated files are separate tasks.
- Subtasks are always the same four, so they are not repeated in the table: (1) write or bring over the test and
  see it fail; (2) add the code; (3) make `keyutils_py` import the moved names from `cryptoutils_py`, so there is
  one owner and every old import path keeps working; (4) run the checks.
- **The checks of every task** (the commands of CI on `main`, extended to the new package in task A1):
  `python -m unittest discover -s tests` · `ruff check` · `ruff format --check` · `pylint --fail-under=9.4
  keyutils_py cryptoutils_py` · `pyright` · `reuse lint` · the isolation test of A1. A task is done when all pass
  and the set of failing tests equals the stored liboqs baseline.
- Sources: **main** = keyutils `origin/main`; **P** = keyutils `origin/pkix-crypto-api`; **A** =
  `algorithm-provider`; **PX** = pkixutils `origin/csr-negative`; **CMP** = the CMP suite. Code is copied from
  the named file and lines, not rewritten.

**Group A: foundation** (in this order; everything else builds on it)

| Task | Content and source | Proves it works | Size |
|---|---|---|---|
| A1 Package skeleton | `cryptoutils_py/__init__.py`; `pyproject.toml` lists the package; ruff, pylint, pyright, codespell, REUSE and the CI workflow cover it; `tests/cryptoutils/` | new isolation test: in a fresh interpreter, `import cryptoutils_py` leaves `keyutils_py` out of `sys.modules`; a second test reads every file of the package and fails on an import of `keyutils_py`, `oqs`, `pyhsslms`, `tinyec` or `robot`; the built wheel contains both packages | 150 |
| A2 Exceptions | `CryptoError`, `BadAlg`, `BadAsn1Data` (main `exceptions.py`), `BadAlgParams`, `IntegrityError` (P). `keyutils_py.exceptions` imports them; `KeyUtilsError = CryptoError` | `except KeyUtilsError` still catches `BadAlg`; the classes are the same objects from both packages | 150 |
| A3 ASN.1 helpers | `encode_to_der`, `try_decode_pyasn1`, `prepare_bit_string`, `get_asn1_bytes_value` (main `asn1utils.py`), `decode_pem_string` (main `utils.py`) | existing tests unchanged; round trip and trailing-data tests | 200 |
| A4 Hash registry | the registry, `sha_alg_name_to_oid`, `compute_hash`, `hash_name_to_instance`, plain `get_hash_from_oid`, the SHA tables (P `oids.py:250-314`, :546-550). keyutils keeps the pre-hash wrapper | `tests/test_hash_registry.py` of P (11 tests); one published test vector per hash | 350 |
| A5 SHAKE and strength | `FixedSHAKE128`, `FixedSHAKE256` (main `data_objects.py`), `HASH_ALG_TO_STRENGTH` (main `security.py:38`) | RSASSA-PSS-SHAKE tests of main unchanged; table test | 150 |

**Group B: primitives** (P `primitives.py`, 254 lines; `tests/test_primitives.py`, 44 tests; the three can run side by side after A)

| Task | Content | Proves it works | Size |
|---|---|---|---|
| B1 KDF primitives | `hkdf`, `kdf2`, `kdf3`, `pbkdf2` | the KDF tests of P; RFC 5869 and RFC 6070 vectors | 300 |
| B2 MAC primitives | `hmac_digest`, `kmac`, `gmac` | the MAC tests of P; RFC 4231 vectors | 300 |
| B3 Wrap and cipher primitives | `aes_kw_*`, `aes_kwp_*`, `aes_cbc_*` (with the no-padding pair), `aes_gcm_*`, `random_bytes` | the cipher tests of P; RFC 3394 and RFC 5649 vectors | 350 |

**Group C: rows and AlgorithmIdentifiers** (after A)

| Task | Content | Proves it works | Size |
|---|---|---|---|
| C1 Algorithm rows | `rows.py` from P `_algs.py` (244 lines): row types, tables and indexes for KDF, MAC, wrap, content, key transport, key agreement; the keyless OID tables of P `oids.py:543-641` | `tests/test_alg_tables.py` of P (15 tests); every OID equals its pyasn1-alt-modules constant | 400 |
| C2 `list_algorithms` | the keyless kinds, plus the new kind "hash"; `keyutils_py.algorithms` keeps "sig" and hands the rest down | one test per kind; an unknown kind raises | 150 |
| C3 Generated table | the golden table file for the rows | generated; the test compares | generated |
| C4 Generic builders | `prepare_alg_id`, `prepare_hash_alg_id`, `prepare_mgf1_alg_id`, `decode_alg_id_parameters` (P `keyutils.py:334-461`) | DER equals OpenSSL's for SHA-256 and MGF1 | 250 |
| C5 `make_alg_id`, KDF and MAC families | P `mechanisms.py:618-726` | half of `tests/test_make_alg_id.py` of P | 350 |
| C6 `make_alg_id`, wrap, content, key transport | P `mechanisms.py:728-831` | the other half of that test file | 350 |

**Group D: mechanisms** (AlgorithmIdentifier in, bytes out; after B and C)

| Task | Content (P `mechanisms.py`) | Proves it works | Size |
|---|---|---|---|
| D1 Shared checks, HKDF, KDF2, KDF3 | :110-197, :251-263, `kdf_derive` | the matching tests of `tests/test_kdf_derive.py` | 350 |
| D2 PBKDF2 and its work limit | :204-250, :265-276, `MAX_PBKDF2_ITERATIONS` moves here (cut 1) | the PBKDF2 tests of that file | 300 |
| D3 HMAC and KMAC | :324-355, `compute_mac`, `mac_key_length` | first half of `tests/test_mac.py` | 350 |
| D4 GMAC, PBMAC1, `verify_mac` | :357-455, SHA-1 only with `allow_sha1=True` | second half of `tests/test_mac.py`; constant-time compare | 350 |
| D5 Key wrap | :465-525 `wrap_cek`, `unwrap_cek`, `wrap_key_length` | `tests/test_key_wrap.py` (13 tests) | 300 |
| D6 Content encryption | :527-616 `encrypt_content`, `decrypt_content`, `Encrypted` | `tests/test_content_encryption.py` (22 tests); OpenSSL decrypts ours and we decrypt OpenSSL's | 400 |
| D7 Limits | the limit constants and `tests/test_mechanism_limits.py` (18 tests) | that file | 300 |

**Group E: the Profile** (after C1; side by side with D)

| Task | Content | Proves it works | Size |
|---|---|---|---|
| E1 `Profile` | the frozen dataclass with ten kinds, `allows`, `check`, `check_alg_id` (also nested identifiers), `replace`, `outside`; `ProfileViolation`; `ALL` | `None` means unrestricted; a violation names the profile, the kind, the OID and the RFC section; a nested PRF outside the profile is refused | 350 |
| E2 `LWCMP` | the sets of section 4.1 with their RFC 9481 sections; every OID from a pyasn1-alt-modules constant | one test per kind against the lists of RFC 9481 | 250 |
| E3 `LWCMP_PQC` | the default of section 4.1, with the lines for you to adjust marked | allows ML-DSA and ML-KEM, refuses RSA, ECDSA and key transport; `outside` returns the algorithms a negative test can use | 150 |

**Group F: the PKIX MACs** (after D; the source is pkixutils `crypto.py`, whose tests come along)

| Task | Content | Proves it works | Size |
|---|---|---|---|
| F1 PasswordBasedMac | PX `crypto.py:269-312`, the limits :128-131, a MAC row | the PX tests; OpenSSL accepts ours and we accept OpenSSL's (`openssl cmp`) | 400 |
| F2 DHBasedMac | PX `crypto.py:313-364`, a MAC row | the PX tests with their known answers | 300 |
| F3 PWRI key wrap | id-alg-PWRI-KEK (PX `crypto.py:433-545`), `prepare_pwri_kek_alg_id`, `pwri_derive_kek` (A `mechanisms.py:827`), a wrap row | the PX tests; `openssl cms -pwri_password` in both directions | 400 |
| F4 KEM-based MAC | new, after RFC 9810 with the `rfc9810` classes (the logic of CMP `protectionutils.py:2108`): `compute_kem_based_mac_from_alg_id`, `prepare_kem_other_info`, a MAC row | DER of the KemOtherInfo equals a hand-checked encoding; self-consistency. No second implementation is known to me, so this one is marked as checked one way only | 350 |
| F5 MAC builders by name | `prepare_password_based_mac_parameters`, `prepare_dh_based_mac_params`, `prepare_dh_based_mac_alg_id`, `prepare_kem_based_mac_alg_id`, `prepare_pbmac1_parameters` (CMP `prepare_alg_ids.py`), as thin calls of `make_alg_id`, taking bytes and OIDs | each equals the `make_alg_id` result | 300 |
| F6 KDF, HMAC, KMAC, GMAC, wrap builders by name | `prepare_pbkdf2_alg_id`, `prepare_kdf_alg_id`, `prepare_wrap_alg_id`, `prepare_hmac_alg_id`, `prepare_kmac_alg_id`, `prepare_aes_gmac_prot_alg_id`, without the options that write random bytes | each equals the `make_alg_id` result | 300 |

That is 30 tasks, about 8,500 lines with tests. A to E need nothing but keyutils `main` and the files of P.

**What cannot be implemented yet, and why**

| Not yet | Waits for |
|---|---|
| `cryptoutils_py.keyops` (the key wrappers) | the keyed functions of P on `main` (`load_public_key_from_spki`, `check_consistency_sig_alg_id_and_spki`, explicit keywords of `sign_data`); it is the next sub-plan |
| removing the code from `pkixutils.crypto` | pkixutils `csr-negative` on `main`, and a keyutils commit that pkixutils can pin |
| key classes calling the shared primitives | the keyed line of P |
| a second implementation for the KEM-based MAC | Bouncy Castle or OpenSSL support, to be checked |

### 6.2 GitHub issues to create on `Guiliano99/keyutils-py`

The repository is public and has no open issue. The texts are therefore written in terms of the RFCs and of
this repository only: no issue number of the CMP suite's list, no detail of a defect found there, nothing from
a private repository. Labels are the ones the repository has. Your token cannot read GitHub Projects, so the
issues go to the repository's issue list; adding them to a project board needs `gh auth refresh -s project`.

**To add** (label `enhancement`)

| # | Title | Content in one line |
|---|---|---|
| 1 | Add the `cryptoutils_py` package for algorithms without keys | tracking issue; lists the groups A to F as a checklist |
| 2 | One hash registry | name, OID and hash object in one table; `list_algorithms("hash")` |
| 3 | Bytes-level primitives in `cryptoutils_py.primitives` | KDF, MAC, key wrap, cipher |
| 4 | Algorithm rows and `list_algorithms` for key transport and key agreement | rows as data, without key objects |
| 5 | AlgorithmIdentifier builders in `cryptoutils_py.alg_ids` | `make_alg_id` and the builders by name |
| 6 | Mechanisms: `kdf_derive`, `compute_mac`, `verify_mac`, `wrap_cek`, `encrypt_content` | AlgorithmIdentifier in, bytes out |
| 7 | Algorithm Profile with `ALL`, `LWCMP` (RFC 9481) and `LWCMP_PQC` | allow-lists per kind; receivers check |
| 8 | PasswordBasedMac and DHBasedMac (RFC 9810, RFC 4211) | as MAC rows behind `compute_mac` |
| 9 | id-alg-PWRI-KEK key wrap and PWRI key derivation (RFC 3211, RFC 9481) | as a wrap row behind `wrap_cek` |
| 10 | KEM-based MAC (RFC 9810 Section 5.1.3.4) | with the `rfc9810` classes; needs a second implementation to check against |
| 11 | `cryptoutils_py.keyops`: thin key wrappers | sign, verify, load, SPKI, recipients; the only module that may import `keyutils_py` |
| 12 | Key predicates and narrowing checks | `is_kem_public_key`, `is_kem_private_key`, `is_private_key`, the `ensure_is_*` functions |
| 13 | Key helpers that consumers lack | `prepare_one_asymmetric_key`, `generate_different_public_key`, `private_key_to_private_numbers`, comparing keys including hybrid halves |
| 14 | Stateful hash-based signatures: index of a signature, NIST-approved parameter sets | `get_pq_stateful_sig_index_from_sig`, `is_nist_approved_xmss`, `is_nist_approved_xmssmt` |
| 15 | `list_algorithms("kem")` and `("public_key")`, `oids_for_names`, `require_key`, `key_capabilities` | what a Profile and key-usage rules need from keys |
| 16 | Export `subject_public_key_info_from_pubkey`, `generate_key_based_on_alg_id`, `prepare_rsa_pss_alg_id` at top level | they exist but are not in `__all__` |
| 17 | Recipient key derivation for CMS KARI and KEMRI in `keyutils_py.recipients` | from the branch `algorithm-provider`; key-encryption-key length in bits; KDF hash taken from the AlgorithmIdentifier |

**To correct** (label `bug`)

| # | Title | Content in one line |
|---|---|---|
| 20 | A signature algorithm must match the key's algorithm exactly | Ed448 must not pass for an Ed25519 key |
| 21 | PasswordBasedMac: NULL and absent parameters of the one-way function | accept what RFC 9810 allows, refuse the rest |

**To remove or clean up** (label `enhancement`; the title starts with "Clean up:")

| # | Title | Content in one line |
|---|---|---|
| 22 | Clean up: one hash table instead of five | `primitives._HASHES`, `mechanisms._HASHES_WITH_NULL`, `keyutils._HASH_NAMES_WITH_NULL`, `security.HASH_ALG_TO_STRENGTH`, `fips/_fips_utils` |
| 23 | Clean up: key classes call the shared primitives | the direct `cryptography` calls in `keys/kem_mechanism.py`, `composite_kem.py`, `xwing.py`, `chempat_key.py`, `composite_sig.py`, `trad_keys.py`, `key_pyasn1_utils.py`, `serialize_utils.py` |
| 24 | Clean up: remove the unused CMS algorithm mapping | `CmsAlgorithmMapping` and six names without a caller in `cms_algs.py`; the Profile replaces them |
| 25 | Clean up: use the `rfc9881` and `rfc9935` private-key classes | the hand-written ML-DSA and ML-KEM classes in `data_objects.py` duplicate them |
| 26 | Clean up: `keyutils_py/__init__` imports all key code | so no part of the package can be imported alone; note for the later split into two distributions |
| 27 | Clean up: end date for the re-exports from `keyutils_py` | the keyless names stay importable from `keyutils_py` for one release, then only from `cryptoutils_py` |
| 28 | Give the pinned commit 533edf6 a branch | consumers pin it and no branch holds it |
| 29 | Import-boundary check: allow-lists and relative imports | the check knows deny-lists only and skips relative imports |

Issues 12 to 17, 20 and 23 to 26 concern `keyutils_py`; they are created now so that the list is complete,
and are worked on in the next sub-plan.

**Places where your knowledge decides the content** (I write a working default and mark the spot):
- the OID sets of `LWCMP_PQC` in `cryptoutils_py/profile.py` (about ten lines);
- the rows of `pkixca.FAILURES` (which failinfo a refusal code maps to).

## 7. Verification

- **This plan:** a coverage check ran over the function map: every function the inventories classified as
  movable must appear exactly once (as a port, as already covered, as dead code, or as staying in CMP), and
  two checkers read the ported functions for calls that would go upward. I applied their findings to
  section 4 by hand, because the automatic repair step was cut off twice by the end of a session. What that
  means: the placements are checked, but section 4 as written has not had a second independent pass. The
  first task after approval repeats the coverage check on `docs/LAYOUT.md`.
- **Corrections that came out of the checks:** a fifth cut in keyutils; two functions changed owner
  (`validate_migration_certificate_key_usage` to pkixutils, `prepare_distribution_point_name_gen_name` back to
  the CMP suite); `manipulate_first_byte` has one owner (keyutils); options that write random bytes
  are not ported.
- **The `cryptoutils_py` skeleton:** the new test that `import cryptoutils_py` leaves `keyutils_py` out of
  `sys.modules` (it also guards the `keyops` rule: the package itself must never import that submodule); `check-import-boundaries`; the keyutils unit tests with the failing set equal to the stored
  liboqs baseline (`csr-gates/ku_gate.sh`); `make verify`. The pkixutils suite gates (`csr-gates/gates2.sh`,
  OCSP and CMS suites) must give identical results, because every old import path still works.
- **Every slice:** the CMP mock-CA baseline (250 passed, 0 failed, 5 skipped against the mock CA, and the
  verbose suites) on a CMP branch that imports the ported functions from the shared package.
- **Before a mock server may rely on a builder or reader** (your condition of 2026-11-30 for one shared CA):
  it has passed the check against OpenSSL or Bouncy Castle in both directions. A mock and a test that share
  one library cannot catch that library's misreading of an RFC; only the second implementation can.
- **Every later port PR:** unit tests in given-when-then form; interoperability in both directions with
  OpenSSL 3.5 or newer (and Bouncy Castle where OpenSSL lacks the structure); the pkixutils structure test
  (layers, public names, negative options); the suite gates unchanged.
- **The CMP suite:** `git status` there shows no change from this work.

## 8. Open risks

1. **The backlog is larger than the new work looks.** About 83 PRs of existing branches come before the first
   port if they are re-cut.
2. **No pin-level isolation yet** (section 2, limit 1).
3. **New code under a port rule.** The CMP suite has no pyasn1 CRL builder and no proof-of-possession verifier
   that works without a PKIMessage. `build_crl` and a CertReqMsg-level POP verifier are new code and are marked
   so in section 4.
4. **CMP failinfo can hold several values for one check**, so a cell of `FAILURES` may hold more than one name.
5. **Three places rule on key types:** `Profile.public_key`, `Policy.key_types` and the key-usage table. The
   CA checks all three; a test keeps them consistent. Merging them is left for later.
6. **Enforcement gaps today:** the boundary checker skips relative imports and only knows deny-lists, and
   nothing checks that pins converge. Step 3 closes both.
7. **The oracles change their arguments** from pyasn1 objects to bytes, and `validate_ocsp_status_openssl`
   reaches the network. pkix-devtools also becomes a runtime dependency of the suites and lives on a side
   branch today.
8. **Two copies for longer.** Hybrid code and the dotted-path readers stay in the CMP suite, so the suite keeps
   importing a mix of shared and local code until a second consumer appears.
9. **Stateful signature state** in the CA needs two functions keyutils does not have yet (section 4.2).
10. **Not checked (no network):** nothing in this plan depends on how uv resolves a second distribution,
    because D1 avoids one.
11. **Two packages that depend on each other.** `keyutils_py` imports the keyless modules of `cryptoutils_py`,
    and `cryptoutils_py.keyops` imports `keyutils_py`. It works only while the package's `__init__` leaves
    `keyops` alone; one careless import there breaks every consumer at import time. The test and the boundary
    rule of D1 exist for this.
12. **Same function names in two libraries.** `keyops` and `keyutils_py` both export `sign_with_alg_id`,
    `generate_key` and others. A Robot suite must load one of them for such a name, never both.
