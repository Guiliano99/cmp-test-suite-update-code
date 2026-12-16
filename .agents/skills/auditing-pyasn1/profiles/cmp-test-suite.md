# Profile: cmp-test-suite

Use this with `SKILL.md` in the cmp-test-suite repository. The code is in `resources/`, `pq_logic/` and `mock_ca/`.
Commands run from the repository root in `.venv`; `uv sync --all-extras` installs what the checks and the PQ tests
need (the PQ extra also needs `libssl-dev` and `cmake`, see `readme.md`). Activate it for the `make` targets: they
call `python`, `reuse`, `pylint` and the others from `PATH`.

## Helpers to reuse

`resources/asn1utils.py`:

- Read a value: `get_asn1_value(obj, query)`, `get_asn1_value_as_string`, `get_asn1_value_as_number`,
  `get_asn1_value_as_bytes`, `get_asn1_value_as_datetime`, `get_asn1_value_as_der`. The query is a path such as
  `header.sender.directoryName.rdnSequence/0`. Use them instead of new path logic, also for BIT STRING and OCTET
  STRING values. A query for an absent `CHOICE` alternative or a missing `SEQUENCE OF` index creates it and changes
  the object, so check first: `len()` of a `SEQUENCE OF`; `isValue`, then `getName()`, of a `CHOICE`.
  `get_asn1_value_as_bytes` returns `asOctets()`: not for named bits (rule 6).
- Named bits: `get_set_bitstring_names(bitstring)` returns the names of the set bits as one text, for example
  `"digitalSignature, keyEncipherment"`. To test a set of bits, compare it with the expected names. Do not use
  `is_bit_set(bitstring, "a,b", exclusive=...)` for that: with `exclusive=False` it is true if any one of the listed
  bits is set, and with `exclusive=True` it is true if one listed bit is the only bit set, or if the set bits are
  the listed ones, in the order of the named bits, with no space after the comma. With `exclusive=True` it raises
  `ValueError` if every named bit is set, unless the list is all the names, in that order, with no space after the
  comma (measured on a KeyUsage). `asn1_compare_named_values` uses `is_bit_set` for a BIT STRING.
  `asn1_names_to_bitstring(type, "a,b")` builds the BIT STRING.
- Decode: `try_decode_pyasn1(data, asn1_spec)` returns `(decoded, rest)` like the pyasn1 decoder and raises
  `BadAsn1Data` if decoding fails. It does not refuse bytes after the structure: reject a non-empty `rest` yourself
  [31]. For a `PKIMessage`, `parse_pkimessage` (`resources/cmputils.py`) drops the bytes after the structure and
  `try_decode_nested_pkimessage` returns them.
- Encode: `encode_to_der(structure)` is `encoder.encode`, in DER.
- Copy: `copy_name`, `copy_subject_public_key_info`, `copy_validity` and `copy_csr` (`resources/copyasn1utils.py`).

`resources/prepareutils.py`: `prepare_generalized_time(date=None)` and `prepare_utc_time(date=None)`. Both call
`_prepare_date_time_object`, which reads `None` as now in UTC, a `str` with `DateTime.convert_date`, a `float`
with `datetime.fromtimestamp` and a `datetime` as it is, and ends with `replace(microsecond=0)`.

## Times

The protocols are CMP (RFC 9810) and the Lightweight CMP Profile (RFC 9483).

`_prepare_date_time_object` removes the fraction, so a `GeneralizedTime` from it has whole seconds [36]. It does
not convert to UTC. Measured with `TZ=Europe/Berlin`:

- a `datetime` with the offset +02:00 gives `20260102030405+0200`, which the DER encoder refuses [37];
- the `float` 1767319445.9 is 02:04:05 UTC, and gives `20260102030405Z`: the local time with a `Z`;
- a `str` loses its offset: `2026-01-02T03:04:05+02:00` gives `20260102030405Z`. The `str` `now` gives the local
  time with a `Z`.

So pass `None` or a `datetime` in UTC, and do not pass a `float`.

`prepare_validity` (`resources/certbuildutils.py`) does not go through that function. Its default `UTCTime` drops the
microseconds. A `GeneralizedTime` (`before_use_utc=False`, `after_use_utc=False`) keeps them, and the DER encoder then
writes the fraction unchanged (`.123`), changes it without an error (`.005` is written as `.5`, another time) or
refuses it (`.1234`) [46]. So give it whole seconds.

## Tests

- The unit tests are the files `test_*.py` below `unit_tests/`. Many tests of `prepare_*` builders are in files named
  `test_prepare_*.py`, for example `unit_tests/tests_prepare_cert_related_structures/test_prepare_cert_status.py`.
  Others are in files named after the feature, so also search for the builder: `grep -rn 'prepare_<name>' unit_tests`.
- `unit_tests/test_pyasn1_assumption.py` holds the tests of the repository about pyasn1 behaviour. A new claim of
  this skill does not belong there: it belongs in `scripts/check_pyasn1_facts.py`.
- Run all tests with `make unittest`. Run one file with
  `PYTHONPATH=./resources .venv/bin/python -m pytest unit_tests/tests_prepare_cert_related_structures/test_prepare_cert_status.py`.
- The round trip is `encoder.encode`, then `decoder.decode(..., asn1Spec=...)`, then `rest == b""`. The skill
  `prepare-asn1-structure-unit-tests`, if installed, has the checker for it.
- A second reader (rule 10 of `SKILL.md`). Compare the values that a `cryptography` loader reads, not only that it
  loads. A `pkilint` check returns nothing and raises `ValueError` on a finding of the level `WARNING` or higher.
  - a certificate: `x509.load_der_x509_certificate` of `cryptography`, and `validate_certificate_pkilint`
    (`resources/certutils.py`);
  - a CRL: `x509.load_der_x509_crl`, and `validate_crl_pkilint` (`resources/cert_linters_utils.py`);
  - a CSR: `x509.load_der_x509_csr`;
  - an OCSP response: `x509.ocsp.load_der_ocsp_response`, and `validate_ocsp_pkilint`
    (`resources/cert_linters_utils.py`), each with the DER of the `OCSPResponse`.

  The `pkilint` checks decode with pyasn1 too; `cryptography` does not. For a `PKIMessage`, `client_tests/` runs the
  OpenSSL CMP client against the mock CA: OpenSSL reads the responses that the mock CA builds, and the mock CA reads
  the IR and P10CR that OpenSSL builds (an experimental draft, see `client_tests/README.md`). Where no second reader
  applies, the round trip is the test.
- Lint and checks: `make verify` (reuse, ruff, pylint, pyright, codespell).
