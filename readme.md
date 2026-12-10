<!--
SPDX-FileCopyrightText: Copyright 2024 Siemens AG

SPDX-License-Identifier: Apache-2.0
-->

# Overview
The CMP test suite is a tool for verifying implementations of the Certificate Management Protocol (CMP). It generates
CMP requests, sends them to the server and checks if responses match expectations. The results are logged in a report,
which includes all the transmitted and received messages in base64 and in human-readable form.

Test cases are written in a domain-specific language (DSL) tailored for PKI and X509 certificate parsing. The provided
test scenarios evaluate *server* implementations of CMP [RFC 9810](https://datatracker.ietf.org/doc/rfc9810/) and the CMP lightweight profile [RFC 9483](https://datatracker.ietf.org/doc/html/rfc9483).

Several usage scenarios are possible:
- Run it "as is" and check whether your CMP server conforms to the specification.
- Adapt the test suite to your needs, by writing test scenarios using the provided DSL.

What makes this test suite unique is the high-level notation it is written in, making the reports and test scenarios
readable not only to software engineers, but also to PKI experts without programming experience. Another key benefit is
the emphasis on replicability - a test report is sufficient for someone to understand exactly what was transmitted to
the server and how the responses were processed.

These instructions assume a Debian-based Linux system, but it is designed to be used with other platforms as well. Occasionally, additional Windows commands are provided.


The [contribution guidelines](CONTRIBUTING.md) explain how to contribute to the project.

# Quick start with Docker
On a system where [Docker is available](https://docs.docker.com/engine/install/), the easiest way to run the test suite is `docker run --rm -it ghcr.io/siemens/cmp-test`. This will invoke a smoke test just to confirm that the basics are in place. Add `--help` to learn about what other commands are available.

To run a minimal test against an actual CA, try `docker run --rm -it ghcr.io/siemens/cmp-test --minimal http://example.com --ephemeral` (replace the URL with your CMP endpoint).

A thorough evaluation that covers all the features of CMP requires a configuration file, where you specify preshared passwords, keys, algorithms to use, etc. (see `--customconfig` for details).

# Advanced usage
While the Docker-based approach makes it easy to get started, it essentially treats the test suite as a black box. However, if you want to customize, extend or debug it, it is necessary to dive deeper and understand how it works "under the hood".


## Configuration
Create a Python virtual environment and install the dependencies as follows:

1. Create a virtual environment: `python3 -m venv venv-cmp-tests`
   - If you use WSL 2.0, run `apt install libpython3-dev python3-venv` if the command above fails.
2. Activate the environment:
   - on Linux or cygwin: `source venv-cmp-tests/bin/activate`
   - on Windows with Powershell: `.\venv-cmp-tests\Scripts\Activate.ps1`
3. Install the dependencies:
   - `pip install uv`
   - `uv sync`
4. (Optional) Install the pq dependencies (after installing `libssl-dev, cmake`): `uv sync --extra pq`
5. (Optional) Install the development dependencies: `uv sync --all-extras`


## Usage

1. Activate the virtual environment.
2. Navigate into the test suite: `cd cmp-test-suite`.
3. Adjust the settings in the config/local.resource file to match your environment.
   - To run the smoke test, this step is not necessary. 
4. Run the test:
   - Run `robot tests/smoke.robot` to run the smoke test, that checks if everything works so far.
   - Run `robot --variable environment:local tests` to run everything in `tests/` against the `local` environment. 
5. In your directory in the folder of cmp-test-suite you will find `report.html` (see [explanation of the output](output.md)).

### Additional RobotFramework commands
You can run specific tests on specific environments by adjusting command line options. Consider this example:
`robot --outputdir=out --variable environment:cloudpki --include crypto tests`

- `--outputdir=out` - store the results in the `out` directory
- `--variable environment:cloudpki` - use the settings given in the `config/cloudpki.resource` file (replace as needed)
- `--include crypto` - run only the tests that have the `crypto` tag

### CMP profiles

Robot Framework, standalone Python, and the Mock CA read `config/YamlVariables.yaml`
by default. It preserves the existing CMP header sizes and leaves deployment and
algorithm-policy settings at their existing defaults. Use one profile per process,
and leave endpoints and credentials in the existing environment configuration.

To test the Mock CA with a different profile, give **both** processes the same file:

```console
python mock_ca/ca_handler.py --profile-file config/cmp-profile-lwcmp.yaml
robot --pythonpath=. --variable environment:mock_ca --variable CMP_PROFILE_FILE:config/cmp-profile-lwcmp.yaml tests
```

Use an absolute profile file path in Robot when invoking it from another working
directory. When running a single `.robot` file outside the suite directory, add
`Configure Suite CMP Profile` to its suite setup if it does not call `Set Up Test Suite`.
For the container entry point, `--profile lwcmp` selects a shipped preset and
`--profile-file /path/to/profile.yaml` selects a file; `--selftest` passes that
selection to both processes. Invalid selections fail rather than falling back.
The legacy `CMP_PROFILE` name is still accepted by Robot for shipped presets.
The shipped presets are `cmp` (RFC 9810, the default), `lwcmp` (RFC 9483), `gppcmp` (3GPP TS 33.310),
`ertmscmp` (UNISIG SUBSET-146 v4.0.0) and `custom` (your own values). `gppcmp` and `ertmscmp` apply only
the header sizes of their specification, plus the first-message `recipNonce` rule for `gppcmp`;
they do not check its other rules.

To test your own values, edit `config/cmp-profile-custom.yaml` (each field is explained
in the file) and select it with `--profile custom`, or with `CMP_PROFILE_FILE` and
`--profile-file` as above. In a container, mount an edited copy and pass `--profile-file`.

A profile file contains one `CMP_PROFILE_SETTINGS` mapping. `nonce_size` and
`tx_id_size` are generation sizes in **bytes**. Received transactionIDs must have
exactly `tx_id_size` bytes, or at least `min_tx_id_size` bytes if that is set.
`first_msg_recip_nonce` is the rule for the `recipNonce` of a transaction's first message: `absent` (the
default, RFC 9483) leaves it out and has the CA reject it, `zero` (3GPP TS 33.310) sends `nonce_size` zero
bytes and has the CA disregard any value. Tests of the first rule are skipped under the second.
`max_nonce_size` optionally caps accepted nonce lengths; `min_nonce_sec` is a size in bytes, unlike the public
`nonce_sec` validator argument, which stays in **bits**. `lightweight` and
`enforce_rfc9481` select existing behavior; `null` leaves it unchanged. The
on-wire `certProfile` in `generalInfo` is a separate certificate request choice,
not the name of the YAML file or the deployment profile.
`implicit_confirm: false` overrides `ALLOW_IMPLICIT_CONFIRM`, so the tests confirm every certificate
with certConf. `excluded_tags` lists Robot tags of features outside the profile, for example
`[nested, rr]`; the test directories skip every test that carries one and name the reason in the
report. Tags compare like Robot tags: case, spaces and underscores are ignored, `*` and `?` are wildcards.
With make, `profile=<name>` selects a shipped preset for both processes, for example
`make start-mock-ca profile=lwcmp` and `make test-mock-ca profile=lwcmp`.

### Other useful commands
- `make test` - run all the tests, store the results in `out/`, use the `config/local.resource` settings.
- `make testlog` - run all the tests, store the results in subdirectories like `out/2024-01-20_17-45_January-1`, so that
  you can keep track of the history of test runs, instead of overwriting them. This will use the default test environment.
- `make testlog env=cloudpki` - as above, but use the `config/cloudpki.resource` settings.
- `make testlog env=ejbca` - as above, but use the `config/ejbca.resource` settings.
- `make docs` - generate HTML documentation for test suites and available keywords, store in `doc/`.
- `make unittest` - run unit tests that verify the functionality of the library itself.

The [detailed documentation](./doc/index.html) covers test suites and available keywords. 
If the referenced documentation is not available, run `make docs` to generate it.


# Mock CA
To facilitate easy testing and development, this repository includes a [Mock CA](MockCA_readme.md). 
This is a simulated Certificate Authority that runs locally, allowing you to execute the test 
suite without needing access to an external CA infrastructure. It is not a production-ready CA.

## Usage

- Start the server: `make start-mock-ca`, or via docker: `docker run --rm -it ghcr.io/siemens/cmp-test:latest --mockca 5000`.
- Run the test suite against the mock CA: `make test env=mock_ca`.

# Acknowledgments
The development of the CMP test suite was partly funded by the German Federal Ministry of Education and Research
in the project Quoryptan through grant number 16KIS2033.
