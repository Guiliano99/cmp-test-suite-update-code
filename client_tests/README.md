<!--
SPDX-FileCopyrightText: Copyright 2025 Siemens AG

SPDX-License-Identifier: Apache-2.0
-->

This folder contains an experimental draft for test cases of client-side
CMP implementations.

- `basic.robot`: General client tests, laid out like the server-side `tests/basic.robot`.
  They also check the PKIMessages the client puts on the wire.
- `cmp_client_setup.resource`: Variables and keywords shared by the suites above.
- `cmp_wire_utils.py`: Keywords to assert on the captured PKIMessages.
- `certs`: Contains all required certificates for testing.
- `cmp_client.py`: Defines the commands for CMP clients.


## Running Tests

1. Install dependencies:
    ```bash
    pip install uv && uv sync
    ```
2. Start CA server:
   ```bash
   python3 mock_ca/ca_handler.py 
   ```
3. Run tests:
   ```bash
   cd client_tests
   robot --pythonpath ../ --pythonpath . --variable ENVIRONMENT:mock_ca basic.robot
   ```
   Every test enrolls its own key under a unique name, so the suites can run again against the same Mock CA.
## Add Custom Client
1. Select the client with the `CMP_CLIENT` variable. The default is `openssl`:
   ```bash
   robot --pythonpath ../ --pythonpath . --variable ENVIRONMENT:mock_ca --variable CMP_CLIENT:<name> basic.robot
   ```
2. Define the CLI of your cmp client in "cmp_client.py" using jinja, under the name `<name>`.
   Example of openssl, the options the tests pass are `cmd`, `server`, `ref`, `secret`, `subject`,
   `recipient`, `csr`, `newkey`, `certout`, `unprotected_requests`, `implicit_confirm`, `reqout`,
   `rspout`, `reqin` and `reqout_only`:
   ```python
    openssl = """
        openssl cmp
        -cmd {{ cmd }}
        -server {{ server }}
        {% if secret %}-secret {{ secret }}{% endif %}
        -ref {{ ref | default('NULL-DN') }}
        {% if subject %}-subject {{ subject }}{% endif %}
        {% if recipient %}-recipient {{ recipient }}{% endif %}
        {% if reqin %}-reqin {{ reqin }}{% endif %}
        {% if reqout_only %}-reqout_only {{ reqout_only }}{% endif %}
        {% if csr %}-csr {{ csr }}{% endif %}
        {% if newkey %}-newkey {{ newkey }}{% endif %}
        {% if certout %}-certout {{ certout }}{% endif %}
        {% if unprotected_requests %}-unprotected_requests{% endif %}
        {% if implicit_confirm %}-implicit_confirm{% endif %}
        {% if reqout %}-reqout {{ reqout }}{% endif %}
        {% if rspout %}-rspout {{ rspout }}{% endif %}
        """
   ```
   The wire checks read the messages from `reqout` and `rspout`, so a client without these options
   can only run the tests that check the exit status.
