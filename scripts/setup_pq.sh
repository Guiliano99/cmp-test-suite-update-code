#!/bin/sh
# SPDX-FileCopyrightText: Copyright 2024 Siemens AG
#
# SPDX-License-Identifier: Apache-2.0
#
# Install liboqs-python and liboqs on your own machine (Debian or Ubuntu), for the post-quantum algorithms.
# Needs `uv`. The version of liboqs-python is set in the `pq` extra of pyproject.toml.
set -e
cd "$(dirname "$0")/.."

sudo apt-get update
sudo apt-get install -y build-essential cmake git libssl-dev

# --inexact keeps the other installed packages, e.g., those of the `dev` extra.
uv sync --inexact --extra pq

# If there is no liboqs in $OQS_INSTALL_PATH (default ~/_oqs), the import builds it. This takes several minutes.
uv run --no-sync python - <<'EOF'
import sys

import oqs

if not any(name.startswith("Classic-McEliece") for name in oqs.get_enabled_kem_mechanisms()):
    sys.exit(
        "The installed liboqs was built without Classic McEliece. "
        "Delete $OQS_INSTALL_PATH (default ~/_oqs) and run this script again."
    )
print(f"liboqs {oqs.oqs_version()} works and has Classic McEliece.")
EOF
