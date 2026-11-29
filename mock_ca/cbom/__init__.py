# SPDX-FileCopyrightText: Copyright 2026 Siemens AG
#
# SPDX-License-Identifier: Apache-2.0

"""CycloneDX 1.7 Cryptography Bill of Materials (CBOM) support for MockCA."""

from typing import TYPE_CHECKING, Any

from mock_ca.cbom.runtime_tracker import RuntimeCryptoTracker

if TYPE_CHECKING:
    from mock_ca.cbom.builder import (
        CBOMBuildOptions,
        MockCACBOMBuilder,
        build_mock_ca_cbom,
        merge_cyclonedx_boms,
        validate_cbom_json,
    )

try:
    from mock_ca.cbom.builder import (
        CBOMBuildOptions,
        MockCACBOMBuilder,
        build_mock_ca_cbom,
        merge_cyclonedx_boms,
        validate_cbom_json,
    )
except ImportError:
    CBOMBuildOptions = None  # type: ignore[assignment,misc]
    MockCACBOMBuilder = None  # type: ignore[assignment,misc]

    def _missing_cbom_dep(*_args: Any, **_kwargs: Any) -> Any:
        raise ImportError("CBOM support requires cyclonedx-python-lib. Install with: uv sync --extra cbom")

    build_mock_ca_cbom = _missing_cbom_dep  # type: ignore[assignment]
    merge_cyclonedx_boms = _missing_cbom_dep  # type: ignore[assignment]
    validate_cbom_json = _missing_cbom_dep  # type: ignore[assignment]

__all__ = [
    "CBOMBuildOptions",
    "MockCACBOMBuilder",
    "RuntimeCryptoTracker",
    "build_mock_ca_cbom",
    "merge_cyclonedx_boms",
    "validate_cbom_json",
]
