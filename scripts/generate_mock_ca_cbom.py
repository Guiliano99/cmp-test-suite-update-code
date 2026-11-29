# SPDX-FileCopyrightText: Copyright 2026 Siemens AG
#
# SPDX-License-Identifier: Apache-2.0

"""Generate and optionally merge/validate a CycloneDX 1.7 CBOM for MockCA."""

import argparse
import json
import sys
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence

# Ensure repository root is importable when invoked as `python scripts/generate_mock_ca_cbom.py`.
_REPO_ROOT = str(Path(__file__).resolve().parent.parent)
if _REPO_ROOT not in sys.path:
    sys.path.insert(0, _REPO_ROOT)

from mock_ca.cbom.builder import CBOMBuildOptions, build_mock_ca_cbom  # noqa: E402


def _parse_args(argv: Optional[Sequence[str]] = None) -> argparse.Namespace:
    """Parse CLI arguments."""
    parser = argparse.ArgumentParser(description="Generate a CycloneDX 1.7 CBOM for MockCA.")
    parser.add_argument(
        "-o",
        "--output",
        default="mock_ca_cbom.cdx.json",
        help="Output JSON file path, or '-' for stdout (default: mock_ca_cbom.cdx.json).",
    )
    parser.add_argument(
        "--mode",
        choices=("active", "full"),
        default="full",
        help="Inventory mode: 'active' (operational/runtime assets) or 'full' (active + full supported catalog).",
    )
    parser.add_argument(
        "--scan-dir",
        action="append",
        dest="scan_dirs",
        default=None,
        help="Directory to scan for X.509 certificate fixtures (repeatable; default: data/mock_ca, data/trusted_ras).",
    )
    parser.add_argument(
        "--merge-bom",
        action="append",
        dest="merge_boms",
        default=[],
        help="External CycloneDX JSON file (e.g., uv SBOM, sonar-cryptography, cbomkit-theia, cdxgen) to merge.",
    )
    parser.add_argument(
        "--no-handler",
        action="store_true",
        default=False,
        help="Skip instantiating CAHandler and generate CBOM from static fixtures and catalog only.",
    )
    parser.add_argument(
        "--validate",
        action=argparse.BooleanOptionalAction,
        default=True,
        help="Strictly validate output against CycloneDX 1.7 JSON schema (default: enabled).",
    )
    return parser.parse_args(argv)


def _load_external_boms(paths: Sequence[str]) -> List[Dict[str, Any]]:
    """Load external CycloneDX JSON BOM documents from *paths*."""
    loaded: List[Dict[str, Any]] = []
    for raw_path in paths:
        path = Path(raw_path)
        if not path.is_file():
            raise FileNotFoundError(f"External BOM file not found: {raw_path}")
        loaded.append(json.loads(path.read_text(encoding="utf-8")))
    return loaded


def main(argv: Optional[Sequence[str]] = None) -> int:
    """Run the MockCA CycloneDX 1.7 CBOM generator."""
    args = _parse_args(argv)
    scan_dirs = tuple(args.scan_dirs) if args.scan_dirs else ("data/mock_ca", "data/trusted_ras")

    handler = None
    if not args.no_handler:
        from mock_ca.ca_handler import CAHandler  # pylint: disable=import-outside-toplevel

        handler = CAHandler()

    external_boms = _load_external_boms(args.merge_boms)
    options = CBOMBuildOptions(
        mode=args.mode,
        scan_dirs=scan_dirs,
        include_operational_handler_assets=not args.no_handler,
        validate=args.validate,
    )
    cbom_json = build_mock_ca_cbom(
        handler=handler,
        tracker=getattr(handler, "cbom_tracker", None) if handler is not None else None,
        options=options,
        external_boms=external_boms,
    )

    if args.output == "-":
        sys.stdout.write(cbom_json + "\n")
    else:
        out_path = Path(args.output)
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_text(cbom_json + "\n", encoding="utf-8")
        print(f"Wrote CycloneDX 1.7 CBOM to {out_path}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
