# SPDX-FileCopyrightText: Copyright 2026 Siemens AG
#
# SPDX-License-Identifier: Apache-2.0

"""Lightweight thread-safe runtime cryptography usage tracker for MockCA."""

from dataclasses import dataclass, field
from threading import Lock
from typing import Dict, List, Set


@dataclass(frozen=True)
class RuntimeCryptoSnapshot:
    """Immutable snapshot of cryptographic assets exercised at runtime.

    Attributes:
        endpoints: HTTP paths that have been invoked on MockCA.
        algorithm_oids: Dotted OID strings exercised during message protection or issuance.
        algorithm_refs: Canonical ``alg:*`` bom-refs recorded during execution.
        contexts_by_ref: Mapping of recorded bom-ref/OID to usage contexts.

    """

    endpoints: frozenset[str] = field(default_factory=frozenset)
    algorithm_oids: frozenset[str] = field(default_factory=frozenset)
    algorithm_refs: frozenset[str] = field(default_factory=frozenset)
    contexts_by_ref: Dict[str, List[str]] = field(default_factory=dict)


class RuntimeCryptoTracker:
    """Thread-safe tracker recording actively exercised endpoints and algorithms."""

    def __init__(self) -> None:
        """Initialize empty tracking sets protected by a mutex."""
        self._lock = Lock()
        self._endpoints: Set[str] = set()
        self._algorithm_oids: Set[str] = set()
        self._algorithm_refs: Set[str] = set()
        self._contexts: Dict[str, Set[str]] = {}

    def record_endpoint(self, path: str) -> None:
        """Record an HTTP endpoint path that handled a request."""
        if not path:
            return
        with self._lock:
            self._endpoints.add(path)

    def record_algorithm_oid(self, oid: str, context: str = "protection") -> None:
        """Record an algorithm OID observed at runtime."""
        if not oid:
            return
        with self._lock:
            self._algorithm_oids.add(oid)
            self._contexts.setdefault(oid, set()).add(context)

    def record_algorithm_ref(self, alg_ref: str, context: str = "runtime") -> None:
        """Record a canonical ``alg:*`` bom-ref observed at runtime."""
        if not alg_ref:
            return
        with self._lock:
            self._algorithm_refs.add(alg_ref)
            self._contexts.setdefault(alg_ref, set()).add(context)

    def snapshot(self) -> RuntimeCryptoSnapshot:
        """Return a consistent snapshot of all recorded runtime observations."""
        with self._lock:
            return RuntimeCryptoSnapshot(
                endpoints=frozenset(self._endpoints),
                algorithm_oids=frozenset(self._algorithm_oids),
                algorithm_refs=frozenset(self._algorithm_refs),
                contexts_by_ref={key: sorted(vals) for key, vals in self._contexts.items()},
            )
