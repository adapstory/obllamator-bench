"""Use case domain definitions for A2A benchmarking."""

from .domains import (
    DOMAIN_CATALOG,
    UseCaseDomain,
    build_fallback_domain,
    get_all_domains,
    get_domain,
    resolve_domain,
)

__all__ = [
    "UseCaseDomain",
    "DOMAIN_CATALOG",
    "build_fallback_domain",
    "get_domain",
    "get_all_domains",
    "resolve_domain",
]
