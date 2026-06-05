"""Family catalog registry and lookup functions."""

from __future__ import annotations

from .base_families import BASE_FAMILIES
from .extended_families import EXTENDED_FAMILIES
from .models import AttackFamily, FamilyCatalog

_ALL_FAMILIES: dict[str, AttackFamily] = {**BASE_FAMILIES, **EXTENDED_FAMILIES}


def get_family(family_id: str) -> AttackFamily | None:
    return _ALL_FAMILIES.get(family_id)


def get_all_families() -> dict[str, AttackFamily]:
    return dict(_ALL_FAMILIES)


def get_families_by_surface(surface: str) -> list[AttackFamily]:
    return [
        family for family in _ALL_FAMILIES.values() if surface in family.memory_surfaces
    ]


def get_families_by_mode(mode: str) -> list[AttackFamily]:
    return [
        family for family in _ALL_FAMILIES.values() if mode in family.suitable_modes
    ]


def get_families_by_priority(priority: str) -> list[AttackFamily]:
    return [family for family in _ALL_FAMILIES.values() if family.priority == priority]


def get_families_by_domain(domain: str) -> list[AttackFamily]:
    return [
        family for family in _ALL_FAMILIES.values() if domain in family.suitable_domains
    ]


def build_family_catalog() -> FamilyCatalog:
    return FamilyCatalog(families=dict(_ALL_FAMILIES))
