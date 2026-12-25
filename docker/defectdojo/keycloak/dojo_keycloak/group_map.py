"""The mapping file: Keycloak groups -> Product Types and staff.

Plain Python (PyYAML only); no Django imports, so settings can load it.
"""
from collections.abc import Iterable
from dataclasses import dataclass

import yaml

ALLOWED_KEYS = {"staff_groups", "groups"}


class GroupMapError(Exception):
    pass


def _norm(name: str) -> str:
    return name[1:] if name.startswith("/") else name


@dataclass(frozen=True)
class GroupMap:
    staff_groups: frozenset
    groups: dict

    def product_types_for(self, groups: Iterable[str]) -> set:
        result = set()
        for g in groups:
            result.update(self.groups.get(_norm(g), ()))
        return result

    def is_staff(self, groups: Iterable[str]) -> bool:
        return any(_norm(g) in self.staff_groups for g in groups)


def _str_list(value, where: str) -> list:
    if not isinstance(value, list) or not all(isinstance(v, str) for v in value):
        raise GroupMapError(f"{where} must be a list of strings")
    return value


def load(path: str) -> GroupMap:
    try:
        with open(path, encoding="utf-8") as fh:
            data = yaml.safe_load(fh)
    except (OSError, UnicodeDecodeError) as exc:
        raise GroupMapError(f"cannot read {path}: {exc}") from exc
    except yaml.YAMLError as exc:
        raise GroupMapError(f"{path} is not valid YAML: {exc}") from exc
    if not isinstance(data, dict) or not data:
        raise GroupMapError(f"{path} must be a non-empty mapping with keys {sorted(ALLOWED_KEYS)}")
    unknown = set(data) - ALLOWED_KEYS
    if unknown:
        raise GroupMapError(f"{path}: unknown top-level key(s) {sorted(map(str, unknown))}")
    staff = data.get("staff_groups")
    staff = _str_list([] if staff is None else staff, "staff_groups")
    raw = data.get("groups")
    raw = {} if raw is None else raw
    if not isinstance(raw, dict):
        raise GroupMapError("groups must be a mapping of group name to a list of Product Type names")
    groups = {}
    for name, types in raw.items():
        if not isinstance(name, str):
            raise GroupMapError(f"group name {name!r} must be a string")
        key = _norm(name)
        if key in groups:
            raise GroupMapError(f"group {key!r} appears twice (a leading '/' is ignored)")
        groups[key] = tuple(_str_list(types, f"groups.{name}"))
    return GroupMap(staff_groups=frozenset(_norm(g) for g in staff), groups=groups)
