"""
Copyright (c) 2021 - present Orange Cyberdefense

Filtering, grouping and paging of an analysis' SAST results, in the database: the query
layer of the workbench, meant to be shared with the REST API and MCP tools.

A row is one detection of the analysis, with its finding (triage status, lifecycle state)
and its vulnerability (rule id, severity); within an analysis, a finding has one detection.
Filters and groups name the fields of ``FIELDS``.

Filters are JSON-friendly: ``{field: {operator: value}}``, every condition combined with AND::

    {
        "severity": {"in": ["critical", "high"]},
        "file": {"not_contains": "test/"},
        "snippet": {"regex": "eval\\\\("},
        "status": {"in": [0]},
    }

Operators: ``in`` (a list of values) on every field; on text fields also ``contains`` /
``not_contains`` (case-insensitive) and ``regex`` / ``not_regex`` (case-sensitive; ``(?i)``
at the start makes it insensitive on both SQLite and PostgreSQL). A missing value (no
snippet) matches the negative operators. The rule ids of ``vulnerability`` are shown with
spaces for ``-`` and ``_``: its (not_)contains operators take the three as equivalent.

``{"any": {"contains": text}}`` is the global search: rows with the text in any text field.

A group is the values of some groupable fields, as ``group_counts()`` returns them
(``{"vulnerability": "eval", "severity": "low"}``): ``rows()`` and ``select_findings()``
take one as ``within`` to restrict the filtered rows to that group.
"""

from __future__ import annotations

import re
from collections.abc import Sequence
from dataclasses import dataclass
from typing import Any

from sqlalchemy import ColumnElement, Select, String, case, func, not_, or_, select
from sqlalchemy.orm import contains_eager

from app import db
from app.analysis.models import Detection, Finding, Vulnerability
from app.constants import (
    FINDING_FIXED,
    FINDING_NEW,
    FINDING_OPEN,
    FINDING_REOPENED,
    SEVERITY_CRITICAL,
    SEVERITY_HIGH,
    SEVERITY_INFO,
    SEVERITY_LOW,
    SEVERITY_MEDIUM,
    STATUS,
)

TEXT = "text"
ENUM = "enum"
TEXT_OPERATORS = ("in", "contains", "not_contains", "regex", "not_regex")
ENUM_OPERATORS = ("in",)
SEARCH = "any"  # pseudo field of the filters: every text field
MAX_GROUP_FIELDS = 3  # main group + 2 subgroup fields, as in the workbench
MAX_PAGE_SIZE = 5000  # the workbench loads large pages (thousands of rows)


class QueryError(ValueError):
    """Invalid filter, group or paging parameter (the message says which)."""


@dataclass(frozen=True)
class Field:
    """A field rows can be filtered on and, if ``groupable``, grouped by.

    ``label`` is its name in the UI. ``values`` lists the allowed values of an enum field, in
    their display order (most important first); groups of a text field are sorted
    alphabetically.
    """

    column: Any  # model attribute
    label: str
    kind: str
    values: tuple = ()
    groupable: bool = True

    def order(self) -> ColumnElement:
        """Sort key of the field's groups: the position in ``values`` (unknown values last),
        or the value itself."""
        if not self.values:
            return self.column
        return case(
            {v: i for i, v in enumerate(self.values)}, value=self.column, else_=len(self.values)
        )


FIELDS: dict[str, Field] = {
    "vulnerability": Field(Vulnerability.title, "Vulnerability", TEXT),
    "severity": Field(
        Vulnerability.severity,
        "Severity",
        ENUM,
        (SEVERITY_CRITICAL, SEVERITY_HIGH, SEVERITY_MEDIUM, SEVERITY_LOW, SEVERITY_INFO),
    ),
    "file": Field(Finding.file_path, "File", TEXT),
    "snippet": Field(Detection.snippet, "Snippet", TEXT, groupable=False),
    "status": Field(Finding.status, "Status", ENUM, tuple(s["id"] for s in STATUS)),
    "state": Field(
        Finding.state,
        "State",
        ENUM,
        (FINDING_NEW, FINDING_REOPENED, FINDING_OPEN, FINDING_FIXED),
    ),
    "agent_triaged": Field(Finding.agent_triaged, "Agent triaged", ENUM, (True, False)),
}


# Folder of a file path, with its final "/" (the path without its trailing non-"/" characters),
# and file name (the rest)
_FOLDER = func.rtrim(Finding.file_path, func.replace(Finding.file_path, "/", ""))
_FILE_NAME = func.substr(Finding.file_path, func.length(_FOLDER) + 1)

# Sort keys of the rows: the fields, and the parts of a location
SORTS: dict[str, ColumnElement] = {
    **{name: field.order() for name, field in FIELDS.items()},
    "folder": _FOLDER,
    "file_name": _FILE_NAME,
    "line": Detection.line_start,
}


def fields_info() -> list[dict[str, Any]]:
    """The fields as JSON-friendly descriptions (name, label, kind, groupable, enum values in
    display order), for the clients building filters and groups."""
    return [
        {
            "name": name,
            "label": field.label,
            "kind": field.kind,
            "groupable": field.groupable,
            "values": list(field.values),
        }
        for name, field in FIELDS.items()
    ]


def _field(name: str, *, groupable: bool = False) -> Field:
    field = FIELDS.get(name)
    if field is None:
        raise QueryError(f"unknown field {name!r}")
    if groupable and not field.groupable:
        raise QueryError(f"field {name!r} can't be grouped by")
    return field


def _check_value(name: str, field: Field, value: Any) -> None:
    if field.kind == ENUM:
        # bool is an int: compare types too, so that True isn't status 1
        if not any(value == v and type(value) is type(v) for v in field.values):
            raise QueryError(f"invalid value {value!r} for {name!r}")
    elif not isinstance(value, str):
        raise QueryError(f"{name!r} values are strings")


def _contains(name: str, value: str) -> ColumnElement[bool]:
    """Case-insensitive search of a string in a text field."""
    column = FIELDS[name].column
    if name == "vulnerability":
        column = func.replace(func.replace(column, "-", " "), "_", " ", type_=String)
        value = value.replace("-", " ").replace("_", " ")
    return column.icontains(value, autoescape=True)


def _search_condition(operators: Any) -> ColumnElement[bool]:
    """SQL condition of the global search: the text is in one of the text fields."""
    if not isinstance(operators, dict) or list(operators) != ["contains"]:
        raise QueryError(f"{SEARCH!r} takes the 'contains' operator only")
    value = operators["contains"]
    if not isinstance(value, str) or not value:
        raise QueryError(f"{SEARCH!r} 'contains' takes a non-empty string")
    return or_(*(_contains(name, value) for name, field in FIELDS.items() if field.kind == TEXT))


def _condition(name: str, field: Field, operator: str, value: Any) -> ColumnElement[bool]:
    """SQL condition of one filter operator on a field."""
    operators = TEXT_OPERATORS if field.kind == TEXT else ENUM_OPERATORS
    if operator not in operators:
        raise QueryError(f"operator {operator!r} isn't valid for {name!r} ({', '.join(operators)})")
    column = field.column
    if operator == "in":
        if not isinstance(value, list) or not value:
            raise QueryError(f"{name!r} 'in' takes a non-empty list")
        for v in value:
            _check_value(name, field, v)
        return column.in_(value)
    if not isinstance(value, str) or not value:
        raise QueryError(f"{name!r} {operator!r} takes a non-empty string")
    if operator.endswith("regex"):
        try:
            re.compile(value)
        except re.error as error:
            raise QueryError(f"invalid regex for {name!r}: {error}") from None
        matched = column.regexp_match(value)
    else:
        matched = _contains(name, value)
    if operator.startswith("not_"):
        return or_(column.is_(None), not_(matched))
    return matched


def filter_conditions(filters: dict | None) -> list[ColumnElement[bool]]:
    """SQL conditions of a filter dict (format in the module docstring)."""
    if not filters:
        return []
    if not isinstance(filters, dict):
        raise QueryError("filters are a {field: {operator: value}} object")
    conditions = []
    for name, operators in filters.items():
        if name == SEARCH:
            conditions.append(_search_condition(operators))
            continue
        field = _field(name)
        if not isinstance(operators, dict) or not operators:
            raise QueryError(f"filter of {name!r} is an {{operator: value}} object")
        for operator, value in operators.items():
            conditions.append(_condition(name, field, operator, value))
    return conditions


def group_conditions(within: dict | None) -> list[ColumnElement[bool]]:
    """SQL conditions restricting rows to a group: ``{field: value}``."""
    if not within:
        return []
    if not isinstance(within, dict):
        raise QueryError("a group is a {field: value} object")
    conditions = []
    for name, value in within.items():
        field = _field(name, groupable=True)
        if value is None:
            conditions.append(field.column.is_(None))
        else:
            _check_value(name, field, value)
            conditions.append(field.column == value)
    return conditions


def _filtered(
    statement: Select, analysis_id: int, filters: dict | None, within: dict | None
) -> Select:
    """Add the analysis' detections, their finding and vulnerability, the filters and the
    group to a select."""
    return (
        statement.select_from(Detection)
        .join(Detection.vulnerability)
        .join(Detection.finding)
        .where(
            Vulnerability.analysis_id == analysis_id,
            *filter_conditions(filters),
            *group_conditions(within),
        )
    )


def group_counts(
    analysis_id: int,
    by: Sequence[str],
    filters: dict | None = None,
    within: dict | None = None,
) -> list[dict[str, Any]]:
    """Groups of the filtered rows. For UI grouping.

    Returns:
        ``[{"values": {field: value}, "count": rows}]``, sorted by field.
    """
    if not all(isinstance(name, str) for name in by):
        raise QueryError("group fields are names")
    if not by or len(by) > MAX_GROUP_FIELDS or len(set(by)) != len(by):
        raise QueryError(f"group by 1 to {MAX_GROUP_FIELDS} distinct fields")
    fields = [_field(name, groupable=True) for name in by]
    columns = [f.column for f in fields]
    statement = _filtered(select(*columns, func.count(Detection.id)), analysis_id, filters, within)
    statement = statement.group_by(*columns).order_by(*(f.order() for f in fields))
    return [
        {"values": dict(zip(by, row[:-1], strict=True)), "count": row[-1]}
        for row in db.session.execute(statement)
    ]


def _sort_key(sort: dict | None) -> list[ColumnElement]:
    """ORDER BY of a sort parameter: ``{"field": key of SORTS, "descending": bool}``."""
    if sort is None:
        return []
    if not isinstance(sort, dict) or not isinstance(sort.get("field"), str):
        raise QueryError("sort is a {field, descending} object")
    if sort["field"] not in SORTS:
        raise QueryError(f"can't sort by {sort['field']!r}")
    descending = sort.get("descending", False)
    if not isinstance(descending, bool):
        raise QueryError("descending is a boolean")
    key = SORTS[sort["field"]]
    # Missing values last, whatever the direction and the database
    return [(key.desc() if descending else key.asc()).nulls_last()]


def rows(
    analysis_id: int,
    filters: dict | None = None,
    within: dict | None = None,
    offset: int = 0,
    limit: int = 50,
    sort: dict | None = None,
) -> tuple[int, list[Detection]]:
    """paged filtered rows (of a group, if given). For UI subgroup.

    Sorted by ``sort`` (``{"field": key of SORTS, "descending": bool}``) if given, then most
    severe first, rule, file, line.

    Returns:
        The number of rows matching, and the page's detections.
    """
    if offset < 0 or not 0 < limit <= MAX_PAGE_SIZE:
        raise QueryError(f"offset >= 0 and 1 <= limit <= {MAX_PAGE_SIZE}")
    total = db.session.scalar(
        _filtered(select(func.count(Detection.id)), analysis_id, filters, within)
    )
    # The joined finding and vulnerability fill the detections' relationships (no query per row)
    statement = _filtered(select(Detection), analysis_id, filters, within).options(
        contains_eager(Detection.vulnerability), contains_eager(Detection.finding)
    )
    statement = statement.order_by(
        *_sort_key(sort),
        FIELDS["severity"].order(),
        Vulnerability.title,
        Finding.file_path,
        Detection.line_start,
        Detection.id,
    )
    page = db.session.scalars(statement.offset(offset).limit(limit)).all()
    return total, list(page)


def select_findings(
    analysis_id: int, filters: dict | None = None, within: dict | None = None
) -> list[Finding]:
    """Findings of the filtered rows (of a group, if given), unpaged. For MCP/API"""
    statement = _filtered(select(Finding), analysis_id, filters, within).order_by(Finding.id)
    return list(db.session.scalars(statement).unique())


def detection_findings(analysis_id: int, detection_ids: Sequence[int]) -> list[Finding]:
    """Findings of selected ids.

    Raises:
        QueryError: permission error when an id isn't a detection of this analysis.
    """
    if not isinstance(detection_ids, list) or not detection_ids:
        raise QueryError("ids is a non-empty list of detection ids")
    if len(detection_ids) > MAX_PAGE_SIZE:
        raise QueryError(f"at most {MAX_PAGE_SIZE} ids")
    if not all(isinstance(i, int) and not isinstance(i, bool) for i in detection_ids):
        raise QueryError("detection ids are integers")
    ids = set(detection_ids)
    statement = (
        select(Detection.id, Finding)
        .join(Detection.vulnerability)
        .join(Detection.finding)
        .where(Vulnerability.analysis_id == analysis_id, Detection.id.in_(ids))
        .order_by(Finding.id)
    )
    found = db.session.execute(statement).all()
    missing = ids - {detection_id for detection_id, _ in found}
    if missing:
        raise QueryError(f"not detections of this analysis: {sorted(missing)}")
    return list(dict.fromkeys(finding for _, finding in found))


def row_dict(detection: Detection) -> dict[str, Any]:
    """A row as JSON-friendly detection values"""
    finding = detection.finding
    return {
        "id": detection.id,
        "finding_id": finding.id,
        "vulnerability": detection.vulnerability.title,
        "severity": detection.vulnerability.severity,
        "file": finding.file_path,
        "line_start": detection.line_start,
        "line_end": detection.line_end,
        "snippet": detection.snippet,
        "status": finding.status,
        "state": finding.state,
        "agent_triaged": finding.agent_triaged,
    }
