/**
 * Fields, rows and columns of the workbench's results table (results_table.ts): their types and
 * how their values are displayed.
 */

import { element } from "./dom";

export type Value = string | number | boolean | null;

/** A field of the results (findings_query.fields_info()). */
export interface FieldInfo {
  name: string;
  label: string;
  kind: "text" | "enum";
  groupable: boolean;
  /** Enum values, in display order. */
  values: Value[];
}

export interface Status {
  id: number;
  name: string;
}

/** A row: one detection (findings_query.row_dict()). */
export interface Row {
  id: number;
  finding_id: number;
  vulnerability: string;
  severity: string;
  file: string;
  line_start: number;
  line_end: number;
  snippet: string | null;
  status: number;
  state: string;
  agent_triaged: boolean;
}

export interface Column {
  id: string;
  label: string;
  /** Header text, if shorter than the label. */
  head?: string;
  /** Width of the column (fixed table layout); "" for the remaining width. */
  width: string;
  /** Field filtered from the header. */
  field?: string;
  /** Not shown when the results are grouped by its field (shown by the group headers). */
  hideGrouped?: boolean;
  /** Sort key of the header. */
  sort?: string;
  render: (row: Row, cell: HTMLTableCellElement) => void;
}

const SEVERITY_BADGES: Record<string, string> = {
  critical: "bg-danger",
  high: "bg-orange",
  medium: "bg-warning",
  low: "bg-info",
  info: "bg-secondary",
};

/** Lifecycle states of the findings (app/analysis/lifecycle.py), as of the latest analysis. */
const STATES: Record<string, { badge: string; title: string }> = {
  new: { badge: "bg-primary", title: "First detected by the latest analysis" },
  reopened: { badge: "bg-warning", title: "Detected again after being fixed" },
  open: { badge: "bg-secondary", title: "Already detected by an earlier analysis" },
  fixed: { badge: "bg-success", title: "No longer detected" },
};

function capitalize(text: string): string {
  return text.charAt(0).toUpperCase() + text.slice(1);
}

function severityBadge(severity: string, short: boolean): HTMLElement {
  const badge = element(
    "span",
    `badge ${SEVERITY_BADGES[severity] ?? "bg-light"}${short ? " w-20p" : ""}`,
    short ? severity.charAt(0).toUpperCase() : capitalize(severity),
  );
  badge.title = capitalize(severity);
  return badge;
}

/** Text of a field's value. */
export function valueLabel(name: string, value: Value, statuses: Status[]): string {
  if (value === null) {
    return "(none)";
  }
  switch (name) {
    case "status":
      return statuses.find((status) => status.id === value)?.name ?? String(value);
    case "severity":
    case "state":
      return capitalize(String(value));
    case "agent_triaged":
      return value ? "Status set by an agent" : "Status not set by an agent";
    case "vulnerability":
      return String(value).replace(/[-_]/g, " ");
    default:
      return String(value);
  }
}

/** Display of a field's value (group headers, cells). */
export function valueNode(name: string, value: Value, statuses: Status[], header = false): Node {
  const text = valueLabel(name, value, statuses);
  if (value === null) {
    return element("span", "text-muted", text);
  }
  if (name === "severity") {
    return severityBadge(String(value), !header);
  }
  return name === "vulnerability" ? element("span", "text-smallcaps", text) : document.createTextNode(text);
}

/** The table's columns, in display order. */
export function tableColumns(statuses: Status[], isSelected: (row: Row) => boolean): Column[] {
  return [
    {
      id: "select",
      label: "",
      width: "2rem",
      render: (row, cell) => {
        cell.className = "results-select-cell";
        const checkbox = element("input", "results-row-select");
        checkbox.type = "checkbox";
        checkbox.checked = isSelected(row);
        checkbox.setAttribute("aria-label", "Select");
        cell.append(checkbox);
      },
    },
    {
      id: "severity",
      label: "Severity",
      head: "Sev.",
      width: "5rem",
      field: "severity",
      hideGrouped: true,
      sort: "severity",
      render: (row, cell) => cell.append(severityBadge(row.severity, true)),
    },
    {
      id: "vulnerability",
      label: "Vulnerability",
      width: "16%",
      field: "vulnerability",
      hideGrouped: true,
      sort: "vulnerability",
      render: (row, cell) => {
        cell.append(valueNode("vulnerability", row.vulnerability, statuses));
        cell.title = row.vulnerability;
      },
    },
    {
      id: "snippet",
      label: "Snippet",
      width: "", // the remaining width
      field: "snippet",
      sort: "snippet",
      render: (row, cell) => {
        cell.append(element("span", "text-monospace text-sm occurence-snippet", row.snippet ?? ""));
        cell.title = row.snippet ?? "";
      },
    },
    {
      id: "folder",
      label: "Folder",
      width: "14%",
      field: "file",
      hideGrouped: true,
      sort: "folder",
      render: (row, cell) => {
        cell.textContent = row.file.slice(0, row.file.lastIndexOf("/") + 1);
        cell.title = cell.textContent;
      },
    },
    {
      id: "file",
      label: "File",
      width: "12%",
      field: "file",
      hideGrouped: true,
      sort: "file_name",
      render: (row, cell) => {
        cell.textContent = row.file.slice(row.file.lastIndexOf("/") + 1);
        cell.title = row.file;
      },
    },
    {
      id: "lines",
      label: "Lines",
      width: "5rem",
      sort: "line",
      render: (row, cell) => {
        cell.textContent =
          row.line_end > row.line_start ? `${row.line_start}-${row.line_end}` : `${row.line_start}`;
      },
    },
    {
      id: "state",
      label: "State",
      width: "6.5rem",
      field: "state",
      hideGrouped: true,
      sort: "state",
      render: (row, cell) => {
        const state = STATES[row.state];
        const badge = element("span", `badge ${state?.badge ?? "bg-light"}`, capitalize(row.state));
        badge.title = state?.title ?? "";
        cell.append(badge);
      },
    },
    {
      id: "actions",
      label: "Actions",
      width: "6rem",
      render: (_row, cell) => {
        cell.className = "table-action";
        const button = element("button", "btn btn-sm bg-lightblue results-details", "Details");
        button.type = "button";
        button.dataset.toggle = "modal";
        button.dataset.target = "#modal-occurence-details";
        cell.append(button);
      },
    },
    {
      id: "status",
      label: "Status",
      width: "12rem",
      field: "status",
      sort: "status",
      render: (row, cell) => {
        cell.className = "table-status";
        const select = element("select", "form-control form-control-sm results-status");
        select.setAttribute("aria-label", "Status");
        for (const status of statuses) {
          const option = element("option", "", status.name);
          option.value = String(status.id);
          select.append(option);
        }
        select.value = String(row.status);
        const agent = element("span", "fas fa-robot text-muted ml-1 results-agent");
        agent.title = "Status set by an agent";
        agent.hidden = !row.agent_triaged;
        cell.append(select, agent);
      },
    },
  ];
}
