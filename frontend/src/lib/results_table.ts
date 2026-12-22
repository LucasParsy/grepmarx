/**
 * Results table of the workbench: an analysis' rows, grouped by up to 3 fields, loaded from
 * the results endpoints (app/analysis/routes.py, filtering and grouping in SQL by
 * app/analysis/findings_query.py).
 *
 * Groups: level 1 = the values of the first field (a full-width header with a count); with
 * 2 or 3 fields, level 2 = the values of the others ("B › C"). The last level holds the rows:
 * they load when it is first opened, a page at a time, the next page once the end of the group
 * is scrolled into view. Without grouping, the rows load the same way in one group without
 * header.
 *
 * Selection: row checkboxes (shift-click selects the range from the previous click); a group
 * checkbox selects the group's loaded rows, loading their first page if needed. It shows
 * whether all the group's rows are selected, including the ones not loaded yet.
 */

import { showToast } from "../common";
import { postJson } from "./dom";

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

export interface ResultsTableOptions {
  analysisId: number;
  fields: FieldInfo[];
  statuses: Status[];
  /** Rows per request. */
  pageSize: number;
  csrfToken: string | null;
  table: HTMLTableElement;
  /** Scrolling element around the table. */
  scroller: HTMLElement;
  /** Shown instead of the table when there are no results. */
  message: HTMLElement;
  /** A row was clicked. */
  onOpen: (row: Row) => void;
  /** A row's Details button was clicked (it opens #modal-occurence-details). */
  onDetails: (row: Row) => void;
  /** The selection or the number of results changed. */
  onChange: (selected: number, total: number) => void;
}

interface GroupCount {
  values: Record<string, Value>;
  count: number;
}

interface RowsPage {
  total: number;
  rows: Row[];
}

interface Group {
  /** Values of the group's fields (the `within` of the rows request). */
  values: Record<string, Value>;
  count: number;
  /** Level 1 of a 2-level tree: its level 2 groups. */
  children: Group[];
  /** Holds rows (last level). */
  leaf: boolean;
  open: boolean;
  /** The group's header row (if any), then its rows. */
  body: HTMLTableSectionElement;
  header: HTMLTableRowElement | null;
  countBadge: HTMLElement | null;
  checkbox: HTMLInputElement | null;
  rows: Row[];
  /** Rows matching, known once the first page is loaded. */
  total: number | null;
  loading: Promise<void> | null;
  /** Last row while more rows can be loaded: its visibility loads the next page. */
  sentinel: HTMLTableRowElement | null;
}

interface Column {
  label: string;
  /** Width of the column (fixed table layout); "" for the remaining width. */
  width: string;
  /** Not shown when the results are grouped by this field. */
  field?: string;
  render: (row: Row, cell: HTMLTableCellElement) => void;
}

interface LoadedRow {
  row: Row;
  tr: HTMLTableRowElement;
  group: Group;
}

const SEVERITY_BADGES: Record<string, string> = {
  critical: "bg-danger",
  high: "bg-orange",
  medium: "bg-warning",
  low: "bg-info",
  info: "bg-secondary",
};

/** Row classes of the triage statuses (confirmed, false positive). */
const STATUS_CLASSES: Record<number, string> = { 1: "confirmed", 2: "false-positive" };

function element<K extends keyof HTMLElementTagNameMap>(
  tag: K,
  className = "",
  text?: string,
): HTMLElementTagNameMap[K] {
  const node = document.createElement(tag);
  if (className) {
    node.className = className;
  }
  if (text !== undefined) {
    node.textContent = text;
  }
  return node;
}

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

export class ResultsTable {
  private readonly options: ResultsTableOptions;
  private groupBy: string[] = [];
  private columns: Column[] = [];
  private groups: Group[] = [];
  private leaves: Group[] = [];
  private total = 0;
  private readonly loaded = new Map<number, LoadedRow>();
  private readonly selected = new Set<number>();
  private readonly headerGroups = new WeakMap<Element, Group>();
  private readonly sentinelGroups = new WeakMap<Element, Group>();
  private readonly observer: IntersectionObserver;
  /** Row of the previous checkbox click (start of a shift-click range). */
  private lastClicked: number | null = null;
  private activeId: number | null = null;
  /** Incremented by each load(): answers of an earlier load are dropped. */
  private generation = 0;

  constructor(options: ResultsTableOptions) {
    this.options = options;
    this.observer = new IntersectionObserver(
      (entries) => {
        for (const entry of entries) {
          const group = this.sentinelGroups.get(entry.target);
          if (entry.isIntersecting && group !== undefined) {
            void this.loadRows(group);
          }
        }
      },
      { root: options.scroller, rootMargin: "0px 0px 400px 0px" },
    );
    options.table.addEventListener("click", (event) => this.onClick(event));
    options.table.addEventListener("change", (event) => void this.onStatusChange(event));
  }

  get fields(): FieldInfo[] {
    return this.options.fields;
  }

  /** Ids of the selected rows. */
  selectedIds(): number[] {
    return [...this.selected];
  }

  /** (Re)load the table grouped by these fields (0 to 3), with the first group open. */
  async load(groupBy: string[]): Promise<void> {
    const generation = ++this.generation;
    this.groupBy = groupBy;
    this.columns = this.visibleColumns();
    this.observer.disconnect();
    this.groups = [];
    this.leaves = [];
    this.loaded.clear();
    this.selected.clear();
    this.lastClicked = null;
    const { table, message } = this.options;
    table.replaceChildren(this.head());
    message.classList.add("d-none");
    if (groupBy.length === 0) {
      const root = this.newGroup({}, 0, true);
      this.groups = [root];
      this.leaves = [root];
      table.append(root.body);
    } else {
      let counts: GroupCount[];
      try {
        counts = (await this.post<{ groups: GroupCount[] }>("groups", { by: groupBy })).groups;
      } catch (error) {
        this.fail("Results not loaded", error);
        return;
      }
      if (generation !== this.generation) {
        return;
      }
      this.buildGroups(counts);
      this.total = counts.reduce((sum, group) => sum + group.count, 0);
      if (this.total === 0) {
        message.textContent = "No results.";
        message.classList.remove("d-none");
      }
    }
    this.changed();
    // Open the first group (and its first subgroup), and show its first row's code
    const first = this.groups[0];
    if (first === undefined) {
      return;
    }
    await this.toggle(first);
    const firstLeaf = first.leaf ? first : first.children[0];
    if (firstLeaf !== undefined && !first.leaf) {
      await this.toggle(firstLeaf);
    }
    const firstRow = firstLeaf?.rows[0];
    if (generation === this.generation && this.activeId === null && firstRow !== undefined) {
      this.open(firstRow);
    }
  }

  /** Reload with the same grouping. */
  async reload(): Promise<void> {
    await this.load(this.groupBy);
  }

  /** Set the triage status of rows' findings (one batch), and show it. */
  async setStatus(ids: number[], status: number, reason?: string): Promise<number> {
    const result = await this.post<{ changed: number }>("status", { ids, status, reason }, true);
    for (const id of ids) {
      const loaded = this.loaded.get(id);
      if (loaded !== undefined) {
        loaded.row.status = status;
        loaded.row.agent_triaged = false;
        this.showStatus(loaded);
      }
    }
    if (this.groupBy.includes("status") || this.groupBy.includes("agent_triaged")) {
      await this.refreshCounts();
    }
    return result.changed;
  }

  /** Add a comment to rows' findings. */
  async comment(ids: number[], text: string): Promise<number> {
    return (await this.post<{ commented: number }>("comment", { ids, text }, true)).commented;
  }

  clearSelection(): void {
    for (const id of this.selected) {
      this.setSelected(id, false);
    }
    this.updateCheckboxes();
    this.changed();
  }

  // ------------ Building

  private visibleColumns(): Column[] {
    const statuses = this.options.statuses;
    const columns: Column[] = [
      {
        label: "",
        width: "2rem",
        render: (row, cell) => {
          cell.className = "results-select-cell";
          const checkbox = element("input", "results-row-select");
          checkbox.type = "checkbox";
          checkbox.checked = this.selected.has(row.id);
          checkbox.setAttribute("aria-label", "Select");
          cell.append(checkbox);
        },
      },
      {
        label: "",
        width: "2.5rem",
        field: "severity",
        render: (row, cell) => cell.append(severityBadge(row.severity, true)),
      },
      {
        label: "Vulnerability",
        width: "18%",
        field: "vulnerability",
        render: (row, cell) => {
          cell.append(this.valueNode("vulnerability", row.vulnerability));
          cell.title = row.vulnerability;
        },
      },
      {
        label: "Snippet",
        width: "", // the remaining width
        render: (row, cell) => {
          if (row.state === "new" || row.state === "reopened") {
            const badge = element("span", "badge bg-primary float-right ml-1", capitalize(row.state));
            badge.classList.add(`finding-${row.state}`);
            badge.title =
              row.state === "new" ? "First detected by this analysis" : "Detected again after a fix";
            cell.append(badge);
          }
          cell.append(element("span", "text-monospace text-sm occurence-snippet", row.snippet ?? ""));
          cell.title = row.snippet ?? "";
        },
      },
      {
        label: "Folder",
        width: "18%",
        field: "file",
        render: (row, cell) => {
          cell.textContent = row.file.slice(0, row.file.lastIndexOf("/") + 1);
          cell.title = cell.textContent;
        },
      },
      {
        label: "File",
        width: "12%",
        field: "file",
        render: (row, cell) => {
          cell.textContent = row.file.slice(row.file.lastIndexOf("/") + 1);
          cell.title = row.file;
        },
      },
      {
        label: "Lines",
        width: "5rem",
        render: (row, cell) => {
          cell.textContent =
            row.line_end > row.line_start ? `${row.line_start}-${row.line_end}` : `${row.line_start}`;
        },
      },
      {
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
        label: "Status",
        width: "12rem",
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
    return columns.filter((column) => column.field === undefined || !this.groupBy.includes(column.field));
  }

  private head(): HTMLTableSectionElement {
    const head = element("thead", "thead-light");
    const tr = element("tr");
    for (const column of this.columns) {
      const th = element("th", "", column.label);
      th.style.width = column.width;
      tr.append(th);
    }
    head.append(tr);
    return head;
  }

  /** The tree of groups from the counts of every combination of the grouped fields. */
  private buildGroups(counts: GroupCount[]): void {
    const [first] = this.groupBy as [string, ...string[]];
    const twoLevels = this.groupBy.length > 1;
    const tops = new Map<string, Group>();
    for (const { values, count } of counts) {
      const topValues = { [first]: values[first] ?? null };
      const key = JSON.stringify(topValues[first]);
      let top = tops.get(key);
      if (top === undefined) {
        top = this.newGroup(topValues, 1, !twoLevels);
        tops.set(key, top);
        this.groups.push(top);
        this.options.table.append(top.body);
        if (!twoLevels) {
          this.leaves.push(top);
        }
      }
      top.count += count;
      if (twoLevels) {
        const leaf = this.newGroup(values, 2, true);
        leaf.count = count;
        leaf.body.hidden = true;
        top.children.push(leaf);
        this.leaves.push(leaf);
        this.options.table.append(leaf.body);
      }
    }
    for (const group of [...this.groups, ...this.leaves]) {
      this.showCount(group);
    }
  }

  /** A group and its tbody (with a header row, except at level 0: no grouping). */
  private newGroup(values: Record<string, Value>, level: 0 | 1 | 2, leaf: boolean): Group {
    const body = element("tbody", leaf ? "results-group-closed" : "");
    const group: Group = {
      values,
      count: 0,
      children: [],
      leaf,
      open: false,
      body,
      header: null,
      countBadge: null,
      checkbox: null,
      rows: [],
      total: null,
      loading: null,
      sentinel: null,
    };
    if (level === 0) {
      return group;
    }
    const header = element("tr", `results-group results-group-${level}`);
    const cell = element("td");
    cell.colSpan = this.columns.length;
    const checkbox = element("input", "results-group-select");
    checkbox.type = "checkbox";
    checkbox.title = "Select the loaded rows of this group";
    const caret = element("span", "fas fa-caret-right results-group-caret");
    const label = element("span", "results-group-label");
    const fields = level === 1 ? this.groupBy.slice(0, 1) : this.groupBy.slice(1);
    fields.forEach((name, index) => {
      if (index > 0) {
        label.append(" › ");
      }
      label.append(this.valueNode(name, values[name] ?? null, true));
    });
    const count = element("span", "badge bg-light ml-2 results-group-count");
    cell.append(checkbox, caret, label, count);
    header.append(cell);
    body.append(header);
    group.header = header;
    group.countBadge = count;
    group.checkbox = checkbox;
    this.headerGroups.set(header, group);
    return group;
  }

  /** Display of a field's value (group headers, cells). */
  private valueNode(name: string, value: Value, header = false): Node {
    if (value === null) {
      return element("span", "text-muted", "(none)");
    }
    switch (name) {
      case "severity":
        return severityBadge(String(value), !header);
      case "status":
        return document.createTextNode(
          this.options.statuses.find((status) => status.id === value)?.name ?? String(value),
        );
      case "state":
        return document.createTextNode(capitalize(String(value)));
      case "agent_triaged":
        return document.createTextNode(value ? "Status set by an agent" : "Status not set by an agent");
      case "vulnerability":
        return element("span", "text-smallcaps", String(value).replace(/[-_]/g, " "));
      default:
        return document.createTextNode(String(value));
    }
  }

  /** Key of a last-level group: its values of the grouped fields, in their order (the
   * answers' objects don't keep it: Flask sorts their keys). */
  private key(values: Record<string, Value>): string {
    return JSON.stringify(this.groupBy.map((name) => values[name] ?? null));
  }

  private showCount(group: Group): void {
    if (group.countBadge !== null) {
      group.countBadge.textContent = String(group.count);
    }
  }

  // ------------ Groups: opening, rows loading

  /** Open or close a group; the first opening of a last-level group loads its rows. */
  private async toggle(group: Group): Promise<void> {
    group.open = !group.open;
    const caret = group.header?.querySelector(".results-group-caret");
    caret?.classList.toggle("fa-caret-right", !group.open);
    caret?.classList.toggle("fa-caret-down", group.open);
    if (!group.leaf) {
      for (const child of group.children) {
        child.body.hidden = !group.open;
      }
      return;
    }
    group.body.classList.toggle("results-group-closed", !group.open);
    if (group.open && group.total === null) {
      await this.loadRows(group);
    }
  }

  /** Load the next page of a group's rows (nothing if all are loaded or a page is loading). */
  private loadRows(group: Group): Promise<void> {
    if (group.loading === null && (group.total === null || group.rows.length < group.total)) {
      group.loading = this.fetchRows(group).finally(() => {
        group.loading = null;
      });
    }
    return group.loading ?? Promise.resolve();
  }

  private async fetchRows(group: Group): Promise<void> {
    const generation = this.generation;
    let page: RowsPage;
    try {
      page = await this.post<RowsPage>("rows", {
        within: group.values,
        offset: group.rows.length,
        limit: this.options.pageSize,
      });
    } catch (error) {
      this.fail("Results not loaded", error);
      return;
    }
    if (generation !== this.generation) {
      return;
    }
    this.appendRows(group, page.rows, page.total);
    if (group.header === null) {
      // No grouping: the root group's total is the number of results
      this.total = page.total;
      this.options.message.textContent = "No results.";
      this.options.message.classList.toggle("d-none", page.total > 0);
    }
    this.updateCheckboxes();
    this.changed();
  }

  /** Add loaded rows at the end of a last-level group. */
  private appendRows(group: Group, rows: Row[], total: number): void {
    group.total = total;
    const fragment = document.createDocumentFragment();
    for (const row of rows) {
      fragment.append(this.rowElement(row, group));
    }
    group.rows.push(...rows);
    group.body.insertBefore(fragment, group.sentinel);
    this.updateSentinel(group);
  }

  /**
   * Load the first rows of a level 1 group's unloaded subgroups in one request (a page of
   * the level 1 group's rows), instead of one per subgroup. The rows come in the same order
   * as each subgroup's own pages, so the rows of a subgroup are the start of its rows: its
   * next pages load from there.
   */
  private async loadSubgroups(top: Group): Promise<void> {
    const unloaded = new Map(
      top.children
        .filter((leaf) => leaf.total === null && leaf.loading === null)
        .map((leaf) => [this.key(leaf.values), leaf]),
    );
    if (unloaded.size === 0) {
      return;
    }
    const generation = this.generation;
    let page: RowsPage;
    try {
      page = await this.post<RowsPage>("rows", { within: top.values, limit: this.options.pageSize });
    } catch (error) {
      this.fail("Results not loaded", error);
      return;
    }
    if (generation !== this.generation) {
      return;
    }
    const rows = new Map<Group, Row[]>();
    for (const row of page.rows) {
      const leaf = unloaded.get(this.key(row as unknown as Record<string, Value>));
      if (leaf !== undefined) {
        rows.set(leaf, [...(rows.get(leaf) ?? []), row]);
      }
    }
    for (const [leaf, leafRows] of rows) {
      if (leaf.total === null) {
        this.appendRows(leaf, leafRows, leaf.count);
      }
    }
  }

  /** Keep a sentinel row at the end of a group while it has rows to load. */
  private updateSentinel(group: Group): void {
    const more = group.total !== null && group.rows.length < group.total;
    if (!more) {
      if (group.sentinel !== null) {
        this.observer.unobserve(group.sentinel);
        group.sentinel.remove();
        group.sentinel = null;
      }
      return;
    }
    if (group.sentinel === null) {
      const sentinel = element("tr", "results-more");
      const cell = element("td", "", "Loading more results…");
      cell.colSpan = this.columns.length;
      sentinel.append(cell);
      group.body.append(sentinel);
      group.sentinel = sentinel;
      this.sentinelGroups.set(sentinel, group);
    }
    // Observing again reports its current visibility: the next page loads if it is still in view
    this.observer.unobserve(group.sentinel);
    this.observer.observe(group.sentinel);
  }

  private rowElement(row: Row, group: Group): HTMLTableRowElement {
    const tr = element("tr", "tr-occurence");
    tr.id = `occurence-${row.id}`;
    tr.dataset.id = String(row.id);
    for (const column of this.columns) {
      const cell = element("td");
      column.render(row, cell);
      tr.append(cell);
    }
    tr.classList.toggle("active", row.id === this.activeId);
    const loaded = { row, tr, group };
    this.loaded.set(row.id, loaded);
    this.showStatus(loaded);
    return tr;
  }

  /** Update the group counts (after status changes, when grouped by status). Rows stay in
   * their group until the next reload. */
  private async refreshCounts(): Promise<void> {
    const generation = this.generation;
    let counts: GroupCount[];
    try {
      counts = (await this.post<{ groups: GroupCount[] }>("groups", { by: this.groupBy })).groups;
    } catch (error) {
      this.fail("Group counts not updated", error);
      return;
    }
    if (generation !== this.generation) {
      return;
    }
    const byKey = new Map(counts.map((group) => [this.key(group.values), group.count]));
    for (const leaf of this.leaves) {
      leaf.count = byKey.get(this.key(leaf.values)) ?? 0;
    }
    for (const top of this.groups) {
      if (!top.leaf) {
        top.count = top.children.reduce((sum, child) => sum + child.count, 0);
      }
    }
    for (const group of [...this.groups, ...this.leaves]) {
      this.showCount(group);
    }
    this.updateCheckboxes();
  }

  // ------------ Rows: opening, status, selection

  private onClick(event: MouseEvent): void {
    const target = event.target as HTMLElement;
    const tr = target.closest("tr");
    if (tr === null) {
      return;
    }
    const group = this.headerGroups.get(tr);
    if (group !== undefined) {
      if (target.matches(".results-group-select")) {
        void this.selectGroup(group, (target as HTMLInputElement).checked);
      } else {
        void this.toggle(group);
      }
      return;
    }
    const loaded = this.loaded.get(Number(tr.dataset.id));
    if (loaded === undefined) {
      return;
    }
    if (target.matches(".results-row-select")) {
      this.selectRow(loaded, (target as HTMLInputElement).checked, event.shiftKey);
    } else if (target.matches(".results-select-cell")) {
      // a click next to the checkbox toggles it
      tr.querySelector<HTMLInputElement>(".results-row-select")?.click();
    } else if (target.closest(".results-details") !== null) {
      this.options.onDetails(loaded.row);
    } else if (target.closest(".table-status") === null) {
      this.open(loaded.row);
    }
  }

  private open(row: Row): void {
    if (this.activeId !== null) {
      this.loaded.get(this.activeId)?.tr.classList.remove("active");
    }
    this.activeId = row.id;
    this.loaded.get(row.id)?.tr.classList.add("active");
    this.options.onOpen(row);
  }

  private async onStatusChange(event: Event): Promise<void> {
    const select = event.target as HTMLElement;
    if (!(select instanceof HTMLSelectElement) || !select.matches(".results-status")) {
      return;
    }
    const loaded = this.loaded.get(Number(select.closest("tr")?.dataset.id));
    if (loaded === undefined) {
      return;
    }
    try {
      await this.setStatus([loaded.row.id], Number(select.value));
    } catch (error) {
      select.value = String(loaded.row.status);
      this.fail("Status not saved", error);
    }
  }

  /** Show a row's status: row color, select value, agent icon. */
  private showStatus({ row, tr }: LoadedRow): void {
    for (const [status, className] of Object.entries(STATUS_CLASSES)) {
      tr.classList.toggle(className, row.status === Number(status));
    }
    const select = tr.querySelector<HTMLSelectElement>(".results-status");
    if (select !== null) {
      select.value = String(row.status);
    }
    const agent = tr.querySelector<HTMLElement>(".results-agent");
    if (agent !== null) {
      agent.hidden = !row.agent_triaged;
    }
  }

  private selectRow(loaded: LoadedRow, checked: boolean, range: boolean): void {
    const previous = this.lastClicked === null ? undefined : this.loaded.get(this.lastClicked);
    if (range && previous !== undefined) {
      // The visible rows between the previous click and this one, in display order
      const rows = [...this.options.table.querySelectorAll<HTMLTableRowElement>("tr.tr-occurence")].filter(
        (tr) => tr.offsetParent !== null,
      );
      const from = rows.indexOf(previous.tr);
      const to = rows.indexOf(loaded.tr);
      if (from !== -1 && to !== -1) {
        for (const tr of rows.slice(Math.min(from, to), Math.max(from, to) + 1)) {
          this.setSelected(Number(tr.dataset.id), checked);
        }
      }
    }
    this.setSelected(loaded.row.id, checked);
    this.lastClicked = loaded.row.id;
    this.updateCheckboxes();
    this.changed();
  }

  /** Select or unselect a group's loaded rows; selecting first loads the first rows of its
   * unloaded groups. */
  private async selectGroup(group: Group, checked: boolean): Promise<void> {
    const leaves = group.leaf ? [group] : group.children;
    if (checked && group.leaf && group.total === null) {
      await this.loadRows(group);
    } else if (checked && !group.leaf) {
      await this.loadSubgroups(group);
    }
    for (const leaf of leaves) {
      for (const row of leaf.rows) {
        this.setSelected(row.id, checked);
      }
    }
    this.updateCheckboxes();
    this.changed();
  }

  private setSelected(id: number, checked: boolean): void {
    if (checked) {
      this.selected.add(id);
    } else {
      this.selected.delete(id);
    }
    const tr = this.loaded.get(id)?.tr;
    if (tr !== undefined) {
      tr.classList.toggle("selected", checked);
      const checkbox = tr.querySelector<HTMLInputElement>(".results-row-select");
      if (checkbox !== null) {
        checkbox.checked = checked;
      }
    }
  }

  /** Group checkboxes: checked when all the group's rows are selected (loaded or not),
   * indeterminate when some are. */
  private updateCheckboxes(): void {
    const show = (group: Group, selected: number, total: number): void => {
      if (group.checkbox !== null) {
        group.checkbox.checked = total > 0 && selected === total;
        group.checkbox.indeterminate = selected > 0 && selected < total;
      }
    };
    for (const top of this.groups) {
      const leaves = top.leaf ? [top] : top.children;
      let selectedRows = 0;
      for (const leaf of leaves) {
        const selected = leaf.rows.filter((row) => this.selected.has(row.id)).length;
        selectedRows += selected;
        show(leaf, selected, leaf.total ?? leaf.count);
      }
      show(top, selectedRows, top.count);
    }
  }

  private changed(): void {
    this.options.onChange(this.selected.size, this.total);
  }

  // ------------ Requests

  private post<T>(endpoint: string, body: unknown, write = false): Promise<T> {
    return postJson<T>(
      `/analysis/${this.options.analysisId}/results/${endpoint}`,
      body,
      write ? this.options.csrfToken : null,
    );
  }

  private fail(what: string, error: unknown): void {
    console.error(what, error);
    showToast("error", `${what}: ${error instanceof Error ? error.message : String(error)}`);
  }
}
