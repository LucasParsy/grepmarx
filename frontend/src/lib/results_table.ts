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
 *
 * Column headers sort the rows inside their groups (ascending, descending, default order) and
 * open the filter of their field (results_filters.ts).
 */

import { showError } from "../common";
import { element, postJson } from "./dom";
import {
  type Column,
  type FieldInfo,
  type Row,
  type Status,
  tableColumns,
  type Value,
  valueNode,
} from "./results_columns";

/** Filters: `{field: {operator: value}}` (findings_query.filter_conditions()). */
export type Filters = Record<string, Record<string, unknown>>;

/** Order of the rows: a key of findings_query.SORTS. */
export interface Sort {
  field: string;
  descending: boolean;
}

/** What the table shows. */
export interface ResultsQuery {
  /** 0 to 3 fields. */
  groupBy: string[];
  filters: Filters;
  /** null: the default order (most severe first). */
  sort: Sort | null;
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
  /** The filter button of a column header was clicked. */
  onFilter: (field: string, button: HTMLElement) => void;
  /** Widths chosen by the user, in pixels, by column id. */
  columnWidths: Record<string, number>;
  /** The user resized a column (columnWidths is up to date). */
  onResize: () => void;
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
  /** Offset of the next page (see setStatus()). */
  offset: number;
  /** Rows matching, known once the first page is loaded. */
  total: number | null;
  loading: Promise<void> | null;
  /** Last row while more rows can be loaded: its visibility loads the next page. */
  sentinel: HTMLTableRowElement | null;
}

interface LoadedRow {
  row: Row;
  tr: HTMLTableRowElement;
  group: Group;
}

/** Smallest width of a resized column, and of the column taking the remaining width (pixels). */
const MIN_COLUMN_WIDTH = 40;
const MIN_FLEXIBLE_WIDTH = 100;

/** Row classes of the triage statuses (confirmed, false positive). */
const STATUS_CLASSES: Record<number, string> = { 1: "confirmed", 2: "false-positive" };

export class ResultsTable {
  private readonly options: ResultsTableOptions;
  private query: ResultsQuery = { groupBy: [], filters: {}, sort: null };
  /** Ids of the columns the user hides. */
  private hiddenColumns: string[] = [];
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

  /** What the table shows. */
  currentQuery(): ResultsQuery {
    return this.query;
  }

  /** Ids of the selected rows. */
  selectedIds(): number[] {
    return [...this.selected];
  }

  /** Load the results with some changes of the query (none: reload). Groups that are open
   * stay so if they still exist, otherwise the first one opens. */
  async load(changes: Partial<ResultsQuery> = {}): Promise<void> {
    const generation = ++this.generation;
    const groupBy = changes.groupBy ?? this.query.groupBy;
    const sameGroups = JSON.stringify(groupBy) === JSON.stringify(this.query.groupBy);
    this.query = { ...this.query, ...changes };
    let counts: GroupCount[] = [];
    if (groupBy.length > 0) {
      try {
        counts = await this.fetchCounts();
      } catch (error) {
        if (generation === this.generation) {
          this.clear();
          this.showMessage("Results not loaded.");
          this.changed();
          showError("Results not loaded", error);
        }
        return;
      }
      if (generation !== this.generation) {
        return;
      }
    }
    const open = new Set(
      sameGroups
        ? [...this.groups, ...this.leaves].filter((group) => group.open).map((group) => this.key(group.values))
        : [],
    );
    this.clear();
    if (groupBy.length === 0) {
      const root = this.newGroup({}, 0, true);
      this.groups = [root];
      this.leaves = [root];
      this.options.table.append(root.body);
    } else {
      this.buildGroups(counts);
      this.total = counts.reduce((sum, group) => sum + group.count, 0);
      this.showMessage(this.total === 0 ? "No results." : null);
    }
    this.changed();
    await this.openGroups(open);
    // Show the code of the first row, when the page opens
    const firstRow = this.leaves.find((leaf) => leaf.rows.length > 0)?.rows[0];
    if (generation === this.generation && this.activeId === null && firstRow !== undefined) {
      this.open(firstRow);
    }
  }

  /** Empty the table (a header without rows). */
  private clear(): void {
    this.columns = this.visibleColumns();
    this.observer.disconnect();
    this.groups = [];
    this.leaves = [];
    this.loaded.clear();
    this.selected.clear();
    this.lastClicked = null;
    this.total = 0;
    this.options.table.replaceChildren(this.head());
    this.showMessage(null);
  }

  /** Open the groups with these keys, or the first group; if none of them holds rows, also
   * open the first subgroup. */
  private async openGroups(keys: Set<string>): Promise<void> {
    let groups = [...new Set([...this.groups, ...this.leaves])].filter((group) =>
      keys.has(this.key(group.values)),
    );
    if (groups.length === 0) {
      const first = this.groups[0];
      groups = first === undefined ? [] : [first];
    }
    if (!groups.some((group) => group.leaf)) {
      groups.push(...(groups[0]?.children.slice(0, 1) ?? []));
    }
    await Promise.all(groups.map((group) => this.toggle(group)));
  }

  /** Text shown under the table's header (null: none). */
  private showMessage(text: string | null): void {
    this.options.message.textContent = text;
    this.options.message.classList.toggle("d-none", text === null);
  }

  /** The columns that can be hidden. */
  hideableColumns(): { id: string; label: string }[] {
    return this.allColumns().filter((column) => column.label !== "");
  }

  /** Hide these columns (ids), without reloading the results. */
  setHiddenColumns(ids: string[]): void {
    this.hiddenColumns = ids;
    this.columns = this.visibleColumns();
    const { table } = this.options;
    table.tHead?.replaceWith(this.head());
    for (const loaded of this.loaded.values()) {
      this.renderCells(loaded);
    }
    for (const cell of table.querySelectorAll<HTMLTableCellElement>(".results-group td, .results-more td")) {
      cell.colSpan = this.columns.length;
    }
  }

  /**
   * Set the triage status of rows' findings (one batch), and show it. The rows stay where they
   * are until the next load, even if they no longer match the filters.
   */
  async setStatus(ids: number[], status: number, reason?: string): Promise<number> {
    const result = await this.post<{ changed: number }>("status", { ids, status, reason }, true);
    for (const id of ids) {
      const loaded = this.loaded.get(id);
      if (loaded !== undefined) {
        loaded.row.status = status;
        loaded.row.agent_triaged = false;
        this.showStatus(loaded);
        // The row may have left the rows before the next page (filter, group or sort by
        // status): start that page one row earlier. Rows already loaded are skipped.
        loaded.group.offset = Math.max(0, loaded.group.offset - 1);
      }
    }
    const { groupBy, filters } = this.query;
    if ([...groupBy, ...Object.keys(filters)].some((name) => ["status", "agent_triaged"].includes(name))) {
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

  private allColumns(): Column[] {
    return tableColumns(this.options.statuses, (row) => this.selected.has(row.id));
  }

  private visibleColumns(): Column[] {
    const columns = this.allColumns().filter(
      (column) =>
        !this.hiddenColumns.includes(column.id) &&
        !(column.hideGrouped && this.query.groupBy.includes(column.field ?? "")),
    );
    // One column takes the remaining width: the snippet, or the first one with a relative width
    const flexible =
      columns.find((column) => column.width === "") ?? columns.find((column) => column.width.endsWith("%"));
    return columns.map((column) => {
      const chosen = this.options.columnWidths[column.id];
      if (column === flexible) {
        return { ...column, width: "" };
      }
      return chosen === undefined ? column : { ...column, width: `${chosen}px` };
    });
  }

  private head(): HTMLTableSectionElement {
    const head = element("thead", "thead-light");
    const tr = element("tr");
    const flexible = this.columns.findIndex((column) => column.width === "");
    this.columns.forEach((column, index) => {
      const th = element("th");
      th.style.width = column.width;
      this.renderHead(column, th);
      if (flexible !== -1 && index !== flexible && column.label !== "") {
        th.append(this.resizeHandle(column, index < flexible));
      }
      tr.append(th);
    });
    head.append(tr);
    return head;
  }

  /**
   * Border of a column to drag (a double click restores the default width). The flexible column
   * gains or loses the difference, so the border to drag is the one on its side: the right one
   * of the columns before it, the left one of the columns after it.
   */
  private resizeHandle(column: Column, right: boolean): HTMLElement {
    const { columnWidths, onResize, table } = this.options;
    const handle = element("span", `results-resize results-resize-${right ? "right" : "left"}`);
    handle.title = "Drag to resize, double-click to reset";
    handle.addEventListener("pointerdown", (event) => {
      event.preventDefault();
      const th = handle.closest("th")!;
      const flexible = table.tHead!.rows[0]!.cells[this.columns.findIndex(({ width }) => width === "")]!;
      const start = th.offsetWidth;
      const max = start + flexible.offsetWidth - MIN_FLEXIBLE_WIDTH;
      const move = ({ clientX }: PointerEvent): void => {
        const change = right ? clientX - event.clientX : event.clientX - clientX;
        columnWidths[column.id] = Math.round(Math.max(MIN_COLUMN_WIDTH, Math.min(start + change, max)));
        th.style.width = `${columnWidths[column.id]}px`;
      };
      handle.setPointerCapture(event.pointerId);
      handle.addEventListener("pointermove", move);
      handle.addEventListener(
        "lostpointercapture",
        () => {
          handle.removeEventListener("pointermove", move);
          onResize();
        },
        { once: true },
      );
    });
    handle.addEventListener("dblclick", () => {
      delete columnWidths[column.id];
      this.columns = this.visibleColumns();
      table.tHead?.replaceWith(this.head());
      onResize();
    });
    return handle;
  }

  /** Header of a column: its label (sorts the rows) and the button of its field's filter. */
  private renderHead(column: Column, th: HTMLTableCellElement): void {
    const text = column.head ?? column.label;
    if (column.sort === undefined) {
      th.textContent = text;
      return;
    }
    const { sort, filters } = this.query;
    const label = element("button", "results-head-button results-sort", text);
    label.type = "button";
    label.dataset.sort = column.sort;
    label.title = `Sort by ${column.label.toLowerCase()}`;
    if (sort?.field === column.sort) {
      th.setAttribute("aria-sort", sort.descending ? "descending" : "ascending");
      label.append(element("span", `fas fa-sort-${sort.descending ? "down" : "up"} ml-1`));
    }
    th.append(label);
    if (column.field !== undefined) {
      const active = filters[column.field] !== undefined;
      const filter = element("button", `results-head-button results-filter-button${active ? " active" : ""}`);
      filter.type = "button";
      filter.dataset.field = column.field;
      filter.title = `Filter by ${column.field}`;
      filter.setAttribute("aria-label", filter.title);
      filter.append(element("span", "fas fa-filter"));
      th.append(filter);
    }
  }

  /** The tree of groups from the counts of every combination of the grouped fields. */
  private buildGroups(counts: GroupCount[]): void {
    const [first] = this.query.groupBy as [string, ...string[]];
    const twoLevels = this.query.groupBy.length > 1;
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
      offset: 0,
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
    const fields = level === 1 ? this.query.groupBy.slice(0, 1) : this.query.groupBy.slice(1);
    fields.forEach((name, index) => {
      if (index > 0) {
        label.append(" › ");
      }
      label.append(valueNode(name, values[name] ?? null, this.options.statuses, true));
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

  /** Key of a group: its values of the grouped fields, in their order (the
   * answers' objects don't keep it: Flask sorts their keys). */
  private key(values: Record<string, Value>): string {
    return JSON.stringify(this.query.groupBy.map((name) => values[name] ?? null));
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
    if (group.loading === null && (group.total === null || group.offset < group.total)) {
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
        offset: group.offset,
        limit: this.options.pageSize,
        filters: this.query.filters,
        sort: this.query.sort,
      });
    } catch (error) {
      if (generation === this.generation) {
        showError("Results not loaded", error);
        if (group.header === null && group.total === null) {
          this.showMessage("Results not loaded.");
        }
      }
      return;
    }
    if (generation !== this.generation) {
      return;
    }
    this.appendRows(group, page.rows, page.total);
    if (group.header === null) {
      // No grouping: the root group's total is the number of results
      this.total = page.total;
      this.showMessage(group.rows.length === 0 ? "No results." : null);
    }
    this.updateCheckboxes();
    this.changed();
  }

  /** Add a page at the end of a last-level group, without the rows it already has. */
  private appendRows(group: Group, page: Row[], total: number): void {
    group.total = total;
    group.offset = page.length > 0 ? group.offset + page.length : total;
    const rows = page.filter((row) => !this.loaded.has(row.id));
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
      page = await this.post<RowsPage>("rows", {
        within: top.values,
        limit: this.options.pageSize,
        filters: this.query.filters,
        sort: this.query.sort,
      });
    } catch (error) {
      showError("Results not loaded", error);
      return;
    }
    if (generation !== this.generation) {
      return;
    }
    const rows = new Map<Group, Row[]>();
    for (const leaf of unloaded.values()) {
      rows.set(leaf, []);
    }
    for (const row of page.rows) {
      const leaf = unloaded.get(this.key(row as unknown as Record<string, Value>));
      if (leaf !== undefined) {
        rows.get(leaf)!.push(row);
      }
    }
    for (const [leaf, leafRows] of rows) {
      if (leafRows.length > 0 && leaf.total === null) {
        this.appendRows(leaf, leafRows, leaf.count);
      }
    }
  }

  /** Keep a sentinel row at the end of a group while it has rows to load. */
  private updateSentinel(group: Group): void {
    const more = group.total !== null && group.offset < group.total;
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
    tr.classList.toggle("active", row.id === this.activeId);
    const loaded = { row, tr, group };
    this.loaded.set(row.id, loaded);
    this.renderCells(loaded);
    return tr;
  }

  private renderCells(loaded: LoadedRow): void {
    const cells = this.columns.map((column) => {
      const cell = element("td");
      column.render(loaded.row, cell);
      return cell;
    });
    loaded.tr.replaceChildren(...cells);
    this.showStatus(loaded);
  }

  /** Counts of every combination of the grouped fields, with the filters. */
  private async fetchCounts(): Promise<GroupCount[]> {
    const { groupBy, filters } = this.query;
    return (await this.post<{ groups: GroupCount[] }>("groups", { by: groupBy, filters })).groups;
  }

  /** Update the group counts and the total (after status changes, when grouped or filtered by
   * status). Rows stay in their group until the next load. */
  private async refreshCounts(): Promise<void> {
    const generation = this.generation;
    let counts: GroupCount[] = [];
    let total = 0;
    try {
      if (this.query.groupBy.length === 0) {
        const { filters } = this.query;
        total = (await this.post<RowsPage>("rows", { filters, limit: 1 })).total;
      } else {
        counts = await this.fetchCounts();
        total = counts.reduce((sum, group) => sum + group.count, 0);
      }
    } catch (error) {
      showError("Group counts not updated", error);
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
    this.total = total;
    this.changed();
  }

  // ------------ Rows: opening, status, selection

  private onClick(event: MouseEvent): void {
    const target = event.target as HTMLElement;
    const headButton = target.closest<HTMLElement>(".results-head-button");
    if (headButton !== null) {
      if (headButton.dataset.sort !== undefined) {
        void this.toggleSort(headButton.dataset.sort);
      } else {
        this.options.onFilter(headButton.dataset.field ?? "", headButton);
      }
      return;
    }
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

  /** Sort by a key: ascending, then descending, then the default order. */
  private async toggleSort(field: string): Promise<void> {
    const { sort } = this.query;
    if (sort?.field !== field) {
      await this.load({ sort: { field, descending: false } });
    } else {
      await this.load({ sort: sort.descending ? null : { field, descending: true } });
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
      showError("Status not saved", error);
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

  /** Group checkboxes: checked when all the group's rows are loaded and selected,
   * indeterminate when some are selected. */
  private updateCheckboxes(): void {
    for (const top of this.groups) {
      const leaves = top.leaf ? [top] : top.children;
      let anySelected = false;
      let allSelected = true;
      for (const leaf of leaves) {
        const selected = leaf.rows.filter((row) => this.selected.has(row.id)).length;
        const complete = leaf.total !== null && leaf.sentinel === null;
        const all = complete && selected > 0 && selected === leaf.rows.length;
        this.showCheckbox(leaf, selected > 0, all);
        anySelected ||= selected > 0;
        allSelected &&= all;
      }
      this.showCheckbox(top, anySelected, anySelected && allSelected);
    }
  }

  private showCheckbox({ checkbox }: Group, some: boolean, all: boolean): void {
    if (checkbox !== null) {
      checkbox.checked = all;
      checkbox.indeterminate = some && !all;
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
}
