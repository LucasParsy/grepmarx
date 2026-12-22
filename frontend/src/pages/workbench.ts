/**
 * Copyright (c) 2021 - present Orange Cyberdefense
 *
 * Workbench page (analysis_workbench.html): split panes, results table (grouping, filters,
 * search, saved filters, columns, selection, bulk triage), code view with the matched code highlighted, triage (status changes and
 * comments).
 */

import { showToast } from "../common";
import $ from "jquery";
import "enlighterjs/dist/enlighterjs.min.css";
import EnlighterJS from "enlighterjs/dist/enlighterjs.min.js";
import Mark from "mark.js";
import Split from "split.js";
import { byId, fetchHtml, jsonData } from "../lib/dom";
import { expose } from "../lib/expose";
import { ResultsFilters } from "../lib/results_filters";
import { type FieldInfo, type ResultsQuery, ResultsTable, type Status } from "../lib/results_table";
import { SavedFilters } from "../lib/saved_filters";

interface WorkbenchData {
  analysis_id: number;
  fields: FieldInfo[];
  statuses: Status[];
  max_group_fields: number;
  page_size: number;
}

const data = jsonData<WorkbenchData>("workbench-data");

// ------------ Split.js layout

Split(["#code", "#results"], {
  direction: "vertical",
  sizes: [65, 35],
  gutterSize: 6,
  cursor: "row-resize",
});

// ------------ Asynchronous elements loading

/** Load the details modal of an occurence (detection). */
async function ajaxOccurenceDetails(occurenceId: number | string): Promise<void> {
  byId("modal-occurence-details").innerHTML = await fetchHtml(
    `/analysis/occurence_details/${occurenceId}`,
  );
}

/** Show the code of an occurence (or the error page, without highlighting). */
async function ajaxOccurenceCode(occurenceId: number | string): Promise<void> {
  byId("code").innerHTML = await fetchHtml(`/analysis/codeview/${occurenceId}`);
  if (document.getElementById("anchor-line") === null) {
    return;
  }
  highLightCode(
    byId("anchor-line").innerText,
    byId("anchor-col-start").innerText,
    byId("anchor-col-end").innerText,
  );
}

// ------------ Code highlighting

/** Highlight the code view: the language, the lines of the match ("12" or "12-14"), and
 * more strongly the matched columns (1-based; from the templates, so given as strings). */
function highLightCode(lines: string, columnStart: string, columnEnd: string): void {
  const codeElement = byId("code-englight");
  EnlighterJS.enlight(codeElement, false); // remove the existing highlighting, if any
  EnlighterJS.enlight(codeElement, {
    theme: byId("highlight-theme").innerText,
    toolbarTop: "",
    toolbarBottom: "",
    language: byId("language").innerText,
    linehover: false,
    highlight: lines,
  });
  document.querySelector(`.${LINE_CLASS}`)?.scrollIntoView({
    block: "center",
    behavior: "smooth",
    inline: "start",
  });
  highlightColumns(Number(columnStart), Number(columnEnd));
}

/*
 * Column highlighting: EnlighterJS renders each highlighted line as a `div.enlighter-special`
 * of token spans. The spans between the start column (first line) and the end column (last
 * line) get the strong highlight class; spans crossing a boundary are split. On the lines
 * in between, leading indentation stays unhighlighted.
 */

const HIGHLIGHT_CLASS = "strong-highlight";
const LINE_CLASS = "enlighter-special";
const LEADING_SPACES = /^\s{2,}/;
const SPLIT_LEADING_SPACES = /^(\s{2,})(.*)/;

function highlightColumns(startCol: number, endCol: number): void {
  const lines = Array.from(document.getElementsByClassName(LINE_CLASS));
  if (lines.length === 1) {
    highlightLine(lines[0]!, startCol, endCol);
    return;
  }
  lines.forEach((line, index) => {
    if (index === 0) {
      highlightLine(line, startCol, null);
    } else if (index === lines.length - 1) {
      highlightLine(line, null, endCol);
    } else {
      highlightWholeLine(line);
    }
  });
}

/** Highlight a whole line, except its leading indentation. */
function highlightWholeLine(line: Element): void {
  for (const span of Array.from(line.getElementsByTagName("span"))) {
    if (LEADING_SPACES.test(span.textContent ?? "")) {
      splitLeadingSpaces(span);
    } else {
      span.classList.add(HIGHLIGHT_CLASS);
    }
  }
}

/** Highlight a line's spans from a start column and / or up to an end column (null: from
 * the line start / to the line end). */
function highlightLine(line: Element, startCol: number | null, endCol: number | null): void {
  let startFound = false;
  let column = 1; // column of the current span's first character
  for (const span of Array.from(line.getElementsByTagName("span"))) {
    const text = span.textContent ?? "";
    const start = column;
    const end = column + text.length;
    column = end;
    if (endCol && start >= endCol) {
      continue;
    }
    const crossesEnd = Boolean(endCol) && end > endCol!;
    if (startCol !== null && !startFound && end > startCol) {
      startFound = true;
      const offset = startCol - start;
      if (offset > 0 && crossesEnd) {
        const endOffset = endCol! - start;
        replaceSpan(span, [
          [text.substring(0, offset), false],
          [text.substring(offset, endOffset), true],
          [text.substring(endOffset), false],
        ]);
      } else if (offset > 0) {
        replaceSpan(span, [
          [text.substring(0, offset), false],
          [text.substring(offset), true],
        ]);
      } else if (crossesEnd) {
        splitAtEnd(span, endCol! - start);
      } else {
        span.classList.add(HIGHLIGHT_CLASS);
      }
    } else if (startCol === null || startFound) {
      if (crossesEnd) {
        splitAtEnd(span, endCol! - start);
      } else if (startCol === null && LEADING_SPACES.test(text)) {
        splitLeadingSpaces(span);
      } else {
        span.classList.add(HIGHLIGHT_CLASS);
      }
    }
  }
}

/** Highlight a span up to a position, not after it. */
function splitAtEnd(span: HTMLSpanElement, position: number): void {
  const text = span.textContent ?? "";
  replaceSpan(span, [
    [text.substring(0, position), true],
    [text.substring(position), false],
  ]);
}

/** Highlight a span after its leading indentation. */
function splitLeadingSpaces(span: HTMLSpanElement): void {
  const match = (span.textContent ?? "").match(SPLIT_LEADING_SPACES);
  if (match) {
    replaceSpan(span, [
      [match[1]!, false],
      [match[2]!, true],
    ]);
  }
}

/** Replace a span by spans of the same token class holding parts of its text, each
 * highlighted or not (empty parts are dropped). */
function replaceSpan(span: HTMLSpanElement, parts: [text: string, highlight: boolean][]): void {
  const baseClass = span.className.replace(` ${HIGHLIGHT_CLASS}`, "");
  for (const [text, highlight] of parts) {
    if (text) {
      const part = document.createElement("span");
      part.className = highlight ? `${baseClass} ${HIGHLIGHT_CLASS}` : baseClass;
      part.textContent = text;
      span.before(part);
    }
  }
  span.remove();
}

// ------------ User selection highlighting

/** Mark every occurrence of the selected text in the code view. */
function highlightSelectedCode(): void {
  const marker = new Mark(document.querySelector(".enlighter"));
  marker.unmark();
  marker.mark(document.getSelection()?.toString() ?? "", {
    acrossElements: true,
    separateWordSearch: false,
    caseSensitive: true,
  });
}

// ------------ Triage: status changes and comments

/** CSRF token of the page (absent when CSRF protection is disabled). */
function csrfToken(): string | null {
  const input = document.querySelector<HTMLInputElement>('#triage-csrf input[name="csrf_token"]');
  return input ? input.value : null;
}

const COLUMN_WIDTHS_KEY = "grepmarx.workbench.columnWidths";

/** Column widths saved in the browser: `{column id: pixels}`. */
function savedWidths(): Record<string, number> {
  try {
    const saved = Object.entries(JSON.parse(localStorage.getItem(COLUMN_WIDTHS_KEY) ?? "{}") ?? {});
    return Object.fromEntries(saved.filter((entry): entry is [string, number] => typeof entry[1] === "number"));
  } catch {
    return {}; // invalid saved value
  }
}

const columnWidths = savedWidths();

const table = new ResultsTable({
  analysisId: data.analysis_id,
  fields: data.fields,
  statuses: data.statuses,
  pageSize: data.page_size,
  csrfToken: csrfToken(),
  table: byId<HTMLTableElement>("results-table"),
  scroller: byId("results-scroll"),
  message: byId("results-message"),
  onOpen: (row) => void ajaxOccurenceCode(row.id),
  onDetails: (row) => void ajaxOccurenceDetails(row.id),
  onFilter: (field, button) => filters.open(field, button),
  columnWidths,
  onResize: () => localStorage.setItem(COLUMN_WIDTHS_KEY, JSON.stringify(columnWidths)),
  onChange: showSelection,
});

const filters = new ResultsFilters({
  fields: data.fields,
  statuses: data.statuses,
  popover: byId<HTMLFormElement>("results-filter"),
  chips: byId("results-chips"),
  onChange: (active) => void table.load({ filters: active }),
});

/** Status form of the details modal: save, then reload the modal (history). The form's
 * onsubmit prevents the default submission. */
async function submitTriageStatus(form: HTMLFormElement, occurenceId: string): Promise<void> {
  const field = (name: string): string =>
    (form.elements.namedItem(name) as HTMLSelectElement | HTMLTextAreaElement).value;
  try {
    await table.setStatus([Number(occurenceId)], Number(field("status")), field("reason") || undefined);
  } catch (error) {
    showToast("error", `Status not saved: ${error instanceof Error ? error.message : String(error)}`);
  }
  await ajaxOccurenceDetails(occurenceId);
}

/** Comment form of the details modal: the response is the modal with the new comment
 * (or the form's errors, with HTTP 400). The form's onsubmit prevents the default
 * submission. */
async function submitComment(form: HTMLFormElement, occurenceId: string): Promise<void> {
  try {
    const response = await fetch(`/analysis/occurence_details/${occurenceId}/comment`, {
      method: "POST",
      body: new FormData(form),
    });
    byId("modal-occurence-details").innerHTML = await response.text();
  } catch (error) {
    console.error("Error:", error);
  }
}

// ------------ Selection and bulk actions

function showSelection(selected: number, total: number): void {
  byId("results-total").textContent = `${total} result${total === 1 ? "" : "s"}`;
  byId("selection-actions").classList.toggle("d-none", selected === 0);
  byId("selection-count").textContent = `${selected} selected`;
}

function errorText(error: unknown): string {
  return error instanceof Error ? error.message : String(error);
}

byId("selection-clear").addEventListener("click", () => table.clearSelection());

byId("bulk-status-apply").addEventListener("click", async () => {
  const status = Number(byId<HTMLSelectElement>("bulk-status").value);
  const reasonInput = byId<HTMLInputElement>("bulk-reason");
  try {
    const changed = await table.setStatus(table.selectedIds(), status, reasonInput.value || undefined);
    reasonInput.value = "";
    showToast("success", `Status changed on ${changed} finding${changed === 1 ? "" : "s"}.`);
  } catch (error) {
    showToast("error", `Status not saved: ${errorText(error)}`);
  }
});

byId("bulk-comment-form").addEventListener("submit", async (event) => {
  event.preventDefault();
  const text = byId<HTMLTextAreaElement>("bulk-comment-text");
  try {
    const commented = await table.comment(table.selectedIds(), text.value);
    text.value = "";
    $("#modal-bulk-comment").modal("hide");
    showToast("success", `Comment added to ${commented} finding${commented === 1 ? "" : "s"}.`);
  } catch (error) {
    showToast("error", `Comment not saved: ${errorText(error)}`);
  }
});

byId("results-refresh").addEventListener("click", () => void table.load());

// ------------ Grouping

const GROUP_BY_KEY = "grepmarx.workbench.groupBy";
const DEFAULT_GROUP_BY = ["severity", "vulnerability"];
const groupable = data.fields.filter((field) => field.groupable);

/** List of names saved in the browser, without the unknown ones (null: nothing saved). */
function savedNames(key: string, known: string[]): string[] | null {
  try {
    const saved: unknown = JSON.parse(localStorage.getItem(key) ?? "null");
    return Array.isArray(saved) ? saved.filter((name) => known.includes(name)) : null;
  } catch {
    return null; // invalid saved value
  }
}

let groupBy =
  savedNames(GROUP_BY_KEY, groupable.map((field) => field.name))?.slice(0, data.max_group_fields) ??
  DEFAULT_GROUP_BY;

/** Group picker menu: one item per groupable field, then "No grouping". */
function buildGroupPicker(): void {
  const menu = byId("group-picker-menu");
  for (const field of groupable) {
    const item = document.createElement("button");
    item.type = "button";
    item.className = "dropdown-item d-flex justify-content-between align-items-center";
    item.dataset.field = field.name;
    const badge = document.createElement("span");
    badge.className = "badge badge-primary ml-3";
    item.append(field.label, badge);
    menu.append(item);
  }
  const divider = document.createElement("div");
  divider.className = "dropdown-divider";
  const clear = document.createElement("button");
  clear.type = "button";
  clear.className = "dropdown-item";
  clear.dataset.field = "";
  clear.textContent = "No grouping";
  menu.append(divider, clear);
}

/** Show the grouping: label "A › B › C", menu items numbered in the order picked (updated in
 * place, so the focused item keeps the focus). */
function showGroupPicker(): void {
  const label = (name: string): string => groupable.find((field) => field.name === name)?.label ?? name;
  byId("group-picker-label").textContent = groupBy.length ? groupBy.map(label).join(" › ") : "none";
  for (const item of byId("group-picker-menu").querySelectorAll<HTMLButtonElement>("button[data-field]")) {
    const name = item.dataset.field ?? "";
    if (name === "") {
      continue;
    }
    const position = groupBy.indexOf(name);
    item.disabled = position === -1 && groupBy.length >= data.max_group_fields;
    item.querySelector(".badge")!.textContent = position === -1 ? "" : String(position + 1);
  }
}

/** A menu item adds its field after the picked ones, or removes it; the menu stays open. */
byId("group-picker-menu").addEventListener("click", (event) => {
  event.stopPropagation();
  const item = (event.target as HTMLElement).closest<HTMLButtonElement>("button[data-field]");
  if (item === null) {
    return;
  }
  const name = item.dataset.field ?? "";
  if (name === "") {
    groupBy = [];
  } else if (groupBy.includes(name)) {
    groupBy = groupBy.filter((picked) => picked !== name);
  } else if (groupBy.length < data.max_group_fields) {
    groupBy = [...groupBy, name];
  }
  setGroupBy(groupBy);
  void table.load({ groupBy });
});

/** Save and show a grouping in the picker. */
function setGroupBy(names: string[]): void {
  groupBy = names;
  localStorage.setItem(GROUP_BY_KEY, JSON.stringify(groupBy));
  showGroupPicker();
}

// ------------ Filters, search

for (const field of data.fields) {
  const item = document.createElement("button");
  item.type = "button";
  item.className = "dropdown-item";
  item.textContent = field.label;
  item.addEventListener("click", () => filters.open(field.name, byId("filter-picker")));
  byId("filter-picker-menu").append(item);
}

const SEARCH_DELAY_MS = 300;
let searchTimer: number | undefined;

/** Search while typing: the text in any of the text fields. */
byId("results-search").addEventListener("input", (event) => {
  const text = (event.target as HTMLInputElement).value.trim();
  window.clearTimeout(searchTimer);
  searchTimer = window.setTimeout(
    () => filters.set("any", text === "" ? null : { contains: text }),
    SEARCH_DELAY_MS,
  );
});

/** Show a saved filter: in the search box, the chips and the group picker, then the results. */
function applyQuery(query: Partial<ResultsQuery>): void {
  window.clearTimeout(searchTimer);
  const active = query.filters ?? {};
  byId<HTMLInputElement>("results-search").value = String(active.any?.contains ?? "");
  filters.replace(active);
  if (query.groupBy !== undefined) {
    setGroupBy(query.groupBy);
  }
  void table.load(query);
}

new SavedFilters({ current: () => table.currentQuery(), onApply: applyQuery });

// ------------ Shown columns

const HIDDEN_COLUMNS_KEY = "grepmarx.workbench.hiddenColumns";
const columns = table.hideableColumns();
let hiddenColumns = savedNames(HIDDEN_COLUMNS_KEY, columns.map((column) => column.id)) ?? [];

for (const column of columns) {
  const label = document.createElement("label");
  label.className = "dropdown-item font-weight-normal mb-0";
  const checkbox = document.createElement("input");
  checkbox.type = "checkbox";
  checkbox.className = "mr-2";
  checkbox.checked = !hiddenColumns.includes(column.id);
  checkbox.addEventListener("change", () => {
    hiddenColumns = hiddenColumns.filter((id) => id !== column.id);
    if (!checkbox.checked) {
      hiddenColumns.push(column.id);
    }
    localStorage.setItem(HIDDEN_COLUMNS_KEY, JSON.stringify(hiddenColumns));
    table.setHiddenColumns(hiddenColumns);
  });
  label.append(checkbox, column.label);
  byId("column-picker-menu").append(label);
}
// The menu stays open while columns are picked
byId("column-picker-menu").addEventListener("click", (event) => event.stopPropagation());

expose({
  highLightCode,
  highlightSelectedCode,
  submitTriageStatus,
  submitComment,
});

// ------------ Initial display: the results, the first row's code

buildGroupPicker();
showGroupPicker();
table.setHiddenColumns(hiddenColumns);
void table.load({ groupBy });
