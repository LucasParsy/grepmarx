/**
 * Rules pack edition (rules/rules_packs_edit.html): the rules table, filtered by language,
 * with a selection kept across the table's pages.
 */

import "../common";
import { byId } from "../lib/dom";
import { expose } from "../lib/expose";
import DataTable from "../lib/datatables";

const table = new DataTable("#rules-list-table", {
  paging: false,
  // Search box only
  layout: { topStart: null, topEnd: "search", bottomStart: null, bottomEnd: null },
  columnDefs: [{ orderable: false, targets: 0 }],
  order: [[1, "desc"]],
});

// ------------ Language filter

/** Show the rules of a language (`"clear"`: all of them), and highlight its filter icon. */
function filterRules(selectedLanguage: string): void {
  for (const filter of document.getElementsByClassName("l-filter")) {
    filter.classList.remove("text-orange");
    filter.classList.add("text-gray");
  }
  const languages = table.columns(4);
  if (selectedLanguage === "clear") {
    languages.search("").draw();
    return;
  }
  const filter = byId(`filter-${selectedLanguage}`);
  filter.classList.remove("text-gray");
  filter.classList.add("text-orange");
  languages
    .search(`(^|,| )${selectedLanguage}($|,| )`, { regex: true, smart: false, caseInsensitive: true })
    .draw();
}

// ------------ Rules selection

/*
 * Only the checkboxes of the DataTable's current page are sent when the form is submitted:
 * the hidden input `#datatable-selection` keeps the comma-separated ids of the selected
 * lines instead.
 */

function selection(): HTMLInputElement {
  return byId<HTMLInputElement>("datatable-selection");
}

function selectedIds(): string[] {
  return selection().value.split(",");
}

function setSelectedIds(ids: string[]): void {
  selection().setAttribute("value", ids.join(","));
}

/** Check a line's checkbox and add its id to the selection. */
function selectLine(el: HTMLInputElement): void {
  el.checked = true;
  setSelectedIds([...selectedIds(), el.id]);
}

/** Uncheck a line's checkbox and remove its id from the selection. */
function deselectLine(el: HTMLInputElement): void {
  el.checked = false;
  const ids = selectedIds();
  const index = ids.indexOf(el.id);
  if (index !== -1) {
    ids.splice(index, 1);
  }
  setSelectedIds(ids);
}

/** Add or remove a line from the selection, as its checkbox is now. */
function toggleLine(el: HTMLInputElement): void {
  if (el.checked) {
    selectLine(el);
  } else {
    deselectLine(el);
  }
}

function isSelectedLine(el: HTMLInputElement): boolean {
  return selectedIds().includes(el.id);
}

/** Checkbox of a DataTable line (in its first cell). */
function lineCheckbox(row: HTMLTableRowElement): HTMLInputElement | undefined {
  const node = row.children[0]?.childNodes[1];
  return node instanceof HTMLInputElement ? node : undefined;
}

/** Check all the lines of the current DataTable page, or uncheck them all if they all are. */
function switchPageSelection(): void {
  const checkboxes = Array.from(table.rows({ page: "current" }).nodes())
    .map(lineCheckbox)
    .filter((checkbox) => checkbox !== undefined);
  const allChecked = checkboxes.every((checkbox) => checkbox.checked);
  for (const checkbox of checkboxes) {
    // Deselect first, so a line is never in the selection twice
    deselectLine(checkbox);
    if (!allChecked) {
      selectLine(checkbox);
    }
  }
}

/** Check the lines' checkboxes from the selection (after a DataTable redraw). */
function refreshSelectedLines(): void {
  for (const checkbox of document.querySelectorAll<HTMLInputElement>(".datatable-checkbox")) {
    checkbox.checked = isSelectedLine(checkbox);
  }
}

refreshSelectedLines();

expose({ filterRules, toggleLine, switchPageSelection });
