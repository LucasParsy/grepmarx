/**
 * Saved filters of the workbench: named queries of the results table (filters, search, grouping
 * and sort), kept in the browser and shared by all the projects. The list applies them, the save
 * button asks for a name (the selected filter's by default: saving under an existing name
 * replaces it), the delete button removes the selected one.
 */

import $ from "jquery";
import { showToast } from "../common";
import { byId } from "./dom";
import { element, type ResultsQuery } from "./results_table";

interface SavedFilter {
  name: string;
  query: ResultsQuery;
}

const STORAGE_KEY = "grepmarx.workbench.savedFilters";

export interface SavedFiltersOptions {
  /** The query to save. */
  current: () => ResultsQuery;
  /** A saved filter was picked ("No filter": no filters, default sort, same grouping). */
  onApply: (query: Partial<ResultsQuery>) => void;
}

function storedFilters(): SavedFilter[] {
  try {
    const saved: unknown = JSON.parse(localStorage.getItem(STORAGE_KEY) ?? "[]");
    return Array.isArray(saved)
      ? saved.filter((item) => typeof item?.name === "string" && Array.isArray(item.query?.groupBy))
      : [];
  } catch {
    return []; // invalid saved value
  }
}

export class SavedFilters {
  private readonly options: SavedFiltersOptions;
  private selected: string | null = null;

  constructor(options: SavedFiltersOptions) {
    this.options = options;
    const input = byId<HTMLInputElement>("save-filter-name");
    $("#modal-save-filter")
      .on("show.bs.modal", () => {
        input.value = this.selected ?? "";
      })
      .on("shown.bs.modal", () => input.select());
    byId("save-filter-form").addEventListener("submit", (event) => {
      event.preventDefault();
      const name = input.value.trim();
      if (name !== "" && this.save(name)) {
        $("#modal-save-filter").modal("hide");
      }
    });
    byId("saved-filter-delete").addEventListener("click", () => this.delete());
    this.show();
  }

  private save(name: string): boolean {
    const others = storedFilters().filter((saved) => saved.name !== name);
    const saved = [...others, { name, query: this.options.current() }];
    return this.store(saved.sort((a, b) => a.name.localeCompare(b.name)), name);
  }

  /** Delete the selected filter from the list; the results stay as they are. */
  private delete(): void {
    if (this.selected !== null && window.confirm(`Delete the saved filter "${this.selected}"?`)) {
      this.store(storedFilters().filter((saved) => saved.name !== this.selected), null);
    }
  }

  private store(saved: SavedFilter[], selected: string | null): boolean {
    try {
      localStorage.setItem(STORAGE_KEY, JSON.stringify(saved));
    } catch (error) {
      showToast("error", `Filters not saved: ${error instanceof Error ? error.message : String(error)}`);
      return false;
    }
    this.selected = selected;
    this.show();
    return true;
  }

  private apply(name: string | null, query: Partial<ResultsQuery>): void {
    this.selected = name;
    this.show();
    this.options.onApply(query);
  }

  /** Fill the list, and show the selected filter's name. */
  private show(): void {
    byId("saved-filters-label").textContent = this.selected ?? "Saved filters";
    byId<HTMLButtonElement>("saved-filter-delete").disabled = this.selected === null;
    const items = storedFilters().map(({ name, query }) => {
      const item = element("button", `dropdown-item${name === this.selected ? " active" : ""}`, name);
      item.type = "button";
      item.addEventListener("click", () => this.apply(name, query));
      return item;
    });
    const none = element("button", "dropdown-item", "No filter");
    none.type = "button";
    none.addEventListener("click", () => this.apply(null, { filters: {}, sort: null }));
    byId("saved-filters-menu").replaceChildren(...items, element("div", "dropdown-divider"), none);
  }
}
