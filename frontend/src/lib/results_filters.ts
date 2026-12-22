/**
 * Column filters of the workbench's results table: the active filters (shown as chips) and
 * the popover editing one field's filter. The filters have the format of
 * app/analysis/findings_query.py: `{field: {operator: value}}`, all conditions combined.
 */

import { element } from "./dom";
import { type FieldInfo, type Status, type Value, valueLabel } from "./results_columns";
import type { Filters } from "./results_table";

/** Operators of the text fields, one input each. */
const TEXT_OPERATORS: Record<string, { label: string; chip: string }> = {
  contains: { label: "Contains", chip: "contains" },
  not_contains: { label: "Does not contain", chip: "doesn't contain" },
  regex: { label: "Matches the regex", chip: "matches" },
  not_regex: { label: "Does not match the regex", chip: "doesn't match" },
};

/** Prefix of the operator inputs' names: a form's named inputs hide its own members, and an
 * input named "contains" would hide form.contains(). */
const INPUT_PREFIX = "filter-";

const MARGIN = 8; // pixels between the popover and the window's borders

export interface ResultsFiltersOptions {
  fields: FieldInfo[];
  statuses: Status[];
  /** Popover holding the edited filter. */
  popover: HTMLFormElement;
  /** Container of the active filters. */
  chips: HTMLElement;
  /** The filters changed. */
  onChange: (filters: Filters) => void;
}

export class ResultsFilters {
  private readonly options: ResultsFiltersOptions;
  private filters: Filters = {};
  private edited: FieldInfo | null = null;
  /** Element the popover was opened from (gets the focus back). */
  private anchor: HTMLElement | null = null;

  constructor(options: ResultsFiltersOptions) {
    this.options = options;
    const { popover } = options;
    popover.addEventListener("submit", (event) => {
      event.preventDefault();
      this.apply();
    });
    popover.addEventListener("click", (event) => {
      if ((event.target as HTMLElement).closest(".results-filter-clear") !== null && this.edited) {
        const { name } = this.edited;
        this.close();
        this.set(name, null);
      }
    });
    document.addEventListener("keydown", (event) => {
      if (event.key === "Escape" && !popover.hidden) {
        this.close();
      }
    });
    // mousedown: the click opening the popover comes after it
    document.addEventListener("mousedown", (event) => {
      if (!popover.hidden && !popover.contains(event.target as Node)) {
        this.close(false);
      }
    });
  }

  /** Replace all the filters, without calling onChange. */
  replace(filters: Filters): void {
    this.filters = filters;
    this.showChips();
  }

  /** Set the filter of a field (null: none). */
  set(name: string, filter: Record<string, unknown> | null): void {
    const { [name]: previous, ...others } = this.filters;
    if (JSON.stringify(previous ?? null) === JSON.stringify(filter)) {
      return;
    }
    this.filters = filter === null ? others : { ...this.filters, [name]: filter };
    this.showChips();
    this.options.onChange(this.filters);
  }

  /** Edit a field's filter in the popover, next to an element. */
  open(name: string, anchor: HTMLElement): void {
    const field = this.options.fields.find((candidate) => candidate.name === name);
    if (field === undefined) {
      return;
    }
    this.edited = field;
    this.anchor = anchor;
    const { popover } = this.options;
    const current = this.filters[name] ?? {};
    const body = element("div", "results-filter-body");
    if (field.kind === "enum") {
      const checked = (current.in as Value[] | undefined) ?? [];
      field.values.forEach((value, index) => {
        const label = element("label", "d-block font-weight-normal mb-1");
        const checkbox = element("input", "mr-2");
        checkbox.type = "checkbox";
        checkbox.value = String(index);
        checkbox.checked = checked.includes(value);
        label.append(checkbox, valueLabel(name, value, this.options.statuses));
        body.append(label);
      });
    } else {
      for (const [operator, { label: text }] of Object.entries(TEXT_OPERATORS)) {
        const label = element("label", "d-block font-weight-normal mb-1", text);
        const input = element("input", "form-control form-control-sm");
        input.type = "text";
        input.name = INPUT_PREFIX + operator;
        input.value = String(current[operator] ?? "");
        label.append(input);
        body.append(label);
      }
    }
    const buttons = element("div", "d-flex justify-content-between mt-2");
    const clear = element("button", "btn btn-sm btn-default results-filter-clear", "Clear");
    clear.type = "button";
    const apply = element("button", "btn btn-sm btn-primary", "Apply");
    apply.type = "submit";
    buttons.append(clear, apply);
    popover.replaceChildren(element("strong", "d-block mb-2", field.label), body, buttons);
    popover.hidden = false;
    // Under the anchor, moved to stay inside the window
    const { left, bottom } = anchor.getBoundingClientRect();
    const maxLeft = window.innerWidth - popover.offsetWidth - MARGIN;
    const maxTop = window.innerHeight - popover.offsetHeight - MARGIN;
    popover.style.left = `${Math.max(MARGIN, Math.min(left, maxLeft))}px`;
    popover.style.top = `${Math.max(MARGIN, Math.min(bottom, maxTop))}px`;
    popover.querySelector<HTMLInputElement>("input")?.focus();
  }

  private close(focus = true): void {
    this.options.popover.hidden = true;
    this.edited = null;
    if (focus) {
      this.anchor?.focus();
    }
  }

  private apply(): void {
    const field = this.edited;
    if (field === null) {
      return;
    }
    const inputs = [...this.options.popover.querySelectorAll<HTMLInputElement>("input")];
    let filter: Record<string, unknown>;
    if (field.kind === "enum") {
      const values = inputs.filter((input) => input.checked).map((input) => field.values[Number(input.value)]);
      // All the values: no filter
      filter = values.length > 0 && values.length < field.values.length ? { in: values } : {};
    } else {
      filter = Object.fromEntries(
        inputs
          .filter((input) => input.value !== "")
          .map((input) => [input.name.slice(INPUT_PREFIX.length), input.value]),
      );
    }
    this.close();
    this.set(field.name, Object.keys(filter).length > 0 ? filter : null);
  }

  /** One chip per filtered field: a click edits its filter, the cross removes it. */
  private showChips(): void {
    const { chips, fields, statuses } = this.options;
    chips.replaceChildren();
    for (const field of fields) {
      const filter = this.filters[field.name];
      if (filter === undefined) {
        continue;
      }
      const text = Object.entries(filter).map(([operator, value]) =>
        operator === "in"
          ? (value as Value[]).map((v) => valueLabel(field.name, v, statuses)).join(", ")
          : `${TEXT_OPERATORS[operator]?.chip ?? operator} “${String(value)}”`,
      );
      const chip = element("span", "btn-group btn-group-sm results-chip");
      const edit = element("button", "btn btn-default", `${field.label}: ${text.join(" and ")}`);
      edit.type = "button";
      edit.title = edit.textContent ?? "";
      edit.addEventListener("click", () => this.open(field.name, edit));
      const remove = element("button", "btn btn-default", "×");
      remove.type = "button";
      remove.setAttribute("aria-label", `Remove the ${field.label} filter`);
      remove.addEventListener("click", () => this.set(field.name, null));
      chip.append(edit, remove);
      chips.append(chip);
    }
  }
}
