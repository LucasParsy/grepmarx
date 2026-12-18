/**
 * Types of the vendored libraries (app/base/static/assets/plugins/) that the page scripts
 * use: loaded by <script> tags as globals, typed only as far as grepmarx uses them.
 */

/** Split.js: resizable split panes. */
declare function Split(
  selectors: string[],
  options: { direction?: "horizontal" | "vertical"; sizes?: number[]; gutterSize?: number; cursor?: string },
): unknown;

/** EnlighterJS: code highlighting of the code view. */
declare const EnlighterJS: {
  /** Highlight an element, or remove its highlighting (`false`). */
  enlight(
    element: Element,
    options:
      | false
      | {
          theme: string;
          toolbarTop: string;
          toolbarBottom: string;
          language: string;
          linehover: boolean;
          /** Lines to emphasize: "12" or "12-14" */
          highlight: string;
        },
  ): void;
};

/** mark.js: highlights the text selected in the code view. */
declare class Mark {
  constructor(context: Element | null);
  mark(
    keyword: string,
    options: { acrossElements: boolean; separateWordSearch: boolean; caseSensitive: boolean },
  ): void;
  unmark(): void;
}

/** DataTables (through jQuery), as page scripts create it: `var dataTable = $('#table')`. */
interface JQueryDataTable {
  DataTable(): {
    rows(selector: { page: "current" }): { nodes(): ArrayLike<HTMLTableRowElement> };
  };
}

interface Window {
  /** The page's DataTable (rules pack page), see grepmarx-common's line selection. */
  dataTable?: JQueryDataTable;
}
