/**
 * Types of the libraries that ship none, typed only as far as grepmarx uses them (jQuery:
 * @types/jquery; DataTables, Chart.js, Split.js: their own types).
 */

/** AdminLTE 3 (frontend/vendor/adminlte/): jQuery plugins, installed on import. */
declare module "*/vendor/adminlte/adminlte.min.js";

/** Bootstrap 4: jQuery plugins, installed on import. */
declare module "bootstrap/dist/js/bootstrap.bundle.js";

/** An AdminLTE toast (`$(document).Toasts("create", toast)`). */
interface AdminLteToast {
  class: string;
  title: string;
  subtitle?: string;
  body?: string;
  autohide?: boolean;
  /** Milliseconds before an autohide toast hides. */
  delay?: number;
}

interface JQuery {
  /** AdminLTE toasts. */
  Toasts(action: "create", toast: AdminLteToast): JQuery;
  /** Bootstrap modals. */
  modal(action: "show" | "hide" | "toggle"): JQuery;
  /** Select2 (select boxes with search). */
  select2(): JQuery;
}

/** Select2, full build: a factory installing the jQuery plugin on the given jQuery. */
declare module "select2/dist/js/select2.full.js" {
  export default function select2(root: Window, jQuery: JQueryStatic): JQueryStatic;
}

/** EnlighterJS: code highlighting of the code view (exported by vite.config.ts). */
declare module "enlighterjs/dist/enlighterjs.min.js" {
  const EnlighterJS: {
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
  export default EnlighterJS;
}

/** mark.js: highlights the text selected in the code view. */
declare module "mark.js" {
  export default class Mark {
    constructor(context: Element | null);
    mark(
      keyword: string,
      options: { acrossElements: boolean; separateWordSearch: boolean; caseSensitive: boolean },
    ): void;
    unmark(): void;
  }
}
