/** Vulnerable dependencies (analysis/dependencies.html): one table per package type, and the
 * select boxes. */

import "../common";
import "select2/dist/css/select2.min.css";
import $ from "jquery";
import select2 from "select2/dist/js/select2.full.js";
import DataTable from "../lib/datatables";

select2(window, $);

for (const table of document.querySelectorAll<HTMLTableElement>("table[id^='vulnerable-deps-table-']")) {
  new DataTable(table, {
    responsive: true,
    lengthChange: false,
    autoWidth: false,
    paging: false,
    info: false,
  });
}

$(".select2").select2();
