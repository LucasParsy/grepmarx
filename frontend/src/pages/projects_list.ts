/** Projects list (projects/projects_list.html): newest first, refreshed while analyses run. */

import { checkAnalysisProgress } from "../common";
import DataTable from "../lib/datatables";

new DataTable("#projects-list-table", { order: [[0, "desc"]] });

if (document.querySelector(".check-status") !== null) {
  checkAnalysisProgress();
}
