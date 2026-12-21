/** Team edition (base/team_edit.html): members table, newest first. */

import "../common";
import DataTable from "../lib/datatables";

new DataTable("#member-list-table", { order: [[0, "desc"]] });
