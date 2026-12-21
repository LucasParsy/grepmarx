/** Teams table, newest first: teams settings (base/teams_setting.html) and user edition
 * (base/user_edit.html). */

import "../common";
import DataTable from "../lib/datatables";

new DataTable("#teams-list-table", { order: [[0, "desc"]] });
