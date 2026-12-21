/**
 * DataTables with the Bootstrap 4 styling and the Responsive extension, as the pages use
 * them: `new DataTable("#table", options)` (also installs jQuery's `$(…).DataTable()`).
 */

import "datatables.net-bs4/css/dataTables.bootstrap4.min.css";
import "datatables.net-responsive-bs4/css/responsive.bootstrap4.min.css";
import DataTable from "datatables.net-bs4";
import "datatables.net-responsive-bs4";

export default DataTable;
