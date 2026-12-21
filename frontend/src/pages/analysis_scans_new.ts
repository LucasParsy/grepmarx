/** New scan form (analysis/analysis_scans_new.html): languages chart. */

import "../common";
import Chart from "chart.js/auto";
import { byId, jsonData } from "../lib/dom";

const data = jsonData<{ labels: string[]; lines: number[]; total: number }>("languages-chart-data");

new Chart(byId<HTMLCanvasElement>("ct-chart-languages"), {
  type: "doughnut",
  data: {
    labels: data.labels,
    datasets: [
      {
        // Share of the lines of code, in %
        data: data.lines.map((lines) => Math.round((lines / data.total) * 100)),
        borderColor: "transparent",
        backgroundColor: ["#3f6791", "#6c757d", "#00bc8c", "#17a2b8", "#f39c12"],
      },
    ],
  },
  options: {
    responsive: true,
    maintainAspectRatio: false,
    plugins: { legend: { position: "right" } },
  },
});
