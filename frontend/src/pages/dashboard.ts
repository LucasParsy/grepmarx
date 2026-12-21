/** Dashboard (base/dashboard.html): analyses per month chart. */

import "../common";
import Chart from "chart.js/auto";
import { byId, jsonData } from "../lib/dom";

const data = jsonData<{ labels: string[]; values: number[] }>("analysis-chart-data");

new Chart(byId<HTMLCanvasElement>("analysis-chart-canvas"), {
  type: "line",
  data: {
    labels: data.labels,
    datasets: [
      {
        label: "Analysis",
        data: data.values,
        fill: true,
        backgroundColor: "#454d5520",
        borderColor: "#fd7e14",
        tension: 0.4,
      },
    ],
  },
  options: {
    responsive: true,
    maintainAspectRatio: false,
    plugins: { legend: { display: false } },
    interaction: { intersect: false },
    scales: {
      x: { display: true },
      y: { display: false, suggestedMin: 0, suggestedMax: 5 },
    },
  },
});
