/** Project dashboard (projects/project_dashboard.html): risk level and vulnerabilities by
 * severity charts. */

import "../common";
import Chart from "chart.js/auto";
import { byId, jsonData } from "../lib/dom";

interface ProjectChartsData {
  /** 0-100 */
  riskLevel: number;
  /** "#rrggbb" */
  riskColor: string;
  severities: Record<"critical" | "high" | "medium" | "low" | "info", number>;
}

const data = jsonData<ProjectChartsData>("project-charts-data");

// Risk level: a gauge (doughnut of the level and the rest)
new Chart(byId<HTMLCanvasElement>("chart-risk-level-canvas"), {
  type: "doughnut",
  data: {
    labels: ["Level", "Padding"],
    datasets: [
      {
        borderWidth: 0,
        data: [data.riskLevel, 100 - data.riskLevel],
        backgroundColor: [data.riskColor, `${data.riskColor}20`],
      },
    ],
  },
  options: {
    responsive: true,
    maintainAspectRatio: false,
    cutout: 50,
    plugins: { tooltip: { enabled: false }, legend: { display: false } },
  },
});

// Vulnerabilities by severity
const { critical, high, medium, low, info } = data.severities;
new Chart(byId<HTMLCanvasElement>("chart-vulnerabilities-canvas"), {
  type: "bar",
  data: {
    labels: ["Critical", "High", "Medium", "Low", "Information"],
    datasets: [
      {
        data: [critical, high, medium, low, info],
        backgroundColor: ["#dc3545", "#fd7e14", "#ffc107", "#17a2b8", "#6c757d"],
        barThickness: 35,
      },
    ],
  },
  options: {
    indexAxis: "x",
    responsive: true,
    maintainAspectRatio: false,
    scales: { x: { grid: { display: false } } },
    plugins: { tooltip: { enabled: false }, legend: { display: false } },
  },
});
