/* Dashboard charts (Chart.js 4). Data comes from a JSON <script> block (CSP-safe). */
(function () {
  "use strict";
  const dataEl = document.getElementById("chart-data");
  if (!dataEl || !window.Chart) return;
  const data = JSON.parse(dataEl.textContent);

  // Categorical order, validated for CVD separation on the dark surface (#0f1b33).
  const SERIES = ["#3b82f6", "#d97706", "#8b5cf6"];
  const TEXT = "#8a9bc4", GRID = "rgba(138,155,196,0.10)", SURFACE = "#0f1b33";

  Chart.defaults.color = TEXT;
  Chart.defaults.font.family = "Inter, system-ui, sans-serif";
  Chart.defaults.font.size = 12;
  Chart.defaults.plugins.legend.labels.usePointStyle = true;
  Chart.defaults.plugins.legend.labels.pointStyle = "line";
  Chart.defaults.plugins.legend.labels.boxWidth = 18;
  Object.assign(Chart.defaults.plugins.tooltip, {
    backgroundColor: "#13223f", borderColor: "#2a4170", borderWidth: 1, titleColor: "#e3ebff",
    bodyColor: "#e3ebff", padding: 10, cornerRadius: 8, boxPadding: 4, usePointStyle: true,
  });

  const axes = (integer = true) => ({
    x: { grid: { display: false }, border: { color: GRID }, ticks: { maxRotation: 0, autoSkipPadding: 12 } },
    y: { beginAtZero: true, grid: { color: GRID }, border: { display: false }, ticks: { precision: integer ? 0 : undefined } },
  });

  // Vertical crosshair on hover for line charts.
  const crosshair = {
    id: "crosshair",
    afterDatasetsDraw(chart) {
      const active = chart.tooltip && chart.tooltip.getActiveElements();
      if (!active || !active.length) return;
      const { ctx, chartArea } = chart;
      const x = active[0].element.x;
      ctx.save();
      ctx.strokeStyle = "rgba(227,235,255,0.25)";
      ctx.lineWidth = 1;
      ctx.beginPath(); ctx.moveTo(x, chartArea.top); ctx.lineTo(x, chartArea.bottom); ctx.stroke();
      ctx.restore();
    },
  };

  function lineChart(canvasId, labels, seriesObj) {
    const el = document.getElementById(canvasId);
    if (!el) return;
    const names = Object.keys(seriesObj);
    new Chart(el, {
      type: "line",
      data: {
        labels,
        datasets: names.map((name, i) => ({
          label: name, data: seriesObj[name], borderColor: SERIES[i], backgroundColor: SERIES[i],
          borderWidth: 2, tension: 0.3, pointRadius: 0, pointHoverRadius: 5,
          pointHoverBorderColor: SURFACE, pointHoverBorderWidth: 2,
        })),
      },
      options: {
        responsive: true, maintainAspectRatio: false,
        interaction: { mode: "index", intersect: false },
        plugins: { legend: { display: names.length > 1, position: "top", align: "end" } },
        scales: axes(),
      },
      plugins: [crosshair],
    });
  }

  function barChart(canvasId, rows, label) {
    const el = document.getElementById(canvasId);
    if (!el || !rows.length) return;
    new Chart(el, {
      type: "bar",
      data: {
        labels: rows.map((r) => r.label),
        datasets: [{ label, data: rows.map((r) => r.count), backgroundColor: SERIES[0],
          borderRadius: 4, borderSkipped: "start", barThickness: 14, maxBarThickness: 16 }],
      },
      options: {
        indexAxis: "y", responsive: true, maintainAspectRatio: false,
        plugins: { legend: { display: false } },
        scales: {
          x: { beginAtZero: true, grid: { color: GRID }, border: { display: false }, ticks: { precision: 0 } },
          y: { grid: { display: false }, border: { color: GRID } },
        },
      },
    });
  }

  if (data.series) lineChart("activityChart", data.labels, data.series);
  if (data.types) barChart("typesChart", data.types, "Files");
  if (data.logins) lineChart("loginChart", data.labels, data.logins);
  if (data.events) barChart("eventsChart", data.events, "Events (30 days)");
})();
