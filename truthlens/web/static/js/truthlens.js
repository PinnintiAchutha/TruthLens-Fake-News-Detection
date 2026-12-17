document.addEventListener("DOMContentLoaded", () => {
  const toggleBtn = document.getElementById("sidebarToggle");
  const sidebar = document.getElementById("tlSidebar");
  if (toggleBtn && sidebar) {
    toggleBtn.addEventListener("click", () => {
      sidebar.classList.toggle("show");
    });
  }

  // Render Chart.js canvases if chart payload scripts are present
  const summaryNode = document.getElementById("tlChartData");
  if (summaryNode && typeof Chart !== "undefined") {
    try {
      const data = JSON.parse(summaryNode.textContent || "{}");
      renderAssessmentChart("assessmentChart", data.assessment_distribution || {});
      renderTrendChart("trendChart", data.daily_trend || {});
      renderBarChart(
        "domainsChart",
        (data.top_domains || []).map((d) => d.domain),
        (data.top_domains || []).map((d) => d.avg_score),
        "Avg Suspicion Score"
      );
      renderBarChart(
        "rulesChart",
        (data.top_triggered_rules || []).map((r) => r.rule_code),
        (data.top_triggered_rules || []).map((r) => r.triggers),
        "Rule Trigger Count"
      );
    } catch (err) {
      console.warn("Unable to render TruthLens charts:", err);
    }
  }
});

function renderAssessmentChart(canvasId, dist) {
  const el = document.getElementById(canvasId);
  if (!el) return;
  const labels = Object.keys(dist);
  const values = Object.values(dist);
  if (!labels.length) return;
  new Chart(el, {
    type: "doughnut",
    data: {
      labels,
      datasets: [
        {
          data: values,
          backgroundColor: ["#22c55e", "#f59e0b", "#ef4444", "#94a3b8"],
        },
      ],
    },
    options: {
      responsive: true,
      plugins: { legend: { position: "bottom" } },
    },
  });
}

function renderTrendChart(canvasId, trend) {
  const el = document.getElementById(canvasId);
  if (!el || !(trend.labels || []).length) return;
  new Chart(el, {
    type: "line",
    data: {
      labels: trend.labels,
      datasets: [
        {
          label: "Articles Verified",
          data: trend.counts,
          borderColor: "#2563eb",
          backgroundColor: "rgba(37, 99, 235, 0.12)",
          tension: 0.25,
          fill: true,
        },
        {
          label: "Avg Suspicion Score",
          data: trend.avg_scores,
          borderColor: "#ef4444",
          tension: 0.25,
        },
      ],
    },
    options: {
      responsive: true,
      scales: { y: { beginAtZero: true } },
    },
  });
}

function renderBarChart(canvasId, labels, values, labelText) {
  const el = document.getElementById(canvasId);
  if (!el || !labels.length) return;
  new Chart(el, {
    type: "bar",
    data: {
      labels,
      datasets: [
        {
          label: labelText,
          data: values,
          backgroundColor: "#3b82f6",
          borderRadius: 4,
        },
      ],
    },
    options: {
      responsive: true,
      scales: { y: { beginAtZero: true } },
    },
  });
}
