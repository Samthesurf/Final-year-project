const state = {
  summary: null,
  topology: null,
  alerts: [],
  events: [],
  latest: null,
  modelMetadata: null,
  manifests: [],
  attackDetection: null,
  timeseries: null,
  refreshInFlight: false,
  topologyZoom: 1,
};

const topologyCanvas = {
  width: 2100,
  height: 1400,
  minZoom: 0.35,
  maxZoom: 1.8,
  step: 0.1,
};

const elements = {
  summaryGrid: document.getElementById("summary-grid"),
  systemStateChip: document.getElementById("system-state-chip"),
  lastUpdateText: document.getElementById("last-update-text"),
  windowSelect: document.getElementById("window-select"),
  departmentSelect: document.getElementById("department-select"),
  nodeSelect: document.getElementById("node-select"),
  refreshButton: document.getElementById("refresh-button"),
  topologyZoomOut: document.getElementById("topology-zoom-out"),
  topologyZoomLevel: document.getElementById("topology-zoom-level"),
  topologyZoomIn: document.getElementById("topology-zoom-in"),
  topologySvg: document.getElementById("topology-svg"),
  departmentTooltip: document.getElementById("department-tooltip"),
  latestMetrics: document.getElementById("latest-metrics"),
  modelContext: document.getElementById("model-context"),
  departmentCards: document.getElementById("department-cards"),
  alertsFeed: document.getElementById("alerts-feed"),
  manifestList: document.getElementById("manifest-list"),
  attackDetectionSummary: document.getElementById("attack-detection-summary"),
  attackDetectionTableBody: document.getElementById("attack-detection-table-body"),
  eventsTableBody: document.getElementById("events-table-body"),
  riskChart: document.getElementById("risk-chart"),
  probabilityChart: document.getElementById("probability-chart"),
  activityChart: document.getElementById("activity-chart"),
  latencyChart: document.getElementById("latency-chart"),
};

const riskClassMap = {
  Low: "risk-low",
  Moderate: "risk-moderate",
  High: "risk-high",
  Critical: "risk-critical",
};

const attackStateClassMap = {
  active: "state-active",
  completed: "state-completed",
  failed: "state-failed",
  unknown: "state-unknown",
};

const idsStateClassMap = {
  detected: "state-detected",
  missed: "state-missed",
  pending: "state-pending",
  no_data: "state-no-data",
};

const modelStatusClassMap = {
  ready: "state-detected",
  unavailable: "state-missed",
  unknown: "state-unknown",
};

function escapeHtml(value) {
  return String(value ?? "")
    .replaceAll("&", "&amp;")
    .replaceAll("<", "&lt;")
    .replaceAll(">", "&gt;")
    .replaceAll('"', "&quot;");
}

function formatNumber(value, digits = 2) {
  const numericValue = Number(value ?? 0);
  if (!Number.isFinite(numericValue)) {
    return "0";
  }
  return numericValue.toLocaleString(undefined, {
    minimumFractionDigits: 0,
    maximumFractionDigits: digits,
  });
}

function formatPercent(value) {
  return `${formatNumber((Number(value) || 0) * 100, 1)}%`;
}

function toNumericOrNull(value) {
  if (value === null || value === undefined || value === "") {
    return null;
  }
  const numericValue = Number(value);
  return Number.isFinite(numericValue) ? numericValue : null;
}

function formatOptionalPercent(value, fallback = "Unavailable") {
  const numericValue = toNumericOrNull(value);
  return numericValue === null ? fallback : formatPercent(numericValue);
}

function formatOptionalPrediction(value, fallback = "n/a") {
  const numericValue = toNumericOrNull(value);
  return numericValue === null ? fallback : formatNumber(numericValue, 0);
}

function formatModelScore(probability, prediction) {
  const numericProbability = toNumericOrNull(probability);
  if (numericProbability === null) {
    return "Unavailable";
  }
  return `${formatPercent(numericProbability)} (${formatOptionalPrediction(prediction)})`;
}

function humanizeProvider(provider) {
  const mapping = {
    ai_edge_litert: "LiteRT",
    tflite_runtime: "TensorFlow Lite Runtime",
    "tensorflow.lite": "TensorFlow Lite",
    numpy_weights: "NumPy weights",
    "scikit-learn": "scikit-learn",
    none: "Unavailable",
    unknown: "Unknown",
  };
  return mapping[provider] || provider || "Unknown";
}

function humanizeRiskSource(source) {
  const mapping = {
    mlp: "MLP",
    random_forest: "Random Forest fallback",
  };
  return mapping[source] || "Unknown";
}

function renderModelHealthBadge(health) {
  const status = String(health?.status || "unknown");
  const provider = humanizeProvider(health?.provider);
  return `
    <span class="status-pill ${modelStatusClassMap[status] || "state-unknown"}">
      ${escapeHtml(status)}
    </span>
    <span class="metric-inline-note">${escapeHtml(provider)}</span>
  `;
}

function formatTimestamp(value) {
  if (!value) {
    return "Unknown";
  }
  const date = new Date(value);
  if (Number.isNaN(date.getTime())) {
    return value;
  }
  return `${date.toLocaleDateString()} ${date.toLocaleTimeString()}`;
}

function buildApiUrl(path, params = {}) {
  const url = new URL(path, window.location.origin);
  Object.entries(params).forEach(([key, value]) => {
    if (value !== "" && value !== undefined && value !== null) {
      url.searchParams.set(key, value);
    }
  });
  return url.toString();
}

async function fetchJson(path, params = {}) {
  const response = await fetch(buildApiUrl(path, params), { cache: "no-store" });
  if (!response.ok) {
    throw new Error(`Request failed for ${path}: ${response.status}`);
  }
  return response.json();
}

function currentFilters() {
  return {
    window: elements.windowSelect.value,
    department: elements.departmentSelect.value,
    node: elements.nodeSelect.value,
  };
}

function setStatusChip(text, level = "Moderate") {
  elements.systemStateChip.textContent = text;
  elements.systemStateChip.className = "status-chip";
  elements.systemStateChip.classList.add(riskClassMap[level] || "risk-moderate");
}

function renderSummary(summary) {
  if (!summary) {
    elements.summaryGrid.innerHTML = "";
    return;
  }

  const cards = [
    {
      title: "System State",
      value: summary.highest_risk_band || "Low",
      note: `${summary.active_nodes}/${summary.total_nodes} nodes active`,
    },
    {
      title: "Active Departments",
      value: summary.active_departments,
      note: "Department VMs currently reporting",
    },
    {
      title: "Containers",
      value: summary.total_containers,
      note: "Configured container capacity in the lab",
    },
    {
      title: "Alerts",
      value: summary.alerts_active,
      note: "Recent high-risk detections",
    },
    {
      title: "Events Logged",
      value: summary.event_count,
      note: "Structured IDS rows recorded",
    },
    {
      title: "Current Scenario",
      value: summary.latest_scenario || "No data",
      note: summary.last_update ? `Last update ${formatTimestamp(summary.last_update)}` : "Waiting for telemetry",
    },
  ];

  elements.summaryGrid.innerHTML = cards
    .map(
      (card) => `
        <article class="summary-card panel">
          <h3>${escapeHtml(card.title)}</h3>
          <p class="summary-value">${escapeHtml(card.value)}</p>
          <p class="summary-note">${escapeHtml(card.note)}</p>
        </article>
      `
    )
    .join("");

  setStatusChip(
    `${summary.highest_risk_band || "Low"} risk`,
    summary.highest_risk_band || "Moderate"
  );
  elements.lastUpdateText.textContent = summary.last_update
    ? `Last update: ${formatTimestamp(summary.last_update)}`
    : "No live updates yet";
}

function renderLatest(latestEvent) {
  if (!latestEvent || !latestEvent.timestamp) {
    elements.latestMetrics.className = "metric-stack empty-state";
    elements.latestMetrics.textContent = "No IDS events yet.";
    return;
  }

  const protocolMix = `ARP ${latestEvent.arp_1_count} | IP ${latestEvent.ip_1_count} | TCP ${latestEvent.tcp_1_count}`;
  const modelHealth = latestEvent.model_health || {};
  const rfHealth = modelHealth.random_forest || {};
  const mlpHealth = modelHealth.mlp || {};
  elements.latestMetrics.className = "metric-stack";
  elements.latestMetrics.innerHTML = `
    <div class="metric-row">
      <span class="metric-title">Timestamp</span>
      <span class="metric-value">${escapeHtml(formatTimestamp(latestEvent.timestamp))}</span>
    </div>
    <div class="metric-row">
      <span class="metric-title">Node</span>
      <span class="metric-value">${escapeHtml(latestEvent.node_name)}</span>
    </div>
    <div class="metric-row">
      <span class="metric-title">Department</span>
      <span class="metric-value">${escapeHtml(latestEvent.department_display_name || latestEvent.department || "N/A")}</span>
    </div>
    <div class="metric-row">
      <span class="metric-title">Scenario</span>
      <span class="metric-value">${escapeHtml(latestEvent.scenario_display_name || latestEvent.scenario)}</span>
    </div>
    <div class="metric-row">
      <span class="metric-title">Random Forest</span>
      <span class="metric-value">${formatModelScore(latestEvent.rf_probability, latestEvent.rf_prediction)}</span>
    </div>
    <div class="metric-row">
      <span class="metric-title">MLP</span>
      <span class="metric-value">${formatModelScore(latestEvent.mlp_probability, latestEvent.mlp_prediction)}</span>
    </div>
    <div class="metric-row">
      <span class="metric-title">RF runtime</span>
      <span class="metric-value metric-value-stack">${renderModelHealthBadge(rfHealth)}</span>
    </div>
    <div class="metric-row">
      <span class="metric-title">MLP runtime</span>
      <span class="metric-value metric-value-stack">${renderModelHealthBadge(mlpHealth)}</span>
    </div>
    <div class="metric-row">
      <span class="metric-title">Risk source</span>
      <span class="metric-value">${escapeHtml(humanizeRiskSource(latestEvent.risk_source_model))}</span>
    </div>
    <div class="metric-row">
      <span class="metric-title">Risk</span>
      <span class="metric-value ${riskClassMap[latestEvent.risk_level] || ""}">
        ${formatNumber(latestEvent.risk_score, 3)} (${escapeHtml(latestEvent.risk_level)})
      </span>
    </div>
    <div class="metric-row">
      <span class="metric-title">Latency</span>
      <span class="metric-value">${formatNumber(latestEvent.latency_ms, 2)} ms</span>
    </div>
    <div class="metric-row">
      <span class="metric-title">Top talker</span>
      <span class="metric-value">${escapeHtml(latestEvent.top_talker_pair || "Unknown")}</span>
    </div>
    <div class="metric-row">
      <span class="metric-title">Protocol mix</span>
      <span class="metric-value">${escapeHtml(protocolMix)}</span>
    </div>
  `;
}

function renderModelContext(modelMetadata) {
  if (!modelMetadata) {
    elements.modelContext.className = "empty-state";
    elements.modelContext.textContent = "Model metadata will appear here.";
    return;
  }

  const liveRuntime = modelMetadata.live_runtime || {};
  const featureMarkup = (modelMetadata.selected_features || [])
    .map((feature) => `<span class="feature-chip">${escapeHtml(feature)}</span>`)
    .join("");
  const baselineMarkup = (modelMetadata.baseline_runs || [])
    .map(
      (run) => `
        <article class="feed-item">
          <strong>${escapeHtml(run.file)}</strong>
          <div class="feed-meta">Random Forest: ${formatPercent(run.random_forest_accuracy)}</div>
          <div class="feed-meta">MLP: ${formatPercent(run.mlp_accuracy)}</div>
        </article>
      `
    )
    .join("");
  const providerMarkup = Object.entries(liveRuntime.provider_counts || {})
    .map(
      ([provider, count]) =>
        `<span class="feature-chip">${escapeHtml(humanizeProvider(provider))}: ${formatNumber(count, 0)}</span>`
    )
    .join("");
  const runtimeNodeMarkup = (liveRuntime.nodes || [])
    .slice(0, 8)
    .map(
      (node) => `
        <article class="runtime-node-card">
          <header class="node-card-header">
            <h4>${escapeHtml(node.node_name || "unknown-node")}</h4>
          </header>
          <div class="node-card-body">
            <div class="node-model-row">
              <span class="model-label">RF</span>
              <div class="model-badge-group">
                ${renderModelHealthBadge({ status: node.rf_status, provider: node.rf_provider })}
              </div>
            </div>
            <div class="node-model-row">
              <span class="model-label">MLP</span>
              <div class="model-badge-group">
                ${renderModelHealthBadge({ status: node.mlp_status, provider: node.mlp_provider })}
              </div>
            </div>
          </div>
          <footer class="node-card-footer">
            <div class="risk-source">Source: <strong>${escapeHtml(humanizeRiskSource(node.risk_source_model))}</strong></div>
            <div class="node-time">${escapeHtml(node.last_updated ? formatTimestamp(node.last_updated) : "No state")}</div>
          </footer>
        </article>
      `
    )
    .join("");

  elements.modelContext.className = "";
  elements.modelContext.innerHTML = `
    <div class="metric-stack">
      <div>
        <p class="metric-caption">Selected profiles</p>
        <p class="metric-value" style="text-align: left;">${escapeHtml((modelMetadata.selected_profiles || []).join(", ") || "Unavailable")}</p>
      </div>
      <div>
        <p class="metric-caption">Feature set</p>
        <div class="feature-list">${featureMarkup || '<span class="feature-chip">No metadata</span>'}</div>
      </div>
      <div>
        <p class="metric-caption">Baseline runs</p>
        <div class="baseline-list">${baselineMarkup || '<p class="empty-state">No training run summaries found.</p>'}</div>
      </div>
      <div>
        <p class="metric-caption">Live runtime health</p>
        <div class="runtime-summary-grid">
          <article class="runtime-card">
            <div class="metric-caption">Nodes reporting</div>
            <div class="summary-value">${formatNumber(liveRuntime.nodes_reporting || 0, 0)}</div>
          </article>
          <article class="runtime-card">
            <div class="metric-caption">MLP ready</div>
            <div class="summary-value">${formatNumber(liveRuntime.mlp_ready_nodes || 0, 0)}</div>
          </article>
          <article class="runtime-card">
            <div class="metric-caption">MLP unavailable</div>
            <div class="summary-value">${formatNumber(liveRuntime.mlp_unavailable_nodes || 0, 0)}</div>
          </article>
          <article class="runtime-card">
            <div class="metric-caption">Risk using MLP</div>
            <div class="summary-value">${formatNumber(liveRuntime.risk_using_mlp_nodes || 0, 0)}</div>
          </article>
        </div>
        <div class="feature-list runtime-provider-list">${providerMarkup || '<span class="feature-chip">No runtime providers reported yet.</span>'}</div>
        <div class="baseline-list runtime-node-list">${runtimeNodeMarkup || '<p class="empty-state">No monitor state snapshots collected yet.</p>'}</div>
      </div>
    </div>
  `;
}

function populateFilters(nodes) {
  const departmentOptions = Array.from(
    new Map(
      nodes
        .filter((node) => node.department)
        .map((node) => [node.department, node.department_display_name || node.department])
    ).entries()
  );
  const nodeOptions = nodes.map((node) => [node.name, node.display_name || node.name]);

  const currentDepartment = elements.departmentSelect.value;
  const currentNode = elements.nodeSelect.value;

  elements.departmentSelect.innerHTML =
    '<option value="">All departments</option>' +
    departmentOptions
      .map(([value, label]) => `<option value="${escapeHtml(value)}">${escapeHtml(label)}</option>`)
      .join("");
  elements.nodeSelect.innerHTML =
    '<option value="">All nodes</option>' +
    nodeOptions
      .map(([value, label]) => `<option value="${escapeHtml(value)}">${escapeHtml(label)}</option>`)
      .join("");

  if (departmentOptions.some(([value]) => value === currentDepartment)) {
    elements.departmentSelect.value = currentDepartment;
  }
  if (nodeOptions.some(([value]) => value === currentNode)) {
    elements.nodeSelect.value = currentNode;
  }
}

function renderDepartmentCards(nodes) {
  const departments = nodes.filter((node) => node.role === "department");
  if (!departments.length) {
    elements.departmentCards.innerHTML = '<div class="empty-state">No department nodes found.</div>';
    return;
  }

  elements.departmentCards.innerHTML = departments
    .map(
      (node) => `
        <article class="department-card" data-node="${escapeHtml(node.name)}">
          <header>
            <div>
              <h3>${escapeHtml(node.display_name)}</h3>
              <p class="metric-caption">${escapeHtml(node.name)}</p>
            </div>
            <span class="risk-pill ${riskClassMap[node.risk_level] || ""}">
              ${escapeHtml(node.risk_level)}
            </span>
          </header>
          <dl>
            <div>
              <dt>Status</dt>
              <dd class="status-${escapeHtml(node.status)}">${escapeHtml(node.status)}</dd>
            </div>
            <div>
              <dt>IP</dt>
              <dd>${escapeHtml(node.ip || "Unknown")}</dd>
            </div>
            <div>
              <dt>Risk score</dt>
              <dd>${formatNumber(node.risk_score, 3)}</dd>
            </div>
            <div>
              <dt>Last seen</dt>
              <dd>${escapeHtml(node.last_seen ? formatTimestamp(node.last_seen) : "No heartbeat")}</dd>
            </div>
            <div>
              <dt>Containers</dt>
              <dd>${node.container_running}/${node.container_count} running</dd>
            </div>
            <div>
              <dt>Under attack</dt>
              <dd>${node.container_under_attack}</dd>
            </div>
          </dl>
        </article>
      `
    )
    .join("");

  elements.departmentCards.querySelectorAll(".department-card").forEach((card) => {
    card.addEventListener("click", () => {
      elements.nodeSelect.value = card.dataset.node;
      refreshDashboard();
    });
  });
}

function clearSvg(svg) {
  while (svg.firstChild) {
    svg.removeChild(svg.firstChild);
  }
}

function createSvgNode(tag, attributes = {}) {
  const node = document.createElementNS("http://www.w3.org/2000/svg", tag);
  Object.entries(attributes).forEach(([key, value]) => {
    node.setAttribute(key, String(value));
  });
  return node;
}

function clamp(value, minimum, maximum) {
  return Math.min(maximum, Math.max(minimum, value));
}

function applyTopologyZoom() {
  const zoom = clamp(state.topologyZoom, topologyCanvas.minZoom, topologyCanvas.maxZoom);
  state.topologyZoom = zoom;

  const renderedWidth = Math.round(topologyCanvas.width * zoom);
  const renderedHeight = Math.round(topologyCanvas.height * zoom);
  elements.topologySvg.style.width = `${renderedWidth}px`;
  elements.topologySvg.style.height = `${renderedHeight}px`;
  elements.topologySvg.style.minWidth = `${renderedWidth}px`;
  elements.topologySvg.style.minHeight = `${renderedHeight}px`;
  elements.topologyZoomLevel.textContent = `${Math.round(zoom * 100)}%`;
  elements.topologyZoomOut.disabled = zoom <= topologyCanvas.minZoom;
  elements.topologyZoomIn.disabled = zoom >= topologyCanvas.maxZoom;

  hideDepartmentTooltip();
}

function riskTone(node) {
  if (node.risk_level === "Critical") {
    return "risk-critical risk-alert";
  }
  if (node.risk_level === "High") {
    return "risk-high";
  }
  return `risk-${(node.risk_level || "Low").toLowerCase()}`;
}

function renderTopology(topology) {
  applyTopologyZoom();
  clearSvg(elements.topologySvg);
  if (!topology || !(topology.nodes || []).length) {
    const text = createSvgNode("text", {
      x: 540,
      y: 310,
      "text-anchor": "middle",
      class: "node-meta",
    });
    text.textContent = "No topology data available.";
    elements.topologySvg.appendChild(text);
    return;
  }

  const nodeMap = new Map(topology.nodes.map((node) => [node.name, node]));
  const boxWidth = 340;
  const boxHeight = 88;

  topology.links.forEach((link) => {
    const source = nodeMap.get(link.source);
    const target = nodeMap.get(link.target);
    if (!source || !target) {
      return;
    }
    const sourceX = Number(source.layout.x || 0) + boxWidth / 2;
    const sourceY = Number(source.layout.y || 0) + boxHeight / 2;
    const targetX = Number(target.layout.x || 0) + boxWidth / 2;
    const targetY = Number(target.layout.y || 0) + boxHeight / 2;

    const linkState = link.state || (link.active ? "flow" : "idle");
    const linkClass =
      linkState === "attack"
        ? "topology-link attack"
        : linkState === "flow"
          ? "topology-link flow"
          : "topology-link";

    const line = createSvgNode("line", {
      x1: sourceX,
      y1: sourceY,
      x2: targetX,
      y2: targetY,
      class: linkClass,
      "data-state": linkState,
    });
    elements.topologySvg.appendChild(line);
  });

  topology.nodes.forEach((node) => {
    const group = createSvgNode("g", {
      class: `topology-node status-${node.status} ${riskTone(node)}`.trim(),
      transform: `translate(${node.layout.x || 0}, ${node.layout.y || 0})`,
      "data-node": node.name,
    });

    const shapes = [];
    let textOffsetX = 16;
    let btnGroup = null;

    if (node.role === "department") {
      const monitor = createSvgNode("rect", { width: boxWidth, height: boxHeight, rx: 8, class: "node-body" });
      const standBase = createSvgNode("path", { d: `M ${boxWidth/2 - 15} ${boxHeight} L ${boxWidth/2 - 25} ${boxHeight + 16} L ${boxWidth/2 + 25} ${boxHeight + 16} L ${boxWidth/2 + 15} ${boxHeight} Z`, fill: "#cbd5e1" });
      const standFoot = createSvgNode("rect", { x: boxWidth/2 - 40, y: boxHeight + 16, width: 80, height: 4, rx: 2, fill: "#94a3b8" });
      const innerScreen = createSvgNode("rect", { x: 4, y: 4, width: boxWidth - 8, height: boxHeight - 16, rx: 4, fill: "transparent", stroke: "#e2e8f0", "stroke-width": 2 });
      
      // Green button on the left inside the screen
      textOffsetX = 54; // Shift text to the right
      btnGroup = createSvgNode("g", { cursor: "pointer", class: "network-btn" });
      const btnRect = createSvgNode("rect", { x: 12, y: 26, width: 32, height: 32, rx: 6, fill: "#10b981", stroke: "#059669", "stroke-width": 2 });
      // Add a network/mesh icon inside the button
      const btnIcon1 = createSvgNode("circle", { cx: 28, cy: 36, r: 3, fill: "#ffffff" });
      const btnIcon2 = createSvgNode("circle", { cx: 22, cy: 46, r: 3, fill: "#ffffff" });
      const btnIcon3 = createSvgNode("circle", { cx: 34, cy: 46, r: 3, fill: "#ffffff" });
      const btnLine1 = createSvgNode("line", { x1: 28, y1: 36, x2: 22, y2: 46, stroke: "#ffffff", "stroke-width": 1.5 });
      const btnLine2 = createSvgNode("line", { x1: 28, y1: 36, x2: 34, y2: 46, stroke: "#ffffff", "stroke-width": 1.5 });
      btnGroup.append(btnRect, btnLine1, btnLine2, btnIcon1, btnIcon2, btnIcon3);

      shapes.push(standBase, standFoot, monitor, innerScreen, btnGroup);
    } else if (node.role === "router") {
      const chassis = createSvgNode("rect", { width: boxWidth, height: boxHeight, rx: 4, class: "node-body" });
      const grill = createSvgNode("rect", { x: boxWidth - 28, y: 16, width: 12, height: boxHeight - 32, rx: 2, fill: "#e2e8f0" });
      const p1 = createSvgNode("rect", { x: 16, y: boxHeight - 20, width: 16, height: 8, rx: 2, fill: "#cbd5e1" });
      const p2 = createSvgNode("rect", { x: 40, y: boxHeight - 20, width: 16, height: 8, rx: 2, fill: "#cbd5e1" });
      const p3 = createSvgNode("rect", { x: 64, y: boxHeight - 20, width: 16, height: 8, rx: 2, fill: "#cbd5e1" });
      const line = createSvgNode("line", { x1: 16, y1: boxHeight - 28, x2: boxWidth - 40, y2: boxHeight - 28, stroke: "#e2e8f0", "stroke-width": 2 });
      shapes.push(chassis, grill, p1, p2, p3, line);
    } else if (node.role === "attacker") {
      const lid = createSvgNode("rect", { width: boxWidth, height: boxHeight, rx: 6, class: "node-body" });
      const base = createSvgNode("path", { d: `M -16 ${boxHeight - 2} L ${boxWidth + 16} ${boxHeight - 2} L ${boxWidth + 16} ${boxHeight + 4} A 4 4 0 0 1 ${boxWidth + 12} ${boxHeight + 8} L -12 ${boxHeight + 8} A 4 4 0 0 1 -16 ${boxHeight + 4} Z`, fill: "#94a3b8" });
      const innerScreen = createSvgNode("rect", { x: 4, y: 4, width: boxWidth - 8, height: boxHeight - 12, rx: 3, fill: "transparent", stroke: "#e2e8f0", "stroke-width": 2 });
      shapes.push(lid, innerScreen, base);
    } else {
      const rect = createSvgNode("rect", { width: boxWidth, height: boxHeight, rx: 8, class: "node-body" });
      shapes.push(rect);
    }

    const title = createSvgNode("text", { x: textOffsetX, y: 30, class: "node-label" });
    title.textContent = node.display_name;
    const meta = createSvgNode("text", { x: textOffsetX, y: 52, class: "node-meta" });
    meta.textContent = `${node.role} | ${node.status}`;
    const risk = createSvgNode("text", { x: textOffsetX, y: 72, class: "node-meta" });
    risk.textContent = `Risk: ${node.risk_level} (${formatNumber(node.risk_score, 3)})`;

    group.append(...shapes, title, meta, risk);
    
    // We only attach the dashboard refresh click to the group if the user didn't click the green button
    group.addEventListener("click", (e) => {
      elements.nodeSelect.value = node.name;
      refreshDashboard();
    });

    if (node.role === "department") {
      if (btnGroup) {
        btnGroup.addEventListener("click", (e) => {
          e.stopPropagation(); // prevent triggering the group click
          showDepartmentTooltip(node);
        });
      }
      group.addEventListener("mouseleave", () => hideDepartmentTooltip());
    }

    elements.topologySvg.appendChild(group);
  });
}

function showDepartmentTooltip(node) {
  const tooltip = elements.departmentTooltip;
  const zoom = state.topologyZoom;
  const count = node.container_count || 6;
  const centerX = 150;
  const centerY = 130;
  const radius = 90;
  const cw = 40; 
  const ch = 24; 

  let svgHtml = `<svg width="300" height="260" viewBox="0 0 300 260">`;
  
  // Switch
  svgHtml += `<rect x="${centerX - 20}" y="${centerY - 10}" width="40" height="20" rx="4" fill="#f8fafc" stroke="#94a3b8" stroke-width="2"/>`;
  svgHtml += `<circle cx="${centerX - 10}" cy="${centerY}" r="3" fill="#cbd5e1"/>`;
  svgHtml += `<circle cx="${centerX}" cy="${centerY}" r="3" fill="#cbd5e1"/>`;
  svgHtml += `<circle cx="${centerX + 10}" cy="${centerY}" r="3" fill="#cbd5e1"/>`;

  for (let i = 0; i < count; i++) {
    const angle = (i / count) * 2 * Math.PI - Math.PI / 2;
    const px = centerX + radius * Math.cos(angle);
    const py = centerY + radius * Math.sin(angle);
    
    const isActive = node.status === "online" || node.status === "active";
    const linkClass = isActive ? "topology-link active" : "topology-link";
    svgHtml += `<line x1="${centerX}" y1="${centerY}" x2="${px}" y2="${py}" class="${linkClass}" stroke-width="2"/>`;
    
    const cx = px - cw/2;
    const cy = py - ch/2;
    const strokeColor = isActive ? "#059669" : "#cbd5e1";
    
    svgHtml += `
      <g transform="translate(${cx}, ${cy})">
        <path d="M ${cw/2 - 4} ${ch} L ${cw/2 - 8} ${ch + 4} L ${cw/2 + 8} ${ch + 4} L ${cw/2 + 4} ${ch} Z" fill="#cbd5e1" />
        <rect x="${cw/2 - 10}" y="${ch + 4}" width="20" height="2" rx="1" fill="#94a3b8" />
        <rect width="${cw}" height="${ch}" rx="3" fill="#ffffff" stroke="${strokeColor}" stroke-width="2"/>
        <rect x="2" y="2" width="${cw - 4}" height="${ch - 4}" rx="1" fill="transparent" stroke="#e2e8f0" stroke-width="1"/>
      </g>
    `;
  }
  svgHtml += `</svg>`;
  
  tooltip.innerHTML = `
    <h3 style="margin: 0 0 4px; font-size: 14px; text-align: center; color: var(--text);">${node.display_name}</h3>
    <p style="margin: 0 0 12px; font-size: 12px; text-align: center; color: var(--text-soft);">Internal Computer network</p>
    ${svgHtml}
  `;
  tooltip.style.display = "block";
  
  const nodeX = Number(node.layout.x || 0) * zoom;
  const nodeY = Number(node.layout.y || 0) * zoom;
  
  // Position horizontally centered with the node
  tooltip.style.left = `${nodeX + 140 * zoom - 150}px`; 
  
  // Prevent falling below the view line intelligently based on scroll
  const wrapper = document.querySelector(".topology-wrapper");
  const scrollTop = wrapper ? wrapper.scrollTop : 0;
  const wrapperHeight = wrapper ? wrapper.clientHeight : 620;
  const nodeHeight = 88 * zoom;
  const tooltipHeight = 310; // Tooltip height (~260 + padding/margin + safety)
  
  // Calculate space below the node within the current visible scroll view
  const spaceBelow = wrapperHeight - ((nodeY - scrollTop) + nodeHeight);
  
  // If not enough space below, but enough space above, display above
  if (spaceBelow < tooltipHeight && (nodeY - scrollTop) > tooltipHeight) {
    tooltip.style.top = `${nodeY - 330}px`; // Display above the computer
  } else {
    tooltip.style.top = `${nodeY + 95 * zoom}px`;  // Display below the computer
  }
}

function hideDepartmentTooltip() {
  elements.departmentTooltip.style.display = "none";
}

function chartSvg(width, height) {
  return createSvgNode("svg", {
    viewBox: `0 0 ${width} ${height}`,
    preserveAspectRatio: "none",
  });
}

function renderMultiLineChart(container, title, points, series) {
  container.innerHTML = "";
  if (!points.length) {
    container.classList.add("empty-state");
    container.textContent = "No chart data available.";
    return;
  }

  container.classList.remove("empty-state");
  const width = 640;
  const height = 260;
  const padding = { top: 24, right: 22, bottom: 28, left: 44 };
  const innerWidth = width - padding.left - padding.right;
  const innerHeight = height - padding.top - padding.bottom;
  const svg = chartSvg(width, height);

  const numericValues = series.flatMap((item) =>
    points
      .map((point) => toNumericOrNull(point[item.key]))
      .filter((value) => value !== null)
  );
  const maxValue = Math.max(1, ...(numericValues.length ? numericValues : [0]));

  for (let step = 0; step <= 4; step += 1) {
    const y = padding.top + (innerHeight / 4) * step;
    svg.appendChild(
      createSvgNode("line", {
        x1: padding.left,
        y1: y,
        x2: width - padding.right,
        y2: y,
        class: "chart-gridline",
      })
    );
  }

  const titleNode = createSvgNode("text", {
    x: padding.left,
    y: 16,
    class: "chart-title",
  });
  titleNode.textContent = title;
  svg.appendChild(titleNode);

  const valueAt = (point, item) => toNumericOrNull(point[item.key]);
  const xAt = (index) =>
    padding.left + (points.length <= 1 ? 0 : (innerWidth * index) / (points.length - 1));
  const yAt = (value) => padding.top + innerHeight - (value / maxValue) * innerHeight;

  series.forEach((item, seriesIndex) => {
    let pathData = "";
    let segmentOpen = false;
    points.forEach((point, index) => {
      const value = valueAt(point, item);
      if (value === null) {
        segmentOpen = false;
        return;
      }
      pathData += `${segmentOpen ? " L" : pathData ? " M" : "M"} ${xAt(index)} ${yAt(value)}`;
      segmentOpen = true;
    });

    if (pathData) {
      const path = createSvgNode("path", {
        d: pathData,
        fill: "none",
        stroke: item.color,
        "stroke-width": 3,
        "stroke-linejoin": "round",
        "stroke-linecap": "round",
      });
      svg.appendChild(path);
    }

    const legendX = padding.left + seriesIndex * 160;
    svg.appendChild(
      createSvgNode("line", {
        x1: legendX,
        y1: height - 10,
        x2: legendX + 18,
        y2: height - 10,
        stroke: item.color,
        "stroke-width": 3,
      })
    );
    const legendText = createSvgNode("text", {
      x: legendX + 24,
      y: height - 6,
      class: "chart-label",
    });
    legendText.textContent = item.label;
    svg.appendChild(legendText);
  });

  const firstLabel = createSvgNode("text", {
    x: padding.left,
    y: height - 32,
    class: "chart-label",
  });
  firstLabel.textContent = formatTimestamp(points[0].timestamp);
  svg.appendChild(firstLabel);

  const lastLabel = createSvgNode("text", {
    x: width - padding.right,
    y: height - 32,
    "text-anchor": "end",
    class: "chart-label",
  });
  lastLabel.textContent = formatTimestamp(points[points.length - 1].timestamp);
  svg.appendChild(lastLabel);

  const maxLabel = createSvgNode("text", {
    x: 8,
    y: padding.top + 10,
    class: "chart-label",
  });
  maxLabel.textContent = formatNumber(maxValue, 2);
  svg.appendChild(maxLabel);

  const zeroLabel = createSvgNode("text", {
    x: 8,
    y: padding.top + innerHeight,
    class: "chart-label",
  });
  zeroLabel.textContent = "0";
  svg.appendChild(zeroLabel);

  container.appendChild(svg);
}

function renderCharts(timeseries) {
  const points = timeseries?.points || [];
  renderMultiLineChart(elements.riskChart, "Risk score over time", points, [
    { key: "risk_score", label: "Risk score", color: "#dc2626" },
  ]);
  renderMultiLineChart(elements.probabilityChart, "Random Forest vs MLP", points, [
    { key: "rf_probability", label: "RF probability", color: "#2563eb" },
    { key: "mlp_probability", label: "MLP probability", color: "#059669" },
  ]);
  renderMultiLineChart(elements.activityChart, "Short and medium window counts", points, [
    { key: "stream_1_count", label: "1s count", color: "#d97706" },
    { key: "stream_5_count", label: "5s count", color: "#2563eb" },
    { key: "stream_10_count", label: "10s count", color: "#7c3aed" },
  ]);
  renderMultiLineChart(elements.latencyChart, "Latency and protocol activity", points, [
    { key: "latency_ms", label: "Latency (ms)", color: "#c026d3" },
    { key: "tcp_1_count", label: "TCP count", color: "#059669" },
    { key: "arp_1_count", label: "ARP count", color: "#dc2626" },
  ]);
}

function renderAlerts(alerts) {
  if (!alerts.length) {
    elements.alertsFeed.className = "feed-list empty-state";
    elements.alertsFeed.textContent = "No alerts yet.";
    return;
  }

  elements.alertsFeed.className = "feed-list";
  elements.alertsFeed.innerHTML = alerts
    .slice()
    .reverse()
    .map(
      (alert) => `
        <article class="feed-item alert">
          <strong>${escapeHtml(alert.scenario_display_name || alert.scenario)} on ${escapeHtml(alert.node_name)}</strong>
          <div class="feed-meta">${escapeHtml(formatTimestamp(alert.timestamp))}</div>
          <div class="feed-meta">
            Risk ${formatNumber(alert.risk_score, 3)} (${escapeHtml(alert.risk_level)}) |
            RF ${formatPercent(alert.rf_probability)} |
            MLP ${formatOptionalPercent(alert.mlp_probability)}
          </div>
        </article>
      `
    )
    .join("");
}

function renderManifests(manifests) {
  if (!manifests.length) {
    elements.manifestList.className = "feed-list empty-state";
    elements.manifestList.textContent = "No run manifests yet.";
    return;
  }

  elements.manifestList.className = "feed-list";
  elements.manifestList.innerHTML = manifests
    .slice()
    .reverse()
    .map(
      (manifest) => `
        <article class="feed-item">
          <strong>${escapeHtml(manifest.scenario)} | ${escapeHtml(manifest.run_id || "run")}</strong>
          <div class="feed-meta">${escapeHtml(formatTimestamp(manifest.started_at))}</div>
          <div class="feed-meta">
            Status: ${escapeHtml(manifest.status || "unknown")} |
            Finished: ${escapeHtml(formatTimestamp(manifest.finished_at || ""))}
          </div>
        </article>
      `
    )
    .join("");
}

function renderAttackDetection(payload) {
  const runs = payload?.runs || [];
  const summary = payload?.summary || {};

  if (!runs.length) {
    elements.attackDetectionSummary.className = "metric-stack empty-state";
    elements.attackDetectionSummary.textContent = "No attack lifecycle data yet.";
    elements.attackDetectionTableBody.innerHTML = `
      <tr>
        <td colspan="8" class="empty-state">No attack-run correlation rows yet.</td>
      </tr>
    `;
    return;
  }

  elements.attackDetectionSummary.className = "metric-stack";
  elements.attackDetectionSummary.innerHTML = `
    <div class="metric-row">
      <span class="metric-title">Total runs</span>
      <span class="metric-value">${formatNumber(summary.total_runs || runs.length, 0)}</span>
    </div>
    <div class="metric-row">
      <span class="metric-title">Active attacks</span>
      <span class="metric-value state-active">${formatNumber(summary.active_attacks || 0, 0)}</span>
    </div>
    <div class="metric-row">
      <span class="metric-title">Detected</span>
      <span class="metric-value state-detected">${formatNumber(summary.detected_runs || 0, 0)}</span>
    </div>
    <div class="metric-row">
      <span class="metric-title">Pending / Missed</span>
      <span class="metric-value">
        <span class="state-pending">${formatNumber(summary.pending_runs || 0, 0)}</span>
        /
        <span class="state-missed">${formatNumber(summary.missed_runs || 0, 0)}</span>
      </span>
    </div>
  `;

  elements.attackDetectionTableBody.innerHTML = runs
    .map(
      (run) => `
        <tr>
          <td>${escapeHtml(run.run_id || "no-run-id")}</td>
          <td>${escapeHtml(run.scenario_display_name || run.scenario || "unknown")}</td>
          <td>
            <span class="status-pill ${attackStateClassMap[run.attack_state] || "state-unknown"}">
              ${escapeHtml(run.attack_state || "unknown")}
            </span>
          </td>
          <td>
            <span class="status-pill ${idsStateClassMap[run.ids_state] || "state-no-data"}">
              ${escapeHtml(run.ids_state || "no_data")}
            </span>
          </td>
          <td>${formatNumber(run.mlp_hits, 0)}</td>
          <td>${formatNumber(run.rf_hits, 0)}</td>
          <td>${escapeHtml(run.first_detection_at ? formatTimestamp(run.first_detection_at) : "none")}</td>
          <td>${run.detection_latency_seconds === null ? "n/a" : `${formatNumber(run.detection_latency_seconds, 1)}s`}</td>
        </tr>
      `
    )
    .join("");
}

function renderEventsTable(events) {
  if (!events.length) {
    elements.eventsTableBody.innerHTML = `
      <tr>
        <td colspan="9" class="empty-state">No IDS evidence rows yet.</td>
      </tr>
    `;
    return;
  }

  elements.eventsTableBody.innerHTML = events
    .slice()
    .reverse()
    .map(
      (event) => `
        <tr>
          <td>${escapeHtml(formatTimestamp(event.timestamp))}</td>
          <td>${escapeHtml(event.node_name)}</td>
          <td>${escapeHtml(event.department_display_name || event.department || "N/A")}</td>
          <td>${escapeHtml(event.scenario_display_name || event.scenario)}</td>
          <td>${formatModelScore(event.rf_probability, event.rf_prediction)}</td>
          <td>${formatModelScore(event.mlp_probability, event.mlp_prediction)}</td>
          <td>${formatNumber(event.risk_score, 3)}</td>
          <td class="${riskClassMap[event.risk_level] || ""}">${escapeHtml(event.risk_level)}</td>
          <td>${formatNumber(event.latency_ms, 2)} ms</td>
        </tr>
      `
    )
    .join("");
}

async function refreshDashboard() {
  if (state.refreshInFlight) {
    return;
  }
  state.refreshInFlight = true;

  try {
    const [summary, topology, alerts, latest, modelMetadata, manifests, attackDetection] = await Promise.all([
      fetchJson("/api/summary"),
      fetchJson("/api/topology"),
      fetchJson("/api/alerts", { limit: 20 }),
      fetchJson("/api/raw/latest"),
      fetchJson("/api/model-metadata"),
      fetchJson("/api/manifests"),
      fetchJson("/api/attack-detection", { limit: 30 }),
    ]);

    state.summary = summary;
    state.topology = topology;
    state.alerts = alerts;
    state.latest = latest;
    state.modelMetadata = modelMetadata;
    state.manifests = manifests;
    state.attackDetection = attackDetection;

    populateFilters(topology.nodes || []);
    const filters = currentFilters();
    const [events, timeseries] = await Promise.all([
      fetchJson("/api/events", {
        limit: 100,
        node: filters.node,
        department: filters.department,
      }),
      fetchJson("/api/timeseries", {
        window: filters.window,
        node: filters.node,
        department: filters.department,
        points: 120,
      }),
    ]);

    state.events = events;
    state.timeseries = timeseries;

    renderSummary(summary);
    renderTopology(topology);
    renderLatest(latest);
    renderModelContext(modelMetadata);
    renderDepartmentCards(topology.nodes || []);
    renderCharts(timeseries);
    renderAlerts(alerts);
    renderManifests(manifests);
    renderAttackDetection(attackDetection);
    renderEventsTable(events);
  } catch (error) {
    console.error(error);
    setStatusChip("Dashboard error", "Critical");
    elements.lastUpdateText.textContent = error.message;
  } finally {
    state.refreshInFlight = false;
  }
}

function setupControls() {
  [elements.windowSelect, elements.departmentSelect, elements.nodeSelect].forEach((element) => {
    element.addEventListener("change", () => {
      refreshDashboard();
    });
  });
  elements.refreshButton.addEventListener("click", () => refreshDashboard());
  elements.topologyZoomOut.addEventListener("click", () => {
    state.topologyZoom = clamp(
      Number((state.topologyZoom - topologyCanvas.step).toFixed(2)),
      topologyCanvas.minZoom,
      topologyCanvas.maxZoom
    );
    applyTopologyZoom();
  });
  elements.topologyZoomIn.addEventListener("click", () => {
    state.topologyZoom = clamp(
      Number((state.topologyZoom + topologyCanvas.step).toFixed(2)),
      topologyCanvas.minZoom,
      topologyCanvas.maxZoom
    );
    applyTopologyZoom();
  });
}

function setupStream() {
  if (!window.EventSource) {
    window.setInterval(refreshDashboard, 5000);
    return;
  }

  const stream = new EventSource("/api/stream");
  stream.onmessage = () => refreshDashboard();
  stream.onerror = () => {
    stream.close();
    window.setInterval(refreshDashboard, 5000);
  };
}

setupControls();
refreshDashboard();
setupStream();
