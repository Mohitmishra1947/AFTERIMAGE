/* AFTERIMAGE — Human-Friendly Software Map & Investigation UI */

const state = {
  scans: [],
  activeScan: null,
  activeScreen: "overview",
  overviewEngineFilter: "ALL",
  graphLayerFilter: "ALL",
  graphLegendType: null,
  graphSearch: "",
  detailMode: "folders", // "folders" | "files" | "detailed"
  showPackages: true,
  showConfigs: false,
  focusOneHop: false,
  showEdgeLabels: false,
  layoutName: "flow", // "flow" | "cose" | "concentric"
  selectedNodeId: null,
  chamberOpen: false,
  contractStatusFilter: "ALL",
  ingestMode: "folder",
  selectedFolderEntries: [],
  baselineFolderEntries: [],
  folderMembersMap: {}, // folderId -> [nodeObjects]
  staticDemoMode: false,
  cy: null,
};

const $ = (sel) => document.querySelector(sel);
const $$ = (sel) => Array.from(document.querySelectorAll(sel));

function esc(value) {
  return String(value ?? "")
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;");
}

function humanBasis(basis) {
  if (basis === "observed") return "Verified Fact";
  if (basis === "static_inference") return "Code Check";
  if (basis === "estimated") return "Predicted";
  return basis || "Verified Fact";
}

function basisPill(basis, confidence) {
  const label = humanBasis(basis);
  const confText = confidence ? ` · ${confidence}` : "";
  return `<span class="pill basis-${esc(basis)}">${esc(label)}${esc(confText)}</span>`;
}

function sevPill(sev) {
  const map = { critical: "HIGH", warning: "WARNING", info: "NOTE" };
  return `<span class="pill sev-${esc(sev)}">${esc(map[sev] || (sev || "NOTE").toUpperCase())}</span>`;
}

function contractStatusLabel(status) {
  if (status === "verified") return "OK";
  if (status === "mismatch") return "ISSUE";
  if (status === "unverified") return "UNCHECKED";
  return (status || "").toUpperCase();
}

async function apiJson(url, options = {}) {
  const res = await fetch(url, options);
  const text = await res.text();
  let data = {};
  try {
    data = JSON.parse(text);
  } catch {
    throw new Error(`Backend unavailable (${res.status})`);
  }
  if (!res.ok) {
    throw new Error(data.error || `Request failed (${res.status})`);
  }
  return data;
}

async function bootstrap() {
  bindEvents();
  await loadScanList();
}

function bindEvents() {
  const shell = $(".app-shell");
  if (localStorage.getItem("afterimage_sidebar_collapsed") === "1") {
    shell.classList.add("sidebar-collapsed");
  }
  $("#btn-toggle-sidebar").addEventListener("click", () => {
    const collapsed = shell.classList.toggle("sidebar-collapsed");
    localStorage.setItem("afterimage_sidebar_collapsed", collapsed ? "1" : "0");
    if (state.cy && state.activeScreen === "graph") {
      setTimeout(() => {
        state.cy.resize();
        state.cy.fit(undefined, 44);
      }, 240);
    }
  });

  $$(".nav-item").forEach((btn) => {
    btn.addEventListener("click", () => switchScreen(btn.dataset.screen));
  });

  $("#scan-selector").addEventListener("change", (e) => {
    if (e.target.value) loadScan(e.target.value);
  });

  $("#btn-sample-scan").addEventListener("click", async () => {
    if (state.staticDemoMode) {
      await loadStaticDemoScan();
      return;
    }
    const btn = $("#btn-sample-scan");
    btn.disabled = true;
    btn.textContent = "Loading...";
    try {
      const scan = await apiJson("./api/scans/sample", { method: "POST" });
      await loadScanList(scan.scan_id);
    } finally {
      btn.disabled = false;
      btn.textContent = "↻ Try Example Project";
    }
  });

  // Upload / Ingest Modal (Folder, ZIP, Local Path)
  const IGNORED_UPLOAD_DIRS = new Set([
    "node_modules", ".venv", "venv", "env", "__pycache__", "dist", "build", ".next", ".nuxt", ".pytest_cache", ".mypy_cache", "target", "coverage"
  ]);
  const SECRET_UPLOAD_NAMES = new Set([".env", ".env.local", ".env.development", ".env.production", "secrets.json", "credentials.json", ".npmrc", ".pypirc"]);

  function filterClientFolderEntries(rawList) {
    const kept = [];
    let skipped = 0;
    for (const item of rawList) {
      const norm = item.path.replace(/\\/g, "/");
      const parts = norm.split("/").filter(Boolean);
      const fname = (parts[parts.length - 1] || "").toLowerCase();
      if (parts.slice(0, -1).some((p) => IGNORED_UPLOAD_DIRS.has(p))) {
        skipped += 1;
        continue;
      }
      if (SECRET_UPLOAD_NAMES.has(fname) || fname.endsWith(".pem") || fname.endsWith(".key") || (fname.startsWith(".env.") && fname !== ".env.example" && fname !== ".env.sample" && fname !== ".env.template")) {
        skipped += 1;
        continue;
      }
      if (item.file.size > 512 * 1024 && !parts.includes(".git")) {
        skipped += 1;
        continue;
      }
      kept.push({ path: norm, file: item.file });
    }
    return { kept, skipped };
  }

  async function readEntryRecursively(entry, prefix = "") {
    if (entry.isFile) {
      return new Promise((resolve) => {
        entry.file((file) => resolve([{ path: `${prefix}${file.name}`, file }]), () => resolve([]));
      });
    }
    if (entry.isDirectory) {
      if (IGNORED_UPLOAD_DIRS.has(entry.name)) return [];
      const reader = entry.createReader();
      const allChildren = [];
      const readBatch = () =>
        new Promise((resolve) => {
          reader.readEntries(async (batch) => {
            if (!batch.length) return resolve();
            for (const child of batch) {
              const nested = await readEntryRecursively(child, `${prefix}${entry.name}/`);
              allChildren.push(...nested);
            }
            await readBatch();
            resolve();
          }, () => resolve());
        });
      await readBatch();
      return allChildren;
    }
    return [];
  }

  function applySelectedFolder(rawEntries, isBaseline = false) {
    const { kept, skipped } = filterClientFolderEntries(rawEntries);
    if (isBaseline) {
      state.baselineFolderEntries = kept;
      return;
    }
    state.selectedFolderEntries = kept;
    const summaryEl = $("#folder-summary");
    if (!kept.length) {
      summaryEl.textContent = "No analyzable source files found in folder.";
      summaryEl.classList.remove("hidden");
      return;
    }
    const rootFolder = kept[0].path.split("/")[0] || "folder";
    if (!$("#ingest-project-name").value.trim()) {
      $("#ingest-project-name").value = rootFolder;
    }
    summaryEl.textContent = `Ready: '${rootFolder}' · ${kept.length} files (${skipped} ignored/secret files skipped)`;
    summaryEl.classList.remove("hidden");
  }

  $("#ingest-mode-tabs").addEventListener("click", (e) => {
    const btn = e.target.closest(".seg-btn");
    if (!btn) return;
    state.ingestMode = btn.dataset.mode;
    $$("#ingest-mode-tabs .seg-btn").forEach((b) => b.classList.toggle("active", b.dataset.mode === state.ingestMode));
    ["folder", "zip", "local"].forEach((m) => {
      $(`#ingest-pane-${m}`).classList.toggle("hidden", m !== state.ingestMode);
    });
    $("#upload-error").classList.add("hidden");
  });

  const dropzone = $("#folder-dropzone");
  const folderInput = $("#folder-input");
  dropzone.addEventListener("click", () => folderInput.click());
  dropzone.addEventListener("dragover", (e) => {
    e.preventDefault();
    dropzone.classList.add("dragover");
  });
  dropzone.addEventListener("dragleave", () => dropzone.classList.remove("dragover"));
  dropzone.addEventListener("drop", async (e) => {
    e.preventDefault();
    dropzone.classList.remove("dragover");
    const items = Array.from(e.dataTransfer?.items || []);
    const entries = items.map((it) => it.webkitGetAsEntry?.()).filter(Boolean);
    if (entries.length) {
      const collected = [];
      for (const entry of entries) {
        collected.push(...(await readEntryRecursively(entry)));
      }
      applySelectedFolder(collected, false);
    }
  });

  folderInput.addEventListener("change", (e) => {
    const files = Array.from(e.target.files || []).map((f) => ({ path: f.webkitRelativePath || f.name, file: f }));
    applySelectedFolder(files, false);
  });

  $("#baseline-folder-input").addEventListener("change", (e) => {
    const files = Array.from(e.target.files || []).map((f) => ({ path: f.webkitRelativePath || f.name, file: f }));
    applySelectedFolder(files, true);
  });

  $("#btn-open-upload").addEventListener("click", () => {
    $("#upload-error").classList.add("hidden");
    $("#upload-modal").classList.remove("hidden");
  });
  const closeModal = () => $("#upload-modal").classList.add("hidden");
  $("#btn-close-upload").addEventListener("click", closeModal);
  $("#btn-cancel-upload").addEventListener("click", closeModal);
  $("#upload-modal").addEventListener("click", (e) => {
    if (e.target.id === "upload-modal") closeModal();
  });

  $("#upload-form").addEventListener("submit", async (e) => {
    e.preventDefault();
    const errEl = $("#upload-error");
    const submitBtn = $("#btn-submit-upload");
    errEl.classList.add("hidden");
    submitBtn.disabled = true;
    submitBtn.textContent = "Scanning...";

    try {
      if (state.staticDemoMode) {
        throw new Error(
          "Static GitHub Pages demo is read-only. To scan your own folders or ZIPs, run 'python app.py' locally or deploy the Python backend (Render / AWS SAM)."
        );
      }
      const projectName = $("#ingest-project-name").value.trim();
      let res;
      if (state.ingestMode === "folder") {
        if (!state.selectedFolderEntries.length) {
          throw new Error("Please select or drop a project folder first.");
        }
        const fd = new FormData();
        if (projectName) fd.append("project_name", projectName);
        const paths = [];
        for (const entry of state.selectedFolderEntries) {
          paths.push(entry.path);
          fd.append("folder_files", entry.file, entry.file.name);
        }
        fd.append("paths_json", JSON.stringify(paths));
        if (state.baselineFolderEntries.length) {
          const bPaths = [];
          for (const bEntry of state.baselineFolderEntries) {
            bPaths.push(bEntry.path);
            fd.append("baseline_files", bEntry.file, bEntry.file.name);
          }
          fd.append("baseline_paths_json", JSON.stringify(bPaths));
        }
        res = await fetch("./api/scans/upload-folder", { method: "POST", body: fd });
      } else if (state.ingestMode === "zip") {
        const zipFile = $("#zip-input").files?.[0];
        if (!zipFile) throw new Error("Please select a project .zip file.");
        const fd = new FormData();
        if (projectName) fd.append("project_name", projectName);
        fd.append("project_zip", zipFile);
        const baseZip = $("#baseline-zip-input").files?.[0];
        if (baseZip) fd.append("baseline_zip", baseZip);
        res = await fetch("./api/scans/upload", { method: "POST", body: fd });
      } else {
        const folderPath = $("#local-folder-path").value.trim();
        if (!folderPath) throw new Error("Please enter a local folder path.");
        const baselinePath = $("#local-baseline-path").value.trim();
        res = await fetch("./api/scans/local-folder", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ project_name: projectName, folder_path: folderPath, baseline_path: baselinePath }),
        });
      }

      const data = await res.json();
      if (!res.ok) throw new Error(data.error || "Scan failed");
      closeModal();
      e.target.reset();
      state.selectedFolderEntries = [];
      state.baselineFolderEntries = [];
      $("#folder-summary").classList.add("hidden");
      await loadScanList(data.scan_id);
      switchScreen("graph");
    } catch (err) {
      errEl.textContent = err.message;
      errEl.classList.remove("hidden");
    } finally {
      submitBtn.disabled = false;
      submitBtn.textContent = "Scan Project";
    }
  });

  // Overview finding filters
  $("#ov-finding-filters").addEventListener("click", (e) => {
    const chip = e.target.closest(".chip");
    if (!chip) return;
    $$("#ov-finding-filters .chip").forEach((c) => c.classList.remove("active"));
    chip.classList.add("active");
    state.overviewEngineFilter = chip.dataset.engine;
    renderOverviewFindings();
  });

  // Floating chamber controls
  $("#btn-toggle-guide").addEventListener("click", () => openFloatingChamber(false));
  $("#btn-close-chamber").addEventListener("click", () => closeFloatingChamber());

  // Graph granularity segmented control
  $("#graph-detail-modes").addEventListener("click", (e) => {
    const btn = e.target.closest(".seg-btn");
    if (!btn) return;
    $$("#graph-detail-modes .seg-btn").forEach((b) => b.classList.remove("active"));
    btn.classList.add("active");
    state.detailMode = btn.dataset.detail;
    state.selectedNodeId = null;
    closeFloatingChamber();
    renderGraph();
  });

  // Graph filters
  $("#graph-engine-filters").addEventListener("click", (e) => {
    const chip = e.target.closest(".chip");
    if (!chip) return;
    $$("#graph-engine-filters .chip").forEach((c) => c.classList.remove("active"));
    chip.classList.add("active");
    state.graphLayerFilter = chip.dataset.layer;
    renderGraph();
  });

  $("#graph-search").addEventListener("input", (e) => {
    state.graphSearch = e.target.value.trim().toLowerCase();
    applyGraphVisualFilters();
  });

  $("#toggle-packages").addEventListener("change", (e) => {
    state.showPackages = e.target.checked;
    renderGraph();
  });

  $("#toggle-configs").addEventListener("change", (e) => {
    state.showConfigs = e.target.checked;
    renderGraph();
  });

  $("#toggle-focus").addEventListener("change", (e) => {
    state.focusOneHop = e.target.checked;
    applyGraphVisualFilters();
  });

  $("#toggle-edge-labels").addEventListener("change", (e) => {
    state.showEdgeLabels = e.target.checked;
    if (state.cy) {
      state.cy.style().selector("edge").style("label", state.showEdgeLabels ? "data(shortLabel)" : "").update();
    }
  });

  $("#graph-layout").addEventListener("change", (e) => {
    state.layoutName = e.target.value;
    runLayout();
  });

  $("#graph-legend").addEventListener("click", (e) => {
    const chip = e.target.closest(".legend-chip");
    if (!chip) return;
    const t = chip.dataset.type;
    state.graphLegendType = state.graphLegendType === t ? null : t;
    $$("#graph-legend .legend-chip").forEach((c) => c.classList.toggle("active", c.dataset.type === state.graphLegendType));
    applyGraphVisualFilters();
  });

  // Map zoom & reset controls
  $("#btn-zoom-in").addEventListener("click", () => {
    if (state.cy) state.cy.animate({ zoom: state.cy.zoom() * 1.25 }, { duration: 160 });
  });
  $("#btn-zoom-out").addEventListener("click", () => {
    if (state.cy) state.cy.animate({ zoom: state.cy.zoom() * 0.8 }, { duration: 160 });
  });
  $("#btn-fit-graph").addEventListener("click", () => {
    if (state.cy) state.cy.animate({ fit: { padding: 44 } }, { duration: 220 });
  });
  $("#btn-reset-graph").addEventListener("click", () => {
    state.selectedNodeId = null;
    state.graphSearch = "";
    state.graphLegendType = null;
    state.focusOneHop = false;
    $("#graph-search").value = "";
    $("#toggle-focus").checked = false;
    $$("#graph-legend .legend-chip").forEach((c) => c.classList.remove("active"));
    closeFloatingChamber();
    if (state.cy) {
      state.cy.elements().unselect();
      applyGraphVisualFilters();
      state.cy.animate({ fit: { padding: 44 } }, { duration: 220 });
    }
  });

  // Contract filters
  $("#contract-status-filters").addEventListener("click", (e) => {
    const chip = e.target.closest(".chip");
    if (!chip) return;
    $$("#contract-status-filters .chip").forEach((c) => c.classList.remove("active"));
    chip.classList.add("active");
    state.contractStatusFilter = chip.dataset.status;
    renderContracts();
  });
}

function openFloatingChamber(showNodeInspector) {
  state.chamberOpen = true;
  $("#floating-chamber").classList.remove("hidden");
  $("#btn-toggle-guide").classList.add("hidden");
  $(".map-controls").classList.add("shifted");

  if (showNodeInspector) {
    $("#chamber-eyebrow").textContent = "INSPECTOR";
    $("#chamber-guide").classList.add("hidden");
    $("#inspector-content").classList.remove("hidden");
  } else {
    $("#chamber-eyebrow").textContent = "MAP GUIDE";
    $("#chamber-guide").classList.remove("hidden");
    $("#inspector-content").classList.add("hidden");
  }
}

function closeFloatingChamber() {
  state.chamberOpen = false;
  $("#floating-chamber").classList.add("hidden");
  $("#btn-toggle-guide").classList.remove("hidden");
  $(".map-controls").classList.remove("shifted");
}

function switchScreen(screenName) {
  state.activeScreen = screenName;
  $$(".nav-item").forEach((b) => b.classList.toggle("active", b.dataset.screen === screenName));
  $$(".screen").forEach((s) => s.classList.toggle("active", s.id === `screen-${screenName}`));

  if (screenName === "graph") {
    requestAnimationFrame(() => {
      if (!state.cy && state.activeScan) {
        renderGraph();
      } else if (state.cy) {
        state.cy.resize();
        state.cy.fit(undefined, 44);
      }
    });
  }
}

async function loadStaticDemoScan() {
  state.staticDemoMode = true;
  const scan = await apiJson("./static/sample-scan.json");
  state.scans = [{ scan_id: scan.scan_id, project_name: scan.project_name, created_at: scan.created_at, source_mode: "static_demo" }];
  const sel = $("#scan-selector");
  sel.innerHTML = "";
  const opt = document.createElement("option");
  opt.value = scan.scan_id;
  opt.textContent = `${scan.project_name} (Demo)`;
  sel.appendChild(opt);
  sel.value = scan.scan_id;
  state.selectedNodeId = null;
  state.activeScan = scan;
  renderAll();
}

async function loadScanList(preferredId = null) {
  let data;
  try {
    data = await apiJson("./api/scans");
    state.staticDemoMode = false;
  } catch {
    await loadStaticDemoScan();
    return;
  }

  state.scans = data.scans || [];
  const sel = $("#scan-selector");
  sel.innerHTML = "";

  if (!state.scans.length) {
    const sample = await apiJson("./api/scans/sample", { method: "POST" });
    state.scans = [{ scan_id: sample.scan_id, project_name: sample.project_name, created_at: sample.created_at, source_mode: sample.source_mode }];
  }

  for (const s of state.scans) {
    const opt = document.createElement("option");
    opt.value = s.scan_id;
    opt.textContent = `${s.project_name} (${s.scan_id})`;
    sel.appendChild(opt);
  }

  const targetId = preferredId || state.scans[0].scan_id;
  sel.value = targetId;
  await loadScan(targetId);
}

async function loadScan(scanId) {
  if (state.staticDemoMode) {
    await loadStaticDemoScan();
    return;
  }
  state.selectedNodeId = null;
  state.activeScan = await apiJson(`./api/scans/${scanId}`);
  renderAll();
}

function renderAll() {
  const scan = state.activeScan;
  if (!scan) return;
  const s = scan.summary;

  $("#scan-mode-tag").textContent = state.staticDemoMode
    ? "STATIC DEMO"
    : scan.source_mode === "sample"
      ? "EXAMPLE PROJECT"
      : "PROJECT";
  $("#scan-meta-line").textContent = `${s.files_analyzed} files scanned · ${s.files_ignored} ignored · ${s.findings} note(s)`;

  $("#nav-badge-nodes").textContent = s.files_analyzed;
  $("#nav-badge-changes").textContent = s.changes;
  $("#nav-badge-contracts").textContent = scan.contracts.filter((c) => c.status === "mismatch").length;

  renderOverview();
  closeFloatingChamber();
  if (state.activeScreen === "graph") {
    renderGraph();
  } else {
    state.cy = null;
  }
  renderDna();
  renderContracts();
  renderOrigin();
  renderReportPreview();
}

function renderOverview() {
  const scan = state.activeScan;
  const s = scan.summary;
  $("#ov-project-title").textContent = scan.project_name;

  const envPills = [];
  envPills.push(`<span class="pill ${s.has_git_history ? "basis-observed" : "sev-info"}">Git: ${s.has_git_history ? "Found" : "Not in archive"}</span>`);
  envPills.push(`<span class="pill ${s.has_lockfile ? "basis-observed" : "sev-warning"}">Lockfile: ${s.has_lockfile ? "Present" : "Missing"}</span>`);
  const langs = Object.entries(s.languages || {})
    .slice(0, 4)
    .map(([k, v]) => `${k}: ${v}`)
    .join(" · ");
  if (langs) envPills.push(`<span class="pill mono">${esc(langs)}</span>`);
  $("#ov-env-pills").innerHTML = envPills.join("");

  const critCount = scan.findings.filter((f) => f.severity === "critical").length;
  const warnCount = scan.findings.filter((f) => f.severity === "warning").length;

  // Plain-English human summary banner
  const issueText =
    critCount + warnCount > 0
      ? `<strong class="accent-gold">${critCount + warnCount} issue(s) to review</strong> (${critCount} high priority, ${warnCount} warnings)`
      : `<strong class="accent-green">No major structural issues detected</strong>`;
  $("#ov-human-banner").innerHTML = `
    <span>
      Scanned <strong>${s.files_analyzed} files</strong> in <strong>${esc(scan.project_name)}</strong> — ${issueText}.
    </span>
    <button class="btn btn-sm btn-primary" id="btn-banner-open-map">Open Project Map →</button>
  `;
  $("#btn-banner-open-map").addEventListener("click", () => switchScreen("graph"));

  $("#kpi-components").textContent = String(s.components).padStart(2, "0");
  $("#kpi-files-sub").textContent = `${s.files_analyzed} files · ${s.files_ignored} skipped`;
  $("#kpi-relationships").textContent = String(s.relationships).padStart(2, "0");
  $("#kpi-lang-sub").textContent = `${scan.edges.filter((e) => e.engine === "ECHO").length} structure · ${scan.edges.filter((e) => e.engine === "DNA").length} change links`;
  $("#kpi-findings").textContent = String(s.findings).padStart(2, "0");
  $("#kpi-findings-sub").textContent = `${critCount} high · ${warnCount} warnings`;

  $("#kpi-changes").textContent = String(s.changes).padStart(2, "0");
  $("#kpi-changes-sub").textContent = s.has_git_history
    ? "From Git commits"
    : scan.source_mode === "dual_zip"
      ? "ZIP comparison"
      : scan.source_mode === "dual_folder"
        ? "Folder comparison"
        : "No Git history";

  const routesCount = scan.nodes.filter((n) => n.type === "route").length;
  const fnCount = scan.nodes.filter((n) => n.type === "function").length;
  $("#eng-stat-echo").textContent = `${s.files_analyzed} files · ${fnCount} functions · ${routesCount} routes`;
  const maxImpacted = scan.changes.reduce((m, c) => Math.max(m, (c.impacted_nodes || []).length), 0);
  $("#eng-stat-dna").textContent = `${s.changes} recent change(s) · up to ${maxImpacted} affected`;
  const ctrMismatch = scan.contracts.filter((c) => c.status === "mismatch").length;
  $("#eng-stat-contract").textContent = `${scan.contracts.length} checks · ${ctrMismatch} issue(s)`;
  const depCount = scan.origins.filter((o) => o.kind === "dependency").length;
  $("#eng-stat-origin").textContent = `${depCount} packages · lockfile ${s.has_lockfile ? "present" : "missing"}`;

  renderOverviewFindings();
}

function renderOverviewFindings() {
  const scan = state.activeScan;
  const list = $("#ov-findings-list");
  const filtered =
    state.overviewEngineFilter === "ALL"
      ? scan.findings
      : scan.findings.filter((f) => f.engine === state.overviewEngineFilter);

  if (!filtered.length) {
    list.innerHTML = `<div class="muted">Nothing found in this category.</div>`;
    return;
  }

  list.innerHTML = filtered
    .map((f) => {
      const evHtml = (f.evidence || [])
        .slice(0, 2)
        .map((ev) => {
          const loc = ev.line_start ? `${ev.file_path} · line ${ev.line_start}` : ev.file_path;
          return `<div class="evidence-box">
            <div class="evidence-loc">${esc(loc)}</div>
            ${ev.snippet ? `<div class="evidence-code">${esc(ev.snippet)}</div>` : ""}
          </div>`;
        })
        .join("");

      const targetNode = (f.node_ids || []).find((id) => scan.nodes.some((n) => n.id === id));
      const jumpBtn = targetNode
        ? `<button class="btn btn-sm btn-ghost jump-node-btn" data-node-id="${esc(targetNode)}">Show on Map →</button>`
        : "";

      return `<article class="finding-card">
        <div class="finding-top">
          <div class="finding-badges">
            ${sevPill(f.severity)}
            ${basisPill(f.basis, f.confidence)}
          </div>
          ${jumpBtn}
        </div>
        <h3>${esc(f.title)}</h3>
        <p>${esc(f.description)}</p>
        ${evHtml}
        ${f.recommendation ? `<div class="muted mono" style="margin-top:8px;font-size:11.5px;">Fix: ${esc(f.recommendation)}</div>` : ""}
      </article>`;
    })
    .join("");

  list.querySelectorAll(".jump-node-btn").forEach((btn) => {
    btn.addEventListener("click", () => focusNodeInGraph(btn.dataset.nodeId));
  });
}

function focusNodeInGraph(nodeId) {
  const scan = state.activeScan;
  const targetNode = scan?.nodes.find((n) => n.id === nodeId);
  if (targetNode) {
    if ((targetNode.type === "function" || targetNode.type === "class") && state.detailMode !== "detailed") {
      state.detailMode = "detailed";
      $$("#graph-detail-modes .seg-btn").forEach((b) => b.classList.toggle("active", b.dataset.detail === "detailed"));
    } else if (targetNode.type === "file" && state.detailMode === "folders") {
      state.detailMode = "files";
      $$("#graph-detail-modes .seg-btn").forEach((b) => b.classList.toggle("active", b.dataset.detail === "files"));
    }
    if (targetNode.type === "config" && !state.showConfigs) {
      state.showConfigs = true;
      $("#toggle-configs").checked = true;
    }
  }

  switchScreen("graph");
  setTimeout(() => {
    renderGraph();
    const ele = state.cy && state.cy.getElementById(nodeId);
    if (ele && ele.length) {
      state.cy.elements().unselect();
      ele.select();
      state.selectedNodeId = nodeId;
      inspectNode(nodeId);
      applyGraphVisualFilters();
      state.cy.animate({ center: { eles: ele }, zoom: Math.max(state.cy.zoom(), 1.05) }, { duration: 240 });
    }
  }, 80);
}

function shortEdgeLabel(edge) {
  if (edge.type === "contains") return "";
  if (edge.type === "imports") return "uses";
  if (edge.type === "depends_on") return "pkg";
  if (edge.type === "defines_route") return "handles";
  if (edge.type === "impacted_by") return "affected";
  if (edge.type === "contract_link") return "mismatch";
  if (edge.type === "calls") return "calls";
  return edge.type;
}

function isNonCodeAssetOrConfig(node) {
  if (node.type === "config") return true;
  if (node.type === "file") {
    const lang = (node.language || "").toLowerCase();
    return ["other", "markdown", "json", "toml", "yaml", "text", "html", "css", "dockerfile", "env_template"].includes(lang);
  }
  return false;
}

function folderGroupForNode(node) {
  // Keep routes, packages, configs, and top-level/src-root files as individual nodes;
  // group files inside feature subfolders like src/components/*, src/audio/*, routes/*!
  if (node.type !== "file" || !node.file_path) return null;
  const parts = node.file_path.split("/");
  if (parts.length <= 1) return null;
  // For React/TS repos with src/<subfolder>/file.tsx, group at src/<subfolder>
  if (parts[0] === "src" && parts.length === 2) return null; // keep src/App.tsx, src/main.tsx visible!
  if (parts[0] === "src" && parts.length >= 3) {
    return `${parts[0]}/${parts[1]}`;
  }
  return parts[0];
}

function shortNodeLabel(node) {
  if (node.type === "file" && node.file_path) {
    const parts = node.file_path.split("/");
    return parts[parts.length - 1];
  }
  return node.label;
}

function buildGraphElements(scan) {
  const mode = state.detailMode; // "folders" | "files" | "detailed"
  const showSymbols = mode === "detailed";
  const nodeMap = Object.fromEntries(scan.nodes.map((n) => [n.id, n]));
  state.folderMembersMap = {};

  const findingSeverityByRawNode = {};
  for (const f of scan.findings) {
    for (const nid of f.node_ids || []) {
      const cur = findingSeverityByRawNode[nid];
      if (!cur || f.severity === "critical") findingSeverityByRawNode[nid] = f.severity;
    }
  }

  // Decide which raw nodes are kept before folder grouping
  const baseNodes = scan.nodes.filter((n) => {
    if (n.type === "directory") return false;
    if (!showSymbols && (n.type === "function" || n.type === "class")) return false;
    if (!state.showPackages && n.type === "external_package") return false;

    const hasFinding = Boolean(findingSeverityByRawNode[n.id]) || (n.finding_ids || []).length > 0;
    if (!state.showConfigs && isNonCodeAssetOrConfig(n) && !hasFinding) return false;

    if (state.graphLayerFilter === "PROBLEMS") {
      return hasFinding;
    }
    if (state.graphLayerFilter === "DNA") {
      return (n.engines || []).includes("DNA");
    }
    return true;
  });

  // In "folders" mode, collapse feature subfolders into crisp Folder Modules
  const displayNodeById = new Map();
  const rawToDisplayId = new Map();

  for (const n of baseNodes) {
    if (mode === "folders") {
      const folderKey = folderGroupForNode(n);
      if (folderKey) {
        const gid = `fgrp:${folderKey}`;
        rawToDisplayId.set(n.id, gid);
        if (!state.folderMembersMap[gid]) state.folderMembersMap[gid] = [];
        state.folderMembersMap[gid].push(n);

        if (!displayNodeById.has(gid)) {
          displayNodeById.set(gid, {
            id: gid,
            label: folderKey,
            type: "folder_group",
            file_path: folderKey,
            language: "folder",
            findingSev: findingSeverityByRawNode[n.id] || "",
            engines: [...(n.engines || [])],
          });
        } else {
          const grp = displayNodeById.get(gid);
          const sev = findingSeverityByRawNode[n.id];
          if (sev === "critical" || (sev === "warning" && !grp.findingSev)) grp.findingSev = sev;
          for (const eng of n.engines || []) {
            if (!grp.engines.includes(eng)) grp.engines.push(eng);
          }
        }
        continue;
      }
    }

    rawToDisplayId.set(n.id, n.id);
    displayNodeById.set(n.id, {
      id: n.id,
      label: shortNodeLabel(n),
      type: n.type,
      file_path: n.file_path || "",
      language: n.language || "",
      findingSev: findingSeverityByRawNode[n.id] || "",
      engines: n.engines || [],
    });
  }

  // Finalize folder labels with file count, e.g. "components (9)"
  for (const [gid, members] of Object.entries(state.folderMembersMap)) {
    const grp = displayNodeById.get(gid);
    if (grp) {
      const shortFolder = grp.label.split("/").slice(-1)[0];
      grp.label = `${shortFolder}/ (${members.length})`;
    }
  }

  // Also roll up symbol-level edges to their file/folder owner when not in detailed mode
  const resolveDisplayId = (rawId) => {
    if (rawToDisplayId.has(rawId)) return rawToDisplayId.get(rawId);
    const n = nodeMap[rawId];
    if (n && (n.type === "function" || n.type === "class") && n.file_path) {
      return rawToDisplayId.get(`file:${n.file_path}`) || null;
    }
    return null;
  };

  const edgeDedup = new Map();
  for (const e of scan.edges) {
    if (!showSymbols && e.type === "contains") continue;
    if (state.graphLayerFilter === "DNA" && e.engine !== "DNA" && e.type !== "imports") continue;

    const src = resolveDisplayId(e.source);
    const tgt = resolveDisplayId(e.target);
    if (!src || !tgt || src === tgt) continue;

    const dedupKey = `${src}->${tgt}:${e.type}`;
    if (!edgeDedup.has(dedupKey)) {
      edgeDedup.set(dedupKey, {
        id: e.id,
        source: src,
        target: tgt,
        type: e.type,
        engine: e.engine,
        label: e.label || e.type,
        shortLabel: shortEdgeLabel(e),
        basis: e.basis,
        evidence: e.evidence || null,
      });
    }
  }

  const cyNodes = Array.from(displayNodeById.values()).map((d) => ({ data: d }));
  const cyEdges = Array.from(edgeDedup.values()).map((e) => ({ data: e }));
  $("#map-hud-counts").textContent = `${cyNodes.length} items · ${cyEdges.length} links`;
  return [...cyNodes, ...cyEdges];
}

function renderGraph() {
  const scan = state.activeScan;
  if (!scan || typeof cytoscape === "undefined") return;

  const elements = buildGraphElements(scan);
  if (state.cy) {
    state.cy.destroy();
  }

  state.cy = cytoscape({
    container: $("#cy"),
    elements,
    wheelSensitivity: 0.22,
    minZoom: 0.08,
    maxZoom: 3.5,
    style: [
      {
        selector: "node",
        style: {
          label: "data(label)",
          color: "#F4F6F5",
          "font-family": "JetBrains Mono, monospace",
          "font-size": 12.5,
          "font-weight": 500,
          "text-valign": "bottom",
          "text-margin-y": 8,
          "text-max-width": 148,
          "text-wrap": "ellipsis",
          "text-background-color": "#0B0E0D",
          "text-background-opacity": 0.94,
          "text-background-padding": 4,
          "text-background-shape": "roundrectangle",
          "background-color": "#111C17",
          "border-color": "#2FA870",
          "border-width": 1.8,
          width: 36,
          height: 36,
          shape: "round-rectangle",
          "transition-property": "width, height, border-width, border-color, opacity",
          "transition-duration": "150ms",
        },
      },
      {
        selector: 'node[type = "folder_group"]',
        style: {
          shape: "round-rectangle",
          "background-color": "#10241C",
          "border-color": "#34B883",
          "border-width": 2.2,
          width: 48,
          height: 40,
          "font-size": 13,
          "font-weight": 600,
        },
      },
      {
        selector: 'node[type = "route"]',
        style: {
          shape: "diamond",
          "background-color": "#1D180E",
          "border-color": "#C9A654",
          width: 38,
          height: 38,
        },
      },
      {
        selector: 'node[type = "function"], node[type = "class"]',
        style: {
          shape: "ellipse",
          "background-color": "#101815",
          "border-color": "#4A7D66",
          width: 24,
          height: 24,
          "font-size": 9.5,
        },
      },
      {
        selector: 'node[type = "external_package"]',
        style: {
          shape: "hexagon",
          "background-color": "#1B170F",
          "border-color": "#D4A24C",
          width: 32,
          height: 32,
        },
      },
      {
        selector: 'node[type = "config"]',
        style: {
          shape: "tag",
          "background-color": "#0F1D17",
          "border-color": "#67B88E",
          width: 30,
          height: 30,
        },
      },
      {
        selector: 'node[findingSev = "warning"]',
        style: { "border-color": "#D4A24C", "border-width": 2.8 },
      },
      {
        selector: 'node[findingSev = "critical"]',
        style: { "border-color": "#D95C5C", "border-width": 3.2 },
      },
      {
        selector: "node.hovered",
        style: {
          "border-width": 3.6,
          "overlay-color": "#C9A654",
          "overlay-opacity": 0.16,
          "z-index": 20,
        },
      },
      {
        selector: "node:selected",
        style: {
          "border-color": "#C9A654",
          "border-width": 3.8,
          "overlay-color": "#C9A654",
          "overlay-opacity": 0.22,
          "z-index": 30,
        },
      },
      {
        selector: "edge",
        style: {
          label: state.showEdgeLabels ? "data(shortLabel)" : "",
          color: "#92A098",
          "font-family": "JetBrains Mono, monospace",
          "font-size": 9,
          "text-background-color": "#0B0E0D",
          "text-background-opacity": 0.88,
          "text-background-padding": 2.5,
          "text-rotation": "autorotate",
          width: 1.5,
          "line-color": "#2E3D36",
          "target-arrow-color": "#2E3D36",
          "target-arrow-shape": "triangle",
          "curve-style": "bezier",
          "arrow-scale": 0.85,
          opacity: 0.65,
          "transition-property": "width, opacity, line-color",
          "transition-duration": "140ms",
        },
      },
      {
        selector: 'edge[type = "contains"]',
        style: { "line-color": "#1E2823", "target-arrow-shape": "none", opacity: 0.3, width: 1 },
      },
      {
        selector: 'edge[type = "imports"]',
        style: { "line-color": "#2FA870", "target-arrow-color": "#2FA870", width: 1.8 },
      },
      {
        selector: 'edge[type = "calls"]',
        style: { "line-color": "#67B88E", "target-arrow-color": "#67B88E", width: 1.5 },
      },
      {
        selector: 'edge[type = "defines_route"]',
        style: { "line-color": "#C9A654", "target-arrow-color": "#C9A654", width: 1.8 },
      },
      {
        selector: 'edge[type = "depends_on"]',
        style: { "line-style": "dashed", "line-color": "#94783A", "target-arrow-color": "#94783A", width: 1.4, opacity: 0.55 },
      },
      {
        selector: 'edge[type = "impacted_by"]',
        style: { "line-style": "dashed", "line-color": "#D4A24C", "target-arrow-color": "#D4A24C", width: 2.4, opacity: 0.9 },
      },
      {
        selector: 'edge[type = "contract_link"]',
        style: { "line-style": "dotted", "line-color": "#D95C5C", "target-arrow-color": "#D95C5C", width: 2.4, opacity: 0.95 },
      },
      {
        selector: "edge.hovered",
        style: { width: 3, opacity: 1, "z-index": 25 },
      },
      {
        selector: ".dimmed",
        style: { opacity: 0.12 },
      },
    ],
  });

  state.cy.on("mouseover", "node", (evt) => {
    const node = evt.target;
    node.addClass("hovered");
    $("#cy").style.cursor = "pointer";

    if (!state.focusOneHop && !state.graphSearch && !state.graphLegendType) {
      const neighborhood = node.closedNeighborhood();
      state.cy.elements().difference(neighborhood).addClass("dimmed");
      neighborhood.connectedEdges().addClass("hovered");
    }
    showNodeTooltip(node, evt.renderedPosition);
  });

  state.cy.on("mouseout", "node", (evt) => {
    evt.target.removeClass("hovered");
    $("#cy").style.cursor = "default";
    state.cy.elements().removeClass("hovered");
    hideTooltip();
    applyGraphVisualFilters();
  });

  state.cy.on("mouseover", "edge", (evt) => {
    const edge = evt.target;
    edge.addClass("hovered");
    showEdgeTooltip(edge, evt.renderedPosition);
  });

  state.cy.on("mouseout", "edge", (evt) => {
    evt.target.removeClass("hovered");
    hideTooltip();
  });

  state.cy.on("tap", "node", (evt) => {
    const nid = evt.target.id();
    state.selectedNodeId = nid;
    inspectNode(nid);
    applyGraphVisualFilters();
  });

  state.cy.on("dbltap", "node", (evt) => {
    const ele = evt.target;
    if (ele.data("type") === "folder_group") {
      // Double-clicking a folder drills into File Map!
      state.detailMode = "files";
      $$("#graph-detail-modes .seg-btn").forEach((b) => b.classList.toggle("active", b.dataset.detail === "files"));
      renderGraph();
      return;
    }
    state.selectedNodeId = ele.id();
    state.focusOneHop = !state.focusOneHop;
    $("#toggle-focus").checked = state.focusOneHop;
    inspectNode(ele.id());
    applyGraphVisualFilters();
    state.cy.animate({ center: { eles: ele }, zoom: Math.max(state.cy.zoom(), 1.1) }, { duration: 240 });
  });

  state.cy.on("tap", (evt) => {
    if (evt.target === state.cy) {
      state.selectedNodeId = null;
      closeFloatingChamber();
      applyGraphVisualFilters();
    }
  });

  state.cy.resize();
  runLayout();
  applyGraphVisualFilters();
}

function showNodeTooltip(cyNode, pos) {
  const nid = cyNode.id();
  const type = cyNode.data("type");
  const outCount = cyNode.outgoers("edge").length;
  const inCount = cyNode.incomers("edge").length;
  const tip = $("#graph-tooltip");

  if (type === "folder_group") {
    const members = state.folderMembersMap[nid] || [];
    tip.innerHTML = `
      <div class="tooltip-head">
        <span class="tooltip-title">${esc(cyNode.data("file_path"))}/</span>
        <span class="pill mono">folder · ${members.length} files</span>
      </div>
      <div class="tooltip-sub">${inCount} incoming · ${outCount} outgoing</div>
      <div class="tooltip-meta">Click to see files inside · Double-click to expand</div>
    `;
    positionTooltip(tip, pos);
    return;
  }

  const node = state.activeScan?.nodes.find((n) => n.id === nid);
  if (!node) return;
  const findingCount = (node.finding_ids || []).length;
  tip.innerHTML = `
    <div class="tooltip-head">
      <span class="tooltip-title">${esc(cyNode.data("label"))}</span>
      <span class="pill mono">${esc(node.type)}</span>
    </div>
    <div class="tooltip-sub">${esc(node.file_path || "external package")} · ${inCount} in → ${outCount} out</div>
    <div class="tooltip-meta">
      ${findingCount ? `<span class="accent-amber">${findingCount} issue(s) found</span> · ` : ""}Click to inspect details
    </div>
  `;
  positionTooltip(tip, pos);
}

function showEdgeTooltip(cyEdge, pos) {
  const data = cyEdge.data();
  const srcLabel = cyEdge.source().data("label");
  const tgtLabel = cyEdge.target().data("label");
  const ev = data.evidence;
  const loc = ev?.file_path ? `${ev.file_path}${ev.line_start ? ":" + ev.line_start : ""}` : data.engine;

  const tip = $("#graph-tooltip");
  tip.innerHTML = `
    <div class="tooltip-head">
      <span class="tooltip-title">${esc(srcLabel)} → ${esc(tgtLabel)}</span>
      <span class="pill mono">${esc(data.shortLabel || data.type)}</span>
    </div>
    <div class="tooltip-meta mono">${esc(data.label)}<br/><span class="muted">${esc(loc)}</span></div>
  `;
  positionTooltip(tip, pos);
}

function positionTooltip(tip, pos) {
  const wrap = $(".graph-canvas-wrap");
  if (!wrap || !pos) return;
  const rightSafe = state.chamberOpen ? 390 : 325;
  const maxX = Math.max(16, wrap.clientWidth - rightSafe);
  const maxY = Math.max(16, wrap.clientHeight - 135);
  tip.style.left = `${Math.min(Math.max(14, pos.x + 16), maxX)}px`;
  tip.style.top = `${Math.min(Math.max(52, pos.y + 16), maxY)}px`;
  tip.classList.remove("hidden");
}

function hideTooltip() {
  $("#graph-tooltip").classList.add("hidden");
}

function assignFlowColumn(cyNode) {
  const t = cyNode.data("type");
  const lbl = (cyNode.data("label") || "").toLowerCase();
  const fp = (cyNode.data("file_path") || "").toLowerCase();

  if (t === "external_package" || t === "config") return 3;
  if (t === "route" || /^(main|index|app|server)\.(tsx|ts|jsx|js|py)$/.test(lbl)) {
    // Distinguish src/main.tsx (col 0) vs App.tsx (col 1)
    if (lbl.startsWith("app.")) return 1;
    return 0;
  }
  if (fp.includes("routes") || fp.includes("pages") || fp.includes("views") || fp.includes("controllers")) return 1;
  if (t === "function" || t === "class") return 2;
  return 2;
}

function runLayout() {
  if (!state.cy) return;

  if (state.layoutName === "flow") {
    const cols = [[], [], [], []];
    state.cy.nodes().forEach((n) => {
      cols[assignFlowColumn(n)].push(n);
    });

    const nonEmptyCols = cols.filter((c) => c.length > 0);
    const canvasW = Math.max(800, state.cy.width() || 1100);
    const canvasH = Math.max(480, state.cy.height() || 650);
    // Wrap tall tiers into sub-columns so the map spreads horizontally and fills the whole screen
    const maxRowsPerSubCol = Math.max(4, Math.min(7, Math.floor(canvasH / 105)));
    const subColGap = Math.max(175, Math.min(220, Math.floor(canvasW / 6)));
    const tierGap = 90;
    const rowSpacing = 98;

    const positions = {};
    let cursorX = 0;

    nonEmptyCols.forEach((colNodes, tierIdx) => {
      colNodes.sort((a, b) => {
        const fa = a.data("findingSev") ? 0 : 1;
        const fb = b.data("findingSev") ? 0 : 1;
        if (fa !== fb) return fa - fb;
        const da = b.degree(false) - a.degree(false);
        if (da !== 0) return da;
        return (a.data("label") || "").localeCompare(b.data("label") || "");
      });

      const numSubCols = Math.ceil(colNodes.length / maxRowsPerSubCol);
      const rowsInSub = Math.ceil(colNodes.length / numSubCols);

      for (let sc = 0; sc < numSubCols; sc++) {
        const slice = colNodes.slice(sc * rowsInSub, (sc + 1) * rowsInSub);
        const totalH = (slice.length - 1) * rowSpacing;
        // Slight vertical stagger between sub-columns makes horizontal edges easier to follow
        const staggerY = numSubCols > 1 && sc % 2 === 1 ? 22 : 0;
        slice.forEach((n, rIdx) => {
          positions[n.id()] = {
            x: cursorX + sc * subColGap,
            y: rIdx * rowSpacing - totalH / 2 + staggerY,
          };
        });
      }

      cursorX += numSubCols * subColGap + (tierIdx < nonEmptyCols.length - 1 ? tierGap : 0);
    });

    state.cy
      .layout({
        name: "preset",
        positions: (n) => positions[n.id()],
        fit: true,
        padding: 52,
        animate: true,
        animationDuration: 240,
      })
      .run();
    return;
  }

  const opts = {
    cose: {
      name: "cose",
      animate: true,
      animationDuration: 320,
      padding: 56,
      nodeRepulsion: 28000,
      idealEdgeLength: 165,
      edgeElasticity: 80,
    },
    concentric: {
      name: "concentric",
      padding: 50,
      minNodeSpacing: 64,
      animate: true,
      animationDuration: 280,
    },
  };
  state.cy.layout(opts[state.layoutName] || opts.cose).run();
}

function applyGraphVisualFilters() {
  if (!state.cy) return;
  const q = state.graphSearch;
  state.cy.elements().removeClass("dimmed");

  if (state.focusOneHop && state.selectedNodeId) {
    const selected = state.cy.getElementById(state.selectedNodeId);
    if (selected.length) {
      const neighborhood = selected.closedNeighborhood();
      state.cy.elements().difference(neighborhood).addClass("dimmed");
    }
  }

  if (state.graphLegendType) {
    const matched = state.cy.nodes().filter((n) => {
      if (state.graphLegendType === "findings") return Boolean(n.data("findingSev"));
      return n.data("type") === state.graphLegendType;
    });
    state.cy.elements().addClass("dimmed");
    matched.removeClass("dimmed");
    matched.connectedEdges().removeClass("dimmed");
  }

  if (q) {
    const matched = state.cy.nodes().filter((n) => {
      const lbl = (n.data("label") || "").toLowerCase();
      const fp = (n.data("file_path") || "").toLowerCase();
      return lbl.includes(q) || fp.includes(q);
    });
    state.cy.elements().addClass("dimmed");
    matched.removeClass("dimmed");
    matched.connectedEdges().removeClass("dimmed");
  }
}

function inspectNode(nodeId) {
  const scan = state.activeScan;
  const el = $("#inspector-content");

  // Handle Folder Module inspection
  if (nodeId.startsWith("fgrp:")) {
    const members = state.folderMembersMap[nodeId] || [];
    const folderPath = nodeId.slice(5);
    const cyEle = state.cy?.getElementById(nodeId);
    const outEdges = cyEle ? cyEle.outgoers("edge") : [];
    const inEdges = cyEle ? cyEle.incomers("edge") : [];

    const memberHtml = members
      .map((m) => {
        const fCount = (m.finding_ids || []).length;
        return `<button class="insp-link folder-file-jump" data-file-id="${esc(m.id)}">
          <span class="mono">${esc(shortNodeLabel(m))}</span>
          <span class="pill mono">${fCount ? fCount + " issue" : m.language}</span>
        </button>`;
      })
      .join("");

    el.innerHTML = `
      <div class="eyebrow">FOLDER MODULE</div>
      <h2>${esc(folderPath)}/</h2>
      <div class="finding-badges" style="margin-top:8px;">
        <span class="pill basis-observed">${members.length} files</span>
        <span class="pill mono">${inEdges.length} used by · ${outEdges.length} uses</span>
      </div>
      <div style="margin-top:12px;">
        <button class="btn btn-sm btn-primary" id="btn-expand-folder">Show Individual Files on Map →</button>
      </div>
      <div class="insp-section">
        <div class="insp-section-title">Files Inside (${members.length})</div>
        <div class="insp-link-list">${memberHtml}</div>
      </div>
    `;

    $("#btn-expand-folder").addEventListener("click", () => {
      state.detailMode = "files";
      $$("#graph-detail-modes .seg-btn").forEach((b) => b.classList.toggle("active", b.dataset.detail === "files"));
      renderGraph();
    });

    el.querySelectorAll(".folder-file-jump").forEach((b) => {
      b.addEventListener("click", () => focusNodeInGraph(b.dataset.fileId));
    });

    openFloatingChamber(true);
    return;
  }

  const node = scan.nodes.find((n) => n.id === nodeId);
  if (!node) return;

  const nodeMap = Object.fromEntries(scan.nodes.map((n) => [n.id, n]));
  const outbound = scan.edges.filter((e) => e.source === nodeId && e.type !== "contains");
  const inbound = scan.edges.filter((e) => e.target === nodeId && e.type !== "contains");
  const nodeFindings = scan.findings.filter((f) => (f.node_ids || []).includes(nodeId));

  const lineText = node.line_start
    ? node.line_end && node.line_end !== node.line_start
      ? `Lines ${node.line_start}–${node.line_end}`
      : `Line ${node.line_start}`
    : "—";

  const origin = node.origin || {};
  const originRows = [];
  if (origin.version) originRows.push(`<div><span class="muted">Version:</span> <span class="mono">${esc(origin.version)}</span></div>`);
  if (origin.declared_in) originRows.push(`<div><span class="muted">Declared in:</span> <span class="mono">${esc(origin.declared_in)}</span></div>`);
  if (origin.last_commit) originRows.push(`<div><span class="muted">Last Git Edit:</span> <span class="mono">${esc(origin.last_commit)}</span> (${esc(origin.last_author || "unknown")})</div>`);
  if (origin.sha256) originRows.push(`<div><span class="muted">Checksum:</span> <span class="mono">${esc(origin.sha256.slice(0, 14))}…</span></div>`);
  if (!originRows.length) originRows.push(`<div class="muted">Detected from code imports.</div>`);

  const linkHtml = (edges, dir) => {
    if (!edges.length) return `<div class="muted" style="font-size:12px;">None</div>`;
    return edges
      .slice(0, 15)
      .map((e) => {
        const otherId = dir === "out" ? e.target : e.source;
        const other = nodeMap[otherId];
        const otherLabel = other ? shortNodeLabel(other) : otherId;
        return `<button class="insp-link" data-jump-id="${esc(otherId)}">
          <span class="mono">${esc(otherLabel)}</span>
          <span class="pill mono">${esc(shortEdgeLabel(e))}</span>
        </button>`;
      })
      .join("");
  };

  const findingsHtml = nodeFindings.length
    ? nodeFindings
        .map(
          (f) => `<div class="finding-card" style="padding:10px 12px;">
            <div class="finding-badges" style="margin-bottom:4px;">${sevPill(f.severity)} ${basisPill(f.basis, f.confidence)}</div>
            <div style="font-weight:600;font-size:13px;">${esc(f.title)}</div>
            <p style="margin:4px 0 0;font-size:12px;">${esc(f.description)}</p>
          </div>`
        )
        .join("")
    : `<div class="muted" style="font-size:12px;">No issues detected here.</div>`;

  el.innerHTML = `
    <div class="eyebrow">${esc(node.type.replace("_", " ").toUpperCase())}</div>
    <h2 style="word-break:break-word;">${esc(shortNodeLabel(node))}</h2>
    <div class="finding-badges" style="margin-top:8px;">
      ${basisPill(node.basis, node.confidence)}
    </div>

    <div class="insp-section">
      <div class="insp-section-title">Where It Lives</div>
      <div class="mono" style="font-size:12px;">${esc(node.file_path || "External Package")} · ${esc(lineText)}</div>
    </div>

    <div class="insp-section">
      <div class="insp-section-title">Uses / Depends On (${outbound.length})</div>
      <div class="insp-link-list">${linkHtml(outbound, "out")}</div>
    </div>

    <div class="insp-section">
      <div class="insp-section-title">Used By (${inbound.length})</div>
      <div class="insp-link-list">${linkHtml(inbound, "in")}</div>
    </div>

    <div class="insp-section">
      <div class="insp-section-title">File &amp; Package Info</div>
      <div style="font-size:12px;display:flex;flex-direction:column;gap:4px;">${originRows.join("")}</div>
    </div>

    <div class="insp-section">
      <div class="insp-section-title">Issues (${nodeFindings.length})</div>
      <div class="stack-md">${findingsHtml}</div>
    </div>
  `;

  el.querySelectorAll("[data-jump-id]").forEach((b) => {
    b.addEventListener("click", () => focusNodeInGraph(b.dataset.jumpId));
  });

  openFloatingChamber(true);
}

function renderDna() {
  const scan = state.activeScan;
  const container = $("#dna-container");
  if (!scan.changes.length) {
    container.innerHTML = `<div class="panel"><p class="muted">No Git history or comparison folder was included. Scan a folder containing <code>.git</code> or compare an older folder/ZIP to see what could break after edits.</p></div>`;
    return;
  }

  container.innerHTML = scan.changes
    .map((ch) => {
      const filesHtml = (ch.files_changed || [])
        .map((fc) => `<span class="pill mono">${esc(fc.status || "M")} ${esc(fc.file_path)}</span>`)
        .join("");

      const symsHtml = (ch.symbols_changed || [])
        .map((s) => `<span class="pill mono">${esc(s.name)}() · ${esc(s.file_path)}</span>`)
        .join("");

      const impRows = (ch.impacted_nodes || [])
        .map(
          (i) => `<tr>
            <td class="mono">${esc(i.label)}</td>
            <td class="mono">${esc(i.type)}</td>
            <td class="mono">${i.hop === 1 ? "Direct user" : `${i.hop} steps away`}</td>
            <td>${basisPill(i.basis, i.confidence)}</td>
            <td><button class="btn btn-sm btn-ghost dna-jump" data-node-id="${esc(i.node_id)}">Show on Map →</button></td>
          </tr>`
        )
        .join("");

      return `<div class="panel">
        <div class="panel-header">
          <div>
            <div class="finding-badges" style="margin-bottom:6px;">
              <span class="pill mono">${esc(ch.ref)}</span>
              ${basisPill(ch.basis)}
              ${basisPill(ch.impact_basis, ch.confidence)}
            </div>
            <h2>${esc(ch.title)}</h2>
            <div class="mono muted" style="font-size:11.5px;">${esc(ch.author || "Snapshot Diff")} ${ch.timestamp ? "· " + esc(ch.timestamp) : ""}</div>
          </div>
        </div>
        <div class="finding-badges" style="margin-bottom:10px;">${filesHtml}</div>
        ${symsHtml ? `<div class="finding-badges" style="margin-bottom:12px;">${symsHtml}</div>` : ""}
        <div class="table-wrap">
          <table class="data-table">
            <thead><tr><th>Could Be Affected</th><th>Kind</th><th>Distance</th><th>How We Know</th><th>Map</th></tr></thead>
            <tbody>${impRows || '<tr><td colspan="5" class="muted">No other files appear to depend on this change.</td></tr>'}</tbody>
          </table>
        </div>
      </div>`;
    })
    .join("");

  container.querySelectorAll(".dna-jump").forEach((b) => {
    b.addEventListener("click", () => focusNodeInGraph(b.dataset.nodeId));
  });
}

function renderContracts() {
  const scan = state.activeScan;
  const container = $("#contract-container");
  const list =
    state.contractStatusFilter === "ALL"
      ? scan.contracts
      : scan.contracts.filter((c) => c.status === state.contractStatusFilter);

  if (!list.length) {
    container.innerHTML = `<div class="panel muted">No checks match this filter.</div>`;
    return;
  }

  container.innerHTML = list
    .map((c) => {
      const evHtml = (c.evidence || [])
        .map(
          (ev) => `<div class="evidence-box">
            <div class="evidence-loc">${esc(ev.file_path)}${ev.line_start ? ":" + ev.line_start : ""}</div>
            ${ev.snippet ? `<div class="evidence-code">${esc(ev.snippet)}</div>` : ""}
          </div>`
        )
        .join("");

      return `<div class="panel">
        <div class="finding-top">
          <div class="finding-badges">
            <span class="pill status-${esc(c.status)}">${esc(contractStatusLabel(c.status))}</span>
            <span class="pill mono">${esc(c.category)}</span>
            ${basisPill(c.basis, c.confidence)}
          </div>
          <span class="mono muted" style="font-size:11.5px;">${esc(c.provider)} → ${esc(c.consumer)}</span>
        </div>
        <h3>${esc(c.name)}</h3>
        <p style="margin:6px 0 0;color:#D4DCD8;">${esc(c.detail)}</p>
        ${evHtml}
      </div>`;
    })
    .join("");
}

function renderOrigin() {
  const scan = state.activeScan;
  const container = $("#origin-container");
  const deps = scan.origins.filter((o) => o.kind === "dependency");
  const locks = scan.origins.filter((o) => o.kind === "lockfile");
  const files = scan.origins.filter((o) => o.kind === "file");
  const secrets = scan.origins.filter((o) => o.kind === "secret_excluded");

  const depRows = deps
    .map(
      (d) => `<tr>
        <td class="mono">${esc(d.name)}</td>
        <td class="mono">${esc(d.version_spec)}</td>
        <td>${d.pinned ? '<span class="pill status-verified">Exact Pin</span>' : '<span class="pill status-unverified">Flexible</span>'}</td>
        <td class="mono">${esc(d.declared_in)}</td>
        <td>${basisPill(d.basis)}</td>
      </tr>`
    )
    .join("");

  const fileRows = files
    .map(
      (f) => `<tr>
        <td class="mono">${esc(f.path)}</td>
        <td class="mono">${esc(f.language)}</td>
        <td class="mono">${f.lines}</td>
        <td class="mono">${esc((f.sha256 || "").slice(0, 14))}…</td>
        <td class="mono">${esc(f.last_commit || "—")}</td>
      </tr>`
    )
    .join("");

  container.innerHTML = `
    <div class="panel">
      <div class="panel-header">
        <div>
          <h2>Packages &amp; Lockfile Status</h2>
          <p class="muted">Declared libraries, version pinning, and sensitive files safely skipped.</p>
        </div>
        <div class="header-pills">
          <span class="pill ${locks.length ? "status-verified" : "status-unverified"}">Lockfiles: ${locks.length}</span>
          <span class="pill mono">Secrets Skipped: ${secrets.length}</span>
        </div>
      </div>
      <div class="table-wrap">
        <table class="data-table">
          <thead><tr><th>Package</th><th>Version</th><th>Pinning</th><th>Declared In</th><th>How We Know</th></tr></thead>
          <tbody>${depRows || '<tr><td colspan="5" class="muted">No package manifests found.</td></tr>'}</tbody>
        </table>
      </div>
    </div>

    <div class="panel">
      <div class="panel-header">
        <div>
          <h2>Scanned Files (${files.length})</h2>
          <p class="muted">File sizes, languages, and cryptographic SHA-256 fingerprints.</p>
        </div>
      </div>
      <div class="table-wrap">
        <table class="data-table">
          <thead><tr><th>File Path</th><th>Type</th><th>Lines</th><th>SHA-256</th><th>Last Commit</th></tr></thead>
          <tbody>${fileRows}</tbody>
        </table>
      </div>
    </div>
  `;
}

async function renderReportPreview() {
  const scan = state.activeScan;
  if (state.staticDemoMode) {
    try {
      const res = await fetch("./static/sample-report.md");
      const mdText = await res.text();
      $("#report-preview").textContent = mdText;
      $("#dl-md").href = URL.createObjectURL(new Blob([mdText], { type: "text/markdown" }));
      $("#dl-md").download = `${scan.project_name}-afterimage-report.md`;
      $("#dl-json").href = URL.createObjectURL(new Blob([JSON.stringify(scan, null, 2)], { type: "application/json" }));
      $("#dl-json").download = `${scan.project_name}-afterimage-report.json`;
      $("#dl-html").href = $("#dl-md").href;
      $("#dl-html").download = `${scan.project_name}-afterimage-report.md`;
    } catch (err) {
      $("#report-preview").textContent = `Could not load report preview: ${err.message}`;
    }
    return;
  }

  $("#dl-md").href = `./api/scans/${scan.scan_id}/report.md`;
  $("#dl-json").href = `./api/scans/${scan.scan_id}/report.json`;
  $("#dl-html").href = `./api/scans/${scan.scan_id}/report.html`;

  try {
    const res = await fetch(`./api/scans/${scan.scan_id}/report.md`);
    $("#report-preview").textContent = await res.text();
  } catch (err) {
    $("#report-preview").textContent = `Could not load report preview: ${err.message}`;
  }
}

document.addEventListener("DOMContentLoaded", bootstrap);
window.addEventListener("resize", () => {
  if (state.cy && state.activeScreen === "graph") {
    state.cy.resize();
    state.cy.fit(undefined, 48);
  }
});
