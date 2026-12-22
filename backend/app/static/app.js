// Fetches data from the backend API and fills in the dashboard.

async function getJSON(path) {
  const res = await fetch(path);
  if (!res.ok) throw new Error(`${path} returned ${res.status}`);
  return res.json();
}

// Builds an element with text, never raw HTML, so data can't inject markup.
function el(tag, text, className) {
  const node = document.createElement(tag);
  if (text !== undefined) node.textContent = text;
  if (className) node.className = className;
  return node;
}

async function loadSummary() {
  const s = await getJSON("/api/summary");
  document.getElementById("total").textContent = s.total_endpoints;
  document.getElementById("online").textContent = s.online;
  document.getElementById("offline").textContent = s.offline;
  document.getElementById("av").textContent = `${s.av_coverage_percent}%`;
  const n = s.av_needs_attention.length;
  document.getElementById("av-attention").textContent =
    n ? `${n} endpoint(s) need attention: ${s.av_needs_attention.join(", ")}` : "All endpoints protected";
}

async function loadPatches() {
  const p = await getJSON("/api/patches");
  const box = document.getElementById("patches");
  box.replaceChildren();
  for (const [label, value] of [["Critical", p.critical], ["Security", p.security], ["Optional", p.optional]]) {
    const row = el("div", undefined, "bar-row");
    row.append(el("span", label, "bar-label"));
    const bar = el("div", undefined, "bar");
    const fill = el("div", undefined, "bar-fill");
    fill.style.width = `${value}%`;
    bar.append(fill);
    row.append(bar, el("span", `${value}%`, "bar-value"));
    box.append(row);
  }
  const missing = p.systems_missing_critical;
  document.getElementById("patch-warning").textContent =
    missing.length ? `⚠ ${missing.length} systems missing critical patches: ${missing.join(", ")}` : "";
}

async function loadProcesses() {
  const rows = await getJSON("/api/suspicious-processes");
  const body = document.getElementById("processes");
  body.replaceChildren();
  for (const p of rows) {
    const tr = el("tr");
    const time = new Date(p.time).toLocaleTimeString([], { hour: "2-digit", minute: "2-digit" });
    tr.append(el("td", time), el("td", p.hostname), el("td", p.command_line, "mono"), el("td", p.reason));
    body.append(tr);
  }
}

async function loadSoftware() {
  const items = await getJSON("/api/unauthorized-software");
  const list = document.getElementById("software");
  list.replaceChildren();
  for (const s of items) {
    const li = el("li");
    li.append(el("strong", s.software), ` on ${s.hostname} (${s.department})`);
    if (s.severity === "high") li.append(el("span", "Investigate!", "tag"));
    list.append(li);
  }
}

let endpoints = [];

function problems(e) {
  const list = [];
  if (!e.av_enabled) list.push("no antivirus");
  if (e.missing_critical > 0) list.push(`${e.missing_critical} critical update(s)`);
  if (e.pending_security > 0) list.push(`${e.pending_security} security update(s)`);
  return list;
}

// Redraws the table from the last loaded data, so typing never waits for the network.
function drawEndpoints() {
  const words = document.getElementById("find").value.trim().toLowerCase();
  const show = document.getElementById("show").value;
  const body = document.getElementById("endpoints");
  const rows = endpoints.filter((e) =>
    `${e.hostname} ${e.department} ${e.os}`.toLowerCase().includes(words) &&
    (show !== "offline" || !e.online) && (show !== "attention" || problems(e).length > 0));
  body.replaceChildren();
  for (const e of rows) {
    const tr = el("tr");
    const status = el("td");
    status.append(el("span", e.online ? "Online" : "Offline", e.online ? "state" : "state off"));
    const found = problems(e);
    tr.append(el("td", e.hostname), el("td", e.department), el("td", e.os), status,
      el("td", found.join(", ") || "–", found.length ? "warn" : undefined), el("td", new Date(e.last_seen).toLocaleString()));
    body.append(tr);
  }
  document.getElementById("endpoint-count").textContent = `${rows.length} of ${endpoints.length} endpoints`;
}

async function loadEndpoints() {
  endpoints = await getJSON("/api/endpoints");
  drawEndpoints();
}

for (const id of ["find", "show"]) document.getElementById(id).addEventListener("input", drawEndpoints);

async function refresh() {
  try {
    await Promise.all([loadSummary(), loadPatches(), loadProcesses(), loadSoftware(), loadEndpoints()]);
    document.getElementById("updated").textContent = `Live · updated ${new Date().toLocaleTimeString()}`;
  } catch (err) {
    console.error("Failed to load dashboard data:", err);
    document.getElementById("updated").textContent = "Disconnected";
  }
}

refresh();
setInterval(refresh, 10000);
