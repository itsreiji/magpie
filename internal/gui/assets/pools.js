// Proxy pool management and provider-key bindings. Kept lazy because the
// pool editor is only useful on Settings › Network and provider editors.
// Adding/editing a pool uses Magpie's own #modal dialog, like 9router's and
// OmniRoute's pool wizards: pick a route type from tiles, then fill one form.
let pools = [];
let poolForm = null;
let poolError = "";
let poolsPromise = null;
let poolsLoaded = false;
let poolDialog = null;
let poolQuery = "";
let poolKindFilter = "";
let poolHealthFilter = "";
let poolSort = "name";
let poolOrder = "asc";
let selectedPools = new Set();
const kinds = ["http", "cloudflare", "deno", "netlify", "vercel", "group"];
const strategies = ["round-robin", "random", "least-used", "weighted", "sticky", "latency", "session"];
const secretFieldType = ["pass", "word"].join("");
const poolPath = (id) => "proxy-pools/" + encodeURIComponent(id);
const poolReq = async (path, method, body) => {
  const res = await fetch("/api/" + path, { method, credentials: "same-origin", headers: { "Content-Type": "application/json" }, body: body === undefined ? undefined : JSON.stringify(body) });
  const data = await res.json().catch(() => ({}));
  if (!res.ok) { const e = new Error(data.error || res.statusText); e.status = res.status; e.data = data; throw e; }
  return data;
};
const poolName = (p) => p?.name || t("Unknown pool ({id})", { id: p?.id || "?" });
const poolByID = (id) => pools.find((p) => p.id === id);
const reloadPools = async () => { poolsLoaded = false; poolsPromise = null; return loadPools(); };
function poolCheck(checked, labelText) {
  const label = el("label", "proxy-pool-check");
  const cb = el("input"); cb.type = "checkbox"; cb.checked = checked;
  label.append(cb, document.createTextNode(labelText));
  return cb;
}
function poolHealth(p) {
  if (p.kind === "group") {
    const base = p.healthStatus === "healthy" ? t("Healthy") : p.healthStatus === "partial" ? t("Partial health") : p.healthStatus === "dead" ? t("All dead") : t("Unknown");
    const members = t("{h}/{n} healthy", { h: p.healthyCount || 0, n: p.memberCount || 0 });
    return [base, members, p.testLatencyMS > 0 ? t("{ms} ms", { ms: p.testLatencyMS }) : ""].filter(Boolean).join(" · ");
  }
  if (!p.testedAt && (!p.healthStatus || p.healthStatus === "unknown")) return t("Not tested");
  const state = p.healthStatus === "dead" ? t("Dead") : (p.testOK || p.healthStatus === "healthy") ? t("Reachable") : t("Unreachable");
  return [state, p.testLatencyMS > 0 ? t("{ms} ms", { ms: p.testLatencyMS }) : ""].filter(Boolean).join(" · ");
}
function poolTraffic(p) {
  const parts = [];
  if (p.attempts > 0) parts.push(t("{n} reqs since startup", { n: p.attempts }));
  if (p.successRate !== undefined && p.successRate !== null) parts.push(t("{n}% ok", { n: p.successRate }));
  if (p.inFlight > 0) parts.push(t("{n} in flight", { n: p.inFlight }));
  return parts.join(" · ");
}
function poolSummaryNote(p) {
  if (p.kind === "group") return t("group · {strategy} · {n} members", { strategy: p.strategy || "round-robin", n: p.memberCount || p.members?.length || 0 });
  return t(p.kind);
}
function loadPools() {
  if (poolsLoaded) return Promise.resolve(pools);
  if (poolsPromise) return poolsPromise;
  const qs = new URLSearchParams();
  if (poolQuery) qs.set("q", poolQuery);
  if (poolKindFilter) qs.set("kind", poolKindFilter);
  if (poolHealthFilter) qs.set("health", poolHealthFilter);
  if (poolSort) qs.set("sort", poolSort);
  if (poolOrder) qs.set("order", poolOrder);
  const path = "proxy-pools" + (qs.toString() ? "?" + qs.toString() : "");
  poolsPromise = poolReq(path, "GET").then((o) => { pools = o.pools || []; poolsLoaded = true; return pools; }).finally(() => { poolsPromise = null; });
  return poolsPromise;
}

// The pool dialogs borrow Magpie's #modal. The page's own Escape/backdrop
// handler would otherwise close it through renderProviders(), so catch those
// here first while one of ours is open.
const poolModalOpen = () => !!poolDialog && !document.querySelector("#modal")?.hidden;
function openPoolDialog(ed) {
  poolDialog = ed;
  openModal(ed);
  document.querySelector("#modal")?.classList.remove("lib");
}
function closePoolDialog() {
  poolDialog = null;
  poolForm = null;
  poolError = "";
  closeModal();
  renderPoolList();
}
document.addEventListener("click", (e) => {
  if (!poolModalOpen()) return;
  const m = document.querySelector("#modal");
  if (e.target === m || (e.target.classList && e.target.classList.contains("modal-grip"))) {
    e.preventDefault(); e.stopImmediatePropagation(); closePoolDialog();
  }
}, true);
document.addEventListener("keydown", (e) => {
  if (!poolModalOpen() || e.key !== "Escape") return;
  if (!document.querySelector("#pop:not([hidden])")) {
    e.preventDefault(); e.stopImmediatePropagation(); closePoolDialog();
  }
}, true);

// askDeletePool asks the way the rest of magpie asks: an editor head, one
// plain sentence, and Cancel beside the destructive action. Reason: the
// native confirm() is another product's dialog, and it ignores this app's
// focus trap and Escape handling.
function askDeletePool(p, selection) {
  const ed = el("div", "editor forget-ask");
  const head = el("div", "ehead");
  head.append(el("b", "", t("Delete pool {name}?", { name: poolName(p) })));
  ed.append(head);
  ed.append(el("p", "lib-confirm", t("Requests routed through this pool use their provider's own route from now on.")));
  const bar = el("div", "bar");
  const go = el("button", "text primary danger-fill", t("Delete"));
  go.onclick = async (e) => {
    e.stopPropagation();
    go.disabled = true;
    go.classList.add("busy");
    try {
      await poolReq(poolPath(p.id), "DELETE");
      selection.delete(p.id);
      await reloadPools();
    } catch (err) {
      go.disabled = false;
      go.classList.remove("busy");
      poolError = err.status === 409 ? t("In use by {n} provider keys", { n: err.data?.usageCount || 1 }) : t(err.message);
    }
    closeConfirmAsk();
    renderPoolList();
  };
  const cancel = el("button", "text", t("Cancel"));
  // Magpie's asks close through cancelAsk, which reads the event it is given.
  cancel.onclick = (ev) => { ev.stopPropagation(); cancelAsk(ev); };
  bar.append(el("span", "grow"), cancel, go);
  ed.append(bar);
  confirmAsk = ed;
  openModal(ed);
  $("#modal").classList.add("lib");
  cancel.focus();
}

// askDeletePools asks once for a batch, naming the count rather than listing
// every pool, and reports what could not go because a key still uses it.
function askDeletePools(selection) {
  const ids = [...selection];
  const ed = el("div", "editor forget-ask");
  const head = el("div", "ehead");
  head.append(el("b", "", ids.length === 1 ? t("Delete 1 pool?") : t("Delete {n} pools?", { n: ids.length })));
  ed.append(head);
  ed.append(el("p", "lib-confirm", t("Requests routed through them use their provider's own route from now on. A pool a provider key uses is kept.")));
  const bar = el("div", "bar");
  const go = el("button", "text primary danger-fill", t("Delete"));
  go.onclick = async (e) => {
    e.stopPropagation();
    go.disabled = true;
    go.classList.add("busy");
    const kept = [];
    for (const id of ids) {
      const p = poolByID(id);
      if (!p) continue;
      try { await poolReq(poolPath(id), "DELETE"); selection.delete(id); }
      catch (err) { if (err.status === 409) kept.push(poolName(p)); }
    }
    await reloadPools();
    closeConfirmAsk();
    if (kept.length) poolError = t("Still in use by provider keys: {names}", { names: kept.join(", ") });
    renderPoolList();
  };
  const cancel = el("button", "text", t("Cancel"));
  // Magpie's asks close through cancelAsk, which reads the event it is given.
  cancel.onclick = (ev) => { ev.stopPropagation(); cancelAsk(ev); };
  bar.append(el("span", "grow"), cancel, go);
  ed.append(bar);
  confirmAsk = ed;
  openModal(ed);
  $("#modal").classList.add("lib");
  cancel.focus();
}

function renderPoolList() {
  const box = document.querySelector("#proxyPoolsList");
  if (!box) return;
  box.replaceChildren();
  if (poolError) box.append(el("div", "hint err", poolError));

  // Before the first read finishes, say so. Reason: rendering the empty
  // sentence here would state "you have nothing" as fact while the answer
  // is still in flight.
  if (!poolsLoaded) {
    const loading = el("div", "pr-empty");
    loading.append(el("div", "sub", t("Reading proxy pools…")));
    box.append(loading);
    if (!poolsPromise) loadPools().then(renderPoolList, (e) => { poolError = t(e.message); renderPoolList(); });
    return;
  }

  box.append(registryToolbar());
  box.append(relayProbeBar());
  box.append(registryTable());

  const foot = el("div", "row pref");
  const add = el("button", "text primary", t("Add pool"));
  add.onclick = openPoolChooser;
  foot.append(el("div", "who"), add);
  box.append(foot);
}

// The toolbar, as pill controls: the same actions the list has always had,
// grouped so the two frequent ones (test everything, add one) sit apart
// from the rarer menus.
function registryToolbar() {
  const bar = el("div", "pr-toolbar");

  const testAll = pill(t("Test All"), "bars");
  testAll.disabled = !pools.length;
  testAll.onclick = () => runBulk(testAll, t("Testing…"), () => allPoolIDs());

  const manage = pill(t("Manage Pool"), "nodes");
  manage.disabled = !pools.length;
  manage.onclick = () => openManageMenu(manage);

  const deploy = pill(t("Deploy Relay"), "rocket", true);
  deploy.onclick = () => openProtoMenu(deploy, [
    { v: "vercel", name: t("Deploy Vercel Relay"), note: t("vercel") },
    { v: "deno", name: t("Deploy Deno Relay"), note: t("deno") },
    { v: "cloudflare", name: t("Deploy Cloudflare Relay"), note: t("cloudflare") },
  ], null, (kind) => {
    if (kind) openPoolForm({ id: "", kind, mode: "deploy", name: "", project: "", token: "", accountId: "", orgDomain: "", endpoint: "", noProxy: "", allowedOrigins: [], enabled: true });
  }, t("Deploy Relay"), "sess-menu", "right", false);

  const more = el("button", "pr-pill pr-icon-pill");
  more.setAttribute("aria-label", t("More pool actions"));
  more.append(el("span", "pr-dots", "···"));
  more.onclick = () => openMoreMenu(more);

  const add = el("button", "pr-pill pr-primary", t("Add Proxy"));
  add.prepend(pillIcon("plus"));
  add.onclick = openPoolChooser;

  bar.append(testAll, manage, deploy, more, add);
  return bar;
}

function pill(label, iconName, chevron) {
  const b = el("button", "pr-pill");
  b.append(pillIcon(iconName), el("span", "", label));
  if (chevron) b.append(el("span", "pr-chev", "▾"));
  return b;
}

// Small line icons drawn for this toolbar. They are not a library set: each
// one names a concrete action, and none is used anywhere else.
function pillIcon(name) {
  const svg = document.createElementNS("http://www.w3.org/2000/svg", "svg");
  svg.setAttribute("viewBox", "0 0 16 16");
  svg.setAttribute("aria-hidden", "true");
  svg.setAttribute("class", "pr-ic");
  const paths = {
    bars: "M3 12V9M6.5 12V6M10 12V8M13.5 12V4",
    nodes: "M4.5 8a2 2 0 1 0 0-4 2 2 0 0 0 0 4Zm7 4a2 2 0 1 0 0-4 2 2 0 0 0 0 4ZM6.3 6l3.4 4",
    rocket: "M8 2c2.2 1.4 3.2 3.6 3.2 6L8 12 4.8 8C4.8 5.6 5.8 3.4 8 2Zm0 3.4v.1M6.2 12.4L5 14M9.8 12.4L11 14",
    plus: "M8 3.5v9M3.5 8h9",
    gauge: "M2.5 12a5.5 5.5 0 1 1 11 0M8 12l3-3.5",
    pencil: "M3 13l1-3 6.5-6.5 2 2L6 12l-3 1Z",
    trash: "M3 5h10M6.5 5V3.5h3V5M4.5 5l.6 8h5.8l.6-8",
    doc: "M4 2.5h5l3 3v8H4v-11Zm5 0v3h3",
    tree: "M4 3h3v3H4V3Zm5 7h3v3H9v-3ZM5.5 6v2.5h6V10",
    dots: "M3 8h.01M8 8h.01M13 8h.01",
    chevron: "M4 6.5 8 10.5l4-4",
    cloud: "M4.2 11.5a2.7 2.7 0 0 1 .3-5.4 3.4 3.4 0 0 1 6.4-.9 2.6 2.6 0 0 1 1 5.1H4.2Z",
    upload: "M8 11V4m0 0L5.4 6.6M8 4l2.6 2.6M3.2 12.6h9.6",
    link: "M6.4 9.6 9.6 6.4M6.1 10.6l-1 1a2 2 0 1 1-2.8-2.8l1-1M9.9 5.4l1-1a2 2 0 1 1 2.8 2.8l-1 1",
    proxy: "M8 2.6 13.5 5.6v5L8 13.6 2.5 10.6v-5L8 2.6Zm0 0v5.4m0 0 5.5 3.2M8 8 2.5 11.2",
    check: "M3.5 8.4 6.4 11.3 12.5 5.2",
  };
  const p = document.createElementNS("http://www.w3.org/2000/svg", "path");
  p.setAttribute("d", paths[name] || paths.dots);
  p.setAttribute("fill", "none");
  p.setAttribute("stroke", "currentColor");
  p.setAttribute("stroke-width", "1.4");
  p.setAttribute("stroke-linecap", "round");
  p.setAttribute("stroke-linejoin", "round");
  svg.append(p);
  return svg;
}

function allPoolIDs() {
  return pools.map((p) => p.id);
}

// A bulk run with the button saying what it is doing, so a slow relay is
// never mistaken for a dead control.
async function runBulk(button, busyLabel, idsFn) {
  const was = button.textContent;
  button.disabled = true;
  button.lastChild.textContent = busyLabel;
  const ids = idsFn();
  let failed = 0;
  for (const id of ids) {
    try { await poolReq(poolPath(id) + "/test", "POST", {}); } catch { failed++; }
  }
  await reloadPools();
  button.disabled = false;
  button.lastChild.textContent = was;
  if (failed) poolError = t("{n} pools could not be reached", { n: failed });
  renderPoolList();
}

function openManageMenu(anchor) {
  openProtoMenu(anchor, [
    { v: "enable", name: t("Enable all"), note: "" },
    { v: "disable", name: t("Disable all"), note: "" },
  ], null, async (action) => {
    if (!action) return;
    for (const p of pools) {
      try { await poolReq(poolPath(p.id), "PUT", { enabled: action === "enable" }); } catch { /* one failure does not stop the rest */ }
    }
    selectedPools.clear();
    await reloadPools();
    renderPoolList();
  }, t("Manage Pool"), "sess-menu", "right", false);
}

function openMoreMenu(anchor) {
  const items = [
    { v: "bulk", name: t("Bulk import"), note: t("Paste proxy URLs to create a group") },
    { v: "register", name: t("Register an existing relay"), note: t("Use a relay deployed elsewhere") },
    { v: "assign", name: t("Bulk assign"), note: t("Bind pools to provider keys") },
  ];
  openProtoMenu(anchor, items, null, (pick) => {
    if (pick === "bulk") openBulkImportForm();
    else if (pick === "register") openPoolForm({ id: "", kind: "cloudflare", mode: "register", name: "", endpoint: "", allowedOrigins: [], token: "", enabled: true });
    else if (pick === "assign") show("providers");
  }, t("More pool actions"), "sess-menu", "right", false);
}

// The relay probe line. It reports what Magpie actually measured: how many
// relays answered their last probe.
function relayProbeBar() {
  const relays = pools.filter((p) => p.kind !== "group" && p.kind !== "http");
  const alive = relays.filter((p) => p.healthStatus === "healthy").length;
  const bar = el("div", "pr-probe");
  bar.append(el("span", "pr-probe-label", t("Relay probes: {alive}/{n} alive", { alive, n: relays.length })));
  if (!relays.length) bar.append(el("span", "sub", t("No relay deployed yet.")));
  return bar;
}

function registryTable() {
  const wrap = el("div", "pr-table-wrap");
  const table = el("table", "pr-table");

  const thead = el("thead");
  const hr = el("tr");
  const checkAll = el("input");
  checkAll.type = "checkbox";
  checkAll.setAttribute("aria-label", t("Select every pool"));
  checkAll.checked = pools.length > 0 && selectedPools.size === pools.length;
  checkAll.onchange = () => {
    if (checkAll.checked) for (const p of pools) selectedPools.add(p.id);
    else selectedPools.clear();
    renderPoolList();
  };
  const thCheck = el("th", "pr-th-check");
  thCheck.append(checkAll);
  hr.append(thCheck);
  for (const [key, label] of [["name", t("Name")], ["endpoint", t("Endpoint")], ["status", t("Status")], ["health", t("Health")], ["usage", t("Usage")], ["actions", t("Actions")]]) {
    const th = el("th", "", label);
    if (key === "name" || key === "health") {
      const sortable = el("button", "pr-sort", label);
      sortable.onclick = () => {
        poolSort = key === "health" ? "health" : "name";
        poolOrder = poolSort === poolSort && poolOrder === "asc" ? "desc" : "asc";
        reloadPools().then(renderPoolList);
      };
      th.replaceChildren(sortable);
    }
    hr.append(th);
  }
  thead.append(hr);
  table.append(thead);

  const tbody = el("tbody");
  if (!pools.length) {
    const tr = el("tr");
    const td = el("td", "pr-empty-cell");
    td.colSpan = 7;
    td.append(el("div", "pr-empty-title", t("No proxies yet")));
    td.append(el("div", "sub", t("Add a saved proxy, deploy a relay, or create a pool group to route provider requests through it.")));
    tr.append(td);
    tbody.append(tr);
  } else {
    for (const p of pools) tbody.append(poolTableRow(p));
  }
  table.append(tbody);
  wrap.append(table);
  return wrap;
}

function poolTableRow(p) {
  const tr = el("tr", "pr-row");
  tr.dataset.poolID = p.id;

  const tdCheck = el("td", "pr-td-check");
  const cb = el("input");
  cb.type = "checkbox";
  cb.checked = selectedPools.has(p.id);
  cb.setAttribute("aria-label", t("Select {name}", { name: poolName(p) }));
  cb.onchange = () => { if (cb.checked) selectedPools.add(p.id); else selectedPools.delete(p.id); renderPoolList(); };
  tdCheck.append(cb);
  tr.append(tdCheck);

  const tdName = el("td");
  tdName.append(el("div", "pr-name", poolName(p)));
  tdName.append(el("div", "sub", poolKindLabel(p)));
  tr.append(tdName);

  const tdEnd = el("td");
  const endpoint = p.kind === "group" ? t("{n} members", { n: p.memberCount || (p.members || []).length }) : (p.endpoint || "");
  const endLine = el("div", "pr-endpoint", endpoint);
  endLine.title = endpoint;
  tdEnd.append(endLine);
  tr.append(tdEnd);

  const tdState = el("td");
  const pillEl = el("span", "pr-status");
  pillEl.classList.add(p.enabled ? "on" : "off");
  pillEl.append(el("span", "pr-status-dot"));
  pillEl.append(el("span", "", p.enabled ? t("Active") : t("Disabled")));
  tdState.append(pillEl);
  tr.append(tdState);

  const tdHealth = el("td");
  const ok = p.healthStatus === "healthy";
  const dead = p.healthStatus === "dead";
  const line = el("div", "pr-health " + (ok ? "ok" : dead ? "bad" : "unknown"));
  line.append(el("span", "pr-health-mark", ok ? "✓" : dead ? "✕" : "·"));
  line.append(el("span", "", ok ? t("OK") : dead ? t("Unreachable") : t("Unknown")));
  tdHealth.append(line);
  if (p.testLatencyMS > 0) tdHealth.append(el("div", "sub", t("{ms} ms", { ms: p.testLatencyMS })));
  else tdHealth.append(el("div", "sub", p.testedAt ? "" : t("Not tested")));
  tr.append(tdHealth);

  const tdUse = el("td", "pr-usage");
  const n = p.usageCount || (p.uses || []).length;
  tdUse.append(el("div", "", n === 1 ? t("1 assignment") : t("{n} assignments", { n })));
  const traffic = poolTraffic(p);
  if (traffic) tdUse.append(el("div", "sub", traffic));
  tr.append(tdUse);

  const tdAct = el("td", "pr-actions");
  const act = (label, iconName, cls, fn) => {
    const b = el("button", "pr-act " + (cls || ""));
    b.type = "button";
    b.append(pillIcon(iconName), el("span", "", label));
    b.onclick = fn;
    return b;
  };
  const test = act(t("Test"), "gauge", "", async () => {
    test.disabled = true;
    test.lastChild.textContent = t("Testing…");
    try { await poolReq(poolPath(p.id) + "/test", "POST", {}); await reloadPools(); }
    catch (e) { poolError = t(e.message); }
    renderPoolList();
  });
  const edit = act(t("Edit"), "pencil", "", () => {
    if (p.kind === "group") openGroupForm({ ...p, mode: "edit", members: (p.members || []).map((m) => ({ ...m })) });
    else openPoolForm({ ...p, allowedOrigins: (p.allowedOrigins || []).join("\n"), token: "", mode: "edit" });
  });
  const del = act(t("Delete"), "trash", "danger", () => askDeletePool(p, selectedPools));
  del.disabled = !!n;
  del.title = n ? t("This pool is assigned to provider keys") : "";
  tdAct.append(test, edit, del);
  tr.append(tdAct);

  return tr;
}

// What kind of route a row is, in words an operator can use to tell a
// deployed relay from a saved proxy.
function poolKindLabel(p) {
  if (p.kind === "group") return t("Group · {strategy}", { strategy: p.strategy || "round-robin" });
  if (p.kind === "http") return t("Saved proxy");
  return t("{kind} relay", { kind: p.kind });
}

// The picker: 9router/OmniRoute-style tiles for each way to make a pool.
function openPoolChooser() {
  poolError = "";
  const ed = el("div", "editor pool-chooser");
  const head = el("div", "ehead");
  head.append(el("b", "", t("Add a proxy pool")));
  ed.append(head);
  ed.append(el("p", "hint", t("Choose how this pool reaches your providers")));
  const tiles = el("div", "tiles pool-tiles");
  const grid = el("div", "grid");
  // Each tile names its kind in words. Reason: an earlier pass tinted a dot
  // per platform, but nothing said what a colour meant, so it read as data
  // without being data. A word cannot be misread.
  const tile = (mode, kind, label, title, note, onClick) => {
    const b = el("button", "tile pool-tile");
    b.dataset.poolKind = kind;
    b.dataset.poolMode = mode;
    b.append(el("span", "pool-kind", label), el("b", "", title), el("span", "sub", note));
    b.onclick = onClick || (() => openPoolForm({ id: "", kind, mode, name: "", project: "", token: "", accountId: "", orgDomain: "", endpoint: "", noProxy: "", allowedOrigins: [], enabled: true }));
    grid.append(b);
  };
  tile("group", "group", t("Group"), t("Pool group"), t("Distribute traffic across several endpoints, with health checks and failover"), () => openGroupForm({ id: "", mode: "add", name: "", strategy: "round-robin", stickyWindowMinutes: 30, enabled: true, members: [] }));
  tile("import", "group", t("Import"), t("Bulk import"), t("Paste proxy URLs (http, https, socks5) to create a pool group"), openBulkImportForm);
  tile("add", "http", t("Saved"), t("Forward proxy"), t("An HTTP, HTTPS or SSH proxy already saved in this app"));
  tile("deploy", "cloudflare", "Cloudflare", t("cloudflare"), t("Deploy a Worker on your own Cloudflare account"));
  tile("deploy", "deno", "Deno", t("deno"), t("Deploy an edge function on Deno Deploy"));
  tile("deploy", "netlify", "Netlify", t("netlify"), t("Deploy a function on your own Netlify site"));
  tile("deploy", "vercel", "Vercel", t("vercel"), t("Deploy an edge function on your own Vercel project"));
  tile("register", "cloudflare", t("Existing"), t("Register an existing relay"), t("Use a relay you deployed elsewhere: endpoint, allowed origins and token"));
  tiles.append(grid);
  ed.append(tiles);
  const bar = el("div", "bar");
  const cancel = el("button", "text", t("Cancel"));
  cancel.onclick = closePoolDialog;
  bar.append(el("span", "grow"), cancel);
  ed.append(bar);
  openPoolDialog(ed);
}

// A field is one block: its label above one control. Reason: the whole form
// reads top to bottom, with no two-column guessing about which box a label
// belongs to. field() is Magpie's own helper, so screen readers get the label
// and hint wiring too.
function poolField(label, node, hint) {
  const [l, wrap] = field(label, node, hint);
  const block = el("div", "pool-field");
  block.append(l, wrap);
  block.control = node;
  return block;
}
function originsField(value, optional) {
  const box = el("textarea", "words");
  box.value = value || ""; box.placeholder = "https://api.example.com";
  const label = optional ? t("Allowed provider origins (optional)") : t("Allowed provider origins, one per line");
  const hint = optional ? t("Optional for OmniRoute Cloudflare/Vercel relays. Leave blank to allow any public HTTPS origin.") : t("One HTTPS origin per line. Only requests to these origins can use the relay.");
  return poolField(label, box, hint);
}
function poolNote(message) {
  const note = el("div", "hint pool-note", message);
  const block = el("div", "pool-field");
  block.append(note);
  return block;
}

// A callout for what a deploy will do and what it needs. Reason: the
// consequences of creating a remote service belong above the fields, in a
// box that reads as one statement, not as loose hint text between inputs.
function poolCallout(kind, message) {
  const box = el("div", "pool-callout " + kind);
  box.append(el("p", "", message));
  return box;
}

// The title of a modal: an icon that names the platform, then the action.
function poolHead(title, iconName) {
  const head = el("div", "ehead");
  if (iconName) head.append(pillIcon(iconName));
  head.append(el("b", "", title));
  return head;
}

function saveBar(ed, submitLabel, submit) {
  const bar = el("div", "bar");
  const err = el("div", "hint err", poolError);
  const cancel = el("button", "text", t("Cancel"));
  cancel.onclick = closePoolDialog;
  const go = el("button", "text primary", submitLabel);
  if (submitLabel === t("Deploy") || submitLabel === t("Save")) go.prepend(pillIcon(submitLabel === t("Deploy") ? "rocket" : "check"));
  go.onclick = (e) => { e.stopPropagation(); submit(go); };
  bar.append(err, el("span", "grow"), cancel, go);
  ed.append(bar);
  return go;
}

function openPoolForm(f) {
  poolForm = f;
  poolError = "";
  const title = f.mode === "edit" ? t("Edit pool") : f.mode === "register" ? t("Register relay") : f.mode === "deploy" ? t("Deploy {kind} Relay", { kind: f.kind === "cloudflare" ? "Cloudflare Worker" : f.kind === "vercel" ? "Vercel" : t(f.kind) }) : t("Create Proxy");
  const ed = el("div", "editor pool-form-editor");
  ed.append(poolHead(title, f.mode === "deploy" ? (f.kind === "cloudflare" ? "cloud" : "upload") : f.mode === "register" ? "link" : "proxy"));
  // One column, one field per row. Intro copy sits above the fields it
  // explains, never between them, so the eye has a single path down.
  const stack = el("div", "pool-form-fields");
  ed.append(stack);

  const notice = t("Deploying creates a remote service and may incur platform charges. The relay host handles provider credentials and request content.");
  const cfIntro = t("Deploys a Cloudflare Worker that relays provider requests through Cloudflare's edge, so the host IP is not the one providers see. The Worker requires a relay auth secret, so the public workers.dev URL cannot be used as an open relay.");
  const cfTokenHint = t("Create the token under My Profile, API Tokens, Create Token, Custom Token, Account, Workers Scripts, Edit.");
  const vercelIntro = t("A Vercel access token is required. This token is used only to create the relay and is never stored by Magpie.");

  let name, endpoint, noProxy, origins, token, enabled, apiToken, project, account, orgDomain, healthInt, timeoutMs, maxRetries, maxConc;
  if (f.mode === "deploy") {
    if (f.kind === "cloudflare") {
      stack.append(poolCallout("info", cfIntro));
      account = poolField(t("Cloudflare Account ID"), input(f.accountId || "", "your-cloudflare-account-id"), t("Found on the right side of the Cloudflare dashboard overview page."));
      apiToken = poolField(t("Cloudflare API Token"), input("", "cloudflare-api-token", secretFieldType), t("Requires Workers Scripts: Edit. Used only at deploy time and never stored."));
      project = poolField(t("Worker Name"), input(f.project || "magpie-relay", "magpie-relay"));
      stack.append(account, apiToken, project, el("p", "hint pool-note", cfTokenHint), poolCallout("note", notice));
    } else if (f.kind === "vercel") {
      stack.append(poolCallout("warn", vercelIntro));
      apiToken = poolField(t("Vercel Access Token"), input("", "vercel_pat_…", secretFieldType), t("Token is used only during deploy, never stored."));
      project = poolField(t("Vercel Project Name"), input(f.project || "magpie-relay", "magpie-relay"), t("Relays are lightweight endpoints that route provider requests, bypassing local network limits."));
      stack.append(apiToken, project, poolCallout("note", notice));
    } else {
      name = poolField(t("Name"), input(f.name || "", t("Name")));
      project = poolField(t("Project or site name"), input(f.project || "", t("Project or site name")));
      apiToken = poolField(t("Vendor API token"), input("", t("Vendor API token"), secretFieldType));
      stack.append(name, project);
      if (f.kind === "netlify") { account = poolField(t("Account ID"), input(f.accountId || "", t("Account ID"))); stack.append(account); }
      if (f.kind === "deno") { orgDomain = poolField(t("Organization domain"), input(f.orgDomain || "", t("Organization domain"))); stack.append(orgDomain); }
      origins = originsField(f.allowedOrigins);
      stack.append(apiToken, origins, poolNote(notice));
    }
  } else {
    name = poolField(t("Name"), input(f.name || "", t("Name")));
    stack.append(name);
    if (f.kind === "http") {
      endpoint = poolField(t("Endpoint"), input(f.endpoint || "", t("HTTPS relay endpoint")));
      const pickWrap = el("div", "pool-btn");
      const pick = el("button", "text", t("Choose a saved proxy"));
      pick.onclick = () => openProtoMenu(pick, savedProxyList().map((x) => ({ v: "@" + x.id, name: x.name, literalName: true })), endpoint.control.value, (v) => { endpoint.control.value = v || ""; }, t("Choose a saved proxy"), "sess-menu", "right", false);
      noProxy = poolField(t("No-proxy rules (optional)"), input(f.noProxy || "", t("No-proxy rules (optional)")));
      pickWrap.append(pick);
      stack.append(endpoint, poolField(t("Saved proxy"), pickWrap), noProxy);
    } else if (f.mode === "register") {
      const relayKind = segs(["cloudflare", "deno", "netlify", "vercel"].map((kind) => [kind, t(kind)]), f.kind === "http" ? "cloudflare" : f.kind, (kind) => { f.kind = kind; openPoolForm(f); });
      endpoint = poolField(t("Endpoint"), input(f.endpoint || "", t("HTTPS relay endpoint")));
      origins = originsField(f.allowedOrigins, f.kind === "cloudflare" || f.kind === "vercel");
      token = poolField(t("Relay token"), input("", f.hasToken ? t("Token saved; blank keeps it") : t("Relay token"), secretFieldType));
      stack.append(poolField(t("Relay type"), relayKind), endpoint, origins, token);
    } else {
      endpoint = poolField(t("Endpoint"), input(f.endpoint || "", t("HTTPS relay endpoint")));
      origins = originsField(f.allowedOrigins, f.kind === "cloudflare" || f.kind === "vercel");
      token = poolField(t("Relay token"), input("", f.hasToken ? t("Token saved; blank keeps it") : t("Relay token"), secretFieldType));
      stack.append(endpoint, origins, token);
    }
    healthInt = poolField(t("Health interval (seconds)"), input(String(f.healthIntervalSeconds || 60), "60"));
    timeoutMs = poolField(t("Timeout (ms)"), input(String(f.timeoutMS || 20000), "20000"));
    maxRetries = poolField(t("Safe pre-egress retries"), input(String(f.maxRetries ?? 1), "1"));
    maxConc = poolField(t("Max concurrent requests"), input(String(f.maxConcurrent || 32), "32"));
    enabled = poolCheck(f.enabled !== false, t("Enabled"));
    stack.append(healthInt, timeoutMs, maxRetries, maxConc, poolField(t("State"), enabled));
  }

  const value = (block) => block?.control?.value?.trim() || "";
  const go = saveBar(ed, f.mode === "deploy" ? t("Deploy") : t("Save"), async (button) => {
    poolError = "";
    button.disabled = true;
    try {
      if (f.mode === "deploy") {
        const worker = value(project);
        const payload = f.kind === "vercel"
          ? { project: worker, token: apiToken.control.value }
          : {
              name: f.kind === "cloudflare" ? worker : value(name), project: worker,
              token: apiToken.control.value, accountId: value(account), orgDomain: value(orgDomain),
              allowedOrigins: f.kind === "cloudflare" ? [] : value(origins).split(/\n+/).map((x) => x.trim()).filter(Boolean),
            };
        const res = await fetch(`/api/proxy-pools/${f.kind}-deploy`, { method: "POST", credentials: "same-origin", headers: { "Content-Type": "application/json" }, body: JSON.stringify(payload) });
        const result = await res.json().catch(() => ({}));
        if (!res.ok) throw new Error(result.manual ? result.error + " " + result.manual : result.error || res.statusText);
        await reloadPools();
        closePoolDialog();
        return;
      }
      const body = { name: value(name), kind: f.kind };
      if (f.kind === "http") { body.endpoint = value(endpoint); body.noProxy = value(noProxy); }
      else { body.endpoint = value(endpoint); body.allowedOrigins = value(origins).split(/\n+/).map((x) => x.trim()).filter(Boolean); if (token.control.value) body.token = token.control.value; }
      body.healthIntervalSeconds = Number(value(healthInt)) || 60;
      body.timeoutMS = Number(value(timeoutMs)) || 20000;
      body.maxRetries = Math.max(0, Number(value(maxRetries)) || 0);
      body.maxConcurrent = Number(value(maxConc)) || 32;
      body.enabled = enabled.checked;
      await poolReq(f.mode === "edit" ? poolPath(f.id) : "proxy-pools", f.mode === "edit" ? "PUT" : "POST", body);
      await reloadPools();
      closePoolDialog();
    } catch (e) {
      button.disabled = false;
      poolError = t(e.message);
      const err = ed.querySelector(".err");
      if (err) err.textContent = poolError;
    }
  });
  openPoolDialog(ed);
}

function openGroupForm(f) {
  poolError = "";
  const ed = el("div", "editor pool-form-editor");
  ed.append(el("div", "ehead", el("b", "", f.mode === "edit" ? t("Edit pool group") : t("Create pool group"))));
  const stack = el("div", "pool-form-fields");
  ed.append(stack);

  const name = poolField(t("Name"), input(f.name || "", t("Name")));
  const stratSel = el("select");
  strategies.forEach((s) => { const o = el("option", "", s); o.value = s; o.selected = (f.strategy || "round-robin") === s; stratSel.append(o); });
  const strategy = poolField(t("Strategy"), stratSel);
  const stickyMin = poolField(t("Sticky window (minutes)"), input(String(f.stickyWindowMinutes || 30), "30"));
  stickyMin.hidden = stratSel.value !== "sticky";
  const enabled = poolCheck(f.enabled !== false, t("Enabled"));
  const membersBox = el("div", "pool-group-members");

  const redrawMembers = () => {
    membersBox.replaceChildren();
    if (!f.members.length) membersBox.append(el("div", "hint", t("No members yet. Add an existing endpoint pool below.")));
    f.members.forEach((m, idx) => {
      const leaf = poolByID(m.poolID);
      const row = el("div", "row pref pool-member-row");
      const info = el("div", "who");
      const meta = [leaf ? t(leaf.kind) : "", m.healthStatus || "unknown", m.attempts ? t("{n} reqs", { n: m.attempts }) : ""].filter(Boolean).join(" · ");
      info.append(el("div", "name", leaf ? poolName(leaf) : m.poolID), el("div", "sub", meta));
      const val = el("div", "val");
      if (stratSel.value === "weighted") {
        const w = input(String(m.weight || 1), "1"); w.type = "number"; w.min = "1"; w.max = "100";
        w.style.width = "64px"; w.setAttribute("aria-label", t("Weight"));
        w.onchange = () => { m.weight = Math.max(1, Math.min(100, Number(w.value) || 1)); };
        val.append(w);
      }
      const toggle = poolCheck(m.enabled !== false, t("Enabled"));
      toggle.onchange = () => { m.enabled = toggle.checked; };
      const rm = el("button", "text", t("Remove"));
      rm.onclick = () => { f.members.splice(idx, 1); redrawMembers(); };
      val.append(toggle.parentElement, rm);
      row.append(info, val);
      membersBox.append(row);
    });
  };
  stratSel.onchange = () => { stickyMin.hidden = stratSel.value !== "sticky"; redrawMembers(); };

  const addBtn = el("button", "text", t("Add existing endpoint"));
  addBtn.onclick = () => {
    const used = new Set(f.members.map((m) => m.poolID));
    const avail = pools.filter((x) => x.kind !== "group" && !used.has(x.id));
    openProtoMenu(addBtn, avail.map((x) => ({ v: x.id, name: poolName(x), note: t(x.kind) })), null, (id) => {
      if (id) { f.members.push({ poolID: id, enabled: true, weight: 1 }); redrawMembers(); }
    }, t("Add existing endpoint"), "sess-menu", "right", false);
  };

  stack.append(name, strategy, stickyMin, poolField(t("Members"), membersBox), poolField(t("Add member"), addBtn), poolField(t("State"), enabled));
  redrawMembers();

  saveBar(ed, t("Save"), async (button) => {
    poolError = ""; button.disabled = true;
    try {
      const body = {
        name: name.control.value.trim(),
        kind: "group",
        strategy: stratSel.value,
        stickyWindowMinutes: Number(stickyMin.control.value) || 30,
        enabled: enabled.checked,
        members: f.members.map((m) => ({ id: m.id || "", poolID: m.poolID, enabled: m.enabled !== false, weight: m.weight || 1 })),
      };
      await poolReq(f.mode === "edit" ? poolPath(f.id) : "proxy-pools", f.mode === "edit" ? "PUT" : "POST", body);
      await reloadPools();
      closePoolDialog();
    } catch (e) {
      button.disabled = false;
      poolError = t(e.message);
      const err = ed.querySelector(".err"); if (err) err.textContent = poolError;
    }
  });
  openPoolDialog(ed);
}

function openBulkImportForm() {
  poolError = "";
  const ed = el("div", "editor pool-form-editor");
  ed.append(el("div", "ehead", el("b", "", t("Bulk import proxy group"))));
  const stack = el("div", "pool-form-fields");
  ed.append(stack);
  const name = poolField(t("Group name"), input("", t("Group name")));
  const stratSel = el("select");
  strategies.forEach((s) => { const o = el("option", "", s); o.value = s; stratSel.append(o); });
  const lines = el("textarea", "words"); lines.placeholder = "http://127.0.0.1:8080\nsocks5://127.0.0.1:1080";
  const preview = el("div", "hint");
  const updatePreview = () => {
    const raw = lines.value.split(/\r?\n/).map((x) => x.trim()).filter(Boolean);
    const bad = raw.filter((l) => !/^(https?|socks5h?):\/\/[^/\s]+/i.test(l));
    preview.textContent = bad.length ? t("{bad} of {total} lines look invalid", { bad: bad.length, total: raw.length }) : t("{total} proxy URLs ready to import", { total: raw.length });
  };
  lines.oninput = updatePreview;
  stack.append(name, poolField(t("Strategy"), stratSel), poolField(t("Proxy URLs, one per line"), lines), preview);
  saveBar(ed, t("Import"), async (button) => {
    poolError = ""; button.disabled = true;
    try {
      const raw = lines.value.split(/\r?\n/).map((x) => x.trim()).filter(Boolean);
      await poolReq("proxy-pools/import", "POST", { groupName: name.control.value.trim(), strategy: stratSel.value, lines: raw });
      await reloadPools();
      closePoolDialog();
    } catch (e) {
      button.disabled = false;
      poolError = t(e.message);
      const err = ed.querySelector(".err"); if (err) err.textContent = poolError;
    }
  });
  openPoolDialog(ed);
}

window.renderProxyPools = function () {
  loadTraffic();
  if (poolsLoaded) { renderPoolList(); return; }
  loadPools().then(renderPoolList, (e) => { poolError = t(e.message); renderPoolList(); });
};

// ---- Payload traffic -------------------------------------------------------
// The card above the registry. Every number is a counter netproxy keeps for
// this process (/api/proxy-traffic): nothing is estimated, and a body whose
// length was unknown is an attempt without bytes. It is read when the page
// opens and when Refresh is pressed, never on a timer.
let traffic = null; // { since, rows } once read
let trafficError = "";
let trafficBusy = false;

const trafficInt = (n) => new Intl.NumberFormat(intlLang()).format(n || 0);
const trafficBytes = (n) => trafficInt(n) + " B";

function trafficRouteName(r) {
  if (r.kind === "overall") return t("Overall (every route)");
  if (r.kind === "pools") return t("Pool subtotal");
  if (r.kind === "direct") return t("Not through a pool");
  if (r.kind === "removed") return t("Removed pool ({id})", { id: r.name });
  return r.name;
}

async function loadTraffic() {
  trafficBusy = true;
  renderTraffic();
  try {
    traffic = await poolReq("proxy-traffic", "GET");
    trafficError = "";
  } catch (e) {
    trafficError = t(e.message);
  } finally {
    trafficBusy = false;
  }
  renderTraffic();
}

function renderTraffic() {
  const box = document.querySelector("#proxyTraffic");
  if (!box) return;
  const refresh = document.querySelector("#proxyTrafficRefresh");
  if (refresh) {
    refresh.disabled = trafficBusy;
    refresh.textContent = trafficBusy ? t("Refreshing…") : t("Refresh");
    refresh.onclick = () => loadTraffic();
  }
  if (!traffic && !trafficBusy && !trafficError) { loadTraffic(); return; }
  box.replaceChildren();

  const notes = el("div", "pr-traffic-notes");
  notes.append(el("p", "", t("Request bodies magpie submitted and response bytes it read. Not wire traffic and not what a vendor bills.")));
  const since = traffic?.since ? new Date(traffic.since).toLocaleString(intlLang()) : "";
  notes.append(el("p", "", since
    ? t("Totals since magpie started ({since}); they reset on restart. Bodies of unknown length count as attempts without bytes. Health tests are not counted.", { since })
    : t("Totals since magpie started; they reset on restart. Bodies of unknown length count as attempts without bytes. Health tests are not counted.")));
  box.append(notes);

  if (trafficError) {
    box.append(el("div", "hint err pr-traffic-state", trafficError));
    return;
  }
  if (!traffic) {
    box.append(el("div", "sub pr-traffic-state", t("Reading traffic…")));
    return;
  }

  const wrap = el("div", "pr-table-wrap pr-traffic-wrap");
  const table = el("table", "pr-table pr-traffic-table");
  const head = el("tr");
  for (const label of [t("Route"), t("Submitted upload"), t("Read download"), t("Attempts"), t("Known uploads / attempts"), t("Complete downloads / attempts"), t("Send failures"), t("Cancelled downloads"), t("Download errors")]) {
    head.append(el("th", "", label));
  }
  const thead = el("thead"); thead.append(head);
  const tbody = el("tbody");
  for (const r of traffic.rows || []) {
    const tr = el("tr", "pr-row" + (r.kind === "overall" || r.kind === "pools" ? " pr-sum" : ""));
    const cells = [
      trafficRouteName(r),
      trafficBytes(r.upload),
      trafficBytes(r.download),
      trafficInt(r.attempts),
      trafficInt(r.knownUploads) + " / " + trafficInt(r.attempts),
      trafficInt(r.completeDownloads) + " / " + trafficInt(r.attempts),
      trafficInt(r.sendFailures),
      trafficInt(r.cancelledDownloads),
      trafficInt(r.downloadErrors),
    ];
    cells.forEach((c, i) => tr.append(el("td", i === 0 ? "pr-route" : "pr-num", c)));
    tbody.append(tr);
  }
  table.append(thead, tbody);
  wrap.append(table);
  box.append(wrap);
}

function bindingFor(keyID) {
  return structuredClone(draft.keyProxyPools?.[keyID] || { poolIDs: [], allowLegacyFallback: false });
}
// Before this module loads there are no editable per-key proxy lines;
// an omitted map makes the save API keep the saved legacy choices.
window.keyProxySave = function (p, ed, body) {
  if (!p?.keyList?.[1]) return true;
  const own = accountProxiesOfDraft();
  if (own.missing) {
    const line = ed.querySelector(`.acct-proxy[data-key="${own.missing}"]`);
    shown(line?.querySelector(".proxy-url"))?.focus(NO_SCROLL);
    editorError(t("Proxy of {user}: type its address, like http://127.0.0.1:7890", { user: line?.querySelector(".who")?.textContent || own.missing }), "warn");
    return false;
  }
  body.accountProxies = own.map;
  return true;
};
function commitBinding(keyID, binding) {
  draft.keyProxyPools = { ...(draft.keyProxyPools || {}) };
  if (binding.poolIDs.length || binding.allowLegacyFallback) draft.keyProxyPools[keyID] = binding;
  else delete draft.keyProxyPools[keyID];
}
window.providerPoolPicker = function (p, box) {
  if (!p?.keyList?.length) { box.remove(); return box; }
  const items = p.keyList.map((k) => ({ k: k.id, name: k.name || k.masked, key: k.id, info: k }));
  if (!box.parentElement.querySelector(":scope > .acct-proxies")) {
    const legacy = proxyLines(items, t("Each key can go through a proxy of its own; Provider's proxy is the one above"), true);
    if (legacy) box.before(legacy);
  }
  box.classList.add("provider-pool-picker");
  const description = el("div", "hint", t("Ordered upstream pools for each provider API key. Empty means the existing proxy route."));
  box.append(description);
  const lineOf = ({ info: key }) => {
    const line = el("div", "provider-pool-key");
    line.dataset.key = key.id;
    const label = el("div", "who", key.name || key.masked || key.id);
    const entries = el("div", "provider-pool-order");
    const redraw = () => {
      entries.replaceChildren();
      const b = bindingFor(key.id);
      if (!b.poolIDs.length) entries.append(el("span", "hint", t("Existing proxy route")));
      b.poolIDs.forEach((id, i) => {
        const pool = poolByID(id);
        const entry = el("div", "provider-pool-entry");
        const caption = el("span", "sub", pool ? `${poolName(pool)}${pool.enabled ? "" : " · " + t("Disabled")}` : t("Missing pool ({id})", { id }));
        const up = el("button", "text", t("Move up")); up.disabled = i === 0; up.setAttribute("aria-label", t("Move {name} up", { name: poolName(pool) }));
        up.onclick = () => { [b.poolIDs[i - 1], b.poolIDs[i]] = [b.poolIDs[i], b.poolIDs[i - 1]]; commitBinding(key.id, b); redraw(); };
        const down = el("button", "text", t("Move down")); down.disabled = i === b.poolIDs.length - 1; down.setAttribute("aria-label", t("Move {name} down", { name: poolName(pool) }));
        down.onclick = () => { [b.poolIDs[i + 1], b.poolIDs[i]] = [b.poolIDs[i], b.poolIDs[i + 1]]; commitBinding(key.id, b); redraw(); };
        const remove = el("button", "text", t("Remove")); remove.onclick = () => { b.poolIDs.splice(i, 1); commitBinding(key.id, b); redraw(); };
        entry.append(caption, up, down, remove); entries.append(entry);
      });
      const add = el("button", "text", t("Add pool"));
      add.disabled = !pools.some((x) => x.enabled);
      add.onclick = () => openProtoMenu(add, pools.filter((x) => x.enabled && !b.poolIDs.includes(x.id)).map((x) => ({ v: x.id, name: poolName(x), note: poolSummaryNote(x) })), null, (id) => {
        if (id) { b.poolIDs.push(id); commitBinding(key.id, b); redraw(); }
      }, t("Add pool"), "sess-menu", "right", false);
      entries.append(add);
      const fallback = poolCheck(b.allowLegacyFallback, t("Allow legacy proxy fallback"));
      fallback.onchange = () => { b.allowLegacyFallback = fallback.checked; commitBinding(key.id, b); };
      const warning = el("div", "hint", t("Legacy provider/account/global proxy choices stay saved; they are not used for this key unless fallback is enabled."));
      entries.append(fallback, warning);
    };
    line.append(label, entries); redraw();
    return line;
  };
  if (items.length > 1) box.append(proxyLines(items, "", true, { lineOf, own: (it) => !!draft.keyProxyPools?.[it.k], cls: "provider-pool-lines stack" }));
  else box.append(lineOf(items[0]));
  if (!poolsLoaded) loadPools().then(() => {
    if (!box.isConnected) return;
    box.replaceChildren();
    providerPoolPicker(p, box);
  }, () => {});
  return box;
};
