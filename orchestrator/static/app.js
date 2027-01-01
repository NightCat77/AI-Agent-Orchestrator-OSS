"use strict";
(() => {
  const $ = (selector) => document.querySelector(selector);
  const state = { data: {}, mission: "", view: "overview", csrf: "", loading: false, busy: false, online: false, networkScroll: null, networkVertical: null };
  const names = { overview: "Overview", agents: "Agents", tasks: "Tasks", memory: "Project memory", integrations: "System", history: "History" };
  const titles = { overview: "Mission control", agents: "The specialist team", tasks: "Work, in motion", memory: "A workspace that remembers", integrations: "System & capabilities", history: "Every action, accounted for" };
  const subtitles = { overview: "One goal. A coordinated team. A verifiable result.", agents: "Recorded delegates, explicit roles and inspectable results.", tasks: "Dependencies, attempts and independent gates — all persisted.", memory: "Checkpoints, decisions and open problems survive the session.", integrations: "Execution boundaries, internal budgets and reported capabilities.", history: "The persisted chain from your intent to the final evidence." };
  const role = (value) => String(value || "").toUpperCase().replace(/[\s/-]+/g, "_");
  const agentRole = (agent) => role(agent.role || agent.id || agent.name);
  const displayRole = (value) => ({ RED_TEAM: "PRODUCT REVIEW", PRODUCT_ACCEPTANCE: "PRODUCT REVIEW", DATA_FILES: "DATA / FILES", CHATGPT_BRIDGE: "CHATGPT BRIDGE" }[role(value)] || role(value).replaceAll("_", " "));
  const icons = { ORCHESTRATOR: "◈", ARCHITECT: "⌘", RESEARCH: "⌕", CODE: "⌗", QA: "✓", RED_TEAM: "◇", PRODUCT_ACCEPTANCE: "◇", SECURITY: "⬡", CLEANER: "✧", WINDOWS: "⊞", ANDROID: "♧", DATA: "▱", DATA_FILES: "▱", CHATGPT_BRIDGE: "∞" };
  const array = (name) => Array.isArray(state.data[name]) ? state.data[name] : [];
  const scoped = (name) => array(name).filter((item) => !state.mission || item.mission_id === state.mission);
  const mission = () => array("missions").find((item) => item.id === state.mission);
  const tasks = () => scoped("tasks");
  const nativeState = () => state.data.native_control || {};
  const nativeRows = (key) => (Array.isArray(nativeState()[key]) ? nativeState()[key] : []).filter((item) => item.mission_id === state.mission);
  const isNative = () => !mission() || mission().mode === "codex_native" || nativeRows("coordinators").length > 0;
  const coordinator = () => nativeRows("coordinators")[0] || {};
  const dispatches = () => nativeRows("dispatches");
  const attachedDispatches = () => dispatches().filter((item) => item.native_agent_id && item.native_agent_id !== "UNKNOWN");
  const watchdog = () => array("watchdogs").find((item) => item.mission_id === state.mission);
  const dispatchTask = (dispatch) => tasks().find((item) => item.id === dispatch.task_id);
  const taskRole = (task = {}) => role(task.stage) === "FINAL_QA" ? "FINAL QA" : displayRole(task.role);
  const nativeRole = (item = {}) => role(item.role) === "ORCHESTRATOR" ? "ASTRA" : taskRole(item);
  const dispatchRole = (item = {}) => role(item.role) === "ORCHESTRATOR" ? "DELEGATED PLANNER" : taskRole(item);
  const dispatchStatus = (dispatch) => dispatchTask(dispatch)?.status || clean(dispatch.status, "UNKNOWN");
  const unknown = (value) => clean(value, "UNKNOWN");
  const actualNumber = (value) => typeof value === "number" && Number.isFinite(value) ? value.toLocaleString(undefined, { maximumFractionDigits: 2 }) : "UNKNOWN";
  const clean = (value, fallback = "Not recorded") => value === undefined || value === null || value === "" ? fallback : String(value);
  const json = (value) => typeof value === "string" ? value : JSON.stringify(value, null, 2);
  const time = (value) => { if (!value) return "Not recorded"; const d = new Date(value); return Number.isNaN(d.getTime()) ? String(value) : d.toLocaleString([], { month: "short", day: "numeric", hour: "2-digit", minute: "2-digit", second: "2-digit" }); };
  function el(tag, className, text) { const node = document.createElement(tag); if (className) node.className = className; if (text !== undefined) node.textContent = clean(text, ""); return node; }
  function add(parent, ...children) { children.filter(Boolean).forEach((child) => parent.append(child)); return parent; }
  function statusDot(status) { return el("span", `status-dot ${["RUNNING", "REVIEW"].includes(role(status)) ? "running" : ["AVAILABLE", "READY", "CONNECTED", "DONE", "CLOSED", "IDLE", "ONLINE"].includes(role(status)) ? "live" : ["FAILED", "BLOCKED", "ERROR", "REJECTED"].includes(role(status)) ? "error" : ["PAUSED_LIMIT", "PAUSED", "UNCERTAIN"].includes(role(status)) ? "paused" : ""}`); }
  function empty(title, detail) { return add(el("div", "empty"), el("div", "empty-symbol", "◇"), el("strong", "", title), el("span", "", detail)); }
  function heading(title, subtitle) { return add(el("div", "section-header"), add(el("div"), el("h2", "", title), subtitle && el("div", "section-caption", subtitle))); }
  function assignmentsFor(agent) { return tasks().filter((task) => agentRole(agent) === role(task.role)); }
  function currentTask(agent) { const work = assignmentsFor(agent).filter((task) => !task.superseded); return work.find((task) => task.status === "RUNNING") || work.find((task) => task.status === "REVIEW") || work.find((task) => task.status === "BLOCKED") || work.find((task) => ["READY", "WAITING", "FAILED"].includes(task.status)) || work[work.length - 1]; }
  function agentStatus(agent) { if (agentRole(agent) === "ORCHESTRATOR" && mission()) return mission().status; if (["OFFLINE", "UNAVAILABLE", "NOT_CONFIGURED", "ADAPTER_UNAVAILABLE"].includes(role(agent.status))) return agent.status; const task = currentTask(agent); return task ? task.status : clean(agent.status, "UNAVAILABLE"); }
  function resultSummary(task) { return clean(task?.result?.summary || task?.error, task ? "Result pending" : "No execution recorded"); }
  function taskFacts(agent) { const task = currentTask(agent); const box = el("div", "node-facts"); add(box, el("span", "node-task", task ? task.title || task.key : "No assigned task"), el("span", "node-attempt", `Attempts ${task?.attempt || 0}${task?.payload?.repair_round ? ` · Repair ${task.payload.repair_round}` : ""}`), el("span", "node-result", resultSummary(task))); return box; }
  function modelProvider() { return state.data.model_provider || state.data.runtime?.model_provider || array("integrations").find((item) => item.id === "agent_model") || {}; }
  function backend(agent) { return clean(agent.model_backend || agent.backend || agent.executor || agent.adapter, "Backend not configured"); }
  function modelLabel(agent = {}) { const provider = modelProvider(); return clean(agent.model || (agent.model_backend ? provider.model : null), "No model recorded"); }
  function runtimeLabel() { const provider = modelProvider(); return `${clean(provider.backend, "Model backend")} · ${clean(provider.status, "Unavailable")} · ${clean(provider.model, "No model configured")}`; }
  function taskEvents(task) { return array("events").filter((event) => event.task_id === task.id); }
  function eventRole(event) { return role(event.data?.role || array("tasks").find((task) => task.id === event.task_id)?.role); }
  function collapsible(title, value) { return add(el("details", "execution-record"), el("summary", "detail-label", title), el("pre", "detail-pre", json(value))); }
  function eventRecords(events) { const root = el("div", "execution-events"); events.forEach((event) => add(root, collapsible(`${time(event.timestamp)} · ${event.type} · ${clean(event.source, "Runtime")} → ${clean(event.target, eventRole(event) || "State")}`, { message: event.message, ...event.data }))); return root; }
  function renderMode() {
    const native = $("#mission-mode").value === "codex_native";
    const development = $("#mission-mode").value === "development";
    const provider = modelProvider(); const label = $("#model-availability");
    label.replaceChildren(statusDot(native ? "UNKNOWN" : provider.status), document.createTextNode(native ? `Codex UI selects model · effective model ${unknown(coordinator().model)}` : runtimeLabel()));
    label.title = native ? "The current Codex session owns native launches. No host liveness or subscription allowance is inferred." : clean(provider.reason || provider.description, "Availability reported by the backend; configuration does not prove a live model call.");
    $("#goal").placeholder = native ? "Give your next mission to ASTRA in the current Codex session…" : development ? "Describe the code change and acceptance criteria…" : "What would you like the team to audit?";
    $("#goal").disabled = native;
    $("#launch-button").textContent = native ? "Start in Codex ↗" : "Launch mission ↗";
    const sessionOwned = native || (mission() && isNative());
    $("#session-instruction").hidden = !sessionOwned;
    $("#session-instruction").textContent = mission() && isNative() ? `Native mission ${mission().id}: continue, stop or resume it in the current Codex session. Checkpoints and completed attempts stay in this mission.` : "Start native missions in the current Codex session. This dashboard displays persisted control state.";
    controls();
  }
  function capabilities(agent) { const caps = agent.capabilities || []; return Array.isArray(caps) ? caps : Object.entries(caps).filter(([, value]) => value).map(([key]) => key); }
  function error(message) { $("#error-banner").textContent = message; $("#error-banner").hidden = !message; }
  async function api(path, body) {
    const options = { cache: "no-store", credentials: "same-origin", headers: { "Accept": "application/json" } };
    if (body !== undefined) {
      if (!state.csrf) { const session = await api("/api/session"); state.csrf = session.csrf_token; }
      options.method = "POST"; options.headers["Content-Type"] = "application/json"; options.headers["X-CSRF-Token"] = state.csrf; options.body = JSON.stringify(body);
    }
    const response = await fetch(path, options);
    let result; try { result = await response.json(); } catch { throw new Error(`Runtime returned an invalid response (${response.status}).`); }
    if (!response.ok) throw new Error(clean(result.error || result.message || result.detail, `Request failed (${response.status}).`));
    return result;
  }
  async function refresh() {
    if (state.loading) return;
    state.loading = true;
    try {
      state.data = await api("/api/state"); state.online = true;
      if (!array("missions").some((item) => item.id === state.mission)) state.mission = array("missions")[0]?.id || "";
      $("#connection-dot").className = "status-dot live";
      $("#connection-text").replaceChildren(document.createTextNode("Runtime connected"), el("span", "", "SQLite · persistent workspace"));
      $("#sync-label").textContent = `Synced ${new Date().toLocaleTimeString()} · persisted backend state`;
      error("");
      renderChrome(); renderView();
    } catch (err) {
      state.online = false; $("#connection-dot").className = "status-dot error";
      $("#connection-text").replaceChildren(document.createTextNode("Runtime disconnected"), el("span", "", "Reconnecting every 2 seconds"));
      $("#sync-label").textContent = "Connection lost · displayed data may be stale";
      error(`Cannot reach the runtime: ${err.message}`);
    } finally { state.loading = false; controls(); }
  }
  function controls() {
    const sessionOwned = Boolean(mission() && isNative());
    $("#launch-button").disabled = state.busy || !state.online || $("#mission-mode").value === "codex_native";
    $("#launch-button").title = $("#mission-mode").value === "codex_native" ? "Native launch belongs to the current Codex session." : "Create and run the selected legacy mission type.";
    $("#stop-button").disabled = state.busy || !state.online || !mission() || sessionOwned || !["RUNNING", "PLANNING"].includes(mission().status);
    $("#resume-button").disabled = state.busy || !state.online || !mission() || sessionOwned || ["CLOSED", "RUNNING", "PLANNING"].includes(mission().status);
    ["#stop-button", "#resume-button"].forEach((selector) => { $(selector).title = sessionOwned ? "Continue this native mission in its current Codex session." : ""; });
  }
  function renderChrome() {
    const select = $("#mission-select");
    select.replaceChildren();
    if (!array("missions").length) add(select, el("option", "", "No missions yet"));
    array("missions").forEach((item) => { const option = el("option", "", `${item.goal} · ${item.status}`); option.value = item.id; option.selected = item.id === state.mission; add(select, option); });
    $("#nav-agent-count").textContent = String(isNative() ? attachedDispatches().length : array("agents").length);
    $("#execution-label").textContent = isNative() ? "CODEX SESSION + PYTHON CONTROL" : `${clean(mission()?.mode, "legacy").toUpperCase()} RUNTIME`;
    $("#mission-status").textContent = mission() ? `${mission().status} · ${clean(mission().stage, "MISSION")}` : "Awaiting a mission";
    $("#mission-dot").className = statusDot(mission()?.status).className;
    renderMode(); controls();
  }
  function stat(label, value, detail, icon) { return add(el("div", "stat glass"), add(el("div"), el("span", "stat-label", label), el("div", "stat-value", value), el("div", "stat-meta", detail)), el("span", "stat-symbol", icon)); }
  function overview() {
    if (isNative()) return nativeOverview();
    const root = el("div"); const all = tasks(); const active = all.filter((item) => !item.superseded); const done = active.filter((item) => item.status === "DONE").length;
    add(root, add(el("div", "stats-row"), stat("Registered agents", array("agents").length, "Explicit executor capabilities", "⬡"), stat("Executing now", all.filter((item) => item.status === "RUNNING").length, "Selected mission · real tasks", "◉"), stat("Tasks completed", `${done} / ${active.length}`, `${all.length - active.length} historical revisions retained`, "✓"), stat("Evidence records", scoped("evidence").length, "Recorded outputs and findings", "▱")));
    const head = heading("Agent constellation", "Select a specialist to inspect its work");
    add(head, add(el("div", "legend"), add(el("span"), statusDot("READY"), document.createTextNode("Available")), add(el("span"), statusDot("RUNNING"), document.createTextNode("Executing")), add(el("span"), statusDot("OFFLINE"), document.createTextNode("Unavailable"))));
    add(root, head, network());
    if (tasks().some((task) => /^dev_code_r/.test(task.key))) add(root, repairTimeline());
    const latest = el("div", "feed-panel glass"); add(latest, heading("Latest activity", "Events from the selected mission"));
    const events = scoped("events").slice(0, 4);
    if (!events.length) add(latest, empty("A quiet workspace", "Launch a mission to begin the event trail."));
    events.forEach((event) => add(latest, add(el("div", "feed-item"), el("span", "feed-icon", "↗"), el("div", "feed-main", event.message || event.type), el("time", "feed-time", time(event.timestamp)))));
    const continuity = el("div", "feed-panel glass"); add(continuity, heading("Continuity & gates", "Progress backed by persisted state"));
    if (!mission()) add(continuity, empty("Ready when you are", "Mission checkpoints and acceptance gates appear here."));
    else {
      [["Lifecycle stage", mission().stage], ["Checkpoint records", scoped("checkpoints").length], ["Cleanup state", mission().clean ? "CLEAN" : "Not yet verified clean"], ["Git revision", mission().git_sha ? mission().git_sha.slice(0, 12) : "Not recorded"]].forEach(([label, value]) => add(continuity, add(el("div", "feed-item"), el("div", "feed-main", label), el("span", "feed-time", clean(value)))));
    }
    add(root, add(el("div", "overview-bottom"), latest, continuity)); return root;
  }
  function fact(label, value, className = "") {
    return add(el("div", `native-fact ${className}`), el("span", "", label), el("strong", "", value));
  }
  function nativeMetadata(item = {}) {
    const metadata = item.metadata || {};
    return { model: unknown(item.model || metadata.effective_model), reasoning: unknown(item.reasoning_effort || item.reasoning || metadata.effective_reasoning_effort), profile: unknown(item.profile || item.route?.profile) };
  }
  function nativeOverview() {
    const root = el("div", "native-workspace"); const current = tasks().filter((item) => !item.superseded);
    add(root, add(el("div", "stats-row native-stats"), stat("Native handles", attachedDispatches().length, "Recorded in this mission", "⬡"), stat("Running tasks", current.filter((item) => item.status === "RUNNING").length, "Persisted state · liveness UNKNOWN", "◉"), stat("Completed tasks", `${current.filter((item) => item.status === "DONE").length} / ${current.length}`, "Completed attempts retained on resume", "✓"), stat("Evidence records", scoped("evidence").length, "Results with a persisted trail", "▱")));
    add(root, nativeBlockers(), nativeNetwork(), nativeLifecycle());
    const queue = el("section", "native-panel glass");
    const queueHeading = heading("Task queue", "Actual work · recorded dependencies"); const inspect = el("button", "small-button", "All tasks ↗"); inspect.addEventListener("click", () => { state.view = "tasks"; renderView(); }); add(queueHeading, inspect); add(queue, queueHeading);
    const order = { RUNNING: 0, PAUSED_LIMIT: 1, BLOCKED: 2, REVIEW: 3, READY: 4, WAITING: 5, FAILED: 6, DONE: 7 };
    const next = current.slice().sort((a,b) => (order[a.status] ?? 8) - (order[b.status] ?? 8)).slice(0,6);
    if (!next.length) add(queue, empty("No task graph recorded", "Give your mission to ASTRA in the current Codex session."));
    next.forEach((task) => {
      const row = el("button", "queue-row"); const dispatch = dispatches().find((item) => item.task_id === task.id && item.native_agent_id && item.native_agent_id !== "UNKNOWN");
      add(row, el("span", `status-label ${task.status}`, task.status), add(el("div", "queue-work"), el("strong", "", task.title || task.key), el("span", "", `${nativeRole(task)} · ${(task.dependencies || []).length} dependencies · ${dispatch ? "native handle recorded" : task.status === "WAITING" && !task.attempt ? "not launched" : "no native handle recorded"}`)), el("span", "queue-arrow", "↗")); row.addEventListener("click", () => showTask(task)); add(queue, row);
    });
    add(root, add(el("div", "native-two-column"), queue, nativeBudget()));
    const continuity = el("section", "native-panel glass"); add(continuity, heading("Project memory", "Checkpointed for the next session"));
    if (!mission()) add(continuity, empty("No mission selected", "Decisions, checkpoints and source identity appear after planning."));
    else {
      const checkpoint = scoped("checkpoints")[0];
      add(continuity, el("p", "memory-goal", mission().goal), add(el("div", "continuity-facts"), fact("Checkpoints", scoped("checkpoints").length), fact("Decisions", scoped("decisions").length), fact("Source revision", clean(mission().git_sha, "UNKNOWN").slice(0,12)), fact("Cleanup", mission().clean ? "VERIFIED CLEAN" : "Not verified")), el("p", "panel-note", checkpoint ? `${time(checkpoint.created_at)} · ${checkpoint.reason || checkpoint.summary || "Persisted checkpoint"}` : "No checkpoint recorded yet."));
      const button = el("button", "small-button", "Inspect memory & resume context ↗"); button.addEventListener("click", () => { state.view = "memory"; renderView(); }); add(continuity, button);
    }
    const activity = el("section", "native-panel glass"); add(activity, heading("Mission timeline", "Most recent persisted events")); const events = scoped("events").slice(0,5);
    if (!events.length) add(activity, empty("No activity recorded", "Native handles and outcomes appear after session dispatch."));
    events.forEach((event) => add(activity, add(el("div", "native-event"), el("span", "event-point"), add(el("div"), el("strong", "", event.message || event.type), el("span", "", `${time(event.timestamp)} · ${event.type}`)))));
    add(root, add(el("div", "native-two-column"), continuity, activity)); return root;
  }
  function nativeBlockers() {
    const current = mission(); if (!current) return null;
    const blocked = tasks().filter((item) => !item.superseded && ["BLOCKED", "FAILED", "PAUSED_LIMIT"].includes(item.status));
    const problems = scoped("problems").filter((item) => item.status === "OPEN");
    if (!blocked.length && !problems.length && !["BLOCKED", "PAUSED_LIMIT", "PAUSED", "UNCERTAIN"].includes(current.status)) return null;
    const box = el("section", `native-blockers ${current.status === "PAUSED_LIMIT" ? "limit" : ""}`); box.setAttribute("aria-label", "Blockers and resume conditions");
    const pause = scoped("events").find((item) => item.type === "limit_pause");
    add(box, el("span", "blocker-symbol", current.status === "PAUSED_LIMIT" ? "Ⅱ" : "!"), add(el("div", "blocker-content"), el("strong", "", current.status === "PAUSED_LIMIT" ? "PAUSED_LIMIT · internal mission budget" : `${current.status} · attention required`), el("p", "", current.status === "PAUSED_LIMIT" ? clean(pause?.data?.reason, "The control layer paused before another model dispatch.") : blocked.map((task) => `${nativeRole(task)}: ${task.error || task.result?.summary || task.title || task.key}`).join(" · ") || problems.map((item) => item.description || item.title || item.kind).join(" · ") || "Inspect the persisted checkpoint before continuing.")));
    if (current.status === "PAUSED_LIMIT") add(box.lastChild, el("p", "resume-condition", clean(pause?.data?.resume_condition, "Increase the explicit internal budget in the current Codex session, then resume this same mission. Completed attempts are retained.")));
    return box;
  }
  function nativeNetwork() {
    const panel = el("section", "native-network glass"); panel.setAttribute("aria-label", "ASTRA and recorded native delegations");
    add(panel, add(el("div", "native-network-heading"), add(el("div"), el("span", "eyebrow", "THE COORDINATION LAYER"), el("h2", "", "Intelligence, in concert")), el("span", "network-provenance", "RECORDED DISPATCHES · HOST LIVENESS UNKNOWN")));
    const viewport = el("div", "native-network-scroll"); viewport.dataset.missionId = state.mission; viewport.tabIndex = 0; viewport.setAttribute("aria-label", "Native delegation map; scroll horizontally on narrow screens");
    const map = el("div", "native-map"); const list = attachedDispatches().filter((item) => role(item.role) !== "ORCHESTRATOR"); const rows = Math.max(2, Math.ceil(list.length / 2)); map.style.setProperty("--native-rows", rows);
    const svg = document.createElementNS("http://www.w3.org/2000/svg", "svg"); svg.classList.add("native-wires"); svg.setAttribute("aria-hidden", "true"); add(map, svg);
    const current = coordinator(); const metadata = nativeMetadata(current); const center = el("button", "astra-core"); center.dataset.role = "ORCHESTRATOR"; center.style.gridRow = `1 / span ${rows}`;
    center.setAttribute("aria-label", `ASTRA coordinator, ${mission()?.status || "no mission selected"}. Inspect recorded session metadata.`);
    add(center, el("span", "astra-core-kicker", "TOP LEVEL COORDINATOR"), el("span", "astra-emblem", "◈"), el("h2", "astra-wordmark", "ASTRA"), add(el("div", "astra-state"), statusDot(mission()?.status), document.createTextNode(mission()?.status || "NO MISSION")), el("p", "astra-goal", mission()?.goal || "A clear goal is the beginning."), add(el("div", "astra-metadata"), fact("Model", metadata.model), fact("Reasoning", metadata.reasoning), fact("Selection", unknown(current.selection_owner || "Codex UI"))), el("span", "astra-session", `Session ${unknown(current.native_session_id)}`)); center.addEventListener("click", showCoordinator); add(map, center);
    const nodes = [];
    list.forEach((dispatch, index) => {
      const task = dispatchTask(dispatch); const data = nativeMetadata(dispatch); const status = dispatchStatus(dispatch); const node = el("button", `native-agent ${status}`); node.dataset.dispatchId = clean(dispatch.dispatch_id || dispatch.id, "UNKNOWN"); node.dataset.nativeAgentId = dispatch.native_agent_id; node.style.gridColumn = index % 2 ? "3" : "1"; node.style.gridRow = String(Math.floor(index / 2) + 1);
      add(node, add(el("div", "native-agent-heading"), el("span", "native-agent-icon", icons[role(dispatch.role)] || "◇"), el("strong", "", nativeRole({ ...task, ...dispatch })), el("span", `status-label ${status}`, `TASK ${status}`)), el("p", "native-agent-task", task?.title || dispatch.task_key || dispatch.task_id), add(el("div", "native-agent-meta"), fact("Model", data.model), fact("Reasoning", data.reasoning), fact("Profile", data.profile)), el("span", "native-handle", dispatch.native_agent_id), el("span", "native-attachment", `${clean(dispatch.status, "UNKNOWN")} · host liveness UNKNOWN`));
      node.setAttribute("aria-label", `${nativeRole({ ...task, ...dispatch })}, task ${status}, native handle ${dispatch.native_agent_id}. Inspect dispatch.`); node.addEventListener("click", () => showDispatch(dispatch)); add(map, node); nodes.push({ node, dispatch, status });
    });
    if (!list.length) {
      const blank = empty("No native agents attached", tasks().length ? "Tasks in the queue are not native sessions. A recorded host handle creates a delegate here." : "ASTRA delegates from the current Codex session; real handles appear here."); blank.classList.add("native-network-empty"); add(map, blank);
    }
    add(viewport, map); add(panel, viewport, add(el("div", "native-network-footer"), el("span", "", `ASTRA → Python control → ${list.length} recorded native ${list.length === 1 ? "handle" : "handles"}`), el("span", "", "Connections show dispatch provenance, not a heartbeat")));
    window.requestAnimationFrame(() => {
      if (!map.isConnected) return;
      const bounds = map.getBoundingClientRect(); const source = center.getBoundingClientRect(); svg.setAttribute("viewBox", `0 0 ${bounds.width} ${bounds.height}`);
      nodes.forEach(({ node, dispatch, status }) => {
        const target = node.getBoundingClientRect(); const left = target.left < source.left; const x1 = (left ? source.left : source.right) - bounds.left; const y1 = source.top + source.height / 2 - bounds.top; const x2 = (left ? target.right : target.left) - bounds.left; const y2 = target.top + target.height / 2 - bounds.top;
        const path = document.createElementNS("http://www.w3.org/2000/svg", "path"); path.setAttribute("d", `M ${x1} ${y1} C ${(x1+x2)/2} ${y1}, ${(x1+x2)/2} ${y2}, ${x2} ${y2}`); path.classList.add("native-connection", status); path.dataset.source = "ASTRA"; path.dataset.target = dispatch.native_agent_id; path.dataset.origin = "native_dispatch"; path.dataset.dispatchId = clean(dispatch.dispatch_id || dispatch.id, "UNKNOWN"); const title = document.createElementNS("http://www.w3.org/2000/svg", "title"); title.textContent = `Recorded dispatch ${path.dataset.dispatchId} · ${nativeRole(dispatch)} · attached ${time(dispatch.attached_at)}`; add(path, title); add(svg, path);
      });
    }); return panel;
  }
  function nativeLifecycle() {
    const panel = el("section", "native-lifecycle glass"); add(panel, heading("Mission lifecycle", "Gate states come from the active task graph; repairs retain earlier revisions."));
    const current = tasks().filter((item) => !item.superseded);
    const definitions = [["PLAN", "Plan", (task) => role(task.stage) === "PLAN"], ["ANALYSIS", "Architect + research", (task) => ["ARCHITECT", "RESEARCH"].includes(role(task.role))], ["CODE", "Code", (task) => role(task.role) === "CODE"], ["REVIEW", "QA + product", (task) => ["QA", "PRODUCT_ACCEPTANCE", "RED_TEAM"].includes(role(task.role)) && role(task.stage) !== "FINAL_QA"], ["FREEZE", "Freeze", (task) => ["FEATURE_FREEZE", "FREEZE"].includes(role(task.stage))], ["CLEANER", "Cleaner", (task) => role(task.role) === "CLEANER"], ["SECURITY", "Security", (task) => role(task.role) === "SECURITY"], ["FINAL_QA", "Final QA", (task) => role(task.stage) === "FINAL_QA"]];
    const flow = el("div", "lifecycle-flow");
    definitions.forEach(([key, label, filter]) => {
      const members = current.filter(filter); const status = !members.length ? "NOT RECORDED" : members.every((task) => task.status === "DONE") ? "DONE" : ["PAUSED_LIMIT", "BLOCKED", "FAILED", "RUNNING", "REVIEW", "READY", "WAITING"].find((candidate) => members.some((task) => task.status === candidate)) || "UNKNOWN";
      const step = el("button", `lifecycle-step ${status}`); step.dataset.stage = key; step.disabled = !members.length; add(step, el("span", "lifecycle-marker", status === "DONE" ? "✓" : "◇"), el("strong", "", label), el("span", "", status)); step.title = members.map((task) => `${task.title || task.key}: ${task.status}`).join("\n") || "No task recorded for this gate.";
      step.addEventListener("click", () => openDialog(add(el("div"), el("h2", "detail-title", label), ...members.map((task) => { const button = el("button", "task-card", `${task.title || task.key} · ${task.status}`); button.addEventListener("click", () => showTask(task)); return button; })))); add(flow, step);
    });
    add(flow, add(el("div", `lifecycle-step ${mission()?.status === "CLOSED" ? "DONE" : ""}`), el("span", "lifecycle-marker", mission()?.status === "CLOSED" ? "✓" : "◇"), el("strong", "", "Closed"), el("span", "", mission()?.status === "CLOSED" ? "CLOSED" : mission() ? "NOT CLOSED" : "NO MISSION"))); add(panel, flow); return panel;
  }
  function nativeBudget() {
    const panel = el("section", "native-panel native-budget glass"); const report = watchdog(); add(panel, heading("Internal mission budget", "Configured policy · durable accounting"));
    if (!report) add(panel, empty("Budget telemetry UNKNOWN", "No watchdog report is available for the selected mission."));
    else {
      const table = el("table", "budget-table"); const head = el("tr"); ["Resource", "Budget", "Reported", "Accounted", "Remaining", "Reserve"].forEach((text) => add(head, el("th", "", text))); add(table, add(el("thead"), head)); const body = el("tbody");
      [["model_calls", "Call reservations"], ["input_tokens", "Input tokens"], ["output_tokens", "Output tokens"], ["total_tokens", "Total tokens"], ["wall_seconds", "Wall seconds"]].forEach(([key,label]) => { const resource = report.resources?.[key] || {}; const row = el("tr"); row.dataset.resource = key; add(row, add(el("th"), el("span", "", label), el("small", "", `Usage ${unknown(resource.usage_status)}`)), el("td", "", resource.budget === null ? "Not set" : actualNumber(resource.budget)), el("td", "", actualNumber(resource.consumed_reported)), el("td", "", actualNumber(resource.accounted)), el("td", "", actualNumber(resource.remaining_known)), el("td", "", actualNumber(resource.reserve))); add(body, row); }); add(table, body); add(panel, add(el("div", "budget-scroll"), table), el("p", "panel-note", "Accounted includes conservative reservations. Unreported token usage and its remaining balance stay UNKNOWN."), collapsible("Reservation and policy evidence", report));
    }
    add(panel, add(el("div", "subscription-quota"), el("span", "", "External subscription allowance"), el("strong", "", "UNKNOWN")), el("p", "panel-note", "Internal budgets do not measure the Codex subscription limit.")); return panel;
  }
  function nativeAgentView() {
    const root = el("div"); add(root, heading("Recorded native delegates", "Each card has a persisted host handle. Task state does not attest that the host is currently running.")); const list = attachedDispatches();
    if (!list.length) return add(root, empty("No native agents attached", "The task graph can contain waiting roles before any native session is launched."));
    const grid = el("div", "agent-grid native-agent-grid"); list.forEach((item) => { const task = dispatchTask(item); const metadata = nativeMetadata(item); const tile = el("button", "agent-tile glass"); add(tile, add(el("div", "tile-heading"), el("span", "node-icon", icons[role(item.role)] || "◇"), el("h3", "", dispatchRole({ ...task, ...item }))), el("span", `status-label ${dispatchStatus(item)}`, `TASK ${dispatchStatus(item)}`), el("p", "", task?.title || item.task_key), fact("Model", metadata.model), fact("Reasoning", metadata.reasoning), fact("Profile", metadata.profile), el("p", "native-handle", item.native_agent_id), el("p", "panel-note", `${unknown(item.status)} · host liveness UNKNOWN`)); tile.addEventListener("click", () => showDispatch(item)); add(grid, tile); }); add(root, grid); return root;
  }
  function showCoordinator() {
    const item = coordinator(); const metadata = nativeMetadata(item); const root = el("div"); add(root, el("h2", "detail-title", "ASTRA"), detailSection("Coordinator", "Current Codex session → Python control → actual native delegates"), detailSection("Mission", mission() ? `${mission().id} · ${mission().status} · ${mission().goal}` : "No native mission selected"), detailSection("Effective model / reasoning", `${metadata.model} / ${metadata.reasoning}`), detailSection("Model selection owner", unknown(item.selection_owner || "Codex UI")), detailSection("Native session identity", unknown(item.native_session_id)), detailSection("Host liveness", "UNKNOWN"), detailSection("Coordinator record", collapsible("Persisted metadata", item)));
    const planning = attachedDispatches().filter((dispatch) => role(dispatch.role) === "ORCHESTRATOR");
    if (planning.length) {
      const history = el("div"); planning.forEach((dispatch) => { const button = el("button", "task-card", `${dispatch.task_key || dispatch.task_id} · ${unknown(dispatch.status)} · delegated handle ${dispatch.native_agent_id}`); button.addEventListener("click", () => showDispatch(dispatch)); add(history, button); });
      add(root, detailSection("Delegated planning task history", history), el("p", "panel-note", "These planning agents are distinct native sessions. Their identity and model do not identify the top-level ASTRA coordinator."));
    }
    openDialog(root);
  }
  function showDispatch(dispatch) {
    const task = dispatchTask(dispatch); const metadata = nativeMetadata(dispatch); const root = el("div"); add(root, el("h2", "detail-title", dispatchRole({ ...task, ...dispatch })), el("span", `status-label ${dispatchStatus(dispatch)}`, `TASK ${dispatchStatus(dispatch)}`), detailSection("Native identity", unknown(dispatch.native_agent_id)), detailSection("Dispatch state", `${unknown(dispatch.status)} · host liveness UNKNOWN`), detailSection("Effective model / reasoning / profile", `${metadata.model} / ${metadata.reasoning} / ${metadata.profile}`), detailSection("Timestamps", `Prepared ${time(dispatch.created_at)}\nAttached ${time(dispatch.attached_at)}\nCompleted ${time(dispatch.completed_at)}`), detailSection("Reported usage", typeof dispatch.usage === "object" && dispatch.usage !== null ? collapsible("Host-reported usage", dispatch.usage) : unknown(dispatch.usage)), detailSection("Routing policy", collapsible("Requested route; effective metadata shown above", dispatch.route || "UNKNOWN")), detailSection("Role context", collapsible("Persisted scoped context", dispatch.context || "UNKNOWN")), detailSection("Result", dispatch.result ? collapsible("Persisted result", dispatch.result) : "No result recorded"));
    if (task) { const button = el("button", "small-button", "Inspect task, attempts & evidence ↗"); button.addEventListener("click", () => showTask(task)); add(root, button); } openDialog(root);
  }
  function repairTimeline() {
    const section = el("section", "repair-flow glass"); const count=scoped("events").filter((event)=>event.type === "repair_scheduled").length; add(section, el("p", "repair-strip", `${count} scheduled repairs · prior attempts and rejections retained`)); add(section, heading("Development verification", "Every revision keeps its code, independent verdicts and evidence"));
    const rounds = [...new Set(tasks().filter((task) => /^dev_code_r/.test(task.key)).map((task) => task.payload?.repair_round || 0))].sort((a,b) => a-b);
    rounds.forEach((round) => {
      const row = el("div", "repair-round"); add(row, el("span", "round-label", round ? `REPAIR ${round}` : "FIRST ATTEMPT"));
      const keys = [`dev_code_r${round}`, `dev_qa_r${round}`, `dev_redteam_r${round}`, `dev_review_r${round}`];
      const reviewers = el("div", "repair-reviewers");
      keys.forEach((key, index) => {
        const task = tasks().find((item) => item.key === key); if (!task) return;
        if (index === 1 || index === 3) add(row, el("span", "repair-arrow", "→"));
        if (index === 1) add(row, reviewers);
        const label = index === 0 ? "CODE" : index === 1 ? "QA" : index === 2 ? "RED TEAM" : task.status === "DONE" ? "PASS" : task.status === "FAILED" ? "REJECTED" : "VERIFY";
        const button = el("button", `repair-step ${task.status} ${task.superseded ? "superseded" : ""}`);
        add(button, el("strong", "", label), el("span", "", `${task.status} · ${task.attempt || 0} attempts`)); button.title = resultSummary(task); button.addEventListener("click", () => showTask(task)); add(index === 1 || index === 2 ? reviewers : row, button);
      });
      const rejected = tasks().filter((task) => keys.includes(task.key) && task.status === "FAILED");
      add(section, row); if (rejected.length) add(section, el("p", "repair-reason", rejected.map((task) => `${displayRole(task.role)}: ${resultSummary(task)}`).join(" · ")));
    }); return section;
  }
  function network() {
    const panel = el("div", "network-panel"); panel.dataset.missionId = state.mission; panel.tabIndex = 0; panel.setAttribute("aria-label", "Agent network; scroll horizontally on narrow screens"); const map = el("div", "network-map");
    add(panel, add(el("div", "network-top"), el("span", "", "COORDINATION NETWORK"), el("span", "", "EVENT & DEPENDENCY LINKS")), map);

    const svg = document.createElementNS("http://www.w3.org/2000/svg", "svg"); svg.classList.add("network-svg"); svg.setAttribute("viewBox", "0 0 1000 600"); svg.setAttribute("preserveAspectRatio", "none"); svg.setAttribute("aria-hidden", "true"); add(map, svg);
    const positions = [[21, 16], [50, 14], [79, 16], [13, 40], [13, 64], [87, 40], [87, 64], [21, 88], [79, 88], [50, 90], [50, 73]];
    const preferred = ["ARCHITECT", "RESEARCH", "CODE", "QA", "RED_TEAM", "SECURITY", "CLEANER", "WINDOWS", "ANDROID", "DATA_FILES", "CHATGPT_BRIDGE"];
    const nodes = new Map(); let fallback = 0;
    array("agents").forEach((agent) => {
      const key = agentRole(agent); let index = preferred.indexOf(key);
      if (key === "DATA") index = 9; if (key === "PRODUCT_ACCEPTANCE") index = 4;
      const point = key === "ORCHESTRATOR" ? [50, 46] : positions[index < 0 ? fallback++ % positions.length : index]; nodes.set(key, point);
      const status = agentStatus(agent); const button = el("button", `agent-node ${role(status) === "RUNNING" ? "executing" : ""} ${key === "ORCHESTRATOR" ? "central" : ""} ${["OFFLINE", "UNAVAILABLE", "NOT_CONFIGURED", "ADAPTER_UNAVAILABLE"].includes(role(status)) ? "offline" : ""}`);
      button.style.left = `${point[0]}%`; button.style.top = `${point[1]}%`; button.setAttribute("aria-label", `${displayRole(key)}: ${status}. Inspect assignments and evidence.`);
      add(button, add(el("div", "node-heading"), el("span", "node-icon", icons[key] || "◇"), document.createTextNode(displayRole(key))), add(el("div", "node-state"), statusDot(status), document.createTextNode(clean(status).replaceAll("_", " "))), el("span", "node-backend", `${backend(agent)} · ${modelLabel(agent)}`), taskFacts(agent));
      if (key === "ORCHESTRATOR") { const label = el("div", "central-mission", mission()?.goal || "Ready for your next goal"); label.title = mission()?.goal || "No mission selected"; add(button, label); }
      button.title = `${displayRole(key)} · ${backend(agent)} · ${modelLabel(agent)}`;
      button.addEventListener("click", () => showAgent(agent)); add(map, button);
    });
    const links = new Map();
    const aliases = { RED_TEAM: "PRODUCT_ACCEPTANCE", DATA: "DATA_FILES" };
    function nodeRole(value) { const key = role(value); return nodes.has(key) ? key : aliases[key] || key; }
    function link(source, target, status, provenance) { const a = nodeRole(source), b = nodeRole(target); if (a !== b && nodes.has(a) && nodes.has(b)) { const key = [a,b].sort().join(":"); const previous = links.get(key); const priority = { RUNNING: 6, FAILED: 5, BLOCKED: 4, REVIEW: 3, READY: 2, WAITING: 1, DONE: 0 }; links.set(key, { a, b, status: !previous || (priority[status] || 0) > (priority[previous.status] || 0) ? status : previous.status, provenance: [...(previous?.provenance || []), provenance] }); } }
    const currentTasks = tasks(); const taskById = new Map(currentTasks.map((task) => [task.id, task]));
    currentTasks.forEach((task) => { (task.dependencies || []).forEach((id) => { const prior = taskById.get(id); if (prior) link(prior.role, task.role, task.superseded ? "DONE" : task.status, `Dependency: ${prior.title || prior.key} → ${task.title || task.key}`); }); });
    scoped("events").forEach((event) => { const task = taskById.get(event.task_id); link(event.source, event.target, task && !task.superseded ? task.status : "DONE", `${event.type}: ${event.message || "Recorded event"}`); });
    links.forEach(({ a, b, status, provenance }) => { const p1 = nodes.get(a); const p2 = nodes.get(b); const path = document.createElementNS("http://www.w3.org/2000/svg", "path"); const x1=p1[0]*10,y1=p1[1]*6,x2=p2[0]*10,y2=p2[1]*6; path.setAttribute("d", `M ${x1} ${y1} Q ${(x1+x2)/2+(y2-y1)*.13} ${(y1+y2)/2-(x2-x1)*.09} ${x2} ${y2}`); path.classList.add("connection-line", status === "RUNNING" ? "running" : status.toLowerCase()); path.dataset.source=a; path.dataset.target=b; path.dataset.origin=provenance.some((item)=>item.startsWith("Dependency:")) ? "dependency" : "event"; const title=document.createElementNS("http://www.w3.org/2000/svg", "title"); title.textContent=provenance.join("\n"); path.append(title); add(svg,path); });
    if (!array("agents").length) add(map, add(el("div", "network-empty"), el("strong", "", "Your team, connected."), document.createTextNode("The agent registry will appear when the runtime responds.")));
    const focus = el("button", "network-focus small-button", "Focus Orchestrator ⌖"); focus.dataset.focusRole = "ORCHESTRATOR"; focus.addEventListener("click", () => { panel.scrollTo({ left: Math.max(0,(map.offsetWidth-panel.clientWidth)/2), top: Math.max(0,map.offsetTop+map.offsetHeight*.46-panel.clientHeight/2), behavior: "auto" }); }); map.before(focus);
    add(panel, add(el("div", "network-bottom"), el("span", "", `${links.size} observed relationships · ${array("agents").length} registered roles`), el("span", "", links.size ? "Animated links indicate executing tasks" : "Connections appear when work is assigned"))); return panel;
  }
  function agentView() {
    if (isNative()) return nativeAgentView();
    const grid = el("div", "agent-grid");
    array("agents").forEach((agent) => {
      const key = agentRole(agent); const tile = el("button", "agent-tile glass");
      add(tile, add(el("div", "tile-heading"), el("span", "node-icon", icons[key] || "◇"), el("h3", "", displayRole(key))), add(el("div", "tile-status"), statusDot(agentStatus(agent)), document.createTextNode(agentStatus(agent))), el("div", "tile-backend", backend(agent)), el("div", "tile-model", modelLabel(agent)), taskFacts(agent), add(el("div", "capability-tags"), ...capabilities(agent).map((cap) => el("span", "tag", cap))));
      tile.addEventListener("click", () => showAgent(agent)); add(grid, tile);
    }); return grid;
  }
  function lane(task) {
    if (isNative()) return task.status;
    if (["DONE", "FAILED", "BLOCKED", "WAITING", "READY", "PAUSED_LIMIT", "PAUSED"].includes(task.status)) return task.status;
    if (role(task.role) === "CLEANER") return "CLEANUP";
    if (role(task.role) === "SECURITY") return "SECURITY";
    if (role(task.role) === "QA") return "QA";
    return task.status === "REVIEW" ? "REVIEW" : "RUNNING";
  }
  function taskView() {
    const root = el("div"); add(root, heading("Execution graph", isNative() ? "Exact persisted task states · inspect a card for dispatch, dependencies and attempts." : "Status lanes reflect persisted state; QA, Security and Cleanup group executing specialist gates."));
    const board = el("div", "kanban");
    (isNative() ? ["READY", "RUNNING", "WAITING", "REVIEW", "BLOCKED", "PAUSED_LIMIT", "PAUSED", "UNCERTAIN", "DONE", "FAILED"] : ["READY", "RUNNING", "WAITING", "BLOCKED", "REVIEW", "QA", "SECURITY", "CLEANUP", "PAUSED_LIMIT", "PAUSED", "DONE", "FAILED"]).forEach((name) => {
      const members = tasks().filter((task) => lane(task) === name); const column = el("section", "lane"); add(column, add(el("div", "lane-heading"), document.createTextNode(name), el("span", "", members.length)));
      members.forEach((task) => { const card = el("button", `task-card ${task.superseded ? "historical" : ""}`); add(card, el("span", `status-label ${task.status}`, task.status), el("h3", "", task.title || task.key), el("div", "task-meta", isNative() ? nativeRole(task) : taskRole(task)), el("div", "task-meta", `Attempt ${task.attempt || 0}/${task.max_attempts || "—"} · ${(task.dependencies || []).length} dependencies`)); if (task.payload?.repair_round) add(card, el("div", "repair-badge", `↻ Repair round ${task.payload.repair_round}`)); if (task.superseded) add(card, el("div", "repair-badge", "Historical revision · superseded")); if (task.dependencies?.length) add(card, el("div", "task-dependencies", `← ${task.dependencies.map((id) => tasks().find((item) => item.id === id)?.title || id).join(" · ")}`)); if (task.error) add(card, el("div", "task-meta", task.error)); card.addEventListener("click", () => showTask(task)); add(column, card); });
      if (!members.length) add(column, el("div", "empty", "No tasks")); add(board, column);
    }); add(root, board); return root;
  }
  function record(item, label) { const box = el("article", "record glass"); add(box, el("h3", "", item.title || item.summary || item.message || item.reason || item.kind || item.type || `${label} ${item.id ?? ""}`)); if (item.description) add(box, el("p", "", item.description)); if (item.status) add(box, el("p", "", item.status)); add(box, collapsible("Technical details", item.snapshot || item.data || item), el("div", "record-time", time(item.created_at || item.timestamp))); return box; }
  function memoryView() {
    const root = el("div");
    if (mission() && isNative()) add(root, nativeBlockers(), add(el("section", "native-panel glass"), heading("Resume the same mission", "Session-owned continuation"), el("p", "panel-note", `Continue mission ${mission().id} in the current Codex session. Inspect its checkpoint, source revision and blockers first; completed attempts remain part of this mission.`)));
    if (state.data.charter?.content) { const charter = el("details", "record glass"); add(charter, el("summary", "detail-label", "Project charter"), el("pre", "detail-pre", state.data.charter.content)); add(root, charter); }
    if (mission()) { const item = mission(); const summary = el("div", "record glass"); add(summary, el("h3", "", "Current mission"), el("p", "", item.goal), el("p", "", `${item.status} / ${item.stage} · ${item.clean ? "CLEAN" : "Cleanup not verified"}`), el("p", "", `Branch: ${clean(item.git_branch)} · Git SHA: ${clean(item.git_sha)}`)); add(root, summary); }
    const columns = el("div", "memory-grid section-gap");
    [["checkpoints", "Checkpoints", "No checkpoints yet", "Checkpoints are recorded during execution."], ["decisions", "Decisions", "No decisions recorded", "Planning and resume decisions will appear here."]].forEach(([key, title, blank, detail]) => { const section = el("section"); add(section, heading(title)); const items = scoped(key).slice(); add(section, items.length ? add(el("div", "records"), ...items.map((item) => record(item, title))) : empty(blank, detail)); add(columns, section); });
    add(root, columns); const next = tasks().filter((task) => !task.superseded && ["READY", "REVIEW", "BLOCKED", "WAITING", "FAILED", "PAUSED_LIMIT", "PAUSED", "UNCERTAIN"].includes(task.status)); add(root, heading("Next actions"), next.length ? add(el("div", "records"), ...next.slice(0,8).map((task) => { const button=el("button", "task-card", `${task.status} · ${task.title || task.key}`); button.addEventListener("click",()=>showTask(task)); return button; })) : empty("No pending actions", "All actions are read from the current task graph.")); const problems = scoped("problems").filter((item) => item.status === "OPEN"); add(root, heading("Open problems"), problems.length ? add(el("div", "records"), ...problems.map((item) => record(item, "Problem"))) : empty("No open problems recorded", "Blocked execution and unresolved findings are kept here.")); return root;
  }
  function integrationView() {
    const root = el("div");
    if (isNative()) {
      const item = coordinator(); const metadata = nativeMetadata(item); const system = el("section", "native-panel glass");
      add(system, heading("Execution boundary", "ASTRA coordinates in Codex; Python persists and governs the mission."), add(el("div", "system-facts"), fact("State API", state.online ? "REACHABLE" : "DISCONNECTED"), fact("Host liveness", "UNKNOWN"), fact("Session", unknown(item.native_session_id)), fact("Effective model", metadata.model), fact("Reasoning", metadata.reasoning), fact("Model selection", unknown(item.selection_owner || "Codex UI")), fact("Project", unknown(state.data.project?.root)), fact("Branch", unknown(state.data.project?.git_branch || state.data.project?.branch)), fact("Revision", unknown(state.data.project?.git_sha || state.data.project?.sha))), el("p", "panel-note", "Native agents are launched by the current Codex session. A persisted attachment does not prove a running host. Start, stop and resume native work in that session."), collapsible("Native integration capabilities", nativeState().capabilities || state.data.runtime?.native_integration || "UNKNOWN"));
      add(root, add(el("div", "native-two-column"), system, nativeBudget()));
    }
    add(root, heading(isNative() ? "Optional adapters & legacy capabilities" : "Integration registry", isNative() ? "Reported adapter state is separate from the selected native mission." : "Capabilities are reported by adapters. Credentials are never stored in this interface.")); const grid = el("div", "agent-grid");
    array("integrations").forEach((item) => { const box = el("article", "agent-tile glass"); add(box, add(el("div", "tile-heading"), el("span", "node-icon", "⌘"), el("h3", "", item.name || item.id)), add(el("div", "tile-status"), statusDot(item.status), document.createTextNode(clean(item.status, "Unavailable"))), el("div", "tile-backend", item.description || item.reason || item.detail || "No adapter description recorded")); if (item.backend || item.adapter) add(box, el("div", "tile-backend", item.backend || item.adapter)); if (item.capabilities) add(box, add(el("div", "capability-tags"), ...capabilities(item).map((cap) => el("span", "tag", cap)))); add(grid, box); });
    add(root, array("integrations").length ? grid : empty("No integrations reported", "Unavailable integrations are never presented as connected.")); return root;
  }
  function historyView() {
    const root = el("div"); add(root, heading("Execution timeline", "Persisted events · most recent first")); const events = scoped("events").slice();
    if (!events.length) return add(root, empty("No events yet", "Launch a mission to start a verifiable history."));
    events.forEach((event) => { const entry = el("article", "history-item"); const body = el("div"); add(body, el("h3", "", `${clean(event.source, "Runtime")} → ${clean(event.target, "State")} · ${clean(event.type, "event")}`), el("p", "", event.message)); if (event.task_id) { const task = array("tasks").find((item) => item.id === event.task_id); const button = el("button", "small-button", task ? `Inspect ${task.title || task.key}` : `Task ${event.task_id}`); button.disabled = !task; button.addEventListener("click", () => showTask(task)); add(body, button); } if (event.data && Object.keys(event.data).length) { const details = el("details"); add(details, el("summary", "detail-label", "Event payload"), el("pre", "detail-pre", json(event.data))); add(body, details); } add(entry, el("time", "", time(event.timestamp)), el("div", "history-marker"), body); add(root, entry); }); return root;
  }
  function detailSection(title, content) { return add(el("section", "detail-section"), el("h3", "", title), typeof content === "string" ? el("div", "detail-text", content) : content); }
  function openDialog(content) { $("#dialog-content").replaceChildren(content); if (!$("#detail-dialog").open) $("#detail-dialog").showModal(); }
  function showAgent(agent) {
    const key = agentRole(agent); const assignments = assignmentsFor(agent); const taskIds = new Set(assignments.map((task) => task.id)); const evidence = array("evidence").filter((item) => taskIds.has(item.task_id)); const events = array("events").filter((item) => role(item.source) === key || role(item.target) === key || taskIds.has(item.task_id));
    const root = el("div"); add(root, el("h2", "detail-title", displayRole(key)), add(el("div", "tile-status"), statusDot(agentStatus(agent)), document.createTextNode(agentStatus(agent))), detailSection("Execution backend", `${backend(agent)} · ${modelLabel(agent)}`), detailSection("Role", clean(agent.description || agent.purpose, "See registered capabilities and assignments below.")), detailSection("Capabilities", capabilities(agent).join(" · ") || "No capabilities registered"), detailSection("Boundaries", typeof agent.limits === "object" ? json(agent.limits) : clean(agent.limits || agent.limitations, "No additional limits reported by registry")));
    if (agent.allowed_tools) add(root, detailSection("Allowed tools", el("pre", "detail-pre", json(agent.allowed_tools))));
    if (agent.system_prompt || agent.contract) add(root, detailSection("Specialist contract", el("pre", "detail-pre", json(agent.system_prompt || agent.contract))));
    if (agent.inputs || agent.input_schema) add(root, detailSection("Inputs", el("pre", "detail-pre", json(agent.inputs || agent.input_schema))));
    const work = el("div"); assignments.slice().reverse().forEach((task) => { const item = el("div", "detail-task"); const button = el("button", "small-button", "Inspect task, tools & result ↗"); button.addEventListener("click", () => showTask(task)); add(item, el("strong", "", task.title || task.key), el("p", "", `${task.status} · Attempt ${task.attempt || 0} · Repair round ${task.payload?.repair_round || 0} · Mission ${task.mission_id}`), button); add(work, item); });
    const current=currentTask(agent); const inputs=el("div"); (current?.dependencies || []).forEach((id)=> { const dep=tasks().find((task)=>task.id===id); if(dep) { const button=el("button","task-card",`${dep.title || dep.key} · ${dep.status} · ${resultSummary(dep)}`); button.addEventListener("click",()=>showTask(dep)); add(inputs,button); } });
    add(root, detailSection("Dependency inputs", inputs.childNodes.length ? inputs : "No dependency inputs recorded for the current task."));
    const blocked=assignments.filter((task)=>["FAILED","BLOCKED"].includes(task.status) && !task.superseded); const blockers=blocked.map((task)=>`${task.title || task.key}: ${resultSummary(task)}`); assignments.filter((task)=>!task.superseded).forEach((task)=> { const recorded=task.result?.data?.blockers || task.result?.blockers || []; if(Array.isArray(recorded)) blockers.push(...recorded.map(String)); }); add(root, detailSection("Blockers", blockers.length ? [...new Set(blockers)].join("\n") : "No current task blockers recorded."));
    const downstream=tasks().filter((task)=>(task.dependencies || []).some((id)=>taskIds.has(id))); add(root, detailSection("Downstream handoffs", downstream.length ? downstream.map((task)=>`${displayRole(task.role)} · ${task.title || task.key} · ${task.status}`).join("\n") : "No dependent tasks recorded."));
    add(root, detailSection(`Assignments · ${assignments.length}`, assignments.length ? work : "No tasks assigned yet."));
    const history = el("div"); events.slice(0, 20).forEach((event) => add(history, add(el("div", "detail-task"), el("strong", "", `${clean(event.source)} → ${clean(event.target)}`), el("p", "", `${time(event.timestamp)} · ${event.message || event.type}`)))); add(root, detailSection("Handoffs & history", events.length ? history : "No execution history yet."));
    add(root, detailSection(`Evidence · ${evidence.length}`, evidence.length ? add(el("div"), ...evidence.map((item) => record(item, "Evidence"))) : "No evidence recorded for this role.")); openDialog(root);
  }
  function showTask(task) {
    if (!task) return;
    const root = el("div"); const evidence = array("evidence").filter((item) => item.task_id === task.id); const attempts = array("attempts").filter((item) => item.task_id === task.id);
    const events = taskEvents(task); const agent = array("agents").find((item) => agentRole(item) === role(task.role)) || {};
    const request = events.find((event) => event.type === "model_requested"); const output = events.find((event) => event.type === "model_result");
    add(root, el("h2", "detail-title", task.title || task.key), el("div", `status-label ${task.status}`, `${task.status} · ${isNative() ? nativeRole(task) : taskRole(task)} · ${task.stage}`), detailSection("Task identity", `${task.id} · Mission ${task.mission_id}${task.superseded ? " · Historical superseded revision" : ""}`), detailSection("Operation / tool", clean(task.operation)), detailSection("Input", collapsible("Task payload", task.payload || {})));
    if (isNative()) {
      const recorded = dispatches().filter((item) => item.task_id === task.id); const details = el("div");
      recorded.forEach((item) => { const button = el("button", "task-card", `${unknown(item.status)} · native handle ${unknown(item.native_agent_id)} · ${nativeMetadata(item).model} · ${nativeMetadata(item).reasoning} · ${nativeMetadata(item).profile}`); button.addEventListener("click", () => showDispatch(item)); add(details, button); }); add(root, detailSection("Native dispatch records", recorded.length ? details : "No native dispatch recorded for this task."));
    } else add(root, detailSection("Execution backend / model", request ? el("pre", "detail-pre", json(request.data)) : `${backend(agent)} · ${modelLabel(agent)}`));
    if (task.payload?.instruction || task.instruction || task.prompt) add(root, detailSection("Task instruction", clean(task.payload?.instruction || task.instruction || task.prompt)));
    if (task.payload?.repair_round) add(root, detailSection("Repair round", String(task.payload.repair_round)));
    if (output) add(root, detailSection("Structured model output", collapsible("Model response details", output.data)));
    const deps = (task.dependencies || []).map((id) => { const dep = array("tasks").find((item) => item.id === id); return dep ? `${dep.title || dep.key}: ${dep.status} (${id})` : id; }); add(root, detailSection("Dependencies", deps.join("\n") || "Independent task"), detailSection("Attempts", attempts.length ? add(el("div"), ...attempts.map((item)=>add(el("div", "attempt-card"), el("strong", "", `Attempt ${item.attempt || item.number || ""} · ${item.status || "Recorded"}`), el("p", "", item.error || item.result?.summary || "Persisted execution record"), collapsible("Attempt evidence", item)))) : `${task.attempt || 0} / ${task.max_attempts || "—"}`));
    if (task.error) add(root, detailSection("Last error", task.error));
    add(root, detailSection("Result", task.result ? add(el("div"), el("p", "detail-text", resultSummary(task)), collapsible("Result details", task.result)) : "No result yet"), detailSection("Evidence", evidence.length ? add(el("div"), ...evidence.map((item)=>record(item,"Evidence"))) : "No evidence recorded"));
    const calls = events.filter((event) => ["model_requested", "model_result", "tool_call", "tool_result", "review_rejected", "repair_scheduled"].includes(event.type) || event.type.startsWith("native_"));
    add(root, detailSection("Model, tool & review history", calls.length ? eventRecords(calls) : "No model or tool calls recorded for this task.")); openDialog(root);
  }
  function renderView() {
    $("#breadcrumb-view").textContent = names[state.view]; $("#page-title").replaceChildren(document.createTextNode(titles[state.view]), el("span", "", ".")); $("#page-subtitle").textContent = subtitles[state.view];
    document.querySelectorAll("[data-view]").forEach((button) => { button.classList.toggle("active", button.dataset.view === state.view); button.setAttribute("aria-current", button.dataset.view === state.view ? "page" : "false"); });
    const previousNetwork = $(".network-panel, .native-network-scroll"); if (previousNetwork && previousNetwork.dataset.missionId === state.mission) { state.networkScroll = previousNetwork.scrollLeft; state.networkVertical = previousNetwork.scrollTop; }
    const views = { overview, agents: agentView, tasks: taskView, memory: memoryView, integrations: integrationView, history: historyView }; $("#view-content").replaceChildren(views[state.view]());
    const nextNetwork = $(".network-panel, .native-network-scroll"); if (nextNetwork) { nextNetwork.scrollLeft = state.networkScroll ?? Math.max(0, (nextNetwork.scrollWidth - nextNetwork.clientWidth) / 2); nextNetwork.scrollTop = state.networkVertical ?? (nextNetwork.classList.contains("native-network-scroll") ? Math.max(0, (nextNetwork.scrollHeight - nextNetwork.clientHeight) / 2) : 0); }
  }
  async function action(operation) {
    state.busy = true; controls(); error("");
    try { await operation(); await refresh(); } catch (err) { error(err.message); } finally { state.busy = false; controls(); }
  }
  $("#mission-form").addEventListener("submit", (event) => { event.preventDefault(); if ($("#mission-mode").value === "codex_native") { error("Start native missions in the current Codex session."); return; } const goal = $("#goal").value.trim(); if (!goal || state.busy) return; action(async () => { const created = await api("/api/missions", { goal, mode: $("#mission-mode").value }); const id = created.id || created.mission?.id || created.mission_id; if (!id) throw new Error("Mission response did not contain an identifier."); state.mission = id; $("#goal").value = ""; await api(`/api/missions/${encodeURIComponent(id)}/run`, {}); }); });
  $("#mission-mode").addEventListener("change", renderMode);
  $("#mission-select").addEventListener("change", (event) => { state.mission = event.target.value; state.networkScroll = null; state.networkVertical = null; renderChrome(); renderView(); });
  $("#stop-button").addEventListener("click", () => { if (mission() && !isNative()) action(() => api(`/api/missions/${encodeURIComponent(state.mission)}/stop`, {})); });
  $("#resume-button").addEventListener("click", () => { if (mission() && !isNative()) action(() => api(`/api/missions/${encodeURIComponent(state.mission)}/resume`, { accept_git_change: false })); });
  document.querySelectorAll("[data-view]").forEach((button) => button.addEventListener("click", () => { state.view = button.dataset.view; renderView(); }));
  $("#close-dialog").addEventListener("click", () => $("#detail-dialog").close());
  $("#detail-dialog").addEventListener("click", (event) => { if (event.target === $("#detail-dialog")) { const bounds = event.target.getBoundingClientRect(); if (event.clientX < bounds.left || event.clientX > bounds.right || event.clientY < bounds.top || event.clientY > bounds.bottom) event.target.close(); } });
  renderView(); controls(); refresh(); window.setInterval(refresh, 2000);
})();
