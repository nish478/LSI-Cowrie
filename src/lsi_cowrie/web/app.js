"use strict";
const byId = id => document.getElementById(id);
const node = (tag, className, value) => { const el = document.createElement(tag); if (className) el.className = className; if (value !== undefined && value !== null) el.textContent = String(value); return el; };
const fmt = value => { if (!value) return "Time unavailable"; const date = new Date(value); return Number.isNaN(date.getTime()) ? String(value) : date.toLocaleString(); };
function fill(id, rows, placeholder) { const root = byId(id); root.replaceChildren(); if (!rows.length) root.append(node("p", "muted", placeholder)); else rows.forEach(row => root.append(row)); }
function card(title, time, detail, code, badge) { const row = node("article", "row"); const top = node("div", "row-top"); const label = node("span", "row-title", title); if (badge) label.prepend(node("span", "badge " + (badge === "ALERT" ? "alert" : badge === "CLOSED" ? "closed" : ""), badge + "  ")); top.append(label, node("time", "row-time", time)); row.append(top); if (detail) row.append(node("div", "row-detail", detail)); if (code !== undefined && code !== null) row.append(node("code", "", code)); return row; }
function bars(id, rows, label, value) { const root=byId(id); root.replaceChildren(); if (!rows.length) { root.append(node("p","muted","No observed data")); return; } const max=Math.max(1,...rows.map(value)); rows.slice(-12).forEach(item=>{ const row=node("div","bar-row"); row.append(node("span","",label(item))); const track=node("div","bar-track"); const bar=node("div","bar-fill"); bar.style.width=(100*value(item)/max)+"%"; track.append(bar); row.append(track,node("strong","",value(item))); root.append(row); }); }
function showThreat(view) { const threat=view.parallel_threat_intelligence || {}; const ready=["reading","demo"].includes(view.sensor_status?.state) && threat.status==="ready";
  byId("threat-status").textContent=ready ? "OBSERVED / "+threat.processing.mode.toUpperCase() : (threat.status || "waiting").toUpperCase();
  [["threat-attempts","total_attempts"],["threat-failures","failures"],["threat-workers","active_workers"],["threat-sources","distinct_sources"]].forEach(([id,key])=>byId(id).textContent=ready ? threat[key] : "—");
  byId("threat-rate").textContent=ready ? Number(threat.attempts_per_second).toFixed(2) : "—";
  byId("threat-alert-count").textContent=ready ? threat.alerts.length : "—";
  bars("threat-activity",ready ? threat.activity_over_time || [] : [],x=>fmt(x.timestamp*1000),x=>x.count);
  bars("threat-sources-chart",ready ? threat.attempts_by_source || [] : [],x=>x.source,x=>x.count);
  bars("threat-rules",ready ? threat.alerts_by_rule || [] : [],x=>x.rule_id,x=>x.count);
  const benchmark=threat.benchmark; bars("threat-benchmark",benchmark?.synthetic ? benchmark.results || [] : [],x=>x.workers_requested+" workers",x=>x.seconds);
  byId("benchmark-info").textContent=benchmark?.synthetic ? "Offline synthetic benchmark · "+(benchmark.results || []).map(x=>x.workers_requested+" workers: "+x.seconds.toFixed(4)+" s, "+x.speedup.toFixed(2)+"×").join(" · ") : "Sequential / parallel times and speedup unavailable until an offline synthetic benchmark is supplied.";
  if (!benchmark) byId("threat-benchmark").replaceChildren(node("p","muted","No separate synthetic benchmark supplied. Normalization: "+(ready && Number.isFinite(threat.processing?.duration_ms) ? threat.processing.duration_ms.toFixed(2)+" ms" : "not measured")+". Sequential vs parallel speedup unavailable."));
  fill("threat-alerts",ready ? (threat.alerts || []).slice(-12).reverse().map(a=>card(a.rule_id+" · "+a.category,fmt(a.timestamp*1000),"Source "+a.source+" · "+a.explanation+" · Evidence event indexes: "+a.evidence.join(", "),null,"ALERT")) : [],"No authentication pattern alerts observed.");
}
function show(view) {
  showThreat(view);
  const sensor = view.sensor_status || {};
  const connected = sensor.state === "reading" || sensor.state === "demo";
  const status = byId("connection"); status.textContent = sensor.state === "demo" ? "Synthetic demo data" : connected ? "Sensor connected" : sensor.state === "stale" ? "Data stream stale" : "Disconnected / Waiting for data";
  status.className = "pill " + (connected ? "" : sensor.state === "stale" ? "stale" : "disconnected");
  byId("source-label").textContent = view.synthetic ? "SOURCE · SYNTHETIC" : "SOURCE · COWRIE JSON";
  byId("updated").textContent = sensor.state === "demo" ? "Synthetic fixture · "+fmt(sensor.last_event_at) : sensor.last_ingested_at ? fmt(sensor.last_ingested_at * 1000) : "Waiting for data";
  byId("empty-state").hidden = connected && sensor.event_count > 0;
  const counts = view.counts || {};
  byId("active-count").textContent = connected ? counts.active_sessions ?? 0 : "—";
  byId("completed-count").textContent = connected ? counts.completed_sessions ?? 0 : "—";
  byId("command-count").textContent = connected ? counts.commands ?? 0 : "—";
  byId("alert-count").textContent = connected ? counts.alerts ?? 0 : "—";
  const timeline = [];
  (view.command_timeline || []).forEach(e => timeline.push({index:e.event_index,time:e.timestamp,row:card("Command observed · " + (e.session || "unknown session"), fmt(e.timestamp), "Session " + (e.session || "unknown"), e.command || "") }));
  (view.login_timeline || []).forEach(e => timeline.push({index:e.event_index,time:e.timestamp,row:card(e.eventid === "cowrie.login.success" ? "Login accepted" : "Login attempted", fmt(e.timestamp), "Session " + (e.session || "unknown") + " · " + (e.username || "user unknown"), null, e.eventid === "cowrie.login.success" ? "LOGIN" : "ATTEMPT") }));
  Object.entries(view.session_timelines || {}).forEach(([session, entries]) => entries.filter(e => e.eventid === "cowrie.session.connect" || e.eventid === "cowrie.session.closed").forEach(e => timeline.push({index:e.event_index,time:e.timestamp,row:card(e.eventid === "cowrie.session.connect" ? "Session opened" : "Session closed", fmt(e.timestamp), "Session " + session, null, e.eventid === "cowrie.session.connect" ? "OPEN" : "CLOSED") })));
  timeline.sort((a,b) => b.index-a.index);
  fill("timeline", timeline.slice(0,40).map(e=>e.row), "No observed events yet.");
  fill("alerts", (view.probe_alerts || []).slice(-12).reverse().map(a => card(a.rule_id + " · inspection pattern", fmt((a.timestamp || a.last_timestamp) * 1000), "Session " + a.session + " · " + a.explanation + " · Confidence " + a.confidence + " (rule score, not probability) · Evidence: " + (a.evidence || []).map(e => e.command + " [event " + e.event_index + "]").join(", "), null, "ALERT")), "No correlated inspection patterns observed.");
  const active = new Set((view.active_sessions || []).map(s=>s.session));
  fill("sessions", Object.entries(view.session_timelines || {}).slice(-20).reverse().map(([session,events]) => card("Session " + session, fmt(events[0]?.timestamp), events.length + " observed events", null, active.has(session) ? "ACTIVE" : "CLOSED")), "No sessions observed yet.");
  const audit = view.latest_auditor;
  fill("auditor", audit ? [card("Independent auditor · " + audit.overall, "Actual report", Object.entries(audit.contracts || {}).map(([key,value])=>key+": "+value).join(" · "))] : [], "No independent auditor report supplied.");
}
function disconnected() { show({sensor_status:{state:"unavailable",event_count:0},session_timelines:{},command_timeline:[],login_timeline:[],probe_alerts:[],active_sessions:[]}); }
async function refresh() { try { const response = await fetch("/api/dashboard", {cache:"no-store"}); if (!response.ok) throw new Error("API unavailable"); show(await response.json()); } catch { disconnected(); } }
refresh(); setInterval(refresh, 2000);
