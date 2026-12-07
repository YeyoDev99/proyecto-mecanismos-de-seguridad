/* Consola SOC del laboratorio — polling a /api/* + controles */
"use strict";

const $ = (s) => document.querySelector(s);
const state = {
  scheme: "propuesto",
  lastSeq: 0,
  results: [],
  pausa: false,
  config: null,
};

const ESCENARIOS = {
  recon: "Reconocimiento",
  ssh_brute: "Fuerza bruta SSH",
  http_brute: "Fuerza bruta HTTP",
  sqli: "Inyección SQL",
  benign: "Tráfico benigno",
  noise: "Ruido distribuido",
};

const PARAMETROS = [
  ["ventana_s", "Ventana deslizante (s)", "Duración de la ventana de correlación"],
  ["umbral_alertas", "Umbral de alertas", "Alertas necesarias para declarar patrón"],
  ["alertas_referencia", "N_ref", "Alertas para confianza plena"],
  ["umbral_decision", "τ decisión", "Riesgo mínimo para bloquear"],
  ["umbral_observacion", "τ observación", "Riesgo mínimo para registrar"],
  ["ttl_base_s", "TTL base (s)", "Duración mínima del bloqueo"],
  ["ttl_max_s", "TTL máx (s)", "Duración máxima del bloqueo"],
  ["intervalo_consulta_s", "T_poll (s)", "Intervalo de consulta al índice"],
];

async function api(path, opts) {
  const r = await fetch(path, { cache: "no-store", ...opts });
  if (!r.ok) throw new Error(`${path}: ${r.status}`);
  return r.json();
}

async function post(path, body) {
  const r = await fetch(path, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(body),
  });
  return r.json().catch(() => ({}));
}

/* ---------------- reloj ---------------- */
setInterval(() => {
  $("#clock").textContent = new Date().toLocaleTimeString("es-CO", { hour12: false });
}, 1000);

/* ---------------- estado en vivo ---------------- */
async function tickEstado() {
  try {
    const s = await api("/api/state");
    const live = s.corriendo && !s.pausa;
    const pill = $("#statusPill");
    pill.classList.toggle("live", live);
    $("#statusText").textContent = s.corriendo
      ? s.pausa
        ? "en pausa"
        : `en vivo · ${s.episodio_actual || "entre episodios"}`
      : "detenido";
    $("#btnPlay").textContent = s.pausa ? "Reanudar" : "Pausar";
    $("#btnPlay").classList.toggle("primary", !s.pausa);
    state.pausa = !!s.pausa;

    $("#kpiAlertas").textContent = (s.alertas_vistas || 0).toLocaleString("es-CO");
    $("#kpiIndexadas").textContent = (s.alertas_indexadas || 0).toLocaleString("es-CO");
    $("#kpiPoliticas").textContent = (s.politicas_activas || []).length;
    renderBlocklist(s.politicas_activas || []);

    const vel = s.velocidad || 25;
    if (document.activeElement !== $("#selVel")) {
      const opt = [...$("#selVel").options].find((o) => Number(o.value) === Number(vel));
      if (opt) $("#selVel").value = opt.value;
    }
  } catch {
    $("#statusPill").classList.remove("live");
    $("#statusText").textContent = "sin conexión";
  }
}

async function tickIndexer() {
  try {
    const d = await api("/api/indexer");
    const chip = $("#indexerChip");
    if (d.ok) {
      chip.textContent = `índice: ${d.indexer.alerts ?? d.indexer.hits ?? "?"} alertas`;
      chip.className = "deck-group indexer-chip ok";
    } else {
      chip.textContent = "índice: sin respuesta";
      chip.className = "deck-group indexer-chip err";
    }
  } catch {
    $("#indexerChip").textContent = "índice: error";
  }
}

/* ---------------- feed ---------------- */
const TAGS = {
  feed_inicio: ["inicio", "info"],
  feed_vuelta: ["vuelta", "muted"],
  episodio_inicio: ["episodio", "info"],
  episodio_fin: ["fin episodio", "ok"],
  alertas: ["alertas", "muted"],
  patron: ["patrón", "attack"],
  observacion: ["observación", "warn"],
  politica_aplicada: ["BLOQUEO", "block"],
  politica_expirada: ["expira", "ok"],
  comando: ["control", "info"],
};

function fmtHora(iso) {
  if (!iso) return "--:--:--";
  return new Date(iso).toLocaleTimeString("es-CO", { hour12: false });
}
function fmtFecha(iso) {
  if (!iso) return "—";
  const d = new Date(iso);
  return d.toLocaleString("es-CO", { hour12: false });
}
function esc(s) {
  return String(s ?? "").replace(/[&<>"]/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;" }[c]));
}
function fmt(v, d = 3) {
  if (v === null || v === undefined || v === "") return "—";
  const n = Number(v);
  return Number.isFinite(n) ? n.toFixed(d) : "—";
}

function renderEvento(ev) {
  const [tag, cls] = TAGS[ev.tipo] || [ev.tipo, "info"];
  const d = ev.datos || {};
  let msg = "";
  switch (ev.tipo) {
    case "feed_inicio":
      msg = `replay iniciado · ${d.episodios} episodios · velocidad ${d.velocidad}x${d.reinicio ? " · reinicio manual" : ""}`;
      break;
    case "feed_vuelta":
      msg = `vuelta completa · ${d.episodios} episodios procesados`;
      break;
    case "episodio_inicio":
      msg = `<span class="ip">${esc(d.id)}</span> · ${esc(ESCENARIOS[d.scenario] || d.scenario)} · ${esc(d.label)} · ${d.n_alertas} alertas${d.manual ? ' <span class="pill warn">manual</span>' : ""}`;
      break;
    case "episodio_fin":
      msg = `<span class="ip">${esc(d.id)}</span> · ${d.politicas} políticas · bloqueadas: ${esc((d.bloqueadas || []).join(", ") || "ninguna")}`;
      break;
    case "alertas":
      msg = `+${d.nuevas} alertas (total ${d.total}${d.indexadas ? ` · índice +${d.indexadas}` : ""})`;
      break;
    case "patron":
      msg = `${esc(d.src_ip)} → ${esc(d.dst_ip)} · ${esc(d.categoria)} · n=${d.n} · confianza ${d.confianza}`;
      break;
    case "observacion":
      msg = `${esc(d.src_ip)} → ${esc(d.dst_ip)} · riesgo ${d.riesgo} · bajo umbral`;
      break;
    case "politica_aplicada":
      msg = `${esc(d.src_ip)} → ${esc(d.dst_ip)} · ttl ${d.ttl}s · riesgo ${d.riesgo} · ${esc(d.categoria)}`;
      break;
    case "politica_expirada":
      msg = `${esc(d.src_ip)} · bloqueo revertido`;
      break;
    case "comando":
      msg = `comando recibido: ${esc(JSON.stringify(d))}`;
      break;
    default:
      msg = esc(JSON.stringify(d));
  }
  const div = document.createElement("div");
  div.className = `ev ${cls}`;
  div.innerHTML = `<span class="ev-t">${fmtHora(ev.sim || ev.wall)}</span><span class="ev-tag">${esc(tag)}</span><span class="ev-msg">${msg}</span>`;
  return div;
}

async function tickFeed() {
  try {
    const { eventos } = await api("/api/feed?limit=150");
    const feed = $("#feed");
    const nuevos = eventos.filter((e) => e.seq > state.lastSeq);
    if (nuevos.length) {
      state.lastSeq = Math.max(...eventos.map((e) => e.seq));
      for (const ev of nuevos.slice(-80)) feed.appendChild(renderEvento(ev));
      while (feed.children.length > 160) feed.removeChild(feed.firstChild);
      feed.scrollTop = feed.scrollHeight;
    }
  } catch { /* api aún no lista */ }
}

function renderBlocklist(activas) {
  const box = $("#blocklist");
  if (!activas.length) {
    box.innerHTML = '<div class="empty">sin bloqueos activos</div>';
    return;
  }
  box.innerHTML = activas
    .map(
      (p) => `<div class="bl-card">
        <div class="bl-ip">${esc(p.src_ip)}</div>
        <div class="bl-meta"><span>→ ${esc(p.dst_ip)}</span><span>ttl ${p.ttl}s</span></div>
        <div class="bl-meta"><span>riesgo ${p.riesgo}</span><span>${esc(p.categoria)}</span></div>
        <div class="bl-bar"><i style="width:${Math.round((p.riesgo || 0) * 100)}%"></i></div>
      </div>`
    )
    .join("");
}

/* ---------------- tabs ---------------- */
document.querySelectorAll("#tabs .tab").forEach((btn) =>
  btn.addEventListener("click", () => {
    document.querySelectorAll("#tabs .tab").forEach((b) => b.classList.toggle("active", b === btn));
    document.querySelectorAll(".tabpage").forEach((p) => p.classList.toggle("active", p.id === `page-${btn.dataset.tab}`));
    if (btn.dataset.tab === "politicas") loadPoliticas();
    if (btn.dataset.tab === "config") loadConfig();
    if (btn.dataset.tab === "indice") tickIndexer();
  })
);

/* ---------------- controles ---------------- */
async function cmd(body) {
  await post("/api/control", body);
  setTimeout(tickEstado, 400);
}

$("#btnPlay").addEventListener("click", () => cmd({ t: "pausa", v: !state.pausa }));
$("#selVel").addEventListener("change", (e) => cmd({ t: "velocidad", v: Number(e.target.value) }));
$("#btnTodos").addEventListener("click", () => cmd({ t: "todos" }));
$("#btnReiniciar").addEventListener("click", () => { state.lastSeq = 0; $("#feed").innerHTML = ""; cmd({ t: "reiniciar" }); });
$("#btnEvaluar").addEventListener("click", async () => {
  $("#btnEvaluar").textContent = "Evaluando…";
  await post("/api/evaluate", {});
  setTimeout(loadMetricas, 8000);
  setTimeout(() => { $("#btnEvaluar").textContent = "Re-evaluar"; }, 9000);
});
$("#btnResetIdx").addEventListener("click", async () => {
  await post("/api/indexer/reset", {});
  tickIndexer();
});

const SCENARIOS_BTN = ["recon", "ssh_brute", "http_brute", "sqli", "benign", "noise"];
$("#scenarioBtns").innerHTML = SCENARIOS_BTN
  .map((s) => `<button class="btn sm" data-sc="${s}" title="Ejecutar ${esc(ESCENARIOS[s])}">${esc(ESCENARIOS[s].split(" ")[0])}</button>`)
  .join("");
$("#scenarioBtns").addEventListener("click", (ev) => {
  const b = ev.target.closest("button");
  if (b) cmd({ t: "escenario", s: b.dataset.sc });
});

/* ---------------- topología ---------------- */
async function loadTopologia() {
  try {
    const t = await api("/api/topology");
    const nodo = (n, extra = "") =>
      `<div class="node ${extra}"><div class="n-name">${esc(n.nombre)}</div><div class="n-ip">${esc(n.ip)}</div><div class="n-role">${esc(n.rol)}</div></div>`;
    const porSeg = (s) => t.nodos.filter((n) => n.segmento === s);
    $("#topology").innerHTML = `
      <div class="seg ext"><div class="seg-label">Externa</div><div class="seg-nodes">${porSeg("externa").map((n) => nodo(n)).join("")}</div></div>
      <div class="flow-line"><span class="arrow">▸</span> todo el tráfico cruza el gateway</div>
      <div class="seg int"><div class="seg-label">Interna</div><div class="seg-nodes">${porSeg("interna").map((n) => nodo(n)).join("")}</div></div>
      <div class="seg mgt"><div class="seg-label">Gestión</div><div class="seg-nodes">${porSeg("gestion").map((n) => nodo(n, "gw")).join("")}</div></div>`;
  } catch { /* estático de respaldo */ }
}

/* ---------------- métricas ---------------- */
function claseValor(metric, valor) {
  if (valor === null || valor === undefined || !Number.isFinite(Number(valor))) return "";
  const v = Number(valor);
  const lower = /fpr|fp|falsos/i.test(metric);
  if (lower) return v <= 0.01 ? "good" : v >= 0.5 ? "bad" : "warn";
  return v >= 0.9 ? "good" : v <= 0.5 ? "bad" : "warn";
}

async function loadMetricas() {
  try {
    const { resumen, episodes } = await api("/api/metrics");
    const r = resumen || {};
    const prop = r.resumen?.propuesto || r.propuesto || {};
    const base = r.resumen?.baseline || r.baseline || {};

    $("#kpiPrecision").textContent = fmt(prop.precision);
    $("#kpiFpr").textContent = fmt(prop.fpr);
    $("#kpiMttc").textContent = fmt(prop.mttc_medio_s ?? prop.mttc, 2);
    $("#kpiEpisodios").textContent = r.episodios ?? episodes?.length ?? "60";
    $("#kpiEpisodiosSub").textContent = "episodios evaluados";
    $("#kpiPrecisionSub").textContent = `reactivo: ${fmt(base.precision)}`;
    $("#kpiFprSub").textContent = `reactivo: ${fmt(base.fpr)}`;

    const filas = [
      ["Precisión", "precision", prop.precision, base.precision],
      ["Sensibilidad", "sensibilidad", prop.sensibilidad ?? prop.recall, base.sensibilidad ?? base.recall],
      ["F1", "f1", prop.f1, base.f1],
      ["Tasa FP", "fpr", prop.fpr, base.fpr],
      ["MTTC medio (s)", "mttc", prop.mttc_medio_s ?? prop.mttc, base.mttc_medio_s ?? base.mttc],
      ["MTTC máx (s)", "mttc", prop.mttc_max_s, base.mttc_max_s],
      ["Políticas/episodio", "politicas", prop.politicas_medias, base.politicas_medias],
      ["Bloqueos/episodio", "bloqueos", prop.bloqueos_por_episodio, base.bloqueos_por_episodio],
      ["Resueltos", "resueltos", prop.tasa_resolucion, base.tasa_resolucion],
    ];
    $("#compare").innerHTML = `
      <div class="cmp-card"><h3>Esquema propuesto · correlación + riesgo</h3>${filas.map(([k, m, v]) =>
        `<div class="cmp-row"><span class="k">${k}</span><span class="v ${claseValor(m, v)}">${fmt(v, /mttc|politicas|bloqueos|resueltos/i.test(m) ? 2 : 3)}</span></div>`).join("")}</div>
      <div class="cmp-card"><h3>Esquema reactivo · bloqueo inmediato</h3>${filas.map(([k, m, , b]) =>
        `<div class="cmp-row"><span class="k">${k}</span><span class="v ${claseValor(m, b)}">${fmt(b, /mttc|politicas|bloqueos|resueltos/i.test(m) ? 2 : 3)}</span></div>`).join("")}</div>`;

    const porEsc = {};
    (episodes || []).forEach((e) => {
      if (e.scheme !== "propuesto") return;
      const sc = e.scenario || "?";
      porEsc[sc] = (porEsc[sc] || 0) + (Number(e.alerts) || 0);
    });
    const max = Math.max(1, ...Object.values(porEsc));
    $("#scenarioChart").innerHTML = Object.entries(porEsc)
      .map(([sc, n]) => {
        const prom = n / 10;
        return `<div class="bar-col" title="${esc(ESCENARIOS[sc] || sc)}: ${prom.toFixed(1)} alertas/episodio">
          <div class="bar-val">${prom.toFixed(0)}</div>
          <div class="bar" style="height:${Math.max(3, (prom / max) * 78)}%"></div>
          <div class="bar-name">${esc(ESCENARIOS[sc] || sc)}</div>
        </div>`;
      }).join("");

    // resumen del experimento
    const tot = episodes?.length || 0;
    const ataques = (episodes || []).filter((e) => e.scheme === "propuesto" && e.label === "attack");
    const resueltos = ataques.filter((e) => e.resolved === "1" || e.resolved === "True").length;
    const fps = (episodes || []).filter((e) => e.scheme === "propuesto" && (e.fp === "1" || e.fp === "True")).length;
    $("#resumenGrid").innerHTML = [
      ["Episodios totales", tot],
      ["Episodios de ataque", ataques.length],
      ["Ataques contenidos", `${resueltos}/${ataques.length}`],
      ["Falsos positivos", fps],
      ["Alertas totales", (episodes || []).filter((e) => e.scheme === "propuesto").reduce((a, e) => a + (Number(e.alerts) || 0), 0)],
      ["Políticas generadas", (episodes || []).filter((e) => e.scheme === "propuesto").reduce((a, e) => a + (Number(e.policies) || 0), 0)],
    ].map(([k, v]) => `<div class="resumen-item"><span class="k">${k}</span><span class="v">${v}</span></div>`).join("");

    state.results = episodes || [];
    renderTabla();
    $("#footStats").textContent = `${episodes?.length || 0} mediciones · ${Object.keys(porEsc).length} escenarios`;
  } catch { /* reintenta */ }
}

/* ---------------- tabla de episodios ---------------- */
function renderTabla() {
  const rows = state.results.filter((e) => e.scheme === state.scheme);
  const tbody = $("#episodeTable tbody");
  tbody.innerHTML = rows
    .map((e) => {
      const label = e.label || "";
      let pill = '<span class="pill info">—</span>';
      if (label === "attack") {
        pill = e.resolved === "1" || e.resolved === "True"
          ? '<span class="pill ok">contenido</span>'
          : '<span class="pill bad">sin contener</span>';
      } else {
        pill = e.fp === "1" || e.fp === "True"
          ? '<span class="pill bad">falso positivo</span>'
          : '<span class="pill ok">correcto</span>';
      }
      const mttc = e.mttc_s && e.mttc_s !== "" ? `${Number(e.mttc_s).toFixed(2)}s` : "—";
      return `<tr data-ep="${esc(e.episode)}">
        <td class="mono">${esc(e.episode)}</td>
        <td>${esc(ESCENARIOS[e.scenario] || e.scenario)}</td>
        <td><span class="pill ${label === "attack" ? "warn" : "info"}">${esc(label)}</span></td>
        <td class="mono">${esc(e.alerts)}</td>
        <td class="mono">${esc(e.policies)}</td>
        <td class="mono">${mttc}</td>
        <td>${pill}</td>
        <td><button class="btn sm run" data-ep="${esc(e.episode)}" title="Ejecutar ahora">ejecutar</button></td>
      </tr>`;
    })
    .join("");

  tbody.querySelectorAll("tr").forEach((tr) =>
    tr.addEventListener("click", (ev) => {
      if (ev.target.closest(".run")) return;
      tbody.querySelectorAll("tr").forEach((x) => x.classList.remove("selected"));
      tr.classList.add("selected");
      cargarAlertas(tr.dataset.ep);
    })
  );
  tbody.querySelectorAll(".run").forEach((b) =>
    b.addEventListener("click", (ev) => {
      ev.stopPropagation();
      cmd({ t: "episodio", id: b.dataset.ep });
      document.querySelector('#tabs .tab[data-tab="live"]').click();
    })
  );
}

$("#schemeToggle").addEventListener("click", (ev) => {
  const btn = ev.target.closest("button");
  if (!btn) return;
  state.scheme = btn.dataset.scheme;
  document.querySelectorAll("#schemeToggle button").forEach((b) => b.classList.toggle("active", b === btn));
  renderTabla();
});

async function cargarAlertas(ep) {
  $("#alertEpTag").textContent = ep;
  const tbody = $("#alertTable tbody");
  tbody.innerHTML = '<tr><td colspan="6" class="empty-row">cargando…</td></tr>';
  try {
    const { alerts } = await api(`/api/alerts?episode=${encodeURIComponent(ep)}`);
    tbody.innerHTML = alerts
      .map(
        (a) => `<tr>
          <td class="mono">${fmtHora(a.timestamp)}</td>
          <td class="mono"><span class="ip">${esc(a.src_ip)}:${a.src_port}</span></td>
          <td class="mono">${esc(a.dst_ip)}:${a.dst_port}</td>
          <td>${esc(a.msg)}</td>
          <td><span class="pill ${a.prioridad <= 2 ? "warn" : "info"}">${esc(a.categoria)}</span></td>
          <td class="mono">${esc(a.prioridad)}</td>
        </tr>`
      )
      .join("");
  } catch {
    tbody.innerHTML = '<tr><td colspan="6" class="empty-row">sin datos</td></tr>';
  }
}

/* ---------------- políticas ---------------- */
async function loadPoliticas() {
  try {
    const { aplicadas, expiradas, historico } = await api("/api/policies");
    const filas = [];
    aplicadas.forEach((p) => filas.push({ ...p, _estado: '<span class="pill ok">aplicada</span>' }));
    expiradas.forEach((p) => filas.push({ ...p, _estado: '<span class="pill info">expirada</span>' }));
    historico.slice(-60).reverse().forEach((p) =>
      filas.push({ ...p, _estado: p.aplicada ? '<span class="pill ok">aplicada</span>' : '<span class="pill bad">error</span>' })
    );
    const tbody = $("#polTable tbody");
    if (!filas.length) {
      tbody.innerHTML = '<tr><td colspan="9" class="empty-row">sin políticas registradas</td></tr>';
      return;
    }
    tbody.innerHTML = filas
      .map(
        (p) => `<tr>
          <td class="mono">${esc(p.policy_id || "—")}</td>
          <td class="mono"><span class="ip">${esc(p.src_ip)}</span></td>
          <td class="mono">${esc(p.dst_ip)}</td>
          <td class="mono">${fmt(p.riesgo)}</td>
          <td>${esc(p.categoria || "—")}</td>
          <td class="mono">${esc(p.ttl ?? "—")}s</td>
          <td class="mono">${fmtFecha(p.expira_sim || p.timestamp)}</td>
          <td class="mono">${esc(p.episode || "—")}</td>
          <td>${p._estado}</td>
        </tr>`
      )
      .join("");
  } catch { /* sin datos aún */ }
}

/* ---------------- índice ---------------- */
$("#btnBuscar").addEventListener("click", buscarIndice);
["qSrc", "qSid", "qCat", "qTexto"].forEach((id) =>
  $("#" + id).addEventListener("keydown", (e) => e.key === "Enter" && buscarIndice())
);

async function buscarIndice() {
  const params = new URLSearchParams();
  const src = $("#qSrc").value.trim();
  const sid = $("#qSid").value.trim();
  const cat = $("#qCat").value.trim();
  const q = $("#qTexto").value.trim();
  if (src) params.set("src", src);
  if (sid) params.set("sid", sid);
  if (cat) params.set("categoria", cat);
  if (q) params.set("q", q);
  params.set("limit", "300");
  const tbody = $("#idxTable tbody");
  tbody.innerHTML = '<tr><td colspan="7" class="empty-row">buscando…</td></tr>';
  try {
    const d = await api(`/api/indexer/search?${params}`);
    if (!d.ok) {
      tbody.innerHTML = `<tr><td colspan="7" class="empty-row">índice no responde: ${esc(d.error || "")}</td></tr>`;
      return;
    }
    $("#idxTag").textContent = `${d.total} en índice · ${d.devueltas} mostradas`;
    tbody.innerHTML = d.hits
      .map(
        (a) => `<tr>
          <td class="mono">${fmtHora(a.timestamp)}</td>
          <td class="mono"><span class="ip">${esc(a.src_ip)}:${a.src_port ?? ""}</span></td>
          <td class="mono">${esc(a.dst_ip)}:${a.dst_port ?? ""}</td>
          <td class="mono">${esc(a.sid)}</td>
          <td>${esc(a.msg)}</td>
          <td><span class="pill ${a.prioridad <= 2 ? "warn" : "info"}">${esc(a.categoria)}</span></td>
          <td class="mono">${esc(a.prioridad)}</td>
        </tr>`
      )
      .join("") || '<tr><td colspan="7" class="empty-row">sin resultados</td></tr>';
  } catch {
    tbody.innerHTML = '<tr><td colspan="7" class="empty-row">error de consulta</td></tr>';
  }
}

/* ---------------- parámetros ---------------- */
async function loadConfig() {
  try {
    const cfg = await api("/api/config");
    state.config = cfg;
    const tbody = $("#cfgTable tbody");
    const filas = PARAMETROS.map(([k, nombre, desc]) => [
      nombre, k, cfg[k], desc,
    ]);
    const pesos = cfg.pesos || {};
    filas.push(["Peso severidad", "pesos.severidad", pesos.severidad, "w_s en R = ws·S + wc·C + wa·A"]);
    filas.push(["Peso confianza", "pesos.confianza", pesos.confianza, "w_c en la función de riesgo"]);
    filas.push(["Peso activo", "pesos.activo", pesos.activo, "w_a en la función de riesgo"]);
    const umbCat = cfg.umbral_por_categoria || {};
    filas.push(["Umbral por categoría", "umbral_por_categoria", JSON.stringify(umbCat), "alertas mínimas según categoría"]);
    const critic = cfg.criticidad_activos || {};
    filas.push(["Criticidad de activos", "criticidad_activos", JSON.stringify(critic), "A en la función de riesgo"]);
    tbody.innerHTML = filas
      .map(
        ([nombre, k, v, desc]) => `<tr>
          <td>${esc(nombre)}</td>
          <td class="mono" style="color:var(--cyan)">${esc(k)}</td>
          <td class="mono">${esc(typeof v === "object" ? JSON.stringify(v) : v)}</td>
          <td style="color:var(--muted)">${esc(desc)}</td>
        </tr>`
      )
      .join("");
  } catch { /* sin config */ }
}

/* ---------------- arranque ---------------- */
loadTopologia();
loadMetricas();
tickIndexer();
setInterval(tickEstado, 900);
setInterval(tickFeed, 900);
setInterval(tickIndexer, 10000);
setInterval(loadMetricas, 15000);
if (document.querySelector('#page-politicas').classList.contains("active")) loadPoliticas();
tickEstado();
tickFeed();
