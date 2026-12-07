/* Dashboard del laboratorio — polling a /api/* */
"use strict";

const $ = (s) => document.querySelector(s);
const state = { scheme: "propuesto", lastSeq: 0, episodes: [], results: [] };

const ESCENARIOS = {
  recon: "Reconocimiento",
  ssh_brute: "Fuerza bruta SSH",
  http_brute: "Fuerza bruta HTTP",
  sqli: "Inyección SQL",
  benign: "Tráfico benigno",
  noise: "Ruido distribuido",
};

async function api(path) {
  const r = await fetch(path, { cache: "no-store" });
  if (!r.ok) throw new Error(path);
  return r.json();
}

/* ---------------- reloj y estado ---------------- */
setInterval(() => {
  $("#clock").textContent = new Date().toLocaleTimeString("es-CO", { hour12: false });
}, 1000);

async function tickEstado() {
  try {
    const s = await api("/api/state");
    const pill = $("#statusPill");
    const live = s.corriendo;
    pill.classList.toggle("live", live);
    $("#statusText").textContent = live
      ? `en vivo · ${s.episodio_actual || "entre episodios"}`
      : "detenido";
    $("#kpiAlertas").textContent = (s.alertas_vistas || 0).toLocaleString("es-CO");
    $("#kpiPoliticas").textContent = (s.politicas_activas || []).length;
    renderBlocklist(s.politicas_activas || []);
    $("#liveTag").textContent = live
      ? `episodio ${s.episodios_completados}/${s.total_episodios} · ${Math.round((s.velocidad || 1) * 100) / 100}x`
      : "detenido";
  } catch {
    $("#statusPill").classList.remove("live");
    $("#statusText").textContent = "sin conexión";
  }
}

/* ---------------- feed en vivo ---------------- */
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
};

function fmtHora(iso) {
  if (!iso) return "--:--:--";
  const d = new Date(iso);
  return d.toLocaleTimeString("es-CO", { hour12: false });
}

function esc(s) {
  return String(s ?? "").replace(/[&<>"]/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;" }[c]));
}

function renderEvento(ev) {
  const [tag, cls] = TAGS[ev.tipo] || [ev.tipo, "info"];
  const d = ev.datos || {};
  let msg = "";
  switch (ev.tipo) {
    case "feed_inicio":
      msg = `replay iniciado · ${d.episodios} episodios · velocidad ${d.velocidad}x`;
      break;
    case "feed_vuelta":
      msg = `vuelta completa · ${d.episodios} episodios procesados`;
      break;
    case "episodio_inicio":
      msg = `<span class="ip">${esc(d.id)}</span> · ${esc(ESCENARIOS[d.scenario] || d.scenario)} · ${esc(d.label)} · ${d.n_alertas} alertas`;
      break;
    case "episodio_fin":
      msg = `<span class="ip">${esc(d.id)}</span> · ${d.politicas} políticas · bloqueadas: ${esc((d.bloqueadas || []).join(", ") || "ninguna")}`;
      break;
    case "alertas":
      msg = `+${d.nuevas} alertas (total ${d.total})`;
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
    const { eventos } = await api("/api/feed?limit=120");
    const feed = $("#feed");
    const nuevos = eventos.filter((e) => e.seq > state.lastSeq);
    if (nuevos.length) {
      state.lastSeq = Math.max(...eventos.map((e) => e.seq));
      for (const ev of nuevos.slice(-60)) feed.appendChild(renderEvento(ev));
      while (feed.children.length > 140) feed.removeChild(feed.firstChild);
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

/* ---------------- métricas y comparación ---------------- */
function fmt(v, digits = 3) {
  if (v === null || v === undefined || v === "") return "—";
  const n = Number(v);
  return Number.isFinite(n) ? n.toFixed(digits) : "—";
}

function claseValor(metric, valor) {
  // Para FPR menor es mejor; para el resto (P, R, F1) mayor es mejor.
  if (metric === "fpr") return valor <= 0.01 ? "good" : valor >= 0.5 ? "bad" : "warn";
  return valor >= 0.9 ? "good" : valor <= 0.5 ? "bad" : "warn";
}

async function loadMetricas() {
  try {
    const { resumen, episodes } = await api("/api/metrics");
    const r = resumen || {};
    const prop = r.resumen?.propuesto || r.propuesto || {};
    const base = r.resumen?.baseline || r.baseline || {};

    $("#kpiPrecision").textContent = fmt(prop.precision ?? prop.precision);
    $("#kpiFpr").textContent = fmt(prop.fpr);
    $("#kpiMttc").textContent = fmt(prop.mttc_medio_s ?? prop.mttc, 2);
    $("#kpiEpisodios").textContent = r.episodios ?? episodes?.length ?? "60";
    $("#kpiEpisodiosSub").textContent = "episodios evaluados";
    $("#kpiPrecisionSub").textContent = "esquema propuesto";
    $("#kpiFprSub").textContent = "esquema propuesto";

    const filas = [
      ["Precisión", prop.precision, base.precision],
      ["Sensibilidad", prop.sensibilidad ?? prop.recall, base.sensibilidad ?? base.recall],
      ["F1", prop.f1, base.f1],
      ["Tasa FP", prop.fpr, base.fpr],
      ["MTTC medio (s)", prop.mttc_medio_s ?? prop.mttc, base.mttc_medio_s ?? base.mttc],
      ["Políticas/episodio", prop.politicas_medias, base.politicas_medias],
    ];
    $("#compare").innerHTML = `
      <div class="cmp-card"><h3>Esquema propuesto · correlación + riesgo</h3>${filas.map(([k, v]) =>
        `<div class="cmp-row"><span class="k">${k}</span><span class="v ${claseValor(k, Number(v))}">${fmt(v, k.includes("MTTC") || k.includes("Políticas") ? 2 : 3)}</span></div>`).join("")}</div>
      <div class="cmp-card"><h3>Esquema reactivo · bloqueo inmediato</h3>${filas.map(([k, v, b]) =>
        `<div class="cmp-row"><span class="k">${k}</span><span class="v ${claseValor(k, Number(b))}">${fmt(b, k.includes("MTTC") || k.includes("Políticas") ? 2 : 3)}</span></div>`).join("")}</div>`;

    // gráfica de alertas por escenario (filas del esquema propuesto)
    const porEsc = {};
    (episodes || []).forEach((e) => {
      if (e.scheme !== "propuesto") return;
      const sc = e.scenario || "?";
      porEsc[sc] = (porEsc[sc] || 0) + (Number(e.alerts) || 0);
    });
    const max = Math.max(1, ...Object.values(porEsc));
    $("#scenarioChart").innerHTML = Object.entries(porEsc)
      .map(([sc, n]) => {
        const reps = 10;
        const prom = n / reps;
        return `<div class="bar-col" title="${esc(ESCENARIOS[sc] || sc)}: ${prom.toFixed(1)} alertas/episodio">
          <div class="bar-val">${prom.toFixed(0)}</div>
          <div class="bar" style="height:${Math.max(3, (prom / max) * 78)}%"></div>
          <div class="bar-name">${esc(ESCENARIOS[sc] || sc)}</div>
        </div>`;
      }).join("");

    state.results = episodes || [];
    renderTabla();
    $("#footStats").textContent = `${episodes?.length || 0} mediciones · ${Object.keys(porEsc).length} escenarios`;
  } catch { /* reintenta en el próximo ciclo */ }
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
        <td class="mono">${esc(e.alerts)}</td>
        <td class="mono">${esc(e.policies)}</td>
        <td>${pill} <span class="mono" style="color:var(--faint);font-size:10px">${mttc}</span></td>
      </tr>`;
    })
    .join("");
  $("#episodeCount").textContent = `${rows.length} episodios · ${state.scheme}`;

  tbody.querySelectorAll("tr").forEach((tr) =>
    tr.addEventListener("click", () => {
      tbody.querySelectorAll("tr").forEach((x) => x.classList.remove("selected"));
      tr.classList.add("selected");
      cargarAlertas(tr.dataset.ep);
    })
  );
}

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

/* ---------------- arranque ---------------- */
$("#schemeToggle").addEventListener("click", (ev) => {
  const btn = ev.target.closest("button");
  if (!btn) return;
  state.scheme = btn.dataset.scheme;
  document.querySelectorAll("#schemeToggle button").forEach((b) => b.classList.toggle("active", b === btn));
  renderTabla();
});

loadTopologia();
loadMetricas();
setInterval(tickEstado, 900);
setInterval(tickFeed, 900);
setInterval(loadMetricas, 15000);
tickEstado();
tickFeed();
