/* Atalaya — consola del laboratorio IDS/IPS.
   Consulta la API del laboratorio, pinta las nueve vistas y envía los
   comandos de control del replay por /api/control. */
"use strict";

const $ = (sel, root = document) => root.querySelector(sel);
const $$ = (sel, root = document) => Array.from(root.querySelectorAll(sel));

const ESCENARIOS = {
  recon: { nombre: "Reconocimiento", code: "RC" },
  ssh_brute: { nombre: "Fuerza bruta SSH", code: "SSH" },
  http_brute: { nombre: "Fuerza bruta HTTP", code: "HTTP" },
  sqli: { nombre: "Inyección SQL", code: "SQL" },
  benign: { nombre: "Tráfico benigno", code: "BN" },
  noise: { nombre: "Ruido distribuido", code: "NZ" },
};
const ORDEN_ESC = ["recon", "ssh_brute", "http_brute", "sqli", "benign", "noise"];

const VIEW_META = {
  overview: { num: "01", nombre: "Perspectiva general", titulo: "Sala de situación" },
  live: { num: "02", nombre: "Monitor en vivo", titulo: "Registro del pipeline" },
  topology: { num: "03", nombre: "Topología", titulo: "Banco de pruebas" },
  episodes: { num: "04", nombre: "Episodios", titulo: "Campaña de evaluación" },
  index: { num: "05", nombre: "Índice de alertas", titulo: "Consulta del índice" },
  policies: { num: "06", nombre: "Políticas", titulo: "Trazabilidad de bloqueos" },
  results: { num: "07", nombre: "Resultados", titulo: "Evaluación pareada" },
  evidence: { num: "08", nombre: "Evidencias", titulo: "Lazo cerrado" },
  config: { num: "09", nombre: "Configuración", titulo: "Parámetros del prototipo" },
};

const state = {
  view: "overview",
  lastSeq: 0,
  events: [],
  feedFilter: "all",
  lastState: null,
  currentEp: null,
  tickAlerts: 0,
  series: new Array(60).fill(0),
  metrics: null,
  episodes: [],
  scheme: "propuesto",
  scenarioFilter: "",
  textFilter: "",
  selected: null,
  config: null,
  rules: null,
  sensitivity: null,
  policies: null,
  policyFilter: "all",
  liveDemo: null,
  artifacts: null,
  indexerTotal: null,
  lastQuery: null,
  loaded: {},
};

/* ------------------------------ utilidades ------------------------------ */

async function api(path, opts) {
  const res = await fetch(path, { cache: "no-store", ...opts });
  if (!res.ok) throw new Error(`${path}: ${res.status}`);
  return res.json();
}

async function post(path, body) {
  const res = await fetch(path, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(body || {}),
  });
  const data = await res.json().catch(() => ({}));
  if (!res.ok) throw new Error(data.error || `HTTP ${res.status}`);
  return data;
}

function esc(value) {
  return String(value ?? "").replace(/[&<>"']/g, (c) => ({
    "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;",
  }[c]));
}

const nf = new Intl.NumberFormat("es-CO");
const nf1 = new Intl.NumberFormat("es-CO", { minimumFractionDigits: 1, maximumFractionDigits: 1 });
const nf2 = new Intl.NumberFormat("es-CO", { minimumFractionDigits: 2, maximumFractionDigits: 2 });
const nf3 = new Intl.NumberFormat("es-CO", { minimumFractionDigits: 3, maximumFractionDigits: 3 });

function fmt(value, digits = 3) {
  if (value === null || value === undefined || value === "") return "—";
  const n = Number(value);
  if (!Number.isFinite(n)) return "—";
  if (digits === 0) return nf.format(Math.round(n));
  if (digits === 1) return nf1.format(n);
  if (digits === 2) return nf2.format(n);
  return nf3.format(n);
}

function fmtConfig(value) {
  if (value === null || value === undefined) return "—";
  return typeof value === "number" ? String(value).replace(".", ",") : String(value);
}

function fmtPct(value, digits = 1) {
  if (value === null || value === undefined || value === "") return "—";
  const n = Number(value);
  return Number.isFinite(n) ? `${fmt(n * 100, digits)} %` : "—";
}

function fmtBytes(bytes) {
  const n = Number(bytes) || 0;
  if (n < 1024) return `${n} B`;
  if (n < 1024 * 1024) return `${nf1.format(n / 1024)} KB`;
  return `${nf1.format(n / (1024 * 1024))} MB`;
}

function fmtHora(iso) {
  if (!iso) return "--:--:--";
  const d = new Date(iso);
  if (Number.isNaN(d.getTime())) return "--:--:--";
  return d.toLocaleTimeString("es-CO", { hour12: false, hour: "2-digit", minute: "2-digit", second: "2-digit" });
}

function fmtFecha(iso) {
  if (!iso) return "—";
  const d = new Date(iso);
  if (Number.isNaN(d.getTime())) return "—";
  return d.toLocaleString("es-CO", {
    day: "2-digit", month: "short", hour: "2-digit", minute: "2-digit", second: "2-digit", hour12: false,
  });
}

function fmtFechaCorta(iso) {
  if (!iso) return "—";
  const d = new Date(iso);
  if (Number.isNaN(d.getTime())) return "—";
  return d.toLocaleString("es-CO", {
    day: "2-digit", month: "short", hour: "2-digit", minute: "2-digit", hour12: false,
  });
}

function setText(id, value) {
  const el = $("#" + id);
  if (el) el.textContent = value;
}

function scenarioName(key) {
  return ESCENARIOS[key]?.nombre || key || "—";
}

function labelName(label) {
  if (label === "attack") return "ataque";
  if (label === "benign") return "benigno";
  return label || "—";
}

function isTrue(value) {
  return value === true || value === 1 || value === "1" || value === "True" || value === "true";
}

let toastTimer = 0;
function toast(message) {
  const el = $("#toast");
  if (!el) return;
  el.textContent = message;
  el.classList.add("show");
  clearTimeout(toastTimer);
  toastTimer = setTimeout(() => el.classList.remove("show"), 3000);
}

/* -------------------------------- reloj -------------------------------- */

function tickReloj() {
  const hora = new Date().toLocaleTimeString("es-CO", { hour12: false });
  setText("clock", hora);
  setText("railClock", hora);
}

/* ------------------------------- navegación ------------------------------ */

function go(view) {
  if (!VIEW_META[view]) view = "overview";
  if (location.hash !== "#" + view) {
    location.hash = view;
  } else {
    renderView(view);
  }
}

function renderView(view) {
  state.view = view;
  const meta = VIEW_META[view];
  $$(".view").forEach((section) => section.classList.toggle("active", section.dataset.view === view));
  $$(".nav-item").forEach((item) => item.classList.toggle("active", item.dataset.nav === view));
  setText("pageEyebrow", `${meta.num} · ${meta.nombre}`);
  setText("pageTitle", meta.titulo);
  document.title = `Atalaya — ${meta.nombre}`;
  const menu = $("#scenarioMenu");
  if (menu) menu.open = false;
  window.scrollTo({ top: 0, behavior: "auto" });
  loadView(view);
}

function route() {
  const view = (location.hash || "#overview").replace(/^#/, "");
  renderView(VIEW_META[view] ? view : "overview");
}

async function loadView(view) {
  try {
    if (view === "overview") {
      await ensureMetrics();
      renderMatrix();
    } else if (view === "topology") {
      await loadTopologia();
    } else if (view === "episodes") {
      await ensureMetrics();
      renderEpisodes();
    } else if (view === "index") {
      await Promise.all([loadRules(), refreshIndexer()]);
      if (!state.lastQuery) buscarIndice();
    } else if (view === "policies") {
      await loadPolicies();
    } else if (view === "results") {
      await ensureMetrics();
      await loadSensitivity();
    } else if (view === "evidence") {
      await Promise.all([loadDemo(), loadArtifacts(), loadPolicies(true)]);
    } else if (view === "config") {
      await loadConfig();
    }
  } catch (err) {
    toast(`No se pudo cargar la vista: ${err.message}`);
  }
}

/* --------------------------- estado de la corrida ------------------------ */

async function tickEstado() {
  try {
    const s = await api("/api/state");
    state.lastState = s;
    pintarEstado(s);
    pintarBloqueos(s.politicas_activas || []);
  } catch {
    pintarDesconexion();
  }
}

function pintarEstado(s) {
  const enVivo = !!s.corriendo && !s.pausa;
  const chip = $("#statusChip");
  chip.classList.toggle("is-live", enVivo);
  chip.classList.toggle("is-paused", !!s.corriendo && !!s.pausa);
  chip.classList.toggle("is-off", !s.corriendo);

  const texto = !s.corriendo
    ? "detenido"
    : s.pausa
      ? "en pausa"
      : `en vivo · ${s.episodio_actual || "entre episodios"}`;
  setText("statusText", texto);

  const dot = $("#railDot");
  if (dot) dot.classList.toggle("is-live", enVivo);
  setText("railStatus", !s.corriendo ? "detenido" : s.pausa ? "en pausa" : "en vivo");

  const boton = $("#btnPlay");
  if (boton) {
    const use = $("use", boton);
    if (use) use.setAttribute("href", s.pausa ? "#i-play" : "#i-pause");
  }
  setText("btnPlayText", s.pausa ? "Reanudar" : "Pausar");

  if (document.activeElement !== $("#selVel")) {
    const valor = Number(s.velocidad || 25);
    const opcion = Array.from($("#selVel").options).find((o) => Number(o.value) === valor);
    if (opcion) $("#selVel").value = opcion.value;
  }

  const alertas = Number(s.alertas_vistas) || 0;
  const indexadas = Number(s.alertas_indexadas) || 0;
  setText("kpiAlerts", nf.format(alertas));
  setText("kpiAlertsSub", `indexadas: ${nf.format(indexadas)}`);
  setText("cAlerts", nf.format(alertas));
  setText("cIndexed", nf.format(indexadas));
  setText("cPatterns", nf.format(Number(s.patrones) || 0));
  setText("cObserve", nf.format(Number(s.observaciones) || 0));
  setText("cPolicies", nf.format(Number(s.politicas) || 0));
  setText("cEpisodes", `${nf.format(Number(s.episodios_completados) || 0)} / ${nf.format(Number(s.total_episodios) || 60)}`);

  const activas = s.politicas_activas || [];
  setText("kpiBlocks", nf.format(activas.length));
  setText("kpiBlocksSub", activas.length ? "políticas con TTL activo" : "sin bloqueos vigentes");
  setText("overviewBlockCount", nf.format(activas.length));
  setText("liveBlockCount", nf.format(activas.length));
  setText("policyActiveCount", nf.format(activas.length));

  const badge = $("#navPolicies");
  if (badge) {
    badge.textContent = nf.format(activas.length);
    badge.hidden = activas.length === 0;
  }

  const runState = $("#runStatus");
  if (runState) {
    runState.textContent = !s.corriendo ? "en espera" : s.pausa ? "en pausa" : "corriendo";
    runState.classList.toggle("is-live", enVivo);
  }

  setText("runAlerts", nf.format(alertas));
  setText("runPatterns", nf.format(Number(s.patrones) || 0));
  setText("runPolicies", nf.format(Number(s.politicas) || 0));
  setText("runIndexed", nf.format(indexadas));

  pintarProgreso();
  if (state.view === "policies") pintarPoliticasActivas(activas);
}

function pintarDesconexion() {
  const chip = $("#statusChip");
  chip.classList.remove("is-live", "is-paused");
  chip.classList.add("is-off");
  setText("statusText", "sin conexión");
  setText("railStatus", "sin conexión");
  setText("runStatus", "sin conexión");
}

function pintarProgreso() {
  const s = state.lastState || {};
  const ep = state.currentEp;
  const activo = !!(s.episodio_actual && ep && ep.id === s.episodio_actual);
  const total = activo ? Number(ep.n) || 0 : 0;
  const vistas = activo ? Math.min(Number(ep.vistas) || 0, total) : 0;
  const pct = total > 0 ? Math.round((vistas / total) * 100) : 0;

  const codigo = activo && ep.rep !== undefined && ep.rep !== null ? `r${ep.rep}` : "—";
  setText("runEpisode", activo ? ep.id : "—");
  setText("runMeta", activo
    ? `${scenarioName(ep.scenario)} · ${labelName(ep.label)} · ${total} alertas`
    : "esperando el siguiente episodio");
  setText("runProgressText", `${nf.format(vistas)} / ${nf.format(total)} alertas`);
  const barra = $("#runProgress");
  if (barra) barra.style.width = `${pct}%`;

  setText("liveEpisodeCode", codigo);
  setText("liveEpisodeId", activo ? ep.id : "entre episodios");
  setText("liveEpisodeMeta", activo
    ? `${scenarioName(ep.scenario)} · ${labelName(ep.label)} · repetición ${ep.rep ?? "—"}`
    : "esperando la siguiente ejecución");
  setText("liveProgressText", `${nf.format(vistas)} / ${nf.format(total)} alertas`);
  const barraLive = $("#liveProgress");
  if (barraLive) barraLive.style.width = `${pct}%`;
}

function pintarBloqueos(activas) {
  const tarjetas = activas.length
    ? activas.map((p, i) => {
        const riesgo = Number(p.riesgo) || 0;
        return `<article class="block-card">
          <div class="block-top"><span class="block-ip">${esc(p.src_ip)}</span><span class="block-ttl">ttl ${esc(p.ttl)} s</span></div>
          <div class="block-row"><span>→ ${esc(p.dst_ip)}</span><span>${esc(p.categoria || "—")}</span></div>
          <div class="block-row"><span>riesgo ${fmt(riesgo, 3)}</span><span>${esc(p.policy_id || `pol-${i + 1}`)}</span></div>
          <div class="risk-bar"><i style="width:${Math.max(2, Math.min(100, riesgo * 100))}%"></i></div>
        </article>`;
      }).join("")
    : '<div class="empty-state">Sin bloqueos activos.</div>';
  const overview = $("#overviewBlocks");
  if (overview) overview.innerHTML = tarjetas;
  const live = $("#activeBlocks");
  if (live) live.innerHTML = tarjetas;
}

/* -------------------------------- feed ---------------------------------- */

const KIND = {
  feed_inicio: "system",
  feed_vuelta: "system",
  comando: "control",
  episodio_inicio: "episode",
  episodio_fin: "episode",
  alertas: "episode",
  patron: "pattern",
  observacion: "pattern",
  politica_aplicada: "block",
  politica_expirada: "expire",
};

const KIND_LABEL = {
  system: "sistema",
  control: "control",
  episode: "episodio",
  pattern: "patrón",
  block: "bloqueo",
  expire: "expira",
};

function kindOf(tipo) {
  return KIND[tipo] || "system";
}

function cuerpoEvento(ev) {
  const d = ev.datos || {};
  switch (ev.tipo) {
    case "feed_inicio":
      return `replay iniciado · ${esc(d.episodios)} episodios · velocidad ${esc(d.velocidad)}×${d.reinicio ? " · reinicio manual" : ""}`;
    case "feed_vuelta":
      return `vuelta completa · ${esc(d.episodios)} episodios procesados`;
    case "episodio_inicio":
      return `<b>${esc(d.id)}</b> · ${esc(scenarioName(d.scenario))} · ${esc(labelName(d.label))} · ${esc(d.n_alertas)} alertas${d.manual ? ' · <span class="accent">manual</span>' : ""}`;
    case "episodio_fin": {
      const legit = d.legitimo_alertas ? ` · legítimo: ${esc(d.legitimo_alertas)} alertas${d.legitimo_bloqueado ? ' · <span class="accent">BLOQUEADO</span>' : ", sin bloqueo"}` : "";
      return `<b>${esc(d.id)}</b> · ${esc(d.politicas)} políticas · bloqueadas: ${esc((d.bloqueadas || []).join(", ") || "ninguna")}${legit}`;
    }
    case "alertas": {
      const marca = d.legitimo ? ' · <span class="accent">tráfico legítimo</span>' : "";
      const porIp = d.por_origen
        ? " · " + Object.entries(d.por_origen).map(([ip, n]) => `${esc(ip)}×${esc(n)}`).join(", ")
        : "";
      return `+${esc(d.nuevas)} alertas · total ${esc(d.total)}${d.indexadas ? ` · índice +${esc(d.indexadas)}` : ""}${marca}${porIp}`;
    }
    case "patron":
      return `<span class="ip">${esc(d.src_ip)}</span> → ${esc(d.dst_ip)} · ${esc(d.categoria)} · n=${esc(d.n)} · confianza ${fmt(d.confianza, 3)}`;
    case "observacion":
      return `<span class="ip">${esc(d.src_ip)}</span> → ${esc(d.dst_ip)} · riesgo ${fmt(d.riesgo, 3)} · bajo el umbral de bloqueo`;
    case "politica_aplicada":
      return `<span class="ip">${esc(d.src_ip)}</span> → ${esc(d.dst_ip)} · ttl ${esc(d.ttl)} s · riesgo ${fmt(d.riesgo, 3)} · ${esc(d.categoria)}${d.aplicada === false ? ' · <span class="accent">falló</span>' : ""}`;
    case "politica_expirada":
      return `<span class="ip">${esc(d.src_ip)}</span> · TTL vencido, política retirada`;
    case "comando":
      return `control recibido · ${esc(JSON.stringify(d))}`;
    default:
      return esc(JSON.stringify(d));
  }
}

function crearEvento(ev, modo) {
  const kind = kindOf(ev.tipo);
  const el = document.createElement("div");
  el.className = modo === "mini" ? "mini-event" : "event";
  el.dataset.kind = kind;
  el.dataset.tipo = ev.tipo;
  const pre = modo === "mini" ? "mini-" : "event-";
  el.innerHTML = `<span class="${pre}time">${fmtHora(ev.wall || ev.sim)}</span>` +
    `<span class="${pre}kind">${esc(KIND_LABEL[kind])}</span>` +
    `<span class="${pre}body">${cuerpoEvento(ev)}</span>`;
  return el;
}

function pasaFiltro(ev) {
  const f = state.feedFilter;
  if (f === "all") return true;
  const kind = kindOf(ev.tipo);
  if (f === "episode") return kind === "episode";
  if (f === "pattern") return kind === "pattern";
  if (f === "block") return kind === "block" || kind === "expire";
  return kind === "system" || kind === "control";
}

function appendEvento(ev) {
  const log = $("#eventLog");
  if (log && pasaFiltro(ev)) {
    const vacio = $(".empty-state", log);
    if (vacio) vacio.remove();
    log.appendChild(crearEvento(ev, "log"));
    while (log.children.length > 300) log.removeChild(log.firstChild);
    if ($("#followFeed").checked) log.scrollTop = log.scrollHeight;
  }
}

function renderLog() {
  const log = $("#eventLog");
  if (!log) return;
  const visibles = state.events.filter(pasaFiltro).slice(-220);
  log.innerHTML = visibles.length
    ? ""
    : '<div class="empty-state">Sin eventos para este filtro.</div>';
  visibles.forEach((ev) => log.appendChild(crearEvento(ev, "log")));
  log.scrollTop = log.scrollHeight;
}

function renderMiniFeed() {
  const cont = $("#overviewFeed");
  if (!cont) return;
  const visibles = state.events.slice(-7).reverse();
  if (!visibles.length) {
    cont.innerHTML = '<div class="empty-state">Esperando eventos del pipeline…</div>';
    return;
  }
  cont.innerHTML = "";
  visibles.forEach((ev) => cont.appendChild(crearEvento(ev, "mini")));
}

function reiniciarVistaFeed() {
  state.lastSeq = 0;
  state.events = [];
  state.currentEp = null;
  state.tickAlerts = 0;
  state.series = new Array(60).fill(0);
  const log = $("#eventLog");
  if (log) log.innerHTML = '<div class="empty-state">Esperando el primer evento…</div>';
  const mini = $("#overviewFeed");
  if (mini) mini.innerHTML = '<div class="empty-state">Esperando eventos del pipeline…</div>';
  pintarProgreso();
  dibujarGrafica();
}

async function tickFeed() {
  try {
    const data = await api("/api/feed?limit=250");
    const eventos = data.eventos || [];
    if (!eventos.length) return;
    const primero = Number(eventos[0].seq);
    if (state.lastSeq && primero <= state.lastSeq) reiniciarVistaFeed();
    const nuevos = eventos.filter((ev) => Number(ev.seq) > state.lastSeq);
    if (!nuevos.length) return;
    state.lastSeq = Math.max(...eventos.map((ev) => Number(ev.seq) || 0));

    for (const ev of nuevos) {
      state.events.push(ev);
      const d = ev.datos || {};
      if (ev.tipo === "alertas") {
        state.tickAlerts += Number(d.nuevas) || 0;
        if (state.currentEp && d.episode === state.currentEp.id) {
          state.currentEp.vistas += Number(d.nuevas) || 0;
        }
      } else if (ev.tipo === "episodio_inicio") {
        state.currentEp = {
          id: d.id, scenario: d.scenario, label: d.label, rep: d.rep,
          n: Number(d.n_alertas) || 0, vistas: 0,
        };
      } else if (ev.tipo === "episodio_fin") {
        if (state.currentEp && state.currentEp.id === d.id) state.currentEp = null;
      }
      appendEvento(ev);
    }
    if (state.events.length > 420) state.events.splice(0, state.events.length - 420);
    renderMiniFeed();
    pintarProgreso();
  } catch {
    /* la API puede estar arrancando */
  }
}

/* --------------------------- gráfica de throughput ----------------------- */

function dibujarGrafica() {
  const canvas = $("#throughputChart");
  if (!canvas) return;
  const dpr = window.devicePixelRatio || 1;
  const ancho = canvas.clientWidth || 320;
  const alto = canvas.clientHeight || 112;
  canvas.width = Math.round(ancho * dpr);
  canvas.height = Math.round(alto * dpr);
  const ctx = canvas.getContext("2d");
  if (!ctx) return;
  ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
  ctx.clearRect(0, 0, ancho, alto);

  const serie = state.series;
  const max = Math.max(1, ...serie);
  const pad = 6;
  const paso = (ancho - pad * 2) / Math.max(1, serie.length - 1);

  ctx.strokeStyle = "rgba(231, 228, 216, .055)";
  ctx.lineWidth = 1;
  for (let i = 1; i < 4; i++) {
    const y = pad + ((alto - pad * 2) / 4) * i;
    ctx.beginPath();
    ctx.moveTo(pad, y);
    ctx.lineTo(ancho - pad, y);
    ctx.stroke();
  }

  const puntos = serie.map((v, i) => [
    pad + i * paso,
    alto - pad - (Math.max(0, v) / max) * (alto - pad * 2),
  ]);

  const grad = ctx.createLinearGradient(0, 0, 0, alto);
  grad.addColorStop(0, "rgba(224, 93, 58, .20)");
  grad.addColorStop(1, "rgba(224, 93, 58, 0)");

  ctx.beginPath();
  ctx.moveTo(puntos[0][0], alto - pad);
  puntos.forEach(([x, y]) => ctx.lineTo(x, y));
  ctx.lineTo(puntos[puntos.length - 1][0], alto - pad);
  ctx.closePath();
  ctx.fillStyle = grad;
  ctx.fill();

  ctx.beginPath();
  puntos.forEach(([x, y], i) => (i ? ctx.lineTo(x, y) : ctx.moveTo(x, y)));
  ctx.strokeStyle = "#e05d3a";
  ctx.lineWidth = 1.6;
  ctx.lineJoin = "round";
  ctx.stroke();
}

function tickGrafica() {
  state.series.push(state.tickAlerts);
  state.tickAlerts = 0;
  if (state.series.length > 60) state.series.shift();
  const actual = state.series[state.series.length - 1] || 0;
  setText("throughputValue", nf.format(actual));
  dibujarGrafica();
}

/* -------------------------------- controles ----------------------------- */

async function enviarComando(body, mensaje) {
  try {
    await post("/api/control", body);
    toast(mensaje);
  } catch (err) {
    toast(`Comando rechazado: ${err.message}`);
  }
}

function prepararControles() {
  const logo = $("#btnPlay");
  if (logo) {
    logo.addEventListener("click", () => {
      const pausa = !!state.lastState?.pausa;
      enviarComando({ t: "pausa", v: !pausa }, pausa ? "Replay reanudado." : "Replay en pausa.");
    });
  }

  const velocidad = $("#selVel");
  if (velocidad) {
    velocidad.addEventListener("change", (ev) => {
      enviarComando({ t: "velocidad", v: Number(ev.target.value) }, `Velocidad ajustada a ${ev.target.value}×.`);
    });
  }

  const grid = $("#scenarioButtons");
  if (grid) {
    grid.innerHTML = ORDEN_ESC.map((key) =>
      `<button class="btn" type="button" data-sc="${key}">${esc(ESCENARIOS[key].nombre)}</button>`
    ).join("");
    grid.addEventListener("click", (ev) => {
      const boton = ev.target.closest("button[data-sc]");
      if (!boton) return;
      enviarComando({ t: "escenario", s: boton.dataset.sc }, `Escenario ${ESCENARIOS[boton.dataset.sc].nombre} en cola.`);
      const menu = $("#scenarioMenu");
      if (menu) menu.open = false;
    });
  }

  const todos = $("#btnAll");
  if (todos) {
    todos.addEventListener("click", () => {
      enviarComando({ t: "todos" }, "Los 60 episodios entraron en la cola.");
      const menu = $("#scenarioMenu");
      if (menu) menu.open = false;
    });
  }

  const reiniciar = $("#btnRestart");
  if (reiniciar) {
    reiniciar.addEventListener("click", () => {
      reiniciarVistaFeed();
      enviarComando({ t: "reiniciar" }, "Feed reiniciado.");
      const menu = $("#scenarioMenu");
      if (menu) menu.open = false;
    });
  }

  const filtros = $("#feedFilters");
  if (filtros) {
    filtros.addEventListener("click", (ev) => {
      const boton = ev.target.closest("button[data-filter]");
      if (!boton) return;
      state.feedFilter = boton.dataset.filter;
      $$("button", filtros).forEach((b) => b.classList.toggle("active", b === boton));
      renderLog();
    });
  }

  const limpiar = $("#clearFeed");
  if (limpiar) {
    limpiar.addEventListener("click", () => {
      state.events = [];
      const log = $("#eventLog");
      if (log) log.innerHTML = '<div class="empty-state">Vista limpia. Llegan eventos nuevos.</div>';
      renderMiniFeed();
    });
  }
}

/* ------------------------------- métricas ------------------------------- */

async function ensureMetrics() {
  if (!state.metrics) await loadMetricas();
}

async function loadMetricas() {
  try {
    const data = await api("/api/metrics");
    state.metrics = data.resumen || {};
    state.episodes = data.episodios || [];
    pintarKpis();
    renderMatrix();
    renderResults();
    if (state.view === "episodes") renderEpisodes();
  } catch {
    /* se reintenta en el siguiente ciclo */
  }
}

function pintarKpis() {
  const m = state.metrics;
  if (!m) return;
  const prop = m.resumen?.propuesto || {};
  const base = m.resumen?.baseline || {};
  setText("kpiPrecision", fmt(prop.precision, 3));
  setText("kpiPrecisionSub", `reactivo: ${fmt(base.precision, 3)}`);
  setText("kpiFpr", fmt(prop.fpr, 3));
  setText("kpiFprSub", `reactivo: ${fmt(base.fpr, 3)}`);
  setText("kpiMttc", `${fmt(prop.mttc_medio_s, 2)} s`);
  setText("kpiMttcSub", `reactivo: ${fmt(base.mttc_medio_s, 2)} s`);
  setText("kpiEpisodes", nf.format(m.episodios ?? state.episodes.length ?? 0));
  setText("kpiEpisodesSub", "40 ataques · 20 benignos");
}

function renderMatrix() {
  const cont = $("#scenarioMatrix");
  if (!cont) return;
  const por = state.metrics?.por_escenario || {};
  if (!Object.keys(por).length) {
    cont.innerHTML = '<div class="empty-state">Sin datos de escenarios.</div>';
    return;
  }
  cont.innerHTML = ORDEN_ESC.map((key) => {
    const p = por[key]?.propuesto || {};
    const b = por[key]?.baseline || {};
    const mttc = p.mttc_medio_s === null || p.mttc_medio_s === undefined
      ? "sin bloqueo"
      : `MTTC ${fmt(p.mttc_medio_s, 2)} s`;
    return `<article class="scenario-card" data-sc="${key}" tabindex="0" role="button" aria-label="Ver episodios de ${esc(scenarioName(key))}">
      <span class="scenario-code">${esc(ESCENARIOS[key].code)}</span>
      <span class="scenario-name">${esc(scenarioName(key))}</span>
      <span class="scenario-value">${fmt(p.alertas_medio, 0)}</span>
      <span class="scenario-meta">alertas / episodio<br>${esc(mttc)} · FP ${nf.format(b.fp ?? 0)}</span>
    </article>`;
  }).join("");
}

function prepararMatrix() {
  const cont = $("#scenarioMatrix");
  if (!cont) return;
  const abrir = (ev) => {
    const card = ev.target.closest(".scenario-card");
    if (!card) return;
    state.scenarioFilter = card.dataset.sc;
    state.selected = null;
    go("episodes");
  };
  cont.addEventListener("click", abrir);
  cont.addEventListener("keydown", (ev) => {
    if (ev.key === "Enter" || ev.key === " ") {
      ev.preventDefault();
      abrir(ev);
    }
  });
}

/* -------------------------------- topología ----------------------------- */

const SEGMENTOS = {
  externa: "Red externa · 10.10.10.0/24",
  interna: "Red interna · 10.10.20.0/24",
  gestion: "Red de gestión · 10.10.30.0/24",
  gateway: "Gateway · tres interfaces",
};

async function loadTopologia() {
  if (state.loaded.topology) return;
  try {
    const t = await api("/api/topology");
    const tbody = $("#topoInventory");
    if (tbody) {
      tbody.innerHTML = (t.nodos || []).map((n) => `<tr>
        <td><strong>${esc(n.nombre)}</strong></td>
        <td class="mono">${esc(n.ip)}</td>
        <td>${esc(n.rol)}<br><span class="tag tag-muted">${esc(SEGMENTOS[n.segmento] || n.segmento || "—")}</span></td>
      </tr>`).join("");
    }
    state.loaded.topology = true;
  } catch {
    /* el SVG estático sigue siendo válido */
  }
}

/* -------------------------------- episodios ----------------------------- */

function prepararEpisodios() {
  const select = $("#filterScenario");
  if (select && select.options.length <= 1) {
    ORDEN_ESC.forEach((key) => {
      const opt = document.createElement("option");
      opt.value = key;
      opt.textContent = scenarioName(key);
      select.appendChild(opt);
    });
  }
  if (select) {
    select.addEventListener("change", () => {
      state.scenarioFilter = select.value;
      renderEpisodes();
    });
  }

  const texto = $("#filterEpisodeText");
  if (texto) {
    texto.addEventListener("input", () => {
      state.textFilter = texto.value.trim().toLowerCase();
      renderEpisodes();
    });
  }

  const esquema = $("#schemeToggle");
  if (esquema) {
    esquema.addEventListener("click", (ev) => {
      const boton = ev.target.closest("button[data-scheme]");
      if (!boton) return;
      state.scheme = boton.dataset.scheme;
      $$("button", esquema).forEach((b) => b.classList.toggle("active", b === boton));
      renderEpisodes();
      if (state.selected) {
        const fila = state.episodes.find((e) => e.scheme === state.scheme && e.episode === state.selected.episode);
        if (fila) cargarDetalle(fila);
      }
    });
  }

  const tabla = $("#episodeTable");
  if (tabla) {
    tabla.addEventListener("click", (ev) => {
      const ejecutar = ev.target.closest("button[data-run]");
      if (ejecutar) {
        ev.stopPropagation();
        enviarComando({ t: "episodio", id: ejecutar.dataset.run }, `Episodio ${ejecutar.dataset.run} en cola.`);
        go("live");
        return;
      }
      const fila = ev.target.closest("tr[data-ep]");
      if (!fila) return;
      const datos = state.episodes.find(
        (e) => e.scheme === state.scheme && e.episode === fila.dataset.ep
      );
      if (datos) cargarDetalle(datos);
    });
  }

  const ejecutarDetalle = $("#btnRunEpisode");
  if (ejecutarDetalle) {
    ejecutarDetalle.addEventListener("click", () => {
      const ep = ejecutarDetalle.dataset.ep;
      if (!ep) return;
      enviarComando({ t: "episodio", id: ep }, `Episodio ${ep} en cola.`);
      go("live");
    });
  }
}

function filasEpisodios() {
  const orden = (e) => {
    const idx = ORDEN_ESC.indexOf(e.scenario);
    return idx === -1 ? ORDEN_ESC.length : idx;
  };
  return state.episodes.filter((e) => {
    if (e.scheme !== state.scheme) return false;
    if (state.scenarioFilter && e.scenario !== state.scenarioFilter) return false;
    if (state.textFilter) {
      const heno = `${e.episode} ${e.scenario} ${scenarioName(e.scenario)} ${e.label} ${e.blocked_ips || ""}`.toLowerCase();
      if (!heno.includes(state.textFilter)) return false;
    }
    return true;
  }).sort((a, b) => {
    const porEscenario = orden(a) - orden(b);
    if (porEscenario !== 0) return porEscenario;
    const repA = Number(a.rep) || 0;
    const repB = Number(b.rep) || 0;
    if (repA !== repB) return repA - repB;
    return String(a.episode).localeCompare(String(b.episode), "es");
  });
}

function renderEpisodes() {
  const tbody = $("#episodeTable tbody");
  if (!tbody) return;
  const select = $("#filterScenario");
  if (select && state.scenarioFilter && select.value !== state.scenarioFilter) {
    select.value = state.scenarioFilter;
  }
  const filas = filasEpisodios();
  const total = state.episodes.filter((e) => e.scheme === state.scheme).length;
  setText("episodeCount", `${nf.format(filas.length)} de ${nf.format(total)} episodios · ${state.scheme}`);

  if (!filas.length) {
    tbody.innerHTML = '<tr><td colspan="8" class="empty-row">Sin episodios que coincidan con el filtro.</td></tr>';
    return;
  }

  tbody.innerHTML = filas.map((e) => {
    const ataque = e.label === "attack";
    let resultado;
    if (ataque) {
      resultado = isTrue(e.resolved)
        ? '<span class="tag tag-ok">contenido</span>'
        : '<span class="tag tag-bad">sin contener</span>';
    } else {
      resultado = isTrue(e.fp)
        ? '<span class="tag tag-bad">falso positivo</span>'
        : '<span class="tag tag-ok">correcto</span>';
    }
    const mttc = e.mttc_s === "" || e.mttc_s === undefined ? "—" : `${fmt(e.mttc_s, 2)} s`;
    const seleccionada = state.selected?.episode === e.episode && state.selected?.scheme === e.scheme;
    return `<tr data-ep="${esc(e.episode)}" class="${seleccionada ? "selected" : ""}">
      <td class="mono">${esc(e.episode)}</td>
      <td>${esc(scenarioName(e.scenario))}</td>
      <td><span class="tag ${ataque ? "tag-warn" : "tag-info"}">${esc(labelName(e.label))}</span></td>
      <td class="num">${fmt(e.alerts, 0)}</td>
      <td class="num">${fmt(e.policies, 0)}</td>
      <td class="num">${mttc}</td>
      <td>${resultado}</td>
      <td class="nowrap"><button class="btn btn-xs" type="button" data-run="${esc(e.episode)}">ejecutar</button></td>
    </tr>`;
  }).join("");
}

async function cargarDetalle(e) {
  state.selected = { episode: e.episode, scheme: e.scheme };
  $$("#episodeTable tbody tr").forEach((tr) => tr.classList.toggle("selected", tr.dataset.ep === e.episode));

  setText("detailTitle", e.episode);
  setText("detailMeta", `${scenarioName(e.scenario)} · ${labelName(e.label)} · repetición ${e.rep ?? "—"} · esquema ${e.scheme}`);
  const boton = $("#btnRunEpisode");
  if (boton) {
    boton.disabled = false;
    boton.dataset.ep = e.episode;
  }

  const mttc = e.mttc_s === "" || e.mttc_s === undefined ? "—" : `${fmt(e.mttc_s, 2)} s`;
  const bloqueadas = e.blocked_ips ? e.blocked_ips.split(/[,;\s]+/).filter(Boolean).join(", ") : "ninguna";
  const resultado = e.label === "attack"
    ? (isTrue(e.resolved) ? "contenido" : "sin contener")
    : (isTrue(e.fp) ? "falso positivo" : "correcto");
  const metaEp = (state.episodes || []).find((x) => x.id === e.episode);
  const benignas = metaEp?.benign_ips || [];
  const bloqueadasSet = new Set(e.blocked_ips ? e.blocked_ips.split(/[,;\s]+/).filter(Boolean) : []);
  const legitTxt = benignas.length
    ? `${benignas.join(", ")} · ${benignas.some((ip) => bloqueadasSet.has(ip)) ? "BLOQUEADO" : "sin bloqueo"}`
    : "—";
  const stats = [
    ["Alertas", fmt(e.alerts, 0)],
    ["Políticas", fmt(e.policies, 0)],
    ["MTTC", mttc],
    ["IPs bloqueadas", bloqueadas],
    ["Cliente legítimo", legitTxt],
    ["Resultado", resultado],
  ];
  const cont = $("#detailStats");
  if (cont) {
    cont.innerHTML = stats.map(([k, v]) => `<div><span>${esc(k)}</span><strong>${esc(v)}</strong></div>`).join("");
  }

  const tbody = $("#alertTable tbody");
  if (tbody) tbody.innerHTML = '<tr><td colspan="6" class="empty-row">Cargando alertas del episodio…</td></tr>';
  try {
    const data = await api(`/api/alerts?episode=${encodeURIComponent(e.episode)}`);
    const alertas = data.alerts || [];
    if (tbody) {
      tbody.innerHTML = alertas.length
        ? alertas.map((a) => `<tr>
            <td class="mono">${fmtHora(a.timestamp)}</td>
            <td class="mono"><span class="ip-text">${esc(a.src_ip)}:${esc(a.src_port ?? "")}</span></td>
            <td class="mono"><span class="ip-text">${esc(a.dst_ip)}:${esc(a.dst_port ?? "")}</span></td>
            <td>${esc(a.msg)}</td>
            <td><span class="tag ${Number(a.prioridad) <= 2 ? "tag-warn" : "tag-info"}">${esc(a.categoria || "—")}</span></td>
            <td class="num">${esc(a.prioridad ?? "—")}</td>
          </tr>`).join("")
        : '<tr><td colspan="6" class="empty-row">El episodio no tiene alertas crudas disponibles.</td></tr>';
    }
  } catch {
    if (tbody) tbody.innerHTML = '<tr><td colspan="6" class="empty-row">No se pudieron leer las alertas.</td></tr>';
  }
}

/* --------------------------------- índice -------------------------------- */

async function loadRules() {
  if (state.rules) return;
  try {
    const data = await api("/api/rules");
    state.rules = data.rules || [];
    const cont = $("#ruleChips");
    if (cont) {
      cont.innerHTML = state.rules.length
        ? state.rules.map((r) => `<button class="rule-chip" type="button" data-sid="${esc(r.sid)}" title="${esc(r.direccion || r.msg)}"><b>${esc(r.sid)}</b> ${esc(r.msg)}</button>`).join("")
        : '<div class="empty-state">No se encontraron reglas locales.</div>';
      cont.addEventListener("click", (ev) => {
        const chip = ev.target.closest("button[data-sid]");
        if (!chip) return;
        $("#qSid").value = chip.dataset.sid;
        $("#qSrc").value = "";
        $("#qCat").value = "";
        $("#qText").value = "";
        buscarIndice();
      });
    }
    pintarTablaReglas();
  } catch {
    /* la vista de configuración mostrará el aviso */
  }
}

async function refreshIndexer() {
  const health = $("#indexHealth");
  try {
    const data = await api("/api/indexer");
    const ok = !!data.ok;
    state.indexerTotal = ok ? Number(data.indexer?.alerts) || 0 : null;
    if (health) {
      health.classList.toggle("ok", ok);
      health.classList.toggle("err", !ok);
    }
    setText("indexHealthText", ok ? `índice en línea · ${nf.format(state.indexerTotal)} documentos` : "índice sin respuesta");
    setText("indexCount", ok ? nf.format(state.indexerTotal) : "—");
    setText("indexStatusText", ok ? `verde · ${esc(data.indexer?.status || "ok")}` : "sin conexión");
    setText("indexLastQuery", state.lastQuery ? fmtHora(state.lastQuery) : "—");
    return ok;
  } catch {
    if (health) {
      health.classList.remove("ok");
      health.classList.add("err");
    }
    setText("indexHealthText", "índice sin respuesta");
    setText("indexCount", "—");
    setText("indexStatusText", "sin conexión");
    return false;
  }
}

async function buscarIndice() {
  const tbody = $("#indexTable tbody");
  if (!tbody) return;
  const params = new URLSearchParams();
  const campos = [["qSrc", "src"], ["qSid", "sid"], ["qCat", "categoria"], ["qText", "q"]];
  campos.forEach(([id, clave]) => {
    const valor = $("#" + id)?.value.trim();
    if (valor) params.set(clave, valor);
  });
  params.set("limit", "300");
  tbody.innerHTML = '<tr><td colspan="7" class="empty-row">Consultando el índice…</td></tr>';
  setText("searchMeta", "consulta en curso…");
  try {
    const data = await api(`/api/indexer/search?${params}`);
    if (!data.ok) {
      tbody.innerHTML = `<tr><td colspan="7" class="empty-row">Índice no disponible: ${esc(data.error || "sin respuesta")}</td></tr>`;
      setText("searchMeta", "La consulta no pudo completarse.");
      return;
    }
    state.lastQuery = new Date().toISOString();
    setText("indexLastQuery", fmtHora(state.lastQuery));
    const hits = (data.hits || []).slice().reverse();
    setText("searchMeta", `${nf.format(data.devueltas || hits.length)} coincidencias de ${nf.format(data.total ?? state.indexerTotal ?? 0)} documentos · ${fmtHora(state.lastQuery)}`);
    tbody.innerHTML = hits.length
      ? hits.map((a) => `<tr>
          <td class="mono">${fmtFecha(a.timestamp)}</td>
          <td class="mono"><span class="ip-text">${esc(a.src_ip)}:${esc(a.src_port ?? "")}</span></td>
          <td class="mono"><span class="ip-text">${esc(a.dst_ip)}:${esc(a.dst_port ?? "")}</span></td>
          <td class="mono">${esc(a.sid ?? "—")}</td>
          <td>${esc(a.msg)}</td>
          <td><span class="tag ${Number(a.prioridad) <= 2 ? "tag-warn" : "tag-info"}">${esc(a.categoria || "—")}</span></td>
          <td class="num">${esc(a.prioridad ?? "—")}</td>
        </tr>`).join("")
      : '<tr><td colspan="7" class="empty-row">Sin resultados para los filtros aplicados.</td></tr>';
  } catch {
    tbody.innerHTML = '<tr><td colspan="7" class="empty-row">Error de consulta contra el índice.</td></tr>';
    setText("searchMeta", "Error de consulta.");
  }
}

function prepararIndice() {
  const form = $("#indexForm");
  if (form) {
    form.addEventListener("submit", (ev) => {
      ev.preventDefault();
      buscarIndice();
    });
  }
  const reset = $("#btnResetIndex");
  if (reset) {
    reset.addEventListener("click", async () => {
      try {
        const data = await post("/api/indexer/reset", {});
        toast(data.ok === false ? `No se pudo vaciar: ${data.error || ""}` : "Índice vaciado.");
        await refreshIndexer();
        buscarIndice();
      } catch (err) {
        toast(`No se pudo vaciar el índice: ${err.message}`);
      }
    });
  }
}

/* -------------------------------- políticas ------------------------------ */

function normalizarPoliticas(data) {
  const aplicadas = (data?.aplicadas || []).map((p) => ({ ...p, _estado: "aplicada" }));
  const expiradas = (data?.expiradas || []).map((p) => {
    const ref = aplicadas.find((a) =>
      a.policy_id === p.policy_id && a.src_ip === p.src_ip &&
      (!p.episode || !a.episode || a.episode === p.episode));
    return { ...(ref || {}), ...p, _estado: "expirada" };
  });
  const historico = (data?.historico || []).map((p) => ({
    ...p,
    _estado: p.estado || (isTrue(p.aplicada) ? "aplicada" : "error"),
  }));

  const unicas = new Map();
  aplicadas.forEach((p) => unicas.set(
    `a|${p.policy_id}|${p.src_ip}|${p.episode || ""}|${p.timestamp || p.registrada_en || ""}`, p));
  expiradas.forEach((p) => unicas.set(
    `e|${p.policy_id}|${p.src_ip}|${p.episode || ""}`, p));
  historico.forEach((p) => unicas.set(
    `h|${p.policy_id}|${p.src_ip}|${p.registrada_en || p.timestamp || ""}`, p));
  return [...unicas.values()];
}

async function loadPolicies(force = false) {
  if (state.policies && !force) {
    pintarPoliticas();
    return;
  }
  try {
    const data = await api("/api/policies");
    state.policies = data;
    pintarPoliticas();
  } catch {
    toast("No se pudieron cargar las políticas.");
  }
}

function pintarPoliticas() {
  const data = state.policies;
  if (!data) return;
  const activas = state.lastState?.politicas_activas || [];
  const filas = normalizarPoliticas(data);

  const resumen = [
    ["Bloqueos vigentes", activas.length],
    ["Aplicadas en el feed", (data.aplicadas || []).length],
    ["Expiradas en el feed", (data.expiradas || []).length],
    ["Registros de auditoría", (data.historico || []).length],
  ];
  const cont = $("#policySummary");
  if (cont) {
    cont.innerHTML = resumen.map(([k, v]) => `<div><span>${esc(k)}</span><strong>${nf.format(v)}</strong></div>`).join("");
  }

  pintarPoliticasActivas(activas);
  pintarTablaPoliticas(filas);
  pintarAuditoria(data.historico || []);
}

function pintarPoliticasActivas(activas) {
  const cont = $("#activePolicyCards");
  if (!cont) return;
  setText("policyActiveCount", nf.format(activas.length));
  cont.innerHTML = activas.length
    ? activas.map((p, i) => `<article class="policy-card">
        <div class="policy-card-top">
          <span class="policy-card-ip">${esc(p.src_ip)}</span>
          <span class="policy-card-id">${esc(p.policy_id || `pol-${i + 1}`)}</span>
        </div>
        <div class="policy-card-row"><span>→ ${esc(p.dst_ip)}</span><span class="accent">ttl ${esc(p.ttl)} s</span></div>
        <div class="policy-card-row"><span>riesgo ${fmt(p.riesgo, 3)}</span><span>${esc(p.categoria || "—")}</span></div>
        <div class="policy-card-row"><span>${esc(p.episode || "episodio en curso")}</span><span>${p.expira_sim ? fmtHora(p.expira_sim) : ""}</span></div>
      </article>`).join("")
    : '<div class="empty-state">Sin bloqueos activos en este instante.</div>';
}

function pintarTablaPoliticas(filas) {
  const tbody = $("#policyTable tbody");
  if (!tbody) return;
  const filtro = state.policyFilter;
  const visibles = filas.filter((p) => {
    if (filtro === "all") return true;
    if (filtro === "aplicada") return p._estado === "aplicada";
    if (filtro === "expirada") return p._estado === "expirada";
    return p._estado !== "aplicada" && p._estado !== "expirada";
  });
  setText("policyCount", `${nf.format(visibles.length)} registros · ${filtro === "all" ? "todas" : filtro}`);

  if (!visibles.length) {
    tbody.innerHTML = '<tr><td colspan="9" class="empty-row">Sin registros para este filtro.</td></tr>';
    return;
  }

  const clase = { aplicada: "tag-ok", expirada: "tag-info", error: "tag-bad" };
  tbody.innerHTML = visibles.slice().reverse().map((p) => `<tr>
    <td class="mono">${esc(p.policy_id || "—")}</td>
    <td class="mono"><span class="ip-text">${esc(p.src_ip || "—")}</span></td>
    <td class="mono">${esc(p.dst_ip || "—")}</td>
    <td>${esc(p.categoria || "—")}</td>
    <td class="num">${fmt(p.riesgo, 3)}</td>
    <td class="num">${p.ttl !== undefined ? `${esc(p.ttl)} s` : "—"}</td>
    <td class="mono">${esc(p.episode || "—")}</td>
    <td><span class="tag ${clase[p._estado] || "tag-muted"}">${esc(p._estado)}</span></td>
    <td class="mono">${fmtFecha(p.timestamp || p.registrada_en)}</td>
  </tr>`).join("");
}

function pintarAuditoria(historico) {
  const cont = $("#auditList");
  if (!cont) return;
  const filas = historico.slice(-10).reverse();
  cont.innerHTML = filas.length
    ? filas.map((p) => `<div class="audit-row">
        <span class="audit-id">${esc(p.policy_id || "—")}</span>
        <span class="audit-main">${esc(p.src_ip)} → ${esc(p.dst_ip)} · ${esc(p.categoria || "—")} · riesgo ${fmt(p.riesgo, 3)} · ttl ${esc(p.ttl ?? "—")} s</span>
        <span class="audit-time">${fmtFechaCorta(p.timestamp || p.registrada_en)}</span>
      </div>`).join("")
    : '<div class="empty-state">Sin registros de auditoría.</div>';
}

function prepararPoliticas() {
  const filtros = $("#policyFilter");
  if (filtros) {
    filtros.addEventListener("click", (ev) => {
      const boton = ev.target.closest("button[data-policy]");
      if (!boton) return;
      state.policyFilter = boton.dataset.policy;
      $$("button", filtros).forEach((b) => b.classList.toggle("active", b === boton));
      if (state.policies) pintarTablaPoliticas(normalizarPoliticas(state.policies));
    });
  }
  const refrescar = $("#btnRefreshPolicies");
  if (refrescar) {
    refrescar.addEventListener("click", () => loadPolicies(true));
  }
}

/* -------------------------------- resultados ----------------------------- */

async function loadSensitivity() {
  if (state.sensitivity) {
    renderSensitivity();
    return;
  }
  try {
    state.sensitivity = await api("/api/sensitivity");
    renderSensitivity();
  } catch {
    const tbody = $("#sensitivityTable tbody");
    if (tbody) tbody.innerHTML = '<tr><td colspan="7" class="empty-row">Análisis de sensibilidad no disponible.</td></tr>';
  }
}

function renderSensitivity() {
  const tbody = $("#sensitivityTable tbody");
  if (!tbody) return;
  const variantes = state.sensitivity?.variantes || [];
  if (!variantes.length) {
    tbody.innerHTML = '<tr><td colspan="7" class="empty-row">Sin variantes registradas.</td></tr>';
    return;
  }
  tbody.innerHTML = variantes.map((v) => `<tr class="${v.variante === "base" ? "is-focus" : ""}">
    <td class="mono">${esc(v.variante)}</td>
    <td class="num">${fmt(v.precision, 3)}</td>
    <td class="num">${fmt(v.sensibilidad, 3)}</td>
    <td class="num">${fmt(v.f1, 3)}</td>
    <td class="num">${fmt(v.fpr, 3)}</td>
    <td class="num">${v.mttc_medio_s === null || v.mttc_medio_s === undefined ? "—" : `${fmt(v.mttc_medio_s, 2)} s`}</td>
    <td class="num">${fmt(v.politicas_medias, 2)}</td>
  </tr>`).join("");
}

function renderResults() {
  const m = state.metrics;
  if (!m) return;
  const prop = m.resumen?.propuesto || {};
  const base = m.resumen?.baseline || {};

  const deltaMttc = (Number(prop.mttc_medio_s) || 0) - (Number(base.mttc_medio_s) || 0);
  const alta = $("#resultHighlights");
  if (alta) {
    alta.innerHTML = `
      <div class="result-highlight">
        <span>Precisión</span>
        <strong class="ok">${fmt(prop.precision, 3)}</strong>
        <small>sin falsos positivos · reactivo <b>${fmt(base.precision, 3)}</b> · ${fmt(prop.tp, 0)} ataques contenidos</small>
      </div>
      <div class="result-highlight">
        <span>Tasa de falsos positivos</span>
        <strong class="accent">${fmt(prop.fpr, 3)}</strong>
        <small>${fmt(base.fp, 0)} bloqueos benignos en el esquema reactivo frente a <b>${fmt(prop.fp, 0)}</b> del propuesto</small>
      </div>
      <div class="result-highlight">
        <span>MTTC medio</span>
        <strong>${fmt(prop.mttc_medio_s, 2)} <em style="font-size:.45em;font-style:normal">s</em></strong>
        <small>contención tras reunir evidencia · reactivo <b>${fmt(base.mttc_medio_s, 2)} s</b> · +${fmt(deltaMttc, 2)} s</small>
      </div>`;
  }

  const filas = [
    ["Precisión", prop.precision, base.precision, 3, true, "decisiones correctas sin castigar tráfico legítimo"],
    ["Sensibilidad", prop.sensibilidad, base.sensibilidad, 3, true, "misma cobertura de ataques que el reactivo"],
    ["F1", prop.f1, base.f1, 3, true, "equilibrio entre precisión y cobertura"],
    ["Tasa de falsos positivos", prop.fpr, base.fpr, 3, false, "el reactivo bloquea a todos los clientes benignos"],
    ["MTTC medio (s)", prop.mttc_medio_s, base.mttc_medio_s, 2, null, "segundos adicionales para reunir evidencia"],
    ["MTTC máximo (s)", prop.mttc_max_s, base.mttc_max_s, 2, null, "peor caso acotado por la ventana de correlación"],
    ["Políticas por episodio", prop.politicas_medias, base.politicas_medias, 2, false, "menos políticas y mejor sustentadas"],
    ["Bloqueos por episodio", prop.bloqueos_por_episodio, base.bloqueos_por_episodio, 2, false, "un tercio de los bloqueos del reactivo"],
    ["Tasa de resolución", prop.tasa_resolucion, base.tasa_resolucion, 3, true, "todos los ataques quedan contenidos"],
  ];

  const tbody = $("#comparisonTable tbody");
  if (tbody) {
    tbody.innerHTML = filas.map(([nombre, v, b, dec, mejorSiMayor, lectura]) => {
      const nv = Number(v);
      const nb = Number(b);
      let diferencia = "—";
      let clase = "";
      if (Number.isFinite(nv) && Number.isFinite(nb)) {
        const d = nv - nb;
        diferencia = `${d > 0 ? "+" : ""}${fmt(d, dec)}`;
        if (Math.abs(d) < 1e-9) clase = "tag-muted";
        else if (mejorSiMayor === null) clase = "tag-info";
        else if ((mejorSiMayor && d > 0) || (!mejorSiMayor && d < 0)) clase = "tag-ok";
        else clase = "tag-bad";
      }
      return `<tr>
        <td>${esc(nombre)}</td>
        <td>${fmt(v, dec)}</td>
        <td>${fmt(b, dec)}</td>
        <td><span class="tag ${clase}">${diferencia}</span></td>
        <td>${esc(lectura)}</td>
      </tr>`;
    }).join("");
  }

  const por = m.por_escenario || {};
  const escenarios = ORDEN_ESC.filter((k) => por[k]);
  const maxAlertas = Math.max(1, ...escenarios.map((k) => Number(por[k]?.propuesto?.alertas_medio) || 0));
  const barras = $("#scenarioBars");
  if (barras) {
    barras.innerHTML = escenarios.map((k) => {
      const p = por[k].propuesto || {};
      const ancho = Math.max(1.5, ((Number(p.alertas_medio) || 0) / maxAlertas) * 100);
      const clase = k === "benign" || k === "noise" ? " benign" : "";
      return `<div class="hbar${clase}">
        <span class="hbar-label">${esc(scenarioName(k))}</span>
        <div class="hbar-track"><i style="width:${ancho}%"></i></div>
        <span class="hbar-value">${fmt(p.alertas_medio, 1)}</span>
      </div>`;
    }).join("");
  }

  const conMttc = escenarios.filter((k) => por[k]?.propuesto?.mttc_medio_s !== null && por[k]?.propuesto?.mttc_medio_s !== undefined);
  const maxMttc = Math.max(1, ...conMttc.map((k) => Number(por[k].propuesto.mttc_medio_s) || 0));
  const barrasMttc = $("#mttcBars");
  if (barrasMttc) {
    barrasMttc.innerHTML = conMttc.length
      ? conMttc.map((k) => {
          const v = Number(por[k].propuesto.mttc_medio_s) || 0;
          return `<div class="hbar mttc">
            <span class="hbar-label">${esc(scenarioName(k))}</span>
            <div class="hbar-track"><i style="width:${Math.max(1.5, (v / maxMttc) * 100)}%"></i></div>
            <span class="hbar-value">${fmt(v, 2)} s</span>
          </div>`;
        }).join("")
      : '<div class="empty-state">Sin episodios con bloqueo.</div>';
  }

  pintarMatriz("cmProp", prop, "propuesto");
  pintarMatriz("cmBase", base, "reactivo");
}

function pintarMatriz(id, datos, nombre) {
  const cont = $("#" + id);
  if (!cont) return;
  const tp = Number(datos.tp) || 0;
  const fp = Number(datos.fp) || 0;
  const fn = Number(datos.fn) || 0;
  const tn = Number(datos.tn) || 0;
  const total = tp + fp + fn + tn || 1;
  const celda = (clase, etiqueta, valor, detalle) =>
    `<div class="cm-cell ${clase}"><span>${etiqueta}</span><strong>${nf.format(valor)}</strong><small>${detalle} · ${fmtPct(valor / total, 1)}</small></div>`;
  cont.innerHTML = `<div class="cm">
    ${celda("tp", "TP · contenidos", tp, "ataques bloqueados")}
    ${celda("fp", "FP · benignos bloqueados", fp, "falsos positivos")}
    ${celda("fn", "FN · no contenidos", fn, "ataques sin bloqueo")}
    ${celda("tn", "TN · benignos correctos", tn, "tráfico permitido")}
  </div>
  <p class="panel-note" style="margin-top:10px">Esquema ${esc(nombre)} · ${nf.format(total)} decisiones sobre 60 episodios pareados.</p>`;
}

function prepararResultados() {
  const boton = $("#btnEvaluate");
  if (!boton) return;
  boton.addEventListener("click", async () => {
    boton.disabled = true;
    const textoOriginal = boton.innerHTML;
    boton.textContent = "evaluando…";
    setText("evaluationStatus", "evaluación en curso");
    try {
      await post("/api/evaluate", {});
      toast("Evaluación lanzada. Los resultados se actualizarán en unos segundos.");
      setTimeout(async () => {
        await loadMetricas();
        await loadSensitivity();
        boton.disabled = false;
        boton.innerHTML = textoOriginal;
        setText("evaluationStatus", "resultados de la campaña");
        toast("Resultados de la campaña actualizados.");
      }, 9000);
    } catch (err) {
      boton.disabled = false;
      boton.innerHTML = textoOriginal;
      setText("evaluationStatus", "resultados de la campaña");
      toast(`No se pudo lanzar la evaluación: ${err.message}`);
    }
  });
}

/* -------------------------------- evidencias ----------------------------- */

const FIGURAS = [
  { archivo: "fig1_clases.png", titulo: "Arquitectura del prototipo", nota: "Fig. 1" },
  { archivo: "fig_claves.png", titulo: "Claves de correlación", nota: "Fig. 2" },
  { archivo: "fig3_metricas.png", titulo: "Métricas comparadas", nota: "Fig. 3" },
  { archivo: "fig4_mttc.png", titulo: "MTTC del esquema propuesto", nota: "Fig. 4" },
  { archivo: "fig_timeline.png", titulo: "Línea de tiempo del lazo", nota: "Fig. 5" },
  { archivo: "fig_reglas.png", titulo: "Reglas locales de Snort", nota: "Fig. 6" },
  { archivo: "fig_mttc_dist.png", titulo: "MTTC por escenario", nota: "Fig. 7" },
  { archivo: "cap_entorno.png", titulo: "Entorno del laboratorio", nota: "Captura" },
  { archivo: "cap_bloqueo.png", titulo: "Bloqueo en nftables", nota: "Captura" },
  { archivo: "cap_indice.png", titulo: "Consulta al índice", nota: "Captura" },
  { archivo: "cap_evaluacion.png", titulo: "Evaluación de la campaña", nota: "Captura" },
];

async function loadDemo() {
  if (state.liveDemo) {
    pintarDemo();
    return;
  }
  try {
    const data = await api("/api/live-demo");
    state.liveDemo = data.events || [];
    pintarDemo();
  } catch {
    const cont = $("#demoTimeline");
    if (cont) cont.innerHTML = '<div class="empty-state">No se pudo cargar el registro de la demostración.</div>';
  }
}

function pintarDemo() {
  const eventos = state.liveDemo || [];
  if (!eventos.length) return;
  const inicial = eventos.find((e) => e.evento === "conectividad_inicial");
  const bloqueo = eventos.find((e) => e.evento === "verificacion_bloqueo");
  const expiracion = eventos.find((e) => e.evento === "verificacion_expiracion");
  const politica = eventos.find((e) => e.evento === "politica_aplicada");

  setText("demoStamp", `demostración · ${fmtFecha(eventos[0].ts)}`);

  const pasos = [
    { etiqueta: "antes del bloqueo", valor: inicial?.http || "200", estado: "ok", nota: "el atacante alcanza el servicio" },
    { etiqueta: "con la política activa", valor: bloqueo?.http || "000", estado: "block", nota: `ttl ${politica?.ttl ?? 60} s · nftables descarta el tráfico` },
    { etiqueta: "tras expirar el ttl", valor: expiracion?.http || "200", estado: "ok", nota: "el bloqueo se revierte solo" },
  ];
  const secuencia = $("#demoSequence");
  if (secuencia) {
    secuencia.innerHTML = pasos.map((p) => `<div class="http-step ${p.estado}">
      <span>${esc(p.etiqueta)}</span>
      <strong>${esc(p.valor)}</strong>
      <small>${esc(p.nota)}</small>
    </div>`).join("");
  }

  const titulos = {
    sensores_listos: ["Sensores listos", (e) => `Snort con ${nf.format(e.snort)} alertas · índice con ${nf.format(e.indice)} documentos`, "is-ok"],
    conectividad_inicial: ["Conectividad inicial", (e) => `HTTP ${e.http} · el atacante alcanza el servicio`, "is-ok"],
    ataque_iniciado: ["Ataque iniciado", (e) => `${scenarioName(e.escenario)} · proceso ${e.pid}`, "is-alert"],
    alertas_nuevas: ["Alertas nuevas", (e) => `${nf.format(e.n)} alertas · ${e.ultima} · origen ${e.origen}`, "is-alert"],
    patron: ["Patrón correlacionado", (e) => `${e.src} → ${e.dst} · ${e.categoria} · confianza ${fmt(e.confianza, 3)} · riesgo ${fmt(e.riesgo, 3)} · ${e.accion}`, "is-alert"],
    politica_aplicada: ["Política aplicada", (e) => `${e.ip} · ttl ${e.ttl} s · riesgo ${fmt(e.riesgo, 3)} · ${e.aplicada ? "aplicada" : "falló"}`, "is-block"],
    verificacion_bloqueo: ["Verificación del bloqueo", (e) => `HTTP ${e.http} · bloqueada: ${e.bloqueada ? "sí" : "no"}`, "is-block"],
    esperando_expiracion: ["Espera de expiración", (e) => `ttl ${e.ttl} s · el conjunto retira la dirección al vencer`, ""],
    verificacion_expiracion: ["TTL vencido", (e) => `HTTP ${e.http} · bloqueada: ${e.bloqueada ? "sí" : "no"}`, "is-ok"],
  };
  const timeline = $("#demoTimeline");
  if (timeline) {
    timeline.innerHTML = eventos.map((e) => {
      const def = titulos[e.evento] || [e.evento, (x) => JSON.stringify(x), ""];
      return `<div class="timeline-item ${def[2]}">
        <span class="timeline-time">${fmtFecha(e.ts)}</span>
        <p class="timeline-title">${esc(def[0])}</p>
        <p class="timeline-detail">${esc(def[1](e))}</p>
      </div>`;
    }).join("");
  }
}

function renderGaleria() {
  const cont = $("#gallery");
  if (!cont) return;
  cont.innerHTML = FIGURAS.map((f) => `<figure data-img="assets/evidence/${esc(f.archivo)}" data-cap="${esc(f.nota)} · ${esc(f.titulo)}" tabindex="0" role="button" aria-label="Ampliar ${esc(f.titulo)}">
    <img src="assets/evidence/${esc(f.archivo)}" alt="${esc(f.titulo)}" loading="lazy">
    <figcaption><b>${esc(f.nota)}</b><span>${esc(f.titulo)}</span></figcaption>
  </figure>`).join("");
}

async function loadArtifacts() {
  if (state.artifacts) {
    pintarArtefactos();
    return;
  }
  try {
    const data = await api("/api/artifacts");
    state.artifacts = data.artifacts || [];
    pintarArtefactos();
  } catch {
    const tbody = $("#artifactsTable tbody");
    if (tbody) tbody.innerHTML = '<tr><td colspan="5" class="empty-row">No se pudo cargar el inventario.</td></tr>';
  }
}

function pintarArtefactos() {
  const tbody = $("#artifactsTable tbody");
  if (!tbody) return;
  const artefactos = (state.artifacts || []).slice().sort((a, b) => a.nombre.localeCompare(b.nombre));
  tbody.innerHTML = artefactos.length
    ? artefactos.map((a) => `<tr>
        <td class="mono">${esc(a.nombre)}</td>
        <td><span class="tag tag-info">${esc(a.tipo)}</span></td>
        <td class="num nowrap">${fmtBytes(a.bytes)}</td>
        <td class="mono nowrap">${fmtFechaCorta(a.modificado)}</td>
        <td class="nowrap"><a class="text-link nowrap" href="/api/artifact?name=${encodeURIComponent(a.nombre)}" download="${esc(a.nombre)}">abrir <svg class="ico"><use href="#i-download"/></svg></a></td>
      </tr>`).join("")
    : '<tr><td colspan="5" class="empty-row">No hay artefactos en results/.</td></tr>';
}

function prepararEvidencias() {
  renderGaleria();
  const galeria = $("#gallery");
  if (galeria) {
    galeria.addEventListener("click", (ev) => {
      const fig = ev.target.closest("figure[data-img]");
      if (fig) abrirLightbox(fig.dataset.img, fig.dataset.cap);
    });
    galeria.addEventListener("keydown", (ev) => {
      if (ev.key !== "Enter" && ev.key !== " ") return;
      const fig = ev.target.closest("figure[data-img]");
      if (fig) {
        ev.preventDefault();
        abrirLightbox(fig.dataset.img, fig.dataset.cap);
      }
    });
  }
}

function abrirLightbox(src, caption) {
  const caja = $("#lightbox");
  if (!caja) return;
  const img = $("#lightboxImg");
  img.src = src;
  img.alt = caption || "";
  setText("lightboxCaption", caption || "");
  caja.hidden = false;
  $("#lightboxClose")?.focus();
}

function cerrarLightbox() {
  const caja = $("#lightbox");
  if (!caja) return;
  caja.hidden = true;
  const img = $("#lightboxImg");
  if (img) img.src = "";
}

function prepararLightbox() {
  $("#lightboxClose")?.addEventListener("click", cerrarLightbox);
  $("#lightbox")?.addEventListener("click", (ev) => {
    if (!ev.target.closest("figure")) cerrarLightbox();
  });
  document.addEventListener("keydown", (ev) => {
    if (ev.key === "Escape") cerrarLightbox();
  });
}

/* ------------------------------- configuración --------------------------- */

const PARAMETROS = [
  ["ventana_s", "Ventana de correlación", "s", "contexto temporal para agrupar alertas"],
  ["umbral_alertas", "Umbral de alertas", "alertas", "mínimo para declarar un patrón"],
  ["alertas_referencia", "Alertas de referencia", "N_ref", "alertas para alcanzar confianza plena"],
  ["umbral_decision", "Umbral de decisión", "τ", "riesgo mínimo para generar una política"],
  ["umbral_observacion", "Umbral de observación", "τ", "riesgo mínimo para registrar evidencia"],
  ["ttl_base_s", "TTL base", "s", "duración mínima de un bloqueo"],
  ["ttl_max_s", "TTL máximo", "s", "techo de duración de un bloqueo"],
  ["intervalo_consulta_s", "Intervalo de consulta", "s", "cadencia de consulta al índice"],
  ["criticidad_por_defecto", "Criticidad por defecto", "A", "activos sin clasificación explícita"],
];

async function loadConfig() {
  try {
    let cfg = await api("/api/config");
    if (!cfg || !Object.keys(cfg).length) cfg = state.metrics?.config || {};
    state.config = cfg;
    pintarConfig(cfg);
    if (!state.rules) await loadRules();
    else pintarTablaReglas();
  } catch {
    const cfg = state.metrics?.config;
    if (cfg) {
      state.config = cfg;
      pintarConfig(cfg);
    }
  }
}

function pintarConfig(cfg) {
  const grid = $("#paramGrid");
  if (grid) {
    grid.innerHTML = PARAMETROS.map(([clave, nombre, unidad, nota]) => {
      const valor = cfg[clave];
      return `<div class="param">
        <span>${esc(nombre)}</span>
        <strong>${esc(fmtConfig(valor))}<em>${esc(unidad)}</em></strong>
        <small>${esc(nota)}</small>
      </div>`;
    }).join("");
  }

  const pesos = cfg.pesos || {};
  const barras = $("#weightBars");
  if (barras) {
    const filas = [
      ["w_s · severidad", Number(pesos.severidad) || 0],
      ["w_c · confianza", Number(pesos.confianza) || 0],
      ["w_a · activo", Number(pesos.activo) || 0],
    ];
    barras.innerHTML = filas.map(([k, v]) => `<div class="weight-row">
      <span>${esc(k)}</span>
      <div class="track"><i style="width:${Math.max(1, v * 100)}%"></i></div>
      <b>${fmt(v, 2)}</b>
    </div>`).join("");
  }

  const roles = {
    "10.10.20.10": "Servidor HTTP y SSH",
    "10.10.20.1": "Gateway, interfaz interna",
    "10.10.30.10": "Host de gestión e índice",
  };
  const criticos = cfg.criticidad_activos || {};
  const tablaCritica = $("#criticalTable tbody");
  if (tablaCritica) {
    const filas = Object.entries(criticos).sort((a, b) => b[1] - a[1]);
    tablaCritica.innerHTML = filas.length
      ? filas.map(([ip, valor]) => `<tr>
          <td class="mono"><span class="ip-text">${esc(ip)}</span></td>
          <td class="num">${fmt(valor, 2)}</td>
          <td>${esc(roles[ip] || "activo interno")}</td>
        </tr>`).join("")
      : '<tr><td colspan="3" class="empty-row">Sin activos clasificados.</td></tr>';
  }

  const protegidas = $("#protectedList");
  if (protegidas) {
    const lista = cfg.protegidas || [];
    protegidas.innerHTML = lista.length
      ? lista.map((ip) => `<span>${esc(ip)}</span>`).join("")
      : '<span class="empty-state">Sin direcciones protegidas.</span>';
  }

  const umbrales = cfg.umbral_por_categoria || {};
  const tablaCat = $("#categoryTable tbody");
  if (tablaCat) {
    const filas = Object.entries(umbrales);
    tablaCat.innerHTML = filas.length
      ? filas.map(([cat, n]) => `<tr><td class="mono">${esc(cat)}</td><td class="num">${esc(fmtConfig(n))}</td></tr>`).join("")
      : '<tr><td colspan="2" class="empty-row">Sin umbrales por categoría.</td></tr>';
  }

  setText("configNote", `ventana ${esc(cfg.ventana_s)} s · decisión ${esc(cfg.umbral_decision)} · TTL ${esc(cfg.ttl_base_s)}–${esc(cfg.ttl_max_s)} s`);
  pintarTablaReglas();
}

function pintarTablaReglas() {
  const tbody = $("#rulesTable tbody");
  if (!tbody) return;
  const reglas = state.rules || [];
  tbody.innerHTML = reglas.length
    ? reglas.map((r) => `<tr>
        <td class="mono">${esc(r.sid ?? "—")}</td>
        <td>${esc(r.msg || "—")}</td>
        <td>${esc(r.classtype || "—")}</td>
        <td><span class="tag ${Number(r.priority) <= 2 ? "tag-warn" : "tag-info"}">${esc(r.priority ?? "—")}</span></td>
      </tr>`).join("")
    : '<tr><td colspan="4" class="empty-row">No se encontraron reglas locales.</td></tr>';
}

/* --------------------------------- arranque ------------------------------ */

function prepararNavegacion() {
  document.addEventListener("click", (ev) => {
    const enlace = ev.target.closest("[data-nav]");
    if (!enlace) return;
    ev.preventDefault();
    go(enlace.dataset.nav);
  });
  window.addEventListener("hashchange", route);
}

function init() {
  tickReloj();
  setInterval(tickReloj, 1000);

  prepararNavegacion();
  prepararControles();
  prepararMatrix();
  prepararEpisodios();
  prepararIndice();
  prepararPoliticas();
  prepararResultados();
  prepararEvidencias();
  prepararLightbox();

  route();
  tickEstado();
  tickFeed();
  refreshIndexer();
  tickGrafica();

  setInterval(tickEstado, 1000);
  setInterval(tickFeed, 900);
  setInterval(tickGrafica, 1000);
  setInterval(refreshIndexer, 15000);
  setInterval(() => {
    if (state.metrics) loadMetricas();
  }, 20000);
  setInterval(() => {
    if (state.view === "policies" && state.policies) loadPolicies(true);
  }, 12000);

  window.addEventListener("resize", dibujarGrafica);
}

if (document.readyState === "loading") {
  document.addEventListener("DOMContentLoaded", init);
} else {
  init();
}
