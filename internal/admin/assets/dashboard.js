const $ = (id) => document.getElementById(id);
let data = { requests: [], alerts: [] };
let token = ""; // mémoire JS uniquement, jamais localStorage

function ensureToken() {
  if (!token) {
    const t = window.prompt("EgressGuard admin token (laissez vide si aucun token configuré) :");
    if (t) token = t.trim();
  }
  return token;
}

function filtered() {
  const a = $("agent").value.trim(), v = $("verdict").value;
  return data.requests.filter(e => (!a || e.agent === a) && (!v || e.verdict === v));
}

function td(text) { const e = document.createElement("td"); e.textContent = text; return e; }

function render() {
  const rows = filtered().slice().reverse();
  const tbody = $("rows");
  tbody.textContent = "";
  for (const e of rows) {
    const tr = document.createElement("tr");
    const t = document.createElement("td"); t.textContent = (e.ts || "").slice(11, 19); tr.appendChild(t);
    tr.appendChild(td(e.agent || ""));
    tr.appendChild(td(e.method || ""));
    tr.appendChild(td(e.host || ""));
    tr.appendChild(td(e.path || ""));
    tr.appendChild(td(e.req_bytes || 0));
    tr.appendChild(td(e.resp_bytes || 0));
    tr.appendChild(td(e.status || ""));
    const v = document.createElement("td"); v.textContent = e.verdict; v.className = e.verdict === "allow" ? "allow" : "deny"; tr.appendChild(v);
    tr.appendChild(td(e.binding || ""));
    tbody.appendChild(tr);
  }
  $("count").textContent = `${rows.length} / ${data.requests.length}`;
  const alerts = $("alerts");
  alerts.textContent = "";
  const list = data.alerts.slice().reverse();
  if (list.length === 0) { const d = document.createElement("div"); d.className = "muted"; d.textContent = "none"; alerts.appendChild(d); }
  else for (const a of list) {
    const d = document.createElement("div"); d.className = "alert";
    const b = document.createElement("b"); b.textContent = a.kind; d.appendChild(b); d.appendChild(document.createTextNode(" " + (a.agent || "") + " " + (a.host || "")));
    const br = document.createElement("br"); d.appendChild(br);
    const s = document.createElement("span"); s.className = "muted"; s.textContent = a.detail; d.appendChild(s);
    alerts.appendChild(d);
  }
  const q = new URLSearchParams();
  if ($("agent").value.trim()) q.set("agent", $("agent").value.trim());
  if ($("verdict").value) q.set("verdict", $("verdict").value);
  $("csv").href = "/export.csv?" + q.toString();
  $("json").href = "/export.json?" + q.toString();
}

async function tick() {
  try {
    const headers = {};
    const tok = ensureToken();
    if (tok) headers["Authorization"] = "Bearer " + tok;
    const r = await fetch("/requests.json", { cache: "no-store", headers: headers });
    if (r.status === 401 || r.status === 403) {
      // Token absent/invalide: redemander une fois au prochain tick.
      token = "";
      // Laisser tick() re-demander via ensureToken au tour suivant; ne pas boucler ici.
      return;
    }
    if (!r.ok) return;
    data = await r.json();
    render();
  } catch (e) { /* transient */ }
}

$("agent").addEventListener("input", render);
$("verdict").addEventListener("change", render);
tick();
setInterval(tick, 3000);
