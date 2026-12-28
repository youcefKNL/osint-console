"use strict";
const APP_VERSION = "0.76.0";
const $ = (id) => document.getElementById(id);
const esc = (s) => String(s == null ? "" : s).replace(/[&<>"]/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;" }[c]));
const SEVC = { critical: "crit", high: "high", medium: "med", low: "low", info: "info" };

async function postJSON(url, body) {
  // Ne jette jamais : en cas d'erreur réseau/HTTP, renvoie {} pour que l'appelant affiche
  // son message « injoignable » au lieu de rester bloqué sur « Interrogation… ».
  try {
    const r = await fetch(url, { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify(body || {}) });
    if (!r.ok) return {};
    return await r.json();
  } catch (e) {
    return {};
  }
}
function setBusy(el, on, msg) { el.innerHTML = on ? `<div class="muted">${esc(msg || "…")}</div>` : el.innerHTML; }
function linkChips(list) {
  return (list || []).map((x) => `<a class="chip" href="${esc(x.url)}" target="_blank" rel="noopener noreferrer">${esc(x.label || x.site)}</a>`).join("");
}
function sevBadge(sev) { return `<span class="sev ${SEVC[sev] || "info"}">${esc(sev)}</span>`; }

/* ───────── Graphe d'enquête (pivot : clic sur un nœud = relance le bon module) ───────── */
const GROUPS = {
  person: { color: "#d7e0ea", label: "Identifiant" }, email: { color: "#f0b429", label: "Email" },
  username: { color: "#39d0d8", label: "Pseudo" }, account: { color: "#4aa3ff", label: "Compte trouvé" },
  domain: { color: "#36d17a", label: "Domaine" }, host: { color: "#2a9fa6", label: "Sous-domaine" },
  ip: { color: "#a78bfa", label: "IP" }, breach: { color: "#ff4d5e", label: "Fuite" },
  vuln: { color: "#ff7a45", label: "CVE" }, gps: { color: "#ffd84a", label: "GPS" },
  bitcoin: { color: "#f7931a", label: "Bitcoin" }, eth: { color: "#627eea", label: "Ethereum" },
  company: { color: "#8b949e", label: "Entreprise" }, flight: { color: "#56d364", label: "Vol" },
};
const G = {
  nodes: null, edges: null, net: null,
  ok() { return !!this.net; },
  init() {
    if (!window.vis) { $("graph").innerHTML = `<div class="muted" style="padding:16px">Graphe indisponible (librairie non chargée — vérifie ta connexion).</div>`; return; }
    this.nodes = new vis.DataSet(); this.edges = new vis.DataSet();
    const groups = {};
    for (const [k, v] of Object.entries(GROUPS)) groups[k] = { color: { background: v.color, border: v.color }, font: { color: "#eef3f9", strokeWidth: 3, strokeColor: "rgba(6,10,16,0.92)" } };
    this.net = new vis.Network($("graph"), { nodes: this.nodes, edges: this.edges }, {
      groups,
      nodes: { shape: "dot", size: 14, borderWidth: 2, font: { color: "#eef3f9", size: 13, strokeWidth: 3, strokeColor: "rgba(6,10,16,0.92)" } },
      edges: { color: { color: "#2a3a48", highlight: "#39d0d8" }, smooth: { type: "continuous" }, width: 1.5 },
      physics: { barnesHut: { gravitationalConstant: -9000, springLength: 110 }, stabilization: { iterations: 120 } },
      interaction: { hover: true },
    });
    this.net.on("click", (p) => { if (p.nodes.length) this.pivot(this.nodes.get(p.nodes[0])); });
    $("graph-legend").innerHTML = Object.values(GROUPS).map((v) => `<span><i style="background:${v.color}"></i>${esc(v.label)}</span>`).join("");
  },
  add(type, value, label, url) {
    if (!this.ok() || !value) return null;
    const id = type + ":" + value;
    if (!this.nodes.get(id)) this.nodes.add({ id, label: label || String(value), group: type, type, val: value, url: url || "" });
    return id;
  },
  link(a, b) { if (this.ok() && a && b && a !== b && !this.edges.get(a + "→" + b)) this.edges.add({ id: a + "→" + b, from: a, to: b }); },
  reset() { if (this.ok()) { this.nodes.clear(); this.edges.clear(); } },
  pivot(n) {
    if (!n) return;
    const run = (id, fn) => { $(id).value = n.val; fn(); };
    switch (n.type) {
      case "email": run("b-email", runBreach); break;
      case "username": run("p-username", runPersonLive); break;
      case "domain": case "host": run("d-val", runDomain); break;
      case "ip": run("i-val", runIp); break;
      case "account": case "gps": case "bitcoin": case "eth": case "company": case "flight": if (n.url) window.open(n.url, "_blank", "noopener"); break;
    }
  },
};

/* ───────── Personne ───────── */
async function runPerson() {
  const body = {
    username: $("p-username").value.trim(), email: $("p-email").value.trim(),
    name: $("p-name").value.trim(), phone: $("p-phone").value.trim(), domain: $("p-domain").value.trim(),
  };
  const out = $("p-out");
  if (!Object.values(body).some((v) => v)) { out.innerHTML = `<div class="muted">Renseigne au moins un champ.</div>`; return; }
  setBusy(out, true);
  const r = await postJSON("/api/osint/person", body);
  let h = "";
  if (r.platforms?.length) h += `<div class="block"><h4>Plateformes (pseudo)</h4><div class="chips">${linkChips(r.platforms)}</div></div>`;
  if (r.dorks?.length) h += `<div class="block"><h4>Dorks / recherches</h4><div class="chips">${linkChips(r.dorks)}</div></div>`;
  if (r.breach_links?.length) h += `<div class="block"><h4>Fuites</h4><div class="chips">${linkChips(r.breach_links)}</div></div>`;
  if (r.darkweb?.length) h += `<div class="block"><h4>🧅 Dark web & pastes <span class="muted">(liens de recherche)</span></h4><div class="chips">${linkChips(r.darkweb)}</div></div>`;
  out.innerHTML = h || `<div class="muted">Aucune piste.</div>`;
  const seeds = [["email", body.email], ["username", body.username], ["domain", body.domain]].filter(([, v]) => v);
  if (seeds.length) { const hub = G.add(seeds[0][0], seeds[0][1]); seeds.slice(1).forEach(([t, v]) => G.link(hub, G.add(t, v))); }
}
async function runPersonDeep() {
  const u = $("p-username").value.trim();
  const out = $("p-out");
  if (!u) { $("p-username").focus(); return; }
  setBusy(out, true, "Maigret + Sherlock en parallèle… (jusqu'à ~2 min)");
  const r = await postJSON("/api/osint/usernames_deep", { username: u });
  const found = r.found || [];
  const { html, sure, doubt } = deepRows(found);
  const errs = Object.keys(r.errors || {}).length
    ? `<div class="muted" style="margin-top:6px">⚠️ ${Object.entries(r.errors).map(([k, v]) => `${esc(k)} : ${esc(v)}`).join(" · ")}</div>` : "";
  out.innerHTML = `<div class="block"><h4>🔬 Recherche approfondie — « ${esc(u)} » (${found.length} — ${sure} fiable(s), ${doubt} à vérifier)</h4>
    <div class="live-grid">${html || '<span class="muted">Aucun compte trouvé.</span>'}</div>${errs}</div>`;
  const uId = G.add("username", u);
  found.forEach((x) => G.link(uId, G.add("account", x.url, x.site, x.url)));
}
async function runPersonLive() {
  const u = $("p-username").value.trim();
  const out = $("p-out");
  if (!u) { $("p-username").focus(); return; }
  setBusy(out, true, "Vérification en direct…");
  const r = await postJSON("/api/osint/usernames", { username: u });
  const rows = (r.results || []).map((x) => {
    const cls = x.exists === true ? "ok" : x.exists === false ? "no" : "unk";
    const dot = x.exists === true ? "🟢" : x.exists === false ? "⚪" : "🟡";
    return `<a class="live ${cls}" href="${esc(x.url)}" target="_blank" rel="noopener noreferrer">${dot} ${esc(x.site)} <span class="st">${esc(x.status)}</span></a>`;
  }).join("");
  out.innerHTML = `<div class="block"><h4>Présence en direct — « ${esc(u)} »</h4><div class="live-grid">${rows}</div></div>`;
  const uId = G.add("username", u);
  (r.results || []).filter((x) => x.exists === true).forEach((x) => G.link(uId, G.add("account", x.url, x.site, x.url)));
  try {
    const gh = await postJSON("/api/osint/github", { username: u });
    if (gh.login) {
      const facts = [gh.name && `<b>${esc(gh.name)}</b>`, gh.bio && esc(gh.bio), gh.company && "🏢 " + esc(gh.company),
        gh.location && "📍 " + esc(gh.location), gh.email && "✉️ " + esc(gh.email),
        `📦 ${gh.repos} dépôts · 👥 ${gh.followers}`].filter(Boolean).join(" · ");
      const blogUrl = gh.blog ? (/^https?:/.test(gh.blog) ? gh.blog : "https://" + gh.blog) : "";
      const links = linkChips([{ label: "GitHub", url: gh.url }, blogUrl && { label: gh.blog, url: blogUrl },
        gh.twitter && { label: "@" + gh.twitter, url: "https://x.com/" + gh.twitter }].filter(Boolean));
      const keys = (gh.ssh_keys || []).length
        ? `<div class="muted" style="margin-top:6px">🔑 ${gh.ssh_keys.length} clé(s) SSH publique(s) — ${gh.ssh_keys.map((k) => esc(k.fingerprint || k.type)).join(", ")}</div>` : "";
      const gists = (gh.gists || []).length
        ? `<div style="margin-top:6px">📝 ${gh.gists.length} gist(s) public(s) : <span class="chips">${gh.gists.map((g) => `<a class="chip" href="${esc(g.url)}" target="_blank" rel="noopener noreferrer" title="${esc((g.files || []).join(", "))}">${esc(g.description || (g.files || [])[0] || "gist")}</a>`).join("")}</span></div>` : "";
      out.insertAdjacentHTML("beforeend", `<div class="block"><h4>🐙 GitHub — ${esc(gh.login)}</h4>
        <div class="grav"><img class="grav-av" src="${esc(gh.avatar)}" alt=""/><div>${facts}<div class="chips">${links}</div>${keys}${gists}</div></div></div>`);
      const ghId = G.add("account", gh.url, "GitHub:" + gh.login, gh.url); G.link(uId, ghId);
      if (gh.email) G.link(ghId, G.add("email", gh.email));
      if (blogUrl) { try { G.link(ghId, G.add("domain", new URL(blogUrl).hostname.replace(/^www\./, ""))); } catch (e) {} }
    }
  } catch (e) {}
  try {
    const ex = await postJSON("/api/osint/username-extra", { username: u });
    const blocks = [];
    if (ex.devto && ex.devto.name) {
      const dv = ex.devto;
      const links = linkChips([{ label: "Dev.to", url: dv.url },
        dv.github && { label: "GitHub: " + dv.github, url: "https://github.com/" + dv.github },
        dv.twitter && { label: "@" + dv.twitter, url: "https://x.com/" + dv.twitter },
        dv.website && { label: dv.website, url: dv.website }].filter(Boolean));
      blocks.push(`<div class="block"><h4>✍️ Dev.to — ${esc(dv.name)}</h4>
        ${dv.summary ? `<div class="muted">${esc(dv.summary)}</div>` : ""}
        <div class="chips">${links}</div></div>`);
      const dvId = G.add("account", dv.url, "Dev.to:" + u, dv.url); G.link(uId, dvId);
      if (dv.github) G.link(dvId, G.add("account", "https://github.com/" + dv.github, "GitHub:" + dv.github, "https://github.com/" + dv.github));
      if (dv.website) { try { G.link(dvId, G.add("domain", new URL(dv.website).hostname.replace(/^www\./, ""))); } catch (e) {} }
    }
    if (ex.hackernews && ex.hackernews.id) {
      const hn = ex.hackernews;
      blocks.push(`<div class="block"><h4>🟧 Hacker News — ${esc(hn.id)}</h4>
        <div class="kv">Karma : <b>${(hn.karma || 0).toLocaleString("fr")}</b> · ${hn.submitted} contribution(s) · inscrit ${esc(hn.created || "?")}</div>
        ${hn.about ? `<div class="muted">${esc(hn.about)}</div>` : ""}
        <div class="chips"><a class="chip" href="${esc(hn.url)}" target="_blank" rel="noopener noreferrer">Profil</a></div></div>`);
      G.link(uId, G.add("account", hn.url, "HN:" + hn.id, hn.url));
    }
    if (ex.reddit && ex.reddit.username) {
      const rd = ex.reddit;
      const karma = ((rd.link_karma || 0) + (rd.comment_karma || 0)).toLocaleString("fr");
      blocks.push(`<div class="block"><h4>👽 Reddit — ${esc(rd.username)}${rd.suspended ? " <span class=\"muted\">(suspendu)</span>" : ""}</h4>
        <div class="kv">Karma : <b>${karma}</b> · inscrit ${esc(rd.created || "?")}${rd.verified ? " · email vérifié" : ""}</div>
        ${rd.bio ? `<div class="muted">${esc(rd.bio)}</div>` : ""}
        <div class="chips"><a class="chip" href="${esc(rd.url)}" target="_blank" rel="noopener noreferrer">Profil</a></div></div>`);
      G.link(uId, G.add("account", rd.url, "Reddit:" + rd.username, rd.url));
    }
    if (ex.keybase && (ex.keybase.proofs || []).length) {
      const kb = ex.keybase;
      const chips = linkChips([{ label: "Keybase: " + kb.username, url: kb.profile_url }]
        .concat(kb.proofs.map((p) => ({ label: (p.type || "lien") + ": " + p.name, url: p.url }))));
      blocks.push(`<div class="block"><h4>🔐 Keybase — ${esc(kb.username)} <span class="muted">(comptes vérifiés)</span></h4>
        <div class="chips">${chips}</div></div>`);
      const kbId = G.add("account", kb.profile_url, "Keybase:" + kb.username, kb.profile_url); G.link(uId, kbId);
      kb.proofs.forEach((p) => G.link(kbId, G.add("account", p.url, (p.type || "lien") + ":" + p.name, p.url)));
    }
    if (ex.gitlab && ex.gitlab.username) {
      const gl = ex.gitlab;
      const facts = [gl.name && `<b>${esc(gl.name)}</b>`, gl.bio && esc(gl.bio), gl.location && "📍 " + esc(gl.location)].filter(Boolean).join(" · ");
      blocks.push(`<div class="block"><h4>🦊 GitLab — ${esc(gl.username)}</h4>
        <div>${facts}<div class="chips"><a class="chip" href="${esc(gl.url)}" target="_blank" rel="noopener noreferrer">Profil</a></div></div></div>`);
      G.link(uId, G.add("account", gl.url, "GitLab:" + gl.username, gl.url));
    }
    if (ex.mastodon && ex.mastodon.username) {
      const ma = ex.mastodon;
      const fields = (ma.fields || []).map((f) => `<div class="kv muted">${f.verified ? "✅ " : ""}${esc(f.name)} : ${esc(f.value)}</div>`).join("");
      blocks.push(`<div class="block"><h4>🐘 Mastodon — @${esc(ma.username)}@${esc(ma.instance)}${ma.bot ? " <span class=\"muted\">(bot)</span>" : ""}</h4>
        <div class="kv">${esc(ma.display_name || "")} · ${(ma.followers || 0).toLocaleString("fr")} abonné(s) · ${ma.statuses} pouets · inscrit ${esc(ma.created || "?")}</div>
        ${ma.bio ? `<div class="muted">${esc(ma.bio)}</div>` : ""}${fields}
        <div class="chips"><a class="chip" href="${esc(ma.url)}" target="_blank" rel="noopener noreferrer">Profil</a></div></div>`);
      const maId = G.add("account", ma.url, "Mastodon:" + ma.acct, ma.url); G.link(uId, maId);
      (ma.fields || []).forEach((f) => { const m = (f.value || "").match(/https?:\/\/[^\s]+/); if (m) G.link(maId, G.add("account", m[0], (f.verified ? "✅ " : "") + f.name, m[0])); });
    }
    if (ex.npm && (ex.npm.packages || []).length) {
      const np = ex.npm;
      const list = np.packages.map((p) => `<a class="chip" href="${esc(p.url)}" target="_blank" rel="noopener noreferrer" title="${esc(p.description || "")}">${esc(p.name)}</a>`).join("");
      blocks.push(`<div class="block"><h4>📦 npm — ${esc(np.username)} <span class="muted">(${np.count} paquet(s))</span></h4>
        ${np.email ? `<div class="kv">✉️ Mainteneur : <b>${esc(np.email)}</b></div>` : ""}
        <div class="chips"><a class="chip" href="${esc(np.url)}" target="_blank" rel="noopener noreferrer">Profil npm</a>${list}</div></div>`);
      const npId = G.add("account", np.url, "npm:" + np.username, np.url); G.link(uId, npId);
      if (np.email) G.link(npId, G.add("email", np.email, "✉️ " + np.email, ""));
    }
    if (blocks.length) out.insertAdjacentHTML("beforeend", blocks.join(""));
  } catch (e) {}
}

/* ───────── Fuites email ───────── */
let breachSeq = 0;
async function runHolehe() {
  const email = $("b-email").value.trim();
  const out = $("b-out");
  if (!email) { $("b-email").focus(); return; }
  setBusy(out, true, "Holehe — recherche des comptes liés… (~1-2 min)");
  const r = await postJSON("/api/osint/holehe", { email });
  const sites = r.sites || [];
  const chips = sites.map((s) => `<span class="chip">🟢 ${esc(s)}</span>`).join("");
  const err = r.error ? `<div class="muted" style="margin-top:6px">⚠️ ${esc(r.error)}</div>` : "";
  out.innerHTML = `<div class="block"><h4>🔎 Comptes liés à « ${esc(email)} » (${sites.length})</h4>
    <div class="chips">${chips || '<span class="muted">Aucun site inscrit détecté.</span>'}</div>${err}</div>`;
  const eId = G.add("email", email);
  if (sites.length) sites.forEach((s) => G.link(eId, G.add("account", s, s)));
  await pivotEmailToPseudo(email, out, eId);  // pivot auto : email -> pseudo -> présence
}

// Pivot auto depuis un email : GitHub-via-email + pseudo dérivé -> présence publique, affiché direct.
// shortcut: reprend le coeur du rebond de runBreach ; à fusionner si un 3e appelant apparaît.
async function pivotEmailToPseudo(email, out, eId) {
  let ghLogin = "";
  try {
    const gh = await postJSON("/api/osint/github-by-email", { email });
    ghLogin = gh.login || "";
    if (gh.login) G.link(eId, G.add("account", gh.url, "GitHub:" + gh.login, gh.url));
  } catch (e) {}
  const local = email.split("@")[0].replace(/\+.*$/, "").trim();
  const best = ghLogin || [local, local.replace(/[._-]/g, "")].find((c) => c.length >= 3);
  if (!best) return;
  let u;
  try { u = await postJSON("/api/osint/usernames", { username: best }); } catch (e) { return; }
  const present = (u.results || []).filter((x) => x.exists === true);
  const maybe = (u.results || []).filter((x) => x.exists == null);  // non vérifiable (anti-bot / login)
  const chip = (x) => `<a class="chip" href="${esc(x.url)}" target="_blank" rel="noopener noreferrer">${esc(x.site)}</a>`;
  out.insertAdjacentHTML("beforeend", `<div class="block"><h4>🔗 Pivot auto — pseudo « ${esc(best)} »${ghLogin ? " (via GitHub)" : " (dérivé de l'email)"} — ${present.length} confirmé(s)${maybe.length ? `, ${maybe.length} à vérifier` : ""}</h4>
    <div class="muted">Pseudo récupéré automatiquement.</div>
    <div class="chips">${present.map(chip).join("") || "<span class='muted'>aucun confirmé</span>"}</div>
    ${maybe.length ? `<div class="muted" style="margin-top:6px">⚠️ Non vérifiable en auto (anti-bot / login) :</div><div class="chips">${maybe.map(chip).join("")}</div>` : ""}</div>`);
  const uId = G.add("username", best); G.link(eId, uId);
  present.forEach((x) => G.link(uId, G.add("account", x.url, x.site, x.url)));
  await deepPivot(best, out, uId);  // recherche approfondie auto (Maigret + Sherlock)
}

// Tri des comptes approfondis par fiabilité : confirmé (2 outils) > maigret seul > sherlock seul (douteux).
function _deepRank(x) { const s = x.sources || []; return s.length >= 2 ? 0 : (s.includes("maigret") ? 1 : 2); }
function deepRows(found) {
  const sorted = [...found].sort((a, b) => _deepRank(a) - _deepRank(b) || (a.site || "").localeCompare(b.site || ""));
  const badge = (x) => { const r = _deepRank(x); return r === 0 ? '<span class="st" style="color:#3ddc84">✓✓ confirmé</span>' : r === 1 ? '<span class="st">maigret</span>' : '<span class="st" style="color:#e6a23c">⚠️ à vérifier</span>'; };
  const html = sorted.map((x) => `<a class="live ok" href="${esc(x.url)}" target="_blank" rel="noopener noreferrer">${_deepRank(x) === 2 ? "🟡" : "🟢"} ${esc(x.site)} ${badge(x)}</a>`).join("");
  const sure = sorted.filter((x) => _deepRank(x) < 2).length;
  return { html, sure, doubt: sorted.length - sure };
}

// Recherche approfondie (Maigret + Sherlock) sur un pseudo, ajoutée à un bloc email ; lent (~2 min).
async function deepPivot(best, out, uId) {
  out.insertAdjacentHTML("beforeend", `<div class="block" id="pivot-deep"><h4>🔬 Recherche approfondie « ${esc(best)} »…</h4><div class="muted">Maigret + Sherlock en parallèle (jusqu'à ~2 min)…</div></div>`);
  let d;
  try { d = await postJSON("/api/osint/usernames_deep", { username: best }); } catch (e) { return; }
  const found = d.found || [];
  const { html, sure, doubt } = deepRows(found);
  const box = document.getElementById("pivot-deep");
  if (box) box.innerHTML = `<h4>🔬 Recherche approfondie « ${esc(best)} » (${found.length} — ${sure} fiable(s), ${doubt} à vérifier)</h4>
    <div class="live-grid">${html || '<span class="muted">Aucun compte trouvé.</span>'}</div>`;
  found.forEach((x) => G.link(uId, G.add("account", x.url, x.site, x.url)));
}
async function runBreach() {
  const email = $("b-email").value.trim();
  const out = $("b-out");
  if (!email) { $("b-email").focus(); return; }
  const myRun = ++breachSeq;  // ignore les ajouts async d'un clic précédent (anti-doublon)
  setBusy(out, true, "Interrogation des sources…");
  const r = await postJSON("/api/osint/breaches", { email });
  if (!r.checked) { out.innerHTML = `<div class="warn">${esc(r.error || "Aucune source joignable.")}</div>`; return; }
  let h = `<div class="block"><h4>${r.count} fuite(s) — sources : ${esc((r.sources || []).join(", "))}</h4>`;
  if (r.urgent_change?.length) h += `<div class="alert">🚨 Mot de passe exposé — change-le sur : <b>${esc(r.urgent_change.join(", "))}</b></div>`;
  if (!r.hibp_configured && r.hibp_hint) h += `<div class="muted">${esc(r.hibp_hint)}</div>`;
  h += (r.breaches || []).map((b) => `<div class="leak ${b.password_exposed ? "pw" : ""}">
      <b>${esc(b.name)}</b> <span class="muted">${esc(b.date || "")}</span>
      ${b.password_exposed ? `<span class="sev crit">mot de passe</span>` : ""}
      <div class="muted">${esc(b.data || "")}</div>
      <div class="src">${esc(b.source || "")}</div></div>`).join("");
  out.innerHTML = h + `</div>`;
  const eId = G.add("email", email);
  (r.breaches || []).slice(0, 40).forEach((b) => G.link(eId, G.add("breach", b.name)));
  // Rebond : retrouver le vrai pseudo (GitHub via l'email + dérivé) puis vérifier partout en 1 clic.
  const pivotTo = (p) => {
    $("p-username").value = p;
    G.link(eId, G.add("username", p));
    $("p-username").scrollIntoView({ behavior: "smooth", block: "center" });
    runPersonLive();
  };
  const bindChip = (a) => a.onclick = (ev) => { ev.preventDefault(); pivotTo(a.dataset.pseudo); };
  const local = email.split("@")[0].replace(/\+.*$/, "").trim();
  const cands = [...new Set([local, local.replace(/[._-]/g, "")])].filter((c) => c.length >= 3);
  out.insertAdjacentHTML("afterbegin", `<div class="block"><h4>🔗 Rebond — retrouver le pseudo</h4>
    <div class="muted">Clique un pseudo pour vérifier sa présence sur ~50 plateformes (+ GitHub, HN, Dev.to).</div>
    <div class="chips" id="rebond-chips">${cands.map((c) => `<a class="chip" href="#" data-pseudo="${esc(c)}">🔎 ${esc(c)}</a>`).join("")}</div>
    <div class="muted" id="rebond-gh">Recherche du compte GitHub lié à l'email…</div></div>`);
  out.querySelectorAll("#rebond-chips a[data-pseudo]").forEach(bindChip);
  let ghLogin = "";
  try {
    const gh = await postJSON("/api/osint/github-by-email", { email });
    if (breachSeq === myRun) {
      const note = document.getElementById("rebond-gh");
      const box = document.getElementById("rebond-chips");
      ghLogin = gh.login || "";
      if (gh.login) {
        if (box && !box.querySelector(`a[data-pseudo="${CSS.escape(gh.login)}"]`)) {
          box.insertAdjacentHTML("afterbegin", `<a class="chip" href="#" data-pseudo="${esc(gh.login)}" style="border-color:#4aa3ff;color:#4aa3ff">🐙 ${esc(gh.login)} · via GitHub</a>`);
          bindChip(box.querySelector("a[data-pseudo]"));
        }
        if (note) note.innerHTML = `✅ Compte GitHub trouvé via l'email : <b>${esc(gh.login)}</b> (${esc(gh.via)}) — clique-le pour chercher ce pseudo partout.`;
        G.link(eId, G.add("account", gh.url, "GitHub:" + gh.login, gh.url));
      } else if (note) {
        note.textContent = "Aucun compte GitHub public lié à cet email (profil ni commits).";
      }
    }
  } catch (e) {}
  // Correctif « aucune visu » : depuis l'email, afficher DIRECTEMENT les comptes du meilleur pseudo.
  const best = ghLogin || cands[0];
  if (best) {
    try {
      const u = await postJSON("/api/osint/usernames", { username: best });
      if (breachSeq === myRun) {
        const present = (u.results || []).filter((x) => x.exists === true);
        const maybe = (u.results || []).filter((x) => x.exists == null);  // non vérifiable (anti-bot / login requis)
        const chip = (x) => `<a class="chip" href="${esc(x.url)}" target="_blank" rel="noopener noreferrer">${esc(x.site)}</a>`;
        const links = present.map(chip).join("");
        const maybeLinks = maybe.map(chip).join("");
        out.insertAdjacentHTML("afterbegin", `<div class="block"><h4>👤 Comptes au nom « ${esc(best)} » — ${present.length} confirmé(s)${maybe.length ? `, ${maybe.length} à vérifier` : ""}</h4>
          <div class="muted">Présence publique du pseudo, dérivé de l'email. Clique un pseudo du bloc Rebond pour l'analyse complète.</div>
          <div class="chips">${links || "<span class='muted'>aucun confirmé</span>"}</div>
          ${maybe.length ? `<div class="muted" style="margin-top:6px">⚠️ Non vérifiable en auto (anti-bot / login) — à checker à la main :</div><div class="chips">${maybeLinks}</div>` : ""}</div>`);
        const uId = G.add("username", best); G.link(eId, uId);
        present.forEach((x) => G.link(uId, G.add("account", x.url, x.site, x.url)));
        deepPivot(best, out, uId);  // approfondie auto (sans await : ne bloque pas Gravatar/domaine/réputation)
      }
    } catch (e) {}
  }
  try {
    const gv = await postJSON("/api/osint/gravatar", { email });
    if (gv.exists && breachSeq === myRun) {
      const chips = linkChips([...(gv.accounts || []).map((a) => ({ label: a.site || a.username, url: a.url })), ...(gv.urls || [])]);
      out.insertAdjacentHTML("beforeend", `<div class="block"><h4>🧑 Gravatar — ${esc(gv.name || "profil public")}</h4>
        <div class="grav"><img class="grav-av" src="${esc(gv.avatar)}" alt=""/>
        <div><a href="${esc(gv.profile_url)}" target="_blank" rel="noopener noreferrer">${esc(gv.profile_url)}</a>
        <div class="chips">${chips}</div></div></div></div>`);
      (gv.accounts || []).forEach((a) => G.link(eId, G.add("account", a.url, a.site || a.username, a.url)));
    }
  } catch (e) {}
  try {
    const ed = await postJSON("/api/osint/email-domain", { email });
    if (ed.domain && breachSeq === myRun) {
      out.insertAdjacentHTML("beforeend", `<div class="block"><h4>✉️ Domaine de l'email — ${esc(ed.domain)}</h4>
        <div class="kv">${ed.deliverable ? "✅ adresse plausible (le domaine reçoit des mails)" : "⚠️ aucun MX — adresse probablement non délivrable"}${ed.provider ? ` · fournisseur : <b>${esc(ed.provider)}</b>` : ""}</div>
        ${(ed.mx || []).length ? `<div class="kv muted">MX : ${esc(ed.mx.join(", "))}</div>` : ""}
        <div class="kv muted">SPF ${ed.spf ? "✅" : "❌"} · DMARC ${ed.dmarc ? "✅" : "❌"}</div></div>`);
      G.link(eId, G.add("domain", ed.domain));
    }
  } catch (e) {}
  try {
    const er = await postJSON("/api/osint/emailrep", { email });
    if (er.reputation && breachSeq === myRun) {
      const flags = [er.suspicious && "suspect", er.blacklisted && "blacklisté", er.malicious && "activité malveillante",
        er.credentials_leaked && "identifiants fuités", er.data_breach && "vu dans une fuite"].filter(Boolean);
      const cls = (er.suspicious || er.malicious || er.credentials_leaked) ? "alert" : "kv";
      out.insertAdjacentHTML("beforeend", `<div class="block"><h4>🛡️ EmailRep — réputation ${esc(er.reputation)}</h4>
        <div class="${cls}">${er.references} référence(s)${flags.length ? " · " + esc(flags.join(" · ")) : " · rien de signalé"}</div>
        ${(er.profiles || []).length ? `<div class="kv">Profils liés : <b>${esc(er.profiles.join(", "))}</b></div>` : ""}
        ${er.last_seen ? `<div class="kv muted">Vu : ${esc(er.last_seen)}</div>` : ""}</div>`);
    }
  } catch (e) {}
}

/* ───────── Mot de passe ───────── */
async function runPwned() {
  const pw = $("pw-val").value;
  const out = $("pw-out");
  if (!pw) { $("pw-val").focus(); return; }
  setBusy(out, true, "Test k-anonymat…");
  const r = await postJSON("/api/osint/password", { password: pw });
  if (!r.checked) { out.innerHTML = `<div class="warn">${esc(r.error || "Service injoignable.")}</div>`; return; }
  out.innerHTML = r.pwned
    ? `<div class="alert">🚨 Compromis — vu <b>${r.count.toLocaleString("fr")}</b> fois dans des fuites. ${esc(r.verdict)}</div>`
    : `<div class="okbox">✅ ${esc(r.verdict)}</div>`;
}

/* ───────── Domaine ───────── */
async function runSpiderfoot() {
  const d = $("d-val").value.trim();
  const out = $("d-out");
  if (!d) { $("d-val").focus(); return; }
  setBusy(out, true, "SpiderFoot (Kali WSL)… (scan passif, plusieurs min)");
  const r = await postJSON("/api/osint/spiderfoot", { domain: d });
  if (r.error) { out.innerHTML = `<div class="warn">${esc(r.error)}</div>`; return; }
  const groups = r.groups || {};
  const types = Object.keys(groups).sort();
  if (!types.length) { out.innerHTML = `<div class="block"><h4>🕷️ SpiderFoot — ${esc(d)}</h4><div class="muted">Rien trouvé.</div></div>`; return; }
  const dId = G.add("domain", d);
  const blocks = types.map((t) => {
    const items = groups[t];
    const shown = items.slice(0, 20).map((v) => `<span class="chip">${esc(v)}</span>`).join("");
    const more = items.length > 20 ? `<span class="muted"> +${items.length - 20}</span>` : "";
    return `<div class="block"><h4>${esc(t)} <span class="muted">(${items.length})</span></h4><div class="chips">${shown}${more}</div></div>`;
  }).join("");
  out.innerHTML = `<div class="block"><h4>🕷️ SpiderFoot — ${esc(d)} (${types.length} type(s))</h4>${blocks}</div>`;
}
async function runHarvester() {
  const d = $("d-val").value.trim();
  const out = $("d-out");
  if (!d) { $("d-val").focus(); return; }
  setBusy(out, true, "theHarvester (Kali WSL)… (~1-3 min)");
  const r = await postJSON("/api/osint/theharvester", { domain: d });
  if (r.error) { out.innerHTML = `<div class="warn">${esc(r.error)}</div>`; return; }
  const emails = r.emails || [], hosts = r.hosts || [];
  const eRows = emails.map((e) => `<span class="chip">✉️ ${esc(e)}</span>`).join("");
  const hRows = hosts.map((h) => `<div class="hostrow"><a href="https://${esc(h)}" target="_blank" rel="noopener noreferrer">${esc(h)}</a></div>`).join("");
  out.innerHTML = `<div class="block"><h4>🌾 theHarvester — ${esc(d)} (${emails.length} email(s), ${hosts.length} hôte(s))</h4>`
    + (emails.length ? `<div class="chips">${eRows}</div>` : "")
    + (hRows || (emails.length ? "" : '<div class="muted">Rien trouvé.</div>')) + `</div>`;
  if (emails.length || hosts.length) { const dId = G.add("domain", d); emails.forEach((e) => G.link(dId, G.add("email", e))); hosts.forEach((h) => G.link(dId, G.add("domain", h))); }
}
async function runSubfinder() {
  const d = $("d-val").value.trim();
  const out = $("d-out");
  if (!d) { $("d-val").focus(); return; }
  setBusy(out, true, "Subfinder — énumération des sous-domaines… (~1 min)");
  const r = await postJSON("/api/osint/subfinder", { domain: d });
  if (r.error) { out.innerHTML = `<div class="warn">${esc(r.error)}</div>`; return; }
  const subs = r.subdomains || [];
  const rows = subs.map((s) => `<div class="hostrow"><a href="https://${esc(s)}" target="_blank" rel="noopener noreferrer">${esc(s)}</a></div>`).join("");
  out.innerHTML = `<div class="block"><h4>🌐 Subfinder — ${esc(d)} (${subs.length} sous-domaine(s))</h4>${rows || '<div class="muted">Aucun sous-domaine trouvé.</div>'}</div>`;
  if (subs.length) { const dId = G.add("domain", d); subs.forEach((s) => G.link(dId, G.add("domain", s))); }
}
async function runDomain() {
  const d = $("d-val").value.trim();
  const out = $("d-out");
  if (!d) { $("d-val").focus(); return; }
  setBusy(out, true, "Reconnaissance (crt.sh, HackerTarget, DNS, RDAP)…");
  const r = await postJSON("/api/osint/domain", { domain: d });
  if (!r.checked) { out.innerHTML = `<div class="warn">Échec de la reconnaissance.</div>`; return; }
  let h = `<div class="block"><h4>${esc(r.domain)} — ${r.sub_count} sous-domaine(s), ${r.resolved_count} résolu(s)</h4>`;
  h += `<div class="muted">Sources : ${esc((r.sources || []).join(", "))}</div>`;
  h += (r.hosts || []).slice(0, 80).map((x) => `<div class="hostrow"><b>${esc(x.host)}</b> <span class="muted">${esc((x.ips || []).join(", "))}</span></div>`).join("");
  const wb = r.wayback || {};
  if (wb.first || wb.last) h += `<div class="kv">🕰️ Archive web : ${esc(wb.first || "?")} → ${esc(wb.last || "?")} — <a href="${esc(wb.url)}" target="_blank" rel="noopener noreferrer">voir l'historique</a></div>`;
  const us = r.urlscan || {};
  if ((us.scans || []).length) {
    h += `<div class="kv">🔎 urlscan.io : ${us.total} scan(s) public(s)${(us.ips || []).length ? ` · IP vues : ${esc(us.ips.join(", "))}` : ""}</div>`;
    h += (us.scans || []).slice(0, 6).map((sc) => `<div class="hostrow muted">${esc(sc.time)} ${esc(sc.server || "")} <a href="${esc(sc.url)}" target="_blank" rel="noopener noreferrer">${esc(sc.url)}</a></div>`).join("");
  }
  const dns = r.dns || {};
  if ((dns.mx || []).length || (dns.ns || []).length) {
    h += `<div class="kv">✉️ Mail : <b>${esc(dns.provider || "—")}</b>${(dns.mx || []).length ? ` · MX : ${esc(dns.mx.join(", "))}` : ""}</div>`;
    if ((dns.ns || []).length) h += `<div class="kv muted">NS : ${esc(dns.ns.join(", "))}</div>`;
    h += `<div class="kv muted">SPF ${dns.spf ? "✅" : "❌"} · DMARC ${dns.dmarc ? "✅" : "❌"}</div>`;
  }
  const vt = r.vt;
  if (vt) {
    const bad = (vt.malicious || 0) + (vt.suspicious || 0);
    const cls = vt.malicious > 0 ? "alert" : bad > 0 ? "kv" : "kv muted";
    h += `<div class="${cls}">🛡️ VirusTotal : <b>${vt.malicious}</b> malveillant · ${vt.suspicious} suspect · ${vt.harmless} inoffensif · réputation ${vt.reputation} — <a href="${esc(vt.url)}" target="_blank" rel="noopener noreferrer">détails</a></div>`;
    if ((vt.categories || []).length) h += `<div class="kv muted">Catégories : ${esc(vt.categories.join(", "))}</div>`;
  }
  const hu = r.hunter;
  if (hu && ((hu.emails || []).length || hu.pattern)) {
    h += `<div class="block"><h4>📧 Emails du domaine (Hunter.io) — ${(hu.emails || []).length}</h4>`;
    if (hu.pattern) h += `<div class="kv muted">Format : <b>${esc(hu.pattern)}</b>${hu.organization ? ` · ${esc(hu.organization)}` : ""}</div>`;
    h += (hu.emails || []).map((e) => `<div class="hostrow"><b>${esc(e.value)}</b> <span class="muted">${esc([e.name, e.position].filter(Boolean).join(" · "))}${e.confidence ? ` · ${e.confidence}%` : ""}</span></div>`).join("");
    h += `<div class="muted">Clique un nœud email du graphe pour rebondir (fuites, Gravatar…).</div></div>`;
  }
  out.innerHTML = h + `</div>`;
  out.insertAdjacentHTML("beforeend", `<button id="d-export" style="margin-top:8px">📋 Exporter (.md)</button>`);
  $("d-export").onclick = () => downloadText(`domaine-${r.domain.replace(/[^a-z0-9]+/gi, "_")}.md`, dataToMarkdown("Domaine — " + r.domain, r));
  const dId = G.add("domain", r.domain);
  if (hu) (hu.emails || []).slice(0, 25).forEach((e) => G.link(dId, G.add("email", e.value)));
  (r.hosts || []).slice(0, 60).forEach((x) => { const hId = G.add("host", x.host); G.link(dId, hId); (x.ips || []).forEach((ip) => G.link(hId, G.add("ip", ip))); });
  (us.ips || []).slice(0, 20).forEach((ip) => G.link(dId, G.add("ip", ip)));
  (dns.mx || []).forEach((m) => G.link(dId, G.add("host", m)));
}

/* ───────── IP ───────── */
async function runIp() {
  const ip = $("i-val").value.trim();
  const out = $("i-out");
  if (!ip) { $("i-val").focus(); return; }
  setBusy(out, true, "Shodan InternetDB + RDAP…");
  const r = await postJSON("/api/osint/ip", { ip });
  const s = r.shodan || {};
  let h = `<div class="block"><h4>${esc(ip)}</h4>`;
  h += `<div class="kv">Ports : <b>${esc((s.ports || []).join(", ") || "—")}</b></div>`;
  if ((s.vulns || []).length) h += `<div class="alert">CVE connues : ${esc(s.vulns.join(", "))}</div>`;
  if ((s.hostnames || []).length) h += `<div class="kv">Hostnames : ${esc(s.hostnames.join(", "))}</div>`;
  if ((s.cpes || []).length) h += `<div class="kv muted">CPE : ${esc(s.cpes.join(", "))}</div>`;
  const g = r.geo || {};
  if (g.country) h += `<div class="kv">📍 ${esc([g.city, g.region, g.country].filter(Boolean).join(", "))}${g.maps ? ` — <a href="${esc(g.maps)}" target="_blank" rel="noopener noreferrer">carte</a>` : ""}</div>`;
  if (g.org || g.isp) h += `<div class="kv muted">Opérateur : ${esc(g.org || g.isp)} ${esc(g.as || "")}</div>`;
  const rev = r.reverse || [];
  if (rev.length) h += `<div class="kv">🔁 ${rev.length} domaine(s) hébergé(s) sur cette IP : ${esc(rev.slice(0, 30).join(", "))}${rev.length > 30 ? " …" : ""} <span class="muted">(clique un nœud domaine du graphe pour rebondir)</span></div>`;
  const ab = r.abuse;
  if (ab) {
    const cls = ab.score >= 50 ? "alert" : ab.score > 0 ? "kv" : "kv muted";
    h += `<div class="${cls}">🛡️ AbuseIPDB : score d'abus <b>${ab.score}/100</b> · ${ab.reports} signalement(s)${ab.last_reported ? ` (dernier ${esc(ab.last_reported)})` : ""}${ab.tor ? " · nœud Tor" : ""}</div>`;
    if (ab.isp || ab.usage || ab.domain) h += `<div class="kv muted">${esc([ab.isp, ab.usage, ab.domain].filter(Boolean).join(" · "))}</div>`;
  }
  const sf = r.shodan_full;
  if (sf) {
    h += `<div class="block"><h4>🛰️ Shodan (complet)</h4>`;
    h += `<div class="kv">${esc([sf.org, sf.isp].filter(Boolean).join(" · ") || "—")}${sf.os ? ` · OS : ${esc(sf.os)}` : ""}${sf.last_update ? ` · MAJ ${esc(sf.last_update)}` : ""}</div>`;
    if ((sf.tags || []).length) h += `<div class="kv">🏷️ ${esc(sf.tags.join(", "))}</div>`;
    if ((sf.hostnames || []).length) h += `<div class="kv muted">Hostnames : ${esc(sf.hostnames.join(", "))}</div>`;
    if ((sf.services || []).length) h += `<div class="kv muted">Services : ${esc(sf.services.map((x) => `${x.port}/${x.transport} ${x.product} ${x.version}`.trim()).join(" · "))}</div>`;
    h += `</div>`;
  }
  const cs = r.censys;
  if (cs) {
    h += `<div class="block"><h4>🌐 Censys</h4>`;
    h += `<div class="kv">${esc([cs.as_name && `${cs.as_name} (AS${cs.asn})`, [cs.city, cs.country].filter(Boolean).join(", ")].filter(Boolean).join(" · ") || "—")}${cs.os ? ` · OS : ${esc(cs.os)}` : ""}${cs.last_updated ? ` · MAJ ${esc(cs.last_updated)}` : ""}</div>`;
    if ((cs.names || []).length) h += `<div class="kv muted">Noms : ${esc(cs.names.join(", "))}</div>`;
    if ((cs.services || []).length) h += `<div class="kv muted">Services : ${esc(cs.services.map((x) => `${x.port}/${x.transport} ${x.name}`.trim()).join(" · "))}</div>`;
    h += `</div>`;
  }
  out.innerHTML = h + `</div>`;
  out.insertAdjacentHTML("beforeend", `<button id="ip-export" style="margin-top:8px">📋 Exporter (.md)</button>`);
  $("ip-export").onclick = () => downloadText(`ip-${r.ip.replace(/[^a-z0-9.]+/gi, "_")}.md`, dataToMarkdown("IP — " + r.ip, r));
  const ipId = G.add("ip", ip);
  if (g.lat != null && g.maps) G.link(ipId, G.add("gps", `${g.lat},${g.lon}`, `📍 ${g.city || g.country || "localisation"}`, g.maps));
  (s.hostnames || []).forEach((h2) => G.link(ipId, G.add("host", h2)));
  (s.vulns || []).slice(0, 20).forEach((v) => G.link(ipId, G.add("vuln", v)));
  rev.slice(0, 30).forEach((d) => G.link(ipId, G.add("domain", d)));
  if (ab && ab.domain) G.link(ipId, G.add("domain", ab.domain));
  if (sf) {
    (sf.domains || []).slice(0, 20).forEach((d) => G.link(ipId, G.add("domain", d)));
    (sf.vulns || []).slice(0, 20).forEach((v) => G.link(ipId, G.add("vuln", v)));
  }
  if (cs) (cs.names || []).slice(0, 20).forEach((n) => G.link(ipId, G.add("host", n)));
}

/* ───────── Photo / Vidéo ───────── */
function renderMeta(out, r) {
  let h = `<div class="block"><h4>${esc(r.filename || "")} <span class="muted">${esc(r.dimensions || r.meta?.resolution || "")} ${esc(r.format || r.meta?.format || "")}</span></h4>`;
  if (r.gps) h += `<div class="alert">📍 GPS ${r.gps.lat}, ${r.gps.lon} — <a href="${esc(r.gps.maps)}" target="_blank" rel="noopener noreferrer">carte</a></div>`;
  h += (r.findings || []).map((f) => `<div class="finding">${sevBadge(f.severity)} <b>${esc(f.label)}</b><div class="muted">${esc(f.detail)}</div></div>`).join("");
  h += (r.warnings || []).map((w) => `<div class="warn">${esc(w)}</div>`).join("");
  const det = r.detective;
  if (det && (det.reverse_search?.length || det.maps?.length || det.sun?.length)) {
    h += `<div class="block"><h4>🕵️ Pistes détective</h4>`;
    if (det.note) h += `<div class="muted">${esc(det.note)}</div>`;
    h += `<div class="chips">${linkChips([...(det.reverse_search || []), ...(det.maps || []), ...(det.sun || [])])}</div></div>`;
  }
  out.innerHTML = h + `</div>`;
  if (r.gps) G.add("gps", `${r.gps.lat},${r.gps.lon}`, "📍 GPS", r.gps.maps);
}
async function runExiftool(file, out) {
  setBusy(out, true, "ExifTool…");
  const fd = new FormData(); fd.append("file", file);
  let r;
  try { r = await (await fetch("/api/osint/exiftool", { method: "POST", body: fd })).json(); }
  catch (e) { out.innerHTML = `<div class="warn">Analyse impossible.</div>`; return; }
  if (r.error) { out.innerHTML = `<div class="warn">${esc(r.error)}</div>`; return; }
  const meta = r.meta || {};
  const keys = Object.keys(meta);
  const gpsLat = meta["Composite:GPSLatitude"] ?? meta["EXIF:GPSLatitude"];
  const gpsLon = meta["Composite:GPSLongitude"] ?? meta["EXIF:GPSLongitude"];
  const gps = (gpsLat != null && gpsLon != null)
    ? `<div class="alert">📍 GPS ${esc(gpsLat)}, ${esc(gpsLon)} — <a href="https://www.google.com/maps?q=${esc(gpsLat)},${esc(gpsLon)}" target="_blank" rel="noopener noreferrer">carte</a></div>` : "";
  const rows = keys.map((k) => `<div class="kv"><span class="muted">${esc(k)} :</span> ${esc(String(meta[k]))}</div>`).join("");
  out.innerHTML = `<div class="block"><h4>🧰 ExifTool — ${esc(r.filename)} (${keys.length} champ(s))</h4>${gps}${rows || '<div class="muted">Aucune métadonnée.</div>'}</div>`;
  if (gpsLat != null && gpsLon != null) G.add("gps", `${gpsLat},${gpsLon}`, "📍 GPS", `https://www.google.com/maps?q=${gpsLat},${gpsLon}`);
}
async function uploadMeta(url, file, out) {
  setBusy(out, true, "Analyse…");
  const fd = new FormData(); fd.append("file", file);
  try { const r = await (await fetch(url, { method: "POST", body: fd })).json(); renderMeta(out, r); }
  catch (e) { out.innerHTML = `<div class="warn">Analyse impossible.</div>`; }
}

/* ───────── Téléphone (hors-ligne) ───────── */
async function runPhoneInfoga() {
  const n = $("tel-val").value.trim();
  const out = $("tel-out");
  if (!n) { $("tel-val").focus(); return; }
  setBusy(out, true, "PhoneInfoga…");
  const r = await postJSON("/api/osint/phoneinfoga", { number: n });
  if (r.error) { out.innerHTML = `<div class="warn">${esc(r.error)}</div>`; return; }
  const links = r.links || [];
  const byCat = {};
  links.forEach((l) => { (byCat[l.category] = byCat[l.category] || []).push(l.url); });
  const blocks = Object.entries(byCat).map(([cat, urls]) =>
    `<div class="block"><h4>${esc(cat)}</h4><div class="chips">${urls.map((u, i) =>
      `<a class="chip" href="${esc(u)}" target="_blank" rel="noopener noreferrer">🔗 ${i + 1}</a>`).join("")}</div></div>`).join("");
  out.innerHTML = `<div class="block"><h4>🔭 PhoneInfoga — ${esc(n)} (${links.length} lien(s))</h4></div>${blocks || '<div class="muted">Aucun lien.</div>'}`;
}
async function runPhone() {
  const n = $("tel-val").value.trim();
  const out = $("tel-out");
  if (!n) { $("tel-val").focus(); return; }
  setBusy(out, true, "Analyse…");
  const r = await postJSON("/api/osint/phone", { number: n });
  if (!r.valid && !r.possible) { out.innerHTML = `<div class="warn">Numéro non valide. Ajoute l'indicatif international (ex. +33 6 12 …).</div>`; return; }
  const rows = [["Validité", r.valid ? "✅ valide" : "⚠️ possible mais non confirmé"],
    ["Pays", `${esc(r.country || "—")} (+${r.country_code})`], ["Type de ligne", esc(r.line_type || "—")],
    ["Opérateur", esc(r.carrier || "—")], ["Fuseau(x)", esc((r.timezones || []).join(", ") || "—")],
    ["International", esc(r.international || "")], ["National", esc(r.national || "")], ["E.164", esc(r.e164 || "")]];
  out.innerHTML = `<div class="block"><h4>📞 ${esc(r.international || n)}</h4>`
    + rows.map(([k, v]) => `<div class="kv"><span class="muted">${k} :</span> ${v}</div>`).join("")
    + `<div class="muted">Analyse 100% hors-ligne (aucune requête réseau).</div></div>`;
}

/* ───────── Bitcoin ───────── */
async function runBitcoin() {
  const a = $("btc-val").value.trim();
  const out = $("btc-out");
  if (!a) { $("btc-val").focus(); return; }
  setBusy(out, true, "Interrogation blockchain.info…");
  const r = await postJSON("/api/osint/bitcoin", { address: a });
  if (!r.address) { out.innerHTML = `<div class="warn">Adresse introuvable ou service injoignable.</div>`; return; }
  out.innerHTML = `<div class="block"><h4>₿ ${esc(r.address)}</h4>
    <div class="kv"><span class="muted">Solde :</span> <b>${r.balance_btc} BTC</b></div>
    <div class="kv"><span class="muted">Transactions :</span> ${r.tx_count.toLocaleString("fr")}</div>
    <div class="kv"><span class="muted">Total reçu :</span> ${r.received_btc} BTC · <span class="muted">envoyé :</span> ${r.sent_btc} BTC</div>
    <div class="chips"><a class="chip" href="${esc(r.url)}" target="_blank" rel="noopener noreferrer">Explorer</a></div></div>`;
  G.add("bitcoin", r.address, `₿ ${r.address.slice(0, 10)}…`, r.url);
}

async function runCompany() {
  const q = $("co-val").value.trim();
  const out = $("co-out");
  if (!q) { $("co-val").focus(); return; }
  setBusy(out, true, "Recherche (annuaire des entreprises)…");
  const r = await postJSON("/api/osint/company", { query: q });
  if (!r.companies || !r.companies.length) { out.innerHTML = `<div class="warn">Aucune société trouvée (ou service injoignable / limite atteinte).</div>`; return; }
  let h = `<div class="block"><h4>🏢 ${esc(r.query)} — ${r.count} résultat(s)</h4>`;
  h += r.companies.map((c) => `<div class="hostrow"><b>${esc(c.name)}</b> <span class="muted">${esc([c.siren && "SIREN " + c.siren, c.city, c.status === "active" ? "active" : c.status, c.date].filter(Boolean).join(" · "))}</span>${c.url ? ` <a href="${esc(c.url)}" target="_blank" rel="noopener noreferrer">fiche</a>` : ""}${(c.directors || []).length ? `<div class="muted">Dirigeants : ${esc(c.directors.join(", "))}</div>` : ""}</div>`).join("");
  h += `<div class="muted">Clique un nœud entreprise du graphe pour ouvrir sa fiche.</div></div>`;
  out.innerHTML = h;
  out.insertAdjacentHTML("beforeend", `<button id="co-export" style="margin-top:8px">📋 Exporter (.md)</button>`);
  $("co-export").onclick = () => downloadText(`entreprise-${r.query.replace(/[^a-z0-9]+/gi, "_")}.md`, dataToMarkdown("Entreprise — " + r.query, r));
  r.companies.slice(0, 15).forEach((c) => G.add("company", c.url || c.name, `🏢 ${c.name}`, c.url));
}

async function runFlight() {
  const q = $("fl-val").value.trim();
  const out = $("fl-out");
  if (!q) { $("fl-val").focus(); return; }
  setBusy(out, true, "Interrogation OpenSky…");
  const r = await postJSON("/api/osint/flight", { query: q });
  if (!r.aircraft || !r.aircraft.length) { out.innerHTML = `<div class="warn">Aucun aéronef trouvé (hors couverture, au sol sans position, ou service injoignable).</div>`; return; }
  let h = `<div class="block"><h4>✈️ ${esc(r.query)} — ${r.aircraft.length} aéronef(s)</h4>`;
  h += r.aircraft.map((a) => {
    const alt = a.geo_alt_m ?? a.baro_alt_m;
    const parts = [a.country, a.on_ground ? "au sol" : (alt != null ? Math.round(alt) + " m" : null),
                   a.velocity_ms != null ? Math.round(a.velocity_ms * 3.6) + " km/h" : null,
                   a.squawk ? "squawk " + a.squawk : null].filter(Boolean);
    return `<div class="hostrow"><b>${esc(a.callsign || a.icao24)}</b> <span class="muted">${esc(parts.join(" · "))}</span>${a.map_url ? ` <a href="${esc(a.map_url)}" target="_blank" rel="noopener noreferrer">position</a>` : ""}</div>`;
  }).join("");
  h += `</div>`;
  out.innerHTML = h;
  out.insertAdjacentHTML("beforeend", `<button id="fl-export" style="margin-top:8px">📋 Exporter (.md)</button>`);
  $("fl-export").onclick = () => downloadText(`vol-${r.query.replace(/[^a-z0-9]+/gi, "_")}.md`, dataToMarkdown("Vol — " + r.query, r));
  r.aircraft.forEach((a) => G.add("flight", a.icao24, `✈️ ${a.callsign || a.icao24}`, a.map_url));
}

function downloadText(name, text) {
  const blob = new Blob([text], { type: "text/markdown;charset=utf-8" });
  const a = document.createElement("a");
  a.href = URL.createObjectURL(blob); a.download = name; a.click();
  setTimeout(() => URL.revokeObjectURL(a.href), 2000);
}

// Sérialiseur générique objet → markdown lisible (réutilisé par les fiches IP et Domaine).
function dataToMarkdown(title, obj) {
  const skip = new Set(["checked", "maps", "map_url", "url"]);
  const lines = [`# ${title}`, `_OSINT Console — export du ${new Date().toISOString().slice(0, 10)}_`, ""];
  const kv = (o) => Object.entries(o).filter(([, x]) => x != null && x !== "").map(([k, x]) => `${k}: ${x}`).join(" · ");
  const walk = (o, depth) => {
    for (const [k, v] of Object.entries(o)) {
      if (skip.has(k) || v == null || v === "" || (Array.isArray(v) && !v.length)) continue;
      if (Array.isArray(v)) {
        lines.push(`${"#".repeat(Math.min(depth + 2, 6))} ${k} (${v.length})`);
        v.forEach((it) => lines.push("- " + (it && typeof it === "object" ? kv(it) : it)));
        lines.push("");
      } else if (typeof v === "object") {
        lines.push(`${"#".repeat(Math.min(depth + 2, 6))} ${k}`);
        walk(v, depth + 1);
      } else {
        lines.push(`- **${k}** : ${v}`);
      }
    }
  };
  walk(obj, 0);
  return lines.join("\n");
}

function reportToMarkdown(r) {
  const L = [`# Fiche OSINT — ${r.target}`, ""];
  if (r.breaches) {
    L.push(`## Fuites (${r.breaches.count})`);
    if (!r.breaches.checked) L.push("_sources injoignables_");
    r.breaches.items.forEach((b) => L.push(`- ${b.name}${b.date ? " (" + b.date + ")" : ""}${b.password_exposed ? " — mot de passe exposé" : ""}`));
    if ((r.breaches.urgent_change || []).length) L.push(`> ⚠ Mot de passe exposé : ${r.breaches.urgent_change.join(", ")}`);
    L.push("");
  }
  if (r.github) L.push(`## GitHub`, `- ${r.github.login} (${r.github.via || ""}) — ${r.github.url}`, "");
  if (r.gravatar) L.push(`## Gravatar`, `- ${r.gravatar.profile_url} (${(r.gravatar.accounts || []).length} comptes liés)`, "");
  if (r.email_domain) { const d = r.email_domain; L.push(`## Domaine`, `- ${d.domain} — ${d.deliverable ? "délivrable" : "non délivrable"}${d.provider ? " · " + d.provider : ""} · SPF ${d.spf ? "oui" : "non"} · DMARC ${d.dmarc ? "oui" : "non"}`, ""); }
  r.pseudos.forEach((p) => {
    L.push(`## Pseudo ${p.pseudo} — présent sur ${p.present.length} plateforme(s)`);
    p.present.forEach((a) => L.push(`- ${a.site} : ${a.url}`));
    if (p.github) L.push(`- GitHub : ${p.github.login} — ${p.github.url}`);
    if (p.gitlab) L.push(`- GitLab : ${p.gitlab.username} — ${p.gitlab.url}`);
    (p.liens || []).forEach((l) => L.push(`- ${l.label} : ${l.url}`));
    (p.emails || []).forEach((e) => L.push(`- ✉️ Email trouvé : ${e}`));
    (p.keybase && p.keybase.proofs || []).forEach((k) => L.push(`- Keybase/${k.type || "lien"} : ${k.name} — ${k.url}`));
    L.push("");
  });
  L.push(`_Généré par OSINT Console le ${new Date().toISOString().slice(0, 10)}_`);
  return L.join("\n");
}

async function runReport() {
  const t = $("rep-val").value.trim();
  const out = $("rep-out");
  if (!t) { $("rep-val").focus(); return; }
  setBusy(out, true, "Agrégation des sources publiques…");
  const r = await postJSON("/api/osint/report", { target: t });
  if (!r.target) { out.innerHTML = `<div class="warn">Rien d'exploitable (service injoignable).</div>`; return; }
  const rootId = G.add(r.is_email ? "email" : "username", r.target, (r.is_email ? "✉ " : "👤 ") + r.target);
  let h = `<div class="block"><h4>🧩 ${esc(r.target)}</h4>`;
  if (r.breaches) {
    h += `<div class="kv"><span class="muted">Fuites :</span> <b>${r.breaches.count}</b>${r.breaches.checked ? "" : ` <span class="muted">(sources injoignables)</span>`}</div>`;
    if (r.breaches.items.length) h += `<div class="muted">${r.breaches.items.map((b) => esc(b.name) + (b.password_exposed ? " 🔑" : "")).join(", ")}</div>`;
    if ((r.breaches.urgent_change || []).length) h += `<div class="warn">⚠ Mot de passe exposé — à changer sur : ${esc(r.breaches.urgent_change.join(", "))}</div>`;
  }
  if (r.github) { const id = G.add("account", r.github.url, `🐙 ${r.github.login}`, r.github.url); G.link(rootId, id); h += `<div class="kv"><span class="muted">GitHub :</span> <a href="${esc(r.github.url)}" target="_blank" rel="noopener noreferrer">${esc(r.github.login)}</a> <span class="muted">(${esc(r.github.via || "")})</span></div>`; }
  if (r.gravatar) h += `<div class="kv"><span class="muted">Gravatar :</span> <a href="${esc(r.gravatar.profile_url)}" target="_blank" rel="noopener noreferrer">profil</a> <span class="muted">(${(r.gravatar.accounts || []).length} compte(s) liés)</span></div>`;
  if (r.email_domain) { const d = r.email_domain; h += `<div class="kv"><span class="muted">Domaine :</span> ${esc(d.domain)} · ${d.deliverable ? "délivrable" : "non délivrable"}${d.provider ? " · " + esc(d.provider) : ""} · SPF ${d.spf ? "oui" : "non"} · DMARC ${d.dmarc ? "oui" : "non"}</div>`; }
  r.pseudos.forEach((p) => {
    const pid = G.add("username", p.pseudo, `👤 ${p.pseudo}`); G.link(rootId, pid);
    h += `<div class="hostrow"><b>👤 ${esc(p.pseudo)}</b> <span class="muted">— présent sur ${p.present.length} plateforme(s)</span></div>`;
    if (p.present.length) h += `<div class="chips">${p.present.map((a) => `<a class="chip" href="${esc(a.url)}" target="_blank" rel="noopener noreferrer">${esc(a.site)}</a>`).join("")}</div>`;
    p.present.forEach((a) => { const aid = G.add("account", a.url, a.site, a.url); G.link(pid, aid); });
    if ((p.liens || []).length) {
      h += `<div class="chips">${p.liens.map((l) => `<a class="chip" href="${esc(l.url)}" target="_blank" rel="noopener noreferrer">${esc(l.label)}</a>`).join("")}</div>`;
      p.liens.forEach((l) => G.link(pid, G.add("account", l.url, l.label, l.url)));
    }
    if ((p.emails || []).length) {
      h += `<div class="kv"><span class="muted">✉️ Email(s) trouvé(s) :</span> <b>${p.emails.map(esc).join(", ")}</b> <span class="muted">(clique le nœud email du graphe pour rebondir)</span></div>`;
      p.emails.forEach((e) => G.link(pid, G.add("email", e, "✉️ " + e, "")));
    }
    if (p.gitlab) { const gid = G.add("account", p.gitlab.url, "GitLab:" + p.gitlab.username, p.gitlab.url); G.link(pid, gid); h += `<div class="kv"><span class="muted">🦊 GitLab :</span> <a href="${esc(p.gitlab.url)}" target="_blank" rel="noopener noreferrer">${esc(p.gitlab.username)}</a>${p.gitlab.name ? " <span class=\"muted\">" + esc(p.gitlab.name) + "</span>" : ""}</div>`; }
    if (p.keybase && (p.keybase.proofs || []).length) {
      h += `<div class="chips"><span class="muted">🔐 Keybase (vérifiés) :</span> ${p.keybase.proofs.map((k) => `<a class="chip" href="${esc(k.url)}" target="_blank" rel="noopener noreferrer">${esc((k.type || "lien") + ": " + k.name)}</a>`).join("")}</div>`;
      const kid = G.add("account", p.keybase.profile_url, "Keybase:" + p.keybase.username, p.keybase.profile_url); G.link(pid, kid);
      p.keybase.proofs.forEach((k) => G.link(kid, G.add("account", k.url, (k.type || "lien") + ":" + k.name, k.url)));
    }
  });
  h += `<button id="rep-export" style="margin-top:8px">📋 Exporter (.md)</button></div>`;
  out.innerHTML = h;
  $("rep-export").onclick = () => downloadText(`fiche-osint-${r.target.replace(/[^a-z0-9]+/gi, "_")}.md`, reportToMarkdown(r));
}

/* ───────── Ethereum ───────── */
async function runEth() {
  const a = $("eth-val").value.trim();
  const out = $("eth-out");
  if (!a) { $("eth-val").focus(); return; }
  setBusy(out, true, "Interrogation Blockscout…");
  const r = await postJSON("/api/osint/eth", { address: a });
  if (!r.address) { out.innerHTML = `<div class="warn">Adresse introuvable ou service injoignable.</div>`; return; }
  out.innerHTML = `<div class="block"><h4>⟠ ${esc(r.address)}${r.ens ? ` <span class="sev info">${esc(r.ens)}</span>` : ""}</h4>
    <div class="kv"><span class="muted">Solde :</span> <b>${r.balance_eth} ETH</b>${r.usd != null ? ` <span class="muted">(≈ ${r.usd.toLocaleString("fr")} $)</span>` : ""}</div>
    ${r.tx_count != null ? `<div class="kv"><span class="muted">Transactions :</span> ${r.tx_count.toLocaleString("fr")}</div>` : ""}
    <div class="chips"><a class="chip" href="${esc(r.url)}" target="_blank" rel="noopener noreferrer">Explorer</a></div></div>`;
  const id = G.add("eth", r.address, `⟠ ${r.ens || r.address.slice(0, 10) + "…"}`, r.url);
  if (r.ens) G.link(id, G.add("account", "https://app.ens.domains/" + r.ens, r.ens, "https://app.ens.domains/" + r.ens));
}

/* ───────── Surveillance ───────── */
function timeAgo(iso) {
  if (!iso) return "jamais contrôlé";
  const s = (Date.now() - new Date(iso).getTime()) / 1000;
  if (s < 60) return "à l'instant"; if (s < 3600) return `il y a ${Math.floor(s / 60)} min`;
  if (s < 86400) return `il y a ${Math.floor(s / 3600)} h`; return `il y a ${Math.floor(s / 86400)} j`;
}
function renderWatch(entries) {
  const box = $("watch-list");
  if (!entries.length) { box.innerHTML = `<div class="muted">Aucune cible surveillée.</div>`; return; }
  box.innerHTML = entries.map((e) => `<div class="watch-item" data-id="${e.id}">
    <div class="watch-h"><span class="pill">${esc(e.kind)}</span> <b>${esc(e.value)}</b>
      ${e.label ? `<span class="muted">${esc(e.label)}</span>` : ""}
      <span class="muted when">${esc(timeAgo(e.last_check))}</span>
      <span class="watch-act"><button class="w-check" data-id="${e.id}">🔄</button><button class="w-del" data-id="${e.id}">✖</button></span></div>
    <div class="watch-res" hidden></div></div>`).join("");
  box.querySelectorAll(".w-check").forEach((b) => b.onclick = () => watchCheck(+b.dataset.id));
  box.querySelectorAll(".w-del").forEach((b) => b.onclick = () => watchRemove(+b.dataset.id));
}
async function loadWatch() { try { const r = await (await fetch("/api/watch/list")).json(); renderWatch(r.entries || []); } catch (e) {} loadHistory(); }
function renderHistory(events) {
  const box = $("watch-hist"); if (!box) return;
  if (!events.length) { box.innerHTML = ""; return; }
  const recentNew = events.filter((e) => e.change === "new" && (Date.now() - new Date(e.ts).getTime()) < 86400000).length;
  const badge = recentNew ? ` <span class="pill alert-pill">🔴 ${recentNew} nouveauté(s) sous 24 h</span>` : "";
  box.innerHTML = `<h3>🕑 Historique des changements <span class="sub">— ${events.length} événement(s) datés</span>${badge} <button id="hist-export">📋 Exporter (.md)</button></h3>`
    + events.map((e) => {
        const sign = e.change === "new"
          ? `<span class="hist-new">+ ${esc(e.label)}</span>`
          : `<span class="hist-gone">− ${esc(e.label)}</span>`;
        const who = esc(e.value || e.watch_label || "cible supprimée");
        return `<div class="hist-row"><span class="muted when">${esc(timeAgo(e.ts))}</span> <span class="pill">${esc(e.kind || "?")}</span> <b>${who}</b> ${sign}</div>`;
      }).join("");
  $("hist-export").onclick = () => downloadText("historique-surveillance.md", dataToMarkdown("Historique de surveillance", { evenements: events }));
}
async function loadHistory() { try { const r = await (await fetch("/api/watch/history")).json(); renderHistory(r.events || []); } catch (e) {} }
async function loadInterval() { try { const r = await (await fetch("/api/watch/interval")).json(); $("watch-interval").value = r.hours ?? 0; } catch (e) {} }
async function saveInterval() {
  const h = Math.max(0, Math.min(168, parseInt($("watch-interval").value, 10) || 0));
  const r = await postJSON("/api/watch/interval", { hours: h });
  $("watch-interval").value = r.hours ?? h;
}
async function watchAdd() {
  const kind = $("watch-kind").value, value = $("watch-value").value.trim(), label = $("watch-label").value.trim();
  if (!value) { $("watch-value").focus(); return; }
  await postJSON("/api/watch/add", { kind, value, label });
  $("watch-value").value = ""; $("watch-label").value = ""; loadWatch();
}
async function watchRemove(id) { await postJSON("/api/watch/remove", { id }); loadWatch(); }
function renderWatchRes(el, r) {
  if (!el) return; el.hidden = false;
  if (!r.ok) { el.className = "watch-res warn"; el.textContent = "✖ " + (r.error || "Contrôle impossible."); return; }
  const nb = (r.new || []).length, gb = (r.resolved || []).length;
  if (r.first_check) { el.className = "watch-res base"; el.innerHTML = `📌 Référence établie : ${r.total} élément(s) connu(s).`; return; }
  if (!nb && !gb) { el.className = "watch-res ok"; el.innerHTML = `✅ Aucune nouveauté (${r.total} connue(s)).`; return; }
  el.className = nb ? "watch-res alert" : "watch-res ok";
  let h = "";
  if (nb) h += `🚨 <b>${nb} NOUVELLE(S)</b> :<ul>${r.new.map((x) => `<li>${esc(x.label)}</li>`).join("")}</ul>`;
  if (gb) h += `✔ ${gb} disparue(s) : ${r.resolved.map((x) => esc(x.label)).join(", ")}`;
  el.innerHTML = h;
}
async function watchCheck(id) {
  const item = document.querySelector(`.watch-item[data-id="${id}"]`);
  const el = item ? item.querySelector(".watch-res") : null;
  if (el) { el.hidden = false; el.className = "watch-res running"; el.textContent = "Contrôle…"; }
  try { renderWatchRes(el, await postJSON("/api/watch/check", { id })); loadWatch(); }
  catch (e) { if (el) { el.className = "watch-res warn"; el.textContent = "✖ Serveur injoignable."; } }
}
async function watchCheckAll() {
  const btn = $("watch-checkall"); btn.disabled = true; const t = btn.textContent; btn.textContent = "⏳…";
  try {
    const r = await postJSON("/api/watch/check-all", {});
    (r.results || []).forEach((res) => {
      const item = document.querySelector(`.watch-item[data-id="${res.id}"]`);
      if (item) renderWatchRes(item.querySelector(".watch-res"), res);
    });
  } finally { btn.disabled = false; btn.textContent = t; loadWatch(); }
}

/* ───────── Réglages HIBP ───────── */
async function loadSettings() {
  try { const r = await (await fetch("/api/settings")).json(); $("hibp-state").textContent = "HIBP : " + (r.hibp_configured ? "clé ✓" : "aucune clé"); } catch (e) {}
}
async function saveKeys() {
  await postJSON("/api/settings", {
    hibp_api_key: $("hibp-key").value.trim(),
    abuseipdb_api_key: $("abuseipdb-key").value.trim(),
    vt_api_key: $("vt-key").value.trim(),
    hunter_api_key: $("hunter-key").value.trim(),
    emailrep_api_key: $("emailrep-key").value.trim(),
    shodan_api_key: $("shodan-key").value.trim(),
    censys_api_id: $("censys-id").value.trim(),
    censys_api_secret: $("censys-secret").value.trim(),
  });
  ["hibp-key", "abuseipdb-key", "vt-key", "hunter-key", "emailrep-key", "shodan-key", "censys-id", "censys-secret"].forEach((id) => $(id).value = "");
  $("settings").hidden = true; loadSettings();
}

/* ───────── init ───────── */
function bindEnter(id, fn) { $(id).addEventListener("keydown", (e) => { if (e.key === "Enter") fn(); }); }
window.addEventListener("DOMContentLoaded", () => {
  $("ver").textContent = "v" + APP_VERSION;
  G.init();
  $("graph-clear").onclick = () => G.reset();
  $("graph-png").onclick = () => {
    const src = $("graph").querySelector("canvas");
    if (!src) return;
    const c = document.createElement("canvas");
    c.width = src.width; c.height = src.height;
    const ctx = c.getContext("2d");
    ctx.fillStyle = "#0b1017"; ctx.fillRect(0, 0, c.width, c.height);
    ctx.drawImage(src, 0, 0);
    const a = document.createElement("a");
    a.href = c.toDataURL("image/png"); a.download = "graphe-osint.png"; a.click();
  };
  $("p-go").onclick = runPerson; $("p-live").onclick = runPersonLive; $("p-deep").onclick = runPersonDeep;
  $("b-go").onclick = runBreach; bindEnter("b-email", runBreach); $("b-holehe").onclick = runHolehe;
  $("pw-go").onclick = runPwned; bindEnter("pw-val", runPwned);
  $("d-go").onclick = runDomain; bindEnter("d-val", runDomain); $("d-subfinder").onclick = runSubfinder; $("d-harvester").onclick = runHarvester; $("d-spiderfoot").onclick = runSpiderfoot;
  $("i-go").onclick = runIp; bindEnter("i-val", runIp);
  $("tel-go").onclick = runPhone; bindEnter("tel-val", runPhone); $("tel-pi").onclick = runPhoneInfoga;
  $("btc-go").onclick = runBitcoin; bindEnter("btc-val", runBitcoin);
  $("co-go").onclick = runCompany; bindEnter("co-val", runCompany);
  $("rep-go").onclick = runReport; bindEnter("rep-val", runReport);
  $("fl-go").onclick = runFlight; bindEnter("fl-val", runFlight);
  $("eth-go").onclick = runEth; bindEnter("eth-val", runEth);
  $("ph-pick").onclick = () => $("ph-file").click();
  $("ph-file").onchange = (e) => { const f = e.target.files[0]; if (f) { $("ph-name").textContent = f.name; uploadMeta("/api/osint/photo", f, $("ph-out")); } };
  $("ef-pick").onclick = () => $("ef-file").click();
  $("ef-file").onchange = (e) => { const f = e.target.files[0]; if (f) { $("ph-name").textContent = f.name; runExiftool(f, $("ph-out")); } };
  $("doc-pick").onclick = () => $("doc-file").click();
  $("doc-file").onchange = (e) => { const f = e.target.files[0]; if (f) { $("doc-name").textContent = f.name; uploadMeta("/api/osint/doc", f, $("doc-out")); } };
  $("vi-pick").onclick = () => $("vi-file").click();
  $("vi-file").onchange = (e) => { const f = e.target.files[0]; if (f) { $("vi-name").textContent = f.name; uploadMeta("/api/osint/video", f, $("vi-out")); } };
  $("watch-add-btn").onclick = watchAdd; bindEnter("watch-value", watchAdd);
  $("watch-checkall").onclick = watchCheckAll;
  $("watch-interval-save").onclick = saveInterval; loadInterval();
  $("settings-btn").onclick = () => { $("settings").hidden = !$("settings").hidden; };
  $("hibp-save").onclick = saveKeys; $("abuseipdb-save").onclick = saveKeys; $("vt-save").onclick = saveKeys; $("hunter-save").onclick = saveKeys; $("emailrep-save").onclick = saveKeys; $("shodan-save").onclick = saveKeys; $("censys-save").onclick = saveKeys;
  loadWatch(); loadSettings();
  fetch("/api/health").then((r) => r.json()).then((h) => { $("ffprobe-state").textContent = h.ffprobe ? "ffprobe ✓ (vidéo active)" : "ffprobe absent (vidéo désactivée)"; }).catch(() => {});
});
