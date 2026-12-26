"use strict";
const APP_VERSION = "0.2.0";
const $ = (id) => document.getElementById(id);
const esc = (s) => String(s == null ? "" : s).replace(/[&<>"]/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;" }[c]));
const SEVC = { critical: "crit", high: "high", medium: "med", low: "low", info: "info" };

async function postJSON(url, body) {
  const r = await fetch(url, { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify(body || {}) });
  return r.json();
}
function setBusy(el, on, msg) { el.innerHTML = on ? `<div class="muted">${esc(msg || "…")}</div>` : el.innerHTML; }
function linkChips(list) {
  return (list || []).map((x) => `<a class="chip" href="${esc(x.url)}" target="_blank" rel="noopener noreferrer">${esc(x.label || x.site)}</a>`).join("");
}
function sevBadge(sev) { return `<span class="sev ${SEVC[sev] || "info"}">${esc(sev)}</span>`; }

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
  out.innerHTML = h || `<div class="muted">Aucune piste.</div>`;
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
}

/* ───────── Fuites email ───────── */
async function runBreach() {
  const email = $("b-email").value.trim();
  const out = $("b-out");
  if (!email) { $("b-email").focus(); return; }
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
  out.innerHTML = h + `</div>`;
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
  out.innerHTML = h + `</div>`;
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
}
async function uploadMeta(url, file, out) {
  setBusy(out, true, "Analyse…");
  const fd = new FormData(); fd.append("file", file);
  try { const r = await (await fetch(url, { method: "POST", body: fd })).json(); renderMeta(out, r); }
  catch (e) { out.innerHTML = `<div class="warn">Analyse impossible.</div>`; }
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
async function loadWatch() { try { const r = await (await fetch("/api/watch/list")).json(); renderWatch(r.entries || []); } catch (e) {} }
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
async function saveHibp() {
  await postJSON("/api/settings", { hibp_api_key: $("hibp-key").value.trim() });
  $("hibp-key").value = ""; $("settings").hidden = true; loadSettings();
}

/* ───────── init ───────── */
function bindEnter(id, fn) { $(id).addEventListener("keydown", (e) => { if (e.key === "Enter") fn(); }); }
window.addEventListener("DOMContentLoaded", () => {
  $("ver").textContent = "v" + APP_VERSION;
  $("p-go").onclick = runPerson; $("p-live").onclick = runPersonLive;
  $("b-go").onclick = runBreach; bindEnter("b-email", runBreach);
  $("pw-go").onclick = runPwned; bindEnter("pw-val", runPwned);
  $("d-go").onclick = runDomain; bindEnter("d-val", runDomain);
  $("i-go").onclick = runIp; bindEnter("i-val", runIp);
  $("ph-pick").onclick = () => $("ph-file").click();
  $("ph-file").onchange = (e) => { const f = e.target.files[0]; if (f) { $("ph-name").textContent = f.name; uploadMeta("/api/osint/photo", f, $("ph-out")); } };
  $("vi-pick").onclick = () => $("vi-file").click();
  $("vi-file").onchange = (e) => { const f = e.target.files[0]; if (f) { $("vi-name").textContent = f.name; uploadMeta("/api/osint/video", f, $("vi-out")); } };
  $("watch-add-btn").onclick = watchAdd; bindEnter("watch-value", watchAdd);
  $("watch-checkall").onclick = watchCheckAll;
  $("settings-btn").onclick = () => { $("settings").hidden = !$("settings").hidden; };
  $("hibp-save").onclick = saveHibp;
  loadWatch(); loadSettings();
  fetch("/api/health").then((r) => r.json()).then((h) => { $("ffprobe-state").textContent = h.ffprobe ? "ffprobe ✓ (vidéo active)" : "ffprobe absent (vidéo désactivée)"; }).catch(() => {});
});
