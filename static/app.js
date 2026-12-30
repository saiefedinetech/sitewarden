"use strict";
const LANGS = ["en", "fr", "de", "es", "zh"];
const LEVELS = ["critical", "high", "medium", "low"];
const AREAS = ["connection", "domain", "page", "files"];
const $ = (id) => document.getElementById(id);
const cache = {};
let text, lang, report = null, proof = null, proofFailed = false, error = null, scanning = null, verifying = false;

// Snippets are the same in every language. "{domain}" is filled in from the finding.
const HSTS = "Strict-Transport-Security: max-age=31536000";
const EXAMPLES = {
  redirect_missing: "# nginx\nserver {\n  listen 80;\n  return 301 https://$host$request_uri;\n}",
  tls_old: "# nginx\nssl_protocols TLSv1.2 TLSv1.3;",
  hsts_missing: HSTS, hsts_short: HSTS,
  spf_missing: "{domain}  TXT  \"v=spf1 -all\"",
  dmarc_missing: "_dmarc.{domain}  TXT  \"v=DMARC1; p=none; rua=mailto:dmarc@{domain}\"",
  dmarc_none: "_dmarc.{domain}  TXT  \"v=DMARC1; p=quarantine; rua=mailto:dmarc@{domain}\"",
  csp_missing: "Content-Security-Policy-Report-Only: default-src 'self'; object-src 'none'; base-uri 'self'",
  frame_missing: "Content-Security-Policy: frame-ancestors 'self'\nX-Frame-Options: SAMEORIGIN",
  nosniff_missing: "X-Content-Type-Options: nosniff",
  referrer_missing: "Referrer-Policy: strict-origin-when-cross-origin",
  cookie_secure: "Set-Cookie: name=value; Secure; HttpOnly; SameSite=Lax",
  cookie_httponly: "Set-Cookie: name=value; Secure; HttpOnly; SameSite=Lax",
  cookie_samesite: "Set-Cookie: name=value; Secure; HttpOnly; SameSite=Lax",
  env_exposed: "# nginx\nlocation ~ /\\.(?!well-known) { deny all; }",
  git_exposed: "# nginx\nlocation ~ /\\.(?!well-known) { deny all; }",
  listing_exposed: "# nginx\nautoindex off;\n\n# Apache\nOptions -Indexes",
};

const SAMPLE = {
  sample: true, host: "example.com", scanned_at: new Date().toISOString(), score: 64, grade: "C", findings: [
    { id: "redirect_missing", area: "connection", severity: "high", params: {} },
    { id: "dmarc_missing", area: "domain", severity: "medium", params: { domain: "example.com" } },
    { id: "csp_missing", area: "page", severity: "medium", params: {} }],
  passed: ["https", "cert", "tls", "hsts", "spf", "frame", "nosniff", "referrer", "banner", "cookies", "mixed", "forms", "sri", "secrets", "backups", "debug", "listing", "cors"],
  unchecked: [],
};

const fill = (s, values = {}) => s.replace(/\{(\w+)\}/g, (m, k) => values[k] ?? m);
const t = (key, values) => fill(text.ui[key], values);

// All page content goes through textContent, so nothing a scanned site returns can run here.
function el(tag, props = {}, ...children) {
  const node = document.createElement(tag);
  for (const [k, v] of Object.entries(props)) {
    if (k === "class") node.className = v;
    else if (k.startsWith("on")) node.addEventListener(k.slice(2), v);
    else node.setAttribute(k, v);
  }
  node.append(...children.filter((c) => c !== null && c !== undefined));
  return node;
}

function icon(path) {
  const ns = "http://www.w3.org/2000/svg";
  const svg = document.createElementNS(ns, "svg"), p = document.createElementNS(ns, "path");
  svg.setAttribute("viewBox", "0 0 24 24");
  svg.setAttribute("aria-hidden", "true");
  for (const [k, v] of Object.entries(path)) p.setAttribute(k, v);
  svg.append(p);
  return svg;
}
const MARK = {
  critical: { d: "M7 1h10l6 6v10l-6 6H7l-6-6V7z", fill: "currentColor" },
  high: { d: "M12 1l11 21H1z", fill: "currentColor" },
  medium: { d: "M12 1l11 11-11 11L1 12z", fill: "currentColor" },
  low: { d: "M12 3a9 9 0 100 18 9 9 0 000-18z", fill: "currentColor" },
};
const TICK = { d: "M4 12l6 6L20 6", fill: "none", stroke: "currentColor", "stroke-width": "3" };

const store = {
  get(k) { try { return localStorage.getItem(k); } catch { return null; } },
  set(k, v) { try { localStorage.setItem(k, v); } catch { /* storage is optional */ } },
};

async function setLanguage(code) {
  if (!cache[code]) {
    const r = await fetch(`/static/i18n/${code}.json`);
    if (!r.ok) throw new Error("language");
    cache[code] = await r.json();
  }
  lang = code;
  text = cache[code];
  document.documentElement.lang = code === "zh" ? "zh-CN" : code;
  $("lang").value = code;
  document.querySelectorAll("[data-t]").forEach((n) => { n.textContent = t(n.dataset.t); });
  document.querySelectorAll("[data-label]").forEach((n) => n.setAttribute("aria-label", t(n.dataset.label)));
  draw();
}

function draw() { drawForm(); drawProof(); drawReport(); }

function drawForm() {
  document.body.classList.toggle("scanning", Boolean(scanning));
  $("fields").disabled = Boolean(scanning);
  $("error").hidden = !error;
  $("error").textContent = error ? text.errors[error] ?? text.errors.failed : "";
  $("host").setAttribute("aria-invalid", String(["invalid_host", "dns_failed", "blocked_host"].includes(error)));
  $("status").replaceChildren(...(scanning ? [t("scanning", { host: scanning }), el("span", {}, t("scanning_note"))] : []));
}

function drawProof() {
  const box = $("verify");
  box.hidden = !proof || (Boolean(scanning) && !verifying);
  if (!proof) return;
  const row = (label, value) => el("div", {}, el("dt", {}, label), el("dd", {}, el("code", {}, value),
    el("button", { type: "button", class: "plain", "aria-label": `${t("copy")}: ${label}`, onclick: (e) => copy(e.currentTarget, value) }, t("copy"))));
  const go = el("button", { type: "button", class: "primary", onclick: () => scan(proof.host, true) }, t("verify_button"));
  go.disabled = Boolean(scanning);
  box.replaceChildren(
    el("h2", {}, t("verify_title", { host: proof.host })), el("p", {}, t("verify_intro")),
    el("h3", {}, t("verify_file")), el("dl", {}, row(t("verify_file_name"), proof.file), row(t("verify_content"), proof.token)),
    el("h3", {}, t("verify_dns")), el("dl", {}, row(t("verify_dns_name"), proof.record), row(t("verify_value"), proof.token)),
    proofFailed ? el("p", { class: "error", role: "alert" }, text.errors.not_verified) : "", go);
}

async function copy(button, value) {
  try {
    await navigator.clipboard.writeText(value);
    button.textContent = t("copied");
    setTimeout(() => { button.textContent = t("copy"); }, 1600);
  } catch {
    getSelection().selectAllChildren(button.previousElementSibling);
  }
}

function finding(f) {
  const values = { ...f.params };
  if (values.reason) values.reason = text.reasons[values.reason];
  const [title, why, fix] = text.findings[f.id].map((s) => fill(s, values));
  const example = EXAMPLES[f.id] && fill(EXAMPLES[f.id], values);
  const body = el("div", { class: "body" }, el("h4", {}, t("why")), el("p", {}, why), el("h4", {}, t("fix")), el("p", {}, fix),
    example ? el("h4", {}, t("example")) : null, example ? el("pre", {}, example) : null);
  const mark = icon(MARK[f.severity]);
  mark.classList.add(f.severity);
  return el("details", f.severity === "critical" || f.severity === "high" ? { open: "" } : {},
    el("summary", {}, mark, el("b", {}, title), el("em", { class: f.severity }, text.severity[f.severity])), body);
}

function checks(title, ids, tick, note) {
  if (!ids.length) return null;
  return el("section", { class: "area" }, el("h3", {}, title), note ? el("p", { class: "limits" }, note) : null,
    el("ul", { class: "list" }, ...ids.map((id) => el("li", {}, tick ? icon(TICK) : null, el("span", {}, text.checks[id])))));
}

function drawReport() {
  const r = report ?? SAMPLE;
  const date = new Intl.DateTimeFormat(document.documentElement.lang, { dateStyle: "long", timeStyle: "short" }).format(new Date(r.scanned_at));
  const title = r.sample ? t("sample_title") : t("report_title", { host: r.host });
  document.title = report ? title : t("title");
  const totals = LEVELS.map((s) => [s, r.findings.filter((f) => f.severity === s).length]).filter(([, n]) => n);
  const areas = AREAS.map((a) => {
    const list = r.findings.filter((f) => f.area === a);
    return list.length ? el("section", { class: "area" }, el("h3", {}, text.areas[a]), ...list.map(finding)) : null;
  });
  const scored = r.score !== null;
  $("report").replaceChildren(
    el("div", { class: "head" },
      el("div", {}, el("h2", { id: "report-title", tabindex: "-1" }, title),
        el("p", {}, r.sample ? t("sample_note") : `${t("scanned_on", { date })}. ${t(r.deep ? "full" : "quick")}.`),
        r.previous !== undefined && r.previous !== null ? el("p", {}, t("previous", { score: r.previous })) : null),
      el("div", { class: "actions" },
        el("button", { type: "button", class: "plain", onclick: () => print() }, t("pdf")),
        r.sample ? null : el("button", { type: "button", class: "plain", onclick: download }, t("data")))),
    r.partial ? el("p", { class: "note" }, t("partial", { status: r.page_status })) : "",
    el("div", { class: "columns" },
      el("div", { class: "score" },
        el("strong", scored ? {} : { class: "small" }, scored ? String(r.score) : t("score_none")),
        scored ? el("b", {}, t("out_of", { grade: r.grade })) : null,
        el("ul", {}, ...totals.map(([s, n]) => el("li", {}, `${text.severity[s]}${lang === "zh" ? "：" : lang === "fr" ? " : " : ": "}${n}`)),
          el("li", {}, t("passed_count", { n: r.passed.length })))),
      el("div", {}, ...areas, r.findings.length ? null : el("p", { class: "note" }, t("none_found")),
        checks(t("passed_title"), r.passed, true), checks(t("unchecked_title"), r.unchecked, false, t("unchecked_note")),
        el("p", { class: "limits" }, t("limits")))));
}

function download() {
  const { previous, ...data } = report;
  const url = URL.createObjectURL(new Blob([JSON.stringify(data, null, 2)], { type: "application/json" }));
  el("a", { href: url, download: `sitewarden-${report.host}.json` }).click();
  setTimeout(() => URL.revokeObjectURL(url), 1000);
}

async function post(path, data) {
  let r;
  try {
    r = await fetch(path, { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify(data) });
  } catch { throw "network"; }
  const body = await r.json().catch(() => ({}));
  if (!r.ok) throw body.error ?? (r.status === 422 ? "invalid_host" : "failed");
  return body;
}

async function scan(host, deep) {
  if (scanning) return;
  verifying = Boolean(proof) && deep;
  scanning = host;
  error = null;
  proofFailed = false;
  drawForm(); drawProof();
  let finished = false, showProof = false;
  try {
    const result = await post("/api/scan", { host, deep, authorized: $("consent").checked });
    const key = `sitewarden:${result.host}:${result.deep ? "full" : "quick"}`;
    const last = store.get(key);
    result.previous = last === null ? null : Number(last);
    if (result.score !== null) store.set(key, String(result.score));
    report = result;
    proof = null;
    finished = true;
  } catch (code) {
    if (code === "not_verified") {
      if (verifying) proofFailed = true;
      else {
        try { proof = await post("/api/ownership", { host }); showProof = true; } catch (e) { error = String(e); }
      }
    } else error = typeof code === "string" ? code : "failed";
  }
  scanning = null;
  verifying = false;
  draw();
  if (finished) { $("report").scrollIntoView(); $("report-title").focus({ preventScroll: true }); }
  if (showProof) $("verify").focus();
}

$("form").addEventListener("submit", (e) => {
  e.preventDefault();
  proof = null;
  const host = $("host").value.trim();
  if (!host || !$("consent").checked) {
    error = host ? "not_authorized" : "invalid_host";
    draw();
    $(host ? "consent" : "host").focus();
    return;
  }
  scan(host, document.querySelector("[name=mode]:checked").value === "full");
});
$("lang").addEventListener("change", (e) => {
  store.set("sitewarden:lang", e.target.value);
  setLanguage(e.target.value).catch(() => { $("lang").value = lang; });
});
// Print every explanation, then put the page back as it was.
let opened = [];
addEventListener("beforeprint", () => { opened = [...document.querySelectorAll("details:not([open])")]; opened.forEach((d) => { d.open = true; }); });
addEventListener("afterprint", () => opened.forEach((d) => { d.open = false; }));

const wanted = store.get("sitewarden:lang") ?? (navigator.languages ?? [navigator.language]).map((l) => l.slice(0, 2).toLowerCase()).find((l) => LANGS.includes(l));
setLanguage(LANGS.includes(wanted) ? wanted : "en");
