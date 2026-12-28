/* UCP-TRUST console: a client of the public HTTP API, nothing more. Every action it offers is authorized by
   the decision service on the server; the console only shows or hides navigation for convenience.

   Security notes
   - The DOM is built with createElement/textContent only (no innerHTML), so server data never becomes markup.
   - The session token lives in sessionStorage (this tab only). Device keys are WebCrypto Ed25519 keys created
     non-extractable and kept in IndexedDB; signatures are bound to this page's origin, which is what makes
     device-key sign-in phishing-resistant.
   - After sign-in for an application (SSO), the session is handed to the /oidc endpoints as an HttpOnly cookie
     that page scripts cannot read. */
"use strict";

// ---------------------------------------------------------------------------------------------------------
// small utilities
const store = {
  get(area, k) { try { return window[area].getItem(k); } catch { return null; } },
  set(area, k, v) { try { v == null ? window[area].removeItem(k) : window[area].setItem(k, v); } catch { /* storage blocked */ } },
};

function h(tag, attrs, ...kids) {
  const el = document.createElement(tag);
  for (const [k, v] of Object.entries(attrs || {})) {
    if (v == null || v === false) continue;
    if (k.startsWith("on")) el.addEventListener(k.slice(2), v);
    else if (k === "class") el.className = v;
    else if (k in el && k !== "list") el[k] = v;
    else el.setAttribute(k, v === true ? "" : v);
  }
  for (const kid of kids.flat(Infinity)) {
    if (kid == null || kid === false) continue;
    el.append(kid instanceof Node ? kid : document.createTextNode(String(kid)));
  }
  return el;
}

const hex = (buf) => [...new Uint8Array(buf)].map((b) => b.toString(16).padStart(2, "0")).join("");
const fromHex = (s) => new Uint8Array(s.match(/.{2}/g).map((x) => parseInt(x, 16)));
const short = (uid) => (uid ? String(uid).split(":").pop().slice(-8) : "—");
const when = (ns) => (ns ? new Date(Number(ns) / 1e6).toLocaleString() : "—");

function toast(text) {
  document.querySelectorAll(".toast").forEach((old) => old.remove());
  const t = h("div", { class: "toast", role: "status" }, text);
  document.body.append(t);
  setTimeout(() => t.remove(), 3500);
}

const METHOD = { EXTERNAL: "Other service", PASSWORD: "Password", TOTP: "Authenticator app", DEVICE_KEY: "Device key", PASSKEY: "Passkey" };
const humanize = (code) => (code ? String(code).charAt(0) + String(code).slice(1).toLowerCase().replace(/_/g, " ") : "—");
function kindOf(type) {
  if (type.startsWith("PRN.HUM.")) return humanize(type.split(".").pop());
  if (type.startsWith("PRN.ORG.")) return "Organization";
  if (type.startsWith("PRN.SYS.")) return "System service";
  if (type.startsWith("PRN.MCH.")) return "Machine client";
  return type;
}

function badge(text, tone) { return h("span", { class: `badge ${tone || ""}` }, text); }
const STATE_TONE = { ACTIVE: "ok", FULFILLED: "ok", APPROVED: "ok", CERTIFIED: "ok", PENDING_APPROVAL: "warn", DRAFT: "warn",
  VALIDATED: "accent", SUBMITTED: "accent", SUSPENDED: "warn", LOCKED: "bad", DEACTIVATED: "bad", REJECTED: "bad", REVOKED: "bad",
  LOW: "", MEDIUM: "accent", HIGH: "warn", CRITICAL: "bad" };
const stateBadge = (s) => badge(s, STATE_TONE[s]);

function errorBanner(err) {
  const reasons = err?.details?.reasons || [];
  return h("div", { class: "banner bad", role: "alert" }, err?.message || String(err),
    reasons.length ? h("ul", null, reasons.map((r) => h("li", null, r))) : null);
}

// ---------------------------------------------------------------------------------------------------------
// session state
const BRAND = { name: "UCP-TRUST", support_url: "" };        // set by the operator, read before the first render
const S = {
  tenant: store.get("localStorage", "ucp.tenant") || "",
  org: store.get("localStorage", "ucp.org") || "",
  email: store.get("localStorage", "ucp.email") || "",
  token: store.get("sessionStorage", "ucp.token"),
  session: JSON.parse(store.get("sessionStorage", "ucp.session") || "null"),
  me: null,
  deviceId: store.get("localStorage", "ucp.device") || (() => {
    const id = "web-" + crypto.randomUUID();
    store.set("localStorage", "ucp.device", id);
    return id;
  })(),
};

function saveSession(token, session) {
  S.token = token;
  S.session = session;
  store.set("sessionStorage", "ucp.token", token);
  store.set("sessionStorage", "ucp.session", session ? JSON.stringify(session) : null);
}

class ApiError extends Error {
  constructor(status, err) { super(err?.message || `HTTP ${status}`); Object.assign(this, err || {}); this.status = status; }
}

async function api(method, path, body, { retry = true, auth = true, headers: extra = {} } = {}) {
  const headers = { "X-Device-Id": S.deviceId, ...extra };
  if (S.tenant) headers["X-Tenant"] = S.tenant;
  if (auth && S.token) headers.Authorization = `Bearer ${S.token}`;
  if (body !== undefined) headers["Content-Type"] = "application/json";
  const res = await fetch(path, { method, headers, body: body === undefined ? undefined : JSON.stringify(body), credentials: "same-origin" });
  let data = {};
  try { data = await res.json(); } catch { /* empty body */ }
  if (res.ok) return data;
  const err = new ApiError(res.status, data.error);
  if (retry && err.code === "STEP_UP_REQUIRED" && (err.details?.challenge?.methods || []).includes("DEVICE_KEY")) {
    await stepUp(err.details.reasons);
    return api(method, path, body, { retry: false, auth, headers: extra });
  }
  if (auth && res.status === 401 && err.code === "UNAUTHENTICATED" && S.token) {
    saveSession(null, null);
    go("login", { notice: err.message === "session expired" ? "Your session expired. Sign in again." : "You were signed out." });
  }
  throw err;
}

// ---------------------------------------------------------------------------------------------------------
// device keys (WebCrypto Ed25519 + IndexedDB)
const keyDb = () => new Promise((resolve, reject) => {
  const r = indexedDB.open("ucp-trust", 1);
  r.onupgradeneeded = () => r.result.createObjectStore("keys");
  r.onsuccess = () => resolve(r.result);
  r.onerror = () => reject(r.error);
});
async function idb(mode, fn) {
  const db = await keyDb();
  return new Promise((resolve, reject) => {
    const tx = db.transaction("keys", mode);
    const req = fn(tx.objectStore("keys"));
    tx.oncomplete = () => resolve(req.result);
    tx.onerror = () => reject(tx.error);
  });
}
const keyName = (tenant, email) => `${tenant}|${email.trim().toLowerCase()}`;
const loadKey = (tenant, email) => idb("readonly", (s) => s.get(keyName(tenant, email))).catch(() => null);

async function deviceKeysSupported() {
  try {
    await crypto.subtle.generateKey({ name: "Ed25519" }, false, ["sign", "verify"]);
    return true;
  } catch { return false; }
}

async function createDeviceKey(tenant, email, enrollment_code) {
  const pair = await crypto.subtle.generateKey({ name: "Ed25519" }, false, ["sign", "verify"]);
  const pub = hex(await crypto.subtle.exportKey("raw", pair.publicKey));
  const label = `Browser on ${navigator.platform || "this device"}`;
  const body = { public_key: pub, label };
  if (enrollment_code) body.enrollment_code = enrollment_code;
  await api("POST", "/v1/auth/enroll/device-key", body, { auth: !enrollment_code });
  await idb("readwrite", (s) => s.put({ privateKey: pair.privateKey, publicKey: pub, label }, keyName(tenant, email)));
}

async function deviceSignature(email) {
  const k = await loadKey(S.tenant, email);
  if (!k) throw new ApiError(0, { message: "This browser has no device key for your account. Add one under Account first." });
  const ch = await api("POST", "/v1/auth/device/challenge", { username: email }, { auth: false });
  // canonical JSON (sorted keys, no spaces), the exact bytes the server verifies
  const msg = JSON.stringify({ challenge: ch.challenge, origin: location.origin, txn: ch.txn_id });
  const sig = await crypto.subtle.sign({ name: "Ed25519" }, k.privateKey, new TextEncoder().encode(msg));
  return { txn_id: ch.txn_id, signature: hex(sig), origin: location.origin };
}

// ---------------------------------------------------------------------------------------------------------
// passkeys (WebAuthn): the authenticator holds the key; the browser binds every response to this site's origin
const b64uToBuf = (s) => Uint8Array.from(atob(s.replace(/-/g, "+").replace(/_/g, "/") + "===".slice((s.length + 3) % 4)), (c) => c.charCodeAt(0)).buffer;
const bufToB64u = (b) => btoa(String.fromCharCode(...new Uint8Array(b))).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
const passkeysSupported = () => !!(window.PublicKeyCredential && navigator.credentials && window.isSecureContext);

function credentialJSON(c) {
  const r = c.response, out = { id: c.id, rawId: bufToB64u(c.rawId), type: c.type, response: { clientDataJSON: bufToB64u(r.clientDataJSON) } };
  if (r.attestationObject) {
    out.response.attestationObject = bufToB64u(r.attestationObject);
    out.response.transports = r.getTransports ? r.getTransports() : [];
  } else {
    out.response.authenticatorData = bufToB64u(r.authenticatorData);
    out.response.signature = bufToB64u(r.signature);
    if (r.userHandle) out.response.userHandle = bufToB64u(r.userHandle);
  }
  return out;
}

async function createPasskey(enrollment_code) {
  const body = enrollment_code ? { enrollment_code } : {};
  const o = await api("POST", "/v1/auth/webauthn/register/options", body, { auth: !enrollment_code });
  const pk = o.publicKey;
  const c = await navigator.credentials.create({ publicKey: { ...pk, challenge: b64uToBuf(pk.challenge),
    user: { ...pk.user, id: b64uToBuf(pk.user.id) }, excludeCredentials: pk.excludeCredentials.map((x) => ({ ...x, id: b64uToBuf(x.id) })) } });
  return api("POST", "/v1/auth/webauthn/register",
    { ceremony: o.ceremony, binding: o.binding, credential: credentialJSON(c), label: `Passkey on ${navigator.platform || "this device"}` },
    { auth: !enrollment_code });
}

async function passkeyAssertion(path, opts) {
  const o = await api("POST", `${path}/options`, {}, opts);
  const pk = o.publicKey;
  const c = await navigator.credentials.get({ publicKey: { ...pk, challenge: b64uToBuf(pk.challenge),
    allowCredentials: pk.allowCredentials.map((x) => ({ ...x, id: b64uToBuf(x.id) })) } });
  return api("POST", path, { ceremony: o.ceremony, credential: credentialJSON(c) }, { ...opts, retry: false });
}

function confirmDialog(title, text, okText) {
  return new Promise((resolve) => {
    const d = h("dialog", { "aria-labelledby": "dlg-t" },
      h("div", { class: "stack" }, h("h2", { id: "dlg-t" }, title), h("p", { class: "muted" }, text),
        h("div", { class: "row" },
          h("button", { class: "btn primary", onclick: () => { d.close(); resolve(true); } }, okText),
          h("button", { class: "btn", onclick: () => { d.close(); resolve(false); } }, "Cancel"))));
    d.addEventListener("close", () => { d.remove(); resolve(false); });
    document.body.append(d);
    d.showModal();
  });
}

async function stepUp(reasons) {
  const ok = await confirmDialog("Confirm it's you",
    "This action needs a phishing-resistant sign-in. Your passkey or device key will sign a one-time challenge for this site."
      + (reasons?.length ? ` (${reasons.join("; ")})` : ""), "Verify");
  if (!ok) throw new ApiError(401, { message: "Verification cancelled", code: "STEP_UP_CANCELLED" });
  const hasPasskey = (S.me?.authenticators || []).some((x) => x.method === "PASSKEY") && passkeysSupported();
  const r = hasPasskey ? await passkeyAssertion("/v1/auth/step-up/webauthn", {})
    : await api("POST", "/v1/auth/step-up/device", await deviceSignature(S.email), { retry: false });
  saveSession(S.token, { ...S.session, aal: r.aal, phishing_resistant: r.phishing_resistant });
  renderWho();
  toast(hasPasskey ? "Verified with your passkey" : "Verified with your device key");
}

// ---------------------------------------------------------------------------------------------------------
// forms and tables
let fieldSeq = 0;
function field(label, input, hint) {
  // the hint is described-by, not part of the label, so a field's accessible name is just its label
  const id = `f${++fieldSeq}`;
  if (input.id === "") input.id = id;
  if (hint) input.setAttribute("aria-describedby", `${id}-hint`);
  const isGroup = input.tagName === "DIV";
  if (isGroup) input.setAttribute("role", "group");
  if (isGroup) input.setAttribute("aria-labelledby", `${id}-label`);
  return h("div", { class: "field" },
    isGroup ? h("span", { class: "label", id: `${id}-label` }, label) : h("label", { class: "label", htmlFor: input.id }, label),
    input, hint ? h("small", { id: `${id}-hint` }, hint) : null);
}

/* fields: [{name, label, type, options, value, required, hint, placeholder}]; onSubmit(values, form) */
function formOf(fields, submitText, onSubmit, { extra } = {}) {
  const err = h("div", { class: "formerr", role: "alert" });
  const btn = h("button", { class: "btn primary", type: "submit" }, submitText);
  const inputs = {};
  const rows = fields.map((f) => {
    let el;
    if (f.type === "select") {
      el = h("select", { name: f.name, required: f.required },
        f.blank ? h("option", { value: "" }, f.blank) : null,
        (f.options || []).map((o) => h("option", { value: o.value ?? o, selected: (o.value ?? o) === f.value }, o.label ?? o)));
    } else if (f.type === "checks") {
      el = h("div", { class: "checks" }, (f.options || []).length ? f.options.map((o) =>
        h("label", null, h("input", { type: "checkbox", value: o.value ?? o, checked: (f.value || []).includes(o.value ?? o) }), o.label ?? o))
        : h("span", { class: "muted" }, f.emptyText || "Nothing to choose from yet"));
    } else if (f.type === "checkbox") {
      el = h("input", { type: "checkbox", name: f.name, checked: !!f.value });
      inputs[f.name] = el;
      return h("label", { class: "check" }, el, f.label);
    } else if (f.type === "textarea") {
      el = h("textarea", { name: f.name, required: f.required, placeholder: f.placeholder || "", spellcheck: false }, f.value || "");
    } else {
      el = h("input", { name: f.name, type: f.type || "text", required: f.required, value: f.value ?? "", placeholder: f.placeholder || "",
        autocomplete: f.autocomplete || "off", inputMode: f.inputmode, min: f.min, max: f.max });
    }
    inputs[f.name] = el;
    return field(f.label, el, f.hint);
  });
  const form = h("form", {
    async onsubmit(e) {
      e.preventDefault();
      err.replaceChildren();
      const values = {};
      for (const f of fields) {
        const el = inputs[f.name];
        if (f.type === "checks") values[f.name] = [...el.querySelectorAll("input:checked")].map((c) => c.value);
        else if (f.type === "checkbox") values[f.name] = el.checked;
        else values[f.name] = el.value.trim();
      }
      btn.disabled = true;
      try { await onSubmit(values, form); } catch (ex) { if (ex.code !== "STEP_UP_CANCELLED") err.replaceChildren(errorBanner(ex)); }
      finally { btn.disabled = false; }
    },
  }, h("div", { class: "fields" }, rows.filter((r, i) => fields[i].type !== "textarea" && fields[i].type !== "checks")),
  rows.filter((r, i) => fields[i].type === "textarea" || fields[i].type === "checks"), err, h("div", { class: "row" }, btn, extra));
  form.inputs = inputs;
  return form;
}

/* The operator's bot check, on the public forms it covers. withBotCheck(f, name) shows the service's widget in the form;
   await f.botToken() gives its answer (undefined where there is no check). An answer works once, so it is asked again after an error. */
function withBotCheck(f, name) {
  const b = BRAND.bot_check;
  f.botToken = async () => undefined;
  if (!b || !b.forms.includes(name)) return f;
  let token = "", widget = null;
  const box = h("div", { class: "botcheck" }), note = h("small", { role: "status" });
  f.lastElementChild.before(h("div", { class: "field" }, box, note));
  const lib = () => window[b.global];
  const ready = new Promise((resolve, reject) => {
    if (!document.querySelector("script[data-botcheck]")) document.head.append(h("script", { src: b.script, async: true, "data-botcheck": "1" }));
    let n = 0;
    const timer = setInterval(() => {
      if (lib() && typeof lib().render === "function") { clearInterval(timer); resolve(); } else if (++n > 150) { clearInterval(timer); reject(new Error("timeout")); }
    }, 100);
  });
  ready.then(() => {
    widget = lib().render(box, { sitekey: b.site_key, callback: (t) => { token = t; note.textContent = ""; }, "expired-callback": () => { token = ""; } });
  }).catch(() => { note.textContent = "The check that you are not a robot could not be loaded. Turn off content blockers for this page and reload it."; });
  f.botToken = async () => {
    if (!token) throw new ApiError(400, { message: "Please complete the check that you are not a robot" });
    const t = token;
    token = "";
    setTimeout(() => { try { if (box.isConnected) lib().reset(widget); } catch { /* the form is gone */ } }, 1500);
    return t;
  };
  return f;
}

function table(cols, rows, { onRow, empty = "Nothing here yet", selected } = {}) {
  if (!rows.length) return h("div", { class: "empty" }, empty);
  return h("div", { class: "tablewrap" }, h("table", null,
    h("thead", null, h("tr", null, cols.map((c) => h("th", { scope: "col" }, c[0])))),
    h("tbody", null, rows.map((r) => h("tr", { class: [onRow ? "click" : "", selected && selected(r) ? "sel" : ""].join(" "),
      onclick: onRow ? () => onRow(r) : null, tabIndex: onRow ? 0 : null,
      onkeydown: onRow ? (e) => { if (e.key === "Enter") onRow(r); } : null },
    cols.map((c) => h("td", null, c[1](r))))))));
}

const card = (title, aside, ...body) => h("section", { class: "card" }, h("header", null, h("h2", null, title), aside), ...body);

function act(text, fn, kind = "") {
  const b = h("button", { class: `btn small ${kind}`, type: "button" }, text);
  b.addEventListener("click", async (e) => {
    e.stopPropagation();
    b.disabled = true;
    try { await fn(); } catch (ex) { if (ex.code !== "STEP_UP_CANCELLED") toast(ex.message); } finally { b.disabled = false; }
  });
  return b;
}

// ---------------------------------------------------------------------------------------------------------
// routing
const PAGES = {
  home: { title: "Account", group: "You", render: pageHome },
  approvals: { title: "Approvals", group: "You", render: pageApprovals },
  reviews: { title: "Access reviews", group: "You", render: pageReviews },
  request: { title: "Request access", group: "You", render: pageRequest },
  privacy: { title: "Privacy", group: "You", render: pagePrivacy },
  directory: { title: "People", group: "Administration", render: pageDirectory },
  model: { title: "Roles & rules", group: "Administration", render: pageModel },
  policies: { title: "Policies", group: "Administration", render: pagePolicies },
  apps: { title: "Applications", group: "Administration", render: pageApps },
  scopes: { title: "Scopes", group: "Administration", render: pageScopes },
  evidence: { title: "Evidence", group: "Administration", render: pageEvidence },
  customers: { title: "Customers", group: "Administration", render: pageCustomers },
  administrators: { title: "Administrators", group: "Administration", render: pageAdministrators },
};

function route() {
  const raw = location.hash.replace(/^#/, "");
  const [name, qs] = raw.split("?");
  return { name: name || "home", params: Object.fromEntries(new URLSearchParams(qs || "")) };
}
function go(name, params) {
  const qs = params ? "?" + new URLSearchParams(params) : "";
  if (location.hash === `#${name}${qs}`) render(); else location.hash = `${name}${qs}`;
}
window.addEventListener("hashchange", render);

const app = document.getElementById("app");
let whoEl = null;

async function render() {
  const { name, params } = route();
  if (name === "login") return renderLogin(params);
  if (name === "find") return renderFind();
  if (name === "enroll") return renderEnroll(params);
  if (name === "register") return renderRegister(params);
  if (name === "recover") return renderRecover(params);
  if (name === "signup") return renderSignup(params);
  if (name === "operator") return renderOperator(params);
  if (name === "external") return renderExternal(params);
  if (!S.token) return go("login");
  const page = PAGES[name] || PAGES.home;
  const main = h("main", { class: "main", id: "main" });
  app.replaceChildren(shell(name, main));
  document.title = `${page.title} · ${BRAND.name}`;
  main.append(h("div", { class: "top" }, h("h1", null, page.title), whoEl = h("div", { class: "who" })));
  renderWho();
  const body = h("div", { class: "stack" }, h("p", { class: "muted" }, "Loading…"));
  main.append(body);
  try {
    if (!S.me) {
      S.me = await api("GET", "/v1/me");
      app.replaceChildren(shell(name, main));                 // navigation depends on who is signed in
    }
    renderWho();
    body.replaceChildren(await page.render(params));
  } catch (ex) {
    if (ex.code !== "STEP_UP_CANCELLED") body.replaceChildren(errorBanner(ex));
    else body.replaceChildren(h("div", { class: "banner warn" }, "This page needs you to confirm it's you with your device key."),
      h("div", null, act("Try again", async () => render(), "primary")));
  }
}

function shell(current, main) {
  const groups = {};
  for (const [k, p] of Object.entries(PAGES)) {
    if (p.group === "Administration" && S.me && S.me.administrator === false) continue;
    (groups[p.group] ||= []).push([k, p]);
  }
  return h("div", { class: "shell" },
    h("aside", { class: "side" },
      h("div", { class: "brand" }, h("span", { class: "brand-mark", "aria-hidden": "true" }, BRAND.name.charAt(0).toUpperCase()), BRAND.name),
      h("nav", { class: "nav", "aria-label": "Main" }, Object.entries(groups).map(([g, items]) => [
        h("h3", null, g),
        items.map(([k, p]) => h("a", { href: `#${k}`, class: k === current ? "on" : "", "aria-current": k === current ? "page" : null },
          p.title, h("span", { id: `count-${k}` })))])),
      h("div", { class: "muted mono foot" }, S.org || `tenant ${S.tenant}`)),
    main);
}

function renderWho() {
  if (!whoEl) return;
  const s = S.session || {};
  whoEl.replaceChildren(
    S.me ? h("span", null, S.me.display_name) : null,
    s.aal ? badge(s.phishing_resistant ? `${s.aal} · device key` : s.aal, s.phishing_resistant ? "ok" : "accent") : null,
    h("button", { class: "btn small", onclick: signOut }, "Sign out"));
}

async function signOut() {
  try { await api("POST", "/v1/auth/logout", {}, { retry: false }); } catch { /* already gone */ }
  saveSession(null, null);
  S.me = null;
  go("login", { notice: "Signed out." });
}

// ---------------------------------------------------------------------------------------------------------
// sign-in and enrollment
function gate(title, sub, ...body) {
  document.title = `${title} · ${BRAND.name}`;
  app.replaceChildren(h("div", { class: "gate" }, h("section", { class: "card" },
    h("div", { class: "brand" }, h("span", { class: "brand-mark", "aria-hidden": "true" }, BRAND.name.charAt(0).toUpperCase()), BRAND.name),
    h("div", { class: "stack tight" }, h("h1", null, title), sub ? h("p", { class: "muted" }, sub) : null), ...body)));
}

function safeNext(next, tenant) {
  const t = encodeURIComponent(tenant);
  return next && (next.startsWith(`/oidc/${t}/authorize?`) || next.startsWith(`/saml/${t}/sso?`)) ? next : null;
}

async function afterSignIn(params) {
  const next = safeNext(params.next, S.tenant);
  if (next) {
    await api("POST", "/v1/auth/sso-cookie", {});
    location.assign(next);
    return;
  }
  S.me = null;
  go("home");
}

/* People type their organization's address (acme) or its ID; everything behind the form works with the ID. */
const orgIds = {};
async function orgId(text) {
  const v = text.trim().toLowerCase();
  if (/^[0-9][0-9a-z]{25}$/.test(v)) { setOrg(""); return v; }
  if (!orgIds[v]) orgIds[v] = (await api("GET", `/v1/sign-in/organizations/${encodeURIComponent(v)}`, undefined, { auth: false })).tenant;
  setOrg(v);
  return orgIds[v];
}
function setOrg(address) { S.org = address; store.set("localStorage", "ucp.org", address || null); }
const orgField = () => ({ name: "tenant", label: "Organization", value: S.org || S.tenant, required: true, autocomplete: "organization", hint: "Its address, such as acme, or its ID" });

/* The mail lists the organizations; the page says the same thing for every address. */
function renderFind() {
  const back = h("p", { class: "muted" }, h("a", { href: "#login" }, "Back to sign-in"));
  const f = formOf([
    { name: "email", label: "Email", type: "email", value: S.email, required: true, autocomplete: "email" }], "Send me the list", async (v) => {
    await api("POST", "/v1/auth/find-organization", { email: v.email, bot_token: await f.botToken() }, { auth: false });
    gate("Check your email", `If ${v.email} has an account here, we sent a link for each organization.`, h("p", { class: "muted" }, "Nothing there? Check the spam folder, or ask your administrator."), back);
  });
  gate("Find your organization", "Enter your email and we'll send you a list of the organizations where you have an account.", withBotCheck(f, "find_organization"), back);
}

async function renderLogin(params) {
  if (params.tenant) { S.tenant = params.tenant; setOrg(""); }
  let orgProblem = null;
  if (params.org) try { S.tenant = await orgId(params.org); } catch (ex) { orgProblem = ex.message; }
  if (S.token && safeNext(params.next, S.tenant)) {
    try { return await afterSignIn(params); } catch { saveSession(null, null); }
  }
  const app_ = params.next ? "An application asked you to sign in." : null;
  const deviceBtn = h("button", { class: "btn", type: "button", hidden: true }, "Sign in with this device");
  const passkeyBtn = h("button", { class: "btn", type: "button", id: "passkey-signin", hidden: !passkeysSupported() }, "Sign in with a passkey");
  const f = formOf([
    orgField(),
    { name: "email", label: "Email", type: "email", value: S.email, required: true, autocomplete: "username" },
    { name: "password", label: "Password", type: "password", required: true, autocomplete: "current-password" },
    { name: "totp", label: "Authenticator code", inputmode: "numeric", placeholder: "6 digits", autocomplete: "one-time-code",
      hint: "Leave empty to sign in with the password alone (some actions will ask for more)" },
  ], "Sign in", async (v) => {
    setIdentity(await orgId(v.tenant), v.email);
    const body = { username: v.email, password: v.password };
    if (v.totp) body.totp = v.totp;
    const s = await api("POST", "/v1/auth/login", body, { auth: false });
    saveSession(s.token, s);
    await afterSignIn(params);
  }, { extra: [deviceBtn, passkeyBtn] });
  const refreshDevice = async () => {
    const t = f.inputs.tenant.value.trim(), e = f.inputs.email.value.trim();
    deviceBtn.hidden = !(t && e && await loadKey(await orgId(t).catch(() => ""), e));
  };
  f.inputs.tenant.addEventListener("change", refreshDevice);
  f.inputs.email.addEventListener("change", refreshDevice);
  refreshDevice();
  deviceBtn.addEventListener("click", async () => {
    deviceBtn.disabled = true;
    try {
      setIdentity(await orgId(f.inputs.tenant.value), f.inputs.email.value.trim());
      const s = await api("POST", "/v1/auth/device/login", await deviceSignature(S.email), { auth: false });
      saveSession(s.token, s);
      await afterSignIn(params);
    } catch (ex) { toast(ex.message); } finally { deviceBtn.disabled = false; }
  });
  passkeyBtn.addEventListener("click", async () => {
    passkeyBtn.disabled = true;
    try {
      if (!f.inputs.tenant.value.trim()) throw new ApiError(400, { message: "Enter your organization first" });
      const t = await orgId(f.inputs.tenant.value);
      S.tenant = t;
      store.set("localStorage", "ucp.tenant", t);
      const s = await passkeyAssertion("/v1/auth/webauthn/login", { auth: false });
      saveSession(s.token, s);
      await afterSignIn(params);
    } catch (ex) { toast(ex.message); } finally { passkeyBtn.disabled = false; }
  });
  const company = h("span");
  if (!params.next) api("GET", "/v1/signups/settings", undefined, { auth: false }).then((s) => {
    if (s.enabled) company.append(" New organization? ", h("a", { href: "#signup" }, "Create one"), ".");
  }).catch(() => { /* the link is optional */ });
  const others = h("div", { class: "row" });
  const showOthers = async () => {
    others.replaceChildren();
    if (!f.inputs.tenant.value.trim()) return;
    try {
      const t = await orgId(f.inputs.tenant.value);
      const tenantWas = S.tenant; S.tenant = t;
      const { external } = await api("GET", "/v1/auth/options", undefined, { auth: false });
      if (!external.length) { S.tenant = tenantWas; return; }
      others.replaceChildren(...external.map((x) => h("button", { class: "btn", type: "button", onclick: () => {
        store.set("sessionStorage", "ucp.next", params.next || null);
        location.assign(`/v1/auth/external/start?${new URLSearchParams({ tenant: t, provider: x.uid })}`);
      } }, `Continue with ${x.name}`)));
    } catch { /* unknown organization: the form says so */ }
  };
  f.inputs.tenant.addEventListener("change", showOthers);
  showOthers();
  if (BRAND.support_url) company.append(" ", h("a", { href: BRAND.support_url, rel: "noopener noreferrer" }, "Get help"), ".");
  gate("Sign in", app_ || "Use the account your organization set up for you.",
    params.notice ? h("div", { class: "banner info" }, params.notice) : null, orgProblem ? h("div", { class: "banner warn" }, orgProblem) : null, f, others,
    h("p", { class: "muted" }, h("a", { href: "#find" }, "Find my organization"), ". First time here? ", h("a", { href: "#enroll" }, "Set up your account with an enrollment code"),
      ", ", h("a", { href: `#recover${S.tenant ? "?tenant=" + encodeURIComponent(S.tenant) : ""}` }, "reset a forgotten password"),
      " or ", h("a", { href: `#register${S.tenant ? "?tenant=" + encodeURIComponent(S.tenant) : ""}` }, "create a customer account"), ".", company));
}

function setIdentity(tenant, email) {
  S.tenant = tenant;
  S.email = email;
  store.set("localStorage", "ucp.tenant", tenant);
  store.set("localStorage", "ucp.email", email);
}

/* A new organization: details → link by email → the founder sets up their sign-in. */
async function renderSignup(params) {
  const back = h("p", { class: "muted" }, h("a", { href: "#login" }, "Back to sign-in"));
  if (params.code) {
    history.replaceState(null, "", "#signup");
    const f = formOf([], "Create my organization", async () => {
      const r = await api("POST", "/v1/signups/confirm", { code: params.code }, { auth: false });
      saveSession(null, null);
      go("enroll", { tenant: r.tenant, email: r.email, code: r.enrollment_code });
    });
    return gate("Your email is confirmed", "One click creates your organization. Then you set up how you sign in.", f, back);
  }
  let s;
  try { s = await api("GET", "/v1/signups/settings", undefined, { auth: false }); } catch (ex) { return gate("Create an organization", null, errorBanner(ex), back); }
  if (!s.enabled) return gate("Create an organization", null, h("div", { class: "banner warn" }, "Sign-up is not open on this server."), back);
  const terms = h("input", { type: "checkbox", id: "accept-terms" });
  const f = formOf([
    { name: "company", label: "Organization name", required: true, autocomplete: "organization" },
    { name: "name", label: "Your name", required: true, autocomplete: "name" },
    { name: "email", label: "Your work email", type: "email", required: true, autocomplete: "email" },
    { name: "region", label: "Privacy rules", type: "select", required: true, options: s.regions.map((r) => ({ value: r.code, label: r.name })),
      hint: "Which country's rules apply by default. This does not decide where data is stored." },
    { name: "colleague_name", label: "Second administrator's name", required: true },
    { name: "colleague_email", label: "Second administrator's email", type: "email", required: true,
      hint: "A colleague who can help if you lose access. We email them only after you confirm your address." },
  ], "Continue", async (v) => {
    if (!terms.checked) throw new ApiError(400, { message: "Please accept the terms first" });
    await api("POST", "/v1/signups", { ...v, accept_terms: true, bot_token: await f.botToken() }, { auth: false });
    gate("Check your email", `We sent a link to ${v.email}. Open it within 24 hours to create ${v.company}.`,
      h("p", { class: "muted" }, "Nothing there? Check the spam folder."), back);
  });
  f.lastElementChild.before(h("label", { class: "check" }, terms, h("span", null, "I accept the ", h("a", { href: s.terms_url, target: "_blank", rel: "noopener noreferrer" }, "terms"), ".")));
  gate("Create an organization", "For companies and teams.", withBotCheck(f, "signup"), back);
}

/* Forgotten password: ask for a link by email; the link comes back here with a code. */
function renderRecover(params) {
  if (params.tenant) S.tenant = params.tenant;
  const back = h("p", { class: "muted" }, h("a", { href: "#login" }, "Back to sign-in"));
  if (!params.code) {
    const f = formOf([
      orgField(),
      { name: "email", label: "Email", type: "email", value: S.email, required: true, autocomplete: "username" },
    ], "Send me a link", async (v) => {
      setIdentity(await orgId(v.tenant), v.email);
      await api("POST", "/v1/auth/password-reset", { email: v.email, bot_token: await f.botToken() }, { auth: false });
      gate("Check your email", `If ${v.email} has an account with a password, we sent a link to choose a new one. It works for 30 minutes.`,
        h("p", { class: "muted" }, "Nothing there? Check the spam folder, or ask your administrator to reset your sign-in."), back);
    });
    return gate("Reset your password", "We'll email you a link to choose a new password.", withBotCheck(f, "password_reset"), back);
  }
  history.replaceState(null, "", "#recover");              // the code should not stay in the address bar or the history
  const f = formOf([
    { name: "password", label: "New password", type: "password", required: true, autocomplete: "new-password", hint: "At least 12 characters; a few unrelated words work well" },
    { name: "confirm", label: "Repeat password", type: "password", required: true, autocomplete: "new-password" },
    { name: "totp", label: "Authenticator code", inputmode: "numeric", autocomplete: "one-time-code", hint: "Only if you use an authenticator app" },
  ], "Set new password", async (v) => {
    if (v.password !== v.confirm) throw new ApiError(400, { message: "The two passwords differ" });
    await api("POST", "/v1/auth/password-reset/confirm", { code: params.code, password: v.password, ...(v.totp ? { totp: v.totp.trim() } : {}) }, { auth: false });
    saveSession(null, null);
    go("login", { notice: "Your password was changed. Sign in." });
  });
  gate("Choose a new password", "You will be signed out everywhere.", f, back);
}

function renderEnroll(params = {}) {
  if (params.tenant) { S.tenant = params.tenant; setOrg(""); }
  if (params.email) S.email = params.email;
  if (params.code) history.replaceState(null, "", "#enroll");
  const steps = (n) => h("div", { class: "steps", "aria-label": `Step ${n} of 3` }, [1, 2, 3].map((i) => h("span", { class: i <= n ? "on" : "" })));
  const f = formOf([
    orgField(),
    { name: "email", label: "Work email", type: "email", value: S.email, required: true, autocomplete: "username" },
    { name: "code", label: "Enrollment code", value: params.code || "", required: true, hint: "From your administrator or an email" },
    { name: "password", label: "New password", type: "password", required: true, autocomplete: "new-password",
      hint: "At least 12 characters; a few unrelated words work well" },
    { name: "confirm", label: "Repeat password", type: "password", required: true, autocomplete: "new-password" },
  ], "Set password", async (v) => {
    if (v.password !== v.confirm) throw new ApiError(400, { message: "The two passwords differ" });
    setIdentity(await orgId(v.tenant), v.email);
    await api("POST", "/v1/auth/enroll/password", { enrollment_code: v.code, password: v.password }, { auth: false });
    const t = await api("POST", "/v1/auth/enroll/totp", { enrollment_code: v.code }, { auth: false });
    totpStep(v.code, t);
  });
  gate("Set up your account", "Three steps: a password, an authenticator app, and a device key for this browser.", steps(1), f,
    h("p", { class: "muted" }, h("a", { href: "#login" }, "Back to sign-in")));

  function totpStep(code, t) {
    const uri = `otpauth://totp/${encodeURIComponent(BRAND.name)}:${encodeURIComponent(S.email)}?secret=${t.secret_base32}&issuer=${encodeURIComponent(BRAND.name)}&period=${t.period}&digits=${t.digits}&algorithm=${t.algorithm}`;
    gate("Add an authenticator", "Add this key to your authenticator app (enter it manually, or paste the link into apps that accept one).",
      steps(2), h("div", { class: "field" }, h("span", null, "Setup key"), h("div", { class: "secret", id: "totp-secret" }, t.secret_base32)),
      h("details", null, h("summary", null, "Setup link"), h("div", { class: "secret" }, uri)),
      h("div", { class: "row" }, h("button", { class: "btn primary", onclick: () => deviceStep(code) }, "I've added it")));
  }

  async function deviceStep(code) {
    const supported = await deviceKeysSupported();
    const status = h("div");
    const add = h("button", { class: "btn primary", disabled: !supported }, "Create device key");
    const addPk = h("button", { class: "btn primary", id: "create-passkey", hidden: !passkeysSupported() }, "Create a passkey");
    addPk.addEventListener("click", async () => {
      addPk.disabled = true;
      try {
        const r = await createPasskey(code);
        status.replaceChildren(h("div", { class: "banner ok" }, `Passkey saved (${r.max_aal}).`));
        addPk.replaceWith(h("button", { class: "btn primary", onclick: () => go("login", { notice: "Your account is ready. Sign in." }) }, "Continue to sign-in"));
        add.hidden = true;
      } catch (ex) { status.replaceChildren(errorBanner(ex)); addPk.disabled = false; }
    });
    add.addEventListener("click", async () => {
      add.disabled = true;
      try {
        await createDeviceKey(S.tenant, S.email, code);
        status.replaceChildren(h("div", { class: "banner ok" }, "Device key saved in this browser."));
        add.replaceWith(h("button", { class: "btn primary", onclick: () => go("login", { notice: "Your account is ready. Sign in." }) }, "Continue to sign-in"));
      } catch (ex) { status.replaceChildren(errorBanner(ex)); add.disabled = false; }
    });
    gate("Protect this browser", "A device key lets you sign in without a password and confirms administrative actions. "
      + "It cannot be copied out of this browser, and it only works on this site.", steps(3),
    supported ? null : h("div", { class: "banner warn" }, "This browser does not support Ed25519 device keys. You can add one later from another browser."),
    status, h("div", { class: "row" }, addPk, add, h("button", { class: "btn", onclick: () => go("login", { notice: "Your account is ready. Sign in." }) }, "Skip for now")));
  }
}

// ---------------------------------------------------------------------------------------------------------
// you
async function scopeNames() {
  try {
    const c = await api("GET", "/v1/catalog/requestable-roles", undefined, { retry: false });
    return Object.fromEntries(c.scopes.map((s) => [s.uid, s.name]));
  } catch { return {}; }
}

/* A customer with only a password adds a first second factor: a code to their verified email, then an app or a passkey. */
function secondFactorCard() {
  const box = h("div", { class: "stack tight" });
  const done = (text) => { toast(text); render(); };
  const start = () => box.replaceChildren(
    h("p", { class: "muted" }, "Your account is protected by a password only. Add a second step so a stolen password is not enough to sign in."),
    h("div", { class: "row" }, act("Add a second step", async () => {
      await api("POST", "/v1/auth/second-factor/code", {});
      box.replaceChildren(h("p", { class: "muted" }, `We sent a 6-digit code to ${S.email}.`), formOf([
        { name: "code", label: "Code from your email", required: true, inputmode: "numeric", autocomplete: "one-time-code" },
      ], "Continue", async (v) => choose((await api("POST", "/v1/auth/second-factor/confirm", { code: v.code.trim() })).enrollment_code)));
    }, "primary")));
  const choose = (code) => box.replaceChildren(h("p", { class: "muted" }, "Choose how you want to confirm it's you."), h("div", { class: "row" },
    act("Use an authenticator app", async () => {
      const t = await api("POST", "/v1/auth/enroll/totp", { enrollment_code: code }, { auth: false });
      box.replaceChildren(h("p", { class: "muted" }, "Add this key to your authenticator app, then enter the code it shows."),
        h("div", { class: "field" }, h("span", null, "Setup key"), h("div", { class: "secret", id: "totp-secret" }, t.secret_base32)),
        formOf([{ name: "totp", label: "Authenticator code", required: true, inputmode: "numeric", autocomplete: "one-time-code" }], "Finish", async (v) => {
          const r = await api("POST", "/v1/auth/step-up/totp", { code: v.totp.trim() }, { retry: false });
          saveSession(S.token, { ...S.session, aal: r.aal, phishing_resistant: r.phishing_resistant });
          done("Second step added");
        }));
    }, "primary"),
    passkeysSupported() ? act("Use a passkey", async () => { await createPasskey(code); done("Passkey added"); }) : null));
  start();
  return card("Second step", null, box);
}

/* With a two-factor session the password can be changed directly. */
async function changePassword() {
  const dlg = h("dialog");
  const close = () => { dlg.close(); dlg.remove(); };
  dlg.append(h("h2", null, "Change password"), formOf([
    { name: "password", label: "New password", type: "password", required: true, autocomplete: "new-password", hint: "At least 12 characters" },
    { name: "confirm", label: "Repeat password", type: "password", required: true, autocomplete: "new-password" },
  ], "Change password", async (v) => {
    if (v.password !== v.confirm) throw new ApiError(400, { message: "The two passwords differ" });
    await api("POST", "/v1/auth/enroll/password", { password: v.password });
    close();
    toast("Password changed");
  }, { extra: [h("button", { class: "btn", type: "button", onclick: close }, "Cancel")] }));
  document.body.append(dlg);
  dlg.showModal();
}

/* A customer moves the account to another address: prove who you are, then enter the code sent to the new address. */
async function changeEmail(passwordOnly) {
  const dlg = h("dialog"), body = h("div");
  const close = () => { dlg.close(); dlg.remove(); };
  const cancel = () => h("button", { class: "btn", type: "button", onclick: close }, "Cancel");
  body.append(formOf([{ name: "email", label: "New email", type: "email", required: true, autocomplete: "email" },
    ...(passwordOnly ? [{ name: "password", label: "Your password", type: "password", autocomplete: "current-password" }] : [])], "Send a code", async (v) => {
    await api("POST", "/v1/me/email", v);
    body.replaceChildren(h("p", { class: "muted" }, `We sent a 6-digit code to ${v.email}.`), formOf([
      { name: "code", label: "Code from the new address", required: true, inputmode: "numeric", autocomplete: "one-time-code" }], "Change my email", async (c) => {
      const r = await api("POST", "/v1/me/email/confirm", { code: c.code });
      const key = await loadKey(S.tenant, S.email);              // this browser's device key is filed under the address
      if (key) await idb("readwrite", (s) => { s.delete(keyName(S.tenant, S.email)); return s.put(key, keyName(S.tenant, r.email)); });
      setIdentity(S.tenant, r.email);
      close(); toast("Your email address was changed"); render();
    }, { extra: [cancel()] }));
  }, { extra: [cancel()] }));
  dlg.append(h("h2", null, "Change email address"), body);
  document.body.append(dlg);
  dlg.showModal();
}

async function pageHome() {
  const me = S.me = await api("GET", "/v1/me");
  const names = await scopeNames();
  const hasKey = !!(await loadKey(S.tenant, S.email));
  const s = S.session || {};
  // last_used_at is empty for an authenticator app whose set-up was never finished
  const [{ external }, idc] = await Promise.all([api("GET", "/v1/auth/options"), api("GET", "/v1/me/identity-check").catch(() => ({ available: false }))]);
  const IDC = { DETERMINED: "Your identity is confirmed.", FAILED: "The last check did not succeed. You can try again.", COLLECTING: "The check is not finished yet.", EXPIRED: "Your confirmation has expired." };
  const strong = me.authenticators.some((a) => a.method === "PASSKEY" || a.method === "DEVICE_KEY" || (a.method === "TOTP" && a.last_used_at));
  const passwordOnly = me.type.startsWith("PRN.HUM.CUS.") && !strong;
  return h("div", { class: "stack" }, passwordOnly ? secondFactorCard() : null,
    h("div", { class: "grid2" },
      card("Profile", stateBadge(me.state), h("dl", { class: "kv" },
        h("dt", null, "Name"), h("dd", null, me.display_name),
        Object.entries(me.attributes).flatMap(([k, v]) => v == null ? [] : [h("dt", null, humanize(k)), h("dd", null, String(v))]),
        h("dt", null, "Principal"), h("dd", { class: "mono" }, me.principal)),
        me.type.startsWith("PRN.HUM.CUS.") ? h("div", { class: "row" }, act("Change email address", () => changeEmail(!strong))) : null),
      card("This session", null, h("dl", { class: "kv" },
        h("dt", null, "Assurance"), h("dd", null, s.aal || "—"),
        h("dt", null, "Phishing-resistant"), h("dd", null, s.phishing_resistant ? "yes" : "no"),
        h("dt", null, "Device key here"), h("dd", null, hasKey ? "yes" : "no")),
      h("div", { class: "row" },
        hasKey || me.authenticators.some((x) => x.method === "PASSKEY") ? act("Verify it's you", () => stepUp()) : null,
        hasKey || passwordOnly ? null : act("Add a device key to this browser", async () => {
          await createDeviceKey(S.tenant, S.email); toast("Device key added"); render();
        }),
        passkeysSupported() && !passwordOnly ? act("Add a passkey", async () => { const r = await createPasskey(); toast(`Passkey added (${r.max_aal})`); render(); }, "primary") : null))),
    card("Your access", h("a", { href: "#request" }, "Request more"),
      table([["Role", (r) => r.role], ["Scope", (r) => names[r.scope] || short(r.scope)], ["Granted by", (r) => r.source.replace(/_/g, " ").toLowerCase()],
        ["Until", (r) => (r.valid_until ? when(r.valid_until) : "no end date")]], me.roles, { empty: "You have no roles yet." })),
    card("Sign-in methods", passwordOnly || s.aal === "AAL1" ? h("a", { href: `#recover?tenant=${encodeURIComponent(S.tenant)}` }, "Change password by email")
      : act("Change password", changePassword),
      table([["Method", (a) => a.label && a.method === "EXTERNAL" ? a.label : METHOD[a.method] || humanize(a.method)], ["Strength", (a) => humanize(a.tier)], ["Added", (a) => when(a.created_at)], ["Last used", (a) => when(a.last_used_at)],
        ["", (a) => (a.method === "EXTERNAL" ? act("Remove", async () => { await api("POST", `/v1/me/external/${encodeURIComponent(a.uid)}/remove`, {}); toast("Removed"); render(); }) : "")]],
        me.authenticators),
      external.filter((x) => !me.authenticators.some((a) => a.method === "EXTERNAL" && a.label === x.name)).length ? h("div", { class: "row" }, external.filter((x) => !me.authenticators.some((a) => a.method === "EXTERNAL" && a.label === x.name))
        .map((x) => act(`Connect ${x.name}`, async () => { const r = await api("POST", "/v1/auth/external/link", { provider: x.uid }); location.assign(r.url); }))) : null),
    idc.available || idc.state ? card("Identity check", idc.state ? stateBadge(idc.state) : null, h("p", { class: "muted" }, IDC[idc.state] || "Confirm who you are with an ID document on a partner's page."),
      idc.state !== "DETERMINED" && idc.available ? h("div", { class: "row" }, act(idc.url ? "Continue the check" : "Confirm my identity", async () => {
        location.assign(idc.url || (await api("POST", "/v1/me/identity-check", {})).url);
      }, "primary")) : null) : null);
}

async function pageApprovals() {
  const { pending } = await api("GET", "/v1/approvals");
  setCount("approvals", pending.length);
  if (!pending.length) return h("div", { class: "empty" }, "No requests are waiting for you.");
  return h("div", { class: "stack" }, pending.map((r) => {
    const done = new Set(r.approvals.map((a) => a.step));
    const comment = h("input", { placeholder: "Comment (optional)", "aria-label": "Comment" });
    const decide = (decision) => async () => {
      await api("POST", `/v1/access-requests/${encodeURIComponent(r.uid)}/decision`, { decision, comment: comment.value });
      toast(decision === "APPROVE" ? "Approved" : "Rejected");
      render();
    };
    return card(`${r.beneficiary_name || short(r.beneficiary)} → ${r.role}`, stateBadge(r.state),
      h("p", null, `“${r.justification}”`),
      h("dl", { class: "kv" },
        h("dt", null, "Requested by"), h("dd", null, r.requester_name || short(r.requester)),
        h("dt", null, "Duration"), h("dd", null, r.duration_days ? `${r.duration_days} days` : "no end date"),
        h("dt", null, "Approvals"), h("dd", { class: "row" }, r.steps.map((st) => badge(st.step, done.has(st.step) ? "ok" : "warn")))),
      h("div", { class: "row" }, comment, act("Approve", decide("APPROVE"), "primary"), act("Reject", decide("REJECT"), "danger")));
  }));
}

async function pageReviews() {
  const { items } = await api("GET", "/v1/certifications");
  setCount("reviews", items.length);
  return card("Open review items", null,
    h("p", { class: "muted" }, "Someone you manage changed role. Confirm the access they still need and remove the rest."),
    table([["Person", (i) => i.principal_name || short(i.principal)], ["Role", (i) => i.role], ["Reason", (i) => i.reason.toLowerCase()],
      ["", (i) => h("div", { class: "row" },
        act("Keep", async () => { await api("POST", `/v1/certifications/${encodeURIComponent(i.uid)}/decision`, { decision: "CERTIFY" }); render(); }),
        act("Remove", async () => { await api("POST", `/v1/certifications/${encodeURIComponent(i.uid)}/decision`, { decision: "REVOKE" }); render(); }, "danger"))]],
    items, { empty: "Nothing to review." }));
}

async function pageRequest() {
  const c = await api("GET", "/v1/catalog/requestable-roles");
  const result = h("div");
  const f = formOf([
    { name: "role", label: "Role", type: "select", required: true, blank: "Choose a role",
      options: c.roles.map((r) => ({ value: r.name, label: `${r.name} (${r.risk_rating.toLowerCase()} risk)` })) },
    { name: "scope", label: "Where", type: "select", required: true, options: c.scopes.map((s) => ({ value: s.uid, label: `${s.name} · ${s.node_type.toLowerCase()}` })) },
    { name: "duration_days", label: "For how many days", type: "number", min: 1, max: 365, hint: "Leave empty for no end date" },
    { name: "justification", label: "Why do you need it?", type: "textarea", required: true, placeholder: "At least 10 characters" },
  ], "Submit request", async (v) => {
    const body = { role: v.role, scope: v.scope, justification: v.justification };
    if (v.duration_days) body.duration_days = Number(v.duration_days);
    const r = await api("POST", "/v1/access-requests", body);
    result.replaceChildren(r.state === "REJECTED"
      ? h("div", { class: "banner bad" }, `Rejected automatically: ${r.rejection === "SOD_VIOLATION" ? "it conflicts with access you already hold" : r.rejection}.`)
      : h("div", { class: "banner ok" }, `Submitted. Approvals needed: ${r.steps.map((s) => s.step).join(", then ")}.`));
  });
  f.inputs.justification.style.minHeight = "90px";
  return card("Ask for access", null, h("p", { class: "muted" }, "Your manager approves every request; high-risk roles also need the role owner."), f, result);
}

function setCount(page, n) {
  const el = document.getElementById(`count-${page}`);
  if (el) el.replaceChildren(n ? h("span", { class: "count" }, n) : "");
}

// ---------------------------------------------------------------------------------------------------------
// administration
async function catalog() {
  const [roles, scopes] = await Promise.all([api("GET", "/v1/roles"), api("GET", "/v1/scopes")]);
  return { roles: roles.roles, scopes: scopes.scopes, scopeName: Object.fromEntries(scopes.scopes.map((s) => [s.uid, s.name])) };
}

async function pageDirectory(params) {
  const cat = await catalog();
  const results = h("div");
  const detail = h("div");
  let selected = params.p || null;
  const machines = h("input", { type: "checkbox" });
  const search = async (q) => {
    let { principals } = await api("GET", `/v1/directory?q=${encodeURIComponent(q || "")}`);
    if (!machines.checked) principals = principals.filter((p) => p.type.startsWith("PRN.HUM."));
    results.replaceChildren(table([["Name", (p) => p.display_name], ["Email", (p) => (p.identifiers.find((i) => i.namespace === "EMAIL") || {}).value || "—"],
      ["Department", (p) => p.department || "—"], ["Kind", (p) => kindOf(p.type)], ["State", (p) => stateBadge(p.state)]],
    principals, { onRow: (p) => { selected = p.uid; showDetail(p); search(q); }, selected: (p) => p.uid === selected, empty: "No matches." }));
  };
  const showDetail = async (p) => {
    const { roles } = await api("GET", `/v1/principals/${encodeURIComponent(p.uid)}/roles`);
    const assign = formOf([
      { name: "role", label: "Role", type: "select", required: true, blank: "Choose", options: cat.roles.map((r) => r.name) },
      { name: "scope", label: "Scope", type: "select", required: true, options: cat.scopes.map((s) => ({ value: s.uid, label: s.name })) },
      { name: "valid_days", label: "Days", type: "number", min: 1, max: 3650, hint: "Empty: no end date" },
      { name: "justification", label: "Justification", required: true },
    ], "Assign role", async (v) => {
      const body = { principal: p.uid, role: v.role, scope: v.scope, justification: v.justification };
      if (v.valid_days) body.valid_days = Number(v.valid_days);
      await api("POST", "/v1/role-assignments", body);
      toast(`${v.role} assigned`);
      showDetail(p);
    });
    detail.replaceChildren(card(p.display_name, stateBadge(p.state),
      h("p", { class: "mono muted" }, p.uid),
      table([["Role", (r) => r.role], ["Scope", (r) => cat.scopeName[r.scope] || short(r.scope)], ["Source", (r) => humanize(r.source)],
        ["Until", (r) => (r.valid_until ? when(r.valid_until) : "—")],
        ["", (r) => act("Revoke", async () => {
          if (!await confirmDialog("Revoke this role?", `${p.display_name} loses ${r.role} immediately, everywhere.`, "Revoke")) return;
          const out = await api("POST", `/v1/grants/${encodeURIComponent(r.grant)}/revoke`, { reason: "ADMIN_REVOKED" });
          toast(`Revoked ${out.revoked} grant(s)`);
          showDetail(p);
        }, "danger")]], roles, { empty: "No roles." }),
      h("h3", null, "Assign a role"), assign,
      p.type.startsWith("PRN.HUM.") && p.uid !== S.me?.principal ? [h("h3", null, "Lost access"),
        h("p", { class: "muted" }, "Ends every session and sign-in method of this person and emails them a code to set up again. You will not see the code. "
          + "For an administrator, a second administrator has to approve."),
        formOf([{ name: "reason", label: "Reason", required: true, placeholder: "e.g. lost phone, identity checked by video call" },
          { name: "new_email", label: "New email address", type: "email", hint: "Only if they lost their mailbox. Always needs a second administrator" }], "Reset sign-in", async (v) => {
          if (!await confirmDialog("Reset this person's sign-in?", `${p.display_name} is signed out everywhere and must set up again.`, "Reset")) return;
          const r = await api("POST", `/v1/principals/${encodeURIComponent(p.uid)}/sign-in-reset`, { reason: v.reason, ...(v.new_email ? { new_email: v.new_email } : {}) });
          toast(r.state === "DONE" ? "Reset; the new code was emailed" : "Waiting for a second administrator");
          await showResets();
        })] : null,
      p.type.startsWith("PRN.HUM.WRK.") && p.uid !== S.me?.principal && p.state !== "DEACTIVATED" ? [h("h3", null, "Left the organization"),
        formOf([{ name: "reason", label: "Why they are leaving", required: true }], "Remove", async (v) => {
          if (!await confirmDialog("Remove this person?", `${p.display_name} loses all access immediately, everywhere.`, "Remove")) return;
          await api("POST", `/v1/people/${encodeURIComponent(p.uid)}/remove`, { reason: v.reason });
          toast(`${p.display_name} was removed`);
          detail.replaceChildren();
          await search(q.value);
        })] : null));
  };
  const invite = h("details", null, h("summary", null, "Invite a person"), formOf([
    { name: "name", label: "Name", required: true },
    { name: "email", label: "Work email", type: "email", required: true },
    { name: "department", label: "Department", required: true, hint: "Decides the access they get from the start" },
  ], "Send invitation", async (v, form) => {
    const r = await api("POST", "/v1/people", v);
    toast(r.emailed ? `Invitation sent to ${v.email}` : "Added; the email is delayed and will be retried");
    form.reset();
    await search(q.value);
  }));
  const importer = peopleImport(() => search(q.value));
  const resets = h("div");
  const showResets = async () => {
    const { pending } = await api("GET", "/v1/sign-in-resets");
    const op = (r, verb, done) => act(verb === "approve" ? "Approve" : "Reject", async () => {
      await api("POST", `/v1/sign-in-resets/${encodeURIComponent(r.uid)}/${verb}`, {});
      toast(done);
      await showResets();
    }, verb === "approve" ? "primary" : "");
    resets.replaceChildren(pending.length ? card("Sign-in resets waiting for a second administrator", null,
      table([["Person", (r) => r.name], ["Reason", (r) => r.reason], ["New email", (r) => r.new_email || "—"], ["Requested", (r) => when(r.requested_at)],
        ["", (r) => [op(r, "approve", "Reset; the new code was emailed"), op(r, "reject", "Rejected")]]], pending)) : "");
  };
  const q = h("input", { type: "search", placeholder: "Search by name or email", "aria-label": "Search people" });
  let timer;
  q.addEventListener("input", () => { clearTimeout(timer); timer = setTimeout(() => search(q.value), 250); });
  machines.addEventListener("change", () => search(q.value));
  await search("");
  await showResets();
  return h("div", { class: "stack" }, resets,
    h("p", { class: "muted" }, "People arrive from the HR system (joiners, movers and leavers), by invitation or from a file. Here you can see and adjust their access."), invite, importer,
    h("div", { class: "spread" }, q, h("label", { class: "check" }, machines, "Include service accounts")), results, detail);
}

/* A CSV file: checked first, then added in batches so that progress shows and a pause can be continued. */
function peopleImport(refresh) {
  const file = h("input", { type: "file", accept: ".csv,text/csv,text/plain", "aria-label": "CSV file" }), out = h("div", { class: "stack", "aria-live": "polite" });
  file.addEventListener("change", async () => {
    if (!file.files[0]) return;
    out.replaceChildren(h("p", { class: "muted" }, "Reading…"));
    try {
      const got = await api("POST", "/v1/people/import/check", { csv: await file.files[0].text() });
      const status = h("p", { role: "status" }), refused = h("div");
      let next = 0, invited = 0, late = 0;
      const bad = [];
      const start = act(`Invite ${got.people.length} ${got.people.length === 1 ? "person" : "people"}`, async () => {
        while (next < got.people.length) {
          status.textContent = `${next} of ${got.people.length} done…`;
          const { results } = await api("POST", "/v1/people/import", { people: got.people.slice(next, next + got.batch) });
          next += results.length;
          for (const r of results) { if (r.result === "INVITED") invited++; else if (r.result === "ADDED") late++; else if (r.result === "REFUSED") bad.push(r); }
        }
        status.textContent = `Finished: ${invited} invited${late ? `, ${late} added whose email is delayed and will be retried` : ""}${bad.length ? `, ${bad.length} refused` : ""}.`;
        refused.replaceChildren(bad.length ? table([["Email", (r) => r.email], ["Why", (r) => r.problem]], bad) : "");
        start.remove(); file.value = "";
        await refresh();
      }, "primary");
      out.replaceChildren(...[
        got.people.length ? table([["Name", (p) => p.name], ["Email", (p) => p.email], ["Department", (p) => p.department], ["Manager", (p) => p.manager || "you"], ["Title", (p) => p.title || "—"]], got.people.slice(0, 20)) : h("p", null, "There is nobody new to add."),
        got.people.length > 20 ? h("p", { class: "muted" }, `and ${got.people.length - 20} more`) : null,
        got.already_here.length ? h("p", { class: "muted" }, `${got.already_here.length} already here; they are left as they are.`) : null,
        got.ignored_columns.length ? h("p", { class: "muted" }, `Columns not used: ${got.ignored_columns.join(", ")}`) : null,
        got.problems.length ? h("div", { class: "banner warn" }, "These lines will be left out:") : null,
        got.problems.length ? table([["Line", (p) => String(p.line)], ["Email", (p) => p.email || "—"], ["Why", (p) => p.problem]], got.problems) : null,
        got.people.length ? h("div", { class: "row" }, start) : null, status, refused].filter(Boolean));
    } catch (ex) { out.replaceChildren(errorBanner(ex)); file.value = ""; }
  });
  return h("details", null, h("summary", null, "Import people from a file"),
    h("p", { class: "muted" }, "A CSV file from a spreadsheet or HR system. The first line names the columns: name (or first name and last name), email and department; optional are manager (their email), title, employee number and employment type (employee, contractor or intern). Nothing happens until you confirm."),
    h("div", { class: "row" }, file, act("Example file", async () => {
      const a = h("a", { href: URL.createObjectURL(new Blob(["name,email,department,manager,title\nSam Lee,sam@example.com,Sales,,Head of Sales\nKim Roy,kim@example.com,Sales,sam@example.com,Account manager\n"], { type: "text/csv" })), download: "people.csv" });
      a.click(); setTimeout(() => URL.revokeObjectURL(a.href), 1000);
    })), out);
}

async function pageAdministrators() {
  const [{ administrators, pending }, org] = await Promise.all([api("GET", "/v1/administrators"), api("GET", "/v1/organization")]);
  const propose = async (principal, change, reason) => {
    await api("POST", "/v1/administrators/changes", { principal, change, reason });
    toast("Waiting for another administrator"); render();
  };
  const reason = (text) => new Promise((resolve) => {
    const dlg = h("dialog"), end = (x) => { dlg.close(); dlg.remove(); resolve(x); };
    dlg.append(h("h2", null, text), formOf([{ name: "reason", label: "Reason", required: true }], "Continue", async (v) => end(v.reason),
      { extra: [h("button", { class: "btn", type: "button", onclick: () => end(null) }, "Cancel")] }));
    dlg.addEventListener("cancel", () => end(null));
    document.body.append(dlg); dlg.showModal();
  });
  const decide = (d, verb, done) => act(verb === "approve" ? "Approve" : "Reject", async () => {
    await api("POST", `/v1/administrators/changes/${encodeURIComponent(d.uid)}/${verb}`, {}); toast(done); render();
  }, verb === "approve" ? "primary" : "");
  return h("div", { class: "stack" },
    pending.length ? card("Waiting for another administrator", null, table([["Change", (d) => (d.make ? `Make ${d.name} an administrator` : `${d.name} stops being an administrator`)], ["Reason", (d) => d.reason],
      ["Asked by", (d) => d.requested_by_name || short(d.requested_by)], ["When", (d) => when(d.requested_at)],
      ["", (d) => h("div", { class: "row" }, d.requested_by === S.me.principal || d.principal === S.me.principal ? null : decide(d, "approve", "Approved"), decide(d, "reject", "Rejected"))]], pending)) : null,
    card("Administrators", null, h("p", { class: "muted" }, "Every change needs a second administrator, and at least two always remain. Roles someone gave to other people stay when they stop being an administrator."),
      table([["Name", (a) => a.name], ["Email", (a) => a.email || "—"], ["Rights", (a) => (a.full ? "Everything" : a.actions.join(", "))], ["Since", (a) => when(a.since)], ["State", (a) => stateBadge(a.state)],
        ["", (a) => act("Remove", async () => { const why = await reason(`${a.name} stops being an administrator`); if (why) await propose(a.principal, "REMOVE", why); }, "danger")]], administrators)),
    card("Make someone an administrator", null, formOf([{ name: "email", label: "Their work email", type: "email", required: true, hint: "Invite them under People first" }, { name: "reason", label: "Reason", required: true }],
      "Ask for approval", async (v) => propose(await resolveEmail(v.email), "ADD", v.reason))),
    card("Sign-in address", null, h("p", { class: "muted" }, "What people type instead of the organization ID. Earlier addresses keep working."),
      org.link ? h("div", { class: "secret", id: "org-link" }, org.link) : null,
      formOf([{ name: "address", label: "Address", value: org.address || "", required: true, hint: "3 to 30 lower-case letters, digits or hyphens" }], "Save address", async (v) => {
        const o = await api("PUT", "/v1/organization/address", v); if (S.org) setOrg(o.address); toast("Saved"); render();
      })));
}

async function pageModel(params) {
  const tab = params.tab || "roles";
  const tabs = [["roles", "Roles"], ["actions", "Actions"], ["sod", "Separation of duties"], ["birthright", "Birthright"]];
  const bar = h("div", { class: "tabs", role: "tablist" }, tabs.map(([k, label]) =>
    h("button", { class: k === tab ? "on" : "", role: "tab", "aria-selected": k === tab, onclick: () => go("model", { tab: k }) }, label)));
  const body = await ({ roles: tabRoles, actions: tabActions, sod: tabSod, birthright: tabBirthright })[tab]();
  return h("div", { class: "stack" }, bar, body);
}

async function tabRoles() {
  const [{ roles }, { actions }] = await Promise.all([api("GET", "/v1/roles"), api("GET", "/v1/actions")]);
  const business = actions.filter((a) => !a.admin);
  const f = formOf([
    { name: "name", label: "Name", required: true, placeholder: "e.g. payroll-viewer", hint: "Lower case, digits, - or _" },
    { name: "risk_rating", label: "Risk", type: "select", options: ["LOW", "MEDIUM", "HIGH", "CRITICAL"] },
    { name: "owner", label: "Owner's email", type: "email", required: true, hint: "Approves requests for high-risk roles" },
    { name: "max_assignment_days", label: "Longest assignment (days)", type: "number", min: 1, max: 3650 },
    { name: "requestable", label: "People can request it", type: "checkbox", value: true },
    { name: "actions", label: "Allowed actions", type: "checks", options: business.map((a) => a.code), emptyText: "Register actions first" },
    { name: "obligations", label: "Obligations the application must apply", type: "checks", options: ["RECORD_SESSION", "LOG_ENHANCED", "NOTIFY_OWNER", "WATERMARK"] },
  ], "Save role", async (v) => {
    if (!v.actions.length) throw new ApiError(400, { message: "Choose at least one action" });
    const owner = await resolveEmail(v.owner);
    const types = [...new Set(business.filter((a) => v.actions.includes(a.code)).flatMap((a) => a.resource_types))];
    const body = { name: v.name, risk_rating: v.risk_rating, owner, requestable: v.requestable, obligations: v.obligations,
      permissions: [{ effect: "ALLOW", actions: v.actions, resource_types: types }] };
    if (v.max_assignment_days) body.max_assignment_days = Number(v.max_assignment_days);
    await api("POST", "/v1/roles", body);
    toast(`Role ${v.name} saved`);
    render();
  });
  return h("div", { class: "stack" },
    card("Roles", null, table([["Name", (r) => r.name], ["Risk", (r) => stateBadge(r.risk_rating)], ["Version", (r) => r.version],
      ["Actions", (r) => h("span", { class: "mono" }, r.permissions.flatMap((p) => p.actions).join(", "))],
      ["Requestable", (r) => (r.requestable ? "yes" : "no")], ["Obligations", (r) => r.obligations.join(", ") || "—"]], roles)),
    card("Define or update a role", null, h("p", { class: "muted" }, "Saving an existing name creates a new version; holders keep it."), f));
}

async function resolveEmail(email) {
  const { principals } = await api("GET", `/v1/directory?q=${encodeURIComponent(email)}`);
  const hit = principals.find((p) => p.identifiers.some((i) => i.namespace === "EMAIL" && i.value === email.toLowerCase()));
  if (!hit) throw new ApiError(400, { message: `Nobody with the email ${email}` });
  return hit.uid;
}

const KIND_ORDER = { business: 0, "self-service": 1, administration: 2 };
const actionKind = (a) => (a.admin ? "administration" : a.code.startsWith("ucp:") ? "self-service" : "business");

async function tabActions() {
  const { actions } = await api("GET", "/v1/actions");
  const f = formOf([
    { name: "code", label: "Code", required: true, placeholder: "app:resource.verb" },
    { name: "resource_types", label: "Resource types", required: true, placeholder: "comma separated, e.g. invoice" },
    { name: "criticality", label: "Criticality", type: "select", options: ["LOW", "MEDIUM", "HIGH", "CRITICAL"] },
    { name: "side_effect_class", label: "Effect", type: "select", options: ["READ_ONLY", "REVERSIBLE", "IRREVERSIBLE", "FINANCIAL"] },
  ], "Register action", async (v) => {
    await api("POST", "/v1/actions", { ...v, resource_types: v.resource_types.split(",").map((s) => s.trim()).filter(Boolean) });
    toast(`Action ${v.code} registered`);
    render();
  });
  return h("div", { class: "stack" },
    card("Actions", null, table([["Code", (a) => h("span", { class: "mono" }, a.code)], ["Resources", (a) => a.resource_types.join(", ")],
      ["Criticality", (a) => stateBadge(a.criticality)], ["Effect", (a) => a.side_effect_class.toLowerCase().replace("_", " ")],
      ["Kind", (a) => actionKind(a)]], actions.slice().sort((x, y) => KIND_ORDER[actionKind(x)] - KIND_ORDER[actionKind(y)] || x.code.localeCompare(y.code)))),
    card("Register an action", null, f));
}

async function tabSod() {
  const [{ rules }, { roles }] = await Promise.all([api("GET", "/v1/sod-rules"), api("GET", "/v1/roles")]);
  const f = formOf([
    { name: "name", label: "Rule name", required: true },
    { name: "severity", label: "Severity", type: "select", options: ["HIGH", "CRITICAL", "MEDIUM"] },
    { name: "roles", label: "Roles nobody may hold together", type: "checks", options: roles.map((r) => r.name) },
  ], "Save rule", async (v) => {
    await api("POST", "/v1/sod-rules", v);
    toast("Rule saved");
    render();
  });
  return h("div", { class: "stack" },
    card("Separation-of-duties rules", null, table([["Rule", (r) => r.name], ["Roles", (r) => r.roles.join(" + ")], ["Severity", (r) => stateBadge(r.severity)]], rules)),
    card("Add a rule", null, f));
}

async function tabBirthright() {
  const [{ birthright }, cat] = await Promise.all([api("GET", "/v1/birthright"), catalog()]);
  const f = formOf([
    { name: "department", label: "Department", required: true, hint: "As the HR system names it" },
    { name: "scope", label: "Scope", type: "select", options: cat.scopes.map((s) => ({ value: s.uid, label: s.name })) },
    { name: "roles", label: "Roles everyone in it gets", type: "checks", options: cat.roles.map((r) => r.name) },
  ], "Save", async (v) => {
    await api("PUT", `/v1/birthright/${encodeURIComponent(v.department)}`, { roles: v.roles.map((role) => ({ role, scope: v.scope })) });
    toast("Birthright saved; it applies to the next joiners and movers");
    render();
  });
  return h("div", { class: "stack" },
    card("Birthright access", null, table([["Department", (b) => b.department],
      ["Roles", (b) => b.roles.map((r) => `${r.role} @ ${cat.scopeName[r.scope] || "tenant"}`).join(", ") || "—"]], birthright)),
    card("Set a department's birthright", null, f));
}

const POLICY_TEMPLATE = `cpl 1.0
policy "example" v1 layer=TENANT kind=ACCESS {
  target: action.code == deploy:service.deploy and resource.environment == "prod"
  rule NO_TICKET DENY when default(context.ticket, "") == ""
    explain "Production deploys need a change ticket"
}
`;

async function pagePolicies(params) {
  const { policies } = await api("GET", "/v1/policies");
  const cur = policies.find((p) => p.name === params.name);
  const result = h("div");
  const step = (s) => act(s[0].toUpperCase() + s.slice(1), async () => {
    const out = await api("POST", `/v1/policies/${encodeURIComponent(f.inputs.name.value.trim())}/${s}`);
    const issues = out.draft?.issues || [];
    result.replaceChildren(issues.length
      ? h("div", { class: "banner bad" }, "Validation found problems:", h("ul", null, issues.map((i) => h("li", { class: "mono" }, i))))
      : h("div", { class: "banner ok" }, `${s} done. Draft: ${out.draft?.state || "—"}, active version: ${out.active?.version ?? "none"}.`));
    toast(`${s} done`);
  }, s === "activate" || s === "rollback" ? "danger" : "");
  const f = formOf([
    { name: "name", label: "Name", required: true, value: cur?.name || "" },
    { name: "layer", label: "Layer", type: "select", options: ["TENANT", "ORG_UNIT", "RESOURCE", "PRINCIPAL"], value: cur?.layer },
    { name: "source", label: "Source (CPL)", type: "textarea", required: true, value: cur?.draft?.source || cur?.active?.source || POLICY_TEMPLATE },
  ], "Save draft", async (v) => {
    await api("PUT", `/v1/policies/${encodeURIComponent(v.name)}`, { layer: v.layer, source: v.source });
    result.replaceChildren(h("div", { class: "banner info" }, "Draft saved. Validate it, then submit it for a second administrator to approve."));
  }, { extra: ["validate", "submit", "approve", "activate", "rollback"].map(step) });
  f.inputs.source.style.minHeight = "260px";
  return h("div", { class: "stack" },
    card("Tenant policies", null, table([["Name", (p) => p.name], ["Layer", (p) => p.layer], ["Active", (p) => (p.active ? `v${p.active.version}` : "—")],
      ["Draft", (p) => (p.draft ? h("span", { class: "row" }, `v${p.draft.version}`, stateBadge(p.draft.state)) : "—")]],
    policies, { onRow: (p) => go("policies", { name: p.name }), selected: (p) => p.name === params.name })),
    card(cur ? `Edit ${cur.name}` : "New policy", null,
      h("p", { class: "muted" }, "The author cannot approve their own policy; activation needs a phishing-resistant sign-in."), f, result));
}

async function pageApps() {
  const { roles } = await api("GET", "/v1/roles");
  const out = h("div");
  const list = h("div");
  const refresh = async () => {
    const { applications } = await api("GET", "/v1/federation/partners");
    list.replaceChildren(table([["Name", (a) => a.name], ["Client ID", (a) => h("span", { class: "mono" }, a.client_id)],
      ["Sign-in action", (a) => h("span", { class: "mono" }, a.action)], ["Client", (a) => humanize(a.client_type)],
      ["State", (a) => stateBadge(a.state)],
      ["", (a) => h("div", { class: "row" }, a.state === "ACTIVE" ? op(a, "suspend") : op(a, "activate"), a.client_type === "CONFIDENTIAL" ? op(a, "rotate-secret") : null)]],
    applications, { empty: "No applications yet." }));
  };
  const f = formOf([
    { name: "name", label: "Name", required: true },
    { name: "slug", label: "Short name", required: true, hint: "Creates the action sso:<short name>.sign_in" },
    { name: "redirect_uris", label: "Redirect URIs", required: true, placeholder: "https://app.example.com/callback", hint: "Comma separated" },
    { name: "post_logout_redirect_uris", label: "After-logout URIs", hint: "Optional, comma separated" },
    { name: "client_type", label: "Client", type: "select", options: [{ value: "CONFIDENTIAL", label: "Server-side (has a secret)" }, { value: "PUBLIC", label: "Public (PKCE only)" }] },
    { name: "subject_type", label: "User identifier", type: "select", options: [{ value: "PAIRWISE", label: "Pairwise (private per app)" }, { value: "PUBLIC", label: "Same for every app" }] },
    { name: "min_acr", label: "Minimum sign-in", type: "select", options: [{ value: "", label: "Any" }, { value: "urn:ucp:acr:aal2", label: "Two factors" }, { value: "urn:ucp:acr:phr", label: "Device key (phishing-resistant)" }] },
    { name: "token_alg", label: "Token signature", type: "select", options: [{ value: "RS256", label: "RS256 (works with every application)" }, { value: "EdDSA", label: "EdDSA (newer, shorter)" }] },
    { name: "criticality", label: "Criticality", type: "select", options: ["LOW", "MEDIUM", "HIGH"] },
    { name: "allowed_scopes", label: "Data the app may ask for", type: "checks", options: ["openid", "profile", "email", "roles", "offline_access"], value: ["openid", "profile", "email"] },
    { name: "released_roles", label: "Roles the app may see", type: "checks", options: roles.map((r) => r.name) },
  ], "Register application", async (v) => {
    const list = (s) => s.split(",").map((x) => x.trim()).filter(Boolean);
    const body = { ...v, redirect_uris: list(v.redirect_uris), post_logout_redirect_uris: list(v.post_logout_redirect_uris) };
    if (!body.min_acr) delete body.min_acr;
    const r = await api("POST", "/v1/federation/partners", body);
    out.replaceChildren(h("div", { class: "banner ok stack" }, `Registered ${r.application.name}. Give people access with a role that allows ${r.application.action}.`,
      h("dl", { class: "kv" }, h("dt", null, "Client ID"), h("dd", { class: "secret" }, r.application.client_id),
        r.client_secret ? [h("dt", null, "Client secret"), h("dd", { class: "secret" }, r.client_secret)] : null,
        h("dt", null, "Discovery"), h("dd", { class: "secret" }, r.discovery)),
      r.client_secret ? h("strong", null, "Copy the secret now; it is not shown again.") : null));
    await refresh();
  });
  const op = (a, o) => act(o === "rotate-secret" ? "New secret" : o[0].toUpperCase() + o.slice(1), async () => {
    if (o !== "activate" && !await confirmDialog(o === "suspend" ? `Suspend ${a.name}?` : `New secret for ${a.name}?`,
      o === "suspend" ? "Every token for this application stops working immediately." : "The current secret stops working immediately.", "Continue")) return;
    const r = await api("POST", `/v1/federation/partners/${encodeURIComponent(a.client_id)}/${o}`);
    if (r.client_secret) out.replaceChildren(h("div", { class: "banner ok" }, "New secret (shown once): ", h("span", { class: "secret" }, r.client_secret)));
    await refresh();
  }, o === "suspend" ? "danger" : "");
  await refresh();
  return h("div", { class: "stack" }, card("Applications", null, list), card("Connect an application (OpenID Connect)", null, f, out));
}

function indent(el, depth) {
  el.style.paddingLeft = `${depth * 18}px`;      // CSSOM, which the content security policy allows
  return el;
}

async function pageScopes() {
  const { scopes } = await api("GET", "/v1/scopes");
  const kids = {};
  for (const s of scopes) (kids[s.parent || ""] ||= []).push(s);
  const ordered = [];
  const walk = (parent, depth) => (kids[parent] || []).sort((a, b) => a.name.localeCompare(b.name)).forEach((s) => { ordered.push([s, depth]); walk(s.uid, depth + 1); });
  walk("", 0);
  const opts = ordered.map(([s, d]) => ({ value: s.uid, label: `${"· ".repeat(d)}${s.name}` }));
  const create = formOf([
    { name: "parent", label: "Inside", type: "select", options: opts },
    { name: "node_type", label: "Kind", type: "select", options: ["OU", "ORG", "ACCOUNT", "PROJECT", "ENVIRONMENT"] },
    { name: "name", label: "Name", required: true },
  ], "Create scope", async (v) => { await api("POST", "/v1/scopes", v); toast("Scope created"); render(); });
  const ceiling = formOf([
    { name: "scope", label: "Scope", type: "select", options: opts },
    { name: "allowed", label: "Allowed actions", required: true, placeholder: "repo:*, deploy:*, ucp:*", hint: "Patterns; nothing outside them can be granted or used here" },
  ], "Set ceiling", async (v) => {
    await api("PUT", `/v1/scopes/${encodeURIComponent(v.scope)}/ceiling`, { allowed_actions: v.allowed.split(",").map((x) => x.trim()).filter(Boolean) });
    toast("Ceiling set"); render();
  });
  return h("div", { class: "stack" },
    card("Scope tree", null, table([["Name", ([s, d]) => indent(h("span", null, s.name), d)], ["Kind", ([s]) => s.node_type.toLowerCase()],
      ["Ceiling", ([s]) => (s.ceiling ? h("span", { class: "mono" }, (s.ceiling.allowed_actions || s.ceiling).toString()) : "—")]], ordered)),
    h("div", { class: "grid2" }, card("Add a scope", null, create), card("Authority ceiling", null, ceiling)));
}

async function pageEvidence() {
  const status = h("div");
  const results = h("div");
  const verify = async () => {
    const v = await api("GET", "/v1/evidence/verify");
    status.replaceChildren(h("div", { class: `banner ${v.ok ? "ok" : "bad"}` },
      v.ok ? `Intact: ${v.records} records, hash chain and ${v.seals} seal(s) verify.`
        : `Problem found: chain ${v.chain_ok ? "ok" : `broken at position ${v.first_bad_position}`}, seals ${v.seals_ok ? "ok" : "invalid"}, ${[].concat(v.payload_mismatches || []).length} payload mismatch(es).`));
  };
  const q = formOf([
    { name: "subject", label: "Subject (principal or object UID)" },
    { name: "action", label: "Action starts with", placeholder: "e.g. authority.grant or sso:" },
    { name: "limit", label: "Show at most", type: "number", value: "100", min: 1, max: 1000 },
  ], "Search", async (v) => {
    const qs = new URLSearchParams(Object.entries(v).filter(([, x]) => x));
    const { records } = await api("GET", `/v1/evidence?${qs}`);
    results.replaceChildren(table([["When", (r) => when(r.occurred_at)], ["Action", (r) => h("span", { class: "mono" }, r.action)],
      ["Class", (r) => r.evidence_class.toLowerCase()], ["Outcome", (r) => stateBadge(r.outcome)], ["Actor", (r) => h("span", { class: "mono" }, short(r.actor_ref))]],
    records.slice().reverse(), { empty: "No matching records." }));
  });
  await verify();
  return h("div", { class: "stack" },
    card("Integrity", h("div", { class: "row" }, act("Verify again", verify), act("Seal now", async () => {
      const s = await api("POST", "/v1/evidence/seal"); toast(s.sealed === false ? "Nothing new to seal" : "Sealed and signed"); verify();
    }, "primary")),
    h("p", { class: "muted" }, "Every change and every access decision is a link in a hash chain; seals are signed with the tenant's evidence key."), status),
    card("Search records", null, q, results));
}

// ---------------------------------------------------------------------------------------------------------
// customers: public sign-up
async function renderRegister(params) {
  if (params.tenant) S.tenant = params.tenant;
  if (!S.tenant) {
    const f = formOf([orgField()], "Continue", async (v) => go("register", { tenant: await orgId(v.tenant) }));
    return gate("Create an account", "Which organization are you signing up with?", f);
  }
  let notice;
  try { notice = await api("GET", "/v1/registration/notice", undefined, { auth: false }); } catch (ex) { return gate("Create an account", null, errorBanner(ex)); }
  if (!notice.enabled) return gate("Create an account", null, h("div", { class: "banner warn" }, "This organization does not offer self-registration."));
  const purposes = notice.notice?.purposes || [];
  const text = notice.notice?.texts?.en || Object.values(notice.notice?.texts || {})[0];
  const minorHint = `If you are under ${notice.guardian_below_age}, a parent or guardian must agree.`;
  const f = formOf([
    { name: "display_name", label: "Your name", required: true, autocomplete: "name" },
    { name: "email", label: "Email", type: "email", required: true, autocomplete: "email" },
    { name: "password", label: "Password", type: "password", required: true, autocomplete: "new-password", hint: "At least 12 characters" },
    { name: "date_of_birth", label: "Date of birth", type: "date", hint: minorHint },
    { name: "guardian_email", label: "Parent or guardian's email", type: "email", hint: "Only if you are under the age above" },
    { name: "consents", label: "Optional: you can change these at any time", type: "checks",
      options: purposes.map((p) => ({ value: p.code, label: `${p.code.replace(/_/g, " ")}: ${p.description}` })), emptyText: "No optional uses" },
  ], "Create account", async (v) => {
    setIdentity(S.tenant, v.email);
    const body = { display_name: v.display_name, email: v.email, password: v.password,
      consents: Object.fromEntries(purposes.map((p) => [p.code, v.consents.includes(p.code)])) };
    if (v.date_of_birth) body.date_of_birth = v.date_of_birth;
    if (v.guardian_email) body.guardian_email = v.guardian_email;
    const r = await api("POST", "/v1/registrations", { ...body, bot_token: await f.botToken() }, { auth: false });
    codeStep(r.registration, "verify", "Check your email", `If the address can be used, we sent a 6-digit code to ${v.email}.`);
  });
  gate("Create an account", null, text ? h("div", { class: "banner info" }, text) : null, withBotCheck(f, "registration"),
    h("p", { class: "muted" }, "Already have an account? ", h("a", { href: "#login" }, "Sign in")));

  function codeStep(uid, step, title, sub) {
    const cf = formOf([
      { name: "code", label: "Code", required: true, inputmode: "numeric", autocomplete: "one-time-code" },
      step === "guardian" ? { name: "guardian_name", label: "Parent or guardian's name", required: true } : null,
    ].filter(Boolean), "Continue", async (v) => {
      const r = await api("POST", `/v1/registrations/${encodeURIComponent(uid)}/${step}`, v, { auth: false });
      if (r.next === "GUARDIAN_CONSENT") return codeStep(uid, "guardian", "Ask your parent or guardian", "We emailed them a code. Enter it here with their name.");
      go("login", { notice: "Your account is ready. Sign in." });
    });
    gate(title, sub, cf);
  }
}

// ---------------------------------------------------------------------------------------------------------
// customers: privacy self-service
const RIGHTS = { ACCESS: "Get a copy of my data", PORTABILITY: "Export my data to take elsewhere", RECTIFICATION: "Correct my name",
  ERASURE: "Delete my account and data", RESTRICTION: "Restrict how my data is used", OBJECTION: "Object to processing",
  OPT_OUT_SALE: "Do not sell or share my data" };

async function pagePrivacy() {
  const [{ consents }, { requests }] = await Promise.all([api("GET", "/v1/me/consents"), api("GET", "/v1/me/privacy-requests")]);
  const live = consents.filter((c) => ["GRANTED", "PARTIALLY_WITHDRAWN"].includes(c.state));
  const status = h("div");
  // codeSent: the server already emailed a code for this request, so ask for it instead of requesting another
  const verify = async (uid, codeSent = false) => {
    let r = codeSent ? { needs_code: true } : await api("POST", `/v1/me/privacy-requests/${encodeURIComponent(uid)}/verify`, {});
    if (r.needs_code) {
      const cf = formOf([{ name: "code", label: "Code from your email", required: true, inputmode: "numeric" }], "Confirm", async (v) => {
        r = await api("POST", `/v1/me/privacy-requests/${encodeURIComponent(uid)}/verify`, v);
        status.replaceChildren(h("div", { class: "banner ok" }, `Request ${humanize(r.state)}.`));
        if (r.right === "ERASURE" && r.state === "FULFILLED") { saveSession(null, null); go("login", { notice: "Your account was deleted." }); }
        else render();
      });
      status.replaceChildren(h("div", { class: "banner info" }, "We sent a code to your email to confirm it's you."), cf);
    }
  };
  const ask = formOf([{ name: "right", label: "What would you like to do?", type: "select", options: Object.entries(RIGHTS).map(([value, label]) => ({ value, label })) },
    { name: "display_name", label: "Correct name (for corrections only)" }], "Send request", async (v) => {
    if (v.right === "ERASURE" && !await confirmDialog("Delete your account?", "Your account, sign-in methods and personal data are erased. This cannot be undone.", "Delete")) return;
    const body = { right: v.right };
    if (v.right === "RECTIFICATION") body.corrections = { display_name: v.display_name };
    const r = await api("POST", "/v1/me/privacy-requests", body);
    if (r.needs_code) return verify(r.uid, true);
    status.replaceChildren(h("div", { class: "banner ok" }, `Request ${humanize(r.state)}.`));
    render();
  });
  const download = async (uid) => {
    const data = await api("GET", `/v1/me/privacy-requests/${encodeURIComponent(uid)}/export`);
    const url = URL.createObjectURL(new Blob([JSON.stringify(data, null, 2)], { type: "application/json" }));
    h("a", { href: url, download: "my-data.json" }).click();
    setTimeout(() => URL.revokeObjectURL(url), 1000);
  };
  return h("div", { class: "stack" },
    card("Your choices", null, live.length ? live.map((c) => h("div", { class: "stack" },
      table([["Use", (p) => humanize(p.purpose)], ["Allowed", (p) => (p.granted ? badge("yes", "ok") : badge("no"))],
        ["", (p) => (p.granted ? act("Withdraw", async () => {
          await api("POST", `/v1/me/consents/${encodeURIComponent(c.uid)}/withdraw`, { purposes: [p.purpose] }); toast("Withdrawn"); render();
        }) : "")]], c.purposes),
      h("details", null, h("summary", null, "Signed receipt"), h("div", { class: "secret" }, JSON.stringify(c.receipt, null, 1)))))
      : h("div", { class: "empty" }, "No optional uses of your data are active.")),
    card("Your data rights", null, ask, status,
      table([["Request", (r) => RIGHTS[r.right] || r.right], ["State", (r) => stateBadge(r.state)], ["Respond by", (r) => when(r.deadline)],
        ["", (r) => h("div", { class: "row" },
          r.state === "VERIFYING_IDENTITY" ? act("Confirm it's me", () => verify(r.uid)) : null,
          r.response_ref ? act("Download", () => download(r.uid)) : null)]], requests.slice().reverse(), { empty: "No requests yet." })));
}

// ---------------------------------------------------------------------------------------------------------
// administration: customers
async function pageCustomers(params) {
  const tab = params.tab || "requests";
  const tabs = [["requests", "Privacy requests"], ["fraud", "Fraud"], ["reviews", "Reviews"], ["holds", "Legal holds"], ["setup", "Sign-up & notices"]];
  const bar = h("div", { class: "tabs", role: "tablist" }, tabs.map(([k, label]) =>
    h("button", { class: k === tab ? "on" : "", role: "tab", "aria-selected": k === tab, onclick: () => go("customers", { tab: k }) }, label)));
  const body = await ({ requests: tabRequests, fraud: tabFraud, reviews: tabReviews, holds: tabHolds, setup: tabSetup })[tab]();
  return h("div", { class: "stack" }, bar, body);
}

async function tabRequests() {
  const [{ requests }, { overdue }] = await Promise.all([api("GET", "/v1/privacy/requests"), api("GET", "/v1/privacy/overdue")]);
  const late = new Set(overdue.map((d) => d.uid));
  return card("Data-subject requests", overdue.length ? badge(`${overdue.length} overdue`, "bad") : badge("none overdue", "ok"),
    table([["Received", (r) => when(r.received_at)], ["Right", (r) => humanize(r.right)], ["State", (r) => stateBadge(r.state)],
      ["Deadline", (r) => h("span", { class: late.has(r.uid) ? "formerr" : "" }, when(r.deadline))],
      ["Waiting on", (r) => r.systems.filter((x) => x.status === "PENDING").map((x) => x.name || x.asset).join(", ") || "—"],
      ["", (r) => h("div", { class: "row" },
        r.systems.filter((x) => x.status === "PENDING" && x.kind === "EXTERNAL").map((x) => act(`${x.name} done`, async () => {
          await api("POST", `/v1/privacy/requests/${encodeURIComponent(r.uid)}/assets/${encodeURIComponent(x.asset)}/complete`, {}); render();
        })),
        ["IN_PROGRESS", "VERIFYING_IDENTITY", "RECEIVED"].includes(r.state) ? act("Extend 30 days", async () => {
          await api("POST", `/v1/privacy/requests/${encodeURIComponent(r.uid)}/extend`, { reason: "complex request", days: 30 }); render();
        }) : null)]], requests.slice().reverse(), { empty: "No requests." }));
}

async function tabFraud() {
  const { alerts } = await api("GET", "/v1/fraud/alerts");
  const out = h("div");
  const pick = new Set();
  const open = formOf([{ name: "assignee", label: "Analyst's email", type: "email", required: true },
    { name: "linked", label: "Linked account emails", hint: "Comma separated, optional" }], "Open case with selected alerts", async (v) => {
    if (!pick.size) throw new ApiError(400, { message: "Select at least one alert" });
    const linked = [];
    for (const e of v.linked.split(",").map((x) => x.trim()).filter(Boolean)) linked.push(await resolveEmail(e));
    const c = await api("POST", "/v1/fraud/cases", { alerts: [...pick], assignee: await resolveEmail(v.assignee), linked_principals: linked });
    out.replaceChildren(card("Case opened", stateBadge(c.state), h("p", { class: "mono" }, c.uid),
      h("div", { class: "row" }, ["CONFIRMED", "DISMISSED", "INCONCLUSIVE"].map((o) => act(humanize(o), async () => {
        await api("POST", `/v1/fraud/cases/${encodeURIComponent(c.uid)}/decide`, { outcome: o });
        await api("POST", `/v1/fraud/cases/${encodeURIComponent(c.uid)}/close`, { label: o === "CONFIRMED" ? "FRAUD" : "NOT_FRAUD", confidence: 0.8 });
        toast(`Case ${o.toLowerCase()} and closed`); render();
      }, o === "CONFIRMED" ? "danger" : "")))));
  });
  return h("div", { class: "stack" },
    card("Open alerts", null, table([["", (a) => h("input", { type: "checkbox", "aria-label": "select alert",
      onchange: (e) => (e.target.checked ? pick.add(a.uid) : pick.delete(a.uid)) })],
    ["Raised", (a) => when(a.raised_at)], ["Rule", (a) => h("span", { class: "mono" }, a.rule)], ["Typology", (a) => humanize(a.typology)],
    ["Score", (a) => a.score.toFixed(2)], ["State", (a) => stateBadge(a.state)],
    ["", (a) => act("Dismiss", async () => { await api("POST", `/v1/fraud/alerts/${encodeURIComponent(a.uid)}/dismiss`, { reason: "FALSE_POSITIVE" }); render(); })]],
    alerts, { empty: "No open alerts." }), open), out);
}

async function tabReviews() {
  const [{ registrations }, { cases }] = await Promise.all([api("GET", "/v1/registrations/review"), api("GET", "/v1/proofing/reviews")]);
  const screenOut = h("div");
  const screen = formOf([{ name: "email", label: "Customer email", type: "email", required: true }], "Screen against sanctions and PEP lists", async (v) => {
    const sc = await api("POST", "/v1/screening", { subject: await resolveEmail(v.email) });
    screenOut.replaceChildren(sc.state === "CLEAR" ? h("div", { class: "banner ok" }, "No matches.")
      : card("Possible matches", stateBadge(sc.state), h("p", { class: "muted" }, "Another administrator must decide these (separation of duties)."),
        table([["List", (x) => x.list], ["Name", (x) => x.name], ["Score", (x) => x.match_score.toFixed(2)], ["Decision", (x) => x.disposition]], sc.hits)));
  });
  return h("div", { class: "stack" },
    card("Sign-ups held by the fraud check", null, table([["Started", (r) => when(r.steps[0].at)], ["Name", (r) => r.display_name], ["Why", (r) => r.risk.reasons.join("; ")],
      ["", (r) => h("div", { class: "row" },
        act("Approve", async () => { await api("POST", `/v1/registrations/${encodeURIComponent(r.uid)}/review`, { decision: "APPROVE" }); render(); }, "primary"),
        act("Reject", async () => { await api("POST", `/v1/registrations/${encodeURIComponent(r.uid)}/review`, { decision: "REJECT" }); render(); }, "danger"))]],
    registrations, { empty: "None waiting." })),
    card("Identity checks needing a person", null, h("p", { class: "muted" }, "You cannot review a check you assisted with or your own."),
      table([["Case", (c) => h("span", { class: "mono" }, short(c.uid))], ["Confidence", (c) => c.confidence], ["Checks", (c) => c.evidence.flatMap((e) => e.checks).map((x) => `${x.name}: ${x.result}`).join(", ")],
        ["", (c) => h("div", { class: "row" },
          act("Approve", async () => { await api("POST", `/v1/proofing/${encodeURIComponent(c.uid)}/review`, { decision: "APPROVE" }); render(); }, "primary"),
          act("Reject", async () => { await api("POST", `/v1/proofing/${encodeURIComponent(c.uid)}/review`, { decision: "REJECT" }); render(); }, "danger"))]],
      cases, { empty: "None waiting." })),
    card("Screening", null, screen, screenOut));
}

async function tabHolds() {
  const f = formOf([{ name: "emails", label: "People in scope (emails)", required: true, hint: "Comma separated" },
    { name: "basis", label: "Legal basis", required: true, placeholder: "Matter or statute reference" },
    { name: "review_days", label: "Review within (days)", type: "number", value: "90", min: 1, max: 90 }], "Place hold", async (v) => {
    const subjects = [];
    for (const e of v.emails.split(",").map((x) => x.trim()).filter(Boolean)) subjects.push(await resolveEmail(e));
    const hold = await api("POST", "/v1/legal-holds", { subjects, basis: v.basis, review_days: Number(v.review_days) });
    toast("Hold placed");
    out.replaceChildren(h("div", { class: "banner ok" }, "Erasure is suspended for these people until you release the hold. ",
      act("Release", async () => { await api("POST", `/v1/legal-holds/${encodeURIComponent(hold.uid)}/release`); toast("Released"); out.replaceChildren(); })));
  });
  const out = h("div");
  return card("Legal holds", null, h("p", { class: "muted" }, "Only the person who placed a hold can release it."), f, out);
}

async function tabSetup() {
  const st = await api("GET", "/v1/registration/settings");
  const settings = formOf([
    { name: "enabled", label: "Allow customers to sign up", type: "checkbox", value: st.enabled },
    { name: "jurisdiction", label: "Jurisdiction", type: "select", options: ["EU-GDPR", "US-CA-CCPA", "IN-DPDP"], value: st.jurisdiction },
    { name: "consent_template", label: "Notice shown at sign-up", value: st.consent_template || "", placeholder: "notice key" },
    { name: "department", label: "Birthright department", value: st.department },
  ], "Save", async (v) => {
    await api("PUT", "/v1/registration/settings", { ...v, consent_template: v.consent_template || null });
    toast("Saved");
  });
  const notice = formOf([
    { name: "key", label: "Key", required: true, placeholder: "customer-notice" },
    { name: "version", label: "Version", required: true, value: "1" },
    { name: "jurisdictions", label: "Jurisdictions", type: "checks", options: ["EU-GDPR", "US-CA-CCPA", "IN-DPDP"], value: [st.jurisdiction] },
    { name: "purposes", label: "Optional purposes (one per line: code: description)", type: "textarea", required: true,
      value: "marketing: offers by email\nanalytics: usage statistics\nidentity_verification: check your ID document and selfie" },
    { name: "text", label: "Notice text (English)", type: "textarea", required: true },
  ], "Publish notice", async (v) => {
    const purposes = v.purposes.split("\n").map((l) => l.split(":")).filter((x) => x[0].trim()).map(([c, ...d]) => ({ code: c.trim(), description: d.join(":").trim() }));
    await api("POST", "/v1/consent/templates", { key: v.key, version: v.version, purposes, data_categories: ["CONTACT", "USAGE"],
      texts: { en: v.text }, jurisdictions: v.jurisdictions });
    toast("Notice published");
  });
  notice.inputs.purposes.style.minHeight = "90px";
  notice.inputs.text.style.minHeight = "90px";
  return h("div", { class: "grid2" }, card("Sign-up", null, settings), card("Publish a notice", null,
    h("p", { class: "muted" }, "Notices are versioned and cannot change once published; publish a new version instead."), notice));
}

/* operator.js, loaded next, starts the first render */
