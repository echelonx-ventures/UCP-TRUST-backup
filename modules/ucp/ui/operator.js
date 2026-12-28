/* Operator console (#operator): everything that runs the platform as a business is set here (payment providers and their keys,
   plans, prices, trials, email, sign-up, companies). Operators sign in with their own account and second factor; the platform key is
   for the first time. Either is kept in this page's memory only: a reload asks again.
   Secrets are write-only; the server never sends one back. */
"use strict";
const OP = { key: null, token: null, name: "", tab: "companies", data: null };

const opApi = (method, path, body) => api(method, path, body, { auth: false, retry: false,
  headers: OP.token ? { Authorization: `Operator ${OP.token}` } : { "X-Platform-Key": OP.key, "X-Operator": OP.name } })
  .catch((ex) => { if (OP.token && OP.data && ex.status === 401) { opClose(); renderOperator({ notice: "You were signed out. Sign in again." }); } throw ex; });
const opClose = () => { OP.key = OP.token = OP.data = null; };
const opText = (label, value, opts = {}) => { const el = h("input", { type: opts.type || "text", value: value ?? "", required: !!opts.required, placeholder: opts.placeholder || "", autocomplete: "off" });
  return { el, row: field(label, el, opts.hint) }; };
const opCheck = (label, on) => { const el = h("input", { type: "checkbox", checked: !!on }); return { el, row: h("label", { class: "check" }, el, label) }; };
const opSelect = (label, value, options, hint) => { const el = h("select", null, options.map(([v, t]) => h("option", { value: v, selected: v === (value ?? "") }, t))); return { el, row: field(label, el, hint) }; };
const whole = (el, none = false) => (el.value.trim() === "" ? (none ? null : undefined) : Number(el.value));

async function renderOperator(params = {}) {
  if (params.code) return opEnroll(params);
  if (OP.key || OP.token) return opReload();
  const back = h("p", { class: "muted" }, h("a", { href: "#login" }, "Back to sign-in"));
  const o = await api("GET", "/v1/auth/operator/options", undefined, { auth: false });
  const withKey = () => {
    gate("Operator console", "For whoever runs this platform. Your name is recorded with every change.", formOf([
      { name: "name", label: "Your name", required: true, value: OP.name, hint: "Letters, digits, . _ @ -" },
      { name: "key", label: "Platform key", type: "password", required: true, hint: "UCP_PLATFORM_KEY of the server. It is not stored in this browser." },
    ], "Open", async (v) => {
      OP.name = v.name; OP.key = v.key;
      try { OP.data = await opApi("GET", "/v1/platform/console"); } catch (ex) { OP.key = null; throw ex; }
      await opShow();
    }), back);
  };
  if (!o.accounts && o.key) return withKey();
  gate("Operator console", "Sign in with your operator account.", params.notice ? h("div", { class: "banner info" }, params.notice) : null, formOf([
    { name: "email", label: "Email", type: "email", required: true, value: params.email || "", autocomplete: "username" },
    { name: "password", label: "Password", type: "password", required: true, autocomplete: "current-password" },
    { name: "totp", label: "Authenticator code", required: true, inputmode: "numeric", autocomplete: "one-time-code" }], "Sign in", async (v) => {
    const s = await api("POST", "/v1/auth/operator/login", { ...v, totp: v.totp.trim() }, { auth: false });
    OP.name = s.name; OP.token = s.token;
    await opReload();
  }), o.key ? h("p", { class: "muted" }, h("a", { href: "#operator", onclick: (e) => { e.preventDefault(); withKey(); } }, "Use the platform key")) : null, back);
}

function opEnroll({ code, email = "" }) {
  history.replaceState(null, "", "#operator");
  gate("Set up your operator account", "Choose a password, then add an authenticator app.", formOf([
    { name: "password", label: "New password", type: "password", required: true, autocomplete: "new-password", hint: "At least 12 characters; a few unrelated words work well" },
    { name: "confirm", label: "Repeat password", type: "password", required: true, autocomplete: "new-password" }], "Continue", async (v) => {
    if (v.password !== v.confirm) throw new ApiError(400, { message: "The two passwords differ" });
    const t = await api("POST", "/v1/auth/operator/enroll", { code, password: v.password }, { auth: false });
    gate("Add an authenticator", "Add this key to your authenticator app. Every sign-in asks for its code.",
      h("div", { class: "field" }, h("span", null, "Setup key"), h("div", { class: "secret", id: "totp-secret" }, t.secret_base32)),
      h("div", { class: "row" }, h("button", { class: "btn primary", onclick: () => renderOperator({ email, notice: "Your account is ready. Sign in." }) }, "I've added it")));
  }));
}

async function opReload(note) {
  OP.data = await opApi("GET", "/v1/platform/console");
  if (note) toast(note);
  await opShow();
}

const OP_TABS = [["companies", "Companies", opCompanies], ["providers", "Payment providers", () => opServices("PAYMENT")], ["plans", "Plans & prices", opPlans], ["rules", "Billing rules", opRules],
  ["email", "Email", () => opServices("EMAIL")], ["signup", "Sign-up", opSignup], ["signin", "Sign-in services", () => opServices("SIGN_IN")], ["identity", "Identity checks", () => opServices("IDENTITY")],
  ["screening", "Screening", () => opServices("SCREENING")], ["monitoring", "Monitoring", () => opServices("MONITORING")], ["backups", "Backups", opBackups], ["bots", "Bot check", () => opServices("BOT_CHECK")], ["leaks", "Leaked passwords", () => opServices("LEAKED_PASSWORDS")],
  ["brand", "Name & support", opBrand], ["texts", "Messages", opTexts], ["limits", "Limits", opLimits],
  ["cleanup", "Data clean-up", opCleanup], ["sites", "Browser access", opSites], ["operators", "Operators", opOperators]];
const OP_KINDS = {
  PAYMENT: ["Payment providers", "Add a provider:", "No payment provider yet."],
  EMAIL: ["Email service", "One service is used at a time. It replaces any settings from the server's files.", "No email service yet. Any service that offers SMTP works."],
  SIGN_IN: ["Sign-in services", "People can sign in with accounts from these services once their organization allows it under Sign-in options. Add a service:", "None yet: people sign in with a password, passkey or device key."],
  IDENTITY: ["Identity checks", "One service is used at a time. Add a service:", "None yet: identity checks are refused."],
  SCREENING: ["Sanctions screening", "One service is used at a time. Add a service:", "None yet: screening is refused."],
  MONITORING: ["Security monitoring", "Security events (never personal data) go to one service, such as your SIEM. It replaces any settings from the server's files.", "None yet. The events stay in the evidence of each organization."],
  BACKUP: ["Off-site copies", "Every backup is encrypted on the server and then copied to this storage. One storage is used at a time.", "No off-site copy yet: a fire or a break-in could take the server and its backups together."],
  BOT_CHECK: ["Bot check", "Shown on sign-up, registration, password reset and “find my organization”. One service is used at a time. Add a service:", "None yet: these forms are protected by limits only."],
  LEAKED_PASSWORDS: ["Leaked passwords", "New passwords that appear in known data leaks are refused. One service is used at a time. Add a service:", "None yet: only a short list of common passwords is refused."],
};

async function opShow() {
  document.title = "Operator console · UCP-TRUST";
  const tab = OP_TABS.find((t) => t[0] === OP.tab);
  const go_ = (k) => { OP.tab = k; opShow(); };
  const d = OP.data;
  const todo = [
    [!d.email_ready, "email", "Set up email, so codes, links and invoice notices can be sent."],
    [!d.integrations.some((i) => i.kind === "PAYMENT" && i.state === "ENABLED"), "providers", "Add a payment provider and turn it on."],
    [!d.plans.some((p) => p.public), "plans", "Create at least one plan and offer it."],
    [!d.rules?.enabled, "rules", "Set the billing rules and switch billing on."],
    [d.signup.enabled && !d.integrations.some((i) => i.kind === "BOT_CHECK" && i.state === "ENABLED"), "bots", "Add a bot check: sign-up is open to everyone."],
    [!d.integrations.some((i) => i.kind === "LEAKED_PASSWORDS" && i.state === "ENABLED"), "leaks", "Turn on the check for leaked passwords. It needs no account."],
    [!d.integrations.some((i) => i.kind === "BACKUP" && i.state === "ENABLED"), "backups", "Add a storage for off-site copies of the backups."],
    [!d.signup.enabled, "signup", "Open sign-up for companies."],
    [!d.operators.some((o) => o.role === "OWNER" && o.ready), "operators", "Create your own operator account, with a second factor."],
    [d.key_access && d.operators.some((o) => o.role === "OWNER" && o.ready), "operators", "Switch the platform key off, so nobody can act without an account."]].filter((t) => t[0]);
  app.replaceChildren(h("main", { class: "main", id: "main" },
    h("div", { class: "top" }, h("h1", null, "Operator console"), h("div", { class: "who" }, h("span", null, OP.name),
      h("button", { class: "btn small", onclick: async () => { if (OP.token) await opApi("POST", "/v1/auth/operator/logout", {}).catch(() => {}); opClose(); go("login"); } }, OP.token ? "Sign out" : "Close"))),
    h("div", { class: "stack" },
      todo.length ? card("Still to do", null, h("ul", null, todo.map(([, k, text]) => h("li", null, h("a", { href: "#operator", onclick: (e) => { e.preventDefault(); go_(k); } }, text))))) : null,
      h("div", { class: "tabs", role: "tablist" }, OP_TABS.map(([k, label]) => h("button", { class: `tab ${k === OP.tab ? "on" : ""}`, role: "tab", "aria-selected": String(k === OP.tab), onclick: () => go_(k) }, label))),
      tab[2]())));
}

/* A form built from rows, with one error line and one main button. */
function opForm(rows, label, onSave, extra = []) {
  const err = h("div", { class: "formerr", role: "alert" }), btn = h("button", { class: "btn primary", type: "submit" }, label);
  return h("form", { async onsubmit(e) {
    e.preventDefault(); err.replaceChildren(); btn.disabled = true;
    try { await onSave(); } catch (ex) { err.replaceChildren(errorBanner(ex)); } finally { btn.disabled = false; }
  } }, h("div", { class: "stack" }, rows), err, h("div", { class: "row" }, btn, extra));
}

// ---- payment and email services --------------------------------------------------------------------------------------------
function opServices(kind) {
  const list = OP.data.integrations.filter((i) => i.kind === kind), editor = h("div");
  const edit = (doc, preset) => editor.replaceChildren(opServiceForm(kind, doc, preset));
  const [title, note, empty] = OP_KINDS[kind], fixed = !!OP_FIXED[kind];
  const add = fixed ? act({ EMAIL: "Add an email service", MONITORING: "Add a monitoring service", BACKUP: "Add a storage" }[kind], async () => edit(null, null), "primary")
    : OP.data.templates.providers.filter((p) => p.kind === kind).map((p) => act(p.name, async () => edit(null, p)));
  const doIt = (i, op, text) => act(text, async () => {
    if (op === "remove" && !await confirmDialog("Remove this service?", `${i.name} and its stored keys are deleted.`, "Remove it")) return;
    await opApi("POST", `/v1/platform/integrations/${i.uid}/${op}`, {}); await opReload("Saved");
  }, op === "enable" ? "primary" : op === "remove" ? "danger" : "");
  return h("div", { class: "stack" },
    card(title, null,
      table([["Name", (i) => i.name], ["State", (i) => badge(i.state === "ENABLED" ? "On" : "Off", i.state === "ENABLED" ? "ok" : "")],
        ["Still missing", (i) => i.missing.join(", ") || "—"], ["Changed", (i) => when(i.changed_at)],
        ["", (i) => h("div", { class: "row" }, act("Edit", async () => edit(i, null)), i.state === "ENABLED" ? doIt(i, "disable", "Turn off") : [doIt(i, "enable", "Turn on"), doIt(i, "remove", "Remove")])]],
      list, { empty }), h("p", { class: "muted" }, note), h("div", { class: "row" }, add)), editor);
}

const OP_FIXED = {
  EMAIL: [["host", "Mail server (SMTP host)"], ["port", "Port"], ["security", "Encryption", ["starttls", "tls"]], ["from", "Sender, e.g. Acme <no-reply@acme.example>"], ["username", "User name"], ["password", "Password or API key"]],
  BACKUP: [["endpoint", "Address of the storage", null, "Any S3-compatible storage, e.g. https://s3.eu-central-1.amazonaws.com. Choose another provider or region than the server's"],
    ["region", "Region", null, "As the provider names it, e.g. eu-central-1 or auto"], ["bucket", "Bucket"], ["folder", "Folder"], ["access_key", "Access key ID"],
    ["secret_key", "Secret access key", null, "Needs the rights to list, read and write, not to delete. Remove old copies with a lifecycle rule at the provider"]],
  MONITORING: [["endpoint", "Address of the monitoring service (SIEM)"], ["token", "Authorization header"], ["min_severity", "Send events from", ["INFO", "LOW", "MEDIUM", "HIGH", "CRITICAL"]]],
};
const shape = (d) => JSON.stringify([d.webhook, d.issuer, d.hits, d.result, d.widget, d.hash && d.base_url]);

function opServiceForm(kind, doc, preset) {
  const definition = doc?.definition || preset?.definition || {}, help = preset?.help
    || (OP_FIXED[kind] ? null : OP.data.templates.providers.find((p) => p.kind === kind && shape(p.definition) === shape(definition))?.help);
  const fields = doc?.fields || definition.fields || OP_FIXED[kind].map(([name, label, options, hint]) => ({ name, label, options, hint, secret: ["password", "token", "secret_key"].includes(name), optional: ["port", "token", "folder"].includes(name) }));
  const name = opText("Name", doc?.name || preset?.name || ({ EMAIL: "Email", BACKUP: "Off-site storage" }[kind] || "Monitoring"), { required: true, hint: kind === "SIGN_IN" ? "People see: Continue with …" : null });
  const inputs = {}, body = h("textarea", { spellcheck: false, rows: 18, "aria-label": "Provider description (JSON)" }, JSON.stringify(definition, null, 1));
  const rows = fields.map((f) => {
    const x = f.options ? opSelect(f.label, doc?.values[f.name], f.options.map((o) => [o, o])) : opText(f.label, f.secret ? "" : doc?.values[f.name],
      { type: f.secret ? "password" : "text", placeholder: f.secret && doc?.secrets[f.name] ? "stored; leave empty to keep it" : "", hint: f.hint || (f.optional ? "Optional" : null) });
    inputs[f.name] = x.el;
    return x.row;
  });
  const to = opText("Send a test message to", "", { type: "email" }), result = h("p", { role: "status" });
  const test = act("Test", async () => {
    result.textContent = "Testing…";
    const r = await opApi("POST", `/v1/platform/integrations/${doc.uid}/test`, kind === "EMAIL" ? { to: to.el.value.trim() } : {}).catch((ex) => { result.textContent = ""; throw ex; });
    result.textContent = `${r.ok ? "✓" : "✗"} ${r.message}`;
  });
  const back = kind === "SIGN_IN" ? OP.data.return_url : null, described = !OP_FIXED[kind];
  return card(doc ? `Edit ${doc.name}` : `Add ${preset?.name || "service"}`, null, help ? h("p", { class: "muted" }, help) : null,
    doc?.webhook_url ? h("div", { class: "field" }, h("span", null, "Webhook address to enter at the provider"), h("div", { class: "secret", id: "webhook-url" }, doc.webhook_url)) : null,
    back ? h("div", { class: "field" }, h("span", null, "Return address to enter at the service"), h("div", { class: "secret", id: "return-url" }, back)) : null,
    opForm([name.row, rows, described ? h("details", null, h("summary", null, "How to talk to this provider (advanced)"),
      h("p", { class: "muted" }, "Its API as data. Change it if the provider changes its API, or describe a new provider here. Changing the address deletes the stored keys."), body) : null],
    "Save", async () => {
      let def = null;
      if (described) try { def = JSON.parse(body.value); } catch (ex) { throw new ApiError(400, { message: `The description is not valid JSON: ${ex.message}` }); }
      const saved = await opApi("POST", "/v1/platform/integrations", { ...(doc ? { uid: doc.uid } : {}), kind, name: name.el.value, definition: def,
        values: Object.fromEntries(Object.entries(inputs).map(([k, el]) => [k, el.value])) });
      await opReload("Saved");
      app.querySelector("main .stack").append(opServiceForm(kind, saved, null));
    }), doc ? h("div", { class: "stack tight" }, kind === "EMAIL" ? to.row : null, h("div", { class: "row" }, test), result) : null);
}

function opBackups() {
  const { backup: b, drill: d } = OP.data.backups, old = (x, days) => !x?.last_good || Date.now() - x.last_good / 1e6 > days * 864e5;
  const line = (label, x, days, never) => h("p", null, badge(!x ? "Never" : !x.ok ? "Failed" : old(x, days) ? "Overdue" : "OK", !x || !x.ok || old(x, days) ? "bad" : "ok"), " ", label,
    x ? ` ${when(x.last)}${x.ok ? "" : `: ${x.problem || "unknown problem"}. Last good one: ${when(x.last_good)}`}` : ` ${never}`, x?.ok && x.offsite === false ? " (on the server only)" : "");
  return h("div", { class: "stack" }, card("Backups", null, line("Last backup:", b, 2, "none has been recorded yet."), line("Last restore test:", d, 9, "none has been recorded yet."),
    h("p", { class: "muted" }, "A schedule outside this console makes backups and tests restoring them; the runbook describes both.")), opServices("BACKUP"));
}

// ---- plans -----------------------------------------------------------------------------------------------------------------------
const money = (amount, currency) => { try { return new Intl.NumberFormat(undefined, { style: "currency", currency }).format(Number(amount)); } catch { return `${amount} ${currency}`; } };
const priceText = (p) => (p.free ? "Free" : p.items.map((i) => `${money(i.amount, p.currency)}${i.per_user ? " per person" : ""} / ${p.interval}`).join(" + "));

function opPlans() {
  const editor = h("div");
  const edit = (p) => {
    const code = opText("Code", p?.code, { required: true, hint: "Lower case, never shown to customers; cannot change later" }), name = opText("Name", p?.name, { required: true });
    code.el.readOnly = !!p;
    const text = opText("Description", p?.description), currency = opText("Currency", p?.currency, { hint: "Three letters, e.g. EUR, USD, INR" }), interval = opText("Charged every", p?.interval, { hint: "e.g. month or year" });
    const people = opText("Most people", p?.max_people, { type: "number", hint: "Empty: no limit" }), offered = opCheck("Offer this plan to customers", p?.public), free = opCheck("Free plan (no prices)", p?.free);
    const prices = h("div", { class: "stack" }), items = [];
    const addPrice = (i) => {
      const it = { label: opText("Price label", i?.label, { hint: "e.g. Per person" }), amount: opText("Amount shown", i?.amount, { hint: "e.g. 9.00. The provider charges what is set there: keep both the same" }),
        price_ref: opText("Provider's price reference", i?.price_ref, { hint: "The ID of the price or plan at the payment provider" }), per_user: opCheck("Per person", i?.per_user) };
      const row = h("div", { class: "fields price" }, it.label.row, it.amount.row, it.price_ref.row, it.per_user.row, h("div", null, act("Remove price", async () => { items.splice(items.indexOf(it), 1); row.remove(); })));
      items.push(it); prices.append(row);
    };
    (p?.items || []).forEach(addPrice);
    editor.replaceChildren(card(p ? `Edit ${p.name}` : "New plan", null, opForm([h("div", { class: "fields" }, code.row, name.row, text.row, currency.row, interval.row, people.row), free.row, prices,
      h("div", { class: "row" }, act("Add a price", async () => addPrice())), offered.row], "Save plan", async () => {
      await opApi("PUT", "/v1/platform/plans", { code: code.el.value.trim(), name: name.el.value, description: text.el.value, currency: currency.el.value.trim().toUpperCase(), interval: interval.el.value, free: free.el.checked,
        max_people: whole(people.el, true), public: offered.el.checked, items: items.map((i) => ({ label: i.label.el.value, amount: i.amount.el.value.trim(), price_ref: i.price_ref.el.value, per_user: i.per_user.el.checked })) });
      await opReload("Plan saved");
    })));
  };
  return h("div", { class: "stack" }, card("Plans", act("New plan", async () => edit(null), "primary"),
    table([["Name", (p) => p.name], ["Price", priceText], ["People", (p) => (p.max_people == null ? "no limit" : `up to ${p.max_people}`)], ["Offered", (p) => (p.public ? "yes" : "no")], ["", (p) => act("Edit", async () => edit(p))]],
      OP.data.plans, { empty: "No plans yet." })), editor);
}

// ---- rules -------------------------------------------------------------------------------------------------------------------------
function opRules() {
  const r = OP.data.rules || {}, d = OP.data;
  const on = opCheck("Billing is switched on", r.enabled);
  const provider = opSelect("Payment provider for new subscriptions", r.provider, [["", "None"], ...d.integrations.filter((i) => i.kind === "PAYMENT").map((i) => [i.uid, `${i.name}${i.state === "ENABLED" ? "" : " (off)"}`])]);
  const trial = opSelect("Trial for new companies", r.trial, [["NONE", "No trial: pay first"], ["NO_CARD", "Trial without payment details"], ["WITH_CARD", "Trial after entering payment details"]]);
  const days = opText("Length of the trial in days", r.trial_days, { type: "number" }), start = opSelect("New companies start on", r.start_plan, [["", "No plan"], ...d.plans.map((p) => [p.code, p.name])], "A free plan here means nobody has to pay to start. For a trial, this plan's limits apply.");
  const grace = opText("Days of grace after a missed payment or an ended trial", r.grace_days, { type: "number", required: true, hint: "Everything keeps working. 0: none" });
  const cut = opText("Then, days until all access stops", r.cut_off_days, { type: "number", hint: "Empty: never. Signing in and paying always work" });
  const remind = opText("Remind before a trial ends, days", (r.reminder_days || []).join(", "), { hint: "e.g. 7, 1. Empty: no reminders" });
  const check = opText("Hours between checks with the provider", r.check_every_hours, { type: "number", required: true, hint: "Finds lost messages and updates the number of people. e.g. 24" });
  const seats = opCheck("Tell the provider when the number of people changes (per-person prices)", r.seat_sync);
  const routes = h("textarea", { rows: 8, spellcheck: false }, (r.restricted_routes || d.templates.rules.restricted_routes).join("\n"));
  return card("Billing rules", null, opForm([on.row, provider.row, h("div", { class: "fields" }, trial.row, days.row, start.row, grace.row, cut.row, remind.row, check.row), seats.row,
    h("details", null, h("summary", null, "What an unpaid company can no longer do (advanced)"), h("p", { class: "muted" }, "One route per line; a line also covers longer addresses. Removing people and revoking access always work."), routes)],
  "Save rules", async () => {
    await opApi("PUT", "/v1/platform/billing-rules", { enabled: on.el.checked, provider: provider.el.value || null, trial: trial.el.value, trial_days: whole(days.el), start_plan: start.el.value || null, grace_days: whole(grace.el),
      cut_off_days: whole(cut.el, true), reminder_days: remind.el.value.split(",").map((x) => x.trim()).filter(Boolean).map(Number), check_every_hours: whole(check.el), seat_sync: seats.el.checked,
      restricted_routes: routes.value.split("\n").map((x) => x.trim()).filter(Boolean) });
    await opReload("Rules saved");
  }));
}

function opSignup() {
  const s = OP.data.signup, on = opCheck("Companies can sign themselves up", s.enabled), terms = opText("Web address of your terms", s.terms_url, { hint: "https://… People accept them when they sign up" });
  return card("Sign-up", null, opForm([on.row, terms.row], "Save", async () => {
    await opApi("PUT", "/v1/platform/signup", { enabled: on.el.checked, terms_url: terms.el.value.trim() });
    await opReload("Saved");
  }));
}

function opBrand() {
  const b = OP.data.brand, name = opText("Product name", b.name, { required: true, hint: "Shown on every page, in authenticator apps and passkeys" });
  const url = opText("Support address", b.support_url, { hint: "https://… or mailto:… Shown on the sign-in page. Empty: none" });
  return card("Name & support", null, opForm([name.row, url.row], "Save", async () => {
    await opApi("PUT", "/v1/platform/brand", { name: name.el.value, support_url: url.el.value.trim() });
    BRAND.name = name.el.value.trim(); await opReload("Saved");
  }));
}

function opTexts() {
  const m = OP.data.messages, mine = OP.data.texts, editor = h("div");
  const pretty = (k) => humanize(k.toUpperCase());
  const edit = (key, lang) => {
    const t = m[key], own = mine[key]?.[lang], [s, b] = own || t.variants[lang] || t.variants.en;
    const language = opText("Language", lang, { required: true, hint: "Code such as en, de, fr, hi. A new code adds a language" });
    const subject = opText("Subject", s, { required: true }), body = h("textarea", { rows: 12 }, b);
    const send = async (next) => { await opApi("PUT", "/v1/platform/texts", next); await opReload("Saved"); };
    const asSent = () => Object.fromEntries(Object.entries(OP.data.texts).map(([k, ls]) => [k, Object.fromEntries(Object.entries(ls).map(([l, [x, y]]) => [l, { subject: x, body: y }]))]));
    editor.replaceChildren(card(pretty(key), own ? badge("Your text", "accent") : badge("Standard text"),
      h("p", { class: "muted" }, `You can use ${t.may.map((x) => `{${x}}`).join(", ") || "no placeholders"}.${t.secret.length ? ` It must contain ${t.secret.map((x) => `{${x}}`).join(" or ")}.` : ""}`),
      opForm([language.row, subject.row, field("Text", body)], "Save text", async () => {
        const all = asSent(); (all[key] ||= {})[language.el.value.trim()] = { subject: subject.el.value, body: body.value }; await send(all);
      }, own ? [act("Back to the standard text", async () => { const all = asSent(); delete all[key][lang]; if (!Object.keys(all[key]).length) delete all[key]; await send(all); })] : [])));
  };
  return h("div", { class: "stack" }, editor, card("Messages", null, h("p", { class: "muted" }, "Every email the platform sends. People get their own language where there is a text for it, otherwise English."),
    table([["Message", (r) => pretty(r[0])], ["Subject", (r) => (mine[r[0]]?.[r[1]] || m[r[0]].variants[r[1]])[0]], ["Language", (r) => r[1]], ["", (r) => (mine[r[0]]?.[r[1]] ? badge("Your text", "accent") : "")]],
      Object.keys(m).flatMap((k) => [...new Set([...Object.keys(m[k].variants), ...Object.keys(mine[k] || {})])].map((l) => [k, l])), { onRow: (r) => { edit(...r); editor.scrollIntoView({ block: "start" }); } })));
}

const LIMITS = { ip_auth: "Sign-in attempts, per network", user_auth: "Wrong passwords, per person", ip_anon: "Other requests without signing in, per network", signup: "Company sign-ups, per network",
  signup_mail: "Confirmation mails, per address", signup_create: "New companies, whole platform", principal: "Requests of a signed-in person", client: "Requests of a connected system", tenant: "Requests of a company in total" };
function opLimits() {
  const rows = Object.entries(OP.data.limits).map(([k, v]) => ({ k, rate: h("input", { type: "number", step: "any", value: v.per_minute, "aria-label": `${LIMITS[k] || k}: per minute` }),
    burst: h("input", { type: "number", step: "any", value: v.at_once, "aria-label": `${LIMITS[k] || k}: at once` }) }));
  return card("Limits", null, opForm([h("p", { class: "muted" }, "How many requests are accepted at once, and how fast the allowance refills. Too low a value locks out real people."),
    table([["What", (r) => LIMITS[r.k] || r.k], ["At once", (r) => r.burst], ["Then per minute", (r) => r.rate]], rows)], "Save limits", async () => {
    await opApi("PUT", "/v1/platform/rate-limits", Object.fromEntries(rows.map((r) => [r.k, { per_minute: Number(r.rate.value), at_once: Number(r.burst.value) }])));
    await opReload("Saved");
  }));
}

function opCleanup() {
  const r = OP.data.retention, days = (key, label, hint, required = true) => ({ key, ...opText(label, r[key], { type: "number", required, hint }) });
  const f = [days("sign_in_days", "Finished sign-ins, codes and sent messages: days", "At least 8"), days("history_days", "Earlier versions of records: days", "The current version always stays. Investigations can look back this far"),
    days("events_kept", "Events kept for connected systems, per lane", "At least 1000. A system further behind misses the older ones"), days("key_log_days", "Log of key use: days", "At least 30"),
    days("evidence_detail_days", "Details of evidence: days", "Empty: kept for ever. At least 365. The records themselves always stay", false)];
  return card("Data clean-up", null, opForm([h("p", { class: "muted" }, "What nobody needs any more is deleted once a day, for every company. This cannot be undone. While a company has a legal hold, its earlier versions and evidence details are kept."),
    h("div", { class: "fields" }, f.map((x) => x.row))], "Save", async () => {
    await opApi("PUT", "/v1/platform/retention", Object.fromEntries(f.map((x) => [x.key, whole(x.el, true)]))); await opReload("Saved");
  }));
}

function opSites() {
  const box = h("textarea", { rows: 6, spellcheck: false, placeholder: "https://app.example.com" }, OP.data.web_origins.join("\n"));
  return card("Browser access", null, opForm([h("p", { class: "muted" }, "Websites whose pages may call this platform's API directly from a browser, one per line. Applications that only use sign-in work without this: their registered addresses are allowed automatically."),
    field("Websites", box)], "Save", async () => {
    await opApi("PUT", "/v1/platform/web-origins", { origins: box.value.split("\n").map((x) => x.trim()).filter(Boolean) }); await opReload("Saved");
  }));
}

function opOperators() {
  const d = OP.data, out = h("div"), me = d.me, owner = !me || me.role === "OWNER";
  const roles = [["OWNER", "Owner: everything, and manages operators"], ["MANAGER", "Manager: everything else"], ["VIEWER", "Viewer: only looks"]];
  const sent = async (r, text) => { await opReload(text); if (r.link) app.querySelector("main .stack").append(card("Pass this link on", null,
    h("p", { class: "muted" }, `It could not be emailed. Send it to ${r.name} over a safe channel. It works once, for 24 hours.`), h("div", { class: "secret", id: "operator-link" }, r.link))); };
  const change = (o, op, body, text) => opApi("POST", `/v1/platform/operators/${encodeURIComponent(o.uid)}/${op}`, body).then((r) => sent(r, text));
  const name = opText("Name", "", { required: true }), email = opText("Email", "", { type: "email", required: true }), role = opSelect("Rights", d.operators.length ? "MANAGER" : "OWNER", roles);
  const roleOf = (o) => { const s = h("select", { "aria-label": `Rights of ${o.name}` }, roles.map(([v]) => h("option", { value: v, selected: v === o.role }, humanize(v))));
    s.addEventListener("change", () => change(o, "role", { role: s.value }, "Saved").catch((ex) => { toast(ex.message); s.value = o.role; })); return s; };
  const mine = (o) => me?.uid === o.uid || !owner;
  return h("div", { class: "stack" }, card("Operators", null, h("p", { class: "muted" }, "The people who run this platform. Each has an account with a second factor, and every change is recorded under it."),
    table([["Name", (o) => o.name], ["Email", (o) => o.email], ["Rights", (o) => (mine(o) ? humanize(o.role) : roleOf(o))], ["Sign-in", (o) => (o.ready ? badge("Ready", "ok") : badge("Not set up", "warn"))],
      ["", (o) => (mine(o) ? null : h("div", { class: "row" }, act("New sign-in", async () => {
        if (await confirmDialog("Reset this sign-in?", `${o.name} is signed out and must set up a new password and authenticator.`, "Reset")) await change(o, "reset", {}, "Reset");
      }), act("Remove", async () => { if (await confirmDialog("Remove this operator?", `${o.name} loses access at once.`, "Remove")) await change(o, "remove", {}, "Removed"); }, "danger")))]],
    d.operators, { empty: "None yet: everybody uses the platform key." })),
  owner ? card("Add an operator", null, opForm([h("div", { class: "fields" }, name.row, email.row, role.row)], "Invite", async () => {
    await sent(await opApi("POST", "/v1/platform/operators", { name: name.el.value, email: email.el.value.trim(), role: role.el.value }), "Invited");
  })) : null,
  owner ? card("Platform key", badge(d.key_access ? "Works" : "Switched off", d.key_access ? "warn" : "ok"),
    h("p", { class: "muted" }, d.key_access ? "Anyone with the key can do everything here, under any name. Once your own account works, switch it off. Scripts that use the key stop working then."
      : "Only operator accounts work. If every owner is locked out, start the server once with UCP_PLATFORM_KEY_RECOVERY=1."),
    me ? h("div", { class: "row" }, act(d.key_access ? "Switch the key off" : "Switch the key on", async () => {
      if (d.key_access && !await confirmDialog("Switch the platform key off?", "The console and scripts will no longer accept it.", "Switch it off")) return;
      await opApi("PUT", "/v1/platform/key-access", { allowed: !d.key_access }); await opReload("Saved");
    }, d.key_access ? "primary" : "")) : h("p", { class: "muted" }, "Sign in with your own account to change this.")) : null, out);
}

// ---- companies ----------------------------------------------------------------------------------------------------------------------
function opCompanies() {
  const detail = h("div"), planName = (c) => OP.data.plans.find((p) => p.code === c)?.name || "—";
  const show = (t) => {
    const reason = opText("Reason", "", { required: true }), days = opText("Trial days from today", "", { type: "number" });
    const plan = opSelect("Plan", t.billing?.plan, [["", "No plan"], ...OP.data.plans.map((p) => [p.code, p.name])]);
    const bill = (action) => act(action === "TRIAL" ? "Give a trial" : "Bill outside the platform", async () => {
      await opApi("POST", `/v1/platform/tenants/${t.tenant}/billing`, { action, ...(plan.el.value ? { plan: plan.el.value } : {}), ...(action === "TRIAL" ? { days: whole(days.el) } : {}) });
      await opReload("Saved");
    });
    const stop = t.state === "ACTIVE";
    detail.replaceChildren(card(t.name, stateBadge(t.state), h("p", { class: "mono muted" }, t.tenant), t.billing?.problem ? h("div", { class: "banner warn" }, t.billing.problem) : null,
      h("h3", null, "Billing"), h("div", { class: "fields" }, plan.row, days.row), h("div", { class: "row" }, bill("TRIAL"), bill("MANUAL")),
      h("h3", null, stop ? "Suspend" : "Resume"), opForm([reason.row], stop ? "Suspend this company" : "Resume this company", async () => {
        if (stop && !await confirmDialog("Suspend this company?", `Nobody at ${t.name} can sign in until you resume it. Nothing is deleted.`, "Suspend")) return;
        await opApi("POST", `/v1/platform/tenants/${t.tenant}/${stop ? "suspend" : "resume"}`, { operator: OP.name, reason: reason.el.value });
        await opReload("Saved");
      })));
  };
  return h("div", { class: "stack" }, card("Companies", null, table([["Name", (t) => t.name], ["State", (t) => stateBadge(t.state)], ["Billing", (t) => (t.billing ? humanize(t.billing.state) : "not billed")], ["Plan", (t) => planName(t.billing?.plan)],
    ["Access", (t) => (t.billing ? humanize(t.billing.access) : "Full")], ["Since", (t) => when(t.created_at)]], OP.data.tenants, { onRow: show, empty: "No companies yet." })), detail);
}

// ---- a company's own billing page -----------------------------------------------------------------------------------------------------
async function pageBilling() {
  const b = await api("GET", "/v1/billing");
  if (!b.enabled) return card("Billing", null, h("p", { class: "muted" }, "Billing is not used on this platform."));
  const a = b.account, leave = async (r) => { if (r.url) location.assign(r.url); else { toast("Plan chosen"); render(); } };
  const notice = b.access === "CUT_OFF" ? ["bad", "Your subscription has ended. Choose a plan to restore access."]
    : b.access === "RESTRICTED" ? ["warn", "Some actions are paused until there is a paid subscription."]
      : a?.state === "TRIAL" ? ["info", `Free trial until ${when(a.trial_ends_at)}.`] : a?.state === "PAST_DUE" ? ["warn", "The last payment did not go through. Please check the payment method."] : null;
  return h("div", { class: "stack" }, notice ? h("div", { class: `banner ${notice[0]}` }, notice[1]) : null,
    card("Your subscription", null, h("dl", { class: "kv" }, h("dt", null, "Plan"), h("dd", null, b.plan ? `${b.plan.name} (${priceText(b.plan)})` : "none"), h("dt", null, "State"), h("dd", null, a ? humanize(a.state) : "Not billed"),
      a?.period_end ? [h("dt", null, a.cancel_requested ? "Ends" : "Next charge"), h("dd", null, when(a.period_end))] : null, h("dt", null, "People"), h("dd", null, String(b.people))),
    h("div", { class: "row" }, b.can_manage ? act("Invoices and payment method", async () => leave(await api("POST", "/v1/billing/portal", {}))) : null,
      b.can_cancel ? act("Cancel subscription", async () => {
        if (!await confirmDialog("Cancel the subscription?", "It runs until the end of the paid period.", "Cancel it")) return;
        await api("POST", "/v1/billing/cancel", {}); toast("The subscription will end"); render();
      }, "danger") : null), a?.cancel_requested ? h("p", { class: "muted" }, "Cancelled: it will not be renewed.") : null),
    b.can_choose ? card("Plans", null, table([["Plan", (p) => h("span", null, h("strong", null, p.name), p.description ? h("span", { class: "muted" }, ` ${p.description}`) : null)], ["Price", priceText],
      ["People", (p) => (p.max_people == null ? "no limit" : `up to ${p.max_people}`)], ["", (p) => act(p.free ? "Use this plan" : "Subscribe", async () => leave(await api("POST", "/v1/billing/checkout", { plan: p.code })), "primary")]], b.plans),
    b.trial === "WITH_CARD" && a?.state === "AWAITING_PAYMENT" ? h("p", { class: "muted" }, `The first ${b.trial_days} days are free.`) : null) : null,
    h("p", { class: "muted" }, "After paying, it can take a minute until the new state shows here."));
}
// ---- signing in with other services ------------------------------------------------------------------------------------------------------
async function pageSignInOptions() {
  const o = await api("GET", "/v1/sign-in-options");
  const boxes = o.services.map((s) => ({ s, ...opCheck(`Continue with ${s.name}`, o.allowed.includes(s.uid)) }));
  return card("Sign-in options", null, h("p", { class: "muted" }, "Which other accounts people may use to sign in here. Such a sign-in counts like a password: second factors are still asked for where they are needed."),
    boxes.length ? opForm(boxes.map((b) => b.row), "Save", async () => { await api("PUT", "/v1/sign-in-options", { allowed: boxes.filter((b) => b.el.checked).map((b) => b.s.uid) }); toast("Saved"); })
      : h("div", { class: "empty" }, "This platform offers no other sign-in services."));
}
PAGES["sign-in"] = { title: "Sign-in options", group: "Administration", render: pageSignInOptions };

/* Back from the other service: a one-time code becomes a session, or the reason why not is shown. */
async function renderExternal(params) {
  history.replaceState(null, "", "#external");
  if (params.tenant) { S.tenant = params.tenant; store.set("localStorage", "ucp.tenant", params.tenant); }
  if (params.linked) { toast(`${params.linked} connected`); return go("home"); }
  const next = store.get("sessionStorage", "ucp.next"); store.set("sessionStorage", "ucp.next", null);
  if (params.code) try {
    const s = await api("POST", "/v1/auth/external/finish", { code: params.code }, { auth: false });
    saveSession(s.token, s);
    return await afterSignIn({ next });
  } catch (ex) { params.problem = ex.message; }
  gate("Sign-in did not work", null, h("div", { class: "banner warn", role: "alert" }, params.problem || "Please start again."), h("p", null, h("a", { href: S.token ? "#home" : "#login" }, "Continue")));
}

PAGES.billing = { title: "Billing", group: "Administration", render: pageBilling };

(async () => { try { Object.assign(BRAND, await (await fetch("/v1/branding")).json()); } catch { /* the standard name */ } render(); })();
