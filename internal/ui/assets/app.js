// Loaded synchronously in <head> so the theme is set before first paint.
(() => {
  const KEY = "theme";
  const root = document.documentElement;
  const system = matchMedia("(prefers-color-scheme: dark)");

  const pref = () => {
    try {
      return localStorage.getItem(KEY) || "auto";
    } catch {
      return "auto";
    }
  };

  const apply = () => {
    const p = pref();
    root.dataset.theme = p === "dark" || (p === "auto" && system.matches) ? "dark" : "light";
    document.querySelector("meta[name=theme-color]").content = root.dataset.theme === "dark" ? "#111113" : "#f2f2f7";
    for (const b of document.querySelectorAll("[data-theme-set]")) {
      b.setAttribute("aria-pressed", String(b.dataset.themeSet === p));
    }
  };

  // An object schema that only says "an object" is not worth a look.
  const describesInput = (schema) =>
    Object.entries(schema || {}).some(
      ([key, value]) =>
        !["$schema", "type", "title", "description"].includes(key) &&
        (value && typeof value === "object" ? Object.keys(value).length > 0 : key !== "additionalProperties"),
    );

  const toolRow = (t) => {
    const li = document.createElement("li");
    const code = document.createElement("code");
    code.className = "mono";
    code.textContent = t.name;
    const p = document.createElement("p");
    p.className = "muted mt-1";
    p.textContent = t.description;
    li.append(code);
    if (t.title) {
      const title = document.createElement("strong");
      title.className = "text-sm";
      title.textContent = ` ${t.title}`;
      li.append(title);
    }
    li.append(p);
    if (t.hints?.length) {
      const hints = document.createElement("p");
      hints.className = "muted mt-1 text-xs";
      hints.textContent = `The server says: ${t.hints.join(", ")}`;
      li.append(hints);
    }
    if (describesInput(t.input)) {
      const details = document.createElement("details");
      const summary = document.createElement("summary");
      summary.className = "cursor-pointer text-sm text-blue-700 dark:text-blue-300";
      summary.textContent = "Input";
      const schema = document.createElement("pre");
      schema.className = "mono whitespace-pre-wrap";
      schema.textContent = JSON.stringify(t.input, null, 2);
      details.append(summary, schema);
      li.append(details);
    }
    return li;
  };

  // Sends a request of this page and returns the JSON of the answer. A failure
  // throws a reason for the user; a redirect means that the login ended.
  const requestJSON = async (url, options) => {
    const res = await fetch(url, { ...options, redirect: "manual" }).catch((err) => {
      if (err.name === "AbortError") throw err;
      throw new Error("The proxy does not answer. Check your connection and try again.");
    });
    if (res.type === "opaqueredirect") throw new Error("You are signed out. Reload this page, log in and try again.");
    const data = await res.json().catch(() => null);
    if (!res.ok) throw new Error(data?.error || `The proxy answered with an error (${res.status}). Try again later.`);
    if (!data) throw new Error("The server gave an unexpected answer.");
    return data;
  };

  const FILTER_FROM = 10;
  let toolsRequest; // the open dialog's request; an older one must not write

  const showTools = async (name) => {
    const dialog = document.getElementById("tools-dialog");
    const status = dialog.querySelector("[data-tools-status]");
    const list = dialog.querySelector("[data-tools-list]");
    const filter = dialog.querySelector("[data-tools-filter]");
    toolsRequest?.abort();
    const request = (toolsRequest = new AbortController());
    dialog.onclose = () => dialog.open || request.abort();
    dialog.querySelector("h2").textContent = `Tools of ${name}`;
    status.textContent = "Loading…";
    list.replaceChildren();
    filter.value = "";
    filter.parentElement.hidden = true;
    dialog.showModal();

    let tools;
    let error = "Could not load tools.";
    try {
      const url = `/portal/upstream/tools?name=${encodeURIComponent(name)}`;
      tools = (await requestJSON(url, { signal: request.signal })).tools;
    } catch (err) {
      error = err.message;
    }
    // The close event runs in a later task, so check the dialog itself too.
    if (request.signal.aborted || !dialog.open) return;
    if (!tools) {
      status.textContent = error;
      return;
    }
    const total = `${tools.length} ${tools.length === 1 ? "tool" : "tools"}`;
    const rows = tools.map((t) => [`${t.name} ${t.title || ""} ${t.description}`.toLowerCase(), toolRow(t)]);
    const render = () => {
      const want = filter.value.trim().toLowerCase();
      const hits = rows.filter(([text]) => text.includes(want));
      list.replaceChildren(...hits.map(([, li]) => li));
      status.textContent = want ? `${hits.length} of ${total}` : total;
    };
    filter.oninput = render;
    filter.parentElement.hidden = tools.length < FILTER_FROM;
    render();
  };

  const b64 = {
    enc: (buf) => btoa(String.fromCharCode(...new Uint8Array(buf))).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, ""),
    dec: (s) => Uint8Array.from(atob(s.replace(/-/g, "+").replace(/_/g, "/")), (c) => c.charCodeAt(0)).buffer,
  };

  // body is JSON text, or form fields with their own content type.
  const postJSON = (url, body) =>
    requestJSON(url, {
      method: "POST",
      headers: typeof body === "string" ? { "Content-Type": "application/json" } : {},
      body,
    });

  const showError = (msg) => {
    const el = document.querySelector("[data-passkey-error]");
    if (el) {
      el.textContent = msg;
      el.hidden = false;
    }
  };

  let installPrompt;
  const showAll = (sel, on) => document.querySelectorAll(sel).forEach((el) => (el.hidden = !on));
  window.addEventListener("beforeinstallprompt", (e) => {
    e.preventDefault();
    installPrompt = e;
    showAll("[data-install]", true);
  });
  window.addEventListener("appinstalled", () => showAll("[data-install]", false));
  // iOS has no install prompt; Web Push there needs the Home Screen app.
  const iosHint = () => {
    const ios = /iPhone|iPad/.test(navigator.userAgent) || (navigator.maxTouchPoints > 1 && /Macintosh/.test(navigator.userAgent));
    showAll("[data-install-ios]", ios && !navigator.standalone && !("PushManager" in window));
  };
  const install = async () => {
    if (!installPrompt) return;
    installPrompt.prompt();
    await installPrompt.userChoice;
    installPrompt = null;
    showAll("[data-install]", false);
  };

  // assertPasskey asks for a passkey and returns the answer to the challenge.
  const assertPasskey = async (publicKey) => {
    publicKey.challenge = b64.dec(publicKey.challenge);
    for (const c of publicKey.allowCredentials || []) c.id = b64.dec(c.id);
    const cred = await navigator.credentials.get({ publicKey });
    const r = cred.response;
    return JSON.stringify({
      id: cred.id,
      rawId: b64.enc(cred.rawId),
      type: cred.type,
      response: {
        authenticatorData: b64.enc(r.authenticatorData),
        clientDataJSON: b64.enc(r.clientDataJSON),
        signature: b64.enc(r.signature),
        userHandle: r.userHandle ? b64.enc(r.userHandle) : null,
      },
      clientExtensionResults: cred.getClientExtensionResults(),
    });
  };

  const addPasskey = async () => {
    const password = document.getElementById("passkey-current");
    const proof = password.value
      ? new URLSearchParams({ current: password.value })
      : await assertPasskey((await postJSON("/settings/passkeys/confirm")).publicKey);
    const { publicKey } = await postJSON("/settings/passkeys/begin", proof);
    publicKey.challenge = b64.dec(publicKey.challenge);
    publicKey.user.id = b64.dec(publicKey.user.id);
    for (const c of publicKey.excludeCredentials || []) c.id = b64.dec(c.id);
    const cred = await navigator.credentials.create({ publicKey });
    const name = document.getElementById("passkey-name")?.value || "";
    const body = JSON.stringify({
      id: cred.id,
      rawId: b64.enc(cred.rawId),
      type: cred.type,
      response: {
        attestationObject: b64.enc(cred.response.attestationObject),
        clientDataJSON: b64.enc(cred.response.clientDataJSON),
        transports: cred.response.getTransports?.() || [],
      },
      clientExtensionResults: cred.getClientExtensionResults(),
    });
    const { redirect } = await postJSON(`/settings/passkeys/finish?name=${encodeURIComponent(name)}`, body);
    location.assign(redirect);
  };

  const loginWithPasskey = async (next) => {
    const { publicKey } = await postJSON("/login/passkey/begin");
    const body = await assertPasskey(publicKey);
    const { redirect } = await postJSON(`/login/passkey/finish?next=${encodeURIComponent(next || "/")}`, body);
    location.assign(redirect);
  };

  // Each card with copy buttons gets one status line, present from the start so
  // that screen readers announce its changes.
  const copyStatus = () => {
    for (const b of document.querySelectorAll("[data-copy]")) {
      const card = b.closest("section");
      if (!card || card.querySelector("[data-copy-status]")) continue;
      const p = document.createElement("p");
      p.className = "muted mt-3";
      p.setAttribute("role", "status");
      p.dataset.copyStatus = "";
      card.append(p);
    }
  };

  // Without clipboard access, select the text so that it can be copied by hand.
  const copyText = async (button) => {
    const what = button.getAttribute("aria-label")?.replace(/^Copy /, "") || "Text";
    let msg = `${what} copied.`;
    try {
      await navigator.clipboard.writeText(button.dataset.copy);
    } catch {
      const code = button.parentElement.querySelector("code");
      if (code) getSelection().selectAllChildren(code);
      msg = `This browser did not allow copying. ${what} is selected: copy it with Ctrl+C, Cmd+C or the touch menu.`;
    }
    const status = button.closest("section")?.querySelector("[data-copy-status]");
    if (status) status.textContent = msg;
  };

  const passkeyError = (err) =>
    showError(
      err.name === "NotAllowedError"
        ? "The passkey request was cancelled or timed out. Try again, or use your password."
        : err.message,
    );

  // Passkeys need a secure context and the WebAuthn API; say why when absent.
  const checkPasskeys = () => {
    const buttons = document.querySelectorAll("[data-passkey-login], [data-passkey-add]");
    if (!buttons.length || (window.isSecureContext && window.PublicKeyCredential && navigator.credentials)) return;
    for (const b of buttons) b.disabled = true;
    showError(
      window.isSecureContext
        ? "This browser does not offer passkeys. Use another browser or log in with your password."
        : `Passkeys need https. Open https://${location.host}${location.pathname}.`,
    );
  };

  const localTimes = () => {
    for (const t of document.querySelectorAll("time[datetime]:not([title])")) {
      const d = new Date(t.dateTime);
      if (Number.isNaN(d.getTime())) continue;
      t.title = t.textContent;
      t.textContent = d.toLocaleString(undefined, {
        dateStyle: "medium",
        timeStyle: "seconds" in t.dataset ? "medium" : "short",
      });
    }
  };

  window.proxyUI = { b64, localTimes, postJSON }; // for the other scripts

  apply();
  system.addEventListener("change", apply);
  document.addEventListener("DOMContentLoaded", checkPasskeys);
  window.addEventListener("pageshow", () => document.querySelectorAll("[data-sent]").forEach((f) => delete f.dataset.sent));
  document.addEventListener("DOMContentLoaded", copyStatus);
  document.addEventListener("DOMContentLoaded", apply);
  document.addEventListener("DOMContentLoaded", iosHint);
  document.addEventListener("DOMContentLoaded", localTimes);
  // Back must not bring a shown token back from the page cache.
  window.addEventListener("pagehide", () => document.querySelector("[data-one-time]")?.remove());
  document.addEventListener("submit", (e) => {
    if (e.target.dataset.sent) e.preventDefault(); // a confirmed action is sent once
    if (e.target.matches("[data-once]")) e.target.dataset.sent = "1";
    const form = e.target.closest("[data-one-off]");
    if (!form) return;
    form.elements.until_at.value = "";
    if (!form.elements.until.value) return;
    const end = new Date(form.elements.until.value);
    if (!Number.isNaN(end.getTime())) form.elements.until_at.value = end.toISOString();
  });
  // Typing a token means using it.
  document.addEventListener("input", (e) => {
    if (e.target.id === "ntfy-token" && e.target.value) {
      e.target.form.querySelector('[name="token_mode"][value="replace"]').checked = true;
    }
  });
  document.addEventListener("click", (e) => {
    const set = e.target.closest("[data-theme-set]");
    if (set) {
      try {
        localStorage.setItem(KEY, set.dataset.themeSet);
      } catch {}
      apply();
      return;
    }
    const add = e.target.closest("[data-passkey-add]");
    if (add) {
      addPasskey().catch(passkeyError);
      return;
    }
    const login = e.target.closest("[data-passkey-login]");
    if (login) {
      loginWithPasskey(login.dataset.passkeyLogin).catch(passkeyError);
      return;
    }
    if (e.target.closest("[data-install]")) {
      install();
      return;
    }
    const tools = e.target.closest("[data-tools]");
    if (tools) {
      showTools(tools.dataset.tools);
      return;
    }
    const copy = e.target.closest("[data-copy]");
    if (copy) {
      copyText(copy);
    }
  });
})();
