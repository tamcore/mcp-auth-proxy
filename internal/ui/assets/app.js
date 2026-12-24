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
      summary.className = "cursor-pointer text-sm text-teal-700 dark:text-teal-300";
      summary.textContent = "Input";
      const schema = document.createElement("pre");
      schema.className = "mono whitespace-pre-wrap";
      schema.textContent = JSON.stringify(t.input, null, 2);
      details.append(summary, schema);
      li.append(details);
    }
    return li;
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
      const res = await fetch(`/portal/upstream/tools?name=${encodeURIComponent(name)}`, { signal: request.signal });
      const body = await res.json();
      if (res.ok) tools = body.tools;
      else error = body.error || error;
    } catch {}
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

  const postJSON = async (url, body) => {
    const res = await fetch(url, { method: "POST", headers: { "Content-Type": "application/json" }, body });
    const data = await res.json().catch(() => ({}));
    if (!res.ok) throw new Error(data.error || `request failed (${res.status})`);
    return data;
  };

  const showError = (msg) => {
    const el = document.querySelector("[data-passkey-error]");
    if (el) {
      el.textContent = msg;
      el.hidden = false;
    }
  };

  const deviceName = () => {
    const ua = navigator.userAgent;
    const browser = [["Edg/", "Edge"], ["Firefox/", "Firefox"], ["Chrome/", "Chrome"], ["Safari/", "Safari"]]
      .find(([m]) => ua.includes(m))?.[1] || "Browser";
    const os = [["Android", "Android"], ["iPhone", "iPhone"], ["iPad", "iPad"], ["Mac OS", "macOS"], ["Windows", "Windows"], ["Linux", "Linux"]]
      .find(([m]) => ua.includes(m))?.[1];
    return os ? `${browser} on ${os}` : browser;
  };

  // Stores the device on the server. Only an answer with its ID is a success: a
  // signed-out browser is redirected to the login page.
  const registerDevice = async (sub) => {
    const { endpoint, keys } = sub.toJSON();
    const res = await fetch("/portal/push/subscribe", {
      method: "POST",
      redirect: "manual",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ endpoint, keys, label: deviceName() }),
    });
    if (res.type === "opaqueredirect") throw new Error("you are signed out. Reload this page, log in and try again");
    const data = await res.json().catch(() => ({}));
    if (!res.ok) throw new Error(data?.error || `request failed (${res.status})`);
    if (!/^ps_/.test(data?.id)) throw new Error("the server gave an unexpected answer");
  };

  // A subscription for the current server key is kept and registered again; one
  // for an older key cannot receive anything and is replaced.
  const enablePush = async (key) => {
    const status = document.querySelector("[data-push-status]");
    const say = (msg) => {
      if (status) status.textContent = msg;
    };
    if (!("serviceWorker" in navigator) || !("PushManager" in window)) {
      say("This browser does not offer push notifications. On iPhone and iPad, add this site to the Home Screen first: Share, then Add to Home Screen.");
      return;
    }
    if ((await Notification.requestPermission()) !== "granted") {
      say("Notifications are blocked for this site. Allow them in the browser settings.");
      return;
    }
    say("Sending a test push…");
    await navigator.serviceWorker.register("/sw.js");
    const reg = await navigator.serviceWorker.ready;
    const old = await reg.pushManager.getSubscription();
    const usable = old?.options.applicationServerKey && b64.enc(old.options.applicationServerKey) === key;
    if (old && !usable) await old.unsubscribe();
    const sub = usable ? old : await reg.pushManager.subscribe({ userVisibleOnly: true, applicationServerKey: b64.dec(key) });
    try {
      await registerDevice(sub);
    } catch (err) {
      if (usable) throw new Error(`${err.message}. If this device was already in the list, it stays enabled.`);
      await sub.unsubscribe();
      throw new Error(`${err.message}. This device gets no notifications. Try again.`);
    }
    location.reload();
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
  // Installed app only: the browser tab keeps zoom for accessibility.
  const standalone = matchMedia("(display-mode: standalone)").matches || navigator.standalone;
  if (standalone) {
    document.addEventListener("gesturestart", (e) => e.preventDefault());
    document.addEventListener("DOMContentLoaded", () => {
      document.querySelector('meta[name="viewport"]')?.setAttribute("content",
        "width=device-width, initial-scale=1, maximum-scale=1, user-scalable=no");
    });
  }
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

  const addPasskey = async () => {
    const { publicKey } = await postJSON("/settings/passkeys/begin");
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
    publicKey.challenge = b64.dec(publicKey.challenge);
    for (const c of publicKey.allowCredentials || []) c.id = b64.dec(c.id);
    const cred = await navigator.credentials.get({ publicKey });
    const r = cred.response;
    const body = JSON.stringify({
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

  // Swap in the server's current pending region; the rest of the page, with a
  // new token or a half-filled form, stays as it is.
  const updatePending = async (region) => {
    const res = await fetch("/");
    if (!res.ok) return;
    const page = new DOMParser().parseFromString(await res.text(), "text/html");
    const next = page.querySelector("[data-pending-region]");
    if (!next) return;
    const focused = region.contains(document.activeElement) && document.activeElement.closest("form")?.action;
    region.replaceChildren(...next.childNodes);
    region.hidden = next.hidden;
    localTimes();
    if (focused) [...region.querySelectorAll("form")].find((f) => f.action === focused)?.querySelector("button").focus();
  };

  const watchPending = () => {
    const region = document.querySelector("[data-pending-region]");
    if (!region) return;
    const shown = () =>
      [...region.querySelectorAll("[data-pending-id]")].map((e) => e.dataset.pendingId).sort().join();
    setInterval(async () => {
      if (document.hidden) return;
      try {
        const res = await fetch("/portal/pending");
        if (!res.ok) return;
        const { ids } = await res.json();
        if (ids.sort().join() !== shown()) await updatePending(region);
      } catch {}
    }, 5000);
  };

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

  apply();
  system.addEventListener("change", apply);
  document.addEventListener("DOMContentLoaded", checkPasskeys);
  document.addEventListener("DOMContentLoaded", copyStatus);
  document.addEventListener("DOMContentLoaded", watchPending);
  document.addEventListener("DOMContentLoaded", apply);
  document.addEventListener("DOMContentLoaded", iosHint);
  document.addEventListener("DOMContentLoaded", localTimes);
  // Back must not bring a shown token back from the page cache.
  window.addEventListener("pagehide", () => document.querySelector("[data-one-time]")?.remove());
  document.addEventListener("submit", (e) => {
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
    const push = e.target.closest("[data-push-enable]");
    if (push) {
      // One attempt at a time, in this page and by the lock in all tabs: a
      // second one could share the subscription that the first removes when it
      // fails.
      if (push.ariaBusy === "true") return;
      push.ariaBusy = "true";
      const attempt = () => enablePush(push.dataset.pushEnable);
      Promise.resolve(navigator.locks ? navigator.locks.request("enable-push", attempt) : attempt())
        .catch((err) => {
          const status = document.querySelector("[data-push-status]");
          if (status) status.textContent = `Push not enabled: ${err.message}`;
        })
        .finally(() => (push.ariaBusy = "false"));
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
