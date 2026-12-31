// Keeps the pending list on the portal current while the page is visible, also
// during editing.
(() => {
  const POLL_MS = 5000;
  const TIMEOUT_MS = 10000;
  const SETTLE_MS = 1000; // time to see that something else is under the pointer
  const LOGIN = "/login?next=%2F";
  const region = document.querySelector("[data-pending-region]");
  if (!region) return;
  const news = document.querySelector("[data-pending-news]");
  const offline = document.querySelector("[data-pending-offline]");
  const moved = document.querySelector("[data-pending-moved]");
  const shown = () => [...region.querySelectorAll("[data-pending-id]")].map((e) => e.dataset.pendingId);
  const get = (url) => fetch(url, { redirect: "manual", signal: AbortSignal.timeout(TIMEOUT_MS) });

  // Both approvals share one duration but submit to different actions.
  const actionOf = (el) => el.hasAttribute("formaction") ? el.formAction : el.form.action;

  // Where each decision is.
  const places = () => {
    const at = new Map();
    for (const button of region.querySelectorAll("button")) {
      const { left, top } = button.getBoundingClientRect();
      at.set(actionOf(button), `${left} ${top}`);
    }
    return at;
  };

  let movedAt = -Infinity;
  let still = new Set(); // decisions that kept their place since then
  const settled = () => performance.now() - movedAt > SETTLE_MS;
  const change = (apply) => {
    const before = places();
    apply();
    const after = places();
    const kept = [...after.keys()].filter((k) => before.get(k) === after.get(k));
    if (kept.length === before.size && kept.length === after.size) return;
    still = new Set(settled() ? kept : kept.filter((k) => still.has(k)));
    movedAt = performance.now();
  };

  // A click that was aimed at what was there before the list changed must not
  // send what is there now. The keyboard keeps its focus, and a dialog its place.
  const holdMisplacedClick = (e) => {
    const button = e.target.closest("[data-pending-region] button");
    if (button?.type !== "submit" || !e.detail || settled() || still.has(actionOf(button))) return;
    e.preventDefault();
    moved.hidden = false;
  };
  document.addEventListener("click", holdMisplacedClick, true);

  // The page belongs to a login that ended: remove it at once and go on.
  const leave = (url) => {
    left = true;
    clearInterval(timer);
    document.body.replaceChildren();
    location.replace(url);
  };

  // If a preset disappeared, require a new choice before either approval.
  // Even a server with no presets keeps a hidden selector with the key default.
  const restoreDuration = (select, value) => {
    if (value === undefined) return;
    select.value = value;
    if (select.selectedIndex !== -1) return;
    select.closest("label").hidden = false;
    select.prepend(new Option("Choose again", ""));
    select.selectedIndex = 0;
  };

  // Swap in the server's current region; the rest of the page, with a new token
  // or a half-filled form, stays as it is. False means that the page is gone.
  const update = async () => {
    const res = await get("/");
    if (res.type === "opaqueredirect") {
      leave(LOGIN);
      return false;
    }
    if (!res.ok) throw new Error(`portal answered ${res.status}`);
    const page = new DOMParser().parseFromString(await res.text(), "text/html");
    const next = page.querySelector("[data-pending-region]");
    if (!next) throw new Error("no pending region");
    if (next.dataset.view !== region.dataset.view) {
      leave("/");
      return false;
    }
    const active = document.activeElement;
    const focused = region.contains(active) && active.form && actionOf(active);
    const choices = new Map([...region.querySelectorAll("select[name=duration]")].map((s) => [s.form.action, s.value]));
    // A decision that still waits for its answer must not be sent again.
    const sent = [...region.querySelectorAll("form[data-sent]")].map((f) => f.action);
    change(() => {
      region.replaceChildren(...next.childNodes);
      for (const f of region.querySelectorAll("form")) if (sent.includes(f.action)) f.dataset.sent = "1";
      for (const select of region.querySelectorAll("select[name=duration]")) {
        restoreDuration(select, choices.get(select.form.action));
      }
      region.hidden = next.hidden;
      region.dataset.rev = next.dataset.rev;
      window.proxyUI.localTimes();
      if (focused) {
        [...region.querySelectorAll(active.localName)].find((el) => actionOf(el) === focused)?.focus();
      }
    });
    return true;
  };

  const announce = (before) => {
    const now = shown();
    const added = now.filter((id) => !before.includes(id)).length;
    const open = now.length ? `${now.length} open.` : "None open.";
    news.textContent = added
      ? `${added} new authorization ${added === 1 ? "request" : "requests"}. ${open}`
      : `Authorization requests changed. ${open}`;
  };

  let checking = false; // one check at a time
  let again = false; // the user came back during a check, which may be outdated
  let left = false;
  const check = async () => {
    if (left || checking || document.hidden) return;
    checking = true;
    again = false;
    if (settled()) moved.hidden = true;
    try {
      const res = await get("/portal/pending");
      if (res.status === 401) {
        leave(LOGIN);
        return;
      }
      if (!res.ok) throw new Error(`pending list answered ${res.status}`);
      const { rev, view } = await res.json();
      if (view !== region.dataset.view) {
        leave("/");
        return;
      }
      if (rev !== region.dataset.rev) {
        const before = shown();
        if (!(await update())) return;
        if (shown().sort().join() !== before.sort().join()) announce(before);
      }
      change(() => (offline.hidden = true));
    } catch {
      change(() => (offline.hidden = false));
    } finally {
      checking = false;
      if (again) check();
    }
  };
  const timer = setInterval(check, POLL_MS);
  document.addEventListener("visibilitychange", () => {
    again = checking && !document.hidden;
    check();
  });
})();
