// Keeps the pending list on the portal current while the page is visible, also
// during editing.
(() => {
  const POLL_MS = 5000;
  const TIMEOUT_MS = 10000;
  const LOGIN = "/login?next=%2F";
  const region = document.querySelector("[data-pending-region]");
  if (!region) return;
  const news = document.querySelector("[data-pending-news]");
  const offline = document.querySelector("[data-pending-offline]");
  const shown = () => [...region.querySelectorAll("[data-pending-id]")].map((e) => e.dataset.pendingId);
  const get = (url) => fetch(url, { redirect: "manual", signal: AbortSignal.timeout(TIMEOUT_MS) });

  // The page belongs to a login that ended: remove it at once and go on.
  const leave = (url) => {
    left = true;
    clearInterval(timer);
    document.body.replaceChildren();
    location.replace(url);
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
    const focused = region.contains(document.activeElement) && document.activeElement.closest("form")?.action;
    // A decision that still waits for its answer must not be sent again.
    const sent = [...region.querySelectorAll("form[data-sent]")].map((f) => f.action);
    region.replaceChildren(...next.childNodes);
    for (const f of region.querySelectorAll("form")) if (sent.includes(f.action)) f.dataset.sent = "1";
    region.hidden = next.hidden;
    region.dataset.rev = next.dataset.rev;
    window.proxyUI.localTimes();
    if (focused) [...region.querySelectorAll("form")].find((f) => f.action === focused)?.querySelector("button").focus();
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
      offline.hidden = true;
    } catch {
      offline.hidden = false;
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
