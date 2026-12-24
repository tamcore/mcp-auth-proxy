// Enables push notifications for this browser on the settings page.
(() => {
  const { b64 } = window.proxyUI;
  const DEVICE_ID = /^ps_[0-9a-f]{16}$/;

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
    if (typeof data?.id !== "string" || !DEVICE_ID.test(data.id)) throw new Error("the server gave an unexpected answer");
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
    // Without the lock, a failed attempt in one tab could remove the
    // subscription that another tab just registered.
    if (!navigator.locks) {
      say("This browser is too old to enable notifications safely. Nothing was changed. Update it, or set an ntfy target.");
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

  document.addEventListener("click", (e) => {
    const push = e.target.closest("[data-push-enable]");
    if (!push) return;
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
  });
})();
