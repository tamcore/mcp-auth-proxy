// Service worker for Web Push: shows the auth request and answers its
// Approve/Deny buttons with a POST to the signed URL.
self.addEventListener("push", (e) => {
  let d = {};
  try {
    d = e.data ? e.data.json() : {};
  } catch {}
  const actions = [];
  if (d.approve) actions.push({ action: "approve", title: "Approve" });
  if (d.deny) actions.push({ action: "deny", title: "Deny" });
  e.waitUntil(
    self.registration.showNotification(d.title || "mcp-auth-proxy", {
      body: d.body || "",
      tag: d.approve || "mcp-auth-proxy",
      requireInteraction: actions.length > 0,
      actions,
      data: { approve: d.approve, deny: d.deny, server: d.server },
    }),
  );
});

// The result replaces the request; a tap on it opens the portal, which has the
// current state. A decision is sent once and never repeated.
const showResult = (tag, title, body) => self.registration.showNotification(title, { body, tag });

const decide = async (action, url, server) => {
  const verb = action === "approve" ? "Approve" : "Deny";
  let res;
  try {
    // A followed redirect could repeat the decision, or end on an unrelated page.
    res = await fetch(url, { method: "POST", redirect: "manual" });
  } catch {
    return showResult(url, `${verb}: no answer`, "The proxy could not be reached, so the result is unknown. Tap to check in the portal.");
  }
  if (res.type === "opaqueredirect") {
    return showResult(url, `${verb}: no clear answer`, "The proxy sent this device elsewhere, so the result is unknown. Tap to check in the portal.");
  }
  if (res.ok) {
    return action === "approve"
      ? showResult(url, server ? `Approved: ${server} only` : "Approved", "The AI client can retry its tool call.")
      : showResult(url, "Denied", "The tool call stays blocked.");
  }
  if (res.status === 404 || res.status === 410) {
    return showResult(url, "Request no longer open", "It expired, was answered or was replaced. Nothing was changed. Tap to open the portal.");
  }
  return showResult(url, `${verb} failed`, `The proxy answered with status ${res.status}. Tap to open the portal.`);
};

self.addEventListener("notificationclick", (e) => {
  e.notification.close();
  const data = e.notification.data || {};
  const url = ["approve", "deny"].includes(e.action) && data[e.action];
  e.waitUntil(url ? decide(e.action, url, data.server) : self.clients.openWindow("/"));
});
