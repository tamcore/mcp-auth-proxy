// Filter, counts and the state of the save button in the rule form. The form
// also works without this script, and the server checks every rule again.
(() => {
  const form = document.querySelector("[data-rule-form]");
  if (!form) return;
  const search = form.querySelector("[data-rule-search]");
  const only = form.querySelector("[data-rule-only]");
  const servers = [...form.querySelectorAll("[data-rule-server]")];
  const count = (name) => form.querySelectorAll(`[name=${name}]:checked`).length;
  const some = (n, what) => `${n} ${what}${n === 1 ? "" : "s"}`;
  const preview = form.querySelector("[data-rule-preview]");
  const future = () => [...form.querySelectorAll("[data-rule-pattern]")].filter((p) => p.querySelector("[name=future]").checked);
  // Each tool counts once, also if several patterns match it.
  const covered = () => {
    const tools = new Set([...form.querySelectorAll("[name=tool]:checked")].map((box) => box.value));
    for (const pattern of future())
      for (const match of pattern.querySelectorAll("[data-rule-match]")) tools.add(match.dataset.ruleMatch);
    return tools.size;
  };
  let onlySelected = false;

  const filter = () => {
    const want = search.value.trim().toLowerCase();
    let shown = 0;
    for (const server of servers) {
      let hits = 0;
      for (const row of server.querySelectorAll("[data-rule-tool]")) {
        const box = row.querySelector("input");
        const name = `${server.dataset.ruleServer}__${row.querySelector("code").textContent}`.toLowerCase();
        row.hidden = !name.includes(want) || (onlySelected && !box.checked);
        if (!row.hidden) hits++;
      }
      server.hidden = !hits && (onlySelected || want !== "");
      shown += hits;
    }
    form.querySelector("[data-rule-none]").hidden = shown > 0 || !(want || onlySelected);
  };

  const summarize = () => {
    const all = form.elements.scope.value === "all";
    const clients = count("client");
    const tools = count("tool");
    const patterns = future().length;
    const ready = (all || clients > 0) && tools + patterns > 0;
    only.textContent = onlySelected ? "Show all tools" : `${tools} selected`;
    only.setAttribute("aria-pressed", String(onlySelected));
    form.querySelector("[data-rule-save]").disabled = !ready;
    form.querySelector("[data-rule-default]").disabled = !ready;
    const who = all ? "All current and future clients" : some(clients, "client");
    form.querySelector("[data-rule-summary]").textContent = ready
      ? `${who} · ${some(covered(), "tool")}${patterns ? " and future matches" : ""} · Until removed`
      : all || clients
        ? "Choose at least one tool."
        : "Choose at least one client.";
  };

  form.querySelector("[data-rule-filter]").hidden = false;
  search.addEventListener("input", filter);
  search.addEventListener("keydown", (e) => {
    if (e.key === "Enter") e.preventDefault();
  });
  form.querySelector("#new-pattern").addEventListener("keydown", (e) => {
    if (e.key !== "Enter") return;
    e.preventDefault();
    preview.click();
  });
  only.addEventListener("click", () => {
    onlySelected = !onlySelected;
    search.value = "";
    filter();
    summarize();
  });
  form.addEventListener("change", summarize);
  window.addEventListener("pageshow", summarize); // the browser may restore choices
  summarize();
})();
