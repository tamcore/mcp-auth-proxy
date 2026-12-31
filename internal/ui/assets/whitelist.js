// Only filter whole rules. Search the names even in closed disclosures and
// leave the full grant, including any conditions, available for inspection.
(() => {
  const bar = document.querySelector("[data-rules-filter]");
  if (!bar) return;
  const search = bar.querySelector("input");
  const status = bar.querySelector("[role=status]");
  const list = document.querySelector("#rule-list");
  const rows = [...list.children].map((row) => {
    const names = row.querySelectorAll("h3, [data-rule-clients] li, [data-rule-tools] code:not([data-rule-expression])");
    return { row, names: [...names].map((el) => el.textContent.toLowerCase()) };
  });
  const filter = () => {
    const query = search.value.trim().toLowerCase();
    let shown = 0;
    for (const { row, names } of rows) {
      row.hidden = !names.some((name) => name.includes(query));
      if (!row.hidden) shown++;
    }
    status.textContent = shown ? `${shown} of ${rows.length} rule${rows.length === 1 ? "" : "s"}` : "No matching rules";
  };
  // A schedule can link to a rule hidden by the search. Reveal it before
  // navigation, even if the URL already has the same fragment.
  const reveal = (hash) => {
    const target = document.getElementById(hash.slice(1));
    if (target?.parentElement !== list || !target.hidden) return;
    search.value = "";
    filter();
    target.scrollIntoView();
  };
  document.addEventListener("click", (event) => {
    const link = event.target.closest('a[href^="#"]');
    if (link) reveal(link.hash);
  });
  window.addEventListener("hashchange", () => reveal(location.hash));
  window.addEventListener("pageshow", () => {
    filter();
    reveal(location.hash);
  });
  search.addEventListener("input", filter);
  filter();
  bar.hidden = false;
})();

// Filter, counts and the state of the save button in the rule form. The form
// also works without this script, and the server checks every rule again.
(() => {
  const zone = document.querySelector("#schedule-zone");
  if (zone) {
    if (zone.hasAttribute("data-browser-zone")) zone.value = Intl.DateTimeFormat().resolvedOptions().timeZone || "UTC";
    for (const name of Intl.supportedValuesOf?.("timeZone") ?? []) zone.list?.append(new Option(name, name));
  }
  const form = document.querySelector("[data-rule-form]");
  if (!form) return;
  const schedule = form.elements.schedule;
  // Keep the full summary in the option without JavaScript. Show it below the
  // picker when it can follow changes, so narrow screens can read all of it.
  for (const option of schedule.options) {
    if (option.dataset.name) option.label = option.dataset.name;
  }
  const search = form.querySelector("[data-rule-search]");
  const only = form.querySelector("[data-rule-only]");
  const servers = [...form.querySelectorAll("[data-rule-server]")];
  const count = (name) => form.querySelectorAll(`[name=${name}]:checked`).length;
  const some = (n, what) => `${n} ${what}${n === 1 ? "" : "s"}`;
  const preview = form.querySelector("[data-rule-preview]");
  const future = () => [...form.querySelectorAll("[data-rule-pattern]")].filter((p) => p.querySelector("[name=future]").checked);
  // The patterns with future tools that allow each tool, by its value.
  const covering = () => {
    const tools = new Map();
    for (const pattern of future())
      for (const { dataset } of pattern.querySelectorAll("[data-rule-match]"))
        tools.set(dataset.ruleMatch, [...(tools.get(dataset.ruleMatch) || []), pattern.dataset.rulePattern]);
    return tools;
  };
  // Marks which chosen patterns allow a tool with conditions, and counts the tools
  // that such a pattern or their own box allows, each one once.
  const limitedTools = () => {
    const chosen = new Set([...form.querySelectorAll("[data-rule-conditional]:checked")].map((box) => box.value));
    const tools = new Set();
    for (const row of form.querySelectorAll("[data-rule-limited]")) {
      let isAllowed = row.querySelector("input")?.checked;
      for (const mark of row.querySelectorAll("[data-rule-by]")) {
        mark.hidden = !chosen.has(mark.dataset.ruleBy);
        isAllowed ||= !mark.hidden;
      }
      if (isAllowed) tools.add(row.dataset.ruleLimited);
    }
    return { tools: tools.size, isChosen: chosen.size > 0, isFuture: !!form.querySelector("[data-rule-future]:checked") };
  };
  let covered = covering();
  const allowed = (box) => box.checked || covered.has(box.value);
  let onlySelected = false;

  const filter = () => {
    const want = search.value.trim().toLowerCase();
    let shown = 0;
    for (const server of servers) {
      let hits = 0;
      for (const row of server.querySelectorAll("[data-rule-tool]")) {
        const box = row.querySelector("input");
        const name = `${server.dataset.ruleServer}__${row.querySelector("code").textContent}`.toLowerCase();
        row.hidden = !name.includes(want) || (onlySelected && !allowed(box));
        if (!row.hidden) hits++;
      }
      server.hidden = !hits && (onlySelected || want !== "");
      shown += hits;
    }
    form.querySelector("[data-rule-none]").hidden = shown > 0 || !(want || onlySelected);
  };

  // Marks which other rules matter for the clients that are selected now.
  const markOtherRules = (all) => {
    const clients = new Set([...form.querySelectorAll("[name=client]:checked")].map((box) => box.value));
    for (const mark of form.querySelectorAll("[data-rule-other]")) {
      const keys = mark.dataset.ruleOther;
      mark.hidden = !(all || (keys === "*" ? clients.size > 0 : keys.split(" ").some((id) => clients.has(id))));
    }
  };

  // The result of a comparison is about the call and the selection that the page
  // came with.
  const checkDecision = () => {
    const decision = form.querySelector("[data-rule-decision]");
    if (!decision) return;
    const { sample, sample_tool: tool } = form.elements;
    const isStale =
      sample.value !== sample.defaultValue ||
      !schedule.selectedOptions[0]?.defaultSelected ||
      !tool.selectedOptions[0]?.defaultSelected ||
      [...form.querySelectorAll("[name=tool], [name=future]")].some((box) => box.checked !== box.defaultChecked);
    decision.hidden = isStale;
    form.querySelector("[data-rule-stale]").hidden = !isStale;
  };

  const summarize = () => {
    const all = form.elements.scope.value === "all";
    const clients = count("client");
    markOtherRules(all);
    checkDecision();
    covered = covering();
    for (const mark of form.querySelectorAll("[data-rule-covered]")) {
      const by = covered.get(mark.closest("[data-rule-tool]").querySelector("input").value);
      mark.hidden = !by;
      mark.textContent = by ? `allowed by ${by.join(", ")}` : "";
    }
    const boxes = new Map([...form.querySelectorAll("[name=tool]")].map((box) => [box.value, box]));
    for (const note of form.querySelectorAll("[data-rule-any]")) {
      const box = boxes.get(note.dataset.ruleAny);
      note.hidden = !(box && allowed(box));
    }
    const tools = [...form.querySelectorAll("[name=tool]")].filter(allowed).length;
    const patterns = future().length;
    const limited = limitedTools();
    const ready = (all || clients > 0) && (tools + patterns > 0 || limited.isChosen);
    only.textContent = onlySelected ? "Show all tools" : `${tools} ${patterns ? "allowed" : "selected"}`;
    only.setAttribute("aria-pressed", String(onlySelected));
    form.querySelector("[data-rule-save]").disabled = !ready;
    form.querySelector("[data-rule-default]").disabled = !ready;
    const selected = schedule.selectedOptions[0];
    if (schedule.options.length > 1) form.querySelector("[data-schedule-note]").textContent = selected?.dataset.window || "";
    const who = all ? "All current and future clients" : some(clients, "client");
    form.querySelector("[data-rule-summary]").textContent = ready
      ? `${who} · ${[
          tools + patterns > 0 && `${some(tools, "tool")}${patterns ? " and future matches" : ""}`,
          limited.isChosen && `${some(limited.tools, "tool")} with conditions${limited.isFuture ? " and future matches" : ""}`,
        ]
          .filter(Boolean)
          .join(" + ")} · ${schedule.value ? selected.textContent : "Until removed"}`
      : all || clients
        ? "Choose at least one tool."
        : "Choose at least one client.";
  };

  form.querySelector("[data-rule-filter]").hidden = false;
  search.addEventListener("input", filter);
  form.querySelector("[name=sample]")?.addEventListener("input", checkDecision);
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
  form.addEventListener("change", (e) => {
    summarize();
    if (!onlySelected || !["tool", "future"].includes(e.target.name)) return;
    filter();
    const row = e.target.closest("[data-rule-tool]");
    if (!row?.hidden) return;
    // The cleared tool left the view: the focus goes to the next one.
    const rows = [...form.querySelectorAll("[data-rule-tool]")];
    const at = rows.indexOf(row);
    const next = [...rows.slice(at), ...rows.slice(0, at).reverse()].find((r) => !r.hidden);
    (next ? next.querySelector("input") : only).focus();
  });
  window.addEventListener("pageshow", summarize); // the browser may restore choices
  summarize();
})();
