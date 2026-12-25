// Evaluated through the debugger as a function of what to do. It sees a page as a person does: what is not visible is not there.
(what, on) => {
  const plain = (s) => (s ?? "").replace(/[\s\u202f\u00a0]+/g, " ").trim();
  const shown = (e) => {
    if (!e.checkVisibility({ visibilityProperty: true, opacityProperty: true })) return false;
    const r = e.getBoundingClientRect();
    return r.width > 0 && r.height > 0;
  };
  const byId = (ids) => plain(ids.split(/\s+/).map((id) => document.getElementById(id)?.textContent).join(" "));
  const label = (l) => { const c = l.cloneNode(true); for (const o of c.querySelectorAll(".optional")) o.remove(); return plain(c.textContent); };
  const name = (e) => plain(e.getAttribute("aria-label")) || (e.hasAttribute("aria-labelledby") && byId(e.getAttribute("aria-labelledby"))) ||
    (e.labels?.length ? label(e.labels[0]) : "") || (e.matches("input,select,textarea") ? "" : plain(e.textContent)) || plain(e.title);
  const describe = (e) => !e || e === document.body ? "" : `${e.tagName.toLowerCase()}${e.id ? "#" + e.id : ""} “${name(e).slice(0, 60)}”`;
  const root = () => {
    if (on.within) return [...document.querySelectorAll(on.within)].find(shown);
    return [...document.querySelectorAll("dialog:modal")].at(-1) ?? document.body;
  };
  const answers = (e, x, y) => { // is it e that a click at this point reaches?
    const top = document.elementFromPoint(x, y);
    return top && (e.contains(top) || top.contains(e) && top.matches("label, summary, a, button") || top.closest("label")?.control === e);
  };
  const centre = (e) => {
    const r = [...e.getClientRects()].find((q) => q.width && q.height) ?? e.getBoundingClientRect(); // a link can be on two lines
    return [r.x + r.width / 2, r.y + r.height / 2];
  };
  const find = (selector) => {
    const within = root();
    if (!within) return { error: `nothing visible fits ${on.within}` };
    const all = [...within.querySelectorAll(selector)].filter(shown);
    const names = new Map(all.map((e) => [e, name(e)]));
    let hits = all.filter((e) => names.get(e) === on.name);
    if (!hits.length) hits = all.filter((e) => names.get(e).startsWith(on.name));
    if (!hits.length) return { error: `nothing here is called “${on.name}”. There is: ${[...names.values()].filter(Boolean).slice(0, 60).join(" | ")}` };
    if (hits.length > 1) return { error: `${hits.length} things are called “${on.name}”: ${hits.slice(0, 5).map(describe).join(", ")}. Use In` };
    return { hit: hits[0] };
  };
  const steady = (e) => { // not hidden below something, and in view
    e.scrollIntoView({ block: "center", behavior: "instant" });
    const [x, y] = centre(e);
    return answers(e, x, y) ? { x, y } : { error: `${describe(e)} lies below ${describe(document.elementFromPoint(x, y)) || "nothing"}` };
  };

  const calm = () => !document.documentElement.matches(".script:not(.settled)"); // see app.js: it refuses what comes sooner

  switch (what) {
    case "calm":
      return calm() ? {} : { error: "nobody has had time to read the page yet" };
    case "click": {
      const { error, hit } = find("a[href], button, summary, input, select, textarea, [role=option]");
      if (error) return { error };
      if (hit.disabled) return { error: describe(hit) + " is disabled" };
      if ((hit.type === "submit" && hit.form?.method === "post" || hit.matches("[data-late]")) && !calm()) return { error: "nobody has had time to read the page yet" };
      return steady(hit);
    }
    case "field": {
      const { error, hit } = find("input, select, textarea");
      if (error) return { error };
      const at = steady(hit);
      if (at.error) return at;
      hit.focus();
      if (hit.matches("select")) {
        const o = [...hit.options].find((x) => plain(x.textContent) === on.value);
        if (!o) return { error: `${describe(hit)} does not offer “${on.value}”` };
        hit.value = o.value;
      } else if (/^(date|time|month|week|color|range)/.test(hit.type)) {
        hit.value = on.value;
      } else {
        hit.select();
        return { typed: true };
      }
      hit.dispatchEvent(new Event("input", { bubbles: true }));
      hit.dispatchEvent(new Event("change", { bubbles: true }));
      return {};
    }
    case "value": {
      const { error, hit } = find("input, select, textarea");
      if (error) return { error };
      return { text: hit.type === "checkbox" || hit.type === "radio" ? String(hit.checked) : hit.value };
    }
    case "text":
      return { text: plain((root() ?? document.body).innerText) };
    case "focus":
      return { text: describe(document.activeElement) };
    case "stop": { // one step of a walk by keyboard
      const e = document.activeElement;
      if (!e || e === document.body || e === document.documentElement) return { index: -1 };
      const stops = (window.__stops ??= []);
      if (stops.includes(e)) return { index: stops.indexOf(e), text: describe(e) };
      stops.push(e);
      const s = getComputedStyle(e), r = e.getBoundingClientRect(), problems = [];
      if (!shown(e)) problems.push("is not visible");
      else if (r.bottom <= 0 || r.top >= innerHeight || r.right <= 0 || r.left >= innerWidth) problems.push("is out of view");
      else {
        const inset = (from, to, end) => Math.min(Math.max((Math.max(from, 0) + Math.min(to, end)) / 2, 1), end - 1);
        const x = inset(r.left, r.right, innerWidth), y = inset(r.top, r.bottom, innerHeight);
        const rects = [...e.getClientRects()], [cx, cy] = rects.length > 1 ? centre(e) : [x, y];
        if (!answers(e, cx, cy)) problems.push(`lies below ${describe(document.elementFromPoint(cx, cy))}`);
      }
      if (s.outlineStyle === "none" || parseFloat(s.outlineWidth) < 2) problems.push("does not show that it has the focus");
      if (!name(e) && !e.matches("[role=region]")) problems.push("has no name");
      return { index: stops.length - 1, text: describe(e), problems };
    }
    case "missed": { // what the keyboard should have reached
      const stops = window.__stops ?? [], groups = new Set(stops.filter((e) => e.type === "radio").map((e) => e.name));
      const missed = [...document.querySelectorAll("a[href], button, input, select, textarea, summary, [tabindex='0']")]
        .filter((e) => shown(e) && !e.disabled && e.tabIndex >= 0 && !e.closest("[inert]") && !stops.includes(e) && !(e.type === "radio" && groups.has(e.name)));
      return { list: missed.map(describe) };
    }
    case "wide": { // what makes the page scroll sideways
      const over = document.documentElement.scrollWidth - document.documentElement.clientWidth;
      if (over <= 0) return { list: [] };
      const held = (e) => { for (let p = e.parentElement; p && p !== document.body; p = p.parentElement) if (/auto|scroll|clip|hidden/.test(getComputedStyle(p).overflowX)) return true; return false; };
      return { list: [`the page is ${over} px too wide`, ...[...document.body.querySelectorAll("*")]
        .filter((e) => shown(e) && e.getBoundingClientRect().right > innerWidth + 1 && !held(e)).slice(-4).map(describe)] };
    }
    case "unsaid": { // what only a screen reader gets to know about a field: how it is called, and what it is for
      const bare = (e) => { for (let p = e; p; p = p.parentElement) if (getComputedStyle(p).clipPath === "inset(50%)") return false; return shown(e); };
      const seen = (e) => { // its words, and not only the element: a label can lie around its field
        const words = document.createTreeWalker(e, NodeFilter.SHOW_TEXT);
        while (words.nextNode()) if (plain(words.currentNode.data) && !words.currentNode.parentElement.closest("select, textarea, .optional") && bare(words.currentNode.parentElement)) return true;
        return false;
      };
      const list = [];
      for (const e of document.querySelectorAll("input:not([type=hidden]), select, textarea")) {
        if (!shown(e) || e.closest("dialog:not(:modal)")) continue;
        const many = e.closest("[data-many]"), above = many?.querySelector(many.dataset.many === "pairs" ? ".heads" : "legend");
        if (![...e.labels, ...(above ? [above] : [])].some(seen)) list.push(`the name of ${describe(e)}`);
        for (const id of (e.getAttribute("aria-describedby") ?? "").split(/\s+/).filter(Boolean)) {
          const about = document.getElementById(id);
          if (about && plain(about.textContent) && !seen(about)) list.push(`“${plain(about.textContent)}” about ${describe(e)}`);
        }
      }
      return { list };
    }
    case "small": { // what a finger does not hit. A link in the middle of a text may be small.
      if (!matchMedia("(pointer: coarse)").matches) return { list: ["the browser does not say that it is used by touch"] };
      const list = [];
      for (const e of document.querySelectorAll("a[href], button, input:not([type=hidden]), select, textarea, summary, [role=option]")) {
        if (!shown(e) || e.matches("a") && getComputedStyle(e).display === "inline" || e.matches(".skip")) continue;
        let { width, height } = e.getBoundingClientRect();
        for (const l of e.labels ?? []) { const r = l.getBoundingClientRect(); width = Math.max(width, r.width); height = Math.max(height, r.height); }
        if (width < 43.5 || height < 43.5) list.push(`${describe(e)}: ${Math.round(width)} x ${Math.round(height)}`);
      }
      return { list };
    }
  }
  throw new Error("look.js does not know " + what);
}
