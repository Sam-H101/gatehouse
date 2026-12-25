// The one script of the web interface. Pages work without it, apart from the things that are marked needs-script. It changes nothing on
// the server: every change is an ordinary form, and htmx only fetches parts of pages. Texts get into a page as text, never as HTML.
"use strict";

(() => {
  const root = document.documentElement;
  root.classList.add("script");

  // ---- Colours ----

  const THEME = "gatehouse.theme";
  const storage = (which) => { try { return window[which]; } catch { return null; } }; // a browser can forbid it
  const theme = (choice) => {
    if (choice) root.dataset.theme = choice; else delete root.dataset.theme;
    for (const b of document.querySelectorAll("[data-theme-choice]")) b.setAttribute("aria-pressed", String(b.dataset.themeChoice === choice));
  };
  const chosenTheme = () => { const t = storage("localStorage")?.getItem(THEME); return t === "light" || t === "dark" ? t : ""; };
  theme(chosenTheme());
  addEventListener("storage", (e) => { if (e.key === THEME) theme(chosenTheme()); }); // another tab

  // ---- Small helpers ----

  const all = (selector, within = document) => within.querySelectorAll(selector);
  const make = (tag, attributes = {}, ...children) => {
    const e = document.createElement(tag);
    for (const [k, v] of Object.entries(attributes)) e.setAttribute(k, v);
    e.append(...children);
    return e;
  };
  const icon = (name) => { // the sprite's address, with its version, is in any icon of the page
    const svg = document.querySelector("svg.icon")?.cloneNode(true);
    const use = svg?.querySelector("use");
    use?.setAttribute("href", use.getAttribute("href").replace(/#.*/, "#" + name));
    return svg ?? "";
  };

  // ---- Messages ----

  // say tells a screen reader something that is plain to see for everybody else.
  let silence;
  const hush = () => { const region = document.getElementById("said"); if (region) region.textContent = ""; };
  const say = (text) => {
    hush();
    clearTimeout(silence);
    setTimeout(() => { const region = document.getElementById("said"); if (region) region.textContent = text; }, 50);
    silence = setTimeout(hush, 10000);
  };

  // A message about something that worked goes away by itself, but not while somebody reads it with the pointer or the keyboard on it.
  const tend = (toast) => {
    const close = make("button", { type: "button", class: "icon-button", "aria-label": "Close this message" }, icon("close"));
    close.addEventListener("click", () => { toast.remove(); hush(); });
    toast.append(close);
    if (toast.classList.contains("bad")) return;
    let timer;
    const start = () => { timer = setTimeout(() => toast.remove(), 10000); };
    const stop = () => clearTimeout(timer);
    toast.addEventListener("pointerenter", stop);
    toast.addEventListener("pointerleave", start);
    toast.addEventListener("focusin", stop);
    toast.addEventListener("focusout", start);
    start();
  };

  const toast = (tone, text, link) => {
    const region = document.querySelector(".toasts");
    if (!region) return;
    for (const old of all(".toast", region)) if (old.dataset.text === text) old.remove();
    const p = make("p", {}, text);
    if (link) p.append(" ", link);
    const t = make("div", { class: "toast " + tone }, icon(tone), p);
    t.dataset.text = text;
    region.append(t);
    tend(t);
    say(text);
  };

  // ---- Times in the reader's zone ----

  const zone = Intl.DateTimeFormat().resolvedOptions().timeZone;
  const two = (n) => String(n).padStart(2, "0");
  const months = ["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"]; // as the server writes them, whatever the browser's language
  const day = (d) => d.getDate() + " " + months[d.getMonth()] + " " + d.getFullYear();
  const hour = (d) => two(d.getHours()) + ":" + two(d.getMinutes());
  const minute = (d) => day(d) + ", " + hour(d);
  const second = (d) => minute(d) + ":" + two(d.getSeconds());

  const ago = (date) => { // the same steps as ago in components.go
    const ms = Date.now() - date;
    const s = Math.abs(ms) / 1000;
    if (s < 60) return ms >= 0 ? "just now" : "in a moment";
    const [n, unit] = s < 3600 ? [s / 60, "minute"] : s < 172800 ? [s / 3600, "hour"] : s < 5184000 ? [s / 86400, "day"] : [0, ""];
    if (!unit) return day(date);
    const text = Math.floor(n) + " " + unit + (Math.floor(n) === 1 ? "" : "s");
    return ms >= 0 ? text + " ago" : "in " + text;
  };

  const times = (within) => {
    for (const t of all("time[data-time]", within)) {
      const date = new Date(t.dateTime);
      if (isNaN(date)) continue;
      const how = t.dataset.time;
      const text = ({ ago, second, hour, minute }[how] ?? minute)(date);
      if (t.textContent !== text) t.textContent = text;
      t.title = second(date) + " (" + zone + ")";
    }
  };

  // ---- Fields ----

  const localValue = (d) => `${d.getFullYear()}-${two(d.getMonth() + 1)}-${two(d.getDate())}T${two(d.getHours())}:${two(d.getMinutes())}`;

  // The visible field has the reader's time, and a hidden one with its name has UTC.
  const timeFields = (within) => {
    for (const visible of all("input[data-utc]", within)) {
      const sent = make("input", { type: "hidden", name: visible.name });
      visible.removeAttribute("name");
      visible.removeAttribute("data-utc");
      visible.dataset.zoned = sent.name;
      if (visible.value) visible.value = localValue(new Date(visible.value + "Z"));
      visible.defaultValue = visible.value;
      const sync = () => { sent.value = visible.value ? new Date(visible.value).toISOString() : ""; };
      sync();
      visible.addEventListener("input", sync); // runs before a listener of the form, so htmx sends the new value
      visible.addEventListener("change", sync);
      visible.after(sent);
      const note = visible.closest(".field")?.querySelector("[data-zone]");
      if (note) note.textContent = "Your time zone: " + zone;
    }
  };

  const manyFields = (within) => {
    for (const field of all("[data-many]", within)) {
      const lines = () => [...all(".joined", field)];
      const pattern = lines()[0].cloneNode(true);
      const add = (value = "") => {
        const line = pattern.cloneNode(true);
        for (const i of all("input", line)) i.value = "";
        const input = line.querySelector("input");
        input.value = value;
        lines().at(-1).after(line);
        return input;
      };
      field.addLine = add;
      const empty = lines().filter((l) => ![...all("input", l)].some((i) => i.value));
      for (const l of empty.slice(1)) l.remove();
      field.addEventListener("click", (e) => {
        if (e.target.closest("[data-add]")) add().focus();
        const remove = e.target.closest("[data-remove]");
        if (!remove) return;
        const line = remove.closest(".joined");
        const next = line.nextElementSibling?.querySelector("input") ?? line.previousElementSibling?.querySelector("input");
        if (lines().length > 1) line.remove(); else for (const i of all("input", line)) i.value = "";
        (next ?? field.querySelector("input")).focus();
        field.dispatchEvent(new Event("input", { bubbles: true })); // something was entered, for whoever listens to that
      });
      if (field.dataset.many === "pairs") continue;
      field.addEventListener("paste", (e) => {
        const values = (e.clipboardData?.getData("text") ?? "").split(/[\s,;]+/).filter(Boolean);
        if (values.length < 2 || !e.target.matches("input") || e.target.value) return;
        e.preventDefault();
        e.target.value = values[0];
        let last = e.target;
        for (const v of values.slice(1)) last = add(v);
        last.focus();
      });
    }
  };

  // A field that searches on the server. htmx fetches the options; this moves through them and picks one.
  const pickFields = (within) => {
    for (const field of all("[data-pick]", within)) {
      const input = field.querySelector("[role=combobox]"), list = field.querySelector("[role=listbox]");
      const id = field.querySelector("[data-pick-id]"), belongs = field.querySelector("[data-pick-for]");
      const options = () => [...all("[role=option]:not([aria-disabled])", list)];
      const current = () => list.querySelector("[aria-selected=true]");
      const show = (open) => {
        list.hidden = !open;
        input.setAttribute("aria-expanded", String(open));
        if (!open) mark(null);
      };
      const mark = (option) => {
        for (const o of options()) o.setAttribute("aria-selected", String(o === option));
        if (option) { input.setAttribute("aria-activedescendant", option.id); option.scrollIntoView({ block: "nearest" }); } else input.removeAttribute("aria-activedescendant");
      };
      const pick = (option) => {
        input.value = belongs.value = option.dataset.text;
        id.value = option.dataset.id;
        show(false);
        say(option.dataset.text + " is chosen");
        input.dispatchEvent(new Event("picked", { bubbles: true })); // for a filter
      };
      let marked; // stays marked when a later answer arrives, or Enter would send the form instead of choosing
      list.addEventListener("htmx:beforeSwap", () => { marked = current()?.dataset.id; });
      list.addEventListener("htmx:afterSwap", () => {
        [...all("[role=option]", list)].forEach((o, i) => { o.id = list.id + "-" + i; });
        if (document.activeElement !== input) return;
        show(true);
        if (marked) mark(options().find((o) => o.dataset.id === marked));
        const n = options().length;
        say(n === 0 ? "Nothing fits" : n === 1 ? "One fits" : n + " fit");
      });
      input.addEventListener("keydown", (e) => {
        const o = options(), at = o.indexOf(current());
        switch (e.key) {
          case "ArrowDown":
          case "ArrowUp":
            e.preventDefault();
            if (list.hidden) { if (list.childElementCount) show(true); else htmx.trigger(input, "open"); break; }
            if (o.length) mark(o[(at + (e.key === "ArrowDown" ? 1 : at < 0 ? 0 : -1) + o.length) % o.length]);
            break;
          case "Enter":
            if (!list.hidden && current()) { e.preventDefault(); pick(current()); }
            break;
          case "Escape":
            if (!list.hidden) { e.preventDefault(); show(false); }
            break;
        }
      });
      input.addEventListener("input", (e) => {
        if (input.value) return e.stopPropagation(); // half a name is no filter
        id.value = belongs.value = "";
        show(false);
        input.dispatchEvent(new Event("picked", { bubbles: true }));
      });
      input.addEventListener("click", () => { if (list.childElementCount) show(true); else htmx.trigger(input, "open"); });
      input.addEventListener("blur", () => show(false));
      list.addEventListener("pointerdown", (e) => e.preventDefault()); // the field keeps the focus
      list.addEventListener("click", (e) => { const o = e.target.closest("[role=option]:not([aria-disabled])"); if (o) pick(o); });
    }
  };

  // ---- Copying, and secrets that are shown once ----

  const copy = async (button) => {
    const from = button.dataset.copyFrom && document.getElementById(button.dataset.copyFrom);
    const text = from ? from.value : button.dataset.copy;
    try {
      await navigator.clipboard.writeText(text);
      toast("good", "Copied.");
    } catch {
      from?.select();
      toast("bad", from ? "The browser does not allow copying. The text is selected: copy it with the keyboard." : "The browser does not allow copying. Select the text and copy it.");
    }
  };

  const secrets = () => {
    const box = document.querySelector("[data-after]");
    if (!box) return;
    history.replaceState(history.state, "", box.dataset.after); // a reload must not send the form again
    const input = box.querySelector("[data-secret]");
    input?.addEventListener("focus", () => input.select());
    addEventListener("pagehide", () => { if (input) input.value = ""; for (const b of all("[data-copy]", box)) b.remove(); }); // nothing to come back to
  };

  // ---- A form survives a sign-in ----

  // What somebody entered is kept in this tab when a form is sent. The next page throws it away, unless that page says that a sign-in or
  // another try is needed (data-keep). Then the form is filled in again for the same person, within a quarter of an hour.
  const KEPT = "gatehouse.form", KEEP = 15 * 60 * 1000;
  const here = () => location.pathname + location.search;
  const tab = storage("sessionStorage");
  const forget = () => tab?.removeItem(KEPT);
  const write = (kept) => { try { tab?.setItem(KEPT, JSON.stringify(kept)); } catch { forget(); } };
  const nameOf = (form) => form.getAttribute("action") ?? "";

  const keep = (form, wait) => {
    const fields = [];
    for (const [name, value] of new FormData(form)) {
      const secret = name === "_token" || typeof value !== "string" || form.querySelector(`input[type=password][name="${CSS.escape(name)}"]`);
      if (!secret) fields.push([name, value]);
    }
    write({ page: here(), form: nameOf(form), person: root.dataset.person ?? "", at: Date.now(), wait, fields });
  };

  const fill = (form, fields) => {
    const values = new Map();
    for (const [name, value] of fields) values.set(name, [...(values.get(name) ?? []), value]);
    for (const field of all("[data-many]", form)) {
      const name = field.querySelector("input").name;
      const there = [...all("input", field)].filter((i) => i.name === name).length;
      for (let n = there; n < (values.get(name) ?? []).length; n++) field.addLine();
    }
    const used = new Map();
    for (const e of form.elements) {
      const name = e.name || e.dataset.zoned;
      if (!name || name === "_token" || e.type === "submit") continue;
      const v = values.get(name) ?? [];
      if (e.type === "checkbox" || e.type === "radio") { e.checked = v.includes(e.value); continue; }
      const i = e.dataset.zoned ? 0 : used.get(name) ?? 0;
      if (!e.dataset.zoned) used.set(name, i + 1);
      if (e.dataset.zoned) e.value = v[0] ? localValue(new Date(v[0])) : ""; else if (v[i] !== undefined) e.value = v[i];
    }
  };

  const restore = () => {
    let kept;
    try { kept = JSON.parse(tab?.getItem(KEPT) ?? "null"); } catch { /* not ours */ }
    if (!kept) return;
    const person = root.dataset.person;
    if (Date.now() - kept.at > KEEP || person && person !== kept.person) return forget(); // too late, or somebody else
    if (document.querySelector("[data-keep]")) return write({ ...kept, wait: true });
    if (!person) return; // on the way
    forget();
    if (!kept.wait || kept.page !== here()) return;
    const form = [...all("form[method=post]")].find((f) => nameOf(f) === kept.form && !("forget" in f.dataset));
    if (!form) return;
    if ("draft" in form.dataset) { // only the server can draw what was entered. This stores nothing
      for (const e of [...form.elements]) if (e.name !== "_token") e.removeAttribute("name");
      for (const [name, value] of [...kept.fields.filter(([n]) => n !== "do"), ["do", "restored"]]) form.append(make("input", { type: "hidden", name, value }));
      return form.submit();
    }
    fill(form, kept.fields);
    form.closest("dialog")?.showModal();
    form.querySelector("button[type=submit], button:not([type])")?.focus();
    toast("good", "What you entered is back. Check it and send it again.");
  };

  // ---- Parts of pages ----

  const enhance = (within) => { times(within); timeFields(within); manyFields(within); pickFields(within); };

  let loading = 0, timer;
  const busy = (by) => {
    loading = Math.max(0, loading + by);
    clearTimeout(timer);
    if (loading) timer = setTimeout(() => root.classList.add("loading"), 150); else root.classList.remove("loading");
  };

  // What the server says about a request that failed. The page of an error has its message, and a link when signing in helps.
  const failed = (e) => {
    const page = new DOMParser().parseFromString(e.detail.xhr?.responseText ?? "", "text/html");
    const text = page.querySelector("[data-message]")?.textContent ?? "This did not work. Try again in a moment.";
    let link = page.querySelector("[data-signin]");
    if (link) {
      link = make("a", { href: link.getAttribute("href") }, "Sign in again");
      link.addEventListener("click", () => {
        const changed = [...all("form[method=post]")].find((f) => [...f.elements].some((x) => x.type === "checkbox" || x.type === "radio"
          ? x.checked !== x.defaultChecked : x.tagName !== "SELECT" && x.type !== "hidden" && "defaultValue" in x && x.value !== x.defaultValue));
        if (changed) keep(changed, true);
      });
    }
    toast("bad", text, link);
  };

  const listen = () => {
    const on = (name, f) => document.body.addEventListener(name, f);
    on("htmx:configRequest", (e) => {
      const { formData, elt } = e.detail;
      if (elt.matches("[role=combobox]")) { // the address of a search is the same for every field
        for (const name of [...formData.keys()]) formData.delete(name);
        formData.set("q", elt.value);
      }
      const long = e.detail.target?.dataset.long; // a proxy in front of us may refuse a long address, so something that is checked while typing has an end
      if (long && String(new URLSearchParams([...formData])).length > 6000) {
        e.detail.target.textContent = long;
        return e.preventDefault();
      }
      if (!("all" in elt.dataset)) for (const [name, value] of [...formData]) if (value === "") formData.delete(name); // short addresses
    });
    const quiet = (e) => "poll" in e.detail.elt.dataset; // a page that asks by itself says nothing about it
    on("htmx:beforeRequest", (e) => {
      if (quiet(e)) return document.hidden || paused ? e.preventDefault() : undefined;
      busy(1);
      e.detail.target?.setAttribute("aria-busy", "true");
    });
    on("htmx:afterRequest", (e) => { if (quiet(e)) return; busy(-1); e.detail.target?.removeAttribute("aria-busy"); });
    const stopped = (e) => { if (quiet(e)) pause(true); }; // one message is enough
    on("htmx:responseError", (e) => { stopped(e); failed(e); });
    on("htmx:sendError", (e) => { stopped(e); toast("bad", "Gatehouse cannot be reached. Check your connection and try again."); });
    on("htmx:timeout", (e) => { stopped(e); toast("bad", "This took too long. Try again in a moment."); });
    on("htmx:beforeSwap", (e) => { // a filter with a mistake is refused, and the list of that answer says why
      const { xhr, target, requestConfig } = e.detail;
      if (xhr.status !== 400 || !requestConfig.elt.matches("form.filter") || !target.matches(".list")) return;
      if (new DOMParser().parseFromString(xhr.responseText, "text/html").querySelector(".list [data-wrong]")) { e.detail.shouldSwap = true; e.detail.isError = false; }
    });
    on("htmx:oobAfterSwap", (e) => {
      const { target } = e.detail;
      enhance(target);
      const most = Number(target.closest("[data-most]")?.dataset.most);
      if (most) for (const row of [...target.children].slice(most)) row.remove(); // a list that grows by itself has an end
    });
    on("htmx:afterSwap", (e) => {
      const { target, elt } = e.detail;
      const part = target.id ? document.getElementById(target.id) ?? target : target; // the old one is out of the page
      enhance(part);
      if (!part.matches(".list")) return;
      if ("poll" in (e.detail.requestConfig?.elt.dataset ?? {})) { // nobody asked for it, so the focus stays, and only the end is worth a word
        if (!part.querySelector("[data-poll]")) say(part.querySelector(".title")?.textContent ?? "");
        return;
      }
      const rows = all("tbody tr", part).length;
      say(part.querySelector("[data-wrong]")?.textContent ?? part.getAttribute("aria-label") + ": " + (rows === 1 ? "one row" : rows + " rows"));
      if (!elt.closest?.(".pager") && document.activeElement !== document.body) return;
      if (elt.matches?.("form")) return;
      part.focus({ preventScroll: true });
      if (part.getBoundingClientRect().top < 0) part.scrollIntoView();
    });
  };

  // ---- Pages that ask by themselves ----

  // An element with data-poll asks again and again, see its hx-trigger. It waits while nobody looks at the tab, and while somebody has
  // stopped it with a button that has data-pause.
  let paused = false;
  const pause = (on) => {
    paused = on;
    for (const b of all("[data-pause]")) {
      b.querySelector("span").textContent = on ? b.dataset.resume : b.dataset.pause;
    }
  };

  // ---- The page ----

  document.addEventListener("click", (e) => {
    const b = e.target.closest?.("button");
    if (!b) return;
    if (b.dataset.pause !== undefined) pause(!paused);
    if (b.dataset.themeChoice !== undefined) {
      const choice = b.dataset.themeChoice;
      try { if (choice) storage("localStorage")?.setItem(THEME, choice); else storage("localStorage")?.removeItem(THEME); } catch { /* for this page only */ }
      theme(choice);
    }
    if (b.dataset.copy !== undefined || b.dataset.copyFrom) copy(b);
    if (!("commandForElement" in b) && b.getAttribute("commandfor")) { // a browser that does not open dialogs by itself
      const dialog = document.getElementById(b.getAttribute("commandfor"));
      if (b.getAttribute("command") === "close") dialog?.close(); else dialog?.showModal();
    }
  });

  // A form is sent once, however often somebody clicks. Its button shows that something happens.
  document.addEventListener("submit", (e) => {
    const form = e.target;
    if (e.defaultPrevented || form.method !== "post") return;
    if ("sent" in form.dataset) return e.preventDefault();
    if ("download" in form.dataset) return; // the page stays as it is, and the file can be wanted again
    form.dataset.sent = "";
    e.submitter?.setAttribute("aria-busy", "true");
    busy(1);
    if ("forget" in form.dataset) forget(); else keep(form, false);
  });
  // See Stopped. The form has been sent, so its buttons would only lead to an error.
  document.addEventListener("securitypolicyviolation", (e) => {
    if (e.effectiveDirective !== "form-action") return;
    busy(-loading);
    for (const s of all("[data-stopped]")) {
      for (const f of all("form[data-sent]")) f.hidden = true;
      s.hidden = false;
      s.focus();
    }
  });
  addEventListener("pageshow", () => {
    busy(-loading);
    for (const f of all("form[data-sent]")) { delete f.dataset.sent; for (const b of all("[aria-busy]", f)) b.removeAttribute("aria-busy"); }
  });

  document.addEventListener("DOMContentLoaded", () => {
    theme(chosenTheme());
    enhance(document);
    listen();
    secrets();
    for (const t of all("[data-toast]")) { tend(t); say(t.querySelector("p").textContent); }
    for (const t of all(".tabs [aria-current]")) { // on a phone it can lie outside of the strip
      const strip = t.closest(".tabs"), over = t.getBoundingClientRect().right - strip.getBoundingClientRect().right;
      if (over > 0) strip.scrollLeft += over;
    }
    document.querySelector("[data-focus]")?.focus();
    restore();
    setInterval(() => times(document), 30000);

    // The numbers of the column under the pointer.
    for (const chart of all("[data-chart]")) {
      const readout = chart.querySelector("[data-readout]"), total = readout.textContent;
      for (const t of all("title", chart)) t.remove(); // the line below says the same in the reader's time
      chart.addEventListener("pointerover", (e) => {
        const c = e.target.closest?.(".column");
        readout.textContent = c ? minute(new Date(c.dataset.at)) + ": " + c.dataset.words : total;
      });
      chart.addEventListener("pointerleave", () => { readout.textContent = total; });
    }
  });
})();
