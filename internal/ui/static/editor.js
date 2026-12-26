// Puts the editor (Ace) in the place of every textarea with data-editor. The textarea stays in the form and always has the same text, because that is
// what is sent. Whoever wants none, or has a browser in which it fails, writes in the textarea.
"use strict";

(() => {
  const root = document.documentElement;
  const CHOICE = "gatehouse.editor";
  const choice = () => { try { return localStorage.getItem(CHOICE); } catch { return null; } }; // a browser can forbid it
  const modes = { python: "ace/mode/python", json: "ace/mode/json", markdown: "ace/mode/markdown" };

  const system = matchMedia("(prefers-color-scheme: dark)");
  const look = () => ({ cssClass: "ace-gatehouse", cssText: "", isDark: root.dataset.theme ? root.dataset.theme === "dark" : system.matches });

  const editors = new Map(); // by the field around the textarea
  const areaOf = (field) => field.querySelector("textarea");

  const notes = (field) => {
    let list = [];
    try { list = JSON.parse(field.dataset.faults || "[]"); } catch { /* nothing to show */ }
    return list.map((x) => ({ row: x.line - 1, column: Math.max(0, (x.column ?? 1) - 1), text: x.text, type: x.warning ? "warning" : "error" }));
  };

  const mount = (field) => {
    const area = areaOf(field), label = field.querySelector("label");
    const box = document.createElement("div");
    box.className = "editor";
    area.after(box);
    const editor = ace.edit(box);
    const session = editor.session;
    session.setUseWorker(false); // it would come from a blob, and the server finds the problems
    session.setMode(modes[field.dataset.editor] ?? "ace/mode/text");
    session.setNewLineMode("unix");
    session.setTabSize(field.dataset.editor === "python" ? 4 : 2);
    session.setUseSoftTabs(true);
    session.setUseWrapMode(field.dataset.editor === "markdown" || innerWidth < 640);
    editor.setTheme(look());
    editor.setOptions({
      showPrintMargin: false, enableKeyboardAccessibility: true, textInputAriaLabel: label.firstChild.textContent.trim(),
      fontFamily: getComputedStyle(area).fontFamily, fontSize: getComputedStyle(area).fontSize, scrollPastEnd: 0,
      minLines: Math.min(area.rows, 12), maxLines: Math.max(12, Math.floor(innerHeight * 0.7 / 20)),
    });
    // These would load a part of the editor that is not here.
    for (const name of ["showSettingsMenu", "openCommandPalette", "openCommandPallete", "gotoline"]) editor.commands.removeCommand(name);
    editor.commands.on("afterExec", () => { // the fields of the search box have no names
      for (const input of editor.searchBox?.element.querySelectorAll("input:not([id])") ?? []) {
        const name = document.createElement("label");
        name.textContent = input.placeholder;
        name.htmlFor = input.id = `${area.id}-${input.closest(".ace_replace_form") ? "replace" : "search"}`;
        input.removeAttribute("placeholder");
        input.before(name);
      }
    });
    editor.setValue(area.value, -1);
    session.getUndoManager().reset();

    // For the keyboard the outside of the editor is one stop, and Enter leads inside.
    const outside = editor.renderer.scroller;
    outside.setAttribute("aria-label", label.firstChild.textContent.trim() + ": press Enter to write, and Escape to leave");
    outside.setAttribute("aria-describedby", [area.getAttribute("aria-describedby"), area.id + "-keys"].filter(Boolean).join(" "));

    let found = notes(field);
    session.setAnnotations(found);
    session.on("change", (change) => {
      area.value = session.getValue();
      area.dispatchEvent(new Event("input", { bubbles: true })); // for whoever keeps the draft
      const lines = change.end.row - change.start.row;
      if (!lines || !found.length) return;
      found = found.map((x) => x.row <= change.start.row ? x : { ...x, row: change.action === "insert" ? x.row + lines : Math.max(change.start.row, x.row - lines) });
      session.setAnnotations(found);
    });

    area.hidden = true;
    field.querySelector("[data-keys]").hidden = false;
    editors.set(field, editor);
    editor.renderer.updateFull(true); // at once, or it has its height one frame later and moves what is below it away from under the pointer
  };

  const unmount = (field) => {
    const editor = editors.get(field);
    if (!editor) return;
    editor.destroy();
    editor.container.remove();
    editors.delete(field);
    areaOf(field).hidden = false;
    field.querySelector("[data-keys]").hidden = true;
  };

  const fields = () => document.querySelectorAll("[data-editor]");
  const label = (button) => { button.hidden = false; button.textContent = choice() === "plain" ? "Use the editor" : "Use a plain text field"; };

  const show = (field) => {
    if (choice() === "plain") unmount(field);
    else if (!editors.has(field)) {
      try { mount(field); } catch (e) { // the textarea does as well
        console.warn("the editor does not work here", e);
        areaOf(field).hidden = false;
      }
    }
  };

  // Places in the text are links: to the field, or to a line of it.
  const go = (field, line, column) => {
    const editor = editors.get(field), area = areaOf(field);
    field.scrollIntoView({ block: "nearest" });
    if (editor) {
      editor.focus();
      if (line) editor.gotoLine(line, Math.max(0, column - 1), false);
      return;
    }
    area.focus();
    if (!line) return;
    const at = area.value.split("\n").slice(0, line - 1).reduce((n, l) => n + l.length + 1, 0) + Math.max(0, column - 1);
    area.setSelectionRange(at, at);
  };

  document.addEventListener("click", (e) => {
    const plain = e.target.closest?.("[data-plain]");
    if (plain) {
      try { if (choice() === "plain") localStorage.removeItem(CHOICE); else localStorage.setItem(CHOICE, "plain"); } catch { return; }
      for (const f of fields()) show(f);
      for (const b of document.querySelectorAll("[data-plain]")) label(b);
      return;
    }
    const link = e.target.closest?.('a[href^="#"], label[for]');
    const id = link?.getAttribute("for") ?? link?.getAttribute("href").slice(1);
    const field = id && document.getElementById(id)?.closest("[data-editor]");
    if (!field) return;
    e.preventDefault();
    go(field, Number(link.dataset.line ?? 0), Number(link.dataset.column ?? 0));
  });

  const colours = () => { for (const editor of editors.values()) editor.setTheme(look()); };
  system.addEventListener("change", colours);
  new MutationObserver(colours).observe(root, { attributes: true, attributeFilter: ["data-theme"] });

  // A browser that comes back to a page puts what was entered into the textarea.
  addEventListener("pageshow", () => {
    for (const [field, editor] of editors) if (editor.getValue() !== areaOf(field).value) editor.setValue(areaOf(field).value, -1);
  });

  document.addEventListener("DOMContentLoaded", () => { // after app.js, which may have filled the form
    if (typeof ace === "undefined") return;
    ace.config.set("useStrictCSP", true); // no style elements: ace.css and editor.css have it all
    ace.config.set("loadWorkerFromBlob", false);
    for (const f of fields()) show(f);
    try { localStorage.getItem(CHOICE); for (const b of document.querySelectorAll("[data-plain]")) label(b); } catch { /* the choice could not be kept */ }
  });
})();
