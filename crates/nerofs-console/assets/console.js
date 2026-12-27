// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Mohamed-DN and NeroFS contributors
// Additional permission under AGPL-3.0 section 7: NeroFS Plugin Exception 1.0 (LICENSE-EXCEPTION.md)

// Marks a load that no person asked for: it does not keep somebody signed in.
const mark = "?look";
if (location.search === mark) history.replaceState(null, "", location.pathname);

// Keeps an open page true. Every page works without this file; pages with a form are left alone.
if ("live" in document.body.dataset) {
  const every = 30_000;
  const stale = document.getElementById("stale");
  let before;
  const look = async () => {
    if (document.hidden) return;
    let now;
    try {
      const answer = await fetch("/pulse", { cache: "no-store", redirect: "error", signal: AbortSignal.timeout(15_000) });
      now = `${answer.status} ${await answer.text()}`;
    } catch {
      stale.hidden = false;
      return;
    }
    stale.hidden = true;
    if (before !== undefined && now !== before) {
      history.replaceState(null, "", mark);
      location.reload();
    }
    before = now;
  };
  look();
  setInterval(look, every);
  document.addEventListener("visibilitychange", look);
}

// The code of an invitation comes after the # of its link, which no server sees. It goes into the field and out of the
// address, so that it stays in no history.
const invitation = document.querySelector("[data-from-link]");
if (invitation && location.hash) {
  const code = location.hash.slice(1);
  history.replaceState(null, "", location.pathname + location.search);
  if (/^[A-Za-z0-9-]{1,40}$/.test(code)) invitation.value = code;
}

// Asks before a change is lost. A form says of each part what it was (`data-was`); without this file only the question
// is missing.
const kept = [...document.querySelectorAll("form[data-keep]")];
if (kept.length) {
  // As the server reads it: the last field of a part that is filled in counts.
  const value = (part) => [...part.querySelectorAll("input, select")]
    .filter((field) => field.type !== "radio" || field.checked)
    .map((field) => field.value.trim())
    .findLast(Boolean) ?? "";
  const changed = (form) => [...form.querySelectorAll("[data-what]")]
    .filter((part) => value(part) !== part.dataset.was)
    .map((part) => part.dataset.what);
  const dialog = document.querySelector("dialog.leave");
  let leaving = false;
  let go;
  const warn = (e) => e.preventDefault();
  const look = () => {
    for (const form of kept) {
      const line = form.querySelector(".unsaved");
      if (!line) continue;
      const what = changed(form).join(", ");
      const text = what && `${line.dataset.says} ${what}`;
      if (line.textContent !== text) line.textContent = text;
      form.querySelector(":scope > button[type=submit]").disabled = !what;
    }
    const open = !leaving && kept.some((form) => changed(form).length);
    window[open ? "addEventListener" : "removeEventListener"]("beforeunload", warn);
    return open;
  };
  const ask = (e, then) => {
    if (e.defaultPrevented || !look()) return;
    e.preventDefault();
    go = then;
    dialog.showModal();
  };
  for (const button of dialog.querySelectorAll("button")) {
    button.addEventListener("click", () => {
      dialog.close();
      if (button.value !== "go") return;
      leaving = true;
      look();
      go();
    });
  }
  document.addEventListener("input", look);
  document.addEventListener("click", (e) => {
    const link = e.target.closest("a[href]");
    const here = !link || link.target || link.getAttribute("href").startsWith("#");
    if (here || e.button || e.ctrlKey || e.metaKey || e.shiftKey || e.altKey) return;
    ask(e, () => { location.href = link.href; });
  });
  document.addEventListener("submit", (e) => {
    if (changed(e.target).length && kept.includes(e.target)) {
      leaving = true;
      look();
    } else {
      ask(e, () => e.target.requestSubmit(e.submitter));
    }
  });
  // The browser can show a page again as it was left, and fill in what was typed.
  window.addEventListener("pageshow", () => {
    leaving = false;
    look();
  });
}

// A button that copies what stands before it, only where the browser can. Its words come from the page.
if (navigator.clipboard) {
  const { copyWord, copiedWord } = document.body.dataset;
  // A screen reader hears what is put in here; it has to be in the page before.
  const said = document.createElement("span");
  said.className = "hidden";
  said.setAttribute("role", "status");
  document.body.append(said);
  for (const what of document.querySelectorAll("[data-copy]")) {
    const button = document.createElement("button");
    button.type = "button";
    button.className = "copy";
    button.textContent = copyWord;
    button.setAttribute("aria-label", `${copyWord}: ${what.textContent}`);
    let back;
    button.addEventListener("click", async () => {
      try {
        await navigator.clipboard.writeText(what.textContent);
      } catch {
        return;
      }
      button.textContent = said.textContent = copiedWord;
      clearTimeout(back);
      back = setTimeout(() => {
        button.textContent = copyWord;
        said.textContent = "";
      }, 2000);
    });
    // Beside a command in a block, not inside it.
    (what.closest("pre") ?? what).after(button);
  }
}

// The browser opens a bubble by a tap or a key, and closes it with Escape or a tap elsewhere. This adds the mouse
// that rests on the "i" and the focus of the keyboard.
for (const i of document.querySelectorAll("button.i")) {
  const bubble = i.popoverTargetElement;
  if (!bubble) break;
  const open = () => bubble.matches(":popover-open") || bubble.showPopover({ source: i });
  const leave = () => setTimeout(() => {
    if (![i, bubble].some((e) => e.matches(":hover")) && document.activeElement !== i) bubble.hidePopover();
  }, 150);
  i.addEventListener("pointerenter", (e) => { if (e.pointerType === "mouse") open(); });
  for (const e of [i, bubble]) e.addEventListener("pointerleave", leave);
  i.addEventListener("focus", () => { if (i.matches(":focus-visible")) open(); });
  i.addEventListener("blur", leave);
  // The mouse has opened it already.
  i.addEventListener("click", (e) => { if (e.pointerType === "mouse") { e.preventDefault(); open(); } });
}
