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
