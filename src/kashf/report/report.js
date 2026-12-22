"use strict";
(() => {
  const root = document.documentElement;
  const $ = (id) => document.getElementById(id);
  const save = (k, v) => { try { localStorage.setItem(k, v); } catch { /* a file page may refuse storage */ } };
  const load = (k) => { try { return localStorage.getItem(k); } catch { return null; } };

  const setLang = (l) => {
    root.lang = l;
    root.dir = l === "ar" ? "rtl" : "ltr";
    $("lang").textContent = l === "ar" ? "English" : "العربية";
    $("lang").lang = l === "ar" ? "en" : "ar";
  };
  const setTheme = (t) => { root.dataset.theme = t; };
  setLang(root.lang);
  setTheme(load("kashf-theme") || (matchMedia("(prefers-color-scheme: dark)").matches ? "dark" : "light"));
  $("lang").addEventListener("click", () => setLang(root.lang === "ar" ? "en" : "ar"));
  $("theme").addEventListener("click", () => {
    const t = root.dataset.theme === "dark" ? "light" : "dark";
    setTheme(t);
    save("kashf-theme", t);
  });

  const tabs = [...document.querySelectorAll("[role=tab]")];
  const pick = (tab) => tabs.forEach((t) => {
    const on = t === tab;
    t.setAttribute("aria-selected", String(on));
    t.tabIndex = on ? 0 : -1;
    $(t.getAttribute("aria-controls")).hidden = !on;
  });
  tabs.forEach((t, i) => {
    t.addEventListener("click", () => pick(t));
    t.addEventListener("keydown", (e) => {
      const step = { ArrowRight: 1, ArrowLeft: -1 }[e.key];
      if (!step) return;
      const next = tabs[(i + step * (root.dir === "rtl" ? -1 : 1) + tabs.length) % tabs.length];
      pick(next);
      next.focus();
    });
  });

  document.querySelectorAll(".box").forEach((box) => {
    const out = box.querySelector("output");
    const show = (e) => { const t = e.target.closest("[data-f]"); if (t) out.textContent = t.dataset.f; };
    box.addEventListener("pointerover", show);
    box.addEventListener("focusin", show);
    box.addEventListener("click", (e) => {
      const a = e.target.closest("a.tile");
      const card = a && $(a.hash.slice(1));
      if (card) card.open = true;
    });
  });
})();
