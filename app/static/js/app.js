/* SecureVault front-end behaviour. No inline scripts are used (strict CSP). */
(function () {
  "use strict";

  const $ = (sel, root = document) => root.querySelector(sel);
  const $$ = (sel, root = document) => Array.from(root.querySelectorAll(sel));
  const csrfToken = () => ($('meta[name="csrf-token"]') || {}).content || "";

  /* ---------- Sidebar (mobile) ---------- */
  const sidebar = $(".sv-sidebar");
  const backdrop = $(".sv-backdrop");
  $$("[data-sv-toggle-sidebar]").forEach((btn) =>
    btn.addEventListener("click", () => {
      sidebar && sidebar.classList.toggle("open");
      backdrop && backdrop.classList.toggle("open");
    })
  );
  backdrop && backdrop.addEventListener("click", () => {
    sidebar.classList.remove("open");
    backdrop.classList.remove("open");
  });

  /* ---------- Toasts (flash messages) ---------- */
  const icons = { success: "bi-check-circle-fill text-green", danger: "bi-x-octagon-fill text-red", warning: "bi-exclamation-triangle-fill text-amber", info: "bi-info-circle-fill text-cyan" };
  function toast(message, category = "info") {
    const container = $(".toast-container");
    if (!container || !window.bootstrap) return;
    if (category === "error") category = "danger";
    if (category === "message") category = "info";
    const el = document.createElement("div");
    el.className = `toast toast-${category}`;
    el.setAttribute("role", "alert");
    el.innerHTML = `<div class="d-flex align-items-start gap-2 p-3"><i class="bi ${icons[category] || icons.info} fs-5"></i><div class="flex-grow-1 small"></div><button type="button" class="btn-close btn-close-sm ms-2" data-bs-dismiss="toast" aria-label="Close"></button></div>`;
    el.querySelector(".flex-grow-1").textContent = message;
    container.appendChild(el);
    const t = new bootstrap.Toast(el, { delay: category === "danger" ? 8000 : 5000 });
    el.addEventListener("hidden.bs.toast", () => el.remove());
    t.show();
  }
  window.svToast = toast;
  const flashData = $("#flash-data");
  if (flashData) {
    try { JSON.parse(flashData.textContent).forEach(([cat, msg]) => toast(msg, cat)); } catch (e) { /* ignore */ }
  }

  /* ---------- Tooltips ---------- */
  if (window.bootstrap) $$('[data-bs-toggle="tooltip"]').forEach((el) => new bootstrap.Tooltip(el));

  /* ---------- Widths from data attributes (avoids inline styles under CSP) ---------- */
  $$("[data-width]").forEach((el) => { el.style.width = `${Math.max(0, Math.min(100, +el.dataset.width))}%`; });

  /* ---------- Loading overlay ---------- */
  const overlay = $(".loading-overlay");
  function showLoading(text) {
    if (!overlay) return;
    const label = $(".loading-text", overlay);
    if (label) label.textContent = text || "Working…";
    overlay.classList.add("show");
  }
  window.addEventListener("pageshow", () => overlay && overlay.classList.remove("show"));

  /* ---------- Confirm dialogs ---------- */
  const confirmModalEl = $("#confirmModal");
  let pendingForm = null;
  if (confirmModalEl && window.bootstrap) {
    const modal = new bootstrap.Modal(confirmModalEl);
    $$("form[data-confirm]").forEach((form) => {
      form.addEventListener("submit", (ev) => {
        if (form.dataset.confirmed === "1") return;
        ev.preventDefault();
        pendingForm = form;
        $(".confirm-title", confirmModalEl).textContent = form.dataset.confirmTitle || "Please confirm";
        $(".confirm-body", confirmModalEl).textContent = form.dataset.confirm;
        const okBtn = $(".confirm-ok", confirmModalEl);
        okBtn.textContent = form.dataset.confirmButton || "Confirm";
        okBtn.className = `btn confirm-ok ${form.dataset.confirmDanger ? "btn-danger-soft" : "btn-primary"}`;
        modal.show();
      });
    });
    $(".confirm-ok", confirmModalEl).addEventListener("click", () => {
      if (!pendingForm) return;
      pendingForm.dataset.confirmed = "1";
      modal.hide();
      if (pendingForm.dataset.loading) showLoading(pendingForm.dataset.loading);
      pendingForm.requestSubmit ? pendingForm.requestSubmit() : pendingForm.submit();
    });
  }

  /* Forms that show a spinner / overlay while the server works */
  $$("form[data-loading]").forEach((form) => {
    form.addEventListener("submit", (ev) => {
      if (ev.defaultPrevented) return;
      if (form.dataset.confirm && form.dataset.confirmed !== "1") return;
      const btn = form.querySelector('[type="submit"]');
      if (btn && !btn.dataset.noSpin) {
        btn.disabled = true;
        btn.dataset.original = btn.innerHTML;
        btn.innerHTML = `<span class="spinner-border me-2" role="status"></span>${form.dataset.loading}`;
      }
      if (form.dataset.overlay) showLoading(form.dataset.loading);
      // file downloads don't navigate away; restore the button afterwards
      if (form.dataset.download) setTimeout(() => {
        if (btn) { btn.disabled = false; btn.innerHTML = btn.dataset.original; }
        overlay && overlay.classList.remove("show");
        form.dataset.confirmed = "";
      }, 1800);
    });
  });

  /* ---------- Copy to clipboard ---------- */
  $$("[data-copy]").forEach((btn) =>
    btn.addEventListener("click", async () => {
      try { await navigator.clipboard.writeText(btn.dataset.copy); toast("Copied to clipboard", "success"); }
      catch (e) { toast("Copy failed — select and copy manually", "warning"); }
    })
  );

  /* ---------- Password visibility + strength ---------- */
  $$("[data-toggle-password]").forEach((btn) =>
    btn.addEventListener("click", () => {
      const input = document.getElementById(btn.dataset.togglePassword);
      if (!input) return;
      input.type = input.type === "password" ? "text" : "password";
      btn.querySelector("i").className = input.type === "password" ? "bi bi-eye" : "bi bi-eye-slash";
    })
  );

  const COMMON = ["password", "123456", "qwerty", "letmein", "admin", "welcome", "iloveyou", "monkey", "dragon", "securevault"];
  function scorePassword(pw, username) {
    const checks = {
      length: pw.length >= 10,
      lower: /[a-z]/.test(pw),
      upper: /[A-Z]/.test(pw),
      digit: /\d/.test(pw),
      symbol: /[^A-Za-z0-9]/.test(pw),
      notCommon: pw.length > 0 && !COMMON.some((c) => pw.toLowerCase().includes(c)) && !(username && username.length >= 3 && pw.toLowerCase().includes(username.toLowerCase())),
    };
    let score = 0;
    if (pw.length >= 10) score += 1;
    if (pw.length >= 14) score += 1;
    if (pw.length >= 18) score += 1;
    score += ["lower", "upper", "digit", "symbol"].filter((k) => checks[k]).length;
    if (!checks.notCommon) score = Math.min(score, 2);
    if (/(.)\1{2,}/.test(pw)) score -= 1;
    return { checks, score: Math.max(0, Math.min(7, score)) };
  }
  $$("[data-strength]").forEach((input) => {
    const wrap = document.getElementById(input.dataset.strength);
    if (!wrap) return;
    const bar = $(".strength-bar", wrap);
    const label = $(".strength-label", wrap);
    const userInput = $("#username");
    const update = () => {
      const { checks, score } = scorePassword(input.value, userInput ? userInput.value : "");
      const levels = [
        [0, "Very weak", "#f87171"], [2, "Weak", "#fb923c"], [4, "Fair", "#fbbf24"],
        [5, "Strong", "#34d399"], [6, "Very strong", "#22d3ee"],
      ];
      let lvl = levels[0];
      levels.forEach((l) => { if (score >= l[0]) lvl = l; });
      bar.style.width = input.value ? `${Math.max(8, (score / 7) * 100)}%` : "0";
      bar.style.background = lvl[2];
      label.textContent = input.value ? `Strength: ${lvl[1]}` : "Enter a password";
      $$("[data-req]", wrap).forEach((li) => {
        const met = !!checks[li.dataset.req];
        li.classList.toggle("met", met);
        li.querySelector("i").className = met ? "bi bi-check-circle-fill" : "bi bi-circle";
      });
    };
    input.addEventListener("input", update);
    userInput && userInput.addEventListener("input", update);
    update();
  });

  /* ---------- Upload drop zone ---------- */
  $$(".dropzone").forEach((zone) => {
    const input = $("input[type=file]", zone);
    const nameEl = $(".dz-filename", zone);
    const maxBytes = +(zone.dataset.maxBytes || 0);
    const allowed = (zone.dataset.allowed || "").split(",").filter(Boolean);
    const describe = () => {
      const f = input.files[0];
      if (!f) { nameEl.textContent = ""; return; }
      const ext = f.name.includes(".") ? f.name.split(".").pop().toLowerCase() : "";
      let warn = "";
      if (allowed.length && !allowed.includes(ext)) warn = " — file type not allowed";
      else if (maxBytes && f.size > maxBytes) warn = " — file is too large";
      else if (f.size === 0) warn = " — file is empty";
      nameEl.innerHTML = "";
      const strong = document.createElement("strong");
      strong.textContent = f.name;
      nameEl.appendChild(strong);
      nameEl.appendChild(document.createTextNode(` (${(f.size / 1024).toFixed(1)} KB)${warn}`));
      nameEl.className = `dz-filename mt-3 small ${warn ? "text-red" : "text-cyan"}`;
    };
    zone.addEventListener("click", (e) => { if (e.target !== input) input.click(); });
    input.addEventListener("change", describe);
    ["dragenter", "dragover"].forEach((t) => zone.addEventListener(t, (e) => { e.preventDefault(); zone.classList.add("drag"); }));
    ["dragleave", "drop"].forEach((t) => zone.addEventListener(t, (e) => { e.preventDefault(); zone.classList.remove("drag"); }));
    zone.addEventListener("drop", (e) => { if (e.dataTransfer.files.length) { input.files = e.dataTransfer.files; describe(); } });
  });

  /* ---------- User search autocomplete (sharing) ---------- */
  $$("[data-user-search]").forEach((input) => {
    const list = document.getElementById(input.dataset.userSearch);
    let timer = null, items = [], active = -1;
    const close = () => { list.innerHTML = ""; items = []; active = -1; };
    const render = (users) => {
      close();
      if (!users.length) {
        const li = document.createElement("div");
        li.className = "list-group-item small text-muted";
        li.textContent = "No matching users";
        list.appendChild(li);
        return;
      }
      users.forEach((u) => {
        const li = document.createElement("button");
        li.type = "button";
        li.className = "list-group-item list-group-item-action d-flex align-items-center gap-2";
        li.innerHTML = '<i class="bi bi-person-circle text-cyan"></i><span></span><small class="ms-auto text-dim mono"></small>';
        li.querySelector("span").textContent = u.username;
        li.querySelector("small").textContent = u.fingerprint;
        li.addEventListener("click", () => { input.value = u.username; close(); });
        list.appendChild(li);
        items.push(li);
      });
    };
    input.addEventListener("input", () => {
      clearTimeout(timer);
      const q = input.value.trim();
      if (q.length < 2) { close(); return; }
      timer = setTimeout(async () => {
        try {
          const res = await fetch(`${input.dataset.url}?q=${encodeURIComponent(q)}`, { headers: { Accept: "application/json", "X-CSRFToken": csrfToken() } });
          if (!res.ok) throw new Error();
          render((await res.json()).users || []);
        } catch (e) { close(); }
      }, 220);
    });
    input.addEventListener("keydown", (e) => {
      if (!items.length) return;
      if (e.key === "ArrowDown" || e.key === "ArrowUp") {
        e.preventDefault();
        active = (active + (e.key === "ArrowDown" ? 1 : -1) + items.length) % items.length;
        items.forEach((it, i) => it.classList.toggle("active", i === active));
      } else if (e.key === "Enter" && active >= 0) { e.preventDefault(); items[active].click(); }
      else if (e.key === "Escape") close();
    });
    document.addEventListener("click", (e) => { if (!list.contains(e.target) && e.target !== input) close(); });
  });

  /* ---------- Auto-submit filters ---------- */
  $$("[data-autosubmit]").forEach((el) => el.addEventListener("change", () => el.form && el.form.submit()));
})();
