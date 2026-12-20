// WebSockets only: no negotiate round trip and no long-polling fallback, so a circuit never needs sticky sessions.
Blazor.start({
  circuit: {
    configureSignalR: builder => builder.withUrl("_blazor", { skipNegotiation: true, transport: 1 })
  }
});

window.netiTheme = {
  save(name, value) {
    const secure = location.protocol === "https:" ? "; secure" : "";
    document.cookie = value
      ? `${name}=${value}; path=/admin; max-age=31536000; samesite=lax${secure}`
      : `${name}=; path=/admin; max-age=0; samesite=lax${secure}`;
  }
};

window.netiRows = {
  attach(list) {
    this.list = list;
    if (!this.global) {
      this.global = true;
      document.addEventListener("keydown", e => {
        const current = this.list;
        if ((e.key !== "j" && e.key !== "k") || e.ctrlKey || e.metaKey || e.altKey || !current?.isConnected || current.contains(e.target)
          || e.target.closest("input, textarea, select, [contenteditable], [role=combobox], [role=menu]") || document.querySelector(".mud-dialog-container")) {
          return;
        }
        const rows = [...current.querySelectorAll(".neti-row-open, .neti-row-link, .neti-approval-card")].filter(row => row.offsetParent !== null);
        const first = e.key === "j" ? rows[0] : rows[rows.length - 1];
        if (first) {
          first.focus();
          e.preventDefault();
        }
      });
    }
    list.addEventListener("keydown", e => {
      if ((e.key !== "j" && e.key !== "k") || e.target.closest("input, textarea, [contenteditable]")) {
        return;
      }
      const rows = [...list.querySelectorAll(".neti-row-open, .neti-row-link, .neti-approval-card")].filter(row => row.offsetParent !== null);
      const at = rows.indexOf(document.activeElement);
      const next = rows[Math.max(0, Math.min(rows.length - 1, at + (e.key === "j" ? 1 : -1)))];
      if (next) {
        next.focus();
        e.preventDefault();
      }
    });
  },
  focusAt(list, index, tries = 40) {
    if (document.querySelector(".mud-dialog-container") && tries > 0) {
      setTimeout(() => this.focusAt(list, index, tries - 1), 50);
      return;
    }
    const rows = [...list.querySelectorAll(".neti-row-open, .neti-row-link, .neti-approval-card")].filter(row => row.offsetParent !== null);
    rows[Math.max(0, Math.min(rows.length - 1, index))]?.focus();
  }
};

window.netiDialogs = {
  saved: [],
  remember() {
    const dialogs = document.querySelectorAll(".mud-dialog-container");
    const opener = document.activeElement;
    const inside = dialogs.length > 0 && dialogs[dialogs.length - 1].contains(opener);
    this.saved.push({ element: inside || opener === document.body ? null : opener, open: dialogs.length });
  },
  restore(tries = 40) {
    const entry = this.saved[this.saved.length - 1];
    if (!entry) {
      return;
    }
    if (document.querySelectorAll(".mud-dialog-container").length >= entry.open && tries > 0) {
      setTimeout(() => this.restore(tries - 1), 50);
      return;
    }
    this.saved.pop();
    if (entry.element?.isConnected) {
      entry.element.focus();
    }
  },
  focusWhenClear(selector, tries = 40) {
    if (document.querySelector(".mud-dialog-container, .mud-popover-open") && tries > 0) {
      setTimeout(() => this.focusWhenClear(selector, tries - 1), 50);
      return;
    }
    document.querySelector(selector)?.focus();
  },
  showSection(id, tries = 20) {
    const section = document.getElementById(id);
    if (section) {
      section.scrollIntoView({ block: "start" });
      section.focus({ preventScroll: true });
    } else if (tries > 0) {
      setTimeout(() => this.showSection(id, tries - 1), 50);
    }
  },
  returnFocus(id, tries = 40) {
    const visible = el => el && el.offsetParent !== null;
    if (document.querySelector(".mud-dialog-container") && tries > 0) {
      setTimeout(() => this.returnFocus(id, tries - 1), 50);
      return;
    }
    const row = [...document.querySelectorAll(`[data-approval="${CSS.escape(id)}"]`)].find(visible);
    if (row) {
      row.focus();
      return;
    }
    if (tries > 0) {
      setTimeout(() => this.returnFocus(id, tries - 1), 50);
      return;
    }
    const fallback = [...document.querySelectorAll("[data-approval]")].find(visible) ?? document.querySelector("main h1");
    if (fallback?.tagName === "H1") {
      fallback.tabIndex = -1;
    }
    fallback?.focus();
  },
  focusFirstError(tries = 20) {
    const field = document.querySelector(".mud-dialog .mud-input-error input, .mud-dialog .mud-input-error textarea");
    if (field) {
      field.focus();
    } else if (tries > 0) {
      setTimeout(() => this.focusFirstError(tries - 1), 25);
    }
  }
};

window.netiFocus = id => document.getElementById(id)?.focus();
