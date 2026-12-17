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
    list.addEventListener("keydown", e => {
      if ((e.key !== "j" && e.key !== "k") || e.target.closest("input, textarea, [contenteditable]")) {
        return;
      }
      const rows = [...list.querySelectorAll(".neti-row-open")];
      const at = rows.indexOf(document.activeElement);
      const next = rows[Math.max(0, Math.min(rows.length - 1, at + (e.key === "j" ? 1 : -1)))];
      if (next) {
        next.focus();
        e.preventDefault();
      }
    });
  },
  focusAt(list, index) {
    const rows = list.querySelectorAll(".neti-row-open");
    rows[Math.max(0, Math.min(rows.length - 1, index))]?.focus();
  }
};

window.netiDialogs = {
  focusFirstError(tries = 20) {
    const field = document.querySelector(".mud-dialog .mud-input-error input, .mud-dialog .mud-input-error textarea");
    if (field) {
      field.focus();
    } else if (tries > 0) {
      setTimeout(() => this.focusFirstError(tries - 1), 25);
    }
  }
};
