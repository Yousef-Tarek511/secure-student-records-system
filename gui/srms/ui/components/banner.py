"""Classification badge & live Flow Control feedback banner."""
import tkinter as tk
from tkinter import ttk

from srms.core.session import CLASS_COLORS


class ClassBanner(ttk.Frame):
    def __init__(self, parent, level: int, prefix: str = "CLASSIFICATION"):
        super().__init__(parent)
        self._prefix = prefix
        self._badge = tk.Label(self, font=("Segoe UI", 9, "bold"))
        self._badge.pack(side="left")
        self._notice = tk.Label(self, font=("Segoe UI", 9, "italic"))
        self._notice.pack(side="left", padx=(6, 0))
        self._flash_after = None
        self._default_notice = ""
        self._default_color = "#444"
        self.set_level(level)

    def set_level(self, level: int, extra_label: str = "") -> None:
        color, name = CLASS_COLORS.get(level, ("#444", "?"))
        suffix = f" ({extra_label})" if extra_label else ""
        self._badge.config(text=f"  {self._prefix}: {name}{suffix}  ", bg=color, fg="white")
        self._default_color = color
        if level >= 2:
            self._default_notice = "Copy, paste, export, and print are disabled on this panel."
        else:
            self._default_notice = ""
        self._notice.config(text=self._default_notice, fg=color)

    def flash_block(self, message: str) -> None:
        """Display immediate visual feedback when Flow Control blocks copy/export."""
        if self._flash_after is not None:
            try:
                self.after_cancel(self._flash_after)
            except Exception:
                pass
        self._notice.config(text=f"[BLOCKED] {message}", fg="#b3261e")
        self._flash_after = self.after(
            3500,
            lambda: self._notice.config(text=self._default_notice, fg=self._default_color),
        )
