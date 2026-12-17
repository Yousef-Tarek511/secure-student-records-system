"""SRMS Desktop Application entry point."""
import sys
import tkinter as tk
from tkinter import messagebox

from srms.core import config


def main() -> int:
    root = tk.Tk()
    try:
        cfg = config.load()
    except config.ConfigError as exc:
        root.withdraw()
        messagebox.showerror("Configuration Required", str(exc))
        return 1

    try:
        import pyodbc  # noqa: F401
    except ImportError:
        root.withdraw()
        messagebox.showerror(
            "Missing Dependency",
            "pyodbc is not installed.\nRun:  pip install -r requirements.txt",
        )
        return 1

    from srms.ui.app import App

    App(root, cfg)
    root.mainloop()
    return 0


if __name__ == "__main__":
    sys.exit(main())
