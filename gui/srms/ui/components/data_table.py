"""Sortable, read-only Treeview data table."""
from tkinter import ttk


class DataTable(ttk.Frame):
    def __init__(self, parent):
        super().__init__(parent)
        self.tree = ttk.Treeview(self, show="headings", selectmode="browse")
        vs = ttk.Scrollbar(self, orient="vertical", command=self.tree.yview)
        hs = ttk.Scrollbar(self, orient="horizontal", command=self.tree.xview)
        self.tree.configure(yscrollcommand=vs.set, xscrollcommand=hs.set)
        self.tree.grid(row=0, column=0, sticky="nsew")
        vs.grid(row=0, column=1, sticky="ns")
        hs.grid(row=1, column=0, sticky="ew")
        self.rowconfigure(0, weight=1)
        self.columnconfigure(0, weight=1)

        self.columns = []
        self.rows = []
        self._view = []
        self._sort_rev = {}

    def load(self, columns, rows) -> None:
        self.columns = list(columns)
        self.rows = [tuple(r) for r in rows]
        self.tree["columns"] = self.columns
        for col in self.columns:
            self.tree.heading(col, text=col.replace("_", " "), command=lambda c=col: self._sort(c))
            self.tree.column(col, width=max(95, min(260, len(col) * 11)), anchor="w", stretch=True)
        self._fill(self.rows)

    def _fill(self, rows) -> None:
        self.tree.delete(*self.tree.get_children())
        for idx, row in enumerate(rows):
            self.tree.insert("", "end", iid=str(idx), values=["" if v is None else v for v in row])
        self._view = list(rows)

    def _sort(self, col: str) -> None:
        idx = self.columns.index(col)
        rev = self._sort_rev.get(col, False)

        def key(row):
            val = row[idx]
            return (val is None, isinstance(val, str), val if not isinstance(val, str) else val.lower())

        try:
            rows = sorted(self.rows, key=key, reverse=rev)
        except TypeError:
            rows = sorted(self.rows, key=lambda r: str(r[idx]), reverse=rev)
        self._sort_rev[col] = not rev
        self.rows = rows
        self._fill(rows)

    def selected(self):
        sel = self.tree.selection()
        if not sel:
            return None
        return dict(zip(self.columns, self._view[int(sel[0])]))

    def clear(self) -> None:
        self.tree.delete(*self.tree.get_children())
        self.rows = []
        self._view = []
