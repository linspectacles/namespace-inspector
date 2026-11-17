#!/usr/bin/env python3
# -*- coding: utf-8 -*-
# LinSpectacles - Linux Inspection Suite
# Copyright (C) 2026 brunonlinespace
# GPL-3.0-or-later

from __future__ import annotations

from pathlib import Path
from typing import Any

from PyQt6.QtCore import QSettings, Qt, QUrl
from PyQt6.QtGui import QColor, QFont, QKeySequence, QPixmap, QShortcut, QTextCharFormat, QTextCursor
from PyQt6.QtWidgets import (
    QAbstractItemView, QApplication, QButtonGroup, QComboBox, QDialog,
    QDialogButtonBox, QHBoxLayout, QHeaderView, QLabel, QLineEdit, QMainWindow,
    QMessageBox, QPushButton, QRadioButton, QSplitter, QTabWidget, QTableWidget,
    QTableWidgetItem, QTextEdit, QVBoxLayout, QWidget,
)

from ._support import (
    ColumnVisibilityController, MetadataHighlighter, STANDALONE_STYLESHEET,
    apply_metadata_font, export_records_dialog, metadata_font_qss,
)
from .namespace_data import (
    CURRENT_NS, CHILD_NS, DISPLAY_NAMES, NamespaceProvider, NamespaceRecord,
    NamespaceRef, NamespaceSnapshot, ProcessRecord,
)

APPLET_ID = "linspectacles-namespace-inspector"
APPLET_NAME = "Namespace Inspector"
APPLET_VERSION = "0.0.14"
APPLET_AUTHOR = "brunonlinespace"
APPLET_EDITOR = "brunonlinespace"
APPLET_PUBLISHER = "brunonlinespace"
APPLET_ORGANIZATION_ID = "linspectacles"
APPLET_ORGANIZATION_URL = "https://github.com/linspectacles/"
APPLET_REPOSITORY = "https://github.com/linspectacles/namespace-inspector"
INVENTORIES = ("namespaces", "processes")
INVENTORY_TITLES = {"namespaces": "Namespaces", "processes": "Processes"}

COLUMNS = {
    "namespaces": [
        ("type", "Type", 110, "left", True),
        ("namespace_id", "Namespace ID", 145, "right", True),
        ("visible_members", "Visible Members", 120, "right", True),
        ("representative_pid", "Representative PID", 130, "right", False),
        ("representative_process", "Representative Process", 220, "left", True),
        ("representative_uid", "Representative UID", 125, "right", False),
        ("representative_user", "Representative User", 150, "left", False),
        ("namespace_handle", "Namespace Handle", 190, "left", False),
    ],
    "processes": [
        ("pid", "PID", 90, "right", True),
        ("process", "Process", 210, "left", True),
        ("user", "User", 150, "left", True),
        ("mnt_ns", "Mount NS", 130, "right", False),
        ("pid_ns", "PID NS", 130, "right", True),
        ("net_ns", "Network NS", 130, "right", True),
        ("user_ns", "User NS", 130, "right", False),
        ("uid", "UID", 90, "right", False),
        ("ipc_ns", "IPC NS", 130, "right", False),
        ("uts_ns", "UTS NS", 130, "right", False),
        ("cgroup_ns", "Cgroup NS", 130, "right", False),
        ("time_ns", "Time NS", 130, "right", False),
        ("pid_for_children", "PID for Children", 140, "right", False),
        ("time_for_children", "Time for Children", 150, "right", False),
    ],
}
DEFAULT_SORT = {"namespaces": ("type", False), "processes": ("pid", False)}


def _status_text(status: str) -> str:
    if status == "ok": return "Available"
    if status == "missing": return "Unavailable"
    if status == "not-applicable": return "Not applicable"
    if status == "unavailable": return "Unavailable"
    if status == "access-denied": return "Access denied"
    if status == "vanished": return "Unavailable (process exited)"
    if status == "malformed": return "Read error (malformed namespace handle)"
    if status.startswith("read-error") or status == "partial": return "Read error"
    return status or "Unavailable"


def _ref_text(ref: NamespaceRef | None, status: str = "") -> str:
    if ref is not None:
        return ref.raw_handle
    return _status_text(status or "missing")


def _ns_id(ref: NamespaceRef | None) -> Any:
    return ref.namespace_id if ref is not None else None


def _namespace_key(record: NamespaceRecord):
    return (record.ns_type, record.namespace_id)


def _process_key(record: ProcessRecord):
    return record.pid


def _display_namespace(record: NamespaceRecord, relationships: dict[str, Any] | None = None) -> dict[str, Any]:
    relationships = relationships or {}
    parent = relationships.get("parent")
    userns = relationships.get("userns")
    return {
        "type": DISPLAY_NAMES.get(record.ns_type, record.ns_type),
        "namespace_id": record.namespace_id,
        "visible_members": record.visible_members,
        "representative_pid": record.representative_pid,
        "representative_process": record.representative_process,
        "representative_uid": record.representative_uid,
        "representative_user": record.representative_user,
        "namespace_handle": record.raw_handle,
        "parent_namespace": parent.raw_handle if parent else "",
        "owning_user_namespace": userns.raw_handle if userns else "",
    }


def _display_process(record: ProcessRecord) -> dict[str, Any]:
    ns = record.namespaces
    child = record.child_targets
    return {
        "pid": record.pid,
        "process": record.process,
        "user": record.user,
        "uid": record.uid,
        "mnt_ns": _ns_id(ns.get("mnt")),
        "pid_ns": _ns_id(ns.get("pid")),
        "net_ns": _ns_id(ns.get("net")),
        "ipc_ns": _ns_id(ns.get("ipc")),
        "uts_ns": _ns_id(ns.get("uts")),
        "user_ns": _ns_id(ns.get("user")),
        "cgroup_ns": _ns_id(ns.get("cgroup")),
        "time_ns": _ns_id(ns.get("time")),
        "pid_for_children": _ns_id(child.get("pid_for_children")),
        "time_for_children": _ns_id(child.get("time_for_children")),
    }


class MembersDialog(QDialog):
    def __init__(self, owner, namespace: NamespaceRecord, members: list[ProcessRecord], generation: int):
        super().__init__(owner)
        self.setWindowTitle(f"Members — {namespace.raw_handle}")
        self.resize(760, 520)
        root = QVBoxLayout(self)
        heading = QLabel(f"Visible process members of {namespace.raw_handle} — snapshot {generation}")
        heading.setWordWrap(True); root.addWidget(heading)
        search = QLineEdit(); search.setPlaceholderText("Search members..."); root.addWidget(search)
        table = QTableWidget(0, 4); table.setHorizontalHeaderLabels(["PID", "Process", "UID", "User"])
        table.setEditTriggers(QAbstractItemView.EditTrigger.NoEditTriggers)
        table.setSelectionBehavior(QAbstractItemView.SelectionBehavior.SelectRows)
        table.verticalHeader().setVisible(False)
        table.horizontalHeader().setSectionResizeMode(0, QHeaderView.ResizeMode.Interactive)
        table.horizontalHeader().setSectionResizeMode(1, QHeaderView.ResizeMode.Stretch)
        table.horizontalHeader().setSectionResizeMode(2, QHeaderView.ResizeMode.Interactive)
        table.horizontalHeader().setSectionResizeMode(3, QHeaderView.ResizeMode.Stretch)
        root.addWidget(table, 1)

        def render(text=""):
            q = text.strip().lower()
            visible = [m for m in members if not q or q in f"{m.pid} {m.process} {m.uid} {m.user}".lower()]
            table.setRowCount(len(visible))
            for r, m in enumerate(visible):
                for c, value in enumerate((m.pid, m.process, m.uid, m.user)):
                    item = QTableWidgetItem(str(value)); table.setItem(r, c, item)
        search.textChanged.connect(render); render()
        buttons = QDialogButtonBox(QDialogButtonBox.StandardButton.Close); buttons.rejected.connect(self.reject); root.addWidget(buttons)


def _sources_text():
    """The unchanged Namespace Inspector sources, arranged as Systemd-style sections."""
    return """Primary discovery
  /proc/<pid>/ns/*

Process identity
  /proc/<pid>/comm, /proc/<pid>/status, and /proc/<pid>/stat for PID-reuse protection.

Namespace relationships
  Read-only nsfs namespace file descriptors with NS_GET_PARENT / NS_GET_USERNS where supported.

Coverage
  The inventory represents namespaces discoverable through namespace references of accessible current processes under /proc. It is not a universal registry of every namespace object that may remain alive through other references.

Explicit exclusions
  No lsns, nsenter, ip netns, Docker/Podman interpretation, systemd correlation, namespace entry, setns, unshare, mutation, PolicyKit, pkexec, or root mode.
"""


def _sources_canvas(owner):
    """Use the canonical Systemd Inspector Sources canvas and metadata font."""
    widget = QTextEdit()
    widget.setReadOnly(True)
    widget.setLineWrapMode(QTextEdit.LineWrapMode.WidgetWidth)
    widget.setFont(owner._metadata_font)
    widget.document().setDefaultFont(owner._metadata_font)
    widget.setCurrentFont(owner._metadata_font)
    widget.setStyleSheet(
        "QTextEdit { "
        f"{metadata_font_qss(owner._metadata_font)} "
        "background-color: #151719; color: #dcdcdc; "
        "border: 1px solid #333333; "
        "}"
    )
    return widget


def _populate_sources_canvas(canvas):
    """Render blue semibold section headings and grey source information."""
    source_key_format = QTextCharFormat()
    source_key_format.setForeground(QColor("#9cdcfe"))
    source_key_format.setFontWeight(600)
    source_value_format = QTextCharFormat()
    source_value_format.setForeground(QColor("#dcdcdc"))
    canvas.clear()
    cursor = canvas.textCursor()
    cursor.movePosition(QTextCursor.MoveOperation.End)
    for line in _sources_text().splitlines():
        if line and not line[:1].isspace() and not set(line) <= {"="}:
            cursor.insertText(line + "\n", source_key_format)
        else:
            cursor.insertText(line + "\n", source_value_format)
    canvas.setTextCursor(cursor)
    canvas.moveCursor(QTextCursor.MoveOperation.Start)


class NamespaceOptionsDialog(QDialog):
    def __init__(self, owner):
        super().__init__(owner)
        self.owner = owner
        self.setWindowTitle("Options — Namespace Inspector")
        self.resize(920, 680)
        root = QVBoxLayout(self); tabs = QTabWidget(); root.addWidget(tabs, 1)

        configuration = QWidget(); al = QVBoxLayout(configuration); al.setContentsMargins(12,12,12,12); al.setSpacing(10)
        h = QLabel("Namespace configuration"); f=h.font(); f.setBold(True); h.setFont(f); al.addWidget(h)
        note = QLabel("Inventory and Metadata Details settings are remembered. Both inventories use the same collected namespace/process snapshot.")
        note.setWordWrap(True); al.addWidget(note)
        row=QHBoxLayout(); row.addWidget(QLabel("Metadata layout:")); combo=QComboBox(); combo.addItems(["Horizontal","Vertical"]); combo.setCurrentText("Vertical" if owner.details_orientation=="vertical" else "Horizontal"); combo.currentTextChanged.connect(lambda t: owner.set_details_orientation(t.lower(), persist=True)); row.addWidget(combo); row.addStretch(1); al.addLayout(row)

        inventory_row = QHBoxLayout(); inventory_row.addWidget(QLabel("Inventory (Ctrl+I):"))
        self.inventory_group = QButtonGroup(self); self.inventory_group.setExclusive(True); self.inventory_radios = {}
        for key in INVENTORIES:
            rb = QRadioButton(INVENTORY_TITLES[key]); self.inventory_group.addButton(rb); self.inventory_radios[key] = rb; inventory_row.addWidget(rb)
        self.inventory_radios[owner.inventory].setChecked(True)
        for key, rb in self.inventory_radios.items():
            rb.toggled.connect(lambda checked, inv=key: checked and owner._activate_inventory(inv))
        inventory_row.addStretch(1); al.addLayout(inventory_row)
        inventory_note = QLabel("Namespaces shows distinct namespace identities visible through accessible processes; Processes shows each accessible process and its namespaces. Ctrl+I switches between inventories without rescanning.")
        inventory_note.setWordWrap(True); al.addWidget(inventory_note)
        shortcuts = QLabel("Shortcuts: F3 shows/hides Metadata Details; F4 opens Members for the selected namespace; Ctrl+L toggles Horizontal/Vertical; Ctrl+I changes inventory; Ctrl+/ opens Options; Shift+F5 refreshes the shared snapshot.")
        shortcuts.setWordWrap(True); al.addWidget(shortcuts); al.addStretch(1)
        QShortcut(QKeySequence("Ctrl+I"), self, activated=self._cycle_inventory)
        tabs.addTab(configuration,"Configuration")

        sources = QWidget(); sl=QVBoxLayout(sources); sl.setContentsMargins(12,12,12,12); sl.setSpacing(10)
        sh=QLabel("Data Sources"); sf=sh.font(); sf.setBold(True); sf.setPointSize(max(sf.pointSize(),11)); sh.setFont(sf); sl.addWidget(sh)
        sn=QLabel("Namespace Inspector inventories namespace identities discoverable through accessible current process membership. It does not enter namespaces or inspect their contents."); sn.setWordWrap(True); sl.addWidget(sn)
        st = _sources_canvas(owner)
        _populate_sources_canvas(st)
        sl.addWidget(st, 1); tabs.addTab(sources,"Sources")

        export_page=QWidget(); el=QVBoxLayout(export_page); el.setContentsMargins(12,12,12,12); el.setSpacing(10)
        eh=QLabel("Export"); ef=eh.font(); ef.setBold(True); eh.setFont(ef); el.addWidget(eh)
        en=QLabel("Export the currently visible rows of the active Namespaces or Processes view. Export uses the completed snapshot already in memory and performs no /proc rescan or relationship query."); en.setWordWrap(True); el.addWidget(en); el.addStretch(1)
        er=QHBoxLayout(); er.addStretch(1); eb=QPushButton("Export..."); eb.clicked.connect(owner.export_active_inventory); er.addWidget(eb); el.addLayout(er); tabs.addTab(export_page,"Export")

        about=QWidget(); bl=QVBoxLayout(about); bl.setContentsMargins(24,20,24,18); bl.setSpacing(8)
        icon=QLabel(); icon.setAlignment(Qt.AlignmentFlag.AlignCenter); icon.setFixedSize(112,112); icon_path=Path(__file__).resolve().parent/"icon.png"
        if icon_path.is_file():
            pix=QPixmap(str(icon_path));
            if not pix.isNull(): icon.setPixmap(pix.scaled(112,112,Qt.AspectRatioMode.KeepAspectRatio,Qt.TransformationMode.SmoothTransformation))
        bl.addWidget(icon, alignment=Qt.AlignmentFlag.AlignHCenter)
        name=QLabel("<h2 style='margin:0'>Namespace Inspector</h2>"); name.setAlignment(Qt.AlignmentFlag.AlignCenter); bl.addWidget(name)
        ver=QLabel(f"Version {APPLET_VERSION}"); ver.setAlignment(Qt.AlignmentFlag.AlignCenter); bl.addWidget(ver)
        slogan=QLabel("<b>Expose. Explore. Explain.</b>"); slogan.setAlignment(Qt.AlignmentFlag.AlignCenter); bl.addWidget(slogan)
        desc=QLabel("A read-only LinSpectacles applet for inspecting Linux namespace identity, visible process membership, and kernel-reported namespace relationships."); desc.setWordWrap(True); desc.setAlignment(Qt.AlignmentFlag.AlignCenter); bl.addWidget(desc)
        details=QLabel(f"<b>Build:</b> Standalone LinSpectacles applet<br><b>Organisation ID:</b> <a href='{APPLET_ORGANIZATION_URL}'>{APPLET_ORGANIZATION_ID}</a><br><b>Applet ID:</b> {APPLET_ID}"); details.setWordWrap(True); details.setTextInteractionFlags(Qt.TextInteractionFlag.TextBrowserInteraction | Qt.TextInteractionFlag.TextSelectableByMouse); details.setOpenExternalLinks(True); details.setAlignment(Qt.AlignmentFlag.AlignCenter); bl.addWidget(details)
        cr=QLabel("Copyright © 2026 <a href='https://github.com/brunonlinespace'>brunonlinespace</a>"); cr.setOpenExternalLinks(True); cr.setAlignment(Qt.AlignmentFlag.AlignCenter); bl.addWidget(cr)
        lic=QLabel("Licensed under GNU GPLv3 or later."); lic.setAlignment(Qt.AlignmentFlag.AlignCenter); bl.addWidget(lic)
        readme_url=QUrl.fromLocalFile(str(Path(__file__).resolve().parent.parent/"README.md")).toString(); license_url=QUrl.fromLocalFile(str(Path(__file__).resolve().parent.parent/"LICENSE")).toString(); links=QLabel(f"<a href='{readme_url}'>README</a> &nbsp;·&nbsp; "+f"<a href='{license_url}'>License</a> &nbsp;·&nbsp; "+f"<a href='{APPLET_REPOSITORY}'>Repository</a>"); links.setOpenExternalLinks(True); links.setAlignment(Qt.AlignmentFlag.AlignCenter); bl.addWidget(links); bl.addStretch(1); tabs.addTab(about,"About")

        buttons=QDialogButtonBox(QDialogButtonBox.StandardButton.Close); buttons.rejected.connect(self.reject); root.addWidget(buttons)

    def _cycle_inventory(self):
        next_index = (INVENTORIES.index(self.owner.inventory) + 1) % len(INVENTORIES)
        self.inventory_radios[INVENTORIES[next_index]].setChecked(True)


class NamespaceInspectorTab(QWidget):
    def __init__(self, parent=None, provider=None):
        super().__init__(parent)
        self.provider = provider or NamespaceProvider()
        self.settings = QSettings("brunonlinespace", "Namespace Inspector")
        self._migrate_legacy_column_defaults()
        self.snapshot: NamespaceSnapshot | None = None
        self.inventory = str(self.settings.value("inventory", "namespaces") or "namespaces")
        if self.inventory not in INVENTORIES: self.inventory="namespaces"
        self.runtime={k:{"search":"","filter":"","selected":None,"scroll":0} for k in INVENTORIES}
        self.sort_state={}
        for inv in INVENTORIES:
            dcol,ddesc=DEFAULT_SORT[inv]; col=str(self.settings.value(f"{inv}/sort_column",dcol) or dcol)
            if col not in {c[0] for c in COLUMNS[inv]}: col=dcol
            desc=str(self.settings.value(f"{inv}/sort_desc","true" if ddesc else "false")).lower() in {"1","true","yes"}; self.sort_state[inv]=[col,desc]
        self.details_orientation=str(self.settings.value("details_orientation","horizontal") or "horizontal").lower();
        if self.details_orientation not in {"horizontal","vertical"}: self.details_orientation="horizontal"
        self.details_visible=str(self.settings.value("details_visible","true")).lower() not in {"0","false","no"}
        self._metadata_font=QFont("Monospace"); self._text_bg="#1e1e1e"; self._text_fg="#dcdcdc"; self._key_color=QColor("#4ec9b0"); self._value_color=QColor("#ce9178"); self._heading_color=QColor("#dcdcdc")
        self._visible_records=[]; self._relationship_cache={}; self._column_callback=None; self._configuring=False; self._refreshing=False
        self._setup_ui(); self._setup_shortcuts(); self._restore_geometry(); self._activate_inventory(self.inventory, initial=True); self.refresh_snapshot(initial=True)

    def _migrate_legacy_column_defaults(self):
        """Adopt narrower defaults only when saved visibility matches the old defaults."""
        marker = "column_defaults_v2_migrated"
        if str(self.settings.value(marker, "false")).lower() in {"true", "1", "yes"}:
            return
        old_hidden = {
            "namespaces": {"representative_uid", "representative_user", "namespace_handle"},
            "processes": {"uid", "ipc_ns", "uts_ns", "cgroup_ns", "time_ns", "pid_for_children", "time_for_children"},
        }
        for inventory, old_default in old_hidden.items():
            key = f"{inventory}/hidden_columns"
            if not self.settings.contains(key):
                continue
            saved = self.settings.value(key, [])
            if isinstance(saved, str):
                saved = [saved] if saved else []
            if set(saved or []) == old_default:
                self.settings.setValue(key, [col[0] for col in COLUMNS[inventory] if not col[4]])
        self.settings.setValue(marker, True)

    def _setup_ui(self):
        root=QVBoxLayout(self); root.setContentsMargins(12,12,12,12); root.setSpacing(10)
        top=QHBoxLayout(); self.stats_label=QLabel("Namespaces: 0"); f=self.stats_label.font(); f.setBold(True); f.setPointSize(max(f.pointSize(),11)); self.stats_label.setFont(f); top.addWidget(self.stats_label); top.addStretch(1)
        self.members_btn=QPushButton("Members..."); self.members_btn.clicked.connect(self.show_members); top.addWidget(self.members_btn)
        self.refresh_btn=QPushButton("Refresh"); self.refresh_btn.clicked.connect(self.refresh_snapshot); top.addWidget(self.refresh_btn)
        self.options_btn=QPushButton("Options..."); self.options_btn.clicked.connect(self.show_options); top.addWidget(self.options_btn); root.addLayout(top)

        filters=QHBoxLayout(); lab=QLabel("Search:"); lab.setStyleSheet("font-weight: 600;"); filters.addWidget(lab)
        self.search=QLineEdit(); self.search.setPlaceholderText("Search current inventory..."); self.search.setMaximumWidth(340); self.search.textChanged.connect(self._on_search); filters.addWidget(self.search)
        self.filter_label=QLabel("Type:"); self.filter_label.setStyleSheet("font-weight: 600;"); filters.addWidget(self.filter_label)
        self.filter_combo=QComboBox(); self.filter_combo.setMinimumWidth(190); self.filter_combo.currentTextChanged.connect(self._on_filter); filters.addWidget(self.filter_combo)
        self.filter_status=QLabel(""); it=self.filter_status.font(); it.setItalic(True); self.filter_status.setFont(it); filters.addWidget(self.filter_status); filters.addStretch(1); root.addLayout(filters)

        self.splitter=QSplitter(Qt.Orientation.Horizontal); root.addWidget(self.splitter,1)
        self.table=QTableWidget(); self.table.setSelectionBehavior(QAbstractItemView.SelectionBehavior.SelectRows); self.table.setSelectionMode(QAbstractItemView.SelectionMode.SingleSelection); self.table.setEditTriggers(QAbstractItemView.EditTrigger.NoEditTriggers); self.table.setAlternatingRowColors(True); self.table.verticalHeader().setVisible(False)
        self.table.itemSelectionChanged.connect(self._on_selection_changed); self.table.horizontalHeader().sectionClicked.connect(self._on_header_clicked); self.table.horizontalHeader().sectionResized.connect(self._save_column_widths); self.splitter.addWidget(self.table)
        self.details_panel=QWidget(); dl=QVBoxLayout(self.details_panel); dl.setContentsMargins(8,0,0,0); dh=QLabel("Metadata Details"); df=dh.font(); df.setBold(True); df.setPointSize(max(df.pointSize(),11)); dh.setFont(df); dl.addWidget(dh)
        self.info=QTextEdit(); self.info.setReadOnly(True); self.info.setLineWrapMode(QTextEdit.LineWrapMode.WidgetWidth); self._metadata_font=apply_metadata_font(self.info); self.highlighter=MetadataHighlighter(self.info.document()); dl.addWidget(self.info,1); self.splitter.addWidget(self.details_panel); self.splitter.splitterMoved.connect(lambda *_: self._save_splitter()); self._update_info_style()
        self.status=QLabel("Ready."); sf=self.status.font(); sf.setItalic(True); self.status.setFont(sf); self.status.setContentsMargins(4,4,4,4); root.addWidget(self.status)

    def _setup_shortcuts(self):
        QShortcut(QKeySequence("F3"), self, activated=self.toggle_details)
        QShortcut(QKeySequence("F4"), self, activated=self.show_members)
        QShortcut(QKeySequence("Ctrl+L"), self, activated=self.toggle_orientation)
        QShortcut(QKeySequence("Ctrl+I"), self, activated=self.cycle_inventory)
        QShortcut(QKeySequence("Ctrl+/"), self, activated=self.show_options)
        QShortcut(QKeySequence("Shift+F5"), self, activated=self.refresh_snapshot)

    def _restore_geometry(self):
        self.set_details_orientation(self.details_orientation,persist=False); self.details_panel.setVisible(self.details_visible)
        sizes=self.settings.value(f"splitter/{self.details_orientation}")
        if isinstance(sizes,list) and len(sizes)==2:
            try:self.splitter.setSizes([int(sizes[0]),int(sizes[1])])
            except Exception:self.splitter.setSizes([650,520])
        else:self.splitter.setSizes([650,520])

    def _save_splitter(self): self.settings.setValue(f"splitter/{self.details_orientation}",self.splitter.sizes())
    def _save_column_widths(self,*_):
        if self._configuring or self.table.columnCount()==0:return
        self.settings.setValue(f"{self.inventory}/column_widths",[self.table.columnWidth(i) for i in range(self.table.columnCount())])

    def _save_runtime(self):
        st=self.runtime[self.inventory]; st["search"]=self.search.text(); st["filter"]=self.filter_combo.currentText(); rec=self.current_record(); st["selected"]=self._key(rec) if rec else None; st["scroll"]=self.table.verticalScrollBar().value()
        if hasattr(self,"column_visibility"):
            self.settings.setValue(f"{self.inventory}/hidden_columns",self.column_visibility.hidden_columns())
        self._save_column_widths()

    def _activate_inventory(self, inv:str, initial=False):
        if inv not in INVENTORIES:return
        if not initial and inv==self.inventory:return
        if not initial:self._save_runtime()
        self.inventory=inv; self.settings.setValue("inventory",inv); self._configuring=True
        try:
            self._configure_columns(); self.search.setText(str(self.runtime[inv]["search"] or "")); self._configure_filter()
        finally:self._configuring=False
        self._render()

    def _configure_columns(self):
        defs=COLUMNS[self.inventory]; self.table.clear(); self.table.setColumnCount(len(defs)); self.table.setHorizontalHeaderLabels([c[1] for c in defs])
        widths=self.settings.value(f"{self.inventory}/column_widths")
        for i,col in enumerate(defs):
            w=col[2]
            if isinstance(widths,list) and i<len(widths):
                try:w=int(widths[i])
                except Exception:pass
            self.table.setColumnWidth(i,w)
        key=f"{self.inventory}/hidden_columns"
        if self.settings.contains(key):
            hidden=self.settings.value(key,[])
            hidden=[hidden] if isinstance(hidden,str) and hidden else (hidden or [])
        else:
            hidden=[cid for cid,_label,_w,_a,visible in defs if not visible]
        if hasattr(self,"column_visibility"):
            self.column_visibility.columns=list(defs)
        else:
            self.column_visibility=ColumnVisibilityController(self.table,defs,self.set_status)
        self.column_visibility.apply_hidden(hidden); self.column_visibility.set_changed_callback(self._columns_changed)

    def _columns_changed(self,hidden):
        self.settings.setValue(f"{self.inventory}/hidden_columns",list(hidden))
        if callable(self._column_callback):
            try:self._column_callback(list(hidden))
            except Exception:pass

    def _records(self):
        if not self.snapshot:return []
        return self.snapshot.namespaces if self.inventory=="namespaces" else self.snapshot.processes

    def _configure_filter(self):
        self.filter_combo.blockSignals(True); self.filter_combo.clear(); saved=str(self.runtime[self.inventory]["filter"] or "")
        if self.inventory=="namespaces":
            self.filter_label.setText("Type:"); items=["All Types"]+sorted({DISPLAY_NAMES.get(r.ns_type,r.ns_type) for r in (self.snapshot.namespaces if self.snapshot else [])})
        else:
            self.filter_label.setText("Namespace:"); present=[]
            if self.snapshot:
                for ns_type in CURRENT_NS:
                    if any(p.namespaces.get(ns_type) is not None for p in self.snapshot.processes):present.append(DISPLAY_NAMES.get(ns_type,ns_type))
            items=["Any Namespace"]+sorted(set(present))
        self.filter_combo.addItems(items); self.filter_combo.setCurrentText(saved if saved in items else items[0]); self.filter_combo.blockSignals(False)

    def _on_search(self,text):
        if self._configuring:return
        self.runtime[self.inventory]["search"]=text; self._render()
    def _on_filter(self,text):
        if self._configuring:return
        self.runtime[self.inventory]["filter"]=text; self._render()

    def _key(self,record): return _namespace_key(record) if isinstance(record,NamespaceRecord) else _process_key(record)
    def _display(self,record):
        if isinstance(record,NamespaceRecord):
            rel=self._relationship_cache.get((self.snapshot.generation,record.ns_type,record.namespace_id)) if self.snapshot else None
            return _display_namespace(record,rel)
        return _display_process(record)

    def _search_hay(self,record):
        if isinstance(record,NamespaceRecord):
            members=[]
            if self.snapshot:
                bypid={p.pid:p for p in self.snapshot.processes}
                for pid in record.member_pids:
                    p=bypid.get(pid)
                    members.append(f"{pid} {p.process if p else ''} {p.user if p else ''}")
            return " ".join([DISPLAY_NAMES.get(record.ns_type,record.ns_type),str(record.namespace_id),str(record.representative_pid),record.representative_process,str(record.representative_uid),record.representative_user]+members).lower()
        vals=[record.pid,record.process,record.uid,record.user]
        vals += [ref.namespace_id for ref in record.namespaces.values() if ref]
        vals += [ref.namespace_id for ref in record.child_targets.values() if ref]
        return " ".join(str(v) for v in vals).lower()

    def _filter_records(self, records):
        q=self.search.text().strip().lower(); selected=self.filter_combo.currentText(); out=[]
        for r in records:
            if self.inventory=="namespaces" and selected not in {"","All Types"} and DISPLAY_NAMES.get(r.ns_type,r.ns_type)!=selected:continue
            if self.inventory=="processes" and selected not in {"","Any Namespace"}:
                wanted=next((k for k,v in DISPLAY_NAMES.items() if v==selected),None)
                if wanted and r.namespaces.get(wanted) is None:continue
            if q and q not in self._search_hay(r):continue
            out.append(r)
        col,desc=self.sort_state[self.inventory]
        def sk(r):
            d=self._display(r); v=d.get(col)
            if self.inventory=="namespaces" and col=="type":return (str(v).lower(),r.namespace_id)
            if v is None:return (1,0)
            if isinstance(v,(int,float)):return (0,v)
            return (0,str(v).lower())
        try:out.sort(key=sk,reverse=desc)
        except Exception:pass
        return out

    def _on_header_clicked(self,section):
        defs=COLUMNS[self.inventory]
        if not 0<=section<len(defs):return
        col=defs[section][0]; cur,desc=self.sort_state[self.inventory]; desc=(not desc) if col==cur else False; self.sort_state[self.inventory]=[col,desc]; self.settings.setValue(f"{self.inventory}/sort_column",col); self.settings.setValue(f"{self.inventory}/sort_desc",desc); self._render()

    def _render(self):
        records=list(self._records()); selected=self.runtime[self.inventory].get("selected"); cur=self.current_record();
        if cur:selected=self._key(cur)
        visible=self._filter_records(records); self._visible_records=visible; defs=COLUMNS[self.inventory]
        self.table.blockSignals(True); self.table.setRowCount(len(visible)); selected_row=-1
        for row,rec in enumerate(visible):
            d=self._display(rec)
            if self._key(rec)==selected:selected_row=row
            for c,(cid,_label,_width,align,_default) in enumerate(defs):
                value=d.get(cid,""); value="" if value is None else value; item=QTableWidgetItem(str(value));
                if c==0:item.setData(Qt.ItemDataRole.UserRole,rec)
                item.setTextAlignment((Qt.AlignmentFlag.AlignRight if align=="right" else Qt.AlignmentFlag.AlignLeft)|Qt.AlignmentFlag.AlignVCenter); self.table.setItem(row,c,item)
        self.table.blockSignals(False)
        if visible:
            if selected_row<0:selected_row=0
            self.table.selectRow(selected_row); self.table.setCurrentCell(selected_row,0); self.runtime[self.inventory]["selected"]=self._key(visible[selected_row]); self.table.verticalScrollBar().setValue(int(self.runtime[self.inventory].get("scroll",0) or 0)); self._show_metadata(visible[selected_row])
        else:
            self.table.clearSelection(); self.info.clear(); self.runtime[self.inventory]["selected"]=None
        title=INVENTORY_TITLES[self.inventory]; self.stats_label.setText(f"{title}: {len(records)}"); self.filter_status.setText(f"Showing {len(visible)} of {len(records)}" if len(visible)!=len(records) else ""); self.members_btn.setVisible(self.inventory=="namespaces" and bool(visible)); self._update_status()

    def current_record(self):
        row=self.table.currentRow()
        if row<0:return None
        item=self.table.item(row,0); return item.data(Qt.ItemDataRole.UserRole) if item else None

    def _on_selection_changed(self):
        if self.table.signalsBlocked():return
        rec=self.current_record();
        if rec is None:self.info.clear(); self.members_btn.setVisible(False); return
        self.runtime[self.inventory]["selected"]=self._key(rec); self.runtime[self.inventory]["scroll"]=self.table.verticalScrollBar().value(); self.members_btn.setVisible(self.inventory=="namespaces"); self._show_metadata(rec)

    def _relationship(self,record:NamespaceRecord):
        if not self.snapshot:return {}
        key=(self.snapshot.generation,record.ns_type,record.namespace_id)
        if key not in self._relationship_cache:
            try:self._relationship_cache[key]=self.provider.relationships(record)
            except Exception:self._relationship_cache[key]={"parent":None,"parent_status":"read-error","userns":None,"userns_status":"read-error"}
        return self._relationship_cache[key]

    def clear_info(self):
        self.info.clear()

    def append_info(self, text, style="value"):
        cursor = self.info.textCursor()
        cursor.movePosition(QTextCursor.MoveOperation.End)
        cursor.insertText(str(text))
        self.info.setTextCursor(cursor)

    def _show_metadata(self,rec):
        lines=[]
        def sec(name):
            if lines and lines[-1]!="":lines.append("")
            lines.append(f"--- {name} ---")
        def kv(k,v):lines.append(f"{k}: {v}")
        acq=self.snapshot.acquired_at.strftime("%Y-%m-%d %H:%M:%S %Z") if self.snapshot else "Unavailable"
        if isinstance(rec,NamespaceRecord):
            rel=self._relationship(rec); sec("NAMESPACE"); kv("Type",DISPLAY_NAMES.get(rec.ns_type,rec.ns_type)); kv("Namespace ID",rec.namespace_id); kv("Namespace Handle",rec.raw_handle)
            sec("MEMBERSHIP"); kv("Visible Members",rec.visible_members); kv("Representative PID",rec.representative_pid); kv("Representative Process",rec.representative_process); kv("Representative UID",rec.representative_uid); kv("Representative User",rec.representative_user)
            members=self.provider.members(self.snapshot,rec) if self.snapshot else []; preview=members[:25]; kv("Members Shown",f"{len(preview)} of {len(members)}")
            for m in preview: lines.append(f"  {m.pid}: {m.process} — UID {m.uid} ({m.user})")
            sec("RELATIONSHIPS"); kv("Parent Namespace",_ref_text(rel.get("parent"),rel.get("parent_status",""))); kv("Owning User Namespace",_ref_text(rel.get("userns"),rel.get("userns_status","")))
            sec("SOURCE"); kv("Discovery Source","/proc/*/ns/*"); kv("Representative Namespace Path",rec.representative_path); kv("Acquired",acq)
        else:
            sec("PROCESS"); kv("PID",rec.pid); kv("Process",rec.process); kv("UID",rec.uid); kv("User",rec.user)
            sec("CURRENT NAMESPACES")
            for ns_type in CURRENT_NS: kv(f"{DISPLAY_NAMES.get(ns_type,ns_type)} NS",_ref_text(rec.namespaces.get(ns_type),rec.field_status.get(ns_type,"missing")))
            sec("CHILD NAMESPACE TARGETS"); kv("PID for Children",_ref_text(rec.child_targets.get("pid_for_children"),rec.field_status.get("pid_for_children","missing"))); kv("Time for Children",_ref_text(rec.child_targets.get("time_for_children"),rec.field_status.get("time_for_children","missing")))
            sec("SOURCE"); kv("Process Path",str(self.provider.proc_root/str(rec.pid))); kv("Namespace Directory",str(self.provider.proc_root/str(rec.pid)/"ns")); kv("Acquired",acq)
        self.clear_info()
        self.append_info("\n".join(lines))
        self.info.moveCursor(QTextCursor.MoveOperation.Start)
        self.info.verticalScrollBar().setValue(0)

    def refresh_snapshot(self, initial=False):
        if self._refreshing:return
        self._save_runtime(); self._refreshing=True; self.refresh_btn.setEnabled(False); self.set_status("Refreshing namespace inventory…"); QApplication.processEvents()
        try:
            new_snapshot=self.provider.scan()
        except Exception as exc:
            QMessageBox.warning(self,"Namespace Inspector",f"Could not refresh namespace inventory:\n\n{exc}"); self.set_status(f"Namespace inventory could not be read: {exc}"); return
        finally:
            self._refreshing=False; self.refresh_btn.setEnabled(True)
        self.snapshot=new_snapshot; self._relationship_cache.clear(); self._configuring=True
        try:self._configure_filter()
        finally:self._configuring=False
        self._render()

    def _update_status(self):
        s=self.snapshot
        if not s:self.set_status("0 namespaces"); return
        records=self._records(); visible=self._visible_records
        if self.inventory=="namespaces":base=f"{len(s.namespaces)} namespaces from {s.processes_collected} accessible processes"
        else:base=f"{s.processes_collected} accessible processes"
        if len(visible)!=len(records):base=f"{len(visible)} of {len(records)} {INVENTORY_TITLES[self.inventory].lower()} — "+base
        if s.inaccessible_processes:base+=f"; {s.inaccessible_processes} processes inaccessible"
        if s.partial_processes:base+=f"; {s.partial_processes} partial"
        if s.churned_second_pass:base+=" — process inventory changed during refresh; showing latest successfully read state"
        self.set_status(base)

    def show_members(self):
        rec=self.current_record()
        if not isinstance(rec,NamespaceRecord) or not self.snapshot:return
        MembersDialog(self,rec,self.provider.members(self.snapshot,rec),self.snapshot.generation).exec()

    def cycle_inventory(self):
        next_index = (INVENTORIES.index(self.inventory) + 1) % len(INVENTORIES)
        self._activate_inventory(INVENTORIES[next_index])

    def show_options(self): NamespaceOptionsDialog(self).exec()
    def set_status(self,text): self.status.setText(str(text))
    def toggle_details(self): self.details_visible=not self.details_panel.isVisible(); self.details_panel.setVisible(self.details_visible); self.settings.setValue("details_visible",self.details_visible)
    def toggle_orientation(self): self.set_details_orientation("vertical" if self.details_orientation=="horizontal" else "horizontal",persist=True)
    def set_details_orientation(self,orientation,persist=True):
        orientation=str(orientation).lower()
        if orientation not in {"horizontal","vertical"}:return
        if hasattr(self,"splitter") and self.details_orientation!=orientation:self._save_splitter()
        self.details_orientation=orientation
        if hasattr(self,"splitter"):
            details_panel=self.splitter.widget(1)
            details_layout=details_panel.layout() if details_panel is not None else None
            if orientation=="vertical":
                self.splitter.setOrientation(Qt.Orientation.Vertical)
                if details_layout is not None:details_layout.setContentsMargins(0,8,0,0)
            else:
                self.splitter.setOrientation(Qt.Orientation.Horizontal)
                if details_layout is not None:details_layout.setContentsMargins(8,0,0,0)
            sizes=self.settings.value(f"splitter/{orientation}")
            if isinstance(sizes,list) and len(sizes)==2:
                try:self.splitter.setSizes([int(sizes[0]),int(sizes[1])])
                except Exception:self.splitter.setSizes([650,520])
            else:self.splitter.setSizes([650,520])
        if persist:self.settings.setValue("details_orientation",orientation)
    def _update_info_style(self):
        self.info.setStyleSheet("QTextEdit { "+f"background:{self._text_bg}; color:{self._text_fg}; border:1px solid #666; {metadata_font_qss(self._metadata_font)} " + "}"); self.highlighter.set_colors(self._key_color,self._value_color,self._heading_color)
    def apply_host_settings(self,settings=None,column_visibility_callback=None):
        settings=settings or {}; self._metadata_font=apply_metadata_font(self.info,settings.get("metadata_font","")); self._update_info_style(); self._column_callback=column_visibility_callback
        hidden=settings.get("hidden_columns")
        if hidden is not None and hasattr(self,"column_visibility"):
            self.column_visibility.apply_hidden(hidden)
            self.settings.setValue(f"{self.inventory}/hidden_columns",self.column_visibility.hidden_columns())
    def set_theme_colors(self,text_bg,text_fg,key_fg,value_fg,status_bg,status_fg):
        self._text_bg=text_bg; self._text_fg=text_fg; self._key_color=QColor(key_fg); self._value_color=QColor(value_fg); self._heading_color=QColor(text_fg); self._update_info_style(); self.status.setStyleSheet(f"QLabel {{ background:{status_bg}; color:{status_fg}; padding:4px; }}")

    def get_export_records(self): return list(self._visible_records)
    def export_active_inventory(self):
        records=list(self._visible_records)
        if not records: QMessageBox.information(self,"Export","There are no visible records to export."); return
        defs=COLUMNS[self.inventory]; hidden=set(self.column_visibility.hidden_columns()) if hasattr(self,"column_visibility") else set(); export_columns=[c for c in defs if c[0] not in hidden]; display=[]
        for r in records:
            d=self._display(r); display.append({c[0]:d.get(c[0],"") for c in export_columns})
        path=export_records_dialog(self,f"Namespace Inspector — {INVENTORY_TITLES[self.inventory]}",display,columns=export_columns)
        if path is not None:self.set_status(f"Exported {len(display)} records to {path}")
    def export_current_data(self): self.export_active_inventory()


def create_applet(parent=None): return NamespaceInspectorTab(parent)


def run_standalone():
    import sys
    app=QApplication.instance() or QApplication(sys.argv); app.setApplicationName(APPLET_NAME); app.setOrganizationName("brunonlinespace"); app.setStyleSheet(STANDALONE_STYLESHEET)
    window=QMainWindow(); window.setWindowTitle(f"{APPLET_NAME} {APPLET_VERSION} — LinSpectacles Applet"); icon_path=Path(__file__).resolve().parent/"icon.png"
    if icon_path.is_file():
        from PyQt6.QtGui import QIcon
        window.setWindowIcon(QIcon(str(icon_path)))
    window.setCentralWidget(NamespaceInspectorTab()); window.resize(1180,760); window.show(); return app.exec()


if __name__=="__main__": raise SystemExit(run_standalone())
