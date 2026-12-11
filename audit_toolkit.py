"""Read-only Active Directory and NTFS permissions audit toolkit for Windows."""

from __future__ import annotations

import csv
import json
import os
import queue
import shutil
import subprocess
import threading
import tkinter as tk
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime
from tkinter import filedialog, messagebox, ttk
from typing import Any, Callable


APP_TITLE = "Directory & Access Auditor"
APP_VERSION = "1.0"
DISPLAY_LIMIT = 5000


def ps_quote(value: str) -> str:
    """Return a PowerShell single-quoted string literal."""
    return "'" + value.replace("'", "''") + "'"


def powershell_executable() -> str | None:
    return shutil.which("powershell.exe") or shutil.which("powershell")


def run_powershell(script: str) -> str:
    exe = powershell_executable()
    if not exe:
        raise RuntimeError("Windows PowerShell was not found. This toolkit requires Windows.")
    completed = subprocess.run(
        [exe, "-NoLogo", "-NoProfile", "-NonInteractive", "-Command", "-"],
        input=script,
        text=True,
        capture_output=True,
        encoding="utf-8",
        errors="replace",
        creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
    )
    if completed.returncode != 0:
        detail = completed.stderr.strip() or completed.stdout.strip() or "PowerShell command failed."
        raise RuntimeError(detail)
    return completed.stdout.strip()


def decode_json_array(raw: str) -> list[dict[str, Any]]:
    if not raw:
        return []
    try:
        parsed = json.loads(raw)
    except json.JSONDecodeError as exc:
        raise RuntimeError(f"PowerShell returned data that could not be read: {exc}") from exc
    if parsed is None:
        return []
    if isinstance(parsed, dict):
        return [parsed]
    if isinstance(parsed, list):
        return [item for item in parsed if isinstance(item, dict)]
    return []


def ad_script(body: str) -> str:
    return f"""
$ErrorActionPreference = 'Stop'
try {{
    Import-Module ActiveDirectory -ErrorAction Stop
    {body}
    ConvertTo-Json -InputObject @($rows) -Depth 6 -Compress
}} catch {{
    [Console]::Error.WriteLine($_.Exception.Message)
    exit 1
}}
"""


def ad_query(action: str, term: str = "") -> list[dict[str, Any]]:
    q = ps_quote(term.strip())
    if action == "Domain overview":
        body = """
        $d = Get-ADDomain
        $f = Get-ADForest
        $rows = @([pscustomobject]@{
            Name = $d.DNSRoot; NetBIOSName = $d.NetBIOSName; DomainMode = [string]$d.DomainMode
            Forest = $f.Name; ForestMode = [string]$f.ForestMode; DomainController = $d.PDCEmulator
        })
        """
    elif action == "All users":
        body = """
        $rows = @(Get-ADUser -Filter * -Properties UserPrincipalName,Enabled,LockedOut,LastLogonDate,whenCreated |
            Select-Object Name,SamAccountName,UserPrincipalName,Enabled,LockedOut,LastLogonDate,whenCreated)
        """
    elif action == "All groups":
        body = """
        $rows = @(Get-ADGroup -Filter * -Properties GroupCategory,GroupScope,whenCreated |
            Select-Object Name,SamAccountName,GroupCategory,GroupScope,whenCreated)
        """
    elif action == "All computers":
        body = """
        $rows = @(Get-ADComputer -Filter * -Properties Enabled,OperatingSystem,OperatingSystemVersion,LastLogonDate |
            Select-Object Name,SamAccountName,Enabled,OperatingSystem,OperatingSystemVersion,LastLogonDate)
        """
    elif action == "Disabled users":
        body = """
        $rows = @(Search-ADAccount -UsersOnly -AccountDisabled |
            Select-Object Name,SamAccountName,UserPrincipalName,Enabled,LastLogonDate,DistinguishedName)
        """
    elif action == "Locked users":
        body = """
        $rows = @(Search-ADAccount -UsersOnly -LockedOut |
            Select-Object Name,SamAccountName,UserPrincipalName,Enabled,LockedOut,LastLogonDate,DistinguishedName)
        """
    elif action == "Find users":
        body = f"""
        $term = {q}
        $escaped = $term.Replace('\','\5c').Replace('*','\2a').Replace('(','\28').Replace(')','\29')
        $filter = "(|(name=*$escaped*)(sAMAccountName=*$escaped*)(userPrincipalName=*$escaped*))"
        $rows = @(Get-ADUser -LDAPFilter $filter -Properties UserPrincipalName,Enabled,LockedOut,LastLogonDate,whenCreated |
            Select-Object Name,SamAccountName,UserPrincipalName,Enabled,LockedOut,LastLogonDate,whenCreated)
        """
    elif action == "Find groups":
        body = f"""
        $term = {q}
        $escaped = $term.Replace('\','\5c').Replace('*','\2a').Replace('(','\28').Replace(')','\29')
        $filter = "(|(name=*$escaped*)(sAMAccountName=*$escaped*))"
        $rows = @(Get-ADGroup -LDAPFilter $filter -Properties GroupCategory,GroupScope,whenCreated |
            Select-Object Name,SamAccountName,GroupCategory,GroupScope,whenCreated)
        """
    elif action == "Find computers":
        body = f"""
        $term = {q}
        $escaped = $term.Replace('\','\5c').Replace('*','\2a').Replace('(','\28').Replace(')','\29')
        $filter = "(|(name=*$escaped*)(sAMAccountName=*$escaped*))"
        $rows = @(Get-ADComputer -LDAPFilter $filter -Properties Enabled,OperatingSystem,LastLogonDate |
            Select-Object Name,SamAccountName,Enabled,OperatingSystem,LastLogonDate)
        """
    elif action == "Group members":
        body = f"""
        $identity = {q}
        $rows = @(Get-ADGroupMember -Identity $identity -Recursive |
            Select-Object Name,SamAccountName,ObjectClass,DistinguishedName)
        """
    elif action == "User details":
        body = f"""
        $identity = {q}
        $u = Get-ADUser -Identity $identity -Properties UserPrincipalName,Enabled,LockedOut,LastLogonDate,PasswordLastSet,PasswordNeverExpires,whenCreated,whenChanged,Department,Title,Manager,MemberOf
        $groups = @($u.MemberOf | ForEach-Object {{ ($_ -split ',')[0] -replace '^CN=' }}) -join '; '
        $rows = @([pscustomobject]@{{
            Name=$u.Name; SamAccountName=$u.SamAccountName; UserPrincipalName=$u.UserPrincipalName
            Enabled=$u.Enabled; LockedOut=$u.LockedOut; Department=$u.Department; Title=$u.Title
            Manager=$u.Manager; LastLogonDate=$u.LastLogonDate; PasswordLastSet=$u.PasswordLastSet
            PasswordNeverExpires=$u.PasswordNeverExpires; whenCreated=$u.whenCreated; whenChanged=$u.whenChanged
            DirectGroups=$groups; DistinguishedName=$u.DistinguishedName
        }})
        """
    else:
        raise ValueError(f"Unsupported Active Directory action: {action}")
    return decode_json_array(run_powershell(ad_script(body)))


def permissions_script(folder: str, recursive: bool) -> str:
    root = ps_quote(folder)
    recurse = "$true" if recursive else "$false"
    return f"""
$ErrorActionPreference = 'Stop'
$rootPath = {root}
$includeChildren = {recurse}
$rows = [System.Collections.Generic.List[object]]::new()
$issues = [System.Collections.Generic.List[string]]::new()
try {{
    if (-not (Test-Path -LiteralPath $rootPath -PathType Container)) {{ throw "Folder does not exist or is not accessible: $rootPath" }}
    $targets = [System.Collections.Generic.List[object]]::new()
    $targets.Add((Get-Item -LiteralPath $rootPath -Force))
    if ($includeChildren) {{
        Get-ChildItem -LiteralPath $rootPath -Directory -Recurse -Force -ErrorAction SilentlyContinue |
            ForEach-Object {{ $targets.Add($_) }}
    }}
    foreach ($folder in $targets) {{
        try {{
            $acl = Get-Acl -LiteralPath $folder.FullName -ErrorAction Stop
            foreach ($ace in $acl.Access) {{
                $identity = [string]$ace.IdentityReference
                try {{ $identity = $ace.IdentityReference.Translate([System.Security.Principal.NTAccount]).Value }} catch {{}}
                $rights = [System.Security.AccessControl.FileSystemRights]$ace.FileSystemRights
                $label = [string]$rights
                if (($rights -band [System.Security.AccessControl.FileSystemRights]::FullControl) -eq [System.Security.AccessControl.FileSystemRights]::FullControl) {{
                    $label = 'Full Control'
                }} elseif (($rights -band [System.Security.AccessControl.FileSystemRights]::Modify) -eq [System.Security.AccessControl.FileSystemRights]::Modify) {{
                    $label = 'Modify'
                }} elseif (($rights -band [System.Security.AccessControl.FileSystemRights]::ReadAndExecute) -eq [System.Security.AccessControl.FileSystemRights]::ReadAndExecute) {{
                    $label = 'Read & Execute'
                }} elseif (($rights -band [System.Security.AccessControl.FileSystemRights]::Read) -eq [System.Security.AccessControl.FileSystemRights]::Read) {{
                    $label = 'Read'
                }} elseif (($rights -band [System.Security.AccessControl.FileSystemRights]::Write) -eq [System.Security.AccessControl.FileSystemRights]::Write) {{
                    $label = 'Write'
                }}
                $rows.Add([pscustomobject]@{{
                    FolderPath=$folder.FullName; Identity=$identity; Permission=$label
                    Rights=[string]$rights; AccessType=[string]$ace.AccessControlType
                    IsInherited=[bool]$ace.IsInherited; InheritanceFlags=[string]$ace.InheritanceFlags
                    PropagationFlags=[string]$ace.PropagationFlags
                }})
            }}
        }} catch {{ $issues.Add("$($folder.FullName): $($_.Exception.Message)") }}
    }}
    $payload = [pscustomobject]@{{ Rows=@($rows); Issues=@($issues); FoldersScanned=$targets.Count }}
    ConvertTo-Json -InputObject $payload -Depth 5 -Compress
}} catch {{
    [Console]::Error.WriteLine($_.Exception.Message)
    exit 1
}}
"""


def fetch_folder_permissions(folder: str, recursive: bool) -> tuple[list[dict[str, Any]], list[str], int]:
    raw = run_powershell(permissions_script(folder, recursive))
    if not raw:
        return [], [], 0
    try:
        payload = json.loads(raw)
    except json.JSONDecodeError as exc:
        raise RuntimeError(f"PowerShell returned data that could not be read: {exc}") from exc
    return payload.get("Rows", []) or [], payload.get("Issues", []) or [], int(payload.get("FoldersScanned", 0))


class AuditToolkit:
    def __init__(self, root: tk.Tk) -> None:
        self.root = root
        self.root.title(f"{APP_TITLE}  ·  v{APP_VERSION}")
        self.root.geometry("1220x860")
        self.root.minsize(980, 700)
        self.theme = "light"
        self.palette: dict[str, str] = {}
        self.active_job = False
        self.events: queue.Queue[tuple[str, Any]] = queue.Queue()
        self.executor = ThreadPoolExecutor(max_workers=1, thread_name_prefix="audit-worker")
        self.ad_rows: list[dict[str, Any]] = []
        self.permission_rows: list[dict[str, Any]] = []
        self._make_ui()
        self.apply_theme()
        self.root.after(100, self._poll_events)
        self.log("Ready. Actions are read-only and run under your current Windows account.")
        self.refresh_ad_status()

    def _make_ui(self) -> None:
        self.style = ttk.Style(self.root)
        try:
            self.style.theme_use("clam")
        except tk.TclError:
            pass

        self.shell = ttk.Frame(self.root, padding=(20, 16, 20, 12))
        self.shell.pack(fill="both", expand=True)
        header = ttk.Frame(self.shell)
        header.pack(fill="x", pady=(0, 14))
        self.title_label = ttk.Label(header, text="Directory & Access Auditor", style="Title.TLabel")
        self.title_label.pack(side="left", anchor="w")
        self.theme_button = ttk.Button(header, text="☾  Dark mode", command=self.toggle_theme)
        self.theme_button.pack(side="right", padx=(8, 0))
        self.header_hint = ttk.Label(header, text="READ ONLY  ·  WINDOWS AUDIT TOOLKIT", style="Hint.TLabel")
        self.header_hint.pack(side="right", padx=10)

        self.notebook = ttk.Notebook(self.shell)
        self.notebook.pack(fill="both", expand=True)
        self.ad_tab = ttk.Frame(self.notebook, padding=16)
        self.explorer_tab = ttk.Frame(self.notebook, padding=16)
        self.notebook.add(self.ad_tab, text="  Active Directory  ")
        self.notebook.add(self.explorer_tab, text="  Explorer Permissions  ")
        self._make_ad_tab()
        self._make_explorer_tab()

        output_header = ttk.Frame(self.shell)
        output_header.pack(fill="x", pady=(12, 6))
        ttk.Label(output_header, text="Output / activity", style="Section.TLabel").pack(side="left")
        ttk.Button(output_header, text="Clear", command=self.clear_output).pack(side="right")
        output_frame = ttk.Frame(self.shell)
        output_frame.pack(fill="x")
        self.output = tk.Text(output_frame, height=8, wrap="word", relief="flat", padx=12, pady=10,
                              font=("Cascadia Mono", 9), undo=False, state="disabled")
        self.output.pack(side="left", fill="both", expand=True)
        self.output_scroll = ttk.Scrollbar(output_frame, orient="vertical", command=self.output.yview)
        self.output_scroll.pack(side="right", fill="y")
        self.output.configure(yscrollcommand=self.output_scroll.set)
        self.status_var = tk.StringVar(value="Ready")
        self.status = ttk.Label(self.shell, textvariable=self.status_var, style="Hint.TLabel", anchor="w")
        self.status.pack(fill="x", pady=(7, 0))

    def _make_ad_tab(self) -> None:
        self.ad_tab.columnconfigure(1, weight=1)
        self.ad_tab.rowconfigure(0, weight=1)
        sidebar = ttk.Frame(self.ad_tab, width=310)
        sidebar.grid(row=0, column=0, sticky="nsw", padx=(0, 16))
        sidebar.grid_propagate(False)
        ttk.Label(sidebar, text="ACTIVE DIRECTORY", style="Eyebrow.TLabel").pack(anchor="w", pady=(0, 7))
        ttk.Label(sidebar, text="Inventory", style="Section.TLabel").pack(anchor="w", pady=(0, 7))

        self.ad_status_var = tk.StringVar(value="Checking Active Directory module…")
        self.ad_status_label = ttk.Label(sidebar, textvariable=self.ad_status_var, style="StatusCard.TLabel",
                                         wraplength=275, justify="left", padding=10)
        self.ad_status_label.pack(fill="x", pady=(0, 10))
        ttk.Button(sidebar, text="Refresh module status", command=self.refresh_ad_status).pack(fill="x", pady=(0, 12))
        for caption, action in [
            ("Domain overview", "Domain overview"),
            ("All users", "All users"),
            ("All groups", "All groups"),
            ("All computers", "All computers"),
            ("Disabled users", "Disabled users"),
            ("Locked users", "Locked users"),
        ]:
            ttk.Button(sidebar, text=caption, command=lambda a=action: self.start_ad_action(a)).pack(fill="x", pady=3)

        content = ttk.Frame(self.ad_tab)
        content.grid(row=0, column=1, sticky="nsew")
        content.rowconfigure(1, weight=1)
        content.columnconfigure(0, weight=1)
        ttk.Label(content, text="Search and inspect", style="Section.TLabel").grid(row=0, column=0, sticky="w", pady=(0, 8))
        lookup = ttk.Frame(content)
        lookup.grid(row=0, column=0, sticky="e", pady=(0, 8))
        self.ad_query_var = tk.StringVar()
        self.ad_query_entry = ttk.Entry(lookup, textvariable=self.ad_query_var, width=25)
        self.ad_query_entry.pack(side="left", padx=(0, 6))
        self.ad_query_entry.bind("<Return>", lambda _e: self.start_ad_action("Find users"))
        for label, action in [("Find users", "Find users"), ("Find groups", "Find groups"),
                              ("Find computers", "Find computers"), ("Group members", "Group members"),
                              ("User details", "User details")]:
            ttk.Button(lookup, text=label, command=lambda a=action: self.start_ad_action(a)).pack(side="left", padx=2)
        self.ad_tree = self._make_tree(content, row=1, columns=("Name", "Account", "Type", "Details"),
                                       headings=("Name", "Account / UPN", "Type / State", "Additional details"),
                                       widths=(220, 210, 150, 330))
        ttk.Button(content, text="Export AD results to CSV…", command=self.export_ad).grid(row=2, column=0, sticky="e", pady=(9, 0))

    def _make_explorer_tab(self) -> None:
        self.explorer_tab.columnconfigure(0, weight=1)
        self.explorer_tab.rowconfigure(2, weight=1)
        ttk.Label(self.explorer_tab, text="WINDOWS EXPLORER", style="Eyebrow.TLabel").grid(row=0, column=0, sticky="w", pady=(0, 8))
        ttk.Label(self.explorer_tab, text="Folder permissions", style="Section.TLabel").grid(row=1, column=0, sticky="w", pady=(0, 10))
        path_row = ttk.Frame(self.explorer_tab)
        path_row.grid(row=2, column=0, sticky="new", pady=(0, 10))
        path_row.columnconfigure(0, weight=1)
        self.folder_var = tk.StringVar()
        ttk.Entry(path_row, textvariable=self.folder_var).grid(row=0, column=0, sticky="ew", padx=(0, 8))
        ttk.Button(path_row, text="Browse…", command=self.choose_folder).grid(row=0, column=1, padx=(0, 8))
        self.recursive_var = tk.BooleanVar(value=True)
        ttk.Checkbutton(path_row, text="Include subfolders", variable=self.recursive_var).grid(row=0, column=2, padx=(0, 12))
        ttk.Button(path_row, text="Scan permissions", style="Accent.TButton", command=self.start_permission_scan).grid(row=0, column=3)
        self.permission_tree = self._make_tree(
            self.explorer_tab, row=3,
            columns=("FolderPath", "Identity", "Permission", "AccessType", "Inherited", "Rights"),
            headings=("Folder path", "User / group", "Permission", "Allow / Deny", "Inherited", "Access rights"),
            widths=(270, 220, 135, 105, 85, 280),
        )
        self.explorer_tab.rowconfigure(3, weight=1)
        controls = ttk.Frame(self.explorer_tab)
        controls.grid(row=4, column=0, sticky="e", pady=(9, 0))
        ttk.Button(controls, text="Export permissions to CSV…", command=self.export_permissions).pack(side="right")

    def _make_tree(self, parent: ttk.Frame, row: int, columns: tuple[str, ...], headings: tuple[str, ...], widths: tuple[int, ...]) -> ttk.Treeview:
        wrapper = ttk.Frame(parent)
        wrapper.grid(row=row, column=0, sticky="nsew")
        parent.rowconfigure(row, weight=1)
        parent.columnconfigure(0, weight=1)
        tree = ttk.Treeview(wrapper, columns=columns, show="headings", selectmode="extended")
        for column, heading, width in zip(columns, headings, widths):
            tree.heading(column, text=heading)
            tree.column(column, width=width, minwidth=80, anchor="w", stretch=True)
        vertical = ttk.Scrollbar(wrapper, orient="vertical", command=tree.yview)
        horizontal = ttk.Scrollbar(wrapper, orient="horizontal", command=tree.xview)
        tree.configure(yscrollcommand=vertical.set, xscrollcommand=horizontal.set)
        tree.grid(row=0, column=0, sticky="nsew")
        vertical.grid(row=0, column=1, sticky="ns")
        horizontal.grid(row=1, column=0, sticky="ew")
        wrapper.rowconfigure(0, weight=1)
        wrapper.columnconfigure(0, weight=1)
        return tree

    def log(self, message: str) -> None:
        stamp = datetime.now().strftime("%H:%M:%S")
        self.output.configure(state="normal")
        self.output.insert("end", f"[{stamp}]  {message}\n")
        self.output.see("end")
        self.output.configure(state="disabled")

    def clear_output(self) -> None:
        self.output.configure(state="normal")
        self.output.delete("1.0", "end")
        self.output.configure(state="disabled")

    def set_busy(self, busy: bool, message: str = "Ready") -> None:
        self.active_job = busy
        self.status_var.set(message)

    def submit_job(self, label: str, work: Callable[[], Any], on_success: Callable[[Any], None]) -> None:
        if self.active_job:
            self.log("A task is already running. Wait for it to finish before starting another.")
            return
        self.set_busy(True, f"Running: {label}…")
        self.log(f"Started: {label}")

        def worker() -> None:
            try:
                self.events.put(("success", (label, work(), on_success)))
            except Exception as exc:  # surfaced in the UI thread
                self.events.put(("error", (label, str(exc))))

        self.executor.submit(worker)

    def _poll_events(self) -> None:
        try:
            while True:
                kind, payload = self.events.get_nowait()
                if kind == "success":
                    label, result, callback = payload
                    self.set_busy(False, "Ready")
                    callback(result)
                    self.log(f"Completed: {label}")
                else:
                    label, error = payload
                    self.set_busy(False, "Ready")
                    self.log(f"ERROR — {label}: {error}")
                    if label == "Active Directory module check":
                        self.ad_status_var.set("Active Directory module status unavailable. See output.")
        except queue.Empty:
            pass
        self.root.after(100, self._poll_events)

    def refresh_ad_status(self) -> None:
        self.ad_status_var.set("Checking Active Directory module…")
        script = """
$ErrorActionPreference = 'Stop'
try {
    $m = Get-Module -ListAvailable -Name ActiveDirectory | Select-Object -First 1
    if ($m) { [pscustomobject]@{ Available=$true; Version=[string]$m.Version } | ConvertTo-Json -Compress }
    else { [pscustomobject]@{ Available=$false; Version='' } | ConvertTo-Json -Compress }
} catch { [Console]::Error.WriteLine($_.Exception.Message); exit 1 }
"""

        def done(raw: str) -> None:
            result = json.loads(raw) if raw else {"Available": False}
            if result.get("Available"):
                self.ad_status_var.set(f"Active Directory module found · v{result.get('Version', '?')}\nUsing the current Windows sign in.")
            else:
                self.ad_status_var.set("Active Directory module not found. Install RSAT: Active Directory Domain Services tools.")
        self.submit_job("Active Directory module check", lambda: run_powershell(script), done)

    def start_ad_action(self, action: str) -> None:
        term = self.ad_query_var.get().strip()
        if action in {"Find users", "Find groups", "Find computers", "Group members", "User details"} and not term:
            messagebox.showinfo("Search value needed", "Enter a name or account in the search field first.", parent=self.root)
            return
        self.submit_job(action, lambda: ad_query(action, term), lambda rows: self.show_ad_rows(action, rows))

    def show_ad_rows(self, action: str, rows: list[dict[str, Any]]) -> None:
        self.ad_rows = rows
        self._clear_tree(self.ad_tree)
        for row in rows[:DISPLAY_LIMIT]:
            name = self._first(row, "Name", "DNSRoot", "SamAccountName")
            account = self._first(row, "SamAccountName", "UserPrincipalName", "NetBIOSName", "Forest")
            kind = self._first(row, "ObjectClass", "GroupCategory", "OperatingSystem", "DomainMode")
            state = []
            for field in ("Enabled", "LockedOut", "GroupScope"):
                if row.get(field) not in (None, ""):
                    state.append(f"{field}: {row[field]}")
            detail = "; ".join(state) or "; ".join(f"{k}: {v}" for k, v in row.items()
                                                         if k not in {"Name", "SamAccountName", "UserPrincipalName", "ObjectClass", "GroupCategory", "OperatingSystem", "DomainMode"} and v not in (None, ""))
            self.ad_tree.insert("", "end", values=(name, account, kind or "; ".join(state), detail))
        self.log(f"{action}: {len(rows):,} result(s).")
        if len(rows) > DISPLAY_LIMIT:
            self.log(f"Showing the first {DISPLAY_LIMIT:,} rows; all rows remain available for CSV export.")

    @staticmethod
    def _first(row: dict[str, Any], *keys: str) -> str:
        for key in keys:
            value = row.get(key)
            if value not in (None, ""):
                return str(value)
        return ""

    def choose_folder(self) -> None:
        selected = filedialog.askdirectory(title="Choose a folder to audit", mustexist=True)
        if selected:
            self.folder_var.set(selected)

    def start_permission_scan(self) -> None:
        folder = os.path.normpath(self.folder_var.get().strip().strip('"'))
        if not folder:
            messagebox.showinfo("Folder needed", "Choose a folder to scan first.", parent=self.root)
            return

        def done(result: tuple[list[dict[str, Any]], list[str], int]) -> None:
            rows, issues, count = result
            self.permission_rows = rows
            self._clear_tree(self.permission_tree)
            for row in rows[:DISPLAY_LIMIT]:
                self.permission_tree.insert("", "end", values=tuple(row.get(k, "") for k in
                    ("FolderPath", "Identity", "Permission", "AccessType", "IsInherited", "Rights")))
            self.log(f"Scanned {count:,} folder(s); found {len(rows):,} access rule(s).")
            for issue in issues[:30]:
                self.log(f"WARNING — {issue}")
            if len(issues) > 30:
                self.log(f"{len(issues) - 30:,} additional folder access warning(s) omitted from the log.")
            if len(rows) > DISPLAY_LIMIT:
                self.log(f"Showing the first {DISPLAY_LIMIT:,} rows; all rows remain available for CSV export.")

        self.submit_job("Folder permission scan", lambda: fetch_folder_permissions(folder, self.recursive_var.get()), done)

    @staticmethod
    def _clear_tree(tree: ttk.Treeview) -> None:
        children = tree.get_children("")
        if children:
            tree.delete(*children)

    def export_ad(self) -> None:
        self._export_rows(self.ad_rows, "ad_audit", "Active Directory results")

    def export_permissions(self) -> None:
        self._export_rows(self.permission_rows, "folder_permissions", "Folder permission results")

    def _export_rows(self, rows: list[dict[str, Any]], base: str, label: str) -> None:
        if not rows:
            messagebox.showinfo("No results", f"Run an audit before exporting {label.lower()}.", parent=self.root)
            return
        path = filedialog.asksaveasfilename(
            title=f"Export {label}", defaultextension=".csv",
            initialfile=f"{base}_{datetime.now():%Y%m%d_%H%M%S}.csv",
            filetypes=[("CSV files", "*.csv"), ("All files", "*.*")],
        )
        if not path:
            return
        columns: list[str] = []
        for row in rows:
            for key in row:
                if key not in columns:
                    columns.append(key)
        try:
            with open(path, "w", newline="", encoding="utf-8-sig") as handle:
                writer = csv.DictWriter(handle, fieldnames=columns, extrasaction="ignore")
                writer.writeheader()
                writer.writerows(rows)
            self.log(f"Exported {len(rows):,} row(s) to {path}")
            self.status_var.set(f"Exported {len(rows):,} rows")
        except OSError as exc:
            messagebox.showerror("Export failed", str(exc), parent=self.root)

    def toggle_theme(self) -> None:
        self.theme = "dark" if self.theme == "light" else "light"
        self.apply_theme()

    def apply_theme(self) -> None:
        if self.theme == "dark":
            p = {"bg": "#111827", "panel": "#182235", "field": "#0f1724", "fg": "#e5edf7",
                 "muted": "#91a2b9", "line": "#2b3a50", "accent": "#47c2a3", "accent_fg": "#08231c",
                 "select": "#245b56", "output": "#090f19"}
            self.theme_button.configure(text="☀  Light mode")
        else:
            p = {"bg": "#f3f6fa", "panel": "#ffffff", "field": "#ffffff", "fg": "#182335",
                 "muted": "#68778d", "line": "#dce3ed", "accent": "#087f70", "accent_fg": "#ffffff",
                 "select": "#d9eee9", "output": "#111827"}
            self.theme_button.configure(text="☾  Dark mode")
        self.palette = p
        self.root.configure(bg=p["bg"])
        self.style.configure(".", background=p["bg"], foreground=p["fg"], font=("Segoe UI", 10))
        self.style.configure("TFrame", background=p["bg"])
        self.style.configure("TLabel", background=p["bg"], foreground=p["fg"])
        self.style.configure("Title.TLabel", font=("Segoe UI Semibold", 19), background=p["bg"], foreground=p["fg"])
        self.style.configure("Section.TLabel", font=("Segoe UI Semibold", 12), background=p["bg"], foreground=p["fg"])
        self.style.configure("Eyebrow.TLabel", font=("Segoe UI Semibold", 8), background=p["bg"], foreground=p["accent"])
        self.style.configure("Hint.TLabel", font=("Segoe UI", 8), background=p["bg"], foreground=p["muted"])
        self.style.configure("StatusCard.TLabel", background=p["panel"], foreground=p["fg"], borderwidth=1,
                             relief="solid", bordercolor=p["line"], font=("Segoe UI", 9))
        self.style.configure("TButton", background=p["panel"], foreground=p["fg"], padding=(9, 6),
                             bordercolor=p["line"], focusthickness=1, focuscolor=p["accent"])
        self.style.map("TButton", background=[("active", p["select"]), ("disabled", p["bg"])],
                       foreground=[("disabled", p["muted"])])
        self.style.configure("Accent.TButton", background=p["accent"], foreground=p["accent_fg"],
                             font=("Segoe UI Semibold", 9), padding=(12, 7))
        self.style.map("Accent.TButton", background=[("active", p["accent"])])
        self.style.configure("TEntry", fieldbackground=p["field"], foreground=p["fg"], insertcolor=p["fg"],
                             bordercolor=p["line"], padding=7)
        self.style.configure("TCheckbutton", background=p["bg"], foreground=p["fg"])
        self.style.map("TCheckbutton", background=[("active", p["bg"])])
        self.style.configure("TNotebook", background=p["bg"], borderwidth=0)
        self.style.configure("TNotebook.Tab", background=p["panel"], foreground=p["muted"], padding=(16, 9),
                             bordercolor=p["line"])
        self.style.map("TNotebook.Tab", background=[("selected", p["bg"])], foreground=[("selected", p["accent"])])
        self.style.configure("Treeview", background=p["panel"], fieldbackground=p["panel"], foreground=p["fg"],
                             rowheight=26, bordercolor=p["line"])
        self.style.configure("Treeview.Heading", background=p["bg"], foreground=p["muted"],
                             font=("Segoe UI Semibold", 9), relief="flat")
        self.style.map("Treeview", background=[("selected", p["select"])], foreground=[("selected", p["fg"])])
        self.output.configure(background=p["output"], foreground="#d5e2f2" if self.theme == "dark" else "#e5edf7",
                              insertbackground=p["fg"], selectbackground=p["accent"])

    def close(self) -> None:
        self.executor.shutdown(wait=False, cancel_futures=True)
        self.root.destroy()


def main() -> None:
    if os.name != "nt":
        print("Directory & Access Auditor requires Windows.")
        return
    root = tk.Tk()
    app = AuditToolkit(root)
    root.protocol("WM_DELETE_WINDOW", app.close)
    root.mainloop()


if __name__ == "__main__":
    main()

