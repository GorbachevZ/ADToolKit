# Directory & Access Auditor

A small Windows desktop toolkit for read-only Active Directory review and NTFS folder permission audits. It uses Python's built-in Tkinter UI and Windows PowerShell; there are no third-party Python dependencies.

## Start

1. Install Python 3 for Windows with **Tcl/Tk** enabled.
2. For Active Directory features, install the RSAT **Active Directory Domain Services and Lightweight Directory Tools** feature and run the app on a domain-connected Windows account.
3. Double-click `run_audit_toolkit.bat`, or run `py -3 audit_toolkit.py` from this folder.

The app uses the current Windows sign-in for directory and file access. It does not store credentials.

## Active Directory tab

- Domain and forest overview; user, group, computer, and OU inventories
- Disabled and locked users, expired passwords and accounts, and accounts whose passwords never expire
- Inactive user and computer reports with an adjustable age threshold (1–3,650 days; default 90)
- Search users, groups, and computers by name or account; search OUs by name
- Inspect users and groups, and list recursive group membership
- Export the current AD result set to CSV

AD actions require the Windows PowerShell `ActiveDirectory` module. The status card reports whether it is available. Access follows the signed-in account's directory permissions.

## Explorer Permissions tab

Choose a folder and scan its NTFS access control entries. Options include subfolders and files, filtering by identity/path/permission, and showing explicit entries only. Results include the resolved account or group, a common permission label (such as **Modify** or **Full Control**), raw rights, Allow/Deny, inheritance, owner, and whether inheritance is blocked. You can open folders, reveal files in Explorer, copy paths, and export the currently visible result set to CSV. The table shows up to 5,000 rows at once.

Scans can take time on large trees. Results are limited to items the signed-in account can enumerate and read ACLs for. The CSV lists configured ACL entries; it does not calculate effective access through nested groups, SMB share permissions, or Allow/Deny precedence.

## Interface

The app includes separate AD and Explorer tabs, a shared activity log, result counts, CSV export buttons, and a light/dark theme toggle. All built-in directory and permission actions are read-only.

