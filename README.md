# Directory & Access Auditor

A small Windows desktop toolkit for read-only Active Directory review and NTFS folder permission audits. It uses Python's built-in Tkinter UI and Windows PowerShell; there are no third-party Python dependencies.

## Start

1. Install Python 3 for Windows with **Tcl/Tk** enabled.
2. For Active Directory features, install the RSAT **Active Directory Domain Services and Lightweight Directory Tools** feature and run the app on a domain-connected Windows account.
3. Double-click `run_audit_toolkit.bat`, or run `py -3 audit_toolkit.py` from this folder.

The app uses the current Windows sign-in for directory and file access. It does not store credentials.

## Active Directory tab

- Domain and forest overview
- User, group, and computer inventory
- Disabled and locked user lists
- Search users, groups, and computers by name or account
- Inspect a user and list recursive group members
- Export the current AD results to CSV

AD actions require the Windows PowerShell `ActiveDirectory` module. The status card reports whether it is available. Access follows the signed-in account's directory permissions.

## Explorer Permissions tab

Choose a folder, optionally include subfolders, and scan its NTFS access control entries. The results include the resolved Windows account or group name, a common permission label (such as **Modify** or **Full Control**), the underlying rights, Allow/Deny, and inheritance details. Export the complete result set to CSV; the table shows up to 5,000 rows at once.

Folder scans can take time on large trees and only include folders the signed-in account can enumerate. The CSV lists ACL entries as configured; it does not calculate effective access through nested groups, share permissions, or deny/allow precedence.

## Interface

The app includes separate AD and Explorer tabs, a shared activity/output pane, CSV export buttons, and a light/dark theme toggle. All built-in directory and permission actions are read-only.

