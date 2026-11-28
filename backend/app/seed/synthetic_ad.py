"""Synthetic-but-realistic Active Directory dataset for the demo.

A small enterprise: privileged groups, nested groups, standard + sensitive apps, a tiered
computer model, and a few deliberately over-privileged identities so risk scoring and blast
radius produce interesting results.
"""

from __future__ import annotations

# (name, display_name, enabled)
USERS = [
    ("aadmin", "Alice Admin", True),
    ("bsmith", "Bob Smith", True),
    ("chelp", "Carol Helpdesk", True),
    ("dfin", "David Finance", True),
    ("ehr", "Erin HR", True),
    ("svc_backup", "Service - Backup", True),
    ("svc_sql", "Service - SQL", True),
    ("jdoe", "Jane Doe", True),
    ("mlee", "Michael Lee", True),
    ("tlearn", "T Learn", True),
    ("oldsvc", "Legacy Service", False),
]

# Account attributes the IAM Governance Agent (Phase 1) reasons over.
# Mirrors real AD/Entra fields: adminCount (adminSDHolder), password age,
# inactivity, MFA, and service-account delegation / SPN exposure.
# Deliberately seeded with classic regulated-industry (finance/healthcare)
# audit findings: stale privileged accounts, unconstrained delegation,
# Kerberoastable service accounts, privileged users without MFA.
USER_ATTRS = {
    "aadmin": {"is_service": False, "admin_count": 1, "pwd_last_set_days": 410,
               "last_logon_days": 1, "mfa_registered": True, "password_never_expires": False,
               "department": "IT", "title": "Domain Administrator"},
    "bsmith": {"is_service": False, "admin_count": 1, "pwd_last_set_days": 210,
               "last_logon_days": 3, "mfa_registered": True, "password_never_expires": False,
               "department": "IT", "title": "Systems Engineer"},
    "chelp": {"is_service": False, "admin_count": 0, "pwd_last_set_days": 95,
              "last_logon_days": 2, "mfa_registered": True, "password_never_expires": False,
              "department": "IT Service Desk", "title": "Helpdesk Analyst"},
    "dfin": {"is_service": False, "admin_count": 0, "pwd_last_set_days": 35,
             "last_logon_days": 1, "mfa_registered": True, "password_never_expires": False,
             "department": "Finance", "title": "Payments Approver"},
    "ehr": {"is_service": False, "admin_count": 0, "pwd_last_set_days": 70,
            "last_logon_days": 4, "mfa_registered": True, "password_never_expires": False,
            "department": "HR", "title": "HR Specialist"},
    "svc_backup": {"is_service": True, "admin_count": 0, "pwd_last_set_days": 820,
                   "last_logon_days": 6, "mfa_registered": False, "password_never_expires": True,
                   "interactive_login": True, "unconstrained_delegation": True,
                   "constrained_delegation": False, "spn_count": 2,
                   "department": "IT", "title": "Backup Service Account"},
    "svc_sql": {"is_service": True, "admin_count": 0, "pwd_last_set_days": 540,
                "last_logon_days": 1, "mfa_registered": False, "password_never_expires": True,
                "interactive_login": False, "unconstrained_delegation": False,
                "constrained_delegation": True, "spn_count": 14,
                "department": "IT", "title": "SQL Service Account"},
    "jdoe": {"is_service": False, "admin_count": 0, "pwd_last_set_days": 50,
             "last_logon_days": 1, "mfa_registered": True, "password_never_expires": False,
             "department": "Finance", "title": "Financial Analyst"},
    "mlee": {"is_service": False, "admin_count": 0, "pwd_last_set_days": 60,
             "last_logon_days": 1, "mfa_registered": True, "password_never_expires": False,
             "department": "Operations", "title": "Operations Associate"},
    "tlearn": {"is_service": False, "admin_count": 1, "pwd_last_set_days": 8,
               "last_logon_days": 1, "mfa_registered": False, "password_never_expires": False,
               "department": "IT", "title": "New Admin (no MFA)"},
    "oldsvc": {"is_service": True, "admin_count": 0, "pwd_last_set_days": 900,
               "last_logon_days": 300, "mfa_registered": False, "password_never_expires": True,
               "interactive_login": True, "unconstrained_delegation": False,
               "constrained_delegation": False, "spn_count": 1,
               "department": "IT", "title": "Decommissioned Service Account"},
}

# (name, scope, privileged)
GROUPS = [
    ("Domain Admins", "global", True),
    ("Enterprise Admins", "universal", True),
    ("Server Operators", "builtin", True),
    ("Account Operators", "builtin", True),
    ("Helpdesk", "global", False),
    ("IT Admins", "global", True),
    ("Finance", "global", False),
    ("Finance Approvers", "global", False),
    ("HR", "global", False),
    ("All Staff", "global", False),
]

# user -> group direct memberships
USER_MEMBERSHIPS = [
    ("aadmin", "Domain Admins"),
    ("aadmin", "IT Admins"),
    ("bsmith", "IT Admins"),
    ("chelp", "Helpdesk"),
    ("dfin", "Finance Approvers"),
    ("ehr", "HR"),
    ("svc_backup", "Server Operators"),
    ("svc_sql", "All Staff"),
    ("jdoe", "Finance"),
    ("mlee", "All Staff"),
    ("tlearn", "Domain Admins"),
    # every user is also All Staff
    ("aadmin", "All Staff"),
    ("bsmith", "All Staff"),
    ("chelp", "All Staff"),
    ("dfin", "All Staff"),
    ("ehr", "All Staff"),
    ("oldsvc", "Server Operators"),
]

# nested group -> parent group (child MEMBER_OF parent)
GROUP_NESTING = [
    ("IT Admins", "Domain Admins"),       # IT Admins inherit Domain Admins (over-broad!)
    ("Domain Admins", "Enterprise Admins"),
    ("Finance Approvers", "Finance"),
    ("Helpdesk", "Account Operators"),     # helpdesk can manage accounts (risky)
]

# (name, sensitivity)  sensitivity in {standard, high}
APPLICATIONS = [
    ("SharePoint", "standard"),
    ("Confluence", "standard"),
    ("SAP ERP", "high"),
    ("Finance Portal", "high"),
    ("Admin Console", "high"),
    ("HR System", "high"),
    ("Email", "standard"),
]

# group -> application access
GROUP_APP_ACCESS = [
    ("All Staff", "SharePoint"),
    ("All Staff", "Confluence"),
    ("All Staff", "Email"),
    ("Finance", "Finance Portal"),
    ("Finance Approvers", "SAP ERP"),
    ("HR", "HR System"),
    ("IT Admins", "Admin Console"),
    ("Domain Admins", "Admin Console"),
]

# (name, sensitive)
PERMISSIONS = [
    ("DS-Replication-Get-Changes", True),
    ("Reset-Password", True),
    ("Read-Only-Directory", False),
    ("GPO-Edit", True),
]

# group -> permission
GROUP_PERMISSIONS = [
    ("Domain Admins", "DS-Replication-Get-Changes"),
    ("Domain Admins", "GPO-Edit"),
    ("Account Operators", "Reset-Password"),
    ("Helpdesk", "Read-Only-Directory"),
    ("IT Admins", "GPO-Edit"),
]

# (name, tier)  tier 0 = DC / crown jewels
COMPUTERS = [
    ("DC01", 0),
    ("DC02", 0),
    ("SQL01", 1),
    ("FILE01", 1),
    ("WS-JDOE", 2),
    ("WS-MLEE", 2),
]

# (group_or_user, computer)  admin-of relationships
ADMIN_OF = [
    ("Domain Admins", "DC01"),
    ("Domain Admins", "DC02"),
    ("Server Operators", "SQL01"),
    ("Server Operators", "FILE01"),
    ("svc_sql", "SQL01"),
]
