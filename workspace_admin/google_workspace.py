"""
workspace_admin/google_workspace.py

Simulates Google Workspace Admin SDK operations for AlphaSights:
- User account provisioning and deprovisioning
- Google Group management (create, add/remove members, delete)
- Shared Drive lifecycle management
- Gmail delegation and forwarding rules
- Org Unit (OU) management
"""

from __future__ import annotations

import secrets
from dataclasses import dataclass, field
from datetime import datetime, timezone
from enum import Enum
from typing import Any


class AccountStatus(Enum):
    ACTIVE = "active"
    SUSPENDED = "suspended"
    DELETED = "deleted"


class GroupRole(Enum):
    OWNER = "OWNER"
    MANAGER = "MANAGER"
    MEMBER = "MEMBER"


@dataclass
class WorkspaceUser:
    """Represents a Google Workspace user account."""
    primary_email: str
    first_name: str
    last_name: str
    org_unit_path: str
    job_title: str = ""
    department: str = ""
    status: AccountStatus = AccountStatus.ACTIVE
    recovery_email: str = ""
    aliases: list[str] = field(default_factory=list)
    delegated_mailboxes: list[str] = field(default_factory=list)
    created_at: datetime = field(default_factory=lambda: datetime.now(timezone.utc))
    last_updated: datetime = field(default_factory=lambda: datetime.now(timezone.utc))
    _id: str = field(default_factory=lambda: secrets.token_hex(10))

    @property
    def user_id(self) -> str:
        return self._id

    @property
    def display_name(self) -> str:
        return f"{self.first_name} {self.last_name}"

    @property
    def full_name(self) -> str:
        return self.display_name


@dataclass
class GoogleGroup:
    """Represents a Google Workspace Group."""
    email: str
    name: str
    description: str = ""
    members: dict[str, GroupRole] = field(default_factory=dict)
    external_members_allowed: bool = False
    created_at: datetime = field(default_factory=lambda: datetime.now(timezone.utc))
    _id: str = field(default_factory=lambda: secrets.token_hex(8))

    @property
    def group_id(self) -> str:
        return self._id

    @property
    def member_count(self) -> int:
        return len(self.members)


@dataclass
class SharedDrive:
    """Represents a Google Workspace Shared Drive (Team Drive)."""
    name: str
    organizer: str  # user email who is the primary organizer
    members: dict[str, str] = field(default_factory=dict)  # email -> role
    hidden: bool = False
    created_at: datetime = field(default_factory=lambda: datetime.now(timezone.utc))
    _id: str = field(default_factory=lambda: "0A" + secrets.token_hex(9))

    @property
    def drive_id(self) -> str:
        return self._id


# Standard Org Unit paths for AlphaSights
ORG_UNIT_PATHS: dict[str, str] = {
    "Engineering": "/AlphaSights/Engineering",
    "Finance": "/AlphaSights/Finance",
    "Sales": "/AlphaSights/Sales",
    "HR": "/AlphaSights/HR",
    "IT": "/AlphaSights/IT",
    "Operations": "/AlphaSights/Operations",
    "Executive": "/AlphaSights/Executive",
}

# Default Shared Drive roles
SHARED_DRIVE_ROLES = {
    "organizer": "organizer",
    "fileOrganizer": "fileOrganizer",
    "writer": "writer",
    "commenter": "commenter",
    "reader": "reader",
}


class GoogleWorkspaceAdmin:
    """
    Simulates Google Workspace Admin operations using the Admin SDK pattern.
    Manages users, groups, and shared drives for AlphaSights.
    """

    def __init__(self, domain: str = "alphasights.com", admin_email: str = "it-admin@alphasights.com"):
        self._domain = domain
        self._admin_email = admin_email
        self._users: dict[str, WorkspaceUser] = {}
        self._groups: dict[str, GoogleGroup] = {}
        self._shared_drives: dict[str, SharedDrive] = {}
        self._audit_log: list[dict[str, Any]] = []

    # ------------------------------------------------------------------ #
    # USER MANAGEMENT
    # ------------------------------------------------------------------ #

    def create_user(
        self,
        first_name: str,
        last_name: str,
        department: str,
        job_title: str = "",
        recovery_email: str = "",
    ) -> WorkspaceUser:
        """
        Create a new Workspace user:
        - Generate primary email from name + domain
        - Assign to correct Org Unit
        - Set job title and department
        """
        # Generate primary email
        email_local = f"{first_name.lower()}.{last_name.lower()}"
        primary_email = f"{email_local}@{self._domain}"

        # Handle duplicate emails
        counter = 1
        while primary_email in self._users:
            primary_email = f"{email_local}{counter}@{self._domain}"
            counter += 1

        org_unit = ORG_UNIT_PATHS.get(department, f"/AlphaSights/{department}")

        user = WorkspaceUser(
            primary_email=primary_email,
            first_name=first_name,
            last_name=last_name,
            org_unit_path=org_unit,
            job_title=job_title,
            department=department,
            recovery_email=recovery_email,
        )

        self._users[primary_email] = user
        self._log_event("user.created", primary_email, f"Created Workspace user {user.display_name} in {org_unit}")
        return user

    def suspend_user(self, email: str) -> WorkspaceUser:
        """Suspend a user account (e.g., for leaver or security incident)."""
        user = self._get_user(email)
        user.status = AccountStatus.SUSPENDED
        user.last_updated = datetime.now(timezone.utc)
        self._log_event("user.suspended", email, f"Suspended account for {user.display_name}")
        return user

    def delete_user(self, email: str) -> WorkspaceUser:
        """Delete a user account (final step after 30-day retention period)."""
        user = self._get_user(email)
        user.status = AccountStatus.DELETED
        user.last_updated = datetime.now(timezone.utc)
        self._log_event("user.deleted", email, f"Deleted account for {user.display_name}")
        return user

    def add_email_alias(self, email: str, alias: str) -> WorkspaceUser:
        """Add an email alias to a user account."""
        user = self._get_user(email)
        if alias not in user.aliases:
            user.aliases.append(alias)
            user.last_updated = datetime.now(timezone.utc)
            self._log_event("user.alias.added", email, f"Added alias {alias} to {email}")
        return user

    def set_mail_delegation(self, delegator_email: str, delegate_email: str) -> WorkspaceUser:
        """Grant a delegate access to manage another user's mailbox (e.g., EA for exec)."""
        user = self._get_user(delegator_email)
        # Validate delegate exists
        self._get_user(delegate_email)
        if delegate_email not in user.delegated_mailboxes:
            user.delegated_mailboxes.append(delegate_email)
            user.last_updated = datetime.now(timezone.utc)
            self._log_event(
                "user.delegation.added",
                delegator_email,
                f"Granted {delegate_email} mail delegation access to {delegator_email}",
            )
        return user

    def update_org_unit(self, email: str, new_department: str) -> WorkspaceUser:
        """Move a user to a different Org Unit (used during mover process)."""
        user = self._get_user(email)
        old_ou = user.org_unit_path
        new_ou = ORG_UNIT_PATHS.get(new_department, f"/AlphaSights/{new_department}")
        user.org_unit_path = new_ou
        user.department = new_department
        user.last_updated = datetime.now(timezone.utc)
        self._log_event(
            "user.orgUnit.changed",
            email,
            f"Moved {user.display_name} from {old_ou} to {new_ou}",
        )
        return user

    # ------------------------------------------------------------------ #
    # GROUP MANAGEMENT
    # ------------------------------------------------------------------ #

    def create_group(
        self,
        name: str,
        email: str,
        description: str = "",
        external_members_allowed: bool = False,
    ) -> GoogleGroup:
        """Create a new Google Group."""
        if email in self._groups:
            raise ValueError(f"Group '{email}' already exists.")
        group = GoogleGroup(
            email=email,
            name=name,
            description=description,
            external_members_allowed=external_members_allowed,
        )
        self._groups[email] = group
        self._log_event("group.created", email, f"Created group {name} ({email})")
        return group

    def add_group_member(
        self,
        group_email: str,
        member_email: str,
        role: GroupRole = GroupRole.MEMBER,
    ) -> GoogleGroup:
        """Add a member to a Google Group."""
        group = self._get_group(group_email)
        group.members[member_email] = role
        self._log_event(
            "group.member.added",
            group_email,
            f"Added {member_email} to {group.name} as {role.value}",
        )
        return group

    def remove_group_member(self, group_email: str, member_email: str) -> GoogleGroup:
        """Remove a member from a Google Group."""
        group = self._get_group(group_email)
        if member_email not in group.members:
            raise KeyError(f"{member_email} is not a member of {group_email}")
        del group.members[member_email]
        self._log_event("group.member.removed", group_email, f"Removed {member_email} from {group.name}")
        return group

    def delete_group(self, group_email: str) -> GoogleGroup:
        """Delete a Google Group."""
        group = self._get_group(group_email)
        del self._groups[group_email]
        self._log_event("group.deleted", group_email, f"Deleted group {group.name}")
        return group

    def list_group_members(self, group_email: str) -> dict[str, str]:
        """Return a dict of member_email -> role for a group."""
        group = self._get_group(group_email)
        return {email: role.value for email, role in group.members.items()}

    # ------------------------------------------------------------------ #
    # SHARED DRIVE MANAGEMENT
    # ------------------------------------------------------------------ #

    def create_shared_drive(self, name: str, organizer_email: str) -> SharedDrive:
        """Create a new Shared Drive with the given organizer."""
        self._get_user(organizer_email)  # validate organizer exists
        drive = SharedDrive(
            name=name,
            organizer=organizer_email,
            members={organizer_email: "organizer"},
        )
        self._shared_drives[drive.drive_id] = drive
        self._log_event("drive.created", organizer_email, f"Created Shared Drive '{name}' (ID: {drive.drive_id})")
        return drive

    def add_drive_member(self, drive_id: str, member_email: str, role: str = "writer") -> SharedDrive:
        """Add a member to a Shared Drive with a given role."""
        if role not in SHARED_DRIVE_ROLES:
            raise ValueError(f"Invalid role '{role}'. Must be one of: {list(SHARED_DRIVE_ROLES.keys())}")
        drive = self._get_drive(drive_id)
        drive.members[member_email] = role
        self._log_event(
            "drive.member.added",
            member_email,
            f"Added {member_email} to Shared Drive '{drive.name}' as {role}",
        )
        return drive

    def remove_drive_member(self, drive_id: str, member_email: str) -> SharedDrive:
        """Remove a member from a Shared Drive."""
        drive = self._get_drive(drive_id)
        if member_email not in drive.members:
            raise KeyError(f"{member_email} is not a member of drive '{drive.name}'")
        if drive.members[member_email] == "organizer" and member_email == drive.organizer:
            raise ValueError("Cannot remove the primary organizer from a Shared Drive.")
        del drive.members[member_email]
        self._log_event(
            "drive.member.removed",
            member_email,
            f"Removed {member_email} from Shared Drive '{drive.name}'",
        )
        return drive

    # ------------------------------------------------------------------ #
    # REPORTING
    # ------------------------------------------------------------------ #

    def list_users(self, status: AccountStatus | None = None) -> list[WorkspaceUser]:
        users = list(self._users.values())
        if status:
            users = [u for u in users if u.status == status]
        return users

    def list_groups(self) -> list[GoogleGroup]:
        return list(self._groups.values())

    def get_audit_log(self) -> list[dict[str, Any]]:
        return list(self._audit_log)

    def get_user(self, email: str) -> WorkspaceUser | None:
        return self._users.get(email)

    def get_group(self, email: str) -> GoogleGroup | None:
        return self._groups.get(email)

    # ------------------------------------------------------------------ #
    # PRIVATE HELPERS
    # ------------------------------------------------------------------ #

    def _get_user(self, email: str) -> WorkspaceUser:
        user = self._users.get(email)
        if user is None:
            raise KeyError(f"Workspace user '{email}' not found.")
        return user

    def _get_group(self, email: str) -> GoogleGroup:
        group = self._groups.get(email)
        if group is None:
            raise KeyError(f"Google Group '{email}' not found.")
        return group

    def _get_drive(self, drive_id: str) -> SharedDrive:
        drive = self._shared_drives.get(drive_id)
        if drive is None:
            raise KeyError(f"Shared Drive '{drive_id}' not found.")
        return drive

    def _log_event(self, event_type: str, actor: str, description: str) -> None:
        self._audit_log.append({
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "event_type": event_type,
            "actor": actor,
            "description": description,
        })
