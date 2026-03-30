"""
okta_lifecycle/user_provisioning.py

Simulates Okta user lifecycle management (JML — Joiners, Movers, Leavers).
Demonstrates IAM concepts relevant to AlphaSights' Okta-based identity platform:
- User provisioning with group assignments and SSO app access
- Role/department transfer (mover) with access adjustments
- Deprovisioning and session termination (leaver)
- MFA policy enforcement
- Audit log generation
"""

from __future__ import annotations

import hashlib
import secrets
from dataclasses import dataclass, field
from datetime import datetime, timezone
from enum import Enum
from typing import Any


class UserStatus(Enum):
    STAGED = "STAGED"
    PROVISIONED = "PROVISIONED"
    ACTIVE = "ACTIVE"
    SUSPENDED = "SUSPENDED"
    DEPROVISIONED = "DEPROVISIONED"


class MFAStatus(Enum):
    NOT_ENROLLED = "NOT_ENROLLED"
    ENROLLED = "ENROLLED"
    REQUIRED = "REQUIRED"


@dataclass
class OktaUser:
    """Represents an Okta user profile."""
    login: str
    first_name: str
    last_name: str
    email: str
    department: str
    job_title: str
    manager: str = ""
    status: UserStatus = UserStatus.STAGED
    mfa_status: MFAStatus = MFAStatus.NOT_ENROLLED
    groups: list[str] = field(default_factory=list)
    app_assignments: list[str] = field(default_factory=list)
    created_at: datetime = field(default_factory=lambda: datetime.now(timezone.utc))
    last_updated: datetime = field(default_factory=lambda: datetime.now(timezone.utc))
    _id: str = field(default_factory=lambda: "00u" + secrets.token_hex(8))

    @property
    def user_id(self) -> str:
        return self._id

    @property
    def display_name(self) -> str:
        return f"{self.first_name} {self.last_name}"


@dataclass
class AuditEvent:
    """Represents a single audit log entry."""
    event_type: str
    actor: str
    target_user: str
    description: str
    timestamp: datetime = field(default_factory=lambda: datetime.now(timezone.utc))
    metadata: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return {
            "timestamp": self.timestamp.isoformat(),
            "event_type": self.event_type,
            "actor": self.actor,
            "target_user": self.target_user,
            "description": self.description,
            "metadata": self.metadata,
        }


# Department-to-group mapping (simulates Okta group rules)
DEPARTMENT_GROUPS: dict[str, list[str]] = {
    "Engineering": ["eng-all", "github-users", "aws-users", "jira-users"],
    "Finance": ["finance-all", "netsuite-users", "jira-users"],
    "Sales": ["sales-all", "salesforce-users", "jira-users"],
    "HR": ["hr-all", "bamboohr-users", "jira-users"],
    "IT": ["it-all", "okta-admins", "jamf-admins", "jira-admins", "github-users"],
    "Operations": ["ops-all", "jira-users", "confluence-users"],
}

# App-to-SSO-config mapping (simulates Okta app catalog)
SSO_APPS: dict[str, dict[str, str]] = {
    "Google Workspace": {"protocol": "SAML 2.0", "sso_url": "https://accounts.google.com/o/saml2"},
    "Slack": {"protocol": "SAML 2.0", "sso_url": "https://slack.com/sso/saml"},
    "Jira": {"protocol": "OIDC", "sso_url": "https://jira.alphasights.com/sso"},
    "Zoom": {"protocol": "SAML 2.0", "sso_url": "https://zoom.us/saml"},
    "GitHub": {"protocol": "SAML 2.0", "sso_url": "https://github.com/orgs/alphasights/sso"},
    "Salesforce": {"protocol": "SAML 2.0", "sso_url": "https://alphasights.my.salesforce.com/saml"},
    "BambooHR": {"protocol": "SAML 2.0", "sso_url": "https://alphasights.bamboohr.com/sso"},
}


class OktaLifecycleManager:
    """
    Simulates Okta user lifecycle operations for AlphaSights' JML process.
    Provides joiner provisioning, mover transitions, and leaver deprovisioning.
    """

    def __init__(self, admin_actor: str = "it-admin@alphasights.com"):
        self._users: dict[str, OktaUser] = {}
        self._audit_log: list[AuditEvent] = []
        self._admin_actor = admin_actor

    # ------------------------------------------------------------------ #
    # JOINER — provision a new employee
    # ------------------------------------------------------------------ #

    def provision_joiner(
        self,
        login: str,
        first_name: str,
        last_name: str,
        email: str,
        department: str,
        job_title: str,
        manager: str = "",
        require_mfa: bool = True,
    ) -> OktaUser:
        """
        Provision a new joiner in Okta:
        1. Create user profile
        2. Assign department groups
        3. Assign SSO apps
        4. Enforce MFA policy
        5. Activate user
        6. Write audit event
        """
        if login in self._users:
            raise ValueError(f"User '{login}' already exists in Okta.")

        user = OktaUser(
            login=login,
            first_name=first_name,
            last_name=last_name,
            email=email,
            department=department,
            job_title=job_title,
            manager=manager,
            status=UserStatus.STAGED,
            mfa_status=MFAStatus.NOT_ENROLLED,
        )

        # Assign department groups
        dept_groups = DEPARTMENT_GROUPS.get(department, ["all-staff"])
        user.groups = list(dept_groups)

        # Assign apps based on group membership
        apps_assigned: list[str] = ["Google Workspace", "Zoom"]  # everyone gets these
        for group in user.groups:
            if "github" in group:
                apps_assigned.append("GitHub")
            if "salesforce" in group:
                apps_assigned.append("Salesforce")
            if "bamboohr" in group:
                apps_assigned.append("BambooHR")
            if "jira" in group:
                apps_assigned.append("Jira")
            if "slack" in group or department in ("Engineering", "IT", "Sales"):
                if "Slack" not in apps_assigned:
                    apps_assigned.append("Slack")
        user.app_assignments = list(dict.fromkeys(apps_assigned))  # deduplicate

        # Apply MFA policy
        if require_mfa:
            user.mfa_status = MFAStatus.REQUIRED

        # Activate user
        user.status = UserStatus.ACTIVE
        user.last_updated = datetime.now(timezone.utc)

        self._users[login] = user

        self._audit_log.append(AuditEvent(
            event_type="user.lifecycle.create",
            actor=self._admin_actor,
            target_user=login,
            description=f"Joiner provisioned: {user.display_name} ({department}, {job_title})",
            metadata={
                "groups_assigned": user.groups,
                "apps_assigned": user.app_assignments,
                "mfa_required": require_mfa,
            },
        ))

        return user

    # ------------------------------------------------------------------ #
    # MOVER — transfer between departments/roles
    # ------------------------------------------------------------------ #

    def process_mover(
        self,
        login: str,
        new_department: str,
        new_job_title: str,
        new_manager: str = "",
    ) -> tuple[OktaUser, dict[str, list[str]]]:
        """
        Process a mover transition:
        1. Remove previous department groups
        2. Assign new department groups
        3. Update app assignments
        4. Return change delta
        """
        user = self._get_active_user(login)
        old_department = user.department
        old_groups = set(user.groups)
        old_apps = set(user.app_assignments)

        # Update profile
        user.department = new_department
        user.job_title = new_job_title
        if new_manager:
            user.manager = new_manager

        # Recalculate groups for new department
        new_dept_groups = set(DEPARTMENT_GROUPS.get(new_department, ["all-staff"]))
        # Preserve cross-department groups (e.g., jira-users stays if in new dept too)
        user.groups = list(new_dept_groups)

        # Recalculate app assignments
        new_apps: list[str] = ["Google Workspace", "Zoom"]
        for group in user.groups:
            if "github" in group:
                new_apps.append("GitHub")
            if "salesforce" in group:
                new_apps.append("Salesforce")
            if "bamboohr" in group:
                new_apps.append("BambooHR")
            if "jira" in group:
                new_apps.append("Jira")
            if new_department in ("Engineering", "IT", "Sales"):
                if "Slack" not in new_apps:
                    new_apps.append("Slack")
        user.app_assignments = list(dict.fromkeys(new_apps))
        user.last_updated = datetime.now(timezone.utc)

        groups_added = list(new_dept_groups - old_groups)
        groups_removed = list(old_groups - new_dept_groups)
        apps_added = list(set(user.app_assignments) - old_apps)
        apps_removed = list(old_apps - set(user.app_assignments))

        changes = {
            "groups_added": groups_added,
            "groups_removed": groups_removed,
            "apps_added": apps_added,
            "apps_removed": apps_removed,
        }

        self._audit_log.append(AuditEvent(
            event_type="user.lifecycle.update",
            actor=self._admin_actor,
            target_user=login,
            description=(
                f"Mover processed: {user.display_name} moved from {old_department} to {new_department}"
            ),
            metadata=changes,
        ))

        return user, changes

    # ------------------------------------------------------------------ #
    # LEAVER — deprovision a departing employee
    # ------------------------------------------------------------------ #

    def deprovision_leaver(self, login: str, reason: str = "resignation") -> OktaUser:
        """
        Deprovision a leaver:
        1. Suspend the user (immediate access block)
        2. Revoke all group memberships
        3. Revoke all app assignments
        4. Terminate all active sessions
        5. Deactivate account
        6. Write audit event
        """
        user = self._get_active_user(login)

        revoked_groups = list(user.groups)
        revoked_apps = list(user.app_assignments)

        # Step 1: Suspend (blocks login immediately)
        user.status = UserStatus.SUSPENDED

        # Step 2-3: Revoke all access
        user.groups = []
        user.app_assignments = []

        # Step 4: Terminate sessions (simulated)
        sessions_terminated = self._terminate_sessions(user)

        # Step 5: Deactivate
        user.status = UserStatus.DEPROVISIONED
        user.last_updated = datetime.now(timezone.utc)

        self._audit_log.append(AuditEvent(
            event_type="user.lifecycle.deactivate",
            actor=self._admin_actor,
            target_user=login,
            description=f"Leaver deprovisioned: {user.display_name} (reason: {reason})",
            metadata={
                "groups_revoked": revoked_groups,
                "apps_revoked": revoked_apps,
                "sessions_terminated": sessions_terminated,
            },
        ))

        return user

    # ------------------------------------------------------------------ #
    # MFA POLICY MANAGEMENT
    # ------------------------------------------------------------------ #

    def enforce_mfa_policy(self, login: str) -> OktaUser:
        """Enforce MFA enrollment requirement for a user."""
        user = self._get_user(login)
        user.mfa_status = MFAStatus.REQUIRED
        user.last_updated = datetime.now(timezone.utc)

        self._audit_log.append(AuditEvent(
            event_type="policy.lifecycle.update",
            actor=self._admin_actor,
            target_user=login,
            description=f"MFA policy enforced for {user.display_name}",
        ))
        return user

    def mark_mfa_enrolled(self, login: str) -> OktaUser:
        """Mark a user as having enrolled in MFA."""
        user = self._get_user(login)
        user.mfa_status = MFAStatus.ENROLLED
        user.last_updated = datetime.now(timezone.utc)
        return user

    # ------------------------------------------------------------------ #
    # HELPERS
    # ------------------------------------------------------------------ #

    def get_user(self, login: str) -> OktaUser | None:
        return self._users.get(login)

    def list_users(self, status: UserStatus | None = None) -> list[OktaUser]:
        users = list(self._users.values())
        if status:
            users = [u for u in users if u.status == status]
        return users

    def get_audit_log(self) -> list[dict[str, Any]]:
        return [event.to_dict() for event in self._audit_log]

    def get_mfa_non_compliant_users(self) -> list[OktaUser]:
        """Return active users who have MFA required but not yet enrolled."""
        return [
            u for u in self._users.values()
            if u.status == UserStatus.ACTIVE
            and u.mfa_status == MFAStatus.REQUIRED
        ]

    def _get_user(self, login: str) -> OktaUser:
        user = self._users.get(login)
        if user is None:
            raise KeyError(f"User '{login}' not found in Okta.")
        return user

    def _get_active_user(self, login: str) -> OktaUser:
        user = self._get_user(login)
        if user.status not in (UserStatus.ACTIVE, UserStatus.PROVISIONED):
            raise ValueError(f"User '{login}' is not active (status: {user.status.value}).")
        return user

    @staticmethod
    def _terminate_sessions(user: OktaUser) -> int:
        """Simulate session termination — returns count of sessions cleared."""
        # Deterministic simulation based on user ID
        session_seed = int(hashlib.md5(user.user_id.encode()).hexdigest()[:4], 16)
        return (session_seed % 4) + 1
