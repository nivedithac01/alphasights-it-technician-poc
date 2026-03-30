"""
tests/test_workspace_admin.py

Tests for Google Workspace admin automation module.
"""

import pytest
from workspace_admin.google_workspace import (
    GoogleWorkspaceAdmin,
    AccountStatus,
    GroupRole,
    ORG_UNIT_PATHS,
)


@pytest.fixture
def admin():
    return GoogleWorkspaceAdmin(domain="alphasights.com", admin_email="it-admin@alphasights.com")


@pytest.fixture
def alice(admin):
    return admin.create_user(
        first_name="Alice",
        last_name="Chapman",
        department="Engineering",
        job_title="Software Engineer",
        recovery_email="alice.personal@example.com",
    )


@pytest.fixture
def bob(admin):
    return admin.create_user(
        first_name="Bob",
        last_name="Martin",
        department="Finance",
        job_title="Finance Analyst",
    )


class TestUserCreation:
    def test_user_primary_email_format(self, alice):
        assert alice.primary_email == "alice.chapman@alphasights.com"

    def test_user_is_active_on_creation(self, alice):
        assert alice.status == AccountStatus.ACTIVE

    def test_user_org_unit_assigned(self, alice):
        assert alice.org_unit_path == ORG_UNIT_PATHS["Engineering"]

    def test_user_job_title_stored(self, alice):
        assert alice.job_title == "Software Engineer"

    def test_user_recovery_email_stored(self, alice):
        assert alice.recovery_email == "alice.personal@example.com"

    def test_user_display_name(self, alice):
        assert alice.display_name == "Alice Chapman"

    def test_duplicate_email_gets_suffix(self, admin, alice):
        duplicate = admin.create_user(
            first_name="Alice",
            last_name="Chapman",
            department="Sales",
            job_title="Sales Analyst",
        )
        assert duplicate.primary_email == "alice.chapman1@alphasights.com"

    def test_user_id_generated(self, alice):
        assert alice.user_id is not None
        assert len(alice.user_id) > 0

    def test_audit_log_records_creation(self, admin, alice):
        log = admin.get_audit_log()
        assert any(e["event_type"] == "user.created" for e in log)


class TestUserManagement:
    def test_suspend_user(self, admin, alice):
        user = admin.suspend_user(alice.primary_email)
        assert user.status == AccountStatus.SUSPENDED

    def test_delete_user(self, admin, alice):
        user = admin.delete_user(alice.primary_email)
        assert user.status == AccountStatus.DELETED

    def test_add_email_alias(self, admin, alice):
        alias = "a.chapman@alphasights.com"
        admin.add_email_alias(alice.primary_email, alias)
        assert alias in alice.aliases

    def test_add_duplicate_alias_is_idempotent(self, admin, alice):
        alias = "a.chapman@alphasights.com"
        admin.add_email_alias(alice.primary_email, alias)
        admin.add_email_alias(alice.primary_email, alias)
        assert alice.aliases.count(alias) == 1

    def test_set_mail_delegation(self, admin, alice, bob):
        admin.set_mail_delegation(alice.primary_email, bob.primary_email)
        assert bob.primary_email in alice.delegated_mailboxes

    def test_set_mail_delegation_unknown_delegate_raises(self, admin, alice):
        with pytest.raises(KeyError):
            admin.set_mail_delegation(alice.primary_email, "nobody@alphasights.com")

    def test_update_org_unit_on_mover(self, admin, alice):
        admin.update_org_unit(alice.primary_email, "Sales")
        assert alice.org_unit_path == ORG_UNIT_PATHS["Sales"]
        assert alice.department == "Sales"

    def test_update_org_unit_logs_event(self, admin, alice):
        admin.update_org_unit(alice.primary_email, "HR")
        log = admin.get_audit_log()
        assert any(e["event_type"] == "user.orgUnit.changed" for e in log)

    def test_unknown_user_raises_key_error(self, admin):
        with pytest.raises(KeyError):
            admin.suspend_user("nobody@alphasights.com")


class TestGroupManagement:
    def test_create_group(self, admin):
        group = admin.create_group(
            name="Engineering All",
            email="eng-all@alphasights.com",
            description="All engineering staff",
        )
        assert group.email == "eng-all@alphasights.com"
        assert group.name == "Engineering All"

    def test_create_duplicate_group_raises(self, admin):
        admin.create_group("Eng All", "eng-all@alphasights.com")
        with pytest.raises(ValueError, match="already exists"):
            admin.create_group("Eng All Dup", "eng-all@alphasights.com")

    def test_add_member_to_group(self, admin, alice):
        group = admin.create_group("Eng All", "eng-all@alphasights.com")
        admin.add_group_member("eng-all@alphasights.com", alice.primary_email)
        assert alice.primary_email in group.members

    def test_add_member_as_owner(self, admin, alice):
        group = admin.create_group("IT Team", "it-team@alphasights.com")
        admin.add_group_member("it-team@alphasights.com", alice.primary_email, role=GroupRole.OWNER)
        assert group.members[alice.primary_email] == GroupRole.OWNER

    def test_remove_member_from_group(self, admin, alice):
        group = admin.create_group("Finance", "finance-all@alphasights.com")
        admin.add_group_member("finance-all@alphasights.com", alice.primary_email)
        admin.remove_group_member("finance-all@alphasights.com", alice.primary_email)
        assert alice.primary_email not in group.members

    def test_remove_non_member_raises(self, admin):
        admin.create_group("Sales", "sales-all@alphasights.com")
        with pytest.raises(KeyError):
            admin.remove_group_member("sales-all@alphasights.com", "nobody@alphasights.com")

    def test_list_group_members(self, admin, alice, bob):
        admin.create_group("All Staff", "all-staff@alphasights.com")
        admin.add_group_member("all-staff@alphasights.com", alice.primary_email, GroupRole.MEMBER)
        admin.add_group_member("all-staff@alphasights.com", bob.primary_email, GroupRole.MEMBER)
        members = admin.list_group_members("all-staff@alphasights.com")
        assert len(members) == 2
        assert alice.primary_email in members

    def test_delete_group(self, admin):
        admin.create_group("Temp Group", "temp@alphasights.com")
        admin.delete_group("temp@alphasights.com")
        assert admin.get_group("temp@alphasights.com") is None

    def test_group_member_count(self, admin, alice, bob):
        admin.create_group("Ops", "ops@alphasights.com")
        admin.add_group_member("ops@alphasights.com", alice.primary_email)
        admin.add_group_member("ops@alphasights.com", bob.primary_email)
        group = admin.get_group("ops@alphasights.com")
        assert group.member_count == 2


class TestSharedDriveManagement:
    def test_create_shared_drive(self, admin, alice):
        drive = admin.create_shared_drive("Engineering Docs", alice.primary_email)
        assert drive.name == "Engineering Docs"
        assert drive.organizer == alice.primary_email
        assert alice.primary_email in drive.members

    def test_create_shared_drive_unknown_organizer_raises(self, admin):
        with pytest.raises(KeyError):
            admin.create_shared_drive("Orphan Drive", "nobody@alphasights.com")

    def test_add_drive_member(self, admin, alice, bob):
        drive = admin.create_shared_drive("Finance Docs", alice.primary_email)
        admin.add_drive_member(drive.drive_id, bob.primary_email, role="writer")
        assert bob.primary_email in drive.members
        assert drive.members[bob.primary_email] == "writer"

    def test_add_drive_member_invalid_role_raises(self, admin, alice, bob):
        drive = admin.create_shared_drive("Test Drive", alice.primary_email)
        with pytest.raises(ValueError, match="Invalid role"):
            admin.add_drive_member(drive.drive_id, bob.primary_email, role="superadmin")

    def test_remove_drive_member(self, admin, alice, bob):
        drive = admin.create_shared_drive("Ops Drive", alice.primary_email)
        admin.add_drive_member(drive.drive_id, bob.primary_email, "reader")
        admin.remove_drive_member(drive.drive_id, bob.primary_email)
        assert bob.primary_email not in drive.members

    def test_remove_organizer_raises(self, admin, alice):
        drive = admin.create_shared_drive("Exec Drive", alice.primary_email)
        with pytest.raises(ValueError, match="Cannot remove the primary organizer"):
            admin.remove_drive_member(drive.drive_id, alice.primary_email)

    def test_drive_id_is_unique(self, admin, alice, bob):
        drive1 = admin.create_shared_drive("Drive One", alice.primary_email)
        drive2 = admin.create_shared_drive("Drive Two", alice.primary_email)
        assert drive1.drive_id != drive2.drive_id


class TestUserListing:
    def test_list_all_users(self, admin, alice, bob):
        users = admin.list_users()
        assert len(users) == 2

    def test_list_active_users(self, admin, alice, bob):
        admin.suspend_user(alice.primary_email)
        active = admin.list_users(status=AccountStatus.ACTIVE)
        assert len(active) == 1
        assert active[0].primary_email == bob.primary_email

    def test_get_user_returns_correct_user(self, admin, alice):
        user = admin.get_user(alice.primary_email)
        assert user is not None
        assert user.first_name == "Alice"

    def test_get_unknown_user_returns_none(self, admin):
        assert admin.get_user("nobody@alphasights.com") is None
