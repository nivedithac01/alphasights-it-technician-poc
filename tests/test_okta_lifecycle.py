"""
tests/test_okta_lifecycle.py

Tests for Okta JML lifecycle management module.
"""

import pytest
from okta_lifecycle.user_provisioning import (
    OktaLifecycleManager,
    UserStatus,
    MFAStatus,
    DEPARTMENT_GROUPS,
)


@pytest.fixture
def manager():
    return OktaLifecycleManager(admin_actor="it-admin@alphasights.com")


@pytest.fixture
def provisioned_user(manager):
    return manager.provision_joiner(
        login="alice.smith@alphasights.com",
        first_name="Alice",
        last_name="Smith",
        email="alice.smith@alphasights.com",
        department="Engineering",
        job_title="Software Engineer",
        manager="manager@alphasights.com",
    )


class TestJoinerProvisioning:
    def test_new_user_is_active(self, manager, provisioned_user):
        assert provisioned_user.status == UserStatus.ACTIVE

    def test_new_user_has_correct_department(self, provisioned_user):
        assert provisioned_user.department == "Engineering"

    def test_new_user_has_department_groups(self, provisioned_user):
        expected_groups = DEPARTMENT_GROUPS["Engineering"]
        for group in expected_groups:
            assert group in provisioned_user.groups, f"Expected group '{group}' not assigned"

    def test_new_user_has_google_workspace_app(self, provisioned_user):
        assert "Google Workspace" in provisioned_user.app_assignments

    def test_new_user_has_zoom_app(self, provisioned_user):
        assert "Zoom" in provisioned_user.app_assignments

    def test_engineering_user_has_github_app(self, provisioned_user):
        assert "GitHub" in provisioned_user.app_assignments

    def test_engineering_user_has_slack_app(self, provisioned_user):
        assert "Slack" in provisioned_user.app_assignments

    def test_mfa_required_by_default(self, provisioned_user):
        assert provisioned_user.mfa_status == MFAStatus.REQUIRED

    def test_mfa_not_required_when_disabled(self, manager):
        user = manager.provision_joiner(
            login="bob.jones@alphasights.com",
            first_name="Bob",
            last_name="Jones",
            email="bob.jones@alphasights.com",
            department="Sales",
            job_title="Sales Analyst",
            require_mfa=False,
        )
        assert user.mfa_status == MFAStatus.NOT_ENROLLED

    def test_duplicate_login_raises_error(self, manager, provisioned_user):
        with pytest.raises(ValueError, match="already exists"):
            manager.provision_joiner(
                login="alice.smith@alphasights.com",
                first_name="Alice",
                last_name="Smith",
                email="alice.smith@alphasights.com",
                department="Engineering",
                job_title="Another Engineer",
            )

    def test_user_id_is_generated(self, provisioned_user):
        assert provisioned_user.user_id.startswith("00u")
        assert len(provisioned_user.user_id) > 3

    def test_audit_log_records_joiner_event(self, manager, provisioned_user):
        log = manager.get_audit_log()
        assert len(log) == 1
        assert log[0]["event_type"] == "user.lifecycle.create"
        assert "alice.smith@alphasights.com" in log[0]["target_user"]

    def test_display_name(self, provisioned_user):
        assert provisioned_user.display_name == "Alice Smith"

    def test_it_user_gets_okta_admins_group(self, manager):
        user = manager.provision_joiner(
            login="charlie.it@alphasights.com",
            first_name="Charlie",
            last_name="IT",
            email="charlie.it@alphasights.com",
            department="IT",
            job_title="IT Technician",
        )
        assert "okta-admins" in user.groups
        assert "jamf-admins" in user.groups


class TestMoverTransition:
    def test_mover_updates_department(self, manager, provisioned_user):
        user, changes = manager.process_mover(
            login="alice.smith@alphasights.com",
            new_department="Sales",
            new_job_title="Sales Engineer",
        )
        assert user.department == "Sales"
        assert user.job_title == "Sales Engineer"

    def test_mover_removes_old_groups(self, manager, provisioned_user):
        old_groups = set(provisioned_user.groups)
        user, changes = manager.process_mover(
            login="alice.smith@alphasights.com",
            new_department="Finance",
            new_job_title="Finance Analyst",
        )
        # Engineering-specific groups should be removed
        assert "eng-all" not in user.groups
        assert len(changes["groups_removed"]) > 0

    def test_mover_assigns_new_department_groups(self, manager, provisioned_user):
        user, changes = manager.process_mover(
            login="alice.smith@alphasights.com",
            new_department="Finance",
            new_job_title="Finance Analyst",
        )
        assert "finance-all" in user.groups
        assert "netsuite-users" in user.groups

    def test_mover_updates_manager(self, manager, provisioned_user):
        user, _ = manager.process_mover(
            login="alice.smith@alphasights.com",
            new_department="Sales",
            new_job_title="Sales Analyst",
            new_manager="newmanager@alphasights.com",
        )
        assert user.manager == "newmanager@alphasights.com"

    def test_mover_logs_audit_event(self, manager, provisioned_user):
        manager.process_mover(
            login="alice.smith@alphasights.com",
            new_department="HR",
            new_job_title="HR Specialist",
        )
        log = manager.get_audit_log()
        event_types = [e["event_type"] for e in log]
        assert "user.lifecycle.update" in event_types

    def test_mover_inactive_user_raises_error(self, manager):
        manager.provision_joiner(
            login="inactive@alphasights.com",
            first_name="Inactive",
            last_name="User",
            email="inactive@alphasights.com",
            department="Engineering",
            job_title="Engineer",
        )
        manager.deprovision_leaver("inactive@alphasights.com")
        with pytest.raises(ValueError, match="not active"):
            manager.process_mover(
                login="inactive@alphasights.com",
                new_department="Sales",
                new_job_title="Sales Rep",
            )


class TestLeaverDeprovisioning:
    def test_leaver_is_deprovisioned(self, manager, provisioned_user):
        user = manager.deprovision_leaver("alice.smith@alphasights.com")
        assert user.status == UserStatus.DEPROVISIONED

    def test_leaver_groups_revoked(self, manager, provisioned_user):
        user = manager.deprovision_leaver("alice.smith@alphasights.com")
        assert user.groups == []

    def test_leaver_apps_revoked(self, manager, provisioned_user):
        user = manager.deprovision_leaver("alice.smith@alphasights.com")
        assert user.app_assignments == []

    def test_leaver_audit_event_logged(self, manager, provisioned_user):
        manager.deprovision_leaver("alice.smith@alphasights.com", reason="resignation")
        log = manager.get_audit_log()
        deactivate_events = [e for e in log if e["event_type"] == "user.lifecycle.deactivate"]
        assert len(deactivate_events) == 1
        assert "resignation" in deactivate_events[0]["description"]

    def test_leaver_sessions_terminated(self, manager, provisioned_user):
        manager.deprovision_leaver("alice.smith@alphasights.com")
        log = manager.get_audit_log()
        deactivate_event = next(e for e in log if e["event_type"] == "user.lifecycle.deactivate")
        assert deactivate_event["metadata"]["sessions_terminated"] >= 1

    def test_double_deprovision_raises_error(self, manager, provisioned_user):
        manager.deprovision_leaver("alice.smith@alphasights.com")
        with pytest.raises(ValueError, match="not active"):
            manager.deprovision_leaver("alice.smith@alphasights.com")


class TestMFAPolicy:
    def test_enforce_mfa_policy(self, manager, provisioned_user):
        manager.mark_mfa_enrolled("alice.smith@alphasights.com")
        assert provisioned_user.mfa_status == MFAStatus.ENROLLED

    def test_non_compliant_users_returned(self, manager):
        manager.provision_joiner(
            login="user1@alphasights.com",
            first_name="User",
            last_name="One",
            email="user1@alphasights.com",
            department="Engineering",
            job_title="Engineer",
            require_mfa=True,
        )
        non_compliant = manager.get_mfa_non_compliant_users()
        assert len(non_compliant) >= 1
        assert any(u.login == "user1@alphasights.com" for u in non_compliant)

    def test_enrolled_user_not_in_non_compliant(self, manager, provisioned_user):
        manager.mark_mfa_enrolled("alice.smith@alphasights.com")
        non_compliant = manager.get_mfa_non_compliant_users()
        assert not any(u.login == "alice.smith@alphasights.com" for u in non_compliant)


class TestUserListing:
    def test_list_all_users(self, manager, provisioned_user):
        manager.provision_joiner(
            login="bob@alphasights.com",
            first_name="Bob",
            last_name="Brown",
            email="bob@alphasights.com",
            department="Finance",
            job_title="Analyst",
        )
        users = manager.list_users()
        assert len(users) == 2

    def test_list_active_users(self, manager, provisioned_user):
        manager.deprovision_leaver("alice.smith@alphasights.com")
        active = manager.list_users(status=UserStatus.ACTIVE)
        assert len(active) == 0

    def test_get_user_returns_correct_user(self, manager, provisioned_user):
        user = manager.get_user("alice.smith@alphasights.com")
        assert user is not None
        assert user.display_name == "Alice Smith"

    def test_get_unknown_user_returns_none(self, manager):
        assert manager.get_user("nobody@alphasights.com") is None
