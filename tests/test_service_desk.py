"""
tests/test_service_desk.py

Tests for ITIL-aligned service desk ticket queue module.
"""

import pytest
from datetime import datetime, timezone, timedelta
from service_desk.ticket_queue import (
    TicketQueue,
    Priority,
    TicketStatus,
    TicketCategory,
    SLA_TARGETS,
)


@pytest.fixture
def queue():
    return TicketQueue(team_name="AlphaSights IT")


@pytest.fixture
def basic_ticket(queue):
    return queue.create_ticket(
        summary="Cannot connect to VPN",
        description="User unable to connect to corporate VPN from home.",
        reporter="alice@alphasights.com",
        priority=Priority.MEDIUM,
        category=TicketCategory.NETWORK,
    )


@pytest.fixture
def p1_ticket(queue):
    return queue.create_ticket(
        summary="Google Workspace Outage",
        description="All users report Google Workspace is down across London office.",
        reporter="it-admin@alphasights.com",
        priority=Priority.CRITICAL,
        category=TicketCategory.SOFTWARE,
    )


class TestTicketCreation:
    def test_ticket_gets_id(self, basic_ticket):
        assert basic_ticket.ticket_id == "INC-0001"

    def test_ticket_is_new_on_creation(self, basic_ticket):
        assert basic_ticket.status == TicketStatus.NEW

    def test_ticket_summary_stored(self, basic_ticket):
        assert basic_ticket.summary == "Cannot connect to VPN"

    def test_ticket_reporter_stored(self, basic_ticket):
        assert basic_ticket.reporter == "alice@alphasights.com"

    def test_ticket_priority_stored(self, basic_ticket):
        assert basic_ticket.priority == Priority.MEDIUM

    def test_ticket_category_stored(self, basic_ticket):
        assert basic_ticket.category == TicketCategory.NETWORK

    def test_ticket_sequential_ids(self, queue):
        t1 = queue.create_ticket("Issue 1", "Desc 1", "user1@as.com", Priority.LOW)
        t2 = queue.create_ticket("Issue 2", "Desc 2", "user2@as.com", Priority.LOW)
        assert t1.ticket_id == "INC-0001"
        assert t2.ticket_id == "INC-0002"

    def test_ticket_sla_targets_set(self, basic_ticket):
        assert basic_ticket.sla is not None
        assert basic_ticket.sla.response_target > datetime.now(timezone.utc)
        assert basic_ticket.sla.resolution_target > datetime.now(timezone.utc)

    def test_p1_has_tighter_sla(self, p1_ticket, basic_ticket):
        # P1 resolution SLA should be tighter than P3
        assert p1_ticket.sla.resolution_target < basic_ticket.sla.resolution_target

    def test_ticket_is_open(self, basic_ticket):
        assert basic_ticket.is_open is True


class TestPriorityAutoClassification:
    def test_security_keyword_triggers_critical(self, queue):
        ticket = queue.create_ticket(
            summary="Security breach detected",
            description="Possible ransomware activity on endpoint.",
            reporter="user@alphasights.com",
        )
        assert ticket.priority == Priority.CRITICAL

    def test_new_starter_triggers_high(self, queue):
        ticket = queue.create_ticket(
            summary="New starter onboarding — start date today",
            description="Alice starts today and needs laptop setup.",
            reporter="hr@alphasights.com",
            category=TicketCategory.ONBOARDING,
        )
        assert ticket.priority == Priority.HIGH

    def test_okta_locked_out_triggers_high(self, queue):
        ticket = queue.create_ticket(
            summary="Cannot login to Okta",
            description="User is locked out of Okta SSO.",
            reporter="user@alphasights.com",
        )
        assert ticket.priority == Priority.HIGH

    def test_leaver_triggers_medium_or_higher(self, queue):
        ticket = queue.create_ticket(
            summary="Leaver process for Bob",
            description="Bob is leaving on Friday, please initiate offboarding.",
            reporter="hr@alphasights.com",
            category=TicketCategory.OFFBOARDING,
        )
        assert ticket.priority.value <= Priority.MEDIUM.value

    def test_security_category_triggers_critical(self, queue):
        ticket = queue.create_ticket(
            summary="Suspicious activity",
            description="Unusual login attempts detected.",
            reporter="user@alphasights.com",
            category=TicketCategory.SECURITY,
        )
        assert ticket.priority == Priority.CRITICAL

    def test_plain_request_defaults_to_low(self, queue):
        ticket = queue.create_ticket(
            summary="Request new keyboard",
            description="I need a new mechanical keyboard for my desk.",
            reporter="user@alphasights.com",
        )
        assert ticket.priority == Priority.LOW


class TestTicketWorkflow:
    def test_assign_ticket_changes_status(self, queue, basic_ticket):
        queue.assign_ticket("INC-0001", "technician@alphasights.com")
        assert basic_ticket.status == TicketStatus.ASSIGNED

    def test_assign_records_first_response(self, queue, basic_ticket):
        queue.assign_ticket("INC-0001", "technician@alphasights.com")
        assert basic_ticket.first_response_at is not None

    def test_assign_sets_assignee(self, queue, basic_ticket):
        queue.assign_ticket("INC-0001", "technician@alphasights.com")
        assert basic_ticket.assignee == "technician@alphasights.com"

    def test_start_work_changes_status(self, queue, basic_ticket):
        queue.assign_ticket("INC-0001", "tech@alphasights.com")
        queue.start_work("INC-0001")
        assert basic_ticket.status == TicketStatus.IN_PROGRESS

    def test_start_work_on_new_ticket_raises(self, queue, basic_ticket):
        with pytest.raises(ValueError):
            queue.start_work("INC-0001")

    def test_add_comment(self, queue, basic_ticket):
        queue.add_comment("INC-0001", "alice@alphasights.com", "Tried rebooting, same issue.")
        assert len(basic_ticket.comments) > 0
        last = basic_ticket.comments[-1]
        assert last.author == "alice@alphasights.com"
        assert "rebooting" in last.body

    def test_pend_user_response(self, queue, basic_ticket):
        queue.assign_ticket("INC-0001", "tech@alphasights.com")
        queue.pend_user_response("INC-0001", "Waiting for user to confirm VPN client version")
        assert basic_ticket.status == TicketStatus.PENDING_USER

    def test_comment_on_pending_ticket_resumes_progress(self, queue, basic_ticket):
        queue.assign_ticket("INC-0001", "tech@alphasights.com")
        queue.pend_user_response("INC-0001", "Waiting")
        queue.add_comment("INC-0001", "alice@alphasights.com", "I'm on VPN client 5.0")
        assert basic_ticket.status == TicketStatus.IN_PROGRESS

    def test_resolve_ticket(self, queue, basic_ticket):
        queue.assign_ticket("INC-0001", "tech@alphasights.com")
        queue.resolve_ticket("INC-0001", "VPN client reinstalled, issue resolved.", "tech@alphasights.com")
        assert basic_ticket.status == TicketStatus.RESOLVED
        assert basic_ticket.resolved_at is not None

    def test_resolve_closed_ticket_raises(self, queue, basic_ticket):
        queue.assign_ticket("INC-0001", "tech@alphasights.com")
        queue.resolve_ticket("INC-0001", "Fixed.")
        queue.close_ticket("INC-0001")
        with pytest.raises(ValueError, match="already closed"):
            queue.resolve_ticket("INC-0001", "Fixed again.")

    def test_close_resolved_ticket(self, queue, basic_ticket):
        queue.assign_ticket("INC-0001", "tech@alphasights.com")
        queue.resolve_ticket("INC-0001", "Fixed.")
        queue.close_ticket("INC-0001")
        assert basic_ticket.status == TicketStatus.CLOSED

    def test_close_unresolved_ticket_raises(self, queue, basic_ticket):
        with pytest.raises(ValueError, match="must be resolved"):
            queue.close_ticket("INC-0001")

    def test_ticket_is_not_open_after_close(self, queue, basic_ticket):
        queue.assign_ticket("INC-0001", "tech@alphasights.com")
        queue.resolve_ticket("INC-0001", "Fixed.")
        queue.close_ticket("INC-0001")
        assert basic_ticket.is_open is False

    def test_unknown_ticket_raises_key_error(self, queue):
        with pytest.raises(KeyError):
            queue.assign_ticket("INC-9999", "tech@alphasights.com")


class TestPriorityEscalation:
    def test_escalate_to_higher_priority(self, queue, basic_ticket):
        queue.escalate_priority("INC-0001", Priority.HIGH, "User says 10+ people affected")
        assert basic_ticket.priority == Priority.HIGH

    def test_escalate_to_lower_priority_raises(self, queue, basic_ticket):
        with pytest.raises(ValueError, match="Cannot escalate"):
            queue.escalate_priority("INC-0001", Priority.LOW, "Downgrading")

    def test_escalation_logs_comment(self, queue, basic_ticket):
        queue.escalate_priority("INC-0001", Priority.HIGH, "Manager confirmed wide impact")
        comments = basic_ticket.comments
        assert any("escalated" in c.body.lower() for c in comments)

    def test_escalation_updates_sla_target(self, queue, basic_ticket):
        old_target = basic_ticket.sla.resolution_target
        queue.escalate_priority("INC-0001", Priority.HIGH, "Escalated")
        # P2 has 8h resolution vs P3's 24h, so new target should be sooner
        assert basic_ticket.sla.resolution_target < old_target


class TestSLATracking:
    def test_resolution_sla_met_when_resolved_in_time(self, queue):
        ticket = queue.create_ticket(
            summary="Minor request",
            description="User needs password reset.",
            reporter="user@alphasights.com",
            priority=Priority.LOW,
        )
        queue.assign_ticket("INC-0001", "tech@alphasights.com")
        queue.resolve_ticket("INC-0001", "Password reset completed.")
        # Resolved immediately, well within SLA
        assert ticket.sla.resolution_met is True

    def test_response_sla_met_when_assigned_quickly(self, queue, basic_ticket):
        queue.assign_ticket("INC-0001", "tech@alphasights.com")
        assert basic_ticket.sla.response_met is True


class TestQueueAnalytics:
    def test_queue_stats_empty(self, queue):
        stats = queue.get_queue_stats()
        assert stats["total_tickets"] == 0
        assert stats["open_tickets"] == 0

    def test_queue_stats_after_tickets(self, queue, basic_ticket, p1_ticket):
        stats = queue.get_queue_stats()
        assert stats["total_tickets"] == 2
        assert stats["open_tickets"] == 2

    def test_resolved_ticket_in_stats(self, queue, basic_ticket):
        queue.assign_ticket("INC-0001", "tech@alphasights.com")
        queue.resolve_ticket("INC-0001", "Fixed.")
        stats = queue.get_queue_stats()
        assert stats["resolved_tickets"] == 1
        assert stats["open_tickets"] == 0

    def test_list_tickets_by_status(self, queue, basic_ticket, p1_ticket):
        queue.assign_ticket("INC-0001", "tech@alphasights.com")
        assigned = queue.list_tickets(status=TicketStatus.ASSIGNED)
        assert len(assigned) == 1
        assert assigned[0].ticket_id == "INC-0001"

    def test_list_tickets_by_priority(self, queue, basic_ticket, p1_ticket):
        critical = queue.list_tickets(priority=Priority.CRITICAL)
        assert len(critical) == 1
        assert critical[0].ticket_id == "INC-0002"

    def test_list_tickets_sorted_by_priority(self, queue):
        queue.create_ticket("Low issue", "desc", "u@as.com", Priority.LOW)
        queue.create_ticket("Critical issue", "desc", "u@as.com", Priority.CRITICAL)
        queue.create_ticket("Medium issue", "desc", "u@as.com", Priority.MEDIUM)
        sorted_tickets = queue.list_tickets()
        priorities = [t.priority.value for t in sorted_tickets]
        assert priorities == sorted(priorities)

    def test_sla_report_all_met(self, queue, basic_ticket):
        queue.assign_ticket("INC-0001", "tech@alphasights.com")
        queue.resolve_ticket("INC-0001", "Done.")
        report = queue.get_sla_compliance_report()
        assert report["resolution_sla_met"] == 1
        assert report["resolution_compliance_pct"] == 100.0

    def test_get_ticket_returns_correct(self, queue, basic_ticket):
        ticket = queue.get_ticket("INC-0001")
        assert ticket is not None
        assert ticket.summary == "Cannot connect to VPN"

    def test_get_unknown_ticket_returns_none(self, queue):
        assert queue.get_ticket("INC-9999") is None

    def test_priority_label_format(self, p1_ticket):
        assert p1_ticket.priority_label == "P1 - Critical"
