"""
service_desk/ticket_queue.py

ITIL-aligned service desk ticket queue for AlphaSights IT.
Demonstrates:
- Ticket creation with priority classification
- SLA target calculation based on priority
- SLA breach detection and alerting
- Priority routing rules (auto-escalation)
- Ticket assignment and status management
- Queue analytics and SLA compliance reporting
"""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timezone, timedelta
from enum import Enum
from typing import Any


class Priority(Enum):
    CRITICAL = 1   # P1: Total service loss, all users impacted
    HIGH = 2       # P2: Major service degradation, many users impacted
    MEDIUM = 3     # P3: Partial service degradation, limited impact
    LOW = 4        # P4: Minor issue, workaround available
    INFORMATIONAL = 5  # P5: No impact, question/request


class TicketStatus(Enum):
    NEW = "new"
    ASSIGNED = "assigned"
    IN_PROGRESS = "in_progress"
    PENDING_USER = "pending_user"
    RESOLVED = "resolved"
    CLOSED = "closed"
    CANCELLED = "cancelled"


class TicketCategory(Enum):
    HARDWARE = "hardware"
    SOFTWARE = "software"
    NETWORK = "network"
    ACCESS = "access_management"
    ACCOUNT = "account_management"
    EMAIL = "email"
    MDM = "mdm_device_management"
    ONBOARDING = "onboarding"
    OFFBOARDING = "offboarding"
    AV_CONFERENCING = "av_conferencing"
    SECURITY = "security_incident"
    OTHER = "other"


# SLA response and resolution targets (in hours) per priority
SLA_TARGETS: dict[Priority, dict[str, float]] = {
    Priority.CRITICAL: {"response_hours": 0.25, "resolution_hours": 4.0},
    Priority.HIGH:     {"response_hours": 1.0,  "resolution_hours": 8.0},
    Priority.MEDIUM:   {"response_hours": 4.0,  "resolution_hours": 24.0},
    Priority.LOW:      {"response_hours": 8.0,  "resolution_hours": 72.0},
    Priority.INFORMATIONAL: {"response_hours": 24.0, "resolution_hours": 168.0},
}

# Auto-escalation rules: category + keywords -> minimum priority
ESCALATION_RULES: list[dict[str, Any]] = [
    {"keywords": ["security", "breach", "ransomware", "phishing", "compromised"], "priority": Priority.CRITICAL},
    {"keywords": ["down", "outage", "all users", "production"], "priority": Priority.HIGH},
    {"keywords": ["okta", "login", "cannot access", "locked out"], "priority": Priority.HIGH},
    {"keywords": ["new starter", "onboarding", "start date today"], "priority": Priority.HIGH},
    {"keywords": ["leaver", "offboarding", "exit"], "priority": Priority.MEDIUM},
]


@dataclass
class SLAStatus:
    """SLA compliance status for a ticket."""
    response_target: datetime
    resolution_target: datetime
    response_met: bool | None = None
    resolution_met: bool | None = None
    response_breached: bool = False
    resolution_breached: bool = False

    def check_breach(self, now: datetime | None = None) -> None:
        """Update breach flags based on current time."""
        if now is None:
            now = datetime.now(timezone.utc)
        if self.response_met is None:
            self.response_breached = now > self.response_target
        if self.resolution_met is None:
            self.resolution_breached = now > self.resolution_target

    @property
    def response_remaining_minutes(self) -> float:
        """Minutes until response SLA breach (negative if already breached)."""
        now = datetime.now(timezone.utc)
        delta = self.response_target - now
        return delta.total_seconds() / 60

    @property
    def resolution_remaining_minutes(self) -> float:
        now = datetime.now(timezone.utc)
        delta = self.resolution_target - now
        return delta.total_seconds() / 60


@dataclass
class TicketComment:
    """A comment or update on a ticket."""
    author: str
    body: str
    is_internal: bool = False
    timestamp: datetime = field(default_factory=lambda: datetime.now(timezone.utc))


@dataclass
class Ticket:
    """Represents an IT service desk ticket."""
    ticket_id: str
    summary: str
    description: str
    reporter: str
    priority: Priority
    category: TicketCategory
    status: TicketStatus = TicketStatus.NEW
    assignee: str = ""
    resolution_note: str = ""
    tags: list[str] = field(default_factory=list)
    comments: list[TicketComment] = field(default_factory=list)
    created_at: datetime = field(default_factory=lambda: datetime.now(timezone.utc))
    first_response_at: datetime | None = None
    resolved_at: datetime | None = None
    closed_at: datetime | None = None
    sla: SLAStatus | None = None

    @property
    def is_open(self) -> bool:
        return self.status not in (TicketStatus.RESOLVED, TicketStatus.CLOSED, TicketStatus.CANCELLED)

    @property
    def age_hours(self) -> float:
        end = self.resolved_at or datetime.now(timezone.utc)
        return (end - self.created_at).total_seconds() / 3600

    @property
    def priority_label(self) -> str:
        labels = {
            Priority.CRITICAL: "P1 - Critical",
            Priority.HIGH: "P2 - High",
            Priority.MEDIUM: "P3 - Medium",
            Priority.LOW: "P4 - Low",
            Priority.INFORMATIONAL: "P5 - Info",
        }
        return labels[self.priority]


class TicketQueue:
    """
    ITIL-aligned IT service desk ticket queue for AlphaSights.
    Manages ticket lifecycle, SLA tracking, and queue analytics.
    """

    def __init__(self, team_name: str = "AlphaSights IT"):
        self._tickets: dict[str, Ticket] = {}
        self._ticket_counter: int = 0
        self._team_name = team_name

    # ------------------------------------------------------------------ #
    # TICKET CREATION
    # ------------------------------------------------------------------ #

    def create_ticket(
        self,
        summary: str,
        description: str,
        reporter: str,
        priority: Priority | None = None,
        category: TicketCategory = TicketCategory.OTHER,
        tags: list[str] | None = None,
    ) -> Ticket:
        """
        Create a new service desk ticket:
        - Auto-classify priority based on escalation rules if not specified
        - Calculate SLA targets
        - Assign ticket ID
        """
        self._ticket_counter += 1
        ticket_id = f"INC-{self._ticket_counter:04d}"

        # Auto-classify priority if not provided
        if priority is None:
            priority = self._classify_priority(summary, description, category)

        # Calculate SLA targets
        targets = SLA_TARGETS[priority]
        now = datetime.now(timezone.utc)
        sla = SLAStatus(
            response_target=now + timedelta(hours=targets["response_hours"]),
            resolution_target=now + timedelta(hours=targets["resolution_hours"]),
        )

        ticket = Ticket(
            ticket_id=ticket_id,
            summary=summary,
            description=description,
            reporter=reporter,
            priority=priority,
            category=category,
            status=TicketStatus.NEW,
            tags=tags or [],
            sla=sla,
        )

        self._tickets[ticket_id] = ticket
        return ticket

    # ------------------------------------------------------------------ #
    # TICKET WORKFLOW
    # ------------------------------------------------------------------ #

    def assign_ticket(self, ticket_id: str, assignee: str) -> Ticket:
        """Assign a ticket to a technician and mark first response time."""
        ticket = self._get_ticket(ticket_id)
        if not ticket.is_open:
            raise ValueError(f"Cannot assign closed ticket {ticket_id}.")

        ticket.assignee = assignee
        ticket.status = TicketStatus.ASSIGNED

        # Record first response time
        if ticket.first_response_at is None:
            ticket.first_response_at = datetime.now(timezone.utc)
            if ticket.sla:
                ticket.sla.response_met = ticket.first_response_at <= ticket.sla.response_target

        ticket.comments.append(TicketComment(
            author="system",
            body=f"Ticket assigned to {assignee}.",
            is_internal=True,
        ))
        return ticket

    def start_work(self, ticket_id: str) -> Ticket:
        """Mark a ticket as in-progress."""
        ticket = self._get_ticket(ticket_id)
        if ticket.status not in (TicketStatus.ASSIGNED, TicketStatus.PENDING_USER):
            raise ValueError(f"Ticket {ticket_id} cannot transition to in-progress from {ticket.status.value}.")
        ticket.status = TicketStatus.IN_PROGRESS
        return ticket

    def add_comment(self, ticket_id: str, author: str, body: str, is_internal: bool = False) -> Ticket:
        """Add a comment to a ticket."""
        ticket = self._get_ticket(ticket_id)
        ticket.comments.append(TicketComment(author=author, body=body, is_internal=is_internal))
        if ticket.status == TicketStatus.PENDING_USER and not is_internal:
            ticket.status = TicketStatus.IN_PROGRESS
        return ticket

    def pend_user_response(self, ticket_id: str, waiting_for: str) -> Ticket:
        """Put a ticket on hold pending user response."""
        ticket = self._get_ticket(ticket_id)
        if not ticket.is_open:
            raise ValueError(f"Ticket {ticket_id} is already closed.")
        ticket.status = TicketStatus.PENDING_USER
        ticket.comments.append(TicketComment(
            author="system",
            body=f"Ticket waiting for: {waiting_for}",
            is_internal=True,
        ))
        return ticket

    def resolve_ticket(self, ticket_id: str, resolution_note: str, resolver: str = "") -> Ticket:
        """Resolve a ticket with a resolution note."""
        ticket = self._get_ticket(ticket_id)
        if not ticket.is_open:
            raise ValueError(f"Ticket {ticket_id} is already closed.")

        ticket.status = TicketStatus.RESOLVED
        ticket.resolution_note = resolution_note
        ticket.resolved_at = datetime.now(timezone.utc)

        if ticket.sla:
            ticket.sla.resolution_met = ticket.resolved_at <= ticket.sla.resolution_target

        if resolver:
            ticket.comments.append(TicketComment(
                author=resolver,
                body=f"Resolved: {resolution_note}",
                is_internal=False,
            ))
        return ticket

    def close_ticket(self, ticket_id: str) -> Ticket:
        """Close a resolved ticket after confirmation."""
        ticket = self._get_ticket(ticket_id)
        if ticket.status != TicketStatus.RESOLVED:
            raise ValueError(f"Ticket {ticket_id} must be resolved before closing (status: {ticket.status.value}).")
        ticket.status = TicketStatus.CLOSED
        ticket.closed_at = datetime.now(timezone.utc)
        return ticket

    def escalate_priority(self, ticket_id: str, new_priority: Priority, reason: str) -> Ticket:
        """Escalate a ticket to a higher priority."""
        ticket = self._get_ticket(ticket_id)
        if new_priority.value >= ticket.priority.value:
            raise ValueError(
                f"Cannot escalate to {new_priority.value} — must be higher priority than {ticket.priority.value}."
            )
        old_priority = ticket.priority
        ticket.priority = new_priority

        # Recalculate SLA targets
        targets = SLA_TARGETS[new_priority]
        now = datetime.now(timezone.utc)
        if ticket.sla:
            ticket.sla.resolution_target = now + timedelta(hours=targets["resolution_hours"])

        ticket.comments.append(TicketComment(
            author="system",
            body=f"Priority escalated from {old_priority.name} to {new_priority.name}: {reason}",
            is_internal=True,
        ))
        return ticket

    # ------------------------------------------------------------------ #
    # SLA MONITORING
    # ------------------------------------------------------------------ #

    def check_sla_breaches(self) -> list[Ticket]:
        """Return all open tickets that have breached their SLA."""
        breached = []
        now = datetime.now(timezone.utc)
        for ticket in self._tickets.values():
            if ticket.is_open and ticket.sla:
                ticket.sla.check_breach(now)
                if ticket.sla.response_breached or ticket.sla.resolution_breached:
                    breached.append(ticket)
        return breached

    def get_sla_compliance_report(self) -> dict[str, Any]:
        """Generate an SLA compliance report across all closed/resolved tickets."""
        resolved = [t for t in self._tickets.values() if t.status in (TicketStatus.RESOLVED, TicketStatus.CLOSED)]
        if not resolved:
            return {"total_resolved": 0, "sla_compliance_pct": 100.0}

        response_met = sum(1 for t in resolved if t.sla and t.sla.response_met is True)
        resolution_met = sum(1 for t in resolved if t.sla and t.sla.resolution_met is True)

        # Per-priority breakdown
        priority_stats: dict[str, dict[str, Any]] = {}
        for priority in Priority:
            p_tickets = [t for t in resolved if t.priority == priority]
            if p_tickets:
                p_resolved_in_sla = sum(1 for t in p_tickets if t.sla and t.sla.resolution_met is True)
                priority_stats[priority.name] = {
                    "count": len(p_tickets),
                    "sla_met": p_resolved_in_sla,
                    "compliance_pct": round(p_resolved_in_sla / len(p_tickets) * 100, 1),
                }

        return {
            "total_resolved": len(resolved),
            "response_sla_met": response_met,
            "response_compliance_pct": round(response_met / len(resolved) * 100, 1) if resolved else 100.0,
            "resolution_sla_met": resolution_met,
            "resolution_compliance_pct": round(resolution_met / len(resolved) * 100, 1) if resolved else 100.0,
            "by_priority": priority_stats,
        }

    # ------------------------------------------------------------------ #
    # QUEUE ANALYTICS
    # ------------------------------------------------------------------ #

    def get_queue_stats(self) -> dict[str, Any]:
        """Return current queue statistics."""
        all_tickets = list(self._tickets.values())
        open_tickets = [t for t in all_tickets if t.is_open]

        by_priority = {}
        for priority in Priority:
            count = sum(1 for t in open_tickets if t.priority == priority)
            if count > 0:
                by_priority[priority.name] = count

        by_status = {}
        for status in TicketStatus:
            count = sum(1 for t in open_tickets if t.status == status)
            if count > 0:
                by_status[status.value] = count

        by_category = {}
        for cat in TicketCategory:
            count = sum(1 for t in open_tickets if t.category == cat)
            if count > 0:
                by_category[cat.value] = count

        return {
            "total_tickets": len(all_tickets),
            "open_tickets": len(open_tickets),
            "resolved_tickets": sum(1 for t in all_tickets if t.status in (TicketStatus.RESOLVED, TicketStatus.CLOSED)),
            "open_by_priority": by_priority,
            "open_by_status": by_status,
            "open_by_category": by_category,
        }

    def list_tickets(
        self,
        status: TicketStatus | None = None,
        priority: Priority | None = None,
        assignee: str | None = None,
    ) -> list[Ticket]:
        """Filter tickets by status, priority, or assignee."""
        tickets = list(self._tickets.values())
        if status:
            tickets = [t for t in tickets if t.status == status]
        if priority:
            tickets = [t for t in tickets if t.priority == priority]
        if assignee:
            tickets = [t for t in tickets if t.assignee == assignee]
        return sorted(tickets, key=lambda t: (t.priority.value, t.created_at))

    def get_ticket(self, ticket_id: str) -> Ticket | None:
        return self._tickets.get(ticket_id)

    # ------------------------------------------------------------------ #
    # PRIVATE HELPERS
    # ------------------------------------------------------------------ #

    def _get_ticket(self, ticket_id: str) -> Ticket:
        ticket = self._tickets.get(ticket_id)
        if ticket is None:
            raise KeyError(f"Ticket '{ticket_id}' not found.")
        return ticket

    def _classify_priority(
        self,
        summary: str,
        description: str,
        category: TicketCategory,
    ) -> Priority:
        """Auto-classify priority based on keywords and category."""
        text = f"{summary} {description}".lower()

        # Category-based overrides first (highest confidence signal)
        if category == TicketCategory.SECURITY:
            return Priority.CRITICAL
        if category in (TicketCategory.ONBOARDING, TicketCategory.OFFBOARDING, TicketCategory.ACCESS):
            return Priority.HIGH

        # Keyword-based escalation rules
        for rule in ESCALATION_RULES:
            if any(kw in text for kw in rule["keywords"]):
                return rule["priority"]

        # Category-based defaults (lower confidence)
        if category == TicketCategory.NETWORK:
            return Priority.MEDIUM

        return Priority.LOW
