# AlphaSights IT Technician Operations Suite

A Python POC project demonstrating IT Technician skills relevant to AlphaSights' technology stack.
Built to showcase hands-on proficiency with Okta identity lifecycle management, Google Workspace
administration, macOS/iOS device fleet compliance (Jamf Pro), Windows endpoint management
(Microsoft Intune), and ITIL-aligned service desk operations.

## Modules

### `okta_lifecycle/` — Okta JML User Lifecycle Management
Simulates Okta identity and access management operations:
- **Joiners**: Provision new users with department group assignments, SSO app access, and MFA policy enforcement
- **Movers**: Process department transfers — recalculate group memberships, update app assignments, and log changes
- **Leavers**: Deprovision departing employees — revoke all access, terminate sessions, and generate audit records
- Audit log generation for all lifecycle events
- MFA non-compliance detection and reporting

### `workspace_admin/` — Google Workspace Admin Automation
Simulates Google Workspace Admin SDK operations:
- User account provisioning with Org Unit assignment and email generation
- Suspend and delete user accounts (leaver workflow)
- Email alias management and mailbox delegation
- Google Group lifecycle: create, add/remove members, delete
- Shared Drive provisioning and member role management
- Full audit log for all admin operations

### `device_management/` — macOS/iOS and Windows Fleet Compliance
Simulates Jamf Pro (macOS/iOS) and Microsoft Intune (Windows) compliance evaluation:
- Device enrolment with automatic profile/policy assignment
- **macOS**: CIS benchmark checks — FileVault encryption, firewall, screensaver lock, OS version, security baseline
- **iOS/iPadOS**: Passcode policy, supervised mode, VPN/WiFi profile presence, OS version
- **Windows**: BitLocker encryption, Microsoft Defender AV, password complexity, unsigned app blocking
- Non-compliant device reporting with remediation guidance
- Fleet-wide compliance summary with per-OS breakdown

### `service_desk/` — ITIL-Aligned Service Desk Ticket Queue
Implements a service desk ticket management system with SLA tracking:
- Ticket creation with automatic priority classification based on keywords and category
- SLA targets by priority: P1 (4h), P2 (8h), P3 (24h), P4 (72h), P5 (168h)
- Full ticket lifecycle: New → Assigned → In Progress → Pending User → Resolved → Closed
- Priority escalation with automatic SLA recalculation
- SLA breach detection and compliance reporting
- Queue analytics: open/resolved counts, priority/status/category breakdown

## Stack Demonstrated

| Concept | Implementation |
|---|---|
| Okta JML / IAM | `okta_lifecycle/user_provisioning.py` |
| Google Workspace Admin | `workspace_admin/google_workspace.py` |
| Jamf Pro MDM (macOS/iOS) | `device_management/fleet_compliance.py` |
| Microsoft Intune (Windows) | `device_management/fleet_compliance.py` |
| ITIL Service Desk / SLA | `service_desk/ticket_queue.py` |
| Python automation | All modules |

## Running Tests

```bash
pip install pytest
python -m pytest tests/ -v
```

All tests are synchronous and have no external dependencies.

## Author

Niveditha Cherukuri — [LinkedIn](https://www.linkedin.com/in/niveditha-cherukuri-8440033b5) | [GitHub](https://github.com/nivedithac01)
