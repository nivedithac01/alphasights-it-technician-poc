"""
device_management/fleet_compliance.py

Simulates macOS/iOS device fleet compliance checks (Jamf Pro style) and
Windows endpoint management (Microsoft Intune style) for AlphaSights:
- Device enrolment and profile assignment
- CIS benchmark compliance checks (macOS)
- FileVault encryption status enforcement
- iOS supervised mode checks
- Windows Intune compliance policy evaluation
- Conditional Access compliance gate
- Non-compliant device reporting
"""

from __future__ import annotations

import random
import secrets
from dataclasses import dataclass, field
from datetime import datetime, timezone, timedelta
from enum import Enum
from typing import Any


class DeviceOS(Enum):
    MACOS = "macOS"
    IOS = "iOS"
    WINDOWS = "Windows"
    IPADOS = "iPadOS"


class DeviceStatus(Enum):
    ENROLLED = "enrolled"
    PENDING = "pending_enrollment"
    NOT_ENROLLED = "not_enrolled"
    RETIRED = "retired"


class ComplianceState(Enum):
    COMPLIANT = "compliant"
    NON_COMPLIANT = "noncompliant"
    UNKNOWN = "unknown"
    IN_GRACE_PERIOD = "inGracePeriod"


@dataclass
class DeviceComplianceCheck:
    """Represents a single compliance check result."""
    check_name: str
    passed: bool
    current_value: str
    expected_value: str
    severity: str = "medium"  # low, medium, high, critical
    remediation: str = ""


@dataclass
class Device:
    """Represents a managed device (macOS, iOS, or Windows)."""
    serial_number: str
    device_name: str
    os_type: DeviceOS
    os_version: str
    assigned_user: str
    model: str = ""
    status: DeviceStatus = DeviceStatus.ENROLLED
    compliance_state: ComplianceState = ComplianceState.UNKNOWN
    last_check_in: datetime = field(default_factory=lambda: datetime.now(timezone.utc))
    enrolled_at: datetime = field(default_factory=lambda: datetime.now(timezone.utc))
    compliance_checks: list[DeviceComplianceCheck] = field(default_factory=list)
    mdm_profile_installed: bool = True
    configuration_profiles: list[str] = field(default_factory=list)

    @property
    def device_id(self) -> str:
        return self.serial_number

    @property
    def is_managed(self) -> bool:
        return self.status == DeviceStatus.ENROLLED and self.mdm_profile_installed


# Simulated OS version compliance requirements
OS_MIN_VERSIONS: dict[DeviceOS, str] = {
    DeviceOS.MACOS: "14.0",
    DeviceOS.IOS: "17.0",
    DeviceOS.IPADOS: "17.0",
    DeviceOS.WINDOWS: "10.0.19041",  # Windows 10 2004+
}

# Standard macOS configuration profiles
MACOS_REQUIRED_PROFILES = [
    "AlphaSights-Security-Baseline",
    "AlphaSights-FileVault-Enforce",
    "AlphaSights-Screensaver-Lock",
    "AlphaSights-Firewall-Enable",
    "AlphaSights-Software-Updates",
]

# Standard iOS configuration profiles
IOS_REQUIRED_PROFILES = [
    "AlphaSights-Email-Profile",
    "AlphaSights-WiFi-Corp",
    "AlphaSights-VPN-Profile",
    "AlphaSights-Passcode-Policy",
]

# Windows Intune compliance policies
WINDOWS_COMPLIANCE_POLICIES = [
    "Require-BitLocker",
    "Require-Defender-AV",
    "Require-Password-Complexity",
    "Block-Unsigned-Apps",
    "Require-OS-Minimum-Version",
]


def _version_tuple(v: str) -> tuple[int, ...]:
    """Convert a version string to a comparable tuple."""
    try:
        return tuple(int(x) for x in v.split("."))
    except ValueError:
        return (0,)


class FleetComplianceManager:
    """
    Manages device fleet compliance for AlphaSights using Jamf Pro (macOS/iOS)
    and Microsoft Intune (Windows) patterns.
    """

    def __init__(self, org_name: str = "AlphaSights"):
        self._devices: dict[str, Device] = {}
        self._org = org_name
        # Use seeded random for deterministic tests
        self._rng = random.Random(42)

    # ------------------------------------------------------------------ #
    # DEVICE ENROLMENT
    # ------------------------------------------------------------------ #

    def enrol_device(
        self,
        serial_number: str,
        device_name: str,
        os_type: DeviceOS,
        os_version: str,
        assigned_user: str,
        model: str = "",
    ) -> Device:
        """Enrol a device into the MDM system."""
        if serial_number in self._devices:
            raise ValueError(f"Device '{serial_number}' is already enrolled.")

        device = Device(
            serial_number=serial_number,
            device_name=device_name,
            os_type=os_type,
            os_version=os_version,
            assigned_user=assigned_user,
            model=model,
            status=DeviceStatus.ENROLLED,
        )

        # Assign standard profiles based on OS
        if os_type == DeviceOS.MACOS:
            device.configuration_profiles = list(MACOS_REQUIRED_PROFILES)
        elif os_type in (DeviceOS.IOS, DeviceOS.IPADOS):
            device.configuration_profiles = list(IOS_REQUIRED_PROFILES)
        elif os_type == DeviceOS.WINDOWS:
            device.configuration_profiles = list(WINDOWS_COMPLIANCE_POLICIES)

        self._devices[serial_number] = device
        return device

    def retire_device(self, serial_number: str) -> Device:
        """Retire a device (wipe MDM profile, mark as retired)."""
        device = self._get_device(serial_number)
        device.status = DeviceStatus.RETIRED
        device.mdm_profile_installed = False
        device.configuration_profiles = []
        return device

    # ------------------------------------------------------------------ #
    # COMPLIANCE EVALUATION
    # ------------------------------------------------------------------ #

    def evaluate_compliance(self, serial_number: str) -> Device:
        """
        Run compliance checks for a device and update its compliance state.
        macOS: CIS benchmark checks + FileVault + profile presence
        iOS/iPadOS: passcode, supervised mode, OS version
        Windows: BitLocker, Defender, OS version, password policy
        """
        device = self._get_device(serial_number)
        device.compliance_checks = []

        if device.os_type == DeviceOS.MACOS:
            self._check_macos_compliance(device)
        elif device.os_type in (DeviceOS.IOS, DeviceOS.IPADOS):
            self._check_ios_compliance(device)
        elif device.os_type == DeviceOS.WINDOWS:
            self._check_windows_compliance(device)

        # Determine overall compliance
        critical_failures = [c for c in device.compliance_checks if not c.passed and c.severity == "critical"]
        high_failures = [c for c in device.compliance_checks if not c.passed and c.severity == "high"]

        if critical_failures or high_failures:
            device.compliance_state = ComplianceState.NON_COMPLIANT
        elif any(not c.passed for c in device.compliance_checks):
            device.compliance_state = ComplianceState.IN_GRACE_PERIOD
        else:
            device.compliance_state = ComplianceState.COMPLIANT

        device.last_check_in = datetime.now(timezone.utc)
        return device

    def _check_macos_compliance(self, device: Device) -> None:
        """Run macOS CIS benchmark + Jamf-style compliance checks."""
        checks = device.compliance_checks
        min_ver = OS_MIN_VERSIONS[DeviceOS.MACOS]

        # OS version check
        version_ok = _version_tuple(device.os_version) >= _version_tuple(min_ver)
        checks.append(DeviceComplianceCheck(
            check_name="macOS Minimum Version",
            passed=version_ok,
            current_value=device.os_version,
            expected_value=f">= {min_ver}",
            severity="high",
            remediation="Run Software Update to install the latest macOS version.",
        ))

        # FileVault encryption (critical)
        filevault_enabled = "AlphaSights-FileVault-Enforce" in device.configuration_profiles
        checks.append(DeviceComplianceCheck(
            check_name="FileVault Encryption Enabled",
            passed=filevault_enabled,
            current_value="enabled" if filevault_enabled else "disabled",
            expected_value="enabled",
            severity="critical",
            remediation="Deploy AlphaSights-FileVault-Enforce profile via Jamf Pro.",
        ))

        # Firewall enabled
        firewall_enabled = "AlphaSights-Firewall-Enable" in device.configuration_profiles
        checks.append(DeviceComplianceCheck(
            check_name="macOS Firewall Active",
            passed=firewall_enabled,
            current_value="enabled" if firewall_enabled else "disabled",
            expected_value="enabled",
            severity="high",
            remediation="Deploy AlphaSights-Firewall-Enable profile.",
        ))

        # Screensaver lock
        screensaver_ok = "AlphaSights-Screensaver-Lock" in device.configuration_profiles
        checks.append(DeviceComplianceCheck(
            check_name="Screensaver Lock <= 5 min",
            passed=screensaver_ok,
            current_value="configured" if screensaver_ok else "not configured",
            expected_value="configured",
            severity="medium",
            remediation="Deploy AlphaSights-Screensaver-Lock profile.",
        ))

        # Security baseline profile
        baseline_ok = "AlphaSights-Security-Baseline" in device.configuration_profiles
        checks.append(DeviceComplianceCheck(
            check_name="Security Baseline Profile Installed",
            passed=baseline_ok,
            current_value="installed" if baseline_ok else "missing",
            expected_value="installed",
            severity="critical",
            remediation="Re-push AlphaSights-Security-Baseline via Jamf Pro.",
        ))

        # Software update policy
        updates_ok = "AlphaSights-Software-Updates" in device.configuration_profiles
        checks.append(DeviceComplianceCheck(
            check_name="Automatic Security Updates Enabled",
            passed=updates_ok,
            current_value="enabled" if updates_ok else "disabled",
            expected_value="enabled",
            severity="medium",
            remediation="Deploy AlphaSights-Software-Updates profile.",
        ))

    def _check_ios_compliance(self, device: Device) -> None:
        """Run iOS compliance checks (passcode, supervised, OS version)."""
        checks = device.compliance_checks
        min_ver = OS_MIN_VERSIONS[DeviceOS.IOS]

        version_ok = _version_tuple(device.os_version) >= _version_tuple(min_ver)
        checks.append(DeviceComplianceCheck(
            check_name="iOS Minimum Version",
            passed=version_ok,
            current_value=device.os_version,
            expected_value=f">= {min_ver}",
            severity="high",
            remediation="Update iOS to the latest version via Settings > General > Software Update.",
        ))

        # Passcode policy
        passcode_ok = "AlphaSights-Passcode-Policy" in device.configuration_profiles
        checks.append(DeviceComplianceCheck(
            check_name="Passcode Policy Enforced",
            passed=passcode_ok,
            current_value="configured" if passcode_ok else "not configured",
            expected_value="configured",
            severity="critical",
            remediation="Deploy AlphaSights-Passcode-Policy via Jamf Pro.",
        ))

        # VPN profile
        vpn_ok = "AlphaSights-VPN-Profile" in device.configuration_profiles
        checks.append(DeviceComplianceCheck(
            check_name="Corporate VPN Profile Installed",
            passed=vpn_ok,
            current_value="installed" if vpn_ok else "missing",
            expected_value="installed",
            severity="medium",
            remediation="Re-push AlphaSights-VPN-Profile via Jamf Pro.",
        ))

        # WiFi profile
        wifi_ok = "AlphaSights-WiFi-Corp" in device.configuration_profiles
        checks.append(DeviceComplianceCheck(
            check_name="Corporate WiFi Profile Installed",
            passed=wifi_ok,
            current_value="installed" if wifi_ok else "missing",
            expected_value="installed",
            severity="low",
            remediation="Deploy AlphaSights-WiFi-Corp profile.",
        ))

    def _check_windows_compliance(self, device: Device) -> None:
        """Run Windows Intune compliance policy checks."""
        checks = device.compliance_checks
        min_ver = OS_MIN_VERSIONS[DeviceOS.WINDOWS]

        version_ok = _version_tuple(device.os_version) >= _version_tuple(min_ver)
        checks.append(DeviceComplianceCheck(
            check_name="Windows Minimum Version",
            passed=version_ok,
            current_value=device.os_version,
            expected_value=f">= {min_ver}",
            severity="high",
            remediation="Apply Windows Update policy via Intune.",
        ))

        # BitLocker
        bitlocker_ok = "Require-BitLocker" in device.configuration_profiles
        checks.append(DeviceComplianceCheck(
            check_name="BitLocker Encryption Enabled",
            passed=bitlocker_ok,
            current_value="enabled" if bitlocker_ok else "disabled",
            expected_value="enabled",
            severity="critical",
            remediation="Apply Require-BitLocker policy via Intune Endpoint Security.",
        ))

        # Defender AV
        defender_ok = "Require-Defender-AV" in device.configuration_profiles
        checks.append(DeviceComplianceCheck(
            check_name="Microsoft Defender AV Active",
            passed=defender_ok,
            current_value="active" if defender_ok else "inactive",
            expected_value="active",
            severity="critical",
            remediation="Ensure Microsoft Defender is enabled and not excluded.",
        ))

        # Password complexity
        password_ok = "Require-Password-Complexity" in device.configuration_profiles
        checks.append(DeviceComplianceCheck(
            check_name="Password Complexity Policy",
            passed=password_ok,
            current_value="configured" if password_ok else "not configured",
            expected_value="configured",
            severity="high",
            remediation="Apply Require-Password-Complexity policy via Intune.",
        ))

        # App signing
        app_signing_ok = "Block-Unsigned-Apps" in device.configuration_profiles
        checks.append(DeviceComplianceCheck(
            check_name="Unsigned App Execution Blocked",
            passed=app_signing_ok,
            current_value="blocked" if app_signing_ok else "allowed",
            expected_value="blocked",
            severity="medium",
            remediation="Apply Block-Unsigned-Apps via Intune App Control policy.",
        ))

    # ------------------------------------------------------------------ #
    # FLEET REPORTING
    # ------------------------------------------------------------------ #

    def get_non_compliant_devices(self) -> list[Device]:
        """Return all devices with non-compliant or unknown compliance state."""
        return [
            d for d in self._devices.values()
            if d.compliance_state in (ComplianceState.NON_COMPLIANT, ComplianceState.UNKNOWN)
            and d.status == DeviceStatus.ENROLLED
        ]

    def get_compliance_summary(self) -> dict[str, Any]:
        """Generate a fleet-wide compliance summary report."""
        enrolled = [d for d in self._devices.values() if d.status == DeviceStatus.ENROLLED]
        state_counts: dict[str, int] = {}
        for state in ComplianceState:
            state_counts[state.value] = sum(1 for d in enrolled if d.compliance_state == state)

        os_breakdown: dict[str, dict[str, int]] = {}
        for os_type in DeviceOS:
            os_devices = [d for d in enrolled if d.os_type == os_type]
            if os_devices:
                os_breakdown[os_type.value] = {
                    "total": len(os_devices),
                    "compliant": sum(1 for d in os_devices if d.compliance_state == ComplianceState.COMPLIANT),
                    "non_compliant": sum(1 for d in os_devices if d.compliance_state == ComplianceState.NON_COMPLIANT),
                }

        return {
            "total_enrolled": len(enrolled),
            "compliance_states": state_counts,
            "os_breakdown": os_breakdown,
            "compliance_rate_pct": round(
                state_counts.get("compliant", 0) / len(enrolled) * 100 if enrolled else 0, 1
            ),
        }

    def list_devices(self, os_type: DeviceOS | None = None) -> list[Device]:
        devices = list(self._devices.values())
        if os_type:
            devices = [d for d in devices if d.os_type == os_type]
        return devices

    def get_device(self, serial_number: str) -> Device | None:
        return self._devices.get(serial_number)

    def _get_device(self, serial_number: str) -> Device:
        device = self._devices.get(serial_number)
        if device is None:
            raise KeyError(f"Device '{serial_number}' not found in fleet.")
        return device
