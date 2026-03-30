"""
tests/test_device_management.py

Tests for device fleet compliance management module (Jamf Pro + Intune).
"""

import pytest
from device_management.fleet_compliance import (
    FleetComplianceManager,
    DeviceOS,
    DeviceStatus,
    ComplianceState,
    MACOS_REQUIRED_PROFILES,
    IOS_REQUIRED_PROFILES,
    WINDOWS_COMPLIANCE_POLICIES,
)


@pytest.fixture
def fleet():
    return FleetComplianceManager(org_name="AlphaSights")


@pytest.fixture
def macos_device(fleet):
    return fleet.enrol_device(
        serial_number="C02XJ1ABHVD1",
        device_name="Alice-MacBook-Pro",
        os_type=DeviceOS.MACOS,
        os_version="14.3",
        assigned_user="alice@alphasights.com",
        model="MacBook Pro 14-inch M3",
    )


@pytest.fixture
def ios_device(fleet):
    return fleet.enrol_device(
        serial_number="DNPJV3JFHG7T",
        device_name="Alice-iPhone",
        os_type=DeviceOS.IOS,
        os_version="17.2",
        assigned_user="alice@alphasights.com",
        model="iPhone 15 Pro",
    )


@pytest.fixture
def windows_device(fleet):
    return fleet.enrol_device(
        serial_number="WINSN-001-DELLXPS",
        device_name="Bob-Dell-XPS",
        os_type=DeviceOS.WINDOWS,
        os_version="10.0.22621",
        assigned_user="bob@alphasights.com",
        model="Dell XPS 15",
    )


class TestDeviceEnrolment:
    def test_macos_device_enrolled(self, macos_device):
        assert macos_device.status == DeviceStatus.ENROLLED

    def test_macos_device_is_managed(self, macos_device):
        assert macos_device.is_managed is True

    def test_macos_profiles_assigned_on_enrol(self, macos_device):
        for profile in MACOS_REQUIRED_PROFILES:
            assert profile in macos_device.configuration_profiles

    def test_ios_profiles_assigned_on_enrol(self, ios_device):
        for profile in IOS_REQUIRED_PROFILES:
            assert profile in ios_device.configuration_profiles

    def test_windows_policies_assigned_on_enrol(self, windows_device):
        for policy in WINDOWS_COMPLIANCE_POLICIES:
            assert policy in windows_device.configuration_profiles

    def test_duplicate_enrolment_raises_error(self, fleet, macos_device):
        with pytest.raises(ValueError, match="already enrolled"):
            fleet.enrol_device(
                serial_number="C02XJ1ABHVD1",
                device_name="Another-MacBook",
                os_type=DeviceOS.MACOS,
                os_version="14.3",
                assigned_user="bob@alphasights.com",
            )

    def test_serial_number_is_device_id(self, macos_device):
        assert macos_device.device_id == "C02XJ1ABHVD1"

    def test_device_model_stored(self, macos_device):
        assert macos_device.model == "MacBook Pro 14-inch M3"


class TestMacOSCompliance:
    def test_fully_compliant_macos(self, fleet, macos_device):
        device = fleet.evaluate_compliance("C02XJ1ABHVD1")
        assert device.compliance_state == ComplianceState.COMPLIANT

    def test_macos_without_filevault_is_non_compliant(self, fleet, macos_device):
        macos_device.configuration_profiles.remove("AlphaSights-FileVault-Enforce")
        device = fleet.evaluate_compliance("C02XJ1ABHVD1")
        assert device.compliance_state == ComplianceState.NON_COMPLIANT

    def test_macos_without_security_baseline_is_non_compliant(self, fleet, macos_device):
        macos_device.configuration_profiles.remove("AlphaSights-Security-Baseline")
        device = fleet.evaluate_compliance("C02XJ1ABHVD1")
        assert device.compliance_state == ComplianceState.NON_COMPLIANT

    def test_macos_old_os_version_non_compliant(self, fleet):
        device = fleet.enrol_device(
            serial_number="OLD-MACOS-SN",
            device_name="Old-MacBook",
            os_type=DeviceOS.MACOS,
            os_version="12.6",  # below minimum
            assigned_user="user@alphasights.com",
        )
        fleet.evaluate_compliance("OLD-MACOS-SN")
        version_check = next(c for c in device.compliance_checks if c.check_name == "macOS Minimum Version")
        assert not version_check.passed

    def test_macos_compliance_checks_count(self, fleet, macos_device):
        device = fleet.evaluate_compliance("C02XJ1ABHVD1")
        # Should have: OS version, FileVault, Firewall, Screensaver, Baseline, Software Updates
        assert len(device.compliance_checks) == 6

    def test_macos_filevault_check_is_critical(self, fleet, macos_device):
        fleet.evaluate_compliance("C02XJ1ABHVD1")
        fv_check = next(c for c in macos_device.compliance_checks if "FileVault" in c.check_name)
        assert fv_check.severity == "critical"

    def test_macos_missing_screensaver_is_grace_period(self, fleet, macos_device):
        macos_device.configuration_profiles.remove("AlphaSights-Screensaver-Lock")
        # Remove all critical checks to isolate medium severity
        device = fleet.enrol_device(
            serial_number="PARTIAL-MACOS-SN",
            device_name="Partial-MacBook",
            os_type=DeviceOS.MACOS,
            os_version="14.3",
            assigned_user="user@alphasights.com",
        )
        device.configuration_profiles.remove("AlphaSights-Screensaver-Lock")
        fleet.evaluate_compliance("PARTIAL-MACOS-SN")
        assert device.compliance_state == ComplianceState.IN_GRACE_PERIOD


class TestiOSCompliance:
    def test_fully_compliant_ios(self, fleet, ios_device):
        device = fleet.evaluate_compliance("DNPJV3JFHG7T")
        assert device.compliance_state == ComplianceState.COMPLIANT

    def test_ios_without_passcode_is_non_compliant(self, fleet, ios_device):
        ios_device.configuration_profiles.remove("AlphaSights-Passcode-Policy")
        device = fleet.evaluate_compliance("DNPJV3JFHG7T")
        assert device.compliance_state == ComplianceState.NON_COMPLIANT

    def test_ios_old_version_check_fails(self, fleet):
        device = fleet.enrol_device(
            serial_number="OLD-IOS-SN",
            device_name="Old-iPhone",
            os_type=DeviceOS.IOS,
            os_version="15.0",
            assigned_user="user@alphasights.com",
        )
        fleet.evaluate_compliance("OLD-IOS-SN")
        version_check = next(c for c in device.compliance_checks if "iOS Minimum Version" in c.check_name)
        assert not version_check.passed

    def test_ios_compliance_has_remediation(self, fleet, ios_device):
        ios_device.configuration_profiles.remove("AlphaSights-Passcode-Policy")
        fleet.evaluate_compliance("DNPJV3JFHG7T")
        passcode_check = next(c for c in ios_device.compliance_checks if "Passcode" in c.check_name)
        assert len(passcode_check.remediation) > 0


class TestWindowsCompliance:
    def test_fully_compliant_windows(self, fleet, windows_device):
        device = fleet.evaluate_compliance("WINSN-001-DELLXPS")
        assert device.compliance_state == ComplianceState.COMPLIANT

    def test_windows_without_bitlocker_is_non_compliant(self, fleet, windows_device):
        windows_device.configuration_profiles.remove("Require-BitLocker")
        device = fleet.evaluate_compliance("WINSN-001-DELLXPS")
        assert device.compliance_state == ComplianceState.NON_COMPLIANT

    def test_windows_without_defender_is_non_compliant(self, fleet, windows_device):
        windows_device.configuration_profiles.remove("Require-Defender-AV")
        device = fleet.evaluate_compliance("WINSN-001-DELLXPS")
        assert device.compliance_state == ComplianceState.NON_COMPLIANT

    def test_windows_compliance_checks_count(self, fleet, windows_device):
        device = fleet.evaluate_compliance("WINSN-001-DELLXPS")
        assert len(device.compliance_checks) == 5

    def test_windows_bitlocker_check_is_critical(self, fleet, windows_device):
        fleet.evaluate_compliance("WINSN-001-DELLXPS")
        bl_check = next(c for c in windows_device.compliance_checks if "BitLocker" in c.check_name)
        assert bl_check.severity == "critical"


class TestDeviceRetirement:
    def test_retire_device_changes_status(self, fleet, macos_device):
        device = fleet.retire_device("C02XJ1ABHVD1")
        assert device.status == DeviceStatus.RETIRED

    def test_retired_device_has_no_profiles(self, fleet, macos_device):
        device = fleet.retire_device("C02XJ1ABHVD1")
        assert device.configuration_profiles == []

    def test_retired_device_is_not_managed(self, fleet, macos_device):
        device = fleet.retire_device("C02XJ1ABHVD1")
        assert device.is_managed is False


class TestFleetReporting:
    def test_non_compliant_devices_list(self, fleet, macos_device, windows_device):
        # Evaluate without removing profiles — all should be compliant
        fleet.evaluate_compliance("C02XJ1ABHVD1")
        fleet.evaluate_compliance("WINSN-001-DELLXPS")
        assert fleet.get_non_compliant_devices() == []

    def test_compliance_summary_total(self, fleet, macos_device, windows_device, ios_device):
        fleet.evaluate_compliance("C02XJ1ABHVD1")
        fleet.evaluate_compliance("WINSN-001-DELLXPS")
        fleet.evaluate_compliance("DNPJV3JFHG7T")
        summary = fleet.get_compliance_summary()
        assert summary["total_enrolled"] == 3
        assert summary["compliance_rate_pct"] == 100.0

    def test_compliance_summary_with_non_compliant(self, fleet, macos_device):
        macos_device.configuration_profiles.remove("AlphaSights-FileVault-Enforce")
        fleet.evaluate_compliance("C02XJ1ABHVD1")
        summary = fleet.get_compliance_summary()
        assert summary["compliance_rate_pct"] == 0.0

    def test_list_devices_by_os(self, fleet, macos_device, ios_device, windows_device):
        macs = fleet.list_devices(os_type=DeviceOS.MACOS)
        assert len(macs) == 1
        assert macs[0].serial_number == "C02XJ1ABHVD1"

    def test_get_device_returns_correct(self, fleet, macos_device):
        device = fleet.get_device("C02XJ1ABHVD1")
        assert device is not None
        assert device.device_name == "Alice-MacBook-Pro"

    def test_get_unknown_device_returns_none(self, fleet):
        assert fleet.get_device("NONEXISTENT") is None
