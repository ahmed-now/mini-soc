
import unittest
from datetime import datetime, timedelta

from minisoc.parser import AuthEvent
from minisoc.detector import (
    detect_brute_force,
    detect_password_spraying,
    detect_all,
)


class DetectorTests(unittest.TestCase):

    def create_events(self, usernames):
        events = []
        start = datetime(2026, 11, 5, 12, 0, 0)

        for index, username in enumerate(usernames):
            events.append(
                AuthEvent(
                    timestamp=start + timedelta(minutes=index),
                    event_type="failed_login",
                    username=username,
                    source_ip="192.0.2.50",
                    raw="test event",
                )
            )

        return events

    def create_success_event(self, username="admin"):
        return AuthEvent(
            timestamp=datetime(2026, 11, 5, 12, 5, 0),
            event_type="successful_login",
            username=username,
            source_ip="192.0.2.50",
            raw="successful login",
        )

    def test_detect_brute_force(self):
        events = self.create_events(["admin"] * 5)

        alerts = detect_brute_force(events)

        self.assertEqual(len(alerts), 1)
        self.assertEqual(alerts[0]["rule_id"], "SSH-BRUTE-FORCE-001")
        self.assertEqual(alerts[0]["failed_attempts"], 5)

    def test_detect_password_spraying(self):
        events = self.create_events([
            "admin", "guest", "root", "test", "ubuntu"
        ])

        alerts = detect_password_spraying(events)

        self.assertEqual(len(alerts), 1)
        self.assertEqual(alerts[0]["rule_id"], "SSH-PASSWORD-SPRAY-001")

    def test_no_brute_force_below_threshold(self):
        events = self.create_events(["admin"] * 3)

        alerts = detect_brute_force(events)

        self.assertEqual(len(alerts), 0)

    def test_no_password_spraying_below_threshold(self):
        events = self.create_events(["admin", "guest", "root"])

        alerts = detect_password_spraying(events)

        self.assertEqual(len(alerts), 0)

    def test_invalid_threshold(self):
        events = self.create_events(["admin", "admin"])

        with self.assertRaises(ValueError):
            detect_brute_force(events, threshold=1)

    def test_detect_all_runs_both_rules(self):
        brute_force_events = self.create_events(["admin"] * 5)

        spraying_events = [
            AuthEvent(
                timestamp=datetime(2026, 11, 5, 13, 0) + timedelta(minutes=i),
                event_type="failed_login",
                username=username,
                source_ip="192.0.2.60",
                raw="test event",
            )
            for i, username in enumerate([
                "user1", "user2", "user3", "user4", "user5"
            ])
        ]

        alerts = detect_all(brute_force_events + spraying_events)

        rule_ids = {alert["rule_id"] for alert in alerts}

        self.assertIn("SSH-BRUTE-FORCE-001", rule_ids)
        self.assertIn("SSH-PASSWORD-SPRAY-001", rule_ids)

    # NEW TESTS

    def test_alert_has_unique_id(self):
        events = self.create_events(["admin"] * 5)

        alerts = detect_brute_force(events)

        self.assertTrue(alerts[0]["alert_id"])
        self.assertEqual(len(alerts[0]["alert_id"]), 36)

    def test_successful_login_appears_in_evidence(self):
        events = self.create_events(["admin"] * 5)
        events.append(self.create_success_event("admin"))

        alerts = detect_brute_force(events)

        self.assertEqual(len(alerts), 1)

        evidence = alerts[0]["evidence"]["successful_login"]

        self.assertEqual(evidence["username"], "admin")
        self.assertEqual(
            evidence["timestamp"],
            "2026-11-05T12:05:00",
        )

    def test_severity_high_after_successful_login(self):
        events = self.create_events(["admin"] * 5)
        events.append(self.create_success_event())

        alerts = detect_brute_force(events)

        self.assertEqual(alerts[0]["severity"], "HIGH")
        self.assertTrue(
            alerts[0]["successful_login_after_failures"]
        )

    def test_severity_medium_without_successful_login(self):
        events = self.create_events(["admin"] * 5)

        alerts = detect_brute_force(events)

        self.assertEqual(alerts[0]["severity"], "MEDIUM")
        self.assertFalse(
            alerts[0]["successful_login_after_failures"]
        )
        self.assertIsNone(
            alerts[0]["evidence"]["successful_login"]
        )

    def test_recommendation_changes_with_severity(self):
        events = self.create_events(["admin"] * 5)

        medium_alert = detect_brute_force(events)[0]

        events.append(self.create_success_event())
        high_alert = detect_brute_force(events)[0]

        self.assertNotEqual(
            medium_alert["recommendation"],
            high_alert["recommendation"],
        )

    def test_invalid_window(self):
        events = self.create_events(["admin"] * 5)

        with self.assertRaises(ValueError):
            detect_brute_force(events, window_minutes=0)


if __name__ == "__main__":
    unittest.main()
