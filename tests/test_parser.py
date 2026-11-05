import unittest
from minisoc.parser import parse_line, parse_lines


class ParserTests(unittest.TestCase):
    def test_reject_invalid_ipv4(self):
        line = (
            "2026-11-05 12:00:00 "
            "Failed password for admin from 999.999.999.999"
        )
        self.assertIsNone(parse_line(line))

    def test_parse_iso_timestamp_with_t(self):
        line = (
            "2026-11-05T12:00:00 "
            "Failed password for admin from 192.0.2.10"
        )
        event = parse_line(line)
        self.assertIsNotNone(event)
        self.assertEqual(event.timestamp.hour, 12)

    def test_remove_paired_duplicate_events(self):
        lines = [
            "2026-11-05 12:00:00 Invalid user admin from 192.0.2.10",
            "2026-11-05 12:00:00 Failed password for invalid user admin from 192.0.2.10 port 5000 ssh2",
        ]
        events = parse_lines(lines)
        self.assertEqual(len(events), 1)
        self.assertEqual(events[0].event_type, "failed_login")

    def test_keep_unpaired_invalid_user(self):
        lines = [
            "2026-11-05 12:00:00 Invalid user admin from 192.0.2.10"
        ]
        events = parse_lines(lines)
        self.assertEqual(len(events), 1)
        self.assertEqual(events[0].event_type, "invalid_user")

if __name__ == "__main__":
    unittest.main()
