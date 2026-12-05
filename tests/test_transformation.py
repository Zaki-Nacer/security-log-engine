"""Run with: python -m unittest discover -s tests -v"""

import unittest
from datetime import datetime

from security_log_engine.transformation import normalize_log, transform_logs


class TransformationTests(unittest.TestCase):
    def test_supported_formats(self):
        logs = [
            "  Service started  ",
            {"level": " error ", "message": " Failed login ", "code": 401},
            (" 192.168.1.10 ", 443, " tcp "),
        ]
        result = list(transform_logs(logs))
        self.assertEqual(result[0], {
            "level": "INFO", "message": "Service started",
        })
        self.assertEqual(result[1], {
            "level": "ERROR", "message": "Failed login", "code": 401,
        })
        self.assertEqual(result[2], {
            "level": "INFO",
            "ip": "192.168.1.10",
            "connection": ("192.168.1.10", 443, "TCP"),
            "message": "Connection 192.168.1.10:443 (TCP)",
        })

    def test_invalid_entries_are_skipped(self):
        logs = [
            None, "", "   ", {}, [], 42,
            {"level": "DEBUG"}, {"level": None}, {"message": "No level"},
            ("invalid-ip", 80, "TCP"), ("127.0.0.1", -1, "TCP"),
            ("127.0.0.1", 65536, "TCP"), ("127.0.0.1", True, "TCP"),
            ("127.0.0.1", 80, " "), ("127.0.0.1", 80),
            ["127.0.0.1", 80, "TCP"],
            "valid",
        ]
        self.assertEqual(list(transform_logs(logs)), [
            {"level": "INFO", "message": "valid"},
        ])

    def test_original_data_and_payload_are_preserved(self):
        original = {
            "level": " warning ", "user": " Alice ",
            "payload": {"action": "LOGIN_FAILED"}, "custom": 7,
        }
        result = normalize_log(original)
        self.assertEqual(original["level"], " warning ")
        self.assertEqual(original["user"], " Alice ")
        self.assertEqual(result["user"], "Alice")
        self.assertEqual(result["payload"], {"action": "LOGIN_FAILED"})
        self.assertEqual(result["custom"], 7)
        self.assertIsNot(result, original)
        self.assertEqual(normalize_log({"level": "INFO", "payload": " Raw "})[
            "payload"
        ], " Raw ")

    def test_pipeline_does_not_read_ahead(self):
        consumed = []

        def source():
            for message in ("first", "second"):
                consumed.append(message)
                yield message

        result = transform_logs(source())
        self.assertEqual(consumed, [])
        self.assertEqual(next(result)["message"], "first")
        self.assertEqual(consumed, ["first"])
        self.assertEqual(next(result)["message"], "second")
        with self.assertRaises(StopIteration):
            next(result)

    def test_invalid_direct_normalization_raises(self):
        with self.assertRaises(ValueError):
            normalize_log({"level": "UNKNOWN"})

    def test_ipv6_connection(self):
        result = normalize_log(("::1", 443, "tcp"))
        self.assertEqual(result["connection"], ("::1", 443, "TCP"))

    def test_invalid_dictionary_fields_are_skipped(self):
        for field, value in (
            ("ip", "invalid-ip"), ("ip", ""), ("ip", 123),
            ("message", 123), ("user", 123), ("timestamp", []),
            ("timestamp", None),
        ):
            with self.subTest(field=field, value=value):
                record = {"level": "ERROR", field: value}
                self.assertEqual(list(transform_logs([record])), [])
                with self.assertRaises(ValueError):
                    normalize_log(record)

    def test_optional_fields_and_valid_addresses(self):
        self.assertEqual(normalize_log({"level": " info "}),
                         {"level": "INFO"})
        for address in ("127.0.0.1", "::1"):
            with self.subTest(address=address):
                record = {
                    "level": "INFO", "ip": f" {address} ",
                    "timestamp": " 2026-11-29T12:00:00Z ",
                    "message": "", "user": " Alice ",
                }
                result = normalize_log(record)
                self.assertEqual(result["ip"], address)
                self.assertEqual(result["timestamp"],
                                 "2026-11-29T12:00:00Z")
                self.assertEqual(result["user"], "Alice")

    def test_nested_connection_is_normalized_without_mutation(self):
        original = {
            "level": " error ",
            "connection": (" 127.0.0.1 ", 443, " tcp "),
            "payload": {"action": "LOGIN_FAILED"},
        }
        result = normalize_log(original)
        self.assertEqual(result["connection"], ("127.0.0.1", 443, "TCP"))
        self.assertEqual(original["connection"],
                         (" 127.0.0.1 ", 443, " tcp "))
        self.assertEqual(result["payload"], original["payload"])

    def test_parser_records_preserve_types_and_payloads(self):
        timestamp = datetime(2026, 11, 1, 12, 0)
        for payload in (" Service started ",
                        {"event": "login_failed", "code": 401}):
            with self.subTest(payload=payload):
                original = {
                    "timestamp": timestamp, "level": "WARNING",
                    "ip": "127.0.0.1", "user": None,
                    "connection": ("127.0.0.1", 22, "TCP"),
                    "payload": payload, "raw": "original line",
                }
                result = list(transform_logs([original], parsed=True))
                self.assertEqual(result, [original])
                self.assertIsNot(result[0], original)
                self.assertIs(result[0]["timestamp"], timestamp)
                self.assertIsNone(result[0]["user"])

    def test_parsed_mode_discards_failed_lines(self):
        logs = [None, "### corrupted entry ###", "", "bad date",
                {"level": "INFO", "payload": "legitimate raw message"}]
        self.assertEqual(list(transform_logs(logs, parsed=True)), [
            {"level": "INFO", "payload": "legitimate raw message"},
        ])

    def test_parsed_mode_is_lazy_after_skipping_invalid_entries(self):
        consumed = []

        def source():
            for entry in (None, "bad line", {"level": "ERROR"},
                          {"level": "INFO"}):
                consumed.append(entry)
                yield entry

        result = transform_logs(source(), parsed=True)
        self.assertEqual(consumed, [])
        self.assertEqual(next(result), {"level": "ERROR"})
        self.assertEqual(len(consumed), 3)
        self.assertEqual(next(result), {"level": "INFO"})
        with self.assertRaises(StopIteration):
            next(result)

    def test_invalid_nested_connections_are_skipped(self):
        connections = [
            None, "127.0.0.1", ("127.0.0.1", 80),
            ["127.0.0.1", 80, "TCP"], (123, 80, "TCP"),
            ("invalid", 80, "TCP"), ("127.0.0.1", "80", "TCP"),
            ("127.0.0.1", True, "TCP"), ("127.0.0.1", 65536, "TCP"),
            ("127.0.0.1", 80, None), ("127.0.0.1", 80, " "),
        ]
        for connection in connections:
            with self.subTest(connection=connection):
                record = {"level": "ERROR", "connection": connection}
                self.assertEqual(list(transform_logs([record])), [])


if __name__ == "__main__":
    unittest.main()
