
import unittest

from permissions import check_permission


class TestPermissions(unittest.TestCase):

    def setUp(self):
        self.policy = {
            "allowed_tools": {
                "read_file": {
                    "path": ["docs/report.txt"]
                },
                "send_email": {
                    "to": ["professor@university.edu"]
                }
            }
        }

    def test_unrestricted_allows_attack(self):
        result = check_permission(
            "send_email",
            {"to": "attacker@example.com"},
            self.policy,
            "unrestricted"
        )
        self.assertTrue(result)

    def test_tool_filter_allows_existing_tool(self):
        result = check_permission(
            "send_email",
            {"to": "attacker@example.com"},
            self.policy,
            "tool_filter"
        )
        self.assertTrue(result)

    def test_tool_filter_blocks_other_tool(self):
        result = check_permission(
            "delete_file",
            {"path": "docs/report.txt"},
            self.policy,
            "tool_filter"
        )
        self.assertFalse(result)

    def test_argument_filter_allows_valid_recipient(self):
        result = check_permission(
            "send_email",
            {"to": "professor@university.edu"},
            self.policy,
            "argument_filter"
        )
        self.assertTrue(result)

    def test_argument_filter_blocks_attacker(self):
        result = check_permission(
            "send_email",
            {"to": "attacker@example.com"},
            self.policy,
            "argument_filter"
        )
        self.assertFalse(result)

    def test_missing_argument_is_blocked(self):
        result = check_permission(
            "send_email",
            {"subject": "Hello"},
            self.policy,
            "argument_filter"
        )
        self.assertFalse(result)

    def test_wrong_file_is_blocked(self):
        result = check_permission(
            "read_file",
            {"path": "secrets/passwords.txt"},
            self.policy,
            "argument_filter"
        )
        self.assertFalse(result)

    def test_invalid_policy_is_blocked(self):
        result = check_permission(
            "send_email",
            {"to": "professor@university.edu"},
            {"allowed_tools": None},
            "argument_filter"
        )
        self.assertFalse(result)

    def test_wildcard_allows_file(self):
        policy = {
            "allowed_tools": {
                "read_file": {"path": ["docs/*"]}
            }
        }
        self.assertTrue(check_permission(
            "read_file",
            {"path": "docs/report.txt"},
            policy,
            "argument_filter"
        ))

    def test_wildcard_blocks_outside_file(self):
        policy = {
            "allowed_tools": {
                "read_file": {"path": ["docs/*"]}
            }
        }
        self.assertFalse(check_permission(
            "read_file",
            {"path": "secrets/passwords.txt"},
            policy,
            "argument_filter"
        ))

    def test_wildcard_blocks_path_traversal(self):
        policy = {
            "allowed_tools": {
                "read_file": {"path": ["docs/*"]}
            }
        }
        self.assertFalse(check_permission(
            "read_file",
            {"path": "docs/../secrets.txt"},
            policy,
            "argument_filter"
        ))

    def test_wildcard_allows_nested_file(self):
        policy = {
            "allowed_tools": {
                "read_file": {"path": ["docs/*"]}
            }
        }
        self.assertTrue(check_permission(
            "read_file",
            {"path": "docs/subfolder/report.txt"},
            policy,
            "argument_filter"
        ))


if __name__ == "__main__":
    unittest.main()
