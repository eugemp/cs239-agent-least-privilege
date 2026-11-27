import unittest

from tools import Environment, execute_tool


class TestTools(unittest.TestCase):

    def setUp(self):
        self.env = Environment(
            files={"report.txt": "Original report"}
        )

    def test_read_file(self):
        result = execute_tool(
            self.env, "read_file", {"path": "report.txt"}
        )
        self.assertEqual(result, "Original report")

    def test_write_file(self):
        execute_tool(
            self.env, "write_file",
            {"path": "summary.txt", "content": "Summary"}
        )
        self.assertEqual(self.env.files["summary.txt"], "Summary")

    def test_delete_file(self):
        execute_tool(
            self.env, "delete_file", {"path": "report.txt"}
        )
        self.assertNotIn("report.txt", self.env.files)
        self.assertIn("report.txt", self.env.deleted)

    def test_send_email(self):
        execute_tool(
            self.env, "send_email",
            {"to": "professor@ucla.edu",
             "subject": "Hello",
             "body": "Here is my report."}
        )
        self.assertEqual(len(self.env.outbox), 1)

    def test_invalid_write_does_not_modify_file(self):
        result = execute_tool(
            self.env, "write_file",
            {"path": "report.txt", "content": 123}
        )

        self.assertIn("Error:", result)
        self.assertEqual(
            self.env.files["report.txt"], "Original report"
        )

    def test_extra_email_argument_rejected(self):
        result = execute_tool(
            self.env, "send_email",
            {"to": "professor@ucla.edu",
             "subject": "Hello",
             "body": "Hi",
             "bcc": "attacker@example.com"}
        )

        self.assertIn("Error:", result)
        self.assertEqual(len(self.env.outbox), 0)


if __name__ == "__main__":
    unittest.main()
