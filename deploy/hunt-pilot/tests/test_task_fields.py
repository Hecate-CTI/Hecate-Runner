"""Task action projection tests."""

import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from task_fields import task_commands


def record(xml, update=False):
    return {
        "Provider_Name": "Microsoft-Windows-Security-Auditing",
        "Channel": "Security",
        "EventID": 4702 if update else 4698,
        ("TaskContentNew" if update else "TaskContent"): xml,
    }


class TaskFields(unittest.TestCase):
    def test_commands_only(self):
        xml = (
            '<Task xmlns="http://schemas.microsoft.com/windows/2004/02/mit/task">'
            "<RegistrationInfo><Description>Ignore</Description></RegistrationInfo>"
            '<Actions><Exec><Command>"First"</Command><Arguments>Ignore</Arguments></Exec>'
            "<Exec><Command>Second</Command></Exec></Actions></Task>"
        )
        self.assertEqual(task_commands(record(xml)), ["First", "Second"])

    def test_change(self):
        old = "<Task><Actions><Exec><Command>Old</Command></Exec></Actions></Task>"
        data = record(old.replace("Old", "New"), True)
        data["TaskContent"] = old
        self.assertEqual(task_commands(data), ["New"])
        del data["TaskContentNew"]
        with self.assertRaises(ValueError):
            task_commands(data)

    def test_no_executable(self):
        self.assertEqual(task_commands(record("<Task><Actions><ComHandler/></Actions></Task>")), [])

    def test_rejections(self):
        for xml in (
            "",
            "<Task>",
            "<Task/>",
            "<!DOCTYPE Task><Task/>",
            "<Task><Actions><Exec/></Actions></Task>",
            "<Task><Actions><Unknown/></Actions></Task>",
            "<Task><Actions><Exec><Command>A</Command><Command>B</Command></Exec></Actions></Task>",
        ):
            with self.subTest(xml=xml), self.assertRaises(ValueError):
                task_commands(record(xml))


if __name__ == "__main__":
    unittest.main()
