"""Second-pass rules name an operating system only when the hunt or the text shows it."""

import pytest

from hecate_runner.orchestrator_rules import _rule_systems, _system_title

ALL = ["Windows", "Linux", "macOS"]


@pytest.mark.parametrize(
    "named, text, platforms, expected",
    [
        ("", "PowerShell -enc AAAA", ALL, ["windows"]),  # "sh" inside a word is not a shell
        ("", "git push origin", ["Windows"], ["windows"]),
        ("", "/tmp/stage", ["macOS"], ["macos"]),
        ("", "/tmp/stage", ALL, ["linux", "macos"]),
        ("unix", "curl -o x", ["Linux", "macOS"], ["linux", "macos"]),
        ("", "/dev/shm/x", ["Linux", "macOS"], ["linux"]),
        ("", "/tmp/stage", [], [""]),
        ("", "C:\\Temp\\a.dll", [], ["windows"]),
        ("", "C:\\Temp\\a.dll", ["Linux"], ["windows"]),  # the source outweighs the list
        ("", "/etc/cron.d/x", ["Windows"], ["linux"]),
        ("", "/tmp/stage", ["Windows"], [""]),
        ("", "stage.bin", ["Linux"], ["linux"]),
    ],
)
def test_rule_systems(named, text, platforms, expected):
    assert _rule_systems(named, [text], platforms) == expected


def test_titles_name_the_system_only_when_there_are_several():
    assert _system_title("Rule", "linux", ["linux"]) == "Rule"
    assert _system_title("Rule", "linux", ["linux", "macos"]) == "Rule (Linux)"
