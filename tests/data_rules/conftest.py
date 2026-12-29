from __future__ import annotations

import pytest


@pytest.fixture
def outside(monkeypatch):
    calls: list[str] = []

    def service(name):
        def called(*_args, **_kwargs):
            calls.append(name)
            return ""

        return called

    monkeypatch.setattr("hecate_agent.api.generate_enrichment_summary", service("enrichment"))
    monkeypatch.setattr("hecate_runner.notifications.notify_threat_intake", service("intake"))
    return calls
