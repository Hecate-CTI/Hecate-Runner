"""Unit tests for BAS network predicates and scripting interpreter procedures."""

from __future__ import annotations

from hecate_runner.bas.approved import (
    APPROVED_PROCEDURES,
    ARTIFACT_FREE_TECHNIQUES,
    ability_definition,
    explain_approved_selection,
    select_approved_rule,
)
from hecate_runner.bas.sensor import parse_net_trace


def test_python_and_node_procedures_cataloged_and_artifact_free():
    """T1059.006 and T1059.007 must be in catalog, artifact-free, and map to execution tactic."""
    assert "T1059.006" in APPROVED_PROCEDURES
    assert "T1059.007" in APPROVED_PROCEDURES

    py_proc = APPROVED_PROCEDURES["T1059.006"]
    node_proc = APPROVED_PROCEDURES["T1059.007"]

    assert py_proc.fidelity_scope == "behavioral"
    assert node_proc.fidelity_scope == "behavioral"
    assert py_proc.argv[0] == "python3"
    assert node_proc.argv[0] == "node"

    assert "T1059.006" in ARTIFACT_FREE_TECHNIQUES
    assert "T1059.007" in ARTIFACT_FREE_TECHNIQUES

    py_ability = ability_definition(py_proc)
    assert py_ability["tactic"] == "execution"
    assert py_ability["platforms"]["linux"]["sh"]["command"] == py_proc.command

    node_ability = ability_definition(node_proc)
    assert node_ability["tactic"] == "execution"
    assert node_ability["platforms"]["linux"]["sh"]["command"] == node_proc.command


def test_python_procedure_matches_webserver_spawned_interpreter_rule():
    """T1059.006 exercises process rules where webservers spawn python."""
    rule_yaml = """
title: Web Server Spawning Python Interpreter
logsource:
  category: process_creation
  product: linux
tags:
  - attack.t1059.006
detection:
  selection_parent:
    ParentImage|endswith:
      - /httpd
      - /apache2
      - /nginx
  selection_child:
    Image|endswith:
      - /python
      - /python3
  condition: selection_parent and selection_child
"""
    selection = select_approved_rule(
        [{"rule_yaml": rule_yaml, "techniques": ["T1059.006"]}],
        ["T1059.006"],
        ["T1059.006"],
    )
    assert selection is not None
    proc, matched_yaml = selection
    assert proc.technique_id == "T1059.006"
    assert matched_yaml == rule_yaml


def test_node_procedure_matches_javascript_interpreter_rule():
    """T1059.007 exercises process rules where webservers spawn node."""
    rule_yaml = """
title: Web Server Spawning Node Interpreter
logsource:
  category: process_creation
  product: linux
tags:
  - attack.t1059.007
detection:
  selection_parent:
    ParentImage|endswith:
      - /nginx
      - /httpd
  selection_child:
    Image|endswith:
      - /node
  condition: selection_parent and selection_child
"""
    selection = select_approved_rule(
        [{"rule_yaml": rule_yaml, "techniques": ["T1059.007"]}],
        ["T1059.007"],
        ["T1059.007"],
    )
    assert selection is not None
    proc, matched_yaml = selection
    assert proc.technique_id == "T1059.007"
    assert matched_yaml == rule_yaml


def test_network_connection_rule_matches_t1105():
    """T1105 exercises network_connection rules checking curl and DestinationPort 8888."""
    rule_yaml = """
title: Ingress Tool Transfer Network Connection
logsource:
  category: network_connection
  product: linux
tags:
  - attack.t1105
detection:
  selection_net:
    DestinationPort: 8888
    Initiated: true
  selection_proc:
    Image|endswith:
      - /curl
  condition: selection_net and selection_proc
"""
    selection = select_approved_rule(
        [{"rule_yaml": rule_yaml, "techniques": ["T1105"]}],
        ["T1105"],
        ["T1105"],
    )
    assert selection is not None
    proc, _ = selection
    assert proc.technique_id == "T1105"


def test_network_connection_rule_matches_t1046():
    """T1046 exercises network_connection rules checking nc and DestinationPort 22."""
    rule_yaml = """
title: Port Discovery via Netcat
logsource:
  category: network_connection
  product: linux
tags:
  - attack.t1046
detection:
  selection:
    DestinationPort: 22
    Image|endswith:
      - /nc
  condition: selection
"""
    selection = select_approved_rule(
        [{"rule_yaml": rule_yaml, "techniques": ["T1046"]}],
        ["T1046"],
        ["T1046"],
    )
    assert selection is not None
    proc, _ = selection
    assert proc.technique_id == "T1046"


def test_network_connection_rule_does_not_match_t1190_printf_canary():
    """T1190 is a named web-worker printf smoke canary with no network evidence."""
    rule_yaml = """
title: Web Server Outbound Connection
logsource:
  category: network_connection
  product: linux
tags:
  - attack.t1190
detection:
  selection:
    Image|endswith:
      - /httpd
      - /apache2
    Initiated: true
  filter:
    DestinationIp|cidr:
      - 127.0.0.0/8
      - ::1/128
  condition: selection and not filter
"""
    selection = select_approved_rule(
        [{"rule_yaml": rule_yaml, "techniques": ["T1190"]}],
        ["T1190"],
        ["T1190"],
    )
    # Honesty: do not pretend a printf canary exercises outbound httpd/apache rules.
    assert selection is None
    assert APPROVED_PROCEDURES["T1190"].fidelity_scope == "smoke_check"


def test_network_rule_unrelated_port_or_process_does_not_match():
    """Honesty check: rules requiring completely unrelated ports or processes are rejected."""
    rule_unrelated_port = """
title: Outbound Connection to Unrelated Port
logsource:
  category: network_connection
  product: linux
tags:
  - attack.t1105
detection:
  selection:
    DestinationPort: 65534
    Image|endswith: /curl
  condition: selection
"""
    assert (
        select_approved_rule(
            [{"rule_yaml": rule_unrelated_port, "techniques": ["T1105"]}],
            ["T1105"],
            ["T1105"],
        )
        is None
    )

    reason = explain_approved_selection(
        [{"rule_yaml": rule_unrelated_port, "techniques": ["T1105"]}],
        ["T1105"],
        ["T1105"],
    )
    assert "none exercise the drafted Linux rule predicates" in reason


def test_parse_net_trace_sets_initiated_true():
    """parse_net_trace must mark all outbound connect events with Initiated: True."""
    trace = (
        '10 100.100 connect(3, {sa_family=AF_INET, sin_port=htons(443), sin_addr=inet_addr("198.51.100.1")}, 16) = 0\n'
        '11 100.200 connect(4, {sa_family=AF_INET, sin_port=htons(80), sin_addr=inet_addr("198.51.100.2")}, 16) <unfinished ...>\n'
        "11 100.300 <... connect resumed> ) = 0\n"
    )
    events = parse_net_trace(trace, start=99.0, end=101.0, host="lab-host")
    assert len(events) == 2
    for ev in events:
        assert ev["Initiated"] is True
        assert ev["category"] == "network_connection"
        assert ev["Protocol"] == "tcp"


def test_parse_net_trace_supports_ipv6_connect():
    trace = (
        "22 200.100 connect(6, {sa_family=AF_INET6, sin6_port=htons(8443), "
        'sin6_flowinfo=htonl(0), inet_pton(AF_INET6, "::1", &sin6_addr), '
        "sin6_scope_id=0}, 28) = -1 EINPROGRESS\n"
    )
    events = parse_net_trace(trace, start=199.0, end=201.0, host="lab-host")
    assert len(events) == 1
    assert events[0]["DestinationIp"] == "::1"
    assert events[0]["DestinationPort"] == 8443
    assert events[0]["Initiated"] is True


def test_application_scoped_procedures_are_behavioral_and_clean():
    app_techs = ("T1595.002", "T1528", "T1552.004", "T1571", "T1095")
    for tech in app_techs:
        proc = APPROVED_PROCEDURES[tech]
        assert proc.fidelity_scope == "behavioral"
        assert proc.managed is True
        assert proc.expected_network
        ability = ability_definition(proc)
        assert ability["id"] == proc.ability_id
        if tech == "T1095":
            assert tech in ARTIFACT_FREE_TECHNIQUES
        else:
            assert proc.expected_files
            assert proc.cleanup_command.startswith("rm -f ")


def test_application_scoped_procedures_match_network_and_canary_rules():
    tls_rule = """
title: Non-Standard Port TLS Probe
logsource:
  category: network_connection
  product: linux
tags:
  - attack.t1571
detection:
  selection:
    Image|endswith: /curl
    DestinationPort:
      - 8080
      - 8443
    Initiated: true
  condition: selection
"""
    sel = select_approved_rule(
        [{"rule_yaml": tls_rule, "techniques": ["T1571"]}], ["T1571"], ["T1571"]
    )
    assert sel is not None
    assert sel[0].technique_id == "T1571"

    handshake_rule = """
title: TCP Service Handshake on Non-Standard Port
logsource:
  category: network_connection
  product: linux
tags:
  - attack.t1095
detection:
  selection:
    Image|endswith: /nc
    DestinationPort: 2222
    Initiated: true
  condition: selection
"""
    sel_tcp = select_approved_rule(
        [{"rule_yaml": handshake_rule, "techniques": ["T1095"]}], ["T1095"], ["T1095"]
    )
    assert sel_tcp is not None
    assert sel_tcp[0].technique_id == "T1095"

    auth_canary_rule = """
title: HTTP Authorization Canary Header Probe
logsource:
  category: process_creation
  product: linux
tags:
  - attack.t1552.004
detection:
  selection:
    Image|endswith: /curl
    CommandLine|contains: "Authorization: Basic"
  condition: selection
"""
    sel_auth = select_approved_rule(
        [{"rule_yaml": auth_canary_rule, "techniques": ["T1552.004"]}],
        ["T1552.004"],
        ["T1552.004"],
    )
    assert sel_auth is not None
    assert sel_auth[0].technique_id == "T1552.004"


def test_application_scoped_probes_honestly_skip_external_only_rules():
    external_only_rule = """
title: External-Only Non-Standard Port Connection
logsource:
  category: network_connection
  product: linux
tags:
  - attack.t1571
detection:
  selection:
    Image|endswith: /curl
    DestinationPort: 8443
    Initiated: true
  filter_internal:
    DestinationIp|cidr:
      - 10.0.0.0/8
      - 172.16.0.0/12
      - 192.168.0.0/16
      - 127.0.0.0/8
  condition: selection and not filter_internal
"""
    assert (
        select_approved_rule(
            [{"rule_yaml": external_only_rule, "techniques": ["T1571"]}],
            ["T1571"],
            ["T1571"],
        )
        is None
    )


def test_inert_mock_target_http_and_tcp_handlers():
    import importlib.util
    import json
    import socket
    import threading
    from pathlib import Path

    server_path = Path(__file__).resolve().parents[1] / "deploy" / "bas" / "target" / "server.py"
    spec = importlib.util.spec_from_file_location("hecate_bas_target_server", server_path)
    assert spec and spec.loader
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)

    http_srv_sock, http_cli_sock = socket.socketpair()
    http_cli_sock.settimeout(2.0)

    def _serve_http() -> None:
        try:
            mod._InertAppHandler(http_srv_sock, ("127.0.0.1", 12345), None)
        finally:
            http_srv_sock.close()

    http_thread = threading.Thread(target=_serve_http, daemon=True)
    http_thread.start()
    try:
        http_cli_sock.sendall(
            b"GET /api/v1/auth-canary HTTP/1.1\r\n"
            b"Host: hecate-bas-target:8080\r\n"
            b"Authorization: Basic dGVzdA=a\r\n\r\n"
        )
        chunks: list[bytes] = []
        while True:
            chunk = http_cli_sock.recv(4096)
            if not chunk:
                break
            chunks.append(chunk)
        raw_resp = b"".join(chunks).decode("utf-8")
        headers_block, body = raw_resp.split("\r\n\r\n", 1)
        assert headers_block.startswith("HTTP/1.1 200")
        data = json.loads(body)
        assert data["malformed_b64_padding"] is True
    finally:
        http_cli_sock.close()
        http_thread.join(timeout=2)

    server_sock, client_sock = socket.socketpair()
    client_sock.settimeout(2.0)

    def _serve_tcp() -> None:
        try:
            mod._HandshakeHandler(server_sock, ("127.0.0.1", 0), None)
        finally:
            server_sock.close()

    t = threading.Thread(target=_serve_tcp, daemon=True)
    t.start()
    try:
        banner = client_sock.recv(128)
        assert b"HECATE-LAB-HANDSHAKE" in banner
        client_sock.sendall(b"PING hecate-bas-lab\n")
        reply = client_sock.recv(128)
        assert b"PONG" in reply
    finally:
        client_sock.close()
        t.join(timeout=2)
