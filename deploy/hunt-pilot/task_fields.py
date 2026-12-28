"""Offline mapping of an already collected Windows Security event dictionary.

Pass in EventID, Channel, Provider_Name, and the original task XML field.
The return value is a list of individual command strings. Never execute one.
A ValueError means inconclusive coverage. No network or file I/O occurs.
"""

import xml.etree.ElementTree as ET

NAMESPACE = "{http://schemas.microsoft.com/windows/2004/02/mit/task}"


def task_commands(event):
    """Read only Actions/Exec/Command in the applicable task definition."""
    if (
        event.get("Channel") != "Security"
        or event.get("Provider_Name") != "Microsoft-Windows-Security-Auditing"
    ):
        raise ValueError("Expected a Windows Security audit event")
    source = {"4698": "TaskContent", "4702": "TaskContentNew"}.get(str(event.get("EventID")))
    if not source:
        raise ValueError("Expected a task registration or update")
    xml = event.get(source)
    if not isinstance(xml, str) or not xml or len(xml) > 262144 or "\x00" in xml:
        raise ValueError("Missing or oversized task definition")
    if "<!DOCTYPE" in xml.upper() or "<!ENTITY" in xml.upper():
        raise ValueError("Document types and entities are outside this mapping")
    try:
        root = ET.fromstring(xml)
    except ET.ParseError as exc:
        raise ValueError("Malformed task definition") from exc
    ns = NAMESPACE if root.tag == NAMESPACE + "Task" else ""
    if root.tag != ns + "Task":
        raise ValueError("Unsupported task root")
    actions = root.findall(ns + "Actions")
    if len(actions) != 1 or not len(actions[0]):
        raise ValueError("Expected a single nonempty Actions element")
    result = []
    for node in actions[0]:
        if node.tag != ns + "Exec":
            if node.tag in {ns + tag for tag in ("ComHandler", "SendEmail", "ShowMessage")}:
                continue
            raise ValueError("Unknown action type")
        fields = node.findall(ns + "Command")
        if len(fields) != 1 or len(fields[0]):
            raise ValueError("Ambiguous command")
        value = (fields[0].text or "").strip()
        if value.startswith('"') and value.endswith('"'):
            value = value[1:-1]
        if not value or '"' in value:
            raise ValueError("Missing or ambiguous command path")
        result.append(value)
    return result
