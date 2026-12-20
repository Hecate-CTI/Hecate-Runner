"""Triage rules: park commentary, never park intelligence.

The must-keep cases are the point. A model gate was measured on this task
first and parked "Cat's Got Your Files: Lynx Ransomware", "From Bing Search to
Ransomware: Bumblebee and AdaptixC2 Delivery" and the BengalSEO writeup that
became H-0616 -- so those titles are pinned here as regressions.
"""

from __future__ import annotations

import pytest

from hecate_runner.cti import CTIItem
from hecate_runner.cti_triage import _strip_same_host_urls, source_quality_verdict, triage


def _item(title: str = "", tags: list[str] | None = None) -> CTIItem:
    return CTIItem(content="x", source="rss", title=title, metadata={"entry_tags": tags or []})


# --- Parked: publisher said so ---------------------------------------------


@pytest.mark.parametrize(
    "category",
    [
        "The Good, the Bad and the Ugly",
        "Threat Source newsletter",
        "Company",
        "Product Updates",
        "Tool Talk",
    ],
)
def test_a_commentary_category_is_parked(category: str) -> None:
    verdict = triage(_item("Some post", [category]))
    assert verdict.park is True
    assert category.lower() in verdict.reason


def test_categories_are_matched_case_insensitively() -> None:
    assert triage(_item("x", ["COMPANY"])).park is True


@pytest.mark.parametrize(
    "category", ["Malware", "Threat Research", "ransomware", "Insights", "Security Operations"]
)
def test_a_research_category_is_not_parked(category: str) -> None:
    """ "Insights" covers Red Canary's monthly intelligence summaries and
    "Security Operations" covers real research, so neither is denied."""
    assert triage(_item("Some post", [category])).park is False


# --- Parked: title shape, for feeds that publish no categories -------------


@pytest.mark.parametrize(
    "title",
    [
        "The Good, the Bad and the Ugly in Cybersecurity - Week 33 (2026)",
        "10 Hacker Summer Camp Standouts at Black Hat and DEF CON",
        "Black Hat 2026 recap: what we saw",
        "What is Managed EDR?",
        "How to choose a managed detection provider",
        "Cloud Threat Intel: Wiz Green Agent is now generally available",
        "Closing the Cloud Security Loop: From Detection to Prevention",
        "Announcing our new product release for endpoint sensors",
        "Cloud Threat Intel: Top AWS re:Invent Announcements for Security Teams in 2026",
        "Cloud Threat Intel: The Threat Landscape Has Evolved. So Has Australia\u2019s Cyber Resilience Playbook.",
        "Cloud Threat Intel: Google Cloud Next 2026 security announcements",
    ],
)
def test_a_commentary_title_is_parked_without_categories(title: str) -> None:
    assert triage(_item(title)).park is True


def test_vulnerability_template_is_parked_before_research() -> None:
    item = CTIItem(
        content="HTTP template for CVE-2023-27482 Home Assistant auth bypass.",
        source="nuclei",
        title="Nuclei template: CVE-2023-27482 - Home Assistant Supervisor",
        metadata={
            "evidence_profile": "vulnerability_template",
            "reference_only": True,
            "cve_id": "CVE-2023-27482",
        },
    )
    verdict = triage(item, min_cve_year=2021)
    assert verdict.park is True
    assert "template" in verdict.reason


# --- Never parked -----------------------------------------------------------


@pytest.mark.parametrize(
    "title",
    [
        "Cat's Got Your Files: Lynx Ransomware",
        "From Bing Search to Ransomware: Bumblebee and AdaptixC2 Delivery",
        "BengalSEO Part 1: Anatomy of the Operation",
        "Apache ActiveMQ Exploit Leads to LockBit Ransomware",
        "Critical N-able N-central Vulnerability and Active Exploitation",
        "ClearFake WebDAV infection chain delivers Amatera stealer",
    ],
)
def test_real_intelligence_is_never_parked(title: str) -> None:
    assert triage(_item(title)).park is False


def test_a_conference_word_alone_does_not_park() -> None:
    """The pattern needs a recurring-recap shape, not just a topic word --
    otherwise a genuine advisory mentioning a conference would be held back."""
    assert triage(_item("What We Learned Hunting APT29 in Azure")).park is False
    assert triage(_item("Threat actors exploit a flaw disclosed at Black Hat")).park is False
    assert (
        triage(_item("Attackers exploit AWS re:Invent announcement phishing lures")).park is False
    )
    assert (
        triage(_item("Cloud Next announcements: attackers exploited CVE-2026-12345")).park is False
    )


def test_an_item_with_no_title_and_no_tags_is_not_parked() -> None:
    """Absence of signal is never a reason to hold something back."""
    assert triage(_item()).park is False


def test_non_rss_items_pass_through() -> None:
    """MISP and OTX carry no publisher categories; they must not be gated by
    the absence of them."""
    item = CTIItem(content="MISP Event: X\nSummary: prose", source="misp", title="", metadata={})
    assert triage(item).park is False


def test_defanged_url_does_not_abort_same_host_url_stripping() -> None:
    """Bracketed defanging is CTI text, not an invalid IPv6 address."""
    text = "Analyst report: https://www[.]example[.]org/campaign"
    item = CTIItem(
        content=text,
        source="otx",
        source_url="https://otx.example.test/pulse/1",
    )

    assert _strip_same_host_urls(text, item) == text


def test_sample_metadata_with_hash_is_routed_to_indicator_sweep() -> None:
    item = CTIItem(
        content="sample catalog record",
        source="malwarebazaar",
        metadata={
            "evidence_profile": "sample_metadata",
            "indicators": {"sha256": ["a" * 64]},
        },
    )

    verdict = source_quality_verdict(item)

    assert verdict is not None
    assert verdict.park is False


def test_sample_metadata_without_indicators_is_parked() -> None:
    item = CTIItem(
        content="sample catalog record",
        source="malwarebazaar",
        metadata={"evidence_profile": "sample_metadata", "indicators": {}},
    )

    verdict = source_quality_verdict(item)

    assert verdict is not None
    assert verdict.park is True
    assert "no routable indicators" in verdict.reason


def test_repository_archive_metadata_is_parked() -> None:
    item = CTIItem(
        content="repository archive record",
        source="vxunderground",
        metadata={"evidence_profile": "archive_metadata", "files": ["Windows/sample.7z"]},
    )

    verdict = source_quality_verdict(item)

    assert verdict is not None
    assert verdict.park is True
    assert "no extracted behavior" in verdict.reason


def test_anti_noise_parks_riot_benign_service(monkeypatch):
    from unittest.mock import patch

    from hecate_runner.cti_triage import anti_noise_verdict

    item = CTIItem(
        content="Suspicious traffic detected from 13.107.21.200",
        source="rss",
        metadata={"indicators": {"ipv4": ["13.107.21.200"]}},
    )

    with patch("hecate_agent.api.extract_greynoise_context") as mock_gn:
        mock_gn.return_value = {
            "noise": False,
            "riot": True,
            "classification": "benign",
            "actor": "Microsoft 365",
            "tags": [],
            "raw_status": 200,
        }
        verdict = anti_noise_verdict(item)
        assert verdict is not None
        assert verdict.park is True
        assert "verified benign enterprise infrastructure" in verdict.reason
        assert "Microsoft 365" in verdict.reason


def test_anti_noise_parks_benign_scanner(monkeypatch):
    from unittest.mock import patch

    from hecate_runner.cti_triage import anti_noise_verdict

    item = CTIItem(
        content="Probe from 65.49.20.70",
        source="misp",
        metadata={"ip": "65.49.20.70"},
    )

    with patch("hecate_agent.api.extract_greynoise_context") as mock_gn:
        mock_gn.return_value = {
            "noise": True,
            "riot": False,
            "classification": "benign",
            "actor": "ShadowServer.org",
            "tags": ["Ping Scanner"],
            "raw_status": 200,
        }
        verdict = anti_noise_verdict(item)
        assert verdict is not None
        assert verdict.park is True
        assert "known benign scanner" in verdict.reason
        assert "ShadowServer.org" in verdict.reason


def test_anti_noise_tags_mass_scanner_and_lets_through(monkeypatch):
    from unittest.mock import patch

    from hecate_runner.cti_triage import anti_noise_verdict

    item = CTIItem(
        content="Adversary listener at 198.51.100.5",
        source="abuse_ch",
        metadata={"indicators": {"ipv4": ["198.51.100.5"]}},
    )

    with patch("hecate_agent.api.extract_greynoise_context") as mock_gn:
        mock_gn.return_value = {
            "noise": True,
            "riot": False,
            "classification": "malicious",
            "actor": "Mirai",
            "tags": ["Mirai", "Telnet Bruteforce"],
            "raw_status": 200,
        }
        verdict = anti_noise_verdict(item)
        assert verdict is None
        assert item.metadata["noise_classification"] == "mass_scanner"
        assert item.metadata["scanner_actor"] == "Mirai"
        assert "Telnet Bruteforce" in item.metadata["scanner_tags"]


def test_anti_noise_tags_targeted_infrastructure(monkeypatch):
    from unittest.mock import patch

    from hecate_runner.cti_triage import anti_noise_verdict

    item = CTIItem(
        content="Targeted C2 at 203.0.113.88",
        source="otx",
        metadata={"indicators": {"ipv4": ["203.0.113.88"]}},
    )

    with patch("hecate_agent.api.extract_greynoise_context") as mock_gn:
        mock_gn.return_value = {
            "noise": False,
            "riot": False,
            "classification": "unseen",
            "actor": "",
            "tags": [],
            "raw_status": 404,
        }
        verdict = anti_noise_verdict(item)
        assert verdict is None
        assert item.metadata["noise_classification"] == "targeted"


@pytest.mark.parametrize(
    "title",
    [
        "Wiz ASPM in the AI Era",
        "Whitepaper: Cloud Security Posture Management",
        "Top 10 Security Strategies for 2026",
        "Announcing our New Container Security Suite",
        "Buyer's Guide to Managed Detection and Response",
    ],
)
def test_marketing_and_whitepaper_without_observables_is_parked(title: str) -> None:
    item = CTIItem(
        content=f"Download our latest e-book and whitepaper on {title}. Schedule a demo today.",
        source="rss",
        title=title,
        metadata={"indicators": {}},
    )
    verdict = triage(item)
    assert verdict.park is True
    assert "commentary" in verdict.reason or "marketing" in verdict.reason


def test_technical_report_with_whitepaper_keyword_but_real_indicators_passes() -> None:
    item = CTIItem(
        content="Adversaries deployed a custom backdoor hash 0123456789abcdef0123456789abcdef",
        source="rss",
        title="Technical Analysis of APT41 Malware",
        metadata={"indicators": {"hash": ["0123456789abcdef0123456789abcdef"]}},
    )
    verdict = triage(item)
    assert verdict.park is False


_TOPIC_ESSAY = " ".join(
    ["Organizations should rethink how they staff a modern detection program"] * 8
)


def test_a_long_topic_essay_is_parked_before_research() -> None:
    item = CTIItem(
        content=_TOPIC_ESSAY,
        source="rss",
        title="Why detection engineering needs a new operating model",
        metadata={},
    )
    verdict = triage(item)
    assert verdict.park is True
    assert verdict.reason == "topic prose names no intrusion, exploit procedure, or indicator"


def test_the_same_essay_passes_when_it_names_a_procedure_or_an_intrusion() -> None:
    with_cve = CTIItem(
        content=_TOPIC_ESSAY + " CVE-2026-58115 is exploited by posting to /flows.",
        source="rss",
        title="Why detection engineering needs a new operating model",
        metadata={},
    )
    named = CTIItem(content=_TOPIC_ESSAY, source="rss", title="Lynx Ransomware", metadata={})
    with_command = CTIItem(
        content=_TOPIC_ESSAY + " The host ran powershell.exe -enc AAAA.",
        source="rss",
        title="Notes",
        metadata={},
    )
    assert triage(with_cve).park is False
    assert triage(named).park is False
    assert triage(with_command).park is False


def test_a_short_blurb_is_not_parked_for_lack_of_detail() -> None:
    assert triage(_item("Cat's Got Your Files: Lynx Ransomware")).park is False


# --- Legacy CVE and decommissioned platform gating -------------------------


def test_legacy_cve_prior_to_min_year_is_parked() -> None:
    item = CTIItem(
        content="Exploit procedure for CVE-2005-2428 affects Lotus Domino WebMail via GET /names.nsf.",
        source="nuclei",
        title="Nuclei template: CVE-2005-2428 - Lotus Domino R5 and R6 WebMail",
        metadata={"cve_id": "CVE-2005-2428"},
    )
    verdict = triage(item, min_cve_year=2021)
    assert verdict.park is True
    assert "targets legacy CVEs" in verdict.reason
    assert "2021" in verdict.reason


def test_modern_cve_passes_year_gate() -> None:
    item = CTIItem(
        content="Exploit procedure for CVE-2024-3400 command injection in PAN-OS GlobalProtect.",
        source="cisa_kev",
        title="PAN-OS GlobalProtect RCE",
        metadata={"cve_id": "CVE-2024-3400"},
    )
    verdict = triage(item, min_cve_year=2021)
    assert verdict.park is False


def test_mixed_cve_with_at_least_one_modern_passes_gate() -> None:
    item = CTIItem(
        content="Attack chain chains CVE-2019-1234 with CVE-2026-9082 against Drupal Core.",
        source="rss",
        title="Multi-stage Drupal compromise",
        metadata={"indicators": {"cve": ["CVE-2019-1234", "CVE-2026-9082"]}},
    )
    verdict = triage(item, min_cve_year=2021)
    assert verdict.park is False


def test_behavioral_cti_without_cve_is_not_parked_by_year_gate() -> None:
    item = CTIItem(
        content="Adversaries employ ClickFix social engineering targeting macOS using Mach-O payloads.",
        source="rss",
        title="ClickFix Campaign Delivers AMOS Infostealer",
        metadata={},
    )
    verdict = triage(item, min_cve_year=2021)
    assert verdict.park is False


def test_legacy_cve_gate_respects_custom_threshold() -> None:
    item = CTIItem(
        content="Exploit procedure for CVE-2005-2428 affects Lotus Domino WebMail.",
        source="nuclei",
        title="Nuclei template: CVE-2005-2428",
        metadata={"cve_id": "CVE-2005-2428"},
    )
    # When min_cve_year is set before 2005, it passes the year gate
    verdict = triage(item, min_cve_year=2000)
    # May still park on legacy software if Domino is mentioned without modern context
    assert "targets legacy CVEs" not in verdict.reason


def test_legacy_decommissioned_software_is_parked() -> None:
    item = CTIItem(
        content="Vulnerability discovered in Lotus Domino R5 mail routing daemon allows information leakage.",
        source="rss",
        title="Vulnerability in Lotus Domino Server",
        metadata={},
    )
    verdict = triage(item, min_cve_year=0)
    assert verdict.park is True
    assert "targets decommissioned legacy enterprise software" in verdict.reason


def test_legacy_software_with_modern_cloud_context_passes_platform_gate() -> None:
    item = CTIItem(
        content="Adversaries targeting Linux container environments migrate payloads to attack legacy services.",
        source="rss",
        title="Container threat group leverages multiple exploits",
        metadata={},
    )
    verdict = triage(item, min_cve_year=0)
    assert verdict.park is False


@pytest.mark.parametrize(
    "title",
    [
        "ANY.RUN Threat Intel: 2026 Cyber Threat Landscape: Global Trends and Insights Across Six Industries",
        "Cloud Threat Intel: Preventing Active NemesIIS (CVE-2026-142748) Exploitation with the Wiz Runtime Sensor",
    ],
)
def test_trend_landscape_and_sensor_pitch_titles_are_parked(title: str) -> None:
    verdict = triage(_item(title))
    assert verdict.park is True


def test_aws_vendor_cve_bulletin_without_intrusion_is_parked() -> None:
    item = CTIItem(
        content=(
            "Cloud Threat Intelligence: CVE-2026-135614 - Sensitive data redaction bypass in Amazon ECS MCP Server\n"
            "Feed Source: https://aws.amazon.com/security/security-bulletins/feed/\n"
            "Associated CVEs: CVE-2026-135614\n"
            "Executive Summary: We identified an issue affecting ECS MCP Server < 1.2. Upgrade to 1.2."
        ),
        source="cloud_threat",
        source_url="https://aws.amazon.com/security/security-bulletins/rss/2026-200-aws/",
        title="Cloud Threat Intel: CVE-2026-135614 - Sensitive data redaction bypass in Amazon ECS MCP Server",
        metadata={
            "feed_url": "https://aws.amazon.com/security/security-bulletins/feed/",
            "cves": ["CVE-2026-135614"],
            "indicators": {"cve": ["CVE-2026-135614"]},
        },
    )
    verdict = triage(item)
    assert verdict.park is True
    assert "vendor vulnerability disclosure bulletin" in verdict.reason


def test_aws_bulletin_with_container_escape_behavior_is_not_parked() -> None:
    item = CTIItem(
        content=(
            "Feed Source: https://aws.amazon.com/security/security-bulletins/feed/\n"
            "Associated CVEs: CVE-2026-103505\n"
            "Executive Summary: Privileged container escape using hostPath volume injection."
        ),
        source="cloud_threat",
        source_url="https://aws.amazon.com/security/security-bulletins/2026-103505/",
        title="Cloud Threat Intel: CVE-2026-103505 - Mount Option Injection",
        metadata={
            "feed_url": "https://aws.amazon.com/security/security-bulletins/feed/",
            "cves": ["CVE-2026-103505"],
            "k8s_terms": ["container escape", "hostPath"],
            "indicators": {"cve": ["CVE-2026-103505"]},
        },
    )
    assert triage(item).park is False


def test_kev_catalog_addition_announcement_without_behavior_is_parked() -> None:
    item = CTIItem(
        content="Title: CISA Adds Three Known Exploited Vulnerabilities to Catalog\nSource: CISA\nCISA added three CVEs.",
        source="cisa_advisories",
        title="CISA Adds Three Known Exploited Vulnerabilities to Catalog",
        metadata={"evidence_profile": "narrative_advisory"},
    )
    verdict = triage(item)
    assert verdict.park is True
    assert "KEV catalog addition" in verdict.reason


def test_kev_singular_addition_with_bod_boilerplate_is_parked() -> None:
    item = CTIItem(
        content=(
            "Title: CISA Adds One Known Exploited Vulnerability to Catalog\nSource: CISA\n\n"
            "CISA has added one new vulnerability to its Known Exploited Vulnerabilities (KEV) Catalog, "
            "based on evidence of active exploitation. CVE-2026-140097 Vite Improper Encoding Vulnerability. "
            "BOD 26-04 prioritizes CVEs that grant total control of the asset post-exploitation. "
            "BOD 26-04 further establishes basic expectations for when agencies must check whether "
            "threat actors compromised the system before the patch was applied."
        ),
        source="cisa_advisories",
        source_url="https://www.cisa.gov/news-events/alerts/2026/12/11/cisa-adds-one-known-exploited-vulnerability-catalog",
        title="CISA Adds One Known Exploited Vulnerability to Catalog",
        metadata={"evidence_profile": "narrative_advisory"},
    )
    verdict = triage(item)
    assert verdict.park is True
    assert "KEV catalog addition" in verdict.reason


@pytest.mark.parametrize(
    "url",
    [
        "https://www.cisa.gov/news-events/ics-advisories/icsa-26-344-06",
        "https://www.cisa.gov/news-events/ics-medical-advisories/icsma-26-344-01",
    ],
)
def test_cisa_ics_and_medical_advisories_from_narrative_feed_are_parked(url: str) -> None:
    item = CTIItem(
        content="Title: Systerel S2OPC\nSource: CISA\nView CSAF. CVE-2026-142466 affects PLC devices.",
        source="cisa_advisories",
        source_url=url,
        title="Systerel S2OPC",
        metadata={"evidence_profile": "narrative_advisory", "cisa_feed": True},
    )
    verdict = triage(item)
    assert verdict.park is True
    assert "ICS/medical advisory" in verdict.reason


@pytest.mark.parametrize(
    "title",
    [
        "ANY.RUN Threat Intel: How to Get More from Your Security Investments with Actionable Context",
        "Maximizing Your Security ROI with Automated Triage",
        "Measuring Return on Investment for Threat Intel Feeds",
        "ANY.RUN Threat Intel: ANY.RUN Celebrates Continued G2 Recognition With New Awards",
        "Vendor Named a Leader in the 2026 Gartner Magic Quadrant",
        "Acme Security Wins Cybersecurity Excellence Award",
    ],
)
def test_marketing_and_roi_posts_are_parked(title: str) -> None:
    item = CTIItem(
        content=f"Title: {title}\n\nLearn how teams optimize budgets and prove value across the SOC.",
        source="anyrun",
        title=title,
    )
    verdict = triage(item)
    assert verdict.park is True
    assert "commentary" in verdict.reason


@pytest.mark.parametrize(
    "title",
    [
        "Russian APT celebrates anniversary with wiper attack",
        "Attackers exploit Gartner report phishing lures",
        "Threat actors target SC Awards winner portals with credential phishing",
    ],
)
def test_award_and_analyst_words_in_real_threats_are_not_parked(title: str) -> None:
    verdict = triage(_item(title))
    assert verdict.park is False
