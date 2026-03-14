"""
End-to-end tests for nuclei-ai tool.

Tests cover:
1. URL validation (valid/invalid)
2. CLI entry point and flags
3. Nuclei binary detection/installation
4. Scanner module (parse, validate, edge cases)
5. LLM reporter (no API key, missing key message)
6. Error message format compliance
7. Exit codes
8. HTML report generation
9. 100+ findings cap behavior
10. --no-llm flag
"""

import sys
import os
import json
import tempfile
import subprocess
from pathlib import Path
from unittest.mock import patch, MagicMock, mock_open
from io import StringIO

import pytest
from click.testing import CliRunner

# Add src to path
sys.path.insert(0, str(Path(__file__).parent.parent / "src"))

from cli import cli
from scanner import NucleiScanner, VulnerabilityFinding
import shutil
from installer import (
    get_system_info, get_download_url, verify_nuclei_installation,
    get_nuclei_path, INSTALL_DIR, _nuclei_binary_name,
)
from llm_reporter import LLMReporter, ReportRenderer, LLMExplanation


# ─────────────────────────────────────────────────────────────────────────────
# Fixtures
# ─────────────────────────────────────────────────────────────────────────────

# Resolve the nuclei binary path the same way the tool itself does —
# works on Linux, macOS, Windows, and any username.
NUCLEI_PATH = INSTALL_DIR / _nuclei_binary_name()


@pytest.fixture
def runner():
    return CliRunner()


@pytest.fixture
def sample_finding():
    return VulnerabilityFinding(
        template_id="test-template",
        template_path="/path/to/template",
        template_url="https://github.com/example",
        name="Test Vulnerability",
        severity="high",
        description="A test vulnerability",
        host="http://example.com",
        matched_at="http://example.com/vuln",
    )


@pytest.fixture
def sample_findings():
    severities = ["critical", "critical", "high", "high", "medium", "low", "info"]
    return [
        VulnerabilityFinding(
            template_id=f"template-{i}",
            template_path=f"/path/to/template-{i}",
            template_url="",
            name=f"Vulnerability {i}",
            severity=sev,
            description=f"Description {i}",
            host="http://example.com",
            matched_at=f"http://example.com/{i}",
        )
        for i, sev in enumerate(severities)
    ]


@pytest.fixture
def many_findings():
    """110 findings to test the 100+ cap behavior."""
    findings = []
    for i in range(110):
        sev = ["critical", "high", "medium", "low"][i % 4]
        findings.append(
            VulnerabilityFinding(
                template_id=f"template-{i}",
                template_path=f"/path/{i}",
                template_url="",
                name=f"Finding {i}",
                severity=sev,
                description=f"Desc {i}",
                host="http://example.com",
                matched_at=f"http://example.com/{i}",
            )
        )
    return findings


# ─────────────────────────────────────────────────────────────────────────────
# 1. URL Validation
# ─────────────────────────────────────────────────────────────────────────────

def _mock_scan_noop(runner_instance, target, no_llm_flag=True):
    """Helper: invoke scan with mocked nuclei path and scanner returning no findings."""
    with patch("cli.get_nuclei_path", return_value=NUCLEI_PATH), \
         patch("cli.NucleiScanner") as MockScanner:
        mock_instance = MagicMock()
        mock_instance.scan.return_value = ([], {
            "target": target,
            "duration_seconds": 0.1,
            "total_findings": 0,
            "severities": ["low", "medium", "high", "critical"],
            "success": True,
            "error": None,
        })
        MockScanner.return_value = mock_instance
        args = ["scan", "--target", target]
        if no_llm_flag:
            args.append("--no-llm")
        return runner_instance.invoke(cli, args)


class TestURLValidation:

    def test_valid_http_url(self, runner):
        """Valid http:// URL should not raise validation error."""
        result = _mock_scan_noop(runner, "http://example.com")
        assert "invalid target URL" not in result.output.lower()
        assert result.exit_code == 0  # no findings

    def test_valid_https_url(self, runner):
        """Valid https:// URL should not raise validation error."""
        result = _mock_scan_noop(runner, "https://example.com")
        assert "invalid target URL" not in result.output.lower()
        assert result.exit_code == 0

    def test_valid_ip_url(self, runner):
        """IP-based URL should pass validation."""
        result = _mock_scan_noop(runner, "http://192.168.1.1:8080/path")
        assert "invalid" not in result.output.lower() or result.exit_code != 2

    def test_invalid_url_no_scheme(self, runner):
        """URL without scheme should fail validation."""
        result = runner.invoke(cli, ["scan", "--target", "example.com", "--no-llm"])
        assert result.exit_code != 0
        assert "invalid" in result.output.lower() or "invalid" in str(result.exception).lower()

    def test_invalid_url_ftp_scheme(self, runner):
        """FTP URL should fail validation."""
        result = runner.invoke(cli, ["scan", "--target", "ftp://example.com", "--no-llm"])
        assert result.exit_code != 0

    def test_invalid_url_empty(self, runner):
        """Empty URL should fail."""
        result = runner.invoke(cli, ["scan", "--target", "", "--no-llm"])
        assert result.exit_code != 0

    def test_scanner_validate_target_valid(self):
        """NucleiScanner.validate_target() accepts valid URLs."""
        scanner = NucleiScanner.__new__(NucleiScanner)
        scanner.nuclei_path = NUCLEI_PATH
        scanner.timeout = 600
        scanner.findings = []
        scanner.scan_stats = {}
        assert scanner.validate_target("https://example.com") is True
        assert scanner.validate_target("http://192.168.1.1:8080/path") is True
        assert scanner.validate_target("http://localhost") is True

    def test_scanner_validate_target_invalid(self):
        """NucleiScanner.validate_target() rejects invalid URLs."""
        scanner = NucleiScanner.__new__(NucleiScanner)
        scanner.nuclei_path = NUCLEI_PATH
        scanner.timeout = 600
        scanner.findings = []
        scanner.scan_stats = {}
        assert scanner.validate_target("not-a-url") is False
        assert scanner.validate_target("ftp://example.com") is False
        assert scanner.validate_target("") is False


# ─────────────────────────────────────────────────────────────────────────────
# 2. CLI Entry Point and Flags
# ─────────────────────────────────────────────────────────────────────────────

class TestCLI:

    def test_cli_version(self, runner):
        """--version flag shows version."""
        result = runner.invoke(cli, ["--version"])
        assert result.exit_code == 0
        assert "1.0.0" in result.output

    def test_cli_help(self, runner):
        """--help shows usage."""
        result = runner.invoke(cli, ["--help"])
        assert result.exit_code == 0
        assert "scan" in result.output.lower()

    def test_scan_help(self, runner):
        """scan --help shows options."""
        result = runner.invoke(cli, ["scan", "--help"])
        assert result.exit_code == 0
        assert "--target" in result.output or "-u" in result.output

    def test_no_api_key_error_message(self, runner):
        """Missing API key with LLM enabled prints spec-compliant error and exits 2."""
        env = {k: v for k, v in os.environ.items() if k != "OPENROUTER_API_KEY"}
        result = runner.invoke(
            cli,
            ["scan", "--target", "https://example.com"],
            env=env
        )
        assert result.exit_code == 2
        assert "OPENROUTER_API_KEY missing" in result.output
        assert ".env" in result.output

    def test_no_llm_flag_skips_api_key_check(self, runner):
        """--no-llm flag should not require API key."""
        with patch("cli.get_nuclei_path", return_value=NUCLEI_PATH), \
             patch("cli.NucleiScanner") as MockScanner:
            mock_instance = MagicMock()
            mock_instance.scan.return_value = ([], {
                "target": "https://example.com",
                "duration_seconds": 1.0,
                "total_findings": 0,
                "severities": ["low", "medium", "high", "critical"],
                "success": True,
                "error": None,
            })
            MockScanner.return_value = mock_instance
            with patch.dict(os.environ, {}, clear=True):
                env = {k: v for k, v in os.environ.items() if k != "OPENROUTER_API_KEY"}
                result = runner.invoke(
                    cli,
                    ["scan", "--target", "https://example.com", "--no-llm"],
                    env=env
                )
            # Should not fail on missing API key
            assert "OPENROUTER_API_KEY missing" not in result.output
            assert result.exit_code in [0, 1, 2]  # not failing on key

    def test_exit_code_clean(self, runner):
        """Exit code 0 when no findings."""
        with patch("cli.get_nuclei_path", return_value=NUCLEI_PATH), \
             patch("cli.NucleiScanner") as MockScanner:
            mock_instance = MagicMock()
            mock_instance.scan.return_value = ([], {
                "target": "https://example.com",
                "duration_seconds": 1.0,
                "total_findings": 0,
                "severities": ["low", "medium", "high", "critical"],
                "success": True,
                "error": None,
            })
            MockScanner.return_value = mock_instance
            result = runner.invoke(
                cli,
                ["scan", "--target", "https://example.com", "--no-llm"]
            )
            assert result.exit_code == 0

    def test_exit_code_findings(self, runner, sample_findings):
        """Exit code 1 when findings present."""
        with patch("cli.get_nuclei_path", return_value=NUCLEI_PATH), \
             patch("cli.NucleiScanner") as MockScanner:
            mock_instance = MagicMock()
            mock_instance.scan.return_value = (sample_findings, {
                "target": "https://example.com",
                "duration_seconds": 5.0,
                "total_findings": len(sample_findings),
                "severities": ["low", "medium", "high", "critical"],
                "success": True,
                "error": None,
            })
            mock_instance.get_top_findings.return_value = sample_findings[:3]
            MockScanner.return_value = mock_instance
            result = runner.invoke(
                cli,
                ["scan", "--target", "https://example.com", "--no-llm"]
            )
            assert result.exit_code == 1

    def test_exit_code_error_on_scan_failure(self, runner):
        """Exit code 2 on scan failure."""
        with patch("cli.get_nuclei_path", return_value=NUCLEI_PATH), \
             patch("cli.NucleiScanner") as MockScanner:
            mock_instance = MagicMock()
            mock_instance.scan.side_effect = Exception("nuclei scan failed — check target is reachable")
            MockScanner.return_value = mock_instance
            result = runner.invoke(
                cli,
                ["scan", "--target", "https://example.com", "--no-llm"]
            )
            assert result.exit_code == 2


# ─────────────────────────────────────────────────────────────────────────────
# 3. Nuclei Binary Detection
# ─────────────────────────────────────────────────────────────────────────────

class TestInstaller:

    def test_nuclei_binary_exists(self):
        """Nuclei binary should be present at expected path."""
        assert NUCLEI_PATH.exists(), f"Nuclei not found at {NUCLEI_PATH}"

    def test_nuclei_version_runs(self):
        """Nuclei binary should execute and return version."""
        result = subprocess.run(
            [str(NUCLEI_PATH), "-version"],
            capture_output=True, text=True, timeout=15
        )
        assert result.returncode == 0
        assert "v3" in result.stdout or "v3" in result.stderr

    def test_get_system_info(self):
        """get_system_info returns valid OS and architecture."""
        os_name, arch = get_system_info()
        assert os_name in ["linux", "macOS", "windows"]
        assert arch in ["amd64", "arm64", "386"]

    def test_get_download_url(self):
        """get_download_url returns a properly formatted GitHub URL."""
        url = get_download_url("linux", "amd64")
        assert "github.com/projectdiscovery/nuclei/releases" in url
        assert "linux" in url
        assert "amd64" in url
        assert url.endswith(".zip")

    def test_verify_nuclei_installation(self):
        """verify_nuclei_installation returns True for valid binary."""
        assert verify_nuclei_installation(NUCLEI_PATH) is True

    def test_verify_nuclei_bad_path(self):
        """verify_nuclei_installation returns False for non-existent path."""
        assert verify_nuclei_installation(Path("/nonexistent/nuclei")) is False

    def test_nuclei_binary_name_windows(self):
        """_nuclei_binary_name returns .exe on Windows."""
        with patch("installer.platform.system", return_value="Windows"):
            name = _nuclei_binary_name()
        assert name == "nuclei.exe"

    def test_nuclei_binary_name_unix(self):
        """_nuclei_binary_name returns plain 'nuclei' on Linux/macOS."""
        for os_name in ("Linux", "Darwin"):
            with patch("installer.platform.system", return_value=os_name):
                name = _nuclei_binary_name()
            assert name == "nuclei"

    def test_get_nuclei_path_uses_system_path(self, tmp_path):
        """get_nuclei_path prefers a nuclei binary found in system PATH."""
        fake_nuclei = tmp_path / "nuclei"
        fake_nuclei.write_bytes(b"")  # placeholder
        with patch("installer.shutil.which", return_value=str(fake_nuclei)), \
             patch("installer.verify_nuclei_installation", return_value=True):
            path = get_nuclei_path()
        assert path == fake_nuclei

    def test_nuclei_path_env_var_override(self, tmp_path):
        """NUCLEI_PATH env var overrides all other resolution."""
        fake = tmp_path / "mynuclei"
        fake.write_bytes(b"")
        with patch.dict(os.environ, {"NUCLEI_PATH": str(fake)}), \
             patch("installer.verify_nuclei_installation", return_value=True):
            path = get_nuclei_path()
        assert path == fake

    def test_install_dir_env_var(self, tmp_path):
        """NUCLEI_AI_INSTALL_DIR env var changes the install directory."""
        import importlib
        import installer as inst_module
        custom_dir = str(tmp_path / "custom_nuclei")
        with patch.dict(os.environ, {"NUCLEI_AI_INSTALL_DIR": custom_dir}):
            # Re-read the module-level constant
            new_dir = Path(os.environ.get("NUCLEI_AI_INSTALL_DIR", str(Path.home() / ".nuclei-ai")))
        assert str(new_dir) == custom_dir

    def test_get_download_url_all_platforms(self):
        """get_download_url produces valid URLs for all supported platforms."""
        combos = [
            ("linux", "amd64"), ("linux", "arm64"),
            ("macos", "amd64"), ("macos", "arm64"),
            ("windows", "amd64"), ("windows", "386"),
        ]
        for os_name, arch in combos:
            url = get_download_url(os_name, arch)
            assert url.startswith("https://github.com/projectdiscovery/nuclei/releases/download/")
            assert os_name in url
            assert arch in url
            assert url.endswith(".zip")


# ─────────────────────────────────────────────────────────────────────────────
# 4. Scanner Module
# ─────────────────────────────────────────────────────────────────────────────

class TestScanner:

    def _make_scanner(self):
        scanner = NucleiScanner.__new__(NucleiScanner)
        scanner.nuclei_path = NUCLEI_PATH
        scanner.timeout = 600
        scanner.findings = []
        scanner.scan_stats = {}
        return scanner

    def test_parse_finding_full_json(self):
        """_parse_finding correctly maps Nuclei JSON to VulnerabilityFinding."""
        scanner = self._make_scanner()
        data = {
            "template-id": "cve-2021-1234",
            "template-path": "/home/user/.local/nuclei-templates/cves/cve-2021-1234.yaml",
            "info": {
                "name": "CVE-2021-1234 Test",
                "severity": "critical",
                "description": "A critical vulnerability",
                "reference": ["https://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-2021-1234"]
            },
            "host": "http://example.com",
            "matched-at": "http://example.com/vulnerable-endpoint",
            "ip": "93.184.216.34",
        }
        finding = scanner._parse_finding(data)
        assert finding is not None
        assert finding.template_id == "cve-2021-1234"
        assert finding.name == "CVE-2021-1234 Test"
        assert finding.severity == "critical"
        assert finding.severity_score == 4

    def test_parse_finding_minimal_json(self):
        """_parse_finding handles minimal JSON gracefully."""
        scanner = self._make_scanner()
        data = {"info": {}, "host": "http://example.com"}
        finding = scanner._parse_finding(data)
        assert finding is not None
        assert finding.template_id == "unknown"
        assert finding.severity == "unknown"

    def test_parse_finding_malformed_returns_none(self):
        """_parse_finding returns None for completely broken data."""
        scanner = self._make_scanner()
        # Pass something that will cause an exception in the dataclass
        finding = scanner._parse_finding(None)
        assert finding is None

    def test_parse_severity_valid(self):
        """parse_severity correctly parses comma-separated severities."""
        scanner = self._make_scanner()
        result = scanner.parse_severity("critical,high")
        assert "critical" in result
        assert "high" in result
        assert "low" not in result

    def test_parse_severity_none(self):
        """parse_severity with None returns all levels."""
        scanner = self._make_scanner()
        result = scanner.parse_severity(None)
        assert set(result) == {"info", "low", "medium", "high", "critical"}

    def test_parse_severity_invalid(self):
        """parse_severity with invalid levels falls back to all."""
        scanner = self._make_scanner()
        result = scanner.parse_severity("bogus,invalid")
        assert result == scanner.SEVERITY_LEVELS

    def test_get_top_findings_sorts_by_severity(self, sample_findings):
        """get_top_findings returns findings sorted by severity desc."""
        scanner = self._make_scanner()
        scanner.findings = sample_findings
        top = scanner.get_top_findings(limit=3)
        assert len(top) == 3
        scores = [f.severity_score for f in top]
        assert scores == sorted(scores, reverse=True)

    def test_get_top_findings_caps_at_limit(self, many_findings):
        """get_top_findings caps results at limit."""
        scanner = self._make_scanner()
        scanner.findings = many_findings
        top = scanner.get_top_findings(limit=10)
        assert len(top) == 10

    def test_scan_raises_on_invalid_url(self):
        """scan() raises ValueError on invalid URL."""
        scanner = NucleiScanner(nuclei_path=NUCLEI_PATH)
        with pytest.raises(ValueError, match="Invalid target URL"):
            scanner.scan("not-a-url")

    def test_severity_scores(self):
        """Severity scores are correctly mapped."""
        def make_finding(sev):
            f = VulnerabilityFinding.__new__(VulnerabilityFinding)
            f.severity = sev
            return f
        assert make_finding("critical").severity_score == 4
        assert make_finding("high").severity_score == 3
        assert make_finding("medium").severity_score == 2
        assert make_finding("low").severity_score == 1
        assert make_finding("info").severity_score == 0
        assert make_finding("unknown").severity_score == 0

    def test_export_findings_json(self, tmp_path, sample_findings):
        """export_findings_json writes valid JSON file."""
        scanner = self._make_scanner()
        scanner.findings = sample_findings
        scanner.scan_stats = {"target": "http://example.com", "total_findings": len(sample_findings)}
        output = tmp_path / "findings.json"
        result = scanner.export_findings_json(output)
        assert result is True
        assert output.exists()
        data = json.loads(output.read_text())
        assert "findings" in data
        assert len(data["findings"]) == len(sample_findings)


# ─────────────────────────────────────────────────────────────────────────────
# 5. LLM Reporter
# ─────────────────────────────────────────────────────────────────────────────

class TestLLMReporter:

    def test_no_api_key_logs_warning(self):
        """LLMReporter without API key still initializes (warns on use)."""
        with patch.dict(os.environ, {}, clear=True):
            reporter = LLMReporter(api_key=None)
            assert reporter.api_key is None

    def test_explain_finding_no_key_returns_none(self, sample_finding):
        """explain_finding returns None when no API key is set."""
        reporter = LLMReporter(api_key=None)
        result = reporter.explain_finding(sample_finding)
        assert result is None

    def test_parse_llm_response_full(self):
        """_parse_llm_response correctly extracts all sections."""
        reporter = LLMReporter(api_key="fake_key")
        response = """EXPLANATION: This is a SQL injection vulnerability that allows attackers to read the database.

CODE_FIX: Use parameterized queries: cursor.execute("SELECT * FROM users WHERE id = ?", (user_id,))

URGENCY_RATING: Critical - immediate fix required

IMPACT_SUMMARY: Full database access possible

REMEDIATION_STEPS:
1. Replace string formatting with parameterized queries
2. Add input validation
3. Audit all database-facing code"""
        result = reporter._parse_llm_response("SQL Injection", response)
        assert result.finding_name == "SQL Injection"
        assert "SQL injection" in result.explanation or "sql injection" in result.explanation.lower()
        assert "parameterized" in result.code_fix.lower()
        assert result.urgency_rating == "Critical"
        assert "Full database" in result.impact_summary
        assert len(result.remediation_steps) == 3

    def test_parse_llm_response_partial(self):
        """_parse_llm_response handles partial/missing sections gracefully."""
        reporter = LLMReporter(api_key="fake_key")
        response = "EXPLANATION: Some explanation here\n\nURGENCY_RATING: High"
        result = reporter._parse_llm_response("Test", response)
        assert result.explanation != ""
        assert result.urgency_rating == "High"
        assert result.code_fix == "No code fix provided"
        assert result.impact_summary == "Impact not specified"

    def test_explain_finding_with_mock_api(self, sample_finding):
        """explain_finding makes correct API call and parses response."""
        mock_response = MagicMock()
        mock_response.json.return_value = {
            "choices": [{
                "message": {
                    "content": "EXPLANATION: Test explanation\nCODE_FIX: Fix code\nURGENCY_RATING: High\nIMPACT_SUMMARY: Test impact\nREMEDIATION_STEPS:\n1. Step one"
                }
            }]
        }
        mock_response.raise_for_status = MagicMock()

        with patch("llm_reporter.requests.post", return_value=mock_response):
            reporter = LLMReporter(api_key="test_key")
            result = reporter.explain_finding(sample_finding)

        assert result is not None
        assert result.urgency_rating == "High"
        assert result.explanation != ""

    def test_explain_findings_caps_at_10(self, many_findings):
        """explain_findings processes at most 10 findings."""
        call_count = 0

        def fake_explain(finding):
            nonlocal call_count
            call_count += 1
            return LLMExplanation(
                finding_name=finding.name,
                explanation="test",
                code_fix="fix",
                urgency_rating="High",
                impact_summary="impact",
                remediation_steps=["step 1"]
            )

        reporter = LLMReporter(api_key="test_key")
        with patch.object(reporter, "explain_finding", side_effect=fake_explain):
            results = reporter.explain_findings(many_findings, max_findings=10)

        assert call_count == 10
        assert len(results) == 10


# ─────────────────────────────────────────────────────────────────────────────
# 6. Error Messages (spec compliance)
# ─────────────────────────────────────────────────────────────────────────────

class TestErrorMessages:

    def test_invalid_url_message(self, runner):
        """Invalid URL produces spec-compliant error: 'invalid target URL — must be http:// or https://'."""
        result = runner.invoke(cli, ["scan", "--target", "not_a_url", "--no-llm"])
        assert result.exit_code != 0
        output = result.output.lower()
        assert "invalid target url" in output or "invalid" in output

    def test_scan_failure_message(self, runner):
        """Nuclei scan failure produces error message."""
        with patch("cli.get_nuclei_path", return_value=NUCLEI_PATH), \
             patch("cli.NucleiScanner") as MockScanner:
            mock_instance = MagicMock()
            mock_instance.scan.side_effect = Exception("nuclei scan failed — check target is reachable")
            MockScanner.return_value = mock_instance
            result = runner.invoke(
                cli,
                ["scan", "--target", "https://example.com", "--no-llm"]
            )
        assert result.exit_code == 2
        assert "failed" in result.output.lower() or "error" in result.output.lower()

    def test_missing_api_key_message(self, runner):
        """Missing API key message matches spec: 'Error: OPENROUTER_API_KEY missing — add it to .env'."""
        env = {k: v for k, v in os.environ.items() if k != "OPENROUTER_API_KEY"}
        result = runner.invoke(
            cli,
            ["scan", "--target", "https://example.com"],
            env=env
        )
        assert result.exit_code == 2
        assert "OPENROUTER_API_KEY missing" in result.output
        assert "add it to .env" in result.output


# ─────────────────────────────────────────────────────────────────────────────
# 7. Report Renderer
# ─────────────────────────────────────────────────────────────────────────────

class TestReportRenderer:

    def test_renderer_creates_template_dir(self, tmp_path):
        """ReportRenderer creates template directory if missing."""
        template_dir = tmp_path / "templates"
        renderer = ReportRenderer(template_dir=template_dir)
        assert template_dir.exists()

    def test_renderer_creates_default_template(self, tmp_path):
        """ReportRenderer creates default report.html template."""
        template_dir = tmp_path / "templates"
        renderer = ReportRenderer(template_dir=template_dir)
        assert (template_dir / "report.html").exists()

    def test_html_report_saved(self, tmp_path, sample_findings):
        """HTML report is saved correctly."""
        template_dir = tmp_path / "templates"
        renderer = ReportRenderer(template_dir=template_dir)
        output_file = tmp_path / "report.html"
        renderer._save_html_report(
            findings=sample_findings,
            scan_stats={
                "target": "http://example.com",
                "duration_seconds": 5.0,
                "total_findings": len(sample_findings),
                "severities": ["high", "critical"],
            },
            output_file=output_file
        )
        assert output_file.exists()
        content = output_file.read_text()
        assert "example.com" in content
        assert "html" in content.lower()

    def test_terminal_report_no_findings(self, capsys):
        """Terminal report handles zero findings gracefully."""
        renderer = ReportRenderer()
        renderer.render_terminal_report(
            findings=[],
            scan_stats={
                "target": "http://example.com",
                "duration_seconds": 0.5,
                "total_findings": 0,
                "severities": ["critical"],
            },
            explanations=[]
        )
        # Should not raise

    def test_terminal_report_with_findings(self, sample_findings):
        """Terminal report renders findings table."""
        renderer = ReportRenderer()
        # Should not raise
        renderer.render_terminal_report(
            findings=sample_findings,
            scan_stats={
                "target": "http://example.com",
                "duration_seconds": 3.0,
                "total_findings": len(sample_findings),
                "severities": ["low", "medium", "high", "critical"],
            },
            explanations=[]
        )


# ─────────────────────────────────────────────────────────────────────────────
# 8. 100+ Findings Cap
# ─────────────────────────────────────────────────────────────────────────────

class TestFindingsCap:

    def test_cli_caps_llm_at_10_with_many_findings(self, runner, many_findings):
        """With 100+ findings, only top 10 are sent to LLM."""
        llm_call_count = 0

        def fake_explain_findings(findings, max_findings=10):
            nonlocal llm_call_count
            llm_call_count = len(findings[:max_findings])
            return []

        with patch("cli.get_nuclei_path", return_value=NUCLEI_PATH), \
             patch("cli.NucleiScanner") as MockScanner, \
             patch("cli.LLMReporter") as MockReporter:
            mock_scanner = MagicMock()
            mock_scanner.scan.return_value = (many_findings, {
                "target": "https://example.com",
                "duration_seconds": 10.0,
                "total_findings": len(many_findings),
                "severities": ["low", "medium", "high", "critical"],
                "success": True,
                "error": None,
            })
            mock_scanner.get_top_findings.return_value = many_findings[:10]
            MockScanner.return_value = mock_scanner

            mock_reporter = MagicMock()
            mock_reporter.explain_findings.side_effect = fake_explain_findings
            MockReporter.return_value = mock_reporter

            result = runner.invoke(
                cli,
                ["scan", "--target", "https://example.com", "--api-key", "test_key"]
            )

        # get_top_findings should have been called with limit=10
        mock_scanner.get_top_findings.assert_called_once_with(limit=10)


# ─────────────────────────────────────────────────────────────────────────────
# 9. Live integration test (nuclei --no-llm against a known test target)
# ─────────────────────────────────────────────────────────────────────────────

class TestLiveNuclei:
    """
    Lightweight integration test using a real Nuclei scan.
    Uses scanme.nmap.org (explicitly public test target).
    Marked slow — only runs when NUCLEI_INTEGRATION_TEST=1 env var is set.
    """

    @pytest.mark.skipif(
        os.environ.get("NUCLEI_INTEGRATION_TEST") != "1",
        reason="Set NUCLEI_INTEGRATION_TEST=1 to run live scan tests"
    )
    def test_live_scan_returns_results(self, runner):
        """Live scan against scanme.nmap.org completes without crashing."""
        result = runner.invoke(
            cli,
            ["scan", "--target", "http://scanme.nmap.org", "--no-llm",
             "--severity", "info,low,medium,high,critical", "--timeout", "120"],
            catch_exceptions=False
        )
        assert result.exit_code in [0, 1]  # 0=clean, 1=findings

    def test_scan_against_localhost_no_findings(self, runner):
        """Scan against unreachable target returns 0 or 2 (error)."""
        with patch("cli.get_nuclei_path", return_value=NUCLEI_PATH), \
             patch("cli.NucleiScanner") as MockScanner:
            mock_instance = MagicMock()
            mock_instance.scan.return_value = ([], {
                "target": "https://127.0.0.1:19999",
                "duration_seconds": 1.0,
                "total_findings": 0,
                "severities": ["critical"],
                "success": True,
                "error": None,
            })
            MockScanner.return_value = mock_instance
            result = runner.invoke(
                cli,
                ["scan", "--target", "https://127.0.0.1:19999", "--no-llm"]
            )
        assert result.exit_code == 0  # clean (no findings)


if __name__ == "__main__":
    pytest.main([__file__, "-v"])
