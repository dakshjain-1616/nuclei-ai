"""
LLM Reporter Module

Interfaces with OpenRouter API to generate plain-English explanations,
code fixes, and urgency ratings for vulnerabilities.
"""

import os
import json
import logging
from typing import List, Dict, Any, Optional
from dataclasses import dataclass
from pathlib import Path
from datetime import datetime

import requests
from jinja2 import Environment, FileSystemLoader, select_autoescape
from rich.console import Console
from rich.table import Table
from rich.panel import Panel
from rich import box

from scanner import VulnerabilityFinding

logger = logging.getLogger(__name__)

# OpenRouter API configuration — model can be overridden via NUCLEI_AI_MODEL env var
OPENROUTER_API_URL = "https://openrouter.ai/api/v1/chat/completions"
DEFAULT_MODEL = os.environ.get("NUCLEI_AI_MODEL", "openai/gpt-4o")


@dataclass
class LLMExplanation:
    """Represents an LLM-generated explanation for a vulnerability."""
    finding_name: str
    explanation: str
    code_fix: str
    urgency_rating: str  # "Critical", "High", "Medium", "Low"
    impact_summary: str
    remediation_steps: List[str]
    
    def to_dict(self) -> Dict[str, Any]:
        """Convert to dictionary."""
        return {
            "finding_name": self.finding_name,
            "explanation": self.explanation,
            "code_fix": self.code_fix,
            "urgency_rating": self.urgency_rating,
            "impact_summary": self.impact_summary,
            "remediation_steps": self.remediation_steps
        }


class LLMReporter:
    """
    Reporter class that interfaces with OpenRouter API for vulnerability explanations.
    """
    
    def __init__(self, api_key: Optional[str] = None, model: str = DEFAULT_MODEL):
        """
        Initialize LLM reporter.
        
        Args:
            api_key: OpenRouter API key (from env if not provided)
            model: Model identifier for OpenRouter
        """
        self.api_key = api_key or os.getenv("OPENROUTER_API_KEY")
        self.model = model
        self.console = Console()
        self.explanations: List[LLMExplanation] = []
        
        if not self.api_key:
            logger.warning("OpenRouter API key not provided - LLM features will fail")
    
    def _build_prompt(self, finding: VulnerabilityFinding) -> str:
        """
        Build a prompt for the LLM based on a vulnerability finding.
        
        Args:
            finding: Vulnerability finding to explain
            
        Returns:
            Formatted prompt string
        """
        prompt = f"""You are a cybersecurity expert analyzing a vulnerability finding. Please provide a detailed explanation in the following format:

VULNERABILITY: {finding.name}
SEVERITY: {finding.severity}
HOST: {finding.host}
MATCHED_AT: {finding.matched_at}

DESCRIPTION: {finding.description}

Please provide your analysis in this exact format:

EXPLANATION: [Plain-English explanation of what this vulnerability means and how it could be exploited]

CODE_FIX: [Specific code or configuration fix to remediate this issue]

URGENCY_RATING: [Critical/High/Medium/Low - with brief justification]

IMPACT_SUMMARY: [Business/technical impact if exploited]

REMEDIATION_STEPS:
1. [First step]
2. [Second step]
3. [Third step]
"""
        return prompt
    
    def _parse_llm_response(self, finding_name: str, response_text: str) -> LLMExplanation:
        """
        Parse LLM response into structured explanation.
        
        Args:
            finding_name: Name of the finding
            response_text: Raw LLM response
            
        Returns:
            LLMExplanation object
        """
        explanation = ""
        code_fix = ""
        urgency_rating = "Medium"
        impact_summary = ""
        remediation_steps = []
        
        # Parse sections
        current_section = None
        lines = response_text.split('\n')
        
        for line in lines:
            line = line.strip()
            
            if line.startswith('EXPLANATION:'):
                current_section = 'explanation'
                explanation = line.split(':', 1)[1].strip()
            elif line.startswith('CODE_FIX:'):
                current_section = 'code_fix'
                code_fix = line.split(':', 1)[1].strip()
            elif line.startswith('URGENCY_RATING:'):
                urgency_rating = line.split(':', 1)[1].strip()
            elif line.startswith('IMPACT_SUMMARY:'):
                current_section = 'impact'
                impact_summary = line.split(':', 1)[1].strip()
            elif line.startswith('REMEDIATION_STEPS:'):
                current_section = 'remediation'
            elif line.startswith('1.') or line.startswith('2.') or line.startswith('3.'):
                if current_section == 'remediation':
                    step = line.split('.', 1)[1].strip()
                    if step:
                        remediation_steps.append(step)
            elif line and current_section == 'explanation':
                explanation += " " + line
            elif line and current_section == 'code_fix':
                code_fix += "\n" + line
            elif line and current_section == 'impact':
                impact_summary += " " + line
        
        # Clean up
        explanation = explanation.strip() or "No explanation provided"
        code_fix = code_fix.strip() or "No code fix provided"
        impact_summary = impact_summary.strip() or "Impact not specified"
        
        # Extract urgency level
        urgency = "Medium"
        for level in ["Critical", "High", "Medium", "Low"]:
            if level.lower() in urgency_rating.lower():
                urgency = level
                break
        
        return LLMExplanation(
            finding_name=finding_name,
            explanation=explanation,
            code_fix=code_fix,
            urgency_rating=urgency,
            impact_summary=impact_summary,
            remediation_steps=remediation_steps if remediation_steps else ["Consult security team for remediation"]
        )
    
    def explain_finding(self, finding: VulnerabilityFinding) -> Optional[LLMExplanation]:
        """
        Get LLM explanation for a single finding.
        
        Args:
            finding: Vulnerability finding to explain
            
        Returns:
            LLMExplanation or None if failed
        """
        if not self.api_key:
            logger.error("OpenRouter API key not configured")
            return None
        
        prompt = self._build_prompt(finding)
        
        headers = {
            "Authorization": f"Bearer {self.api_key}",
            "Content-Type": "application/json",
            "HTTP-Referer": "https://nuclei-ai.local",
            "X-Title": "Nuclei AI Scanner"
        }
        
        payload = {
            "model": self.model,
            "messages": [
                {"role": "system", "content": "You are a cybersecurity expert specializing in vulnerability analysis and remediation."},
                {"role": "user", "content": prompt}
            ],
            "temperature": 0.3,
            "max_tokens": 1500
        }
        
        try:
            logger.info(f"Requesting LLM explanation for: {finding.name}")
            response = requests.post(
                OPENROUTER_API_URL,
                headers=headers,
                json=payload,
                timeout=60
            )
            response.raise_for_status()
            
            data = response.json()
            if "choices" in data and len(data["choices"]) > 0:
                content = data["choices"][0]["message"]["content"]
                explanation = self._parse_llm_response(finding.name, content)
                logger.info(f"Received LLM explanation for: {finding.name}")
                return explanation
            else:
                logger.error("Invalid LLM response format")
                return None
                
        except requests.exceptions.RequestException as e:
            logger.error(f"LLM API request failed: {e}")
            return None
        except Exception as e:
            logger.exception("LLM explanation failed")
            return None
    
    def explain_findings(
        self,
        findings: List[VulnerabilityFinding],
        max_findings: int = 10
    ) -> List[LLMExplanation]:
        """
        Get LLM explanations for multiple findings (capped at max_findings).
        
        Args:
            findings: List of findings to explain
            max_findings: Maximum number of findings to process
            
        Returns:
            List of LLMExplanation objects
        """
        # Sort by severity and take top N
        sorted_findings = sorted(
            findings,
            key=lambda f: (f.severity_score, f.name),
            reverse=True
        )[:max_findings]
        
        explanations = []
        total = len(sorted_findings)
        
        for i, finding in enumerate(sorted_findings, 1):
            self.console.print(f"[dim]Analyzing finding {i}/{total}: {finding.name}...[/dim]")
            explanation = self.explain_finding(finding)
            if explanation:
                explanations.append(explanation)
        
        self.explanations = explanations
        return explanations
    
    def render_terminal_report(
        self,
        findings: List[VulnerabilityFinding],
        scan_stats: Dict[str, Any],
        output_file: Optional[Path] = None
    ) -> None:
        """
        Render a Rich-formatted terminal report.
        
        Args:
            findings: List of all findings
            scan_stats: Scan statistics
            output_file: Optional file to save report
        """
        console = Console()
        
        # Executive Summary Panel
        summary_text = f"""
[b]Target:[/b] {scan_stats.get('target', 'N/A')}
[b]Scan Duration:[/b] {scan_stats.get('duration_seconds', 0):.1f} seconds
[b]Total Findings:[/b] {scan_stats.get('total_findings', 0)}
[b]Severities Scanned:[/b] {', '.join(scan_stats.get('severities', []))}
        """.strip()
        
        console.print(Panel(summary_text, title="[bold green]Executive Summary", border_style="green"))
        console.print()
        
        # Critical Findings with LLM Explanations
        if self.explanations:
            console.print(Panel("[bold red]Critical Findings (AI-Enhanced Analysis)", border_style="red"))
            console.print()
            
            for i, exp in enumerate(self.explanations, 1):
                # Color based on urgency
                urgency_color = {
                    "Critical": "red",
                    "High": "orange3",
                    "Medium": "yellow",
                    "Low": "blue"
                }.get(exp.urgency_rating, "white")
                
                finding_text = f"""
[b cyan]{i}. {exp.finding_name}[/b cyan]
[b]Urgency:[/b] [{urgency_color}]{exp.urgency_rating}[/{urgency_color}]
[b]Explanation:[/b] {exp.explanation}
[b]Impact:[/b] {exp.impact_summary}

[b]Code Fix:[/b]
[dim]{exp.code_fix}[/dim]

[b]Remediation Steps:[/b]
                """.strip()
                
                for step in exp.remediation_steps:
                    finding_text += f"\n  • {step}"
                
                console.print(Panel(finding_text, border_style=urgency_color))
                console.print()
        
        # Full Findings Table
        if findings:
            console.print(Panel("[bold]All Findings", border_style="blue"))
            console.print()
            
            table = Table(
                title=f"Complete Findings List ({len(findings)} total)",
                box=box.ROUNDED,
                show_header=True,
                header_style="bold magenta"
            )
            
            table.add_column("Severity", style="cyan", width=10)
            table.add_column("Name", style="green", width=40)
            table.add_column("Host", style="yellow", width=30)
            table.add_column("Template ID", style="blue", width=20)
            
            # Sort by severity
            sorted_findings = sorted(findings, key=lambda f: f.severity_score, reverse=True)
            
            for finding in sorted_findings:
                severity_color = {
                    "critical": "red",
                    "high": "orange3",
                    "medium": "yellow",
                    "low": "blue",
                    "info": "dim"
                }.get(finding.severity.lower(), "white")
                
                table.add_row(
                    f"[{severity_color}]{finding.severity.upper()}[/{severity_color}]",
                    finding.name[:38] + ".." if len(finding.name) > 40 else finding.name,
                    finding.host[:28] + ".." if len(finding.host) > 30 else finding.host,
                    finding.template_id
                )
            
            console.print(table)
        
        # Save to file if requested
        if output_file:
            self._save_html_report(findings, scan_stats, output_file)
            console.print(f"\n[green]Report saved to: {output_file}[/green]")
    
    def _save_html_report(
        self,
        findings: List[VulnerabilityFinding],
        scan_stats: Dict[str, Any],
        output_file: Path
    ) -> None:
        """
        Save report as HTML file.
        
        Args:
            findings: List of findings
            scan_stats: Scan statistics
            output_file: Output file path
        """
        # Load template
        template_dir = Path(__file__).parent.parent / "templates"
        env = Environment(
            loader=FileSystemLoader(template_dir),
            autoescape=select_autoescape(['html', 'xml'])
        )
        
        try:
            template = env.get_template("report.html")
        except Exception:
            # Use default template if not found
            template = env.from_string(self._default_html_template())
        
        # Prepare data
        sorted_findings = sorted(findings, key=lambda f: f.severity_score, reverse=True)
        
        html_content = template.render(
            scan_stats=scan_stats,
            findings=sorted_findings,
            explanations=self.explanations,
            total_findings=len(findings),
            generated_at=datetime.now().isoformat()
        )
        
        with open(output_file, 'w') as f:
            f.write(html_content)
    
    def _default_html_template(self) -> str:
        """Return default HTML template string."""
        return """<!DOCTYPE html>
<html>
<head>
    <title>Nuclei AI Scan Report</title>
    <style>
        body { font-family: Arial, sans-serif; margin: 40px; background: #f5f5f5; }
        .container { max-width: 1200px; margin: 0 auto; background: white; padding: 30px; border-radius: 8px; box-shadow: 0 2px 10px rgba(0,0,0,0.1); }
        h1 { color: #333; border-bottom: 3px solid #4CAF50; padding-bottom: 10px; }
        h2 { color: #555; margin-top: 30px; }
        .summary { background: #e8f5e9; padding: 20px; border-radius: 5px; margin: 20px 0; }
        .summary-item { margin: 10px 0; }
        .finding { border: 1px solid #ddd; margin: 15px 0; padding: 15px; border-radius: 5px; }
        .finding.critical { border-left: 5px solid #f44336; }
        .finding.high { border-left: 5px solid #ff9800; }
        .finding.medium { border-left: 5px solid #ffc107; }
        .finding.low { border-left: 5px solid #2196F3; }
        .severity { font-weight: bold; padding: 3px 10px; border-radius: 3px; display: inline-block; }
        .severity.critical { background: #f44336; color: white; }
        .severity.high { background: #ff9800; color: white; }
        .severity.medium { background: #ffc107; color: black; }
        .severity.low { background: #2196F3; color: white; }
        .explanation { background: #f5f5f5; padding: 10px; margin: 10px 0; border-radius: 3px; }
        .code-fix { background: #263238; color: #aed581; padding: 15px; border-radius: 3px; overflow-x: auto; font-family: monospace; }
        .timestamp { color: #999; font-size: 0.9em; text-align: right; margin-top: 30px; }
        table { width: 100%; border-collapse: collapse; margin: 20px 0; }
        th, td { padding: 12px; text-align: left; border-bottom: 1px solid #ddd; }
        th { background: #4CAF50; color: white; }
        tr:hover { background: #f5f5f5; }
    </style>
</head>
<body>
    <div class="container">
        <h1>🔒 Nuclei AI Security Scan Report</h1>
        
        <div class="summary">
            <h2>Executive Summary</h2>
            <div class="summary-item"><strong>Target:</strong> {{ scan_stats.get('target', 'N/A') }}</div>
            <div class="summary-item"><strong>Scan Duration:</strong> {{ "%.1f" % scan_stats.get('duration_seconds', 0) }} seconds</div>
            <div class="summary-item"><strong>Total Findings:</strong> {{ total_findings }}</div>
            <div class="summary-item"><strong>Severities Scanned:</strong> {{ ", ".join(scan_stats.get('severities', [])) }}</div>
        </div>
        
        {% if explanations %}
        <h2>🔍 AI-Enhanced Critical Findings</h2>
        {% for exp in explanations %}
        <div class="finding {{ exp.urgency_rating.lower() }}">
            <h3>{{ loop.index }}. {{ exp.finding_name }}</h3>
            <span class="severity {{ exp.urgency_rating.lower() }}">{{ exp.urgency_rating }}</span>
            
            <div class="explanation">
                <strong>Explanation:</strong><br>
                {{ exp.explanation }}
            </div>
            
            <div class="explanation">
                <strong>Impact:</strong><br>
                {{ exp.impact_summary }}
            </div>
            
            <strong>Remediation Steps:</strong>
            <ol>
                {% for step in exp.remediation_steps %}
                <li>{{ step }}</li>
                {% endfor %}
            </ol>
            
            <strong>Code Fix:</strong>
            <pre class="code-fix">{{ exp.code_fix }}</pre>
        </div>
        {% endfor %}
        {% endif %}
        
        <h2>📋 Complete Findings List</h2>
        <table>
            <thead>
                <tr>
                    <th>Severity</th>
                    <th>Name</th>
                    <th>Host</th>
                    <th>Template ID</th>
                </tr>
            </thead>
            <tbody>
                {% for finding in findings %}
                <tr>
                    <td><span class="severity {{ finding.severity.lower() }}">{{ finding.severity.upper() }}</span></td>
                    <td>{{ finding.name }}</td>
                    <td>{{ finding.host }}</td>
                    <td>{{ finding.template_id }}</td>
                </tr>
                {% endfor %}
            </tbody>
        </table>
        
        <div class="timestamp">
            Report generated: {{ generated_at }}
        </div>
    </div>
</body>
</html>"""


class ReportRenderer:
    """
    Renders vulnerability reports using Rich for terminal and Jinja2 for HTML.
    """
    
    def __init__(self, template_dir: Optional[Path] = None):
        """
        Initialize report renderer.
        
        Args:
            template_dir: Directory containing Jinja2 templates
        """
        self.console = Console()
        self.explanations = []
        
        if template_dir is None:
            template_dir = Path(__file__).parent.parent / "templates"
        
        self.template_dir = template_dir
        self.template_dir.mkdir(parents=True, exist_ok=True)
        
        # Create default template if not exists
        self._ensure_default_template()
        
        self.env = Environment(
            loader=FileSystemLoader(self.template_dir),
            autoescape=select_autoescape(['html', 'xml'])
        )
    
    def _ensure_default_template(self) -> None:
        """Create default HTML template if it doesn't exist."""
        template_path = self.template_dir / "report.html"
        if not template_path.exists():
            # Create a simple default template
            default_template = """<!DOCTYPE html>
<html>
<head>
    <title>Nuclei AI Scan Report</title>
    <style>
        body { font-family: Arial, sans-serif; margin: 40px; }
        .container { max-width: 1200px; margin: 0 auto; }
        h1 { color: #333; }
        .summary { background: #f0f0f0; padding: 20px; margin: 20px 0; }
        .finding { border: 1px solid #ddd; margin: 10px 0; padding: 15px; }
        .severity { font-weight: bold; }
        .explanation { margin: 10px 0; }
        table { width: 100%; border-collapse: collapse; }
        th, td { padding: 10px; border: 1px solid #ddd; text-align: left; }
        th { background: #4CAF50; color: white; }
    </style>
</head>
<body>
    <div class="container">
        <h1>Nuclei AI Security Scan Report</h1>
        
        <div class="summary">
            <h2>Executive Summary</h2>
            <p><strong>Target:</strong> {{ scan_stats.get('target', 'N/A') }}</p>
            <p><strong>Duration:</strong> {{ "%.1f" % scan_stats.get('duration_seconds', 0) }} seconds</p>
            <p><strong>Total Findings:</strong> {{ total_findings }}</p>
        </div>
        
        {% if explanations %}
        <h2>AI-Enhanced Critical Findings</h2>
        {% for exp in explanations %}
        <div class="finding">
            <h3>{{ exp.finding_name }}</h3>
            <p class="severity">Urgency: {{ exp.urgency_rating }}</p>
            <div class="explanation">
                <p><strong>Explanation:</strong> {{ exp.explanation }}</p>
                <p><strong>Impact:</strong> {{ exp.impact_summary }}</p>
            </div>
        </div>
        {% endfor %}
        {% endif %}
        
        <h2>All Findings</h2>
        <table>
            <tr>
                <th>Severity</th>
                <th>Name</th>
                <th>Host</th>
            </tr>
            {% for finding in findings %}
            <tr>
                <td>{{ finding.severity }}</td>
                <td>{{ finding.name }}</td>
                <td>{{ finding.host }}</td>
            </tr>
            {% endfor %}
        </table>
        
        <p class="timestamp">Generated: {{ generated_at }}</p>
    </div>
</body>
</html>"""
            with open(template_path, 'w') as f:
                f.write(default_template)
    
    def render_terminal_report(
        self,
        findings: List[VulnerabilityFinding],
        scan_stats: Dict[str, Any],
        explanations: List[LLMExplanation],
        output_file: Optional[Path] = None
    ) -> None:
        """
        Render a Rich-formatted terminal report.
        
        Args:
            findings: List of all findings
            scan_stats: Scan statistics
            explanations: LLM explanations for critical findings
            output_file: Optional file to save HTML report
        """
        console = self.console
        
        # Executive Summary Panel
        summary_text = f"""
[b]Target:[/b] {scan_stats.get('target', 'N/A')}
[b]Scan Duration:[/b] {scan_stats.get('duration_seconds', 0):.1f} seconds
[b]Total Findings:[/b] {scan_stats.get('total_findings', 0)}
[b]Severities Scanned:[/b] {', '.join(scan_stats.get('severities', []))}
        """.strip()
        
        console.print(Panel(summary_text, title="[bold green]Executive Summary", border_style="green"))
        console.print()
        
        # Critical Findings with LLM Explanations
        if explanations:
            console.print(Panel("[bold red]Critical Findings (AI-Enhanced Analysis)", border_style="red"))
            console.print()
            
            for i, exp in enumerate(explanations, 1):
                # Color based on urgency
                urgency_color = {
                    "Critical": "red",
                    "High": "orange3",
                    "Medium": "yellow",
                    "Low": "blue"
                }.get(exp.urgency_rating, "white")
                
                finding_text = f"""
[b cyan]{i}. {exp.finding_name}[/b cyan]
[b]Urgency:[/b] [{urgency_color}]{exp.urgency_rating}[/{urgency_color}]
[b]Explanation:[/b] {exp.explanation}

[b]Impact:[/b] {exp.impact_summary}

[b]Remediation Steps:[/b]
                """.strip()
                
                for step in exp.remediation_steps:
                    finding_text += f"\n  • {step}"
                
                finding_text += f"\n\n[b]Code Fix:[/b]\n[dim]{exp.code_fix}[/dim]"
                
                console.print(Panel(finding_text, border_style=urgency_color))
                console.print()
        
        # Full Findings Table
        if findings:
            console.print(Panel("[bold]All Findings", border_style="blue"))
            console.print()
            
            table = Table(
                title=f"Complete Findings List ({len(findings)} total)",
                box=box.ROUNDED,
                show_header=True,
                header_style="bold magenta"
            )
            
            table.add_column("Severity", style="cyan", width=10)
            table.add_column("Name", style="green", width=40)
            table.add_column("Host", style="yellow", width=30)
            table.add_column("Template ID", style="blue", width=20)
            
            # Sort by severity
            sorted_findings = sorted(findings, key=lambda f: f.severity_score, reverse=True)
            
            for finding in sorted_findings:
                severity_color = {
                    "critical": "red",
                    "high": "orange3",
                    "medium": "yellow",
                    "low": "blue",
                    "info": "dim"
                }.get(finding.severity.lower(), "white")
                
                table.add_row(
                    f"[{severity_color}]{finding.severity.upper()}[/{severity_color}]",
                    finding.name[:38] + ".." if len(finding.name) > 40 else finding.name,
                    finding.host[:28] + ".." if len(finding.host) > 30 else finding.host,
                    finding.template_id
                )
            
            console.print(table)
        
        # Save to file if requested
        if output_file:
            self._save_html_report(findings, scan_stats, output_file)
            console.print(f"\n[green]Report saved to: {output_file}[/green]")
    
    def _save_html_report(
        self,
        findings: List[VulnerabilityFinding],
        scan_stats: Dict[str, Any],
        output_file: Path
    ) -> None:
        """Save HTML report to file."""
        self._ensure_default_template()
        
        template = self.env.get_template("report.html")
        
        sorted_findings = sorted(findings, key=lambda f: f.severity_score, reverse=True)
        
        html_content = template.render(
            scan_stats=scan_stats,
            findings=sorted_findings,
            explanations=self.explanations,
            total_findings=len(findings),
            generated_at=datetime.now().isoformat()
        )
        
        with open(output_file, 'w') as f:
            f.write(html_content)