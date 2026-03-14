"""
Nuclei AI CLI Module

Click-based CLI interface for vulnerability scanning with LLM-powered reporting.
"""

import os
import sys
import logging
from pathlib import Path
from typing import Optional

import click
from dotenv import load_dotenv
from rich.console import Console
from rich.progress import Progress, SpinnerColumn, TextColumn
from rich.panel import Panel
from rich.text import Text

from __version__ import __version__
from installer import install_nuclei, get_nuclei_path
from scanner import NucleiScanner
from llm_reporter import LLMReporter, ReportRenderer

# Load .env file on startup
load_dotenv()

# Setup logging
logging.basicConfig(
    level=logging.INFO,
    format='%(asctime)s - %(name)s - %(levelname)s - %(message)s'
)
logger = logging.getLogger(__name__)

console = Console()

# Exit codes
EXIT_CLEAN = 0
EXIT_FINDINGS = 1
EXIT_ERROR = 2


def validate_url(ctx, param, value):
    """Validate URL format."""
    if not value:
        raise click.BadParameter("invalid target URL — must be http:// or https://")

    import re
    url_pattern = re.compile(
        r'^(https?://)'
        r'(?:(?:[A-Z0-9](?:[A-Z0-9-]{0,61}[A-Z0-9])?\.)+[A-Z]{2,6}\.?|'
        r'localhost|'
        r'\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}|'
        r'\[?[A-F0-9]*:[A-F0-9:]+\]?)'
        r'(?::\d+)?'
        r'(?:/?|[/?]\S+)$', re.IGNORECASE
    )

    if not url_pattern.match(value):
        raise click.BadParameter("invalid target URL — must be http:// or https://")

    return value


def validate_api_key(ctx, param, value):
    """Return raw api_key value; full validation happens in scan()."""
    return value or os.getenv("OPENROUTER_API_KEY")


@click.group()
@click.version_option(version=__version__, prog_name="nuclei-ai")
@click.option('--verbose', '-v', is_flag=True, help='Enable verbose output')
@click.pass_context
def cli(ctx, verbose):
    """
    Nuclei AI - Automated vulnerability scanning with LLM-powered explanations.
    
    Scans target URLs for vulnerabilities using Nuclei and generates
    AI-enhanced reports with plain-English explanations and remediation guidance.
    """
    ctx.ensure_object(dict)
    ctx.obj['verbose'] = verbose
    
    if verbose:
        logging.getLogger().setLevel(logging.DEBUG)


@cli.command()
@click.option('--target', '-u', required=True, callback=validate_url, help='Target URL to scan')
@click.option('--severity', '-s', default='low,medium,high,critical', help='Severity levels (comma-separated)')
@click.option('--no-llm', is_flag=True, help='Skip LLM analysis (faster)')
@click.option('--api-key', '-k', help='OpenRouter API key', callback=validate_api_key, is_eager=False, expose_value=True)
@click.option('--output', '-o', type=click.Path(), help='Output file path (HTML)')
@click.option('--timeout', '-t', default=600, help='Scan timeout in seconds')
@click.pass_context
def scan(ctx, target, severity, no_llm, api_key, output, timeout):
    """
    Run a vulnerability scan against a target URL.
    
    Examples:
        nuclei-ai scan -u https://example.com
        nuclei-ai scan -u https://example.com -s critical,high -k YOUR_API_KEY
        nuclei-ai scan -u https://example.com -o report.html --no-llm
    """
    verbose = ctx.obj.get('verbose', False)

    # Validate API key unless --no-llm is set
    if not no_llm and not api_key:
        console.print("[red]Error: OPENROUTER_API_KEY missing — add it to .env[/red]")
        sys.exit(EXIT_ERROR)

    # Show banner
    console.print(Panel.fit(
        "[bold cyan]Nuclei AI Security Scanner[/bold cyan]\n"
        "[dim]Automated vulnerability scanning with AI-powered insights[/dim]",
        border_style="cyan"
    ))
    console.print()
    
    # Ensure Nuclei is installed
    with Progress(
        SpinnerColumn(),
        TextColumn("[progress.description]{task.description}"),
        console=console
    ) as progress:
        task = progress.add_task("Checking Nuclei installation...", total=None)
        
        nuclei_path = get_nuclei_path()
        if not nuclei_path:
            progress.update(task, description="Installing Nuclei...")
            nuclei_path = install_nuclei()
        
        if not nuclei_path:
            console.print("[red]✗ Failed to install Nuclei[/red]")
            sys.exit(EXIT_ERROR)
        
        progress.update(task, description=f"[green]✓ Nuclei ready: {nuclei_path}[/green]")
    
    console.print()
    
    # Run scan
    scanner = NucleiScanner(nuclei_path=nuclei_path, timeout=timeout)
    
    with Progress(
        SpinnerColumn(),
        TextColumn("[progress.description]{task.description}"),
        console=console
    ) as progress:
        task = progress.add_task(f"Scanning {target}...", total=None)
        
        try:
            findings, stats = scanner.scan(target=target, severity=severity)
            progress.update(task, description=f"[green]✓ Scan complete: {len(findings)} findings[/green]")
        except ValueError as e:
            console.print(f"[red]Error: invalid target URL — must be http:// or https://[/red]")
            sys.exit(EXIT_ERROR)
        except Exception as e:
            console.print(f"[red]Error: nuclei scan failed — check target is reachable[/red]")
            sys.exit(EXIT_ERROR)
    
    console.print()
    
    # LLM Analysis
    explanations = []
    if not no_llm and findings and api_key:
        reporter = LLMReporter(api_key=api_key)
        
        with Progress(
            SpinnerColumn(),
            TextColumn("[progress.description]{task.description}"),
            console=console
        ) as progress:
            task = progress.add_task("Analyzing findings with AI...", total=None)
            
            top_findings = scanner.get_top_findings(limit=10)
            explanations = reporter.explain_findings(top_findings)
            
            progress.update(task, description=f"[green]✓ AI analysis complete: {len(explanations)} explanations[/green]")
        
        console.print()
    
    # Render report
    renderer = ReportRenderer()
    renderer.render_terminal_report(
        findings=findings,
        scan_stats=stats,
        explanations=explanations,
        output_file=Path(output) if output else None
    )
    
    # Exit code
    if findings:
        console.print(f"\n[yellow]⚠ Found {len(findings)} vulnerabilities[/yellow]")
        sys.exit(EXIT_FINDINGS)
    else:
        console.print("\n[green]✓ No vulnerabilities found[/green]")
        sys.exit(EXIT_CLEAN)


@cli.command()
def version():
    """Show version information."""
    console.print(f"[bold cyan]Nuclei AI[/bold cyan] version [green]{__version__}[/green]")
    
    # Check Nuclei version
    nuclei_path = get_nuclei_path()
    if nuclei_path:
        import subprocess
        try:
            result = subprocess.run(
                [str(nuclei_path), "-version"],
                capture_output=True,
                text=True,
                timeout=10
            )
            if result.returncode == 0:
                version_line = result.stdout.strip().split('\n')[0]
                console.print(f"[dim]Nuclei Engine: {version_line}[/dim]")
        except Exception:
            pass
    else:
        console.print("[yellow]Nuclei: Not installed (will auto-install on first scan)[/yellow]")


if __name__ == "__main__":
    cli()