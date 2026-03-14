"""
Nuclei Scanner Module

Executes Nuclei scans against target URLs, parses JSON output,
and handles edge cases like timeouts and high finding counts.
"""

import json
import subprocess
import logging
import tempfile
import os
from pathlib import Path
from typing import List, Dict, Any, Optional, Tuple
from dataclasses import dataclass, asdict
from datetime import datetime

from installer import get_nuclei_path

logger = logging.getLogger(__name__)


@dataclass
class VulnerabilityFinding:
    """Represents a single vulnerability finding."""
    template_id: str
    template_path: str
    template_url: str
    name: str
    severity: str
    description: str
    host: str
    matched_at: str
    ip: Optional[str] = None
    request: Optional[str] = None
    response: Optional[str] = None
    curl_command: Optional[str] = None
    timestamp: str = ""
    
    def __post_init__(self):
        if not self.timestamp:
            self.timestamp = datetime.now().isoformat()
    
    def to_dict(self) -> Dict[str, Any]:
        """Convert to dictionary."""
        return asdict(self)
    
    @property
    def severity_score(self) -> int:
        """Return numeric severity score for sorting."""
        scores = {
            "critical": 4,
            "high": 3,
            "medium": 2,
            "low": 1,
            "info": 0
        }
        return scores.get(self.severity.lower(), 0)


class NucleiScanner:
    """
    Scanner class that manages Nuclei execution and result parsing.
    """
    
    SEVERITY_LEVELS = ["info", "low", "medium", "high", "critical"]
    MAX_LLM_FINDINGS = 10  # Cap LLM processing to top 10 findings
    
    def __init__(self, nuclei_path: Optional[Path] = None, timeout: int = 600):
        """
        Initialize scanner.
        
        Args:
            nuclei_path: Path to nuclei binary (auto-detected if None)
            timeout: Scan timeout in seconds
        """
        self.nuclei_path = nuclei_path or get_nuclei_path()
        self.timeout = timeout
        self.findings: List[VulnerabilityFinding] = []
        self.scan_stats: Dict[str, Any] = {}
        
        if not self.nuclei_path:
            raise RuntimeError("Nuclei binary not found and could not be installed")
    
    def validate_target(self, target: str) -> bool:
        """
        Validate target URL format.
        
        Args:
            target: Target URL to validate
            
        Returns:
            True if valid, False otherwise
        """
        import re
        
        # Basic URL validation
        url_pattern = re.compile(
            r'^(https?://)'  # protocol
            r'(?:(?:[A-Z0-9](?:[A-Z0-9-]{0,61}[A-Z0-9])?\.)+[A-Z]{2,6}\.?|'  # domain
            r'localhost|'  # localhost
            r'\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}|'  # IP
            r'\[?[A-F0-9]*:[A-F0-9:]+\]?)'  # IPv6
            r'(?::\d+)?'  # port
            r'(?:/?|[/?]\S+)$', re.IGNORECASE
        )
        
        return bool(url_pattern.match(target))
    
    def parse_severity(self, severity: Optional[str]) -> List[str]:
        """
        Parse severity filter string into list of severities.
        
        Args:
            severity: Comma-separated severity levels or None for all
            
        Returns:
            List of severity levels to include
        """
        if not severity:
            return self.SEVERITY_LEVELS
        
        requested = [s.strip().lower() for s in severity.split(',')]
        valid = [s for s in requested if s in self.SEVERITY_LEVELS]
        
        if not valid:
            logger.warning(f"No valid severities in '{severity}', using all")
            return self.SEVERITY_LEVELS
        
        return valid
    
    def scan(
        self,
        target: str,
        severity: Optional[str] = None,
        templates: Optional[List[str]] = None,
        rate_limit: int = 150,
        max_host_error: int = 30
    ) -> Tuple[List[VulnerabilityFinding], Dict[str, Any]]:
        """
        Execute Nuclei scan against target.
        
        Args:
            target: Target URL to scan
            severity: Comma-separated severity filter (e.g., "critical,high")
            templates: List of template paths or IDs
            rate_limit: Rate limit for requests per second
            max_host_error: Maximum host errors before skipping
            
        Returns:
            Tuple of (findings list, scan statistics dict)
        """
        if not self.validate_target(target):
            raise ValueError(f"Invalid target URL: {target}")
        
        severities = self.parse_severity(severity)
        logger.info(f"Starting scan of {target} with severities: {severities}")
        
        # Build command
        cmd = [
            str(self.nuclei_path),
            "-u", target,
            "-s", ",".join(severities),
            "-rl", str(rate_limit),
            "-mhe", str(max_host_error),
            "-j",  # JSON output
            "-silent"  # Suppress progress output
        ]
        
        if templates:
            for template in templates:
                cmd.extend(["-t", template])
        
        # Execute scan
        start_time = datetime.now()
        findings = []
        stats = {
            "target": target,
            "severities": severities,
            "start_time": start_time.isoformat(),
            "end_time": None,
            "duration_seconds": 0,
            "total_findings": 0,
            "findings_by_severity": {},
            "command": " ".join(cmd),
            "success": False,
            "error": None
        }
        
        try:
            # Create temp file for JSON output
            with tempfile.NamedTemporaryFile(mode='w', suffix='.json', delete=False) as tmp:
                tmp_path = tmp.name
            
            cmd.extend(["-o", tmp_path])
            
            logger.debug(f"Executing: {' '.join(cmd)}")
            result = subprocess.run(
                cmd,
                capture_output=True,
                text=True,
                timeout=self.timeout
            )
            
            # Parse results
            if os.path.exists(tmp_path) and os.path.getsize(tmp_path) > 0:
                with open(tmp_path, 'r') as f:
                    for line in f:
                        line = line.strip()
                        if line:
                            try:
                                data = json.loads(line)
                                finding = self._parse_finding(data)
                                if finding:
                                    findings.append(finding)
                            except json.JSONDecodeError:
                                logger.warning(f"Failed to parse JSON line: {line[:100]}")
            
            # Clean up temp file
            try:
                os.unlink(tmp_path)
            except OSError:
                pass
            
            # Update stats
            end_time = datetime.now()
            stats["end_time"] = end_time.isoformat()
            stats["duration_seconds"] = (end_time - start_time).total_seconds()
            stats["total_findings"] = len(findings)
            stats["success"] = result.returncode in [0, 1]  # 0 = no findings, 1 = findings found
            
            # Count by severity
            for finding in findings:
                sev = finding.severity.lower()
                stats["findings_by_severity"][sev] = stats["findings_by_severity"].get(sev, 0) + 1
            
            if result.returncode not in [0, 1]:
                stats["error"] = result.stderr or "Unknown error"
                logger.error(f"Scan failed: {stats['error']}")
            else:
                logger.info(f"Scan completed: {len(findings)} findings")
            
            self.findings = findings
            self.scan_stats = stats
            
        except subprocess.TimeoutExpired:
            stats["error"] = f"Scan timed out after {self.timeout} seconds"
            logger.error(stats["error"])
            self.scan_stats = stats
            
        except Exception as e:
            stats["error"] = str(e)
            logger.exception("Scan failed with exception")
            self.scan_stats = stats
        
        return findings, stats
    
    def _parse_finding(self, data: Dict[str, Any]) -> Optional[VulnerabilityFinding]:
        """
        Parse a single finding from Nuclei JSON output.
        
        Args:
            data: Raw JSON data from Nuclei
            
        Returns:
            VulnerabilityFinding object or None if invalid
        """
        try:
            info = data.get("info", {})
            
            finding = VulnerabilityFinding(
                template_id=data.get("template-id", "unknown"),
                template_path=data.get("template-path", ""),
                template_url=info.get("reference", [""])[0] if isinstance(info.get("reference"), list) else "",
                name=info.get("name", "Unknown Vulnerability"),
                severity=info.get("severity", "unknown"),
                description=info.get("description", ""),
                host=data.get("host", ""),
                matched_at=data.get("matched-at", ""),
                ip=data.get("ip", None),
                request=data.get("request", None),
                response=data.get("response", None),
                curl_command=data.get("curl-command", None)
            )
            
            return finding
            
        except Exception as e:
            logger.warning(f"Failed to parse finding: {e}")
            return None
    
    def get_top_findings(self, limit: int = MAX_LLM_FINDINGS) -> List[VulnerabilityFinding]:
        """
        Get top findings sorted by severity for LLM processing.
        
        Args:
            limit: Maximum number of findings to return
            
        Returns:
            List of top findings by severity
        """
        sorted_findings = sorted(
            self.findings,
            key=lambda f: (f.severity_score, f.name),
            reverse=True
        )
        return sorted_findings[:limit]
    
    def export_findings_json(self, output_path: Path) -> bool:
        """
        Export findings to JSON file.
        
        Args:
            output_path: Path to output file
            
        Returns:
            True if successful
        """
        try:
            data = {
                "scan_stats": self.scan_stats,
                "findings": [f.to_dict() for f in self.findings]
            }
            
            with open(output_path, 'w') as f:
                json.dump(data, f, indent=2)
            
            logger.info(f"Exported findings to {output_path}")
            return True
            
        except Exception as e:
            logger.error(f"Failed to export findings: {e}")
            return False