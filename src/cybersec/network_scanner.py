"""
Network Scanning & Security Module.
Async network scanning for connected devices and open ports with vulnerability detection.
"""

import asyncio
import socket
import ipaddress
from typing import Dict, List, Optional, Set, Tuple
from dataclasses import dataclass, asdict
from datetime import datetime
import json
from pathlib import Path
from .data_layer import InputValidator
from .config import get_config
from .logger import get_logger

logger = get_logger('network_scanner')

# Common ports to scan
COMMON_PORTS = {
    21: 'FTP',
    22: 'SSH',
    23: 'Telnet',
    25: 'SMTP',
    53: 'DNS',
    80: 'HTTP',
    110: 'POP3',
    143: 'IMAP',
    443: 'HTTPS',
    445: 'SMB',
    3306: 'MySQL',
    3389: 'RDP',
    5432: 'PostgreSQL',
    5900: 'VNC',
    8080: 'HTTP-Alt',
    8443: 'HTTPS-Alt',
    9000: 'SCS',
}


@dataclass
class ScanResult:
    """Result of a network scan."""
    host: str
    port: int
    service: Optional[str]
    status: str  # 'open', 'closed', 'filtered'
    banner: Optional[str]
    timestamp: str
    vulnerability_risk: str  # 'CRITICAL', 'HIGH', 'MEDIUM', 'LOW'

    def to_dict(self) -> Dict:
        """Convert to dictionary."""
        return asdict(self)


class VulnerabilityChecker:
    """Checks for common vulnerabilities in detected services."""

    VULNERABILITY_PATTERNS = {
        'telnet': {
            'service': 'Telnet',
            'risk': 'CRITICAL',
            'reason': 'Unencrypted communication protocol'
        },
        'ftp': {
            'service': 'FTP',
            'risk': 'HIGH',
            'reason': 'Unencrypted credential transmission'
        },
        'ssh': {
            'service': 'SSH',
            'risk': 'LOW',
            'reason': 'Secure by design (check for outdated versions)'
        },
        'http': {
            'service': 'HTTP',
            'risk': 'MEDIUM',
            'reason': 'Unencrypted communication (use HTTPS)'
        },
        'https': {
            'service': 'HTTPS',
            'risk': 'LOW',
            'reason': 'Encrypted communication'
        },
        'mysql': {
            'service': 'MySQL',
            'risk': 'HIGH',
            'reason': 'Database exposed to network'
        },
        'postgresql': {
            'service': 'PostgreSQL',
            'risk': 'HIGH',
            'reason': 'Database exposed to network'
        },
        'rdp': {
            'service': 'RDP',
            'risk': 'HIGH',
            'reason': 'Remote access service (monitor for BlueKeep)'
        },
        'smb': {
            'service': 'SMB',
            'risk': 'CRITICAL',
            'reason': 'File sharing protocol (check for EternalBlue, WannaCry)'
        },
    }

    @staticmethod
    def check_vulnerability(service: Optional[str], port: int) -> Tuple[str, str]:
        """
        Check service for known vulnerabilities.
        
        Args:
            service: Service name detected.
            port: Port number.
            
        Returns:
            Tuple of (risk_level, reason).
        """
        if not service:
            return 'MEDIUM', 'Unknown service'
        
        service_lower = service.lower()
        
        # Exact match first (to avoid http matching https)
        if service_lower in VulnerabilityChecker.VULNERABILITY_PATTERNS:
            vuln_info = VulnerabilityChecker.VULNERABILITY_PATTERNS[service_lower]
            return vuln_info['risk'], vuln_info['reason']
        
        # Then check substring matches
        for key, vuln_info in VulnerabilityChecker.VULNERABILITY_PATTERNS.items():
            if key in service_lower or service_lower in key:
                return vuln_info['risk'], vuln_info['reason']
        
        # Default risk for unknown services
        return 'MEDIUM', 'Unknown service - manual verification recommended'


class NetworkScanner:
    """Async network scanner for devices and ports."""

    def __init__(self):
        """Initialize network scanner."""
        self.config = get_config()
        self.validator = InputValidator()
        self.vuln_checker = VulnerabilityChecker()

    async def scan_host(
        self,
        host: str,
        ports: Optional[List[int]] = None,
        timeout: Optional[float] = None
    ) -> List[ScanResult]:
        """
        Scan a single host for open ports.
        
        Args:
            host: IP address or hostname.
            ports: List of ports to scan. Uses common ports if not provided.
            timeout: Connection timeout in seconds.
            
        Returns:
            List of ScanResult objects.
        """
        host = self.validator.validate_string(host, max_length=255)
        
        if timeout is None:
            timeout = self.config.network.scan_timeout_seconds
        
        if ports is None:
            ports = list(COMMON_PORTS.keys()) if self.config.network.common_ports_only else \
                    list(range(1, 1024))  # Well-known ports
        
        logger.info(f"Starting scan for {host} on {len(ports)} ports")
        
        tasks = [
            self._scan_port(host, port, timeout)
            for port in ports
        ]
        
        results = await asyncio.gather(*tasks, return_exceptions=True)
        
        # Filter out None results and exceptions
        scan_results = [r for r in results if isinstance(r, ScanResult)]
        
        open_ports = sum(1 for r in scan_results if r.status == 'open')
        logger.info(f"Scan complete for {host}: {open_ports} open ports found")
        
        return scan_results

    async def scan_network(
        self,
        network_cidr: str,
        ports: Optional[List[int]] = None
    ) -> Dict[str, List[ScanResult]]:
        """
        Scan a network range for active hosts.
        
        Args:
            network_cidr: Network in CIDR notation (e.g., 192.168.1.0/24).
            ports: Ports to scan on each host.
            
        Returns:
            Dictionary mapping host to list of ScanResult objects.
        """
        try:
            network = ipaddress.ip_network(network_cidr, strict=False)
        except ValueError as e:
            logger.error(f"Invalid network CIDR: {network_cidr}")
            raise ValueError(f"Invalid network CIDR: {e}")
        
        logger.info(f"Starting network scan for {network_cidr} ({network.num_addresses} hosts)")
        
        # Create tasks for each host
        tasks = []
        for host in network.hosts():
            host_str = str(host)
            # Check if host is up first (ping)
            if await self._is_host_up(host_str):
                tasks.append(self.scan_host(host_str, ports))
        
        if not tasks:
            logger.warning(f"No active hosts found in {network_cidr}")
            return {}
        
        # Limit concurrent scans
        semaphore = asyncio.Semaphore(self.config.network.max_concurrent_scans)
        
        async def bounded_scan(host_task):
            async with semaphore:
                return await host_task
        
        results = await asyncio.gather(*[bounded_scan(task) for task in tasks])
        
        # Convert to dictionary format
        scan_dict = {}
        for i, host_results in enumerate(results):
            if host_results:
                host_str = str(list(network.hosts())[i])
                scan_dict[host_str] = host_results
        
        logger.info(f"Network scan complete. Found {sum(len(v) for v in scan_dict.values())} open ports")
        
        return scan_dict

    async def _scan_port(
        self,
        host: str,
        port: int,
        timeout: float
    ) -> Optional[ScanResult]:
        """
        Scan a single port on a host.
        
        Args:
            host: Host address.
            port: Port number.
            timeout: Connection timeout.
            
        Returns:
            ScanResult if port is open, None otherwise.
        """
        try:
            # Try to connect
            reader, writer = await asyncio.wait_for(
                asyncio.open_connection(host, port),
                timeout=timeout
            )
            
            # Try to get banner
            banner = None
            try:
                writer.write(b'HEAD / HTTP/1.0\r\n\r\n')
                await asyncio.wait_for(writer.drain(), timeout=1)
                data = await asyncio.wait_for(reader.read(1024), timeout=1)
                banner = data.decode('utf-8', errors='ignore')[:200]
            except:
                pass
            
            writer.close()
            await writer.wait_closed()
            
            service = COMMON_PORTS.get(port)
            risk, reason = self.vuln_checker.check_vulnerability(service, port)
            
            result = ScanResult(
                host=host,
                port=port,
                service=service,
                status='open',
                banner=banner,
                timestamp=datetime.now().isoformat(),
                vulnerability_risk=risk
            )
            
            logger.debug(f"Port {port} open on {host} ({service or 'unknown'})")
            return result
        
        except (asyncio.TimeoutError, ConnectionRefusedError, OSError):
            return None

    async def _is_host_up(self, host: str, timeout: float = 2) -> bool:
        """
        Check if a host is reachable.
        
        Args:
            host: Host address.
            timeout: Connection timeout.
            
        Returns:
            True if host is reachable, False otherwise.
        """
        try:
            reader, writer = await asyncio.wait_for(
                asyncio.open_connection(host, 22),  # Try SSH port
                timeout=timeout
            )
            writer.close()
            await writer.wait_closed()
            return True
        except:
            # Try other common ports
            for port in [80, 443, 445]:
                try:
                    reader, writer = await asyncio.wait_for(
                        asyncio.open_connection(host, port),
                        timeout=timeout
                    )
                    writer.close()
                    await writer.wait_closed()
                    return True
                except:
                    continue
            return False

    def save_scan_report(
        self,
        results: Dict[str, List[ScanResult]],
        output_path: str,
        encrypt: bool = True,
        password: Optional[bytes] = None
    ) -> None:
        """
        Save scan results to file.
        
        Args:
            results: Scan results dictionary.
            output_path: Path to save report.
            encrypt: Whether to encrypt the report.
            password: Password for encryption if encrypt=True.
        """
        Path(output_path).parent.mkdir(parents=True, exist_ok=True)
        
        # Convert results to JSON-serializable format
        report_data = {
            'scan_timestamp': datetime.now().isoformat(),
            'total_hosts': len(results),
            'results': {
                host: [r.to_dict() for r in ports]
                for host, ports in results.items()
            }
        }
        
        report_json = json.dumps(report_data, indent=2)
        
        if encrypt and password:
            # Encrypt the report
            from .encryption_engine import EncryptionEngine
            engine = EncryptionEngine()
            encrypted = engine.encrypt_text(report_json, password)
            
            with open(output_path, 'w') as f:
                f.write(encrypted)
            
            logger.info(f"Encrypted scan report saved to {output_path}")
        else:
            with open(output_path, 'w') as f:
                f.write(report_json)
            
            logger.info(f"Scan report saved to {output_path}")

    def generate_vulnerability_report(
        self,
        scan_results: Dict[str, List[ScanResult]]
    ) -> Dict:
        """
        Generate vulnerability summary from scan results.
        
        Args:
            scan_results: Results from network scan.
            
        Returns:
            Dictionary with vulnerability statistics.
        """
        vulns_by_risk = {
            'CRITICAL': [],
            'HIGH': [],
            'MEDIUM': [],
            'LOW': []
        }
        
        for host, ports in scan_results.items():
            for result in ports:
                if result.status == 'open':
                    vulns_by_risk[result.vulnerability_risk].append({
                        'host': host,
                        'port': result.port,
                        'service': result.service
                    })
        
        return {
            'total_open_ports': sum(
                len(ports) for ports in vulns_by_risk.values()
            ),
            'critical_issues': len(vulns_by_risk['CRITICAL']),
            'high_issues': len(vulns_by_risk['HIGH']),
            'medium_issues': len(vulns_by_risk['MEDIUM']),
            'low_issues': len(vulns_by_risk['LOW']),
            'vulnerabilities_by_risk': vulns_by_risk
        }
