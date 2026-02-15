"""
Command-line interface for the cybersecurity utility.
"""

import click
import asyncio
import os
import json
import sys
from pathlib import Path
from tabulate import tabulate
from .config import get_config, ConfigManager
from .logger import setup_logging, get_logger
from .encryption_engine import EncryptionEngine
from .password_manager import PasswordManager
from .network_scanner import NetworkScanner
from .security_policies import SecurityPolicies
from .data_layer import SecureStorage

logger = get_logger('cli')


@click.group()
@click.option('--config', help='Path to configuration file')
@click.pass_context
def cli(ctx, config):
    """
    Cybersecurity Utility - Professional-grade security tools.
    
    Provides encryption, password management, and network scanning capabilities.
    """
    # Initialize configuration
    config_mgr = get_config(config)
    setup_logging(config)
    
    # Store in context for subcommands
    ctx.ensure_object(dict)
    ctx.obj['config'] = config_mgr


@cli.group()
def encrypt():
    """Encryption and decryption operations."""
    pass


@encrypt.command()
@click.argument('input_file', type=click.Path(exists=True))
@click.argument('output_file', type=click.Path())
@click.option('--password', prompt=True, hide_input=True, confirmation_prompt=True,
              help='Encryption password')
@click.option('--algorithm', type=click.Choice(['AES', 'ChaCha20']), default='AES',
              help='Encryption algorithm')
def file(input_file, output_file, password, algorithm):
    """Encrypt a file."""
    try:
        engine = EncryptionEngine()
        password_bytes = password.encode('utf-8')
        
        click.echo(f"Encrypting {input_file}...")
        metadata = engine.encrypt_file(input_file, output_file, password_bytes, algorithm)
        
        click.echo(f"✓ File encrypted successfully")
        click.echo(f"  Algorithm: {metadata['algorithm']}")
        click.echo(f"  Output: {output_file}")
    except Exception as e:
        click.echo(f"✗ Encryption failed: {e}", err=True)
        sys.exit(1)


@encrypt.command()
@click.argument('output_file', type=click.Path())
@click.option('--password', prompt=True, hide_input=True,
              help='Encryption password')
@click.option('--text', prompt='Text to encrypt', hide_input=False,
              help='Text to encrypt')
@click.option('--algorithm', type=click.Choice(['AES', 'ChaCha20']), default='AES',
              help='Encryption algorithm')
def text(output_file, password, text, algorithm):
    """Encrypt text and save to file."""
    try:
        engine = EncryptionEngine()
        password_bytes = password.encode('utf-8')
        
        click.echo("Encrypting text...")
        encrypted = engine.encrypt_text(text, password_bytes, algorithm)
        
        with open(output_file, 'w') as f:
            f.write(encrypted)
        
        click.echo(f"✓ Text encrypted and saved to {output_file}")
    except Exception as e:
        click.echo(f"✗ Encryption failed: {e}", err=True)
        sys.exit(1)


@encrypt.command()
@click.argument('input_file', type=click.Path(exists=True))
@click.argument('output_file', type=click.Path())
@click.option('--password', prompt=True, hide_input=True,
              help='Decryption password')
def decrypt_file(input_file, output_file, password):
    """Decrypt a file."""
    try:
        engine = EncryptionEngine()
        password_bytes = password.encode('utf-8')
        
        click.echo(f"Decrypting {input_file}...")
        engine.decrypt_file(input_file, output_file, password_bytes)
        
        click.echo(f"✓ File decrypted successfully")
        click.echo(f"  Output: {output_file}")
    except Exception as e:
        click.echo(f"✗ Decryption failed: {e}", err=True)
        sys.exit(1)


@cli.group()
def password():
    """Password management operations."""
    pass


@password.command()
@click.option('--length', type=int, default=16, help='Password length')
@click.option('--no-uppercase', is_flag=True, help='Exclude uppercase letters')
@click.option('--no-lowercase', is_flag=True, help='Exclude lowercase letters')
@click.option('--no-digits', is_flag=True, help='Exclude digits')
@click.option('--no-special', is_flag=True, help='Exclude special characters')
def generate(length, no_uppercase, no_lowercase, no_digits, no_special):
    """Generate a strong random password."""
    try:
        manager = PasswordManager()
        
        pwd = manager.generate_password(
            length=length,
            include_uppercase=not no_uppercase,
            include_lowercase=not no_lowercase,
            include_digits=not no_digits,
            include_special=not no_special
        )
        
        click.echo(f"Generated password: {pwd}")
        
        # Analyze strength
        analysis = manager.analyze_password(pwd)
        click.echo(f"\nStrength: {analysis['strength']} (Score: {analysis['score']}/10)")
        
        if analysis['feedback']:
            click.echo("Suggestions:")
            for suggestion in analysis['feedback']:
                click.echo(f"  • {suggestion}")
    except Exception as e:
        click.echo(f"✗ Password generation failed: {e}", err=True)
        sys.exit(1)


@password.command()
@click.argument('password', required=False)
@click.option('--from-file', type=click.Path(exists=True), help='Read password from file')
def analyze(password, from_file):
    """Analyze password strength."""
    try:
        if from_file:
            with open(from_file, 'r') as f:
                password = f.read().strip()
        elif not password:
            password = click.prompt('Enter password to analyze', hide_input=True)
        
        manager = PasswordManager()
        analysis = manager.analyze_password(password)
        
        click.echo(f"\nPassword Analysis:")
        click.echo(f"  Length: {analysis['length']}")
        click.echo(f"  Strength: {analysis['strength']}")
        click.echo(f"  Score: {analysis['score']}/10")
        
        click.echo(f"\nCharacter Types:")
        click.echo(f"  Lowercase: {'✓' if analysis['has_lowercase'] else '✗'}")
        click.echo(f"  Uppercase: {'✓' if analysis['has_uppercase'] else '✗'}")
        click.echo(f"  Digits: {'✓' if analysis['has_digits'] else '✗'}")
        click.echo(f"  Special: {'✓' if analysis['has_special'] else '✗'}")
        
        if analysis['feedback']:
            click.echo(f"\nSuggestions:")
            for suggestion in analysis['feedback']:
                click.echo(f"  • {suggestion}")
    except Exception as e:
        click.echo(f"✗ Analysis failed: {e}", err=True)
        sys.exit(1)


@cli.group()
def network():
    """Network scanning operations."""
    pass


@network.command()
@click.argument('host')
@click.option('--ports', help='Comma-separated list of ports or port-range (e.g., 1-1024)')
@click.option('--timeout', type=float, default=10, help='Connection timeout in seconds')
def scan_host(host, ports, timeout):
    """Scan a single host for open ports."""
    try:
        # Parse ports
        port_list = None
        if ports:
            port_list = []
            for part in ports.split(','):
                if '-' in part:
                    start, end = map(int, part.split('-'))
                    port_list.extend(range(start, end + 1))
                else:
                    port_list.append(int(part))
        
        scanner = NetworkScanner()
        
        click.echo(f"Scanning {host}...")
        results = asyncio.run(scanner.scan_host(host, port_list, timeout))
        
        if results:
            table_data = []
            for result in results:
                table_data.append([
                    result.host,
                    result.port,
                    result.service or 'Unknown',
                    result.status.upper(),
                    result.vulnerability_risk,
                ])
            
            click.echo("\n" + tabulate(
                table_data,
                headers=['Host', 'Port', 'Service', 'Status', 'Risk'],
                tablefmt='grid'
            ))
            
            # Vulnerability summary
            critical = sum(1 for r in results if r.vulnerability_risk == 'CRITICAL')
            high = sum(1 for r in results if r.vulnerability_risk == 'HIGH')
            
            click.echo(f"\n✓ Scan complete")
            click.echo(f"  Open ports: {len(results)}")
            click.echo(f"  Critical issues: {critical}")
            click.echo(f"  High issues: {high}")
        else:
            click.echo("No open ports found")
    except Exception as e:
        click.echo(f"✗ Scan failed: {e}", err=True)
        sys.exit(1)


@network.command()
@click.argument('network_cidr')
@click.option('--output', type=click.Path(), help='Save report to file')
@click.option('--encrypt', is_flag=True, help='Encrypt the report')
def scan_network(network_cidr, output, encrypt):
    """Scan a network for active hosts and vulnerabilities."""
    try:
        scanner = NetworkScanner()
        
        click.echo(f"Scanning network {network_cidr}...")
        results = asyncio.run(scanner.scan_network(network_cidr))
        
        if results:
            click.echo(f"\nFound {len(results)} active hosts\n")
            
            for host, ports in results.items():
                open_ports = [r for r in ports if r.status == 'open']
                if open_ports:
                    click.echo(f"Host: {host}")
                    
                    table_data = []
                    for result in open_ports:
                        table_data.append([
                            result.port,
                            result.service or 'Unknown',
                            result.vulnerability_risk,
                        ])
                    
                    click.echo(tabulate(
                        table_data,
                        headers=['Port', 'Service', 'Risk'],
                        tablefmt='simple'
                    ))
                    click.echo()
            
            # Vulnerability report
            vuln_report = scanner.generate_vulnerability_report(results)
            click.echo(f"\nVulnerability Summary:")
            click.echo(f"  Total open ports: {vuln_report['total_open_ports']}")
            click.echo(f"  Critical: {vuln_report['critical_issues']}")
            click.echo(f"  High: {vuln_report['high_issues']}")
            click.echo(f"  Medium: {vuln_report['medium_issues']}")
            click.echo(f"  Low: {vuln_report['low_issues']}")
            
            # Save report if requested
            if output:
                password = None
                if encrypt:
                    password = click.prompt('Report encryption password', hide_input=True, confirmation_prompt=True)
                    password = password.encode('utf-8')
                
                scanner.save_scan_report(results, output, encrypt, password)
                click.echo(f"\n✓ Report saved to {output}")
        else:
            click.echo("No active hosts found")
    except Exception as e:
        click.echo(f"✗ Network scan failed: {e}", err=True)
        sys.exit(1)


@cli.group()
def config():
    """Configuration management."""
    pass


@config.command()
@click.option('--output', type=click.Path(), required=True, help='Output file path')
@click.option('--format', type=click.Choice(['yaml', 'json']), default='yaml',
              help='Output format')
def save(output, format):
    """Save current configuration to file."""
    try:
        config_mgr = get_config()
        config_mgr.save_config(output, format)
        click.echo(f"✓ Configuration saved to {output}")
    except Exception as e:
        click.echo(f"✗ Failed to save configuration: {e}", err=True)
        sys.exit(1)


@config.command()
def show():
    """Display current configuration."""
    try:
        config_mgr = get_config()
        config_dict = config_mgr.to_dict()
        
        click.echo(json.dumps(config_dict, indent=2))
    except Exception as e:
        click.echo(f"✗ Failed to show configuration: {e}", err=True)
        sys.exit(1)


@cli.group()
def security():
    """Security policies and audit."""
    pass


@security.command()
def report():
    """Generate security report."""
    try:
        policies = SecurityPolicies()
        report_data = policies.generate_security_report()
        
        click.echo("\nSecurity Policy Report")
        click.echo("=" * 50)
        click.echo(f"Timestamp: {report_data['timestamp']}")
        click.echo(f"Active Sessions: {report_data['active_sessions']}")
        click.echo(f"Locked Accounts: {report_data['locked_accounts']}")
        
        pwd_policy = report_data['password_policy']
        click.echo(f"\nPassword Policy:")
        click.echo(f"  Minimum Length: {pwd_policy['min_length']}")
        click.echo(f"  Require Uppercase: {pwd_policy['require_uppercase']}")
        click.echo(f"  Require Lowercase: {pwd_policy['require_lowercase']}")
        click.echo(f"  Require Digits: {pwd_policy['require_digits']}")
        click.echo(f"  Require Special: {pwd_policy['require_special']}")
        click.echo(f"  Max Failed Attempts: {pwd_policy['max_failed_attempts']}")
        click.echo(f"  Lockout Duration (min): {pwd_policy['lockout_duration_minutes']}")
        click.echo(f"  Session Timeout (min): {pwd_policy['session_timeout_minutes']}")
    except Exception as e:
        click.echo(f"✗ Failed to generate report: {e}", err=True)
        sys.exit(1)


@cli.command()
def version():
    """Show version information."""
    click.echo("Cybersecurity Utility v1.0.0")
    click.echo("Production-grade security tools")


if __name__ == '__main__':
    cli()
