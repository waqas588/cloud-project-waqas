"""
CodeGuardian - Autonomous AWS Security & Compliance Agent
Main entry point for the application
"""

import asyncio
import sys
from pathlib import Path

# Add src to path
sys.path.insert(0, str(Path(__file__).parent))

import click
from rich.console import Console
from rich.panel import Panel
from rich.progress import Progress, SpinnerColumn, TextColumn

from config import Config
from utils.logger import setup_logger
from agents.orchestrator import OrchestratorAgent

console = Console()
logger = setup_logger(__name__)


def print_banner():
    """Display CodeGuardian banner"""
    try:
        banner = """
    ╔═══════════════════════════════════════════════════════════╗
    ║                                                           ║
    ║   █████╗  █████╗  ██████╗  ███████╗                     ║
    ║  ██╔══██╗██╔══██╗██╔═══██╗██╔════╝                     ║
    ║  ██║  ╚═╝██║  ██║██║   ██║█████╗                        ║
    ║  ██║ ╚██╗██║  ██║██║   ██║██╔══╝                        ║
    ║  ╚█████╔╝╚█████╔╝╚██████╔╝███████╗                     ║
    ║   ╚════╝  ╚════╝  ╚═════╝ ╚══════╝                     ║
    ║                                                           ║
    ║   GUARDIAN - Autonomous Security Agent                   ║
    ║   AWS AI Agent Hackathon 2025                           ║
    ║                                                           ║
    ╚═══════════════════════════════════════════════════════════╝
        """
        console.print(banner, style="bold cyan")
    except Exception:
        # Fallback to plain ASCII if console encoding fails on Windows
        print("=========================================================")
        print("   CODEGUARDIAN - Autonomous AWS Security & Compliance   ")
        print("=========================================================")


@click.group()
@click.version_option(version="1.0.0")
def cli():
    """CodeGuardian - Autonomous AWS Security & Compliance Agent"""
    print_banner()


@cli.command()
@click.option('--services', multiple=True, 
              type=click.Choice(['s3', 'iam', 'secrets', 'cloudtrail', 'all']),
              default=['all'],
              help='Services to scan')
@click.option('--region', default=None, help='AWS region to scan')
@click.option('--dry-run', is_flag=True, help='Perform scan without remediation')
@click.option('--auto-approve', is_flag=True, help='Automatically approve remediation without prompting')
def scan(services, region, dry_run, auto_approve):
    """Run security scan across AWS infrastructure"""
    console.print("\n[bold green]Starting Security Scan...[/bold green]\n")
    
    try:
        config = Config()
        if region:
            config.AWS_REGION = region
        if dry_run:
            config.DRY_RUN = True
        if auto_approve:
            config.AUTO_APPROVE = True
            
        orchestrator = OrchestratorAgent(config)
        
        with Progress(
            SpinnerColumn(),
            TextColumn("[progress.description]{task.description}"),
            console=console
        ) as progress:
            task = progress.add_task("Initializing scan...", total=None)
            
            # Run scan
            results = asyncio.run(orchestrator.run_scan(services))
            
            progress.update(task, description="Scan complete!")
            
        # Display results
        console.print(f"\n[bold]Scan Results:[/bold]")
        console.print(f"  Total vulnerabilities found: {results.get('total', 0)}")
        console.print(f"  Critical: {results.get('critical', 0)}")
        console.print(f"  High: {results.get('high', 0)}")
        console.print(f"  Medium: {results.get('medium', 0)}")
        console.print(f"  Low: {results.get('low', 0)}")
        
        # Display vulnerabilities by service
        if results.get('vulnerabilities'):
            console.print(f"\n[bold]Vulnerabilities by Service:[/bold]")
            vulnerabilities = results.get('vulnerabilities', [])
            
            # Group by service
            by_service = {}
            for vuln in vulnerabilities:
                service = vuln.get('service', 'Unknown')
                if service not in by_service:
                    by_service[service] = []
                by_service[service].append(vuln)
            
            # Display each service's vulnerabilities
            for service, vulns in by_service.items():
                console.print(f"\n  [cyan]━━━ {service} ({len(vulns)} issues) ━━━[/cyan]")
                for vuln in vulns[:3]:  # Show first 3 per service
                    severity = vuln.get('severity', 'UNKNOWN')
                    severity_color = {
                        'CRITICAL': 'red',
                        'HIGH': 'yellow',
                        'MEDIUM': 'blue',
                        'LOW': 'white'
                    }.get(severity, 'white')
                    
                    console.print(
                        f"    • [{severity_color}]{severity}[/{severity_color}]: "
                        f"{vuln.get('title', vuln.get('issue', 'Unknown issue'))} "
                        f"({vuln.get('resource_id', 'N/A')})"
                    )
                
                if len(vulns) > 3:
                    console.print(f"    ... and {len(vulns) - 3} more")
        
        # Display auto-remediation results if available
        if results.get('remediation'):
            remediation = results['remediation']
            console.print(f"\n[bold cyan]Auto-Remediation Results:[/bold cyan]")
            
            if remediation.get('skipped', 0) > 0:
                console.print(f"  ⏭️  Skipped by user: {remediation.get('skipped', 0)}")
                console.print(f"\n[bold yellow]💡 To remediate vulnerabilities, run with --auto-approve flag: python src/main.py scan --services s3 --auto-approve[/bold yellow]")
            else:
                console.print(f"  ✅ Successfully fixed: {remediation.get('successful', 0)}")
                console.print(f"  ❌ Failed: {remediation.get('failed', 0)}")
                
                if remediation.get('require_approval', 0) > 0:
                    console.print(f"  ⚠️  Require manual approval: {remediation.get('require_approval', 0)} (CRITICAL)")
                
                if remediation.get('successful', 0) > 0:
                    console.print(f"\n[bold green]Security posture improved! {remediation.get('successful', 0)} vulnerabilities automatically fixed.[/bold green]")
            
    except Exception as e:
        console.print(f"[red]Error during scan: {str(e)}[/red]")
        logger.error(f"Scan error: {str(e)}", exc_info=True)
        sys.exit(1)


@cli.command()
@click.option('--interval', default=60, help='Monitoring interval in minutes')
@click.option('--auto-remediate/--no-auto-remediate', default=True,
              help='Enable automatic remediation')
def monitor(interval, auto_remediate):
    """Start continuous monitoring mode"""
    console.print("\n[bold green]Starting Continuous Monitoring...[/bold green]")
    console.print(f"  Scan interval: {interval} minutes")
    console.print(f"  Auto-remediation: {'Enabled' if auto_remediate else 'Disabled'}\n")
    
    try:
        config = Config()
        config.SCAN_INTERVAL_MINUTES = interval
        config.AUTO_REMEDIATE = auto_remediate
        
        orchestrator = OrchestratorAgent(config)
        
        console.print("[cyan]Press Ctrl+C to stop monitoring[/cyan]\n")
        
        asyncio.run(orchestrator.start_monitoring())
        
    except KeyboardInterrupt:
        console.print("\n[yellow]Monitoring stopped by user[/yellow]")
    except Exception as e:
        console.print(f"[red]Monitoring error: {str(e)}[/red]")
        logger.error(f"Monitoring error: {str(e)}", exc_info=True)
        sys.exit(1)


@cli.command()
@click.option('--format', type=click.Choice(['json', 'html', 'pdf']),
              default='html', help='Report format')
@click.option('--output', default='report', help='Output filename (without extension)')
@click.option('--compliance', multiple=True,
              type=click.Choice(['CIS', 'NIST', 'SOC2', 'HIPAA']),
              help='Compliance frameworks to include')
def report(format, output, compliance):
    """Generate compliance and security report"""
    console.print(f"\n[bold green]Generating {format.upper()} Report...[/bold green]\n")
    
    try:
        config = Config()
        orchestrator = OrchestratorAgent(config)
        
        report_path = asyncio.run(orchestrator.generate_report(
            format=format,
            output=output,
            compliance_frameworks=list(compliance) if compliance else None
        ))
        
        console.print(f"[green]✓[/green] Report generated: {report_path}")
        
    except Exception as e:
        console.print(f"[red]Report generation error: {str(e)}[/red]")
        logger.error(f"Report error: {str(e)}", exc_info=True)
        sys.exit(1)


@cli.command()
@click.option('--vulnerability-id', required=True, help='Vulnerability ID to remediate')
@click.option('--approve', is_flag=True, help='Auto-approve remediation')
def remediate(vulnerability_id, approve):
    """Manually trigger remediation for a specific vulnerability"""
    console.print(f"\n[bold yellow]Remediating vulnerability: {vulnerability_id}[/bold yellow]\n")
    
    try:
        config = Config()
        orchestrator = OrchestratorAgent(config)
        
        result = asyncio.run(orchestrator.remediate_vulnerability(
            vulnerability_id=vulnerability_id,
            auto_approve=approve
        ))
        
        if result['success']:
            console.print(f"[green]✓[/green] Remediation successful")
            console.print(f"  Action taken: {result.get('action', 'N/A')}")
        else:
            console.print(f"[red]✗[/red] Remediation failed: {result.get('error', 'Unknown error')}")
            
    except Exception as e:
        console.print(f"[red]Remediation error: {str(e)}[/red]")
        logger.error(f"Remediation error: {str(e)}", exc_info=True)
        sys.exit(1)


@cli.command()
def setup():
    """Verify AWS environment setup"""
    console.print("\n[bold green]Verifying CodeGuardian Setup...[/bold green]\n")
    
    from utils.setup_checker import SetupChecker
    
    checker = SetupChecker()
    results = checker.run_all_checks()
    
    # Display results
    for check_name, result in results.items():
        status = "[green]✓[/green]" if result['success'] else "[red]✗[/red]"
        console.print(f"{status} {check_name}: {result['message']}")
    
    all_passed = all(r['success'] for r in results.values())
    
    if all_passed:
        console.print("\n[bold green]All checks passed! CodeGuardian is ready.[/bold green]")
    else:
        console.print("\n[bold red]Some checks failed. Please fix the issues above.[/bold red]")
        sys.exit(1)


@cli.command()
def demo():
    """Run demo scenario for hackathon presentation"""
    console.print("\n[bold cyan]Starting CodeGuardian Demo...[/bold cyan]\n")
    
    console.print(Panel.fit(
        "[yellow]Demo Scenario:[/yellow]\n\n"
        "1. Scanning for public S3 buckets\n"
        "2. Detecting overly permissive IAM policies\n"
        "3. Finding hardcoded secrets\n"
        "4. Analyzing risks with Nova AI\n"
        "5. Autonomous remediation\n"
        "6. Generating compliance report",
        title="CodeGuardian Demo",
        border_style="cyan"
    ))
    
    try:
        config = Config()
        orchestrator = OrchestratorAgent(config)
        
        asyncio.run(orchestrator.run_demo())
        
        console.print("\n[bold green]Demo completed successfully![/bold green]")
        
    except Exception as e:
        console.print(f"[red]Demo error: {str(e)}[/red]")
        logger.error(f"Demo error: {str(e)}", exc_info=True)
        sys.exit(1)


@cli.command()
@click.option('--host', default='127.0.0.1', help='Host to bind the server to')
@click.option('--port', default=8000, help='Port to run the dashboard on')
def dashboard(host, port):
    """Start the CodeGuardian Technical Dashboard Web App"""
    console.print("\n[bold green]Starting CodeGuardian Technical Dashboard...[/bold green]")
    console.print(f"  URL: [bold cyan]http://{host}:{port}[/bold cyan]\n")
    
    # Auto-open browser
    import webbrowser
    url = f"http://{host}:{port}"
    
    try:
        # Import and run backend API
        from dashboard_api import start_server
        # Open browser in a separate thread or call it just before starting uvicorn
        def open_browser():
            import time
            time.sleep(1.0)
            webbrowser.open(url)
            
        import threading
        threading.Thread(target=open_browser, daemon=True).start()
        
        start_server(host=host, port=port)
        
    except KeyboardInterrupt:
        console.print("\n[yellow]Dashboard server stopped by user[/yellow]")
    except Exception as e:
        console.print(f"[red]Dashboard error: {str(e)}[/red]")
        logger.error(f"Dashboard error: {str(e)}", exc_info=True)
        sys.exit(1)


if __name__ == '__main__':
    cli()

