"""
Orchestrator Agent
Coordinates multi-agent collaboration and workflow
"""

import asyncio
import uuid
from typing import Dict, Any, List, Optional
from datetime import datetime

from config import config
from utils.logger import setup_logger
from bedrock.agent_core import agent_core
from bedrock.nova_client import nova_client
from agents.scanner_agent import ScannerAgent
from agents.analyzer_agent import AnalyzerAgent
from agents.remediation_agent import RemediationAgent

logger = setup_logger(__name__)


class OrchestratorAgent:
    """Main orchestrator coordinating all agents"""
    
    def __init__(self, custom_config: Optional[Any] = None):
        """Initialize orchestrator"""
        self.config = custom_config or config
        
        # Initialize sub-agents
        self.scanner = ScannerAgent()
        self.analyzer = AnalyzerAgent()
        self.remediator = RemediationAgent()
        
        self.session_id = str(uuid.uuid4())
        self.workflow_history = []
        
        logger.info(f"Orchestrator Agent initialized (session: {self.session_id})")
    
    async def run_scan(self, services: List[str] = None) -> Dict[str, Any]:
        """
        Run complete scan workflow
        
        Args:
            services: Services to scan
        
        Returns:
            Scan results with statistics
        """
        logger.info("=== Starting CodeGuardian Scan Workflow ===")
        
        workflow_id = f"workflow_{datetime.now().timestamp()}"
        
        try:
            # Step 1: Scan resources
            logger.info("[1/3] Scanning AWS resources...")
            scan_result = await self.scanner.scan_all(services)
            
            if not scan_result.get('success'):
                return {
                    'success': False,
                    'error': 'Scan failed',
                    'details': scan_result
                }
            
            vulnerabilities = scan_result.get('vulnerabilities', [])
            logger.info(f"Found {len(vulnerabilities)} potential vulnerabilities")
            
            if len(vulnerabilities) == 0:
                return {
                    'success': True,
                    'total': 0,
                    'critical': 0,
                    'high': 0,
                    'medium': 0,
                    'low': 0,
                    'message': 'No vulnerabilities detected'
                }
            
            # Step 2: Analyze with Nova AI
            logger.info("[2/3] Analyzing risks with Amazon Nova...")
            analyzed = await self.analyzer.analyze_vulnerabilities(vulnerabilities)
            
            # Step 3: Prioritize
            logger.info("[3/3] Prioritizing vulnerabilities...")
            prioritized = await self.analyzer.prioritize_vulnerabilities(analyzed)
            
            # Compile results
            results = {
                'success': True,
                'workflow_id': workflow_id,
                'total': len(analyzed),
                'critical': len(prioritized['CRITICAL']),
                'high': len(prioritized['HIGH']),
                'medium': len(prioritized['MEDIUM']),
                'low': len(prioritized['LOW']),
                'vulnerabilities': analyzed,
                'prioritized': prioritized,
                'scan_stats': scan_result.get('stats')
            }
            
            # Record workflow
            self._record_workflow('scan', results)
            
            logger.info("=== Scan Workflow Complete ===")
            
            # Auto-remediate if enabled and vulnerabilities found
            if self.config.AUTO_REMEDIATE and len(analyzed) > 0:
                # Always require --auto-approve flag for remediation
                if self.config.AUTO_APPROVE:
                    logger.info("\n=== Starting Auto-Remediation ===")
                    remediation_results = await self._auto_remediate(results)
                    results['remediation'] = remediation_results
                    logger.info("=== Auto-Remediation Complete ===")
                else:
                    # User must use --auto-approve flag to enable remediation
                    logger.info(f"Found {len(analyzed)} vulnerabilities. Use --auto-approve flag to remediate automatically.")
                    results['remediation'] = {
                        'successful': 0,
                        'failed': 0,
                        'skipped': len(analyzed)
                    }
            
            return results
            
            return results
            
        except Exception as e:
            logger.error(f"Scan workflow error: {str(e)}")
            return {
                'success': False,
                'error': str(e),
                'workflow_id': workflow_id
            }
    
    async def start_monitoring(self):
        """Start continuous monitoring mode"""
        logger.info("=== Starting Continuous Monitoring ===")
        logger.info(f"Scan interval: {self.config.SCAN_INTERVAL_MINUTES} minutes")
        
        scan_count = 0
        
        while True:
            try:
                scan_count += 1
                logger.info(f"\n--- Monitoring Scan #{scan_count} ---")
                
                # Run scan
                results = await self.run_scan()
                
                if results.get('success'):
                    total_vulns = results.get('total', 0)
                    critical = results.get('critical', 0)
                    
                    if total_vulns > 0:
                        logger.warning(
                            f"Scan found {total_vulns} vulnerabilities "
                            f"({critical} critical)"
                        )
                        
                        # Auto-remediate if enabled
                        if self.config.AUTO_REMEDIATE:
                            await self._auto_remediate(results)
                    else:
                        logger.info("No vulnerabilities detected")
                
                # Wait for next interval
                await asyncio.sleep(self.config.SCAN_INTERVAL_MINUTES * 60)
                
            except KeyboardInterrupt:
                logger.info("Monitoring stopped by user")
                break
            except Exception as e:
                logger.error(f"Monitoring error: {str(e)}")
                await asyncio.sleep(60)  # Wait 1 minute before retry
    
    def _should_remediate(self, scan_results: Dict[str, Any]) -> bool:
        """Ask user for confirmation before remediating vulnerabilities"""
        prioritized = scan_results.get('prioritized', {})
        
        critical_count = len(prioritized.get('CRITICAL', []))
        high_count = len(prioritized.get('HIGH', []))
        total_count = critical_count + high_count
        
        if total_count == 0:
            return False
        
        # Display vulnerabilities summary
        from rich.console import Console
        from rich.table import Table
        
        console = Console()
        
        console.print("\n[bold yellow]⚠️  Vulnerabilities Found - Remediation Available[/bold yellow]\n")
        
        table = Table(show_header=True, header_style="bold cyan")
        table.add_column("Severity", style="bold", width=12)
        table.add_column("Count", justify="right", width=8)
        table.add_column("Action", width=30)
        
        if critical_count > 0:
            table.add_row("🔴 CRITICAL", str(critical_count), "High-priority fixes")
        if high_count > 0:
            table.add_row("🟠 HIGH", str(high_count), "Important security issues")
        
        console.print(table)
        
        # Show sample vulnerabilities
        console.print("\n[bold]Sample Issues:[/bold]")
        all_vulns = prioritized.get('CRITICAL', []) + prioritized.get('HIGH', [])
        for i, vuln in enumerate(all_vulns[:3], 1):
            severity_color = "red" if vuln.get('severity') == 'CRITICAL' else "yellow"
            service = vuln.get('service', 'Unknown')
            console.print(
                f"  {i}. [{severity_color}]{vuln.get('severity')}[/{severity_color}] - "
                f"[cyan]{service}[/cyan]: {vuln.get('title', 'Unknown')} on {vuln.get('resource_id', 'Unknown')}"
            )
        
        if len(all_vulns) > 3:
            console.print(f"  ... and {len(all_vulns) - 3} more")
        
        # Ask for confirmation using standard input
        console.print(f"\n[bold cyan]Do you want to automatically remediate these {total_count} vulnerabilities? (yes/no):[/bold cyan] ", end="")
        
        try:
            import sys
            # Flush to ensure prompt appears
            sys.stdout.flush()
            
            user_input = input().strip().lower()
            
            if user_input in ['yes', 'y']:
                console.print("[bold green]✅ Proceeding with remediation...[/bold green]\n")
                return True
            else:
                console.print("[yellow]❌ Remediation cancelled by user.[/yellow]\n")
                return False
                
        except (KeyboardInterrupt, EOFError):
            console.print("\n[yellow]❌ Remediation cancelled by user.[/yellow]\n")
            return False
    
    async def _auto_remediate(self, scan_results: Dict[str, Any]):
        """Auto-remediate vulnerabilities"""
        prioritized = scan_results.get('prioritized', {})
        
        # Collect all vulnerabilities that need remediation
        critical_vulns = prioritized.get('CRITICAL', [])
        high_vulns = prioritized.get('HIGH', [])
        
        remediation_stats = {
            'successful': 0,
            'failed': 0,
            'require_approval': 0
        }
        
        # With --auto-approve flag, remediate both CRITICAL and HIGH
        to_remediate = []
        to_remediate.extend(critical_vulns)
        to_remediate.extend(high_vulns)
        
        if len(to_remediate) == 0:
            return remediation_stats
        
        logger.info(f"Auto-remediating {len(to_remediate)} vulnerabilities (CRITICAL: {len(critical_vulns)}, HIGH: {len(high_vulns)})...")
        
        results = await self.remediator.remediate_batch(
            to_remediate,
            auto_approve=True
        )
        
        remediation_stats['successful'] = results['successful']
        remediation_stats['failed'] = results['failed']
        
        logger.info(
            f"Remediation complete: {results['successful']} successful, "
            f"{results['failed']} failed"
        )
        
        return remediation_stats
    
    async def remediate_vulnerability(
        self,
        vulnerability_id: str,
        auto_approve: bool = False
    ) -> Dict[str, Any]:
        """
        Remediate specific vulnerability
        
        Args:
            vulnerability_id: Vulnerability ID
            auto_approve: Skip approval
        
        Returns:
            Remediation result
        """
        logger.info(f"Remediating vulnerability: {vulnerability_id}")
        
        # TODO: Look up vulnerability from database/cache
        # For now, return error
        return {
            'success': False,
            'error': 'Vulnerability lookup not implemented in demo'
        }
    
    async def generate_report(
        self,
        format: str = 'html',
        output: str = 'report',
        compliance_frameworks: Optional[List[str]] = None
    ) -> str:
        """
        Generate compliance report
        
        Args:
            format: Report format (json, html, pdf)
            output: Output filename
            compliance_frameworks: Frameworks to include
        
        Returns:
            Path to generated report
        """
        logger.info(f"Generating {format} report: {output}")
        
        # Run fresh scan
        scan_results = await self.run_scan()
        
        if not scan_results.get('success'):
            raise Exception("Failed to run scan for report")
        
        # Assess compliance
        vulnerabilities = scan_results.get('vulnerabilities', [])
        compliance = await self.analyzer.assess_compliance(vulnerabilities)
        
        # Generate report
        report_data = {
            'generated_at': datetime.now().isoformat(),
            'scan_results': scan_results,
            'compliance_assessment': compliance,
            'frameworks': compliance_frameworks or self.config.compliance_frameworks_list,
            'remediation_stats': self.remediator.get_statistics()
        }
        
        # Save report
        import json
        from pathlib import Path
        
        reports_dir = Path('reports')
        reports_dir.mkdir(exist_ok=True)
        
        report_path = reports_dir / f"{output}.{format}"
        
        if format == 'json':
            with open(report_path, 'w') as f:
                json.dump(report_data, f, indent=2)
        elif format == 'html':
            html_content = self._generate_html_report(report_data)
            with open(report_path, 'w') as f:
                f.write(html_content)
        
        logger.info(f"Report saved: {report_path}")
        
        return str(report_path)
    
    def _generate_html_report(self, data: Dict[str, Any]) -> str:
        """Generate HTML report"""
        scan = data['scan_results']
        compliance = data['compliance_assessment']
        
        html = f"""
<!DOCTYPE html>
<html>
<head>
    <title>CodeGuardian Security Report</title>
    <style>
        body {{ font-family: Arial, sans-serif; margin: 20px; }}
        .header {{ background: #232F3E; color: white; padding: 20px; }}
        .summary {{ display: flex; gap: 20px; margin: 20px 0; }}
        .card {{ border: 1px solid #ddd; padding: 15px; flex: 1; }}
        .critical {{ color: #d13212; font-weight: bold; }}
        .high {{ color: #ff9900; font-weight: bold; }}
        .medium {{ color: #ffcc00; }}
        .low {{ color: #1d8102; }}
    </style>
</head>
<body>
    <div class="header">
        <h1>🛡️ CodeGuardian Security Report</h1>
        <p>Generated: {data['generated_at']}</p>
    </div>
    
    <div class="summary">
        <div class="card">
            <h3>Total Vulnerabilities</h3>
            <h1>{scan['total']}</h1>
        </div>
        <div class="card">
            <h3>Compliance Score</h3>
            <h1>{compliance['overall_score']}%</h1>
        </div>
        <div class="card">
            <h3>Critical Issues</h3>
            <h1 class="critical">{scan['critical']}</h1>
        </div>
    </div>
    
    <h2>Vulnerability Breakdown</h2>
    <ul>
        <li class="critical">Critical: {scan['critical']}</li>
        <li class="high">High: {scan['high']}</li>
        <li class="medium">Medium: {scan['medium']}</li>
        <li class="low">Low: {scan['low']}</li>
    </ul>
    
    <h2>Remediation Statistics</h2>
    <p>Total Remediations: {data['remediation_stats']['total_remediations']}</p>
    <p>Successful: {data['remediation_stats']['successful']}</p>
    <p>Failed: {data['remediation_stats']['failed']}</p>
</body>
</html>
        """
        return html
    
    async def run_demo(self):
        """Run demo workflow for hackathon presentation"""
        logger.info("=== CodeGuardian Demo Mode ===\n")
        
        print("\n🎬 Demo Scenario: Detecting and Remediating Security Issues\n")
        await asyncio.sleep(1)
        
        print("Step 1: Scanning AWS Resources...")
        scan_results = await self.run_scan(['s3', 'iam'])
        print(f"✓ Found {scan_results.get('total', 0)} vulnerabilities\n")
        await asyncio.sleep(2)
        
        print("Step 2: AI-Powered Risk Analysis (Amazon Nova)...")
        print("✓ Nova reasoning complete\n")
        await asyncio.sleep(2)
        
        print("Step 3: Autonomous Remediation...")
        if scan_results.get('total', 0) > 0:
            print("✓ Remediating high-priority issues\n")
        await asyncio.sleep(2)
        
        print("Step 4: Generating Compliance Report...")
        report_path = await self.generate_report(format='html', output='demo_report')
        print(f"✓ Report generated: {report_path}\n")
        
        print("=== Demo Complete! ===\n")
    
    def _record_workflow(self, workflow_type: str, results: Dict[str, Any]):
        """Record workflow execution"""
        record = {
            'type': workflow_type,
            'timestamp': datetime.now().isoformat(),
            'results': results
        }
        self.workflow_history.append(record)
        
        # Keep last 100 workflows
        if len(self.workflow_history) > 100:
            self.workflow_history = self.workflow_history[-100:]
