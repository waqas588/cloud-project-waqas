"""
Analyzer Agent
Uses Amazon Nova to analyze vulnerabilities and assess risk
"""

import asyncio
from typing import Dict, Any, List

from config import config
from utils.logger import setup_logger
from bedrock.nova_client import nova_client

logger = setup_logger(__name__)


class AnalyzerAgent:
    """Agent responsible for analyzing vulnerabilities using AI"""
    
    def __init__(self):
        """Initialize analyzer agent"""
        self.nova = nova_client
        logger.info("Analyzer Agent initialized with Nova reasoning")
    
    async def analyze_vulnerabilities(
        self,
        vulnerabilities: List[Dict[str, Any]]
    ) -> List[Dict[str, Any]]:
        """
        Analyze list of vulnerabilities using Nova
        
        Args:
            vulnerabilities: List of detected vulnerabilities
        
        Returns:
            Enhanced vulnerabilities with risk analysis
        """
        logger.info(f"Analyzing {len(vulnerabilities)} vulnerabilities with Nova AI")
        
        # Analyze vulnerabilities in parallel (with rate limiting)
        analyzed = []
        batch_size = 5  # Process 5 at a time to avoid rate limits
        
        for i in range(0, len(vulnerabilities), batch_size):
            batch = vulnerabilities[i:i + batch_size]
            
            tasks = [
                self._analyze_single(vuln)
                for vuln in batch
            ]
            
            results = await asyncio.gather(*tasks, return_exceptions=True)
            
            for result in results:
                if isinstance(result, Exception):
                    logger.error(f"Analysis error: {str(result)}")
                    continue
                analyzed.append(result)
            
            # Small delay between batches
            if i + batch_size < len(vulnerabilities):
                await asyncio.sleep(1)
        
        # Sort by risk score (highest first)
        analyzed.sort(key=lambda x: x.get('risk_score', 0), reverse=True)
        
        logger.info(f"Analysis complete: {len(analyzed)} vulnerabilities analyzed")
        
        return analyzed
    
    async def _analyze_single(
        self,
        vulnerability: Dict[str, Any]
    ) -> Dict[str, Any]:
        """
        Analyze single vulnerability
        
        Args:
            vulnerability: Vulnerability details
        
        Returns:
            Enhanced vulnerability with risk analysis
        """
        try:
            # Use Nova to analyze risk
            analysis = await self.nova.analyze_security_risk(vulnerability)
            
            if not analysis.get('success'):
                logger.warning(f"Failed to analyze {vulnerability.get('id')}")
                # Provide default analysis
                analysis = {
                    'risk_score': 5.0,
                    'severity': 'MEDIUM',
                    'impact': 'Unable to perform detailed analysis',
                    'remediation_steps': [],
                    'priority': 'MEDIUM'
                }
            
            # Enhance vulnerability with analysis
            enhanced = {
                **vulnerability,
                'risk_score': analysis.get('risk_score', 5.0),
                'severity': analysis.get('severity', 'MEDIUM'),
                'impact_assessment': analysis.get('impact', ''),
                'remediation_steps': analysis.get('remediation_steps', []),
                'priority': analysis.get('priority', 'MEDIUM'),
                'ai_reasoning': analysis.get('reasoning', ''),
                'analyzed_at': vulnerability.get('detected_at')
            }
            
            logger.debug(
                f"Analyzed {vulnerability.get('id')}: "
                f"Risk={enhanced['risk_score']}, Severity={enhanced['severity']}"
            )
            
            return enhanced
            
        except Exception as e:
            logger.error(f"Analysis error for {vulnerability.get('id')}: {str(e)}")
            return {
                **vulnerability,
                'risk_score': 5.0,
                'severity': 'MEDIUM',
                'analysis_error': str(e)
            }
    
    async def prioritize_vulnerabilities(
        self,
        vulnerabilities: List[Dict[str, Any]]
    ) -> Dict[str, List[Dict[str, Any]]]:
        """
        Prioritize vulnerabilities by severity
        
        Args:
            vulnerabilities: Analyzed vulnerabilities
        
        Returns:
            Vulnerabilities grouped by severity
        """
        prioritized = {
            'CRITICAL': [],
            'HIGH': [],
            'MEDIUM': [],
            'LOW': [],
            'INFO': []
        }
        
        for vuln in vulnerabilities:
            severity = vuln.get('severity', 'MEDIUM')
            prioritized[severity].append(vuln)
        
        logger.info(
            f"Prioritization: "
            f"Critical={len(prioritized['CRITICAL'])}, "
            f"High={len(prioritized['HIGH'])}, "
            f"Medium={len(prioritized['MEDIUM'])}, "
            f"Low={len(prioritized['LOW'])}"
        )
        
        return prioritized
    
    async def generate_remediation_plan(
        self,
        vulnerability: Dict[str, Any]
    ) -> Dict[str, Any]:
        """
        Generate detailed remediation plan using Nova
        
        Args:
            vulnerability: Analyzed vulnerability
        
        Returns:
            Detailed remediation plan
        """
        logger.info(f"Generating remediation plan for {vulnerability.get('id')}")
        
        try:
            risk_analysis = {
                'risk_score': vulnerability.get('risk_score'),
                'severity': vulnerability.get('severity'),
                'impact': vulnerability.get('impact_assessment')
            }
            
            plan = await self.nova.generate_remediation_plan(
                vulnerability,
                risk_analysis
            )
            
            if plan.get('success'):
                logger.debug(f"Remediation plan generated with {len(plan.get('actions', []))} actions")
                return plan
            else:
                logger.warning(f"Failed to generate plan: {plan.get('error')}")
                return {
                    'success': False,
                    'error': plan.get('error')
                }
                
        except Exception as e:
            logger.error(f"Plan generation error: {str(e)}")
            return {
                'success': False,
                'error': str(e)
            }
    
    async def assess_compliance(
        self,
        vulnerabilities: List[Dict[str, Any]]
    ) -> Dict[str, Any]:
        """
        Assess compliance status based on vulnerabilities
        
        Args:
            vulnerabilities: List of vulnerabilities
        
        Returns:
            Compliance assessment
        """
        frameworks = config.compliance_frameworks_list
        
        compliance = {
            'overall_score': 0,
            'frameworks': {},
            'critical_violations': 0,
            'recommendations': []
        }
        
        # Count critical violations
        critical_count = sum(
            1 for v in vulnerabilities
            if v.get('severity') == 'CRITICAL'
        )
        
        compliance['critical_violations'] = critical_count
        
        # Calculate score (100 - number of violations)
        total_vulns = len(vulnerabilities)
        compliance['overall_score'] = max(0, 100 - (total_vulns * 2))
        
        # Framework-specific assessment
        for framework in frameworks:
            compliance['frameworks'][framework] = {
                'compliant': critical_count == 0,
                'violations': total_vulns,
                'score': compliance['overall_score']
            }
        
        logger.info(f"Compliance assessment: Score={compliance['overall_score']}")
        
        return compliance
