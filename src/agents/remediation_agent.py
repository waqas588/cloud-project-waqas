"""
Remediation Agent
Autonomously fixes security vulnerabilities
"""

import asyncio
from typing import Dict, Any, List
from datetime import datetime

from config import config
from utils.logger import setup_logger
from utils.aws_client import aws_client
from remediations.s3_remediation import S3Remediation
from remediations.iam_remediation import IAMRemediation
from remediations.secrets_remediation import SecretsRemediation

logger = setup_logger(__name__)


class RemediationAgent:
    """Agent responsible for autonomous remediation"""
    
    def __init__(self):
        """Initialize remediation agent"""
        self.s3_remediation = S3Remediation()
        self.iam_remediation = IAMRemediation()
        self.secrets_remediation = SecretsRemediation()
        
        self.remediation_history = []
        
        logger.info("Remediation Agent initialized")
    
    async def remediate(
        self,
        vulnerability: Dict[str, Any],
        auto_approve: bool = False
    ) -> Dict[str, Any]:
        """
        Remediate a vulnerability
        
        Args:
            vulnerability: Vulnerability to remediate
            auto_approve: Skip approval for critical items
        
        Returns:
            Remediation result
        """
        vuln_id = vulnerability.get('id')
        severity = vulnerability.get('severity', 'MEDIUM')
        resource_type = vulnerability.get('resource_type')
        
        logger.info(f"Remediating {vuln_id} ({severity})")
        
        # Check if should auto-remediate
        should_auto = config.should_auto_remediate(severity)
        
        if not should_auto and not auto_approve:
            logger.info(f"Remediation requires approval for {severity} severity")
            return {
                'success': False,
                'requires_approval': True,
                'vulnerability_id': vuln_id,
                'message': f'{severity} vulnerabilities require manual approval'
            }
        
        # Check dry run mode
        if config.DRY_RUN:
            logger.info("DRY RUN MODE: Simulating remediation")
            return await self._simulate_remediation(vulnerability)
        
        # Execute remediation based on resource type
        try:
            if resource_type == 's3':
                result = await self.s3_remediation.remediate(vulnerability)
            elif resource_type == 'iam':
                result = await self.iam_remediation.remediate(vulnerability)
            elif resource_type == 'secret':
                result = await self.secrets_remediation.remediate(vulnerability)
            else:
                return {
                    'success': False,
                    'error': f'Unknown resource type: {resource_type}'
                }
            
            # Record remediation
            if result.get('success'):
                self._record_remediation(vulnerability, result)
                logger.info(f"Successfully remediated {vuln_id}")
            else:
                logger.error(f"Remediation failed for {vuln_id}: {result.get('error')}")
            
            return result
            
        except Exception as e:
            logger.error(f"Remediation error for {vuln_id}: {str(e)}")
            return {
                'success': False,
                'error': str(e),
                'vulnerability_id': vuln_id
            }
    
    async def remediate_batch(
        self,
        vulnerabilities: List[Dict[str, Any]],
        auto_approve: bool = False
    ) -> Dict[str, Any]:
        """
        Remediate multiple vulnerabilities
        
        Args:
            vulnerabilities: List of vulnerabilities
            auto_approve: Skip approval
        
        Returns:
            Batch remediation results
        """
        logger.info(f"Starting batch remediation of {len(vulnerabilities)} vulnerabilities")
        
        results = {
            'total': len(vulnerabilities),
            'successful': 0,
            'failed': 0,
            'requires_approval': 0,
            'details': []
        }
        
        # Remediate in sequence (to avoid race conditions)
        for vuln in vulnerabilities:
            result = await self.remediate(vuln, auto_approve)
            
            results['details'].append({
                'vulnerability_id': vuln.get('id'),
                'result': result
            })
            
            if result.get('success'):
                results['successful'] += 1
            elif result.get('requires_approval'):
                results['requires_approval'] += 1
            else:
                results['failed'] += 1
            
            # Small delay between remediations
            await asyncio.sleep(0.5)
        
        logger.info(
            f"Batch remediation complete: "
            f"{results['successful']} successful, "
            f"{results['failed']} failed, "
            f"{results['requires_approval']} require approval"
        )
        
        return results
    
    async def rollback(
        self,
        remediation_id: str
    ) -> Dict[str, Any]:
        """
        Rollback a remediation action
        
        Args:
            remediation_id: ID of remediation to rollback
        
        Returns:
            Rollback result
        """
        logger.info(f"Rolling back remediation: {remediation_id}")
        
        # Find remediation in history
        remediation = next(
            (r for r in self.remediation_history if r['id'] == remediation_id),
            None
        )
        
        if not remediation:
            return {
                'success': False,
                'error': f'Remediation {remediation_id} not found'
            }
        
        try:
            resource_type = remediation['vulnerability']['resource_type']
            
            if resource_type == 's3':
                result = await self.s3_remediation.rollback(remediation)
            elif resource_type == 'iam':
                result = await self.iam_remediation.rollback(remediation)
            elif resource_type == 'secret':
                result = await self.secrets_remediation.rollback(remediation)
            else:
                return {
                    'success': False,
                    'error': f'Unknown resource type: {resource_type}'
                }
            
            if result.get('success'):
                logger.info(f"Successfully rolled back {remediation_id}")
            
            return result
            
        except Exception as e:
            logger.error(f"Rollback error: {str(e)}")
            return {
                'success': False,
                'error': str(e)
            }
    
    async def verify_remediation(
        self,
        vulnerability: Dict[str, Any]
    ) -> Dict[str, Any]:
        """
        Verify that remediation was successful
        
        Args:
            vulnerability: Remediated vulnerability
        
        Returns:
            Verification result
        """
        logger.info(f"Verifying remediation for {vulnerability.get('id')}")
        
        resource_type = vulnerability.get('resource_type')
        
        try:
            if resource_type == 's3':
                result = await self.s3_remediation.verify(vulnerability)
            elif resource_type == 'iam':
                result = await self.iam_remediation.verify(vulnerability)
            elif resource_type == 'secret':
                result = await self.secrets_remediation.verify(vulnerability)
            else:
                return {
                    'success': False,
                    'error': f'Unknown resource type: {resource_type}'
                }
            
            return result
            
        except Exception as e:
            logger.error(f"Verification error: {str(e)}")
            return {
                'success': False,
                'error': str(e),
                'verified': False
            }
    
    def _record_remediation(
        self,
        vulnerability: Dict[str, Any],
        result: Dict[str, Any]
    ):
        """Record remediation in history"""
        record = {
            'id': f"rem_{datetime.now().timestamp()}",
            'vulnerability': vulnerability,
            'result': result,
            'timestamp': datetime.now().isoformat()
        }
        self.remediation_history.append(record)
        
        # Keep last 1000 records
        if len(self.remediation_history) > 1000:
            self.remediation_history = self.remediation_history[-1000:]
    
    async def _simulate_remediation(
        self,
        vulnerability: Dict[str, Any]
    ) -> Dict[str, Any]:
        """Simulate remediation for dry run"""
        await asyncio.sleep(0.1)  # Simulate work
        
        return {
            'success': True,
            'simulated': True,
            'vulnerability_id': vulnerability.get('id'),
            'action': 'Simulated remediation (DRY RUN)',
            'timestamp': datetime.now().isoformat()
        }
    
    def get_remediation_history(self) -> List[Dict[str, Any]]:
        """Get remediation history"""
        return self.remediation_history
    
    def get_statistics(self) -> Dict[str, Any]:
        """Get remediation statistics"""
        return {
            'total_remediations': len(self.remediation_history),
            'successful': sum(
                1 for r in self.remediation_history
                if r['result'].get('success')
            ),
            'failed': sum(
                1 for r in self.remediation_history
                if not r['result'].get('success')
            )
        }
