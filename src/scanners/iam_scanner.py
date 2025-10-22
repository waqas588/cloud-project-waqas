"""
IAM Policy Scanner
Detects overly permissive policies
"""

from typing import Dict, Any, List
from datetime import datetime
import uuid
import json

from config import config
from utils.logger import setup_logger
from utils.aws_client import aws_client

logger = setup_logger(__name__)


class IAMScanner:
    """Scanner for IAM policy issues"""
    
    def __init__(self):
        """Initialize IAM scanner"""
        self.iam = aws_client.get_client('iam')
        logger.debug("IAM Scanner initialized")
    
    async def scan(self) -> Dict[str, Any]:
        """
        Scan IAM policies
        
        Returns:
            Scan results with vulnerabilities
        """
        logger.info("Scanning IAM policies...")
        
        vulnerabilities = []
        
        try:
            # List all policies
            paginator = self.iam.get_paginator('list_policies')
            policy_iterator = paginator.paginate(Scope='Local')  # Only customer-managed
            
            policy_count = 0
            
            for page in policy_iterator:
                for policy in page['Policies']:
                    policy_count += 1
                    policy_vulns = await self.scan_policy(policy['Arn'])
                    
                    if policy_vulns.get('success'):
                        vulnerabilities.extend(policy_vulns.get('vulnerabilities', []))
            
            logger.info(f"Scanned {policy_count} IAM policies")
            
            return {
                'success': True,
                'resources_scanned': policy_count,
                'vulnerabilities': vulnerabilities
            }
            
        except Exception as e:
            logger.error(f"IAM scan error: {str(e)}")
            return {
                'success': False,
                'error': str(e),
                'vulnerabilities': []
            }
    
    async def scan_policy(self, policy_arn: str) -> Dict[str, Any]:
        """
        Scan specific policy
        
        Args:
            policy_arn: Policy ARN
        
        Returns:
            Policy vulnerabilities
        """
        vulnerabilities = []
        
        try:
            # Get policy
            policy = self.iam.get_policy(PolicyArn=policy_arn)
            policy_data = policy['Policy']
            
            # Get policy version
            version = self.iam.get_policy_version(
                PolicyArn=policy_arn,
                VersionId=policy_data['DefaultVersionId']
            )
            
            document = version['PolicyVersion']['Document']
            
            # Check for overly permissive actions
            if self._check_wildcard_actions(document):
                vulnerabilities.append({
                    'id': f"iam_{policy_data['PolicyName']}_{uuid.uuid4().hex[:8]}",
                    'service': 'IAM',
                    'resource_type': 'iam',
                    'resource_id': policy_arn,
                    'issue': 'Policy contains wildcard (*) actions',
                    'details': {
                        'policy_arn': policy_arn,
                        'policy_name': policy_data['PolicyName'],
                        'recommendation': 'Use specific actions instead of wildcards'
                    },
                    'detected_at': datetime.now().isoformat()
                })
            
            # Check for full admin access
            if self._check_admin_access(document):
                vulnerabilities.append({
                    'id': f"iam_{policy_data['PolicyName']}_{uuid.uuid4().hex[:8]}",
                    'service': 'IAM',
                    'resource_type': 'iam',
                    'resource_id': policy_arn,
                    'issue': 'Policy grants admin access (*:*)',
                    'details': {
                        'policy_arn': policy_arn,
                        'policy_name': policy_data['PolicyName'],
                        'recommendation': 'Apply principle of least privilege'
                    },
                    'detected_at': datetime.now().isoformat()
                })
            
            return {
                'success': True,
                'policy': policy_arn,
                'vulnerabilities': vulnerabilities
            }
            
        except Exception as e:
            logger.error(f"Error scanning policy {policy_arn}: {str(e)}")
            return {
                'success': False,
                'policy': policy_arn,
                'error': str(e),
                'vulnerabilities': []
            }
    
    def _check_wildcard_actions(self, document: Dict[str, Any]) -> bool:
        """Check if policy has wildcard actions"""
        statements = document.get('Statement', [])
        if not isinstance(statements, list):
            statements = [statements]
        
        for statement in statements:
            if statement.get('Effect') == 'Allow':
                actions = statement.get('Action', [])
                if isinstance(actions, str):
                    actions = [actions]
                
                for action in actions:
                    if '*' in action:
                        return True
        
        return False
    
    def _check_admin_access(self, document: Dict[str, Any]) -> bool:
        """Check if policy grants admin access"""
        statements = document.get('Statement', [])
        if not isinstance(statements, list):
            statements = [statements]
        
        for statement in statements:
            if statement.get('Effect') == 'Allow':
                actions = statement.get('Action', [])
                resources = statement.get('Resource', [])
                
                if isinstance(actions, str):
                    actions = [actions]
                if isinstance(resources, str):
                    resources = [resources]
                
                # Check for *:* combination
                if '*' in actions and '*' in resources:
                    return True
        
        return False
