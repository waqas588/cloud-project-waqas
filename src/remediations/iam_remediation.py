"""
IAM Remediation
Auto-fix IAM policy issues
"""

from typing import Dict, Any
from datetime import datetime

from config import config
from utils.logger import setup_logger
from utils.aws_client import aws_client

logger = setup_logger(__name__)


class IAMRemediation:
    """IAM policy remediation"""
    
    def __init__(self):
        """Initialize IAM remediation"""
        self.iam = aws_client.get_client('iam')
        logger.debug("IAM Remediation initialized")
    
    async def remediate(self, vulnerability: Dict[str, Any]) -> Dict[str, Any]:
        """
        Remediate IAM vulnerability
        
        Args:
            vulnerability: Vulnerability to fix
        
        Returns:
            Remediation result
        """
        policy_arn = vulnerability.get('resource_id')
        issue = vulnerability.get('issue')
        
        logger.info(f"IAM remediation for: {issue}")
        
        try:
            # For overly permissive policies, detach them from all entities
            if 'wildcard' in issue.lower() or 'admin access' in issue.lower():
                return await self._detach_overly_permissive_policy(policy_arn, issue)
            else:
                logger.warning(f"Unknown IAM issue type: {issue}")
                return {
                    'success': False,
                    'requires_manual_review': True,
                    'message': f'Unknown issue type requires manual review: {issue}',
                    'policy_arn': policy_arn
                }
                
        except Exception as e:
            logger.error(f"IAM remediation error: {str(e)}")
            return {
                'success': False,
                'error': str(e),
                'policy_arn': policy_arn
            }
    
    async def _detach_overly_permissive_policy(self, policy_arn: str, issue: str) -> Dict[str, Any]:
        """
        Detach overly permissive policy from all entities
        
        Args:
            policy_arn: Policy ARN
            issue: Issue description
        
        Returns:
            Remediation result
        """
        detached_from = []
        
        try:
            # Get all entities attached to this policy
            entities = self.iam.list_entities_for_policy(PolicyArn=policy_arn)
            
            # Detach from users
            for user in entities.get('PolicyUsers', []):
                user_name = user['UserName']
                self.iam.detach_user_policy(
                    UserName=user_name,
                    PolicyArn=policy_arn
                )
                detached_from.append(f"User: {user_name}")
                logger.info(f"Detached policy from user: {user_name}")
            
            # Detach from groups
            for group in entities.get('PolicyGroups', []):
                group_name = group['GroupName']
                self.iam.detach_group_policy(
                    GroupName=group_name,
                    PolicyArn=policy_arn
                )
                detached_from.append(f"Group: {group_name}")
                logger.info(f"Detached policy from group: {group_name}")
            
            # Detach from roles
            for role in entities.get('PolicyRoles', []):
                role_name = role['RoleName']
                self.iam.detach_role_policy(
                    RoleName=role_name,
                    PolicyArn=policy_arn
                )
                detached_from.append(f"Role: {role_name}")
                logger.info(f"Detached policy from role: {role_name}")
            
            if len(detached_from) == 0:
                logger.info(f"Policy {policy_arn} was not attached to any entities")
                return {
                    'success': True,
                    'action': 'no_action_needed',
                    'message': 'Policy not attached to any entities',
                    'policy_arn': policy_arn
                }
            
            logger.info(f"Successfully detached policy from {len(detached_from)} entities")
            
            return {
                'success': True,
                'action': 'detached_policy',
                'message': f"Detached overly permissive policy from {len(detached_from)} entities",
                'policy_arn': policy_arn,
                'detached_from': detached_from,
                'recommendation': 'Review and create a least-privilege policy, then delete this policy'
            }
            
        except Exception as e:
            logger.error(f"Failed to detach policy {policy_arn}: {str(e)}")
            return {
                'success': False,
                'error': str(e),
                'policy_arn': policy_arn
            }
    
    async def rollback(self, remediation: Dict[str, Any]) -> Dict[str, Any]:
        """Rollback IAM remediation"""
        return {
            'success': False,
            'error': 'IAM rollback requires manual intervention'
        }
    
    async def verify(self, vulnerability: Dict[str, Any]) -> Dict[str, Any]:
        """Verify IAM remediation"""
        return {
            'success': True,
            'verified': False,
            'message': 'Manual verification required'
        }
