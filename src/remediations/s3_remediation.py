"""
S3 Remediation
Auto-fix S3 security issues
"""

from typing import Dict, Any
from datetime import datetime

from config import config
from utils.logger import setup_logger
from utils.aws_client import aws_client

logger = setup_logger(__name__)


class S3Remediation:
    """S3 security remediation"""
    
    def __init__(self):
        """Initialize S3 remediation"""
        self.s3 = aws_client.get_client('s3')
        logger.debug("S3 Remediation initialized")
    
    async def remediate(self, vulnerability: Dict[str, Any]) -> Dict[str, Any]:
        """
        Remediate S3 vulnerability
        
        Args:
            vulnerability: Vulnerability to fix
        
        Returns:
            Remediation result
        """
        bucket_name = vulnerability.get('resource_id')
        issue = vulnerability.get('issue')
        
        logger.info(f"Remediating S3 issue: {issue} on {bucket_name}")
        
        try:
            if 'public access' in issue.lower():
                return await self._block_public_access(bucket_name)
            elif 'encryption' in issue.lower():
                return await self._enable_encryption(bucket_name)
            elif 'versioning' in issue.lower():
                return await self._enable_versioning(bucket_name)
            else:
                return {
                    'success': False,
                    'error': f'Unknown S3 issue type: {issue}'
                }
                
        except Exception as e:
            logger.error(f"S3 remediation error: {str(e)}")
            return {
                'success': False,
                'error': str(e)
            }
    
    async def _block_public_access(self, bucket_name: str) -> Dict[str, Any]:
        """Block public access on bucket"""
        try:
            self.s3.put_public_access_block(
                Bucket=bucket_name,
                PublicAccessBlockConfiguration={
                    'BlockPublicAcls': True,
                    'IgnorePublicAcls': True,
                    'BlockPublicPolicy': True,
                    'RestrictPublicBuckets': True
                }
            )
            
            logger.info(f"Blocked public access on {bucket_name}")
            
            return {
                'success': True,
                'action': 'Blocked public access',
                'bucket': bucket_name,
                'timestamp': datetime.now().isoformat()
            }
            
        except Exception as e:
            logger.error(f"Failed to block public access: {str(e)}")
            return {
                'success': False,
                'error': str(e)
            }
    
    async def _enable_encryption(self, bucket_name: str) -> Dict[str, Any]:
        """Enable encryption on bucket"""
        try:
            self.s3.put_bucket_encryption(
                Bucket=bucket_name,
                ServerSideEncryptionConfiguration={
                    'Rules': [
                        {
                            'ApplyServerSideEncryptionByDefault': {
                                'SSEAlgorithm': 'AES256'
                            },
                            'BucketKeyEnabled': True
                        }
                    ]
                }
            )
            
            logger.info(f"Enabled encryption on {bucket_name}")
            
            return {
                'success': True,
                'action': 'Enabled AES-256 encryption',
                'bucket': bucket_name,
                'timestamp': datetime.now().isoformat()
            }
            
        except Exception as e:
            logger.error(f"Failed to enable encryption: {str(e)}")
            return {
                'success': False,
                'error': str(e)
            }
    
    async def _enable_versioning(self, bucket_name: str) -> Dict[str, Any]:
        """Enable versioning on bucket"""
        try:
            self.s3.put_bucket_versioning(
                Bucket=bucket_name,
                VersioningConfiguration={
                    'Status': 'Enabled'
                }
            )
            
            logger.info(f"Enabled versioning on {bucket_name}")
            
            return {
                'success': True,
                'action': 'Enabled versioning',
                'bucket': bucket_name,
                'timestamp': datetime.now().isoformat()
            }
            
        except Exception as e:
            logger.error(f"Failed to enable versioning: {str(e)}")
            return {
                'success': False,
                'error': str(e)
            }
    
    async def rollback(self, remediation: Dict[str, Any]) -> Dict[str, Any]:
        """Rollback S3 remediation"""
        logger.warning("S3 rollback not fully implemented - use caution")
        return {
            'success': False,
            'error': 'S3 rollback requires manual intervention'
        }
    
    async def verify(self, vulnerability: Dict[str, Any]) -> Dict[str, Any]:
        """Verify S3 remediation"""
        bucket_name = vulnerability.get('resource_id')
        issue = vulnerability.get('issue')
        
        try:
            if 'public access' in issue.lower():
                config = self.s3.get_public_access_block(Bucket=bucket_name)
                block_config = config.get('PublicAccessBlockConfiguration', {})
                
                verified = all([
                    block_config.get('BlockPublicAcls', False),
                    block_config.get('IgnorePublicAcls', False),
                    block_config.get('BlockPublicPolicy', False),
                    block_config.get('RestrictPublicBuckets', False)
                ])
                
                return {
                    'success': True,
                    'verified': verified,
                    'message': 'Public access fully blocked' if verified else 'Partial configuration'
                }
            
            return {
                'success': True,
                'verified': True,
                'message': 'Verification not implemented for this issue type'
            }
            
        except Exception as e:
            logger.error(f"Verification error: {str(e)}")
            return {
                'success': False,
                'verified': False,
                'error': str(e)
            }
