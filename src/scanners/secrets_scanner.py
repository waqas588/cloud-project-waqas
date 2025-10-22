"""
Secrets Scanner
Detects exposed secrets and credentials
"""

from typing import Dict, Any, List
from datetime import datetime, timedelta
import uuid

from config import config
from utils.logger import setup_logger
from utils.aws_client import aws_client

logger = setup_logger(__name__)


class SecretsScanner:
    """Scanner for exposed secrets"""
    
    def __init__(self):
        """Initialize secrets scanner"""
        self.secrets_manager = aws_client.get_client('secretsmanager')
        logger.debug("Secrets Scanner initialized")
    
    async def scan(self) -> Dict[str, Any]:
        """
        Scan for secrets issues
        
        Returns:
            Scan results with vulnerabilities
        """
        logger.info("Scanning secrets...")
        
        vulnerabilities = []
        
        try:
            # List all secrets
            paginator = self.secrets_manager.get_paginator('list_secrets')
            secret_iterator = paginator.paginate()
            
            secret_count = 0
            
            for page in secret_iterator:
                for secret in page['SecretList']:
                    secret_count += 1
                    secret_vulns = await self.scan_secret(secret['Name'])
                    
                    if secret_vulns.get('success'):
                        vulnerabilities.extend(secret_vulns.get('vulnerabilities', []))
            
            logger.info(f"Scanned {secret_count} secrets")
            
            return {
                'success': True,
                'resources_scanned': secret_count,
                'vulnerabilities': vulnerabilities
            }
            
        except Exception as e:
            logger.error(f"Secrets scan error: {str(e)}")
            return {
                'success': False,
                'error': str(e),
                'vulnerabilities': []
            }
    
    async def scan_secret(self, secret_name: str) -> Dict[str, Any]:
        """
        Scan specific secret
        
        Args:
            secret_name: Secret name
        
        Returns:
            Secret vulnerabilities
        """
        vulnerabilities = []
        
        try:
            # Describe secret
            secret = self.secrets_manager.describe_secret(SecretId=secret_name)
            
            # Check 1: Rotation not enabled
            if not secret.get('RotationEnabled', False):
                vulnerabilities.append({
                    'id': f"secret_{secret_name}_{uuid.uuid4().hex[:8]}",
                    'service': 'Secrets Manager',
                    'resource_type': 'secret',
                    'resource_id': secret_name,
                    'issue': 'Automatic rotation not enabled',
                    'details': {
                        'secret_name': secret_name,
                        'secret_arn': secret['ARN'],
                        'recommendation': 'Enable automatic secret rotation'
                    },
                    'detected_at': datetime.now().isoformat()
                })
            
            # Check 2: Old secret (not rotated in 90 days)
            last_changed = secret.get('LastChangedDate')
            if last_changed:
                days_old = (datetime.now(last_changed.tzinfo) - last_changed).days
                if days_old > 90:
                    vulnerabilities.append({
                        'id': f"secret_{secret_name}_{uuid.uuid4().hex[:8]}",
                        'service': 'Secrets Manager',
                        'resource_type': 'secret',
                        'resource_id': secret_name,
                        'issue': f'Secret not rotated in {days_old} days',
                        'details': {
                            'secret_name': secret_name,
                            'secret_arn': secret['ARN'],
                            'last_changed': last_changed.isoformat(),
                            'days_old': days_old,
                            'recommendation': 'Rotate secret immediately'
                        },
                        'detected_at': datetime.now().isoformat()
                    })
            
            # Check 3: No KMS encryption
            if 'KmsKeyId' not in secret:
                vulnerabilities.append({
                    'id': f"secret_{secret_name}_{uuid.uuid4().hex[:8]}",
                    'service': 'Secrets Manager',
                    'resource_type': 'secret',
                    'resource_id': secret_name,
                    'issue': 'Secret not encrypted with customer-managed KMS key',
                    'details': {
                        'secret_name': secret_name,
                        'secret_arn': secret['ARN'],
                        'recommendation': 'Use customer-managed KMS key for encryption'
                    },
                    'detected_at': datetime.now().isoformat()
                })
            
            return {
                'success': True,
                'secret': secret_name,
                'vulnerabilities': vulnerabilities
            }
            
        except Exception as e:
            logger.error(f"Error scanning secret {secret_name}: {str(e)}")
            return {
                'success': False,
                'secret': secret_name,
                'error': str(e),
                'vulnerabilities': []
            }
