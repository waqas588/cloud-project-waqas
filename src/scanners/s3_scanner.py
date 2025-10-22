"""
S3 Bucket Security Scanner
Detects public buckets, missing encryption, etc.
"""

from typing import Dict, Any, List, Optional
from datetime import datetime
import uuid

from botocore.exceptions import ClientError, EndpointConnectionError, NoCredentialsError

from config import config
from utils.logger import setup_logger
from utils.aws_client import aws_client
from utils.exceptions import ScannerError, AWSClientError, ValidationError
from utils.validators import Validator

logger = setup_logger(__name__)


class S3Scanner:
    """Scanner for S3 bucket security issues"""
    
    def __init__(self):
        """Initialize S3 scanner"""
        try:
            self.s3 = aws_client.get_client('s3')
            logger.debug("S3 Scanner initialized")
        except Exception as e:
            raise ScannerError(f"Failed to initialize S3 scanner: {str(e)}") from e
    
    async def scan(self, max_buckets: Optional[int] = None) -> Dict[str, Any]:
        """
        Scan all S3 buckets
        
        Args:
            max_buckets: Maximum number of buckets to scan (None for all)
        
        Returns:
            Scan results with vulnerabilities
            
        Raises:
            ScannerError: If scan fails critically
        """
        logger.info("Scanning S3 buckets...")
        
        vulnerabilities = []
        errors = []
        buckets_scanned = 0
        
        try:
            # List all buckets with retry
            response = aws_client.execute_with_retry(
                self.s3.list_buckets,
                max_retries=3
            )
            
            buckets = response.get('Buckets', [])
            
            if not buckets:
                logger.info("No S3 buckets found")
                return {
                    'success': True,
                    'resources_scanned': 0,
                    'vulnerabilities': [],
                    'errors': []
                }
            
            # Apply max bucket limit if specified
            if max_buckets:
                buckets = buckets[:max_buckets]
                logger.info(f"Limiting scan to {max_buckets} buckets")
            
            logger.info(f"Found {len(buckets)} S3 buckets to scan")
            
            # Scan each bucket
            for bucket in buckets:
                bucket_name = bucket.get('Name')
                
                if not bucket_name:
                    logger.warning("Skipping bucket with missing name")
                    continue
                
                try:
                    bucket_vulns = await self.scan_bucket(bucket_name)
                    
                    if bucket_vulns.get('success'):
                        vulnerabilities.extend(bucket_vulns.get('vulnerabilities', []))
                        buckets_scanned += 1
                    else:
                        # Log bucket-specific error but continue
                        error_msg = bucket_vulns.get('error', 'Unknown error')
                        errors.append({
                            'bucket': bucket_name,
                            'error': error_msg
                        })
                        logger.warning(f"Failed to scan bucket {bucket_name}: {error_msg}")
                
                except Exception as e:
                    # Don't let one bucket failure stop entire scan
                    error_msg = str(e)
                    errors.append({
                        'bucket': bucket_name,
                        'error': error_msg
                    })
                    logger.error(f"Unexpected error scanning {bucket_name}: {error_msg}")
            
            logger.info(f"S3 scan complete: {buckets_scanned} buckets scanned, "
                       f"{len(vulnerabilities)} vulnerabilities found")
            
            return {
                'success': True,
                'resources_scanned': buckets_scanned,
                'vulnerabilities': vulnerabilities,
                'errors': errors if errors else []
            }
        
        except NoCredentialsError as e:
            raise ScannerError("AWS credentials not configured") from e
        
        except EndpointConnectionError as e:
            raise ScannerError("Cannot connect to AWS S3 service") from e
        
        except ClientError as e:
            error_code = e.response.get('Error', {}).get('Code', 'Unknown')
            error_msg = e.response.get('Error', {}).get('Message', str(e))
            
            if error_code == 'AccessDenied':
                raise ScannerError(
                    "Access denied: Missing s3:ListAllMyBuckets permission"
                ) from e
            
            raise ScannerError(f"AWS S3 error ({error_code}): {error_msg}") from e
        
        except Exception as e:
            logger.error(f"S3 scan failed: {str(e)}")
            raise ScannerError(f"S3 scan failed: {str(e)}") from e
    
    async def scan_bucket(self, bucket_name: str) -> Dict[str, Any]:
        """
        Scan specific bucket for security issues
        
        Args:
            bucket_name: Bucket name to scan
        
        Returns:
            Bucket vulnerabilities
            
        Raises:
            ValidationError: If bucket name is invalid
        """
        vulnerabilities = []
        
        # Validate bucket name
        try:
            bucket_name = Validator.validate_s3_bucket_name(bucket_name)
        except ValidationError as e:
            logger.error(f"Invalid bucket name: {str(e)}")
            return {
                'success': False,
                'bucket': bucket_name,
                'error': str(e),
                'vulnerabilities': []
            }
        
        logger.debug(f"Scanning bucket: {bucket_name}")
        
        try:
            # Check 1: Public access configuration
            vulnerabilities.extend(self._check_public_access(bucket_name))
            
            # Check 2: Encryption
            vulnerabilities.extend(self._check_encryption(bucket_name))
            
            # Check 3: Versioning
            vulnerabilities.extend(self._check_versioning(bucket_name))
            
            logger.debug(f"Bucket {bucket_name}: {len(vulnerabilities)} issues found")
            
            return {
                'success': True,
                'bucket': bucket_name,
                'vulnerabilities': vulnerabilities
            }
        
        except ClientError as e:
            error_code = e.response.get('Error', {}).get('Code', 'Unknown')
            error_msg = e.response.get('Error', {}).get('Message', str(e))
            
            if error_code == 'NoSuchBucket':
                logger.warning(f"Bucket {bucket_name} no longer exists")
                return {
                    'success': False,
                    'bucket': bucket_name,
                    'error': 'Bucket does not exist',
                    'vulnerabilities': []
                }
            
            if error_code == 'AccessDenied':
                logger.warning(f"Access denied for bucket {bucket_name}")
                return {
                    'success': False,
                    'bucket': bucket_name,
                    'error': 'Access denied - missing permissions',
                    'vulnerabilities': []
                }
            
            logger.error(f"AWS error scanning {bucket_name}: {error_code} - {error_msg}")
            return {
                'success': False,
                'bucket': bucket_name,
                'error': f"{error_code}: {error_msg}",
                'vulnerabilities': []
            }
        
        except Exception as e:
            logger.error(f"Unexpected error scanning bucket {bucket_name}: {str(e)}")
            return {
                'success': False,
                'bucket': bucket_name,
                'error': str(e),
                'vulnerabilities': []
            }
    
    def _check_public_access(self, bucket_name: str) -> List[Dict[str, Any]]:
        """Check bucket public access configuration"""
        vulnerabilities = []
        
        try:
            response = aws_client.execute_with_retry(
                self.s3.get_public_access_block,
                Bucket=bucket_name,
                max_retries=2
            )
            
            config_data = response.get('PublicAccessBlockConfiguration', {})
            
            # All 4 settings should be True for maximum security
            if not all([
                config_data.get('BlockPublicAcls', False),
                config_data.get('IgnorePublicAcls', False),
                config_data.get('BlockPublicPolicy', False),
                config_data.get('RestrictPublicBuckets', False)
            ]):
                vulnerabilities.append({
                    'id': f"s3_{bucket_name}_public_{uuid.uuid4().hex[:8]}",
                    'service': 'S3',
                    'resource_type': 's3',
                    'resource_id': bucket_name,
                    'issue': 'Public access not fully blocked',
                    'details': {
                        'bucket': bucket_name,
                        'public_access_config': config_data,
                        'recommendation': 'Enable all 4 public access block settings'
                    },
                    'detected_at': datetime.now().isoformat()
                })
        
        except ClientError as e:
            error_code = e.response.get('Error', {}).get('Code')
            
            if error_code == 'NoSuchPublicAccessBlockConfiguration':
                # No public access block configured = high risk
                vulnerabilities.append({
                    'id': f"s3_{bucket_name}_nopab_{uuid.uuid4().hex[:8]}",
                    'service': 'S3',
                    'resource_type': 's3',
                    'resource_id': bucket_name,
                    'issue': 'No public access block configuration',
                    'details': {
                        'bucket': bucket_name,
                        'recommendation': 'Enable public access block with all 4 settings'
                    },
                    'detected_at': datetime.now().isoformat()
                })
            else:
                # Re-raise other ClientErrors
                raise
        
        return vulnerabilities
    
    def _check_encryption(self, bucket_name: str) -> List[Dict[str, Any]]:
        """Check bucket encryption configuration"""
        vulnerabilities = []
        
        try:
            aws_client.execute_with_retry(
                self.s3.get_bucket_encryption,
                Bucket=bucket_name,
                max_retries=2
            )
            # If we get here, encryption is enabled (good)
        
        except ClientError as e:
            error_code = e.response.get('Error', {}).get('Code')
            
            if error_code == 'ServerSideEncryptionConfigurationNotFoundError':
                # No encryption = vulnerability
                vulnerabilities.append({
                    'id': f"s3_{bucket_name}_encrypt_{uuid.uuid4().hex[:8]}",
                    'service': 'S3',
                    'resource_type': 's3',
                    'resource_id': bucket_name,
                    'issue': 'Server-side encryption not enabled',
                    'details': {
                        'bucket': bucket_name,
                        'recommendation': 'Enable AES-256 or AWS KMS encryption'
                    },
                    'detected_at': datetime.now().isoformat()
                })
            else:
                # Re-raise other ClientErrors
                raise
        
        return vulnerabilities
    
    def _check_versioning(self, bucket_name: str) -> List[Dict[str, Any]]:
        """Check bucket versioning configuration"""
        vulnerabilities = []
        
        try:
            response = aws_client.execute_with_retry(
                self.s3.get_bucket_versioning,
                Bucket=bucket_name,
                max_retries=2
            )
            
            status = response.get('Status', 'Disabled')
            
            if status != 'Enabled':
                vulnerabilities.append({
                    'id': f"s3_{bucket_name}_version_{uuid.uuid4().hex[:8]}",
                    'service': 'S3',
                    'resource_type': 's3',
                    'resource_id': bucket_name,
                    'issue': 'Versioning not enabled',
                    'details': {
                        'bucket': bucket_name,
                        'current_status': status,
                        'recommendation': 'Enable versioning for data protection and recovery'
                    },
                    'detected_at': datetime.now().isoformat()
                })
        
        except ClientError as e:
            # Log but don't fail on versioning check
            logger.debug(f"Could not check versioning for {bucket_name}: {str(e)}")
        
        return vulnerabilities
