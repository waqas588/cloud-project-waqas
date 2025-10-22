"""
Scanner Agent
Continuously scans AWS resources for security vulnerabilities
"""

import asyncio
from typing import Dict, Any, List
from datetime import datetime

from config import config
from utils.logger import setup_logger
from scanners.s3_scanner import S3Scanner
from scanners.iam_scanner import IAMScanner
from scanners.secrets_scanner import SecretsScanner

logger = setup_logger(__name__)


class ScannerAgent:
    """Agent responsible for scanning AWS resources"""
    
    def __init__(self):
        """Initialize scanner agent"""
        self.s3_scanner = S3Scanner()
        self.iam_scanner = IAMScanner()
        self.secrets_scanner = SecretsScanner()
        
        logger.info("Scanner Agent initialized")
    
    async def scan_all(self, services: List[str] = None) -> Dict[str, Any]:
        """
        Scan all enabled services
        
        Args:
            services: List of services to scan (or 'all')
        
        Returns:
            Scan results aggregated from all scanners
        """
        logger.info(f"Starting comprehensive scan: {services}")
        
        services = services or ['all']
        vulnerabilities = []
        scan_stats = {
            'start_time': datetime.now().isoformat(),
            'services_scanned': [],
            'total_resources': 0,
            'vulnerabilities_found': 0
        }
        
        # Run scanners in parallel
        scan_tasks = []
        
        if 'all' in services or 's3' in services:
            if config.ENABLE_S3_SCANNING:
                scan_tasks.append(self._scan_s3())
                scan_stats['services_scanned'].append('s3')
        
        if 'all' in services or 'iam' in services:
            if config.ENABLE_IAM_SCANNING:
                scan_tasks.append(self._scan_iam())
                scan_stats['services_scanned'].append('iam')
        
        if 'all' in services or 'secrets' in services:
            if config.ENABLE_SECRETS_SCANNING:
                scan_tasks.append(self._scan_secrets())
                scan_stats['services_scanned'].append('secrets')
        
        # Execute all scans concurrently
        results = await asyncio.gather(*scan_tasks, return_exceptions=True)
        
        # Aggregate results
        for result in results:
            if isinstance(result, Exception):
                logger.error(f"Scan error: {str(result)}")
                continue
            
            if result.get('success'):
                vulnerabilities.extend(result.get('vulnerabilities', []))
                scan_stats['total_resources'] += result.get('resources_scanned', 0)
        
        scan_stats['vulnerabilities_found'] = len(vulnerabilities)
        scan_stats['end_time'] = datetime.now().isoformat()
        
        logger.info(f"Scan complete: {len(vulnerabilities)} vulnerabilities found")
        
        return {
            'success': True,
            'vulnerabilities': vulnerabilities,
            'stats': scan_stats
        }
    
    async def _scan_s3(self) -> Dict[str, Any]:
        """Scan S3 buckets"""
        logger.info("Scanning S3 buckets...")
        try:
            return await self.s3_scanner.scan()
        except Exception as e:
            logger.error(f"S3 scan failed: {str(e)}")
            return {'success': False, 'error': str(e)}
    
    async def _scan_iam(self) -> Dict[str, Any]:
        """Scan IAM policies"""
        logger.info("Scanning IAM policies...")
        try:
            return await self.iam_scanner.scan()
        except Exception as e:
            logger.error(f"IAM scan failed: {str(e)}")
            return {'success': False, 'error': str(e)}
    
    async def _scan_secrets(self) -> Dict[str, Any]:
        """Scan for exposed secrets"""
        logger.info("Scanning for secrets...")
        try:
            return await self.secrets_scanner.scan()
        except Exception as e:
            logger.error(f"Secrets scan failed: {str(e)}")
            return {'success': False, 'error': str(e)}
    
    async def scan_resource(
        self,
        resource_type: str,
        resource_id: str
    ) -> Dict[str, Any]:
        """
        Scan specific resource
        
        Args:
            resource_type: Type of resource (s3, iam, etc.)
            resource_id: Resource identifier
        
        Returns:
            Scan result for specific resource
        """
        logger.info(f"Scanning {resource_type}/{resource_id}")
        
        if resource_type == 's3':
            return await self.s3_scanner.scan_bucket(resource_id)
        elif resource_type == 'iam':
            return await self.iam_scanner.scan_policy(resource_id)
        elif resource_type == 'secret':
            return await self.secrets_scanner.scan_secret(resource_id)
        else:
            return {
                'success': False,
                'error': f'Unknown resource type: {resource_type}'
            }
