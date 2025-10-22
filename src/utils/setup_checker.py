"""
Setup verification for CodeGuardian
Checks AWS credentials, Bedrock access, and required permissions
"""

import boto3
from botocore.exceptions import ClientError, NoCredentialsError
from typing import Dict, Any

from config import config
from utils.logger import setup_logger

logger = setup_logger(__name__)


class SetupChecker:
    """Verify AWS environment and CodeGuardian setup"""
    
    def __init__(self):
        self.results = {}
    
    def check_aws_credentials(self) -> Dict[str, Any]:
        """Check if AWS credentials are configured"""
        try:
            sts = boto3.client('sts')
            response = sts.get_caller_identity()
            return {
                'success': True,
                'message': f"Credentials valid for account: {response['Account']}",
                'account_id': response['Account'],
                'arn': response['Arn']
            }
        except NoCredentialsError:
            return {
                'success': False,
                'message': 'No AWS credentials found. Run: aws configure',
                'account_id': None,
                'arn': None
            }
        except Exception as e:
            return {
                'success': False,
                'message': f'Credential error: {str(e)}',
                'account_id': None,
                'arn': None
            }
    
    def check_aws_region(self) -> Dict[str, Any]:
        """Check if AWS region is configured"""
        try:
            session = boto3.session.Session()
            region = session.region_name or config.AWS_REGION
            
            if not region:
                return {
                    'success': False,
                    'message': 'No AWS region configured',
                    'region': None
                }
            
            return {
                'success': True,
                'message': f'Region configured: {region}',
                'region': region
            }
        except Exception as e:
            return {
                'success': False,
                'message': f'Region error: {str(e)}',
                'region': None
            }
    
    def check_bedrock_access(self) -> Dict[str, Any]:
        """Check if Amazon Bedrock is accessible"""
        try:
            bedrock = boto3.client('bedrock', region_name=config.BEDROCK_REGION)
            response = bedrock.list_foundation_models()
            
            model_count = len(response.get('modelSummaries', []))
            
            # Check for Nova models
            nova_models = [
                m for m in response.get('modelSummaries', [])
                if 'nova' in m.get('modelId', '').lower()
            ]
            
            if nova_models:
                return {
                    'success': True,
                    'message': f'Bedrock accessible ({model_count} models, Nova available)',
                    'model_count': model_count,
                    'nova_available': True
                }
            else:
                return {
                    'success': True,
                    'message': f'Bedrock accessible ({model_count} models, Nova NOT enabled)',
                    'model_count': model_count,
                    'nova_available': False
                }
                
        except ClientError as e:
            error_code = e.response.get('Error', {}).get('Code', 'Unknown')
            if error_code == 'AccessDeniedException':
                return {
                    'success': False,
                    'message': 'Bedrock access denied. Enable model access in AWS Console',
                    'model_count': 0,
                    'nova_available': False
                }
            return {
                'success': False,
                'message': f'Bedrock error: {str(e)}',
                'model_count': 0,
                'nova_available': False
            }
        except Exception as e:
            return {
                'success': False,
                'message': f'Bedrock check failed: {str(e)}',
                'model_count': 0,
                'nova_available': False
            }
    
    def check_bedrock_agent_access(self) -> Dict[str, Any]:
        """Check if Bedrock Agent is accessible"""
        try:
            bedrock_agent = boto3.client('bedrock-agent', region_name=config.BEDROCK_REGION)
            response = bedrock_agent.list_agents(maxResults=1)
            
            return {
                'success': True,
                'message': 'Bedrock Agent accessible',
                'accessible': True
            }
        except ClientError as e:
            error_code = e.response.get('Error', {}).get('Code', 'Unknown')
            return {
                'success': False,
                'message': f'Bedrock Agent access limited: {error_code}',
                'accessible': False
            }
        except Exception as e:
            return {
                'success': False,
                'message': f'Bedrock Agent check failed: {str(e)}',
                'accessible': False
            }
    
    def check_s3_access(self) -> Dict[str, Any]:
        """Check S3 access"""
        try:
            s3 = boto3.client('s3')
            s3.list_buckets()
            
            return {
                'success': True,
                'message': 'S3 accessible',
                'accessible': True
            }
        except Exception as e:
            return {
                'success': False,
                'message': f'S3 access error: {str(e)}',
                'accessible': False
            }
    
    def check_lambda_access(self) -> Dict[str, Any]:
        """Check Lambda access"""
        try:
            lambda_client = boto3.client('lambda')
            lambda_client.list_functions(MaxItems=1)
            
            return {
                'success': True,
                'message': 'Lambda accessible',
                'accessible': True
            }
        except Exception as e:
            return {
                'success': False,
                'message': f'Lambda access error: {str(e)}',
                'accessible': False
            }
    
    def run_all_checks(self) -> Dict[str, Dict[str, Any]]:
        """Run all setup checks"""
        logger.info("Running setup checks...")
        
        checks = {
            'AWS Credentials': self.check_aws_credentials(),
            'AWS Region': self.check_aws_region(),
            'Amazon Bedrock': self.check_bedrock_access(),
            'Bedrock Agent': self.check_bedrock_agent_access(),
            'S3 Access': self.check_s3_access(),
            'Lambda Access': self.check_lambda_access(),
        }
        
        self.results = checks
        return checks
