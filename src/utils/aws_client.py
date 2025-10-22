"""
AWS Client wrapper with retry logic and error handling
"""

import boto3
from botocore.config import Config as BotoConfig
from botocore.exceptions import (
    ClientError, 
    BotoCoreError,
    NoCredentialsError,
    PartialCredentialsError,
    EndpointConnectionError
)
from typing import Optional, Dict, Any, Callable
import time

from config import config
from utils.logger import setup_logger
from utils.exceptions import AWSClientError, RetryExhaustedError

logger = setup_logger(__name__)


class AWSClient:
    """Wrapper for AWS SDK (boto3) with enhanced error handling"""
    
    # Non-retryable error codes
    NON_RETRYABLE_ERRORS = {
        'AccessDenied',
        'InvalidAccessKeyId',
        'SignatureDoesNotMatch',
        'InvalidClientTokenId',
        'UnrecognizedClientException',
        'AuthFailure',
        'NoSuchBucket',
        'NoSuchKey',
        'InvalidParameterValue',
        'ValidationException',
    }
    
    def __init__(self, region: Optional[str] = None):
        """
        Initialize AWS client
        
        Args:
            region: AWS region (defaults to config.AWS_REGION)
            
        Raises:
            AWSClientError: If AWS credentials are not configured
        """
        self.region = region or config.AWS_REGION
        self.boto_config = BotoConfig(
            region_name=self.region,
            retries={'max_attempts': 3, 'mode': 'adaptive'},
            max_pool_connections=50,
            connect_timeout=10,
            read_timeout=60
        )
        
        self._clients = {}
        self._validate_credentials()
        
        logger.info(f"AWS Client initialized for region: {self.region}")
    
    def _validate_credentials(self):
        """Validate AWS credentials are configured"""
        try:
            # Quick check with STS
            sts = boto3.client('sts', config=self.boto_config)
            sts.get_caller_identity()
        except (NoCredentialsError, PartialCredentialsError) as e:
            error_msg = (
                "AWS credentials not configured. "
                "Please run 'aws configure' or set environment variables."
            )
            logger.error(error_msg)
            raise AWSClientError(error_msg) from e
        except Exception as e:
            logger.warning(f"Credential validation warning: {str(e)}")
    
    def get_client(self, service_name: str, region: Optional[str] = None):
        """
        Get or create boto3 client for service
        
        Args:
            service_name: AWS service name (e.g., 's3', 'iam', 'bedrock')
            region: Optional region override
        
        Returns:
            boto3 client
            
        Raises:
            AWSClientError: If client creation fails
        """
        cache_key = f"{service_name}_{region or self.region}"
        
        if cache_key not in self._clients:
            try:
                client_config = self.boto_config
                if region:
                    client_config = BotoConfig(
                        region_name=region,
                        retries=self.boto_config.retries,
                        max_pool_connections=self.boto_config.max_pool_connections
                    )
                
                self._clients[cache_key] = boto3.client(
                    service_name,
                    config=client_config
                )
                logger.debug(f"Created {service_name} client for region {region or self.region}")
            except Exception as e:
                error_msg = f"Failed to create {service_name} client: {str(e)}"
                logger.error(error_msg)
                raise AWSClientError(error_msg) from e
        
        return self._clients[cache_key]
    
    def get_resource(self, service_name: str):
        """
        Get boto3 resource for service
        
        Args:
            service_name: AWS service name
        
        Returns:
            boto3 resource
        """
        try:
            return boto3.resource(service_name, config=self.boto_config)
        except Exception as e:
            logger.error(f"Failed to create {service_name} resource: {str(e)}")
            raise
    
    def execute_with_retry(
        self,
        func: Callable,
        max_retries: int = 3,
        backoff: float = 1.0,
        backoff_multiplier: float = 2.0,
        **kwargs
    ) -> Any:
        """
        Execute function with exponential backoff retry
        
        Args:
            func: Function to execute
            max_retries: Maximum number of retry attempts
            backoff: Initial backoff time in seconds
            backoff_multiplier: Multiplier for exponential backoff
            **kwargs: Arguments to pass to function
        
        Returns:
            Function result
            
        Raises:
            RetryExhaustedError: If all retry attempts fail
            AWSClientError: For non-retryable errors
        """
        last_exception = None
        
        for attempt in range(max_retries):
            try:
                return func(**kwargs)
                
            except (ClientError, BotoCoreError) as e:
                last_exception = e
                
                # Extract error code
                error_code = 'Unknown'
                if hasattr(e, 'response'):
                    error_code = e.response.get('Error', {}).get('Code', 'Unknown')
                
                # Check if error is retryable
                if error_code in self.NON_RETRYABLE_ERRORS:
                    error_msg = f"Non-retryable AWS error: {error_code} - {str(e)}"
                    logger.error(error_msg)
                    raise AWSClientError(error_msg) from e
                
                # Log retry attempt
                if attempt < max_retries - 1:
                    wait_time = backoff * (backoff_multiplier ** attempt)
                    logger.warning(
                        f"Attempt {attempt + 1}/{max_retries} failed with {error_code}: {str(e)}. "
                        f"Retrying in {wait_time:.1f}s..."
                    )
                    time.sleep(wait_time)
                else:
                    logger.error(
                        f"All {max_retries} retry attempts exhausted for {func.__name__}: {str(e)}"
                    )
                    
            except EndpointConnectionError as e:
                last_exception = e
                logger.error(f"Cannot connect to AWS endpoint: {str(e)}")
                
                if attempt < max_retries - 1:
                    wait_time = backoff * (backoff_multiplier ** attempt)
                    logger.warning(f"Retrying connection in {wait_time:.1f}s...")
                    time.sleep(wait_time)
                else:
                    raise AWSClientError(f"Cannot connect to AWS endpoint: {str(e)}") from e
                    
            except Exception as e:
                # Unexpected errors - log and re-raise
                logger.error(f"Unexpected error in {func.__name__}: {str(e)}", exc_info=True)
                raise AWSClientError(f"Unexpected error: {str(e)}") from e
        
        # All retries exhausted
        raise RetryExhaustedError(
            f"Operation {func.__name__} failed",
            attempts=max_retries,
            last_error=last_exception
        )
    
    def get_account_id(self) -> str:
        """Get AWS account ID"""
        try:
            sts = self.get_client('sts')
            response = sts.get_caller_identity()
            return response['Account']
        except Exception as e:
            logger.error(f"Failed to get account ID: {str(e)}")
            raise
    
    def get_available_regions(self, service_name: str) -> list:
        """Get available regions for a service"""
        try:
            session = boto3.session.Session()
            return session.get_available_regions(service_name)
        except Exception as e:
            logger.error(f"Failed to get regions for {service_name}: {str(e)}")
            return []
    
    def check_service_availability(self, service_name: str) -> bool:
        """Check if service is available in current region"""
        try:
            regions = self.get_available_regions(service_name)
            return self.region in regions
        except Exception as e:
            logger.error(f"Error checking service availability: {str(e)}")
            return False


# Global AWS client instance
aws_client = AWSClient()
