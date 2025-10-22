"""
Input validation and sanitization utilities
"""

import re
from typing import Any, Dict, List, Optional
from datetime import datetime

from utils.exceptions import ValidationError
from utils.logger import setup_logger

logger = setup_logger(__name__)


class Validator:
    """Input validation utilities"""
    
    # AWS resource name patterns
    S3_BUCKET_PATTERN = re.compile(r'^[a-z0-9][a-z0-9\-]{1,61}[a-z0-9]$')
    IAM_POLICY_ARN_PATTERN = re.compile(r'^arn:aws:iam::\d{12}:policy/[a-zA-Z0-9+=,.@\-_/]+$')
    SECRET_NAME_PATTERN = re.compile(r'^[a-zA-Z0-9/_+=.@-]+$')
    
    @staticmethod
    def validate_required_fields(
        data: Dict[str, Any],
        required_fields: List[str],
        context: str = "data"
    ) -> None:
        """
        Validate that required fields are present and not empty
        
        Args:
            data: Dictionary to validate
            required_fields: List of required field names
            context: Context for error messages
            
        Raises:
            ValidationError: If validation fails
        """
        if not data:
            raise ValidationError(f"{context} cannot be empty")
        
        missing = [field for field in required_fields if field not in data or not data[field]]
        if missing:
            raise ValidationError(
                f"{context} missing required fields: {', '.join(missing)}"
            )
    
    @staticmethod
    def validate_s3_bucket_name(bucket_name: str) -> str:
        """
        Validate S3 bucket name
        
        Args:
            bucket_name: Bucket name to validate
            
        Returns:
            Validated bucket name (lowercased)
            
        Raises:
            ValidationError: If bucket name is invalid
        """
        if not bucket_name:
            raise ValidationError("Bucket name cannot be empty")
        
        original_name = bucket_name.strip()
        
        # Check if contains uppercase before lowercasing
        if original_name != original_name.lower():
            raise ValidationError(
                f"Invalid S3 bucket name: {original_name}. "
                "Bucket names must be lowercase."
            )
        
        bucket_name = original_name.lower()
        
        if not Validator.S3_BUCKET_PATTERN.match(bucket_name):
            raise ValidationError(
                f"Invalid S3 bucket name: {bucket_name}. "
                "Must be 3-63 characters, lowercase, alphanumeric with hyphens."
            )
        
        if bucket_name.startswith('xn--') or bucket_name.endswith('-s3alias'):
            raise ValidationError(f"Invalid S3 bucket name format: {bucket_name}")
        
        return bucket_name
    
    @staticmethod
    def validate_iam_policy_arn(arn: str) -> str:
        """
        Validate IAM policy ARN
        
        Args:
            arn: Policy ARN to validate
            
        Returns:
            Validated ARN
            
        Raises:
            ValidationError: If ARN is invalid
        """
        if not arn:
            raise ValidationError("Policy ARN cannot be empty")
        
        arn = arn.strip()
        
        if not Validator.IAM_POLICY_ARN_PATTERN.match(arn):
            raise ValidationError(f"Invalid IAM policy ARN format: {arn}")
        
        return arn
    
    @staticmethod
    def validate_secret_name(secret_name: str) -> str:
        """
        Validate Secrets Manager secret name
        
        Args:
            secret_name: Secret name to validate
            
        Returns:
            Validated secret name
            
        Raises:
            ValidationError: If secret name is invalid
        """
        if not secret_name:
            raise ValidationError("Secret name cannot be empty")
        
        secret_name = secret_name.strip()
        
        if not Validator.SECRET_NAME_PATTERN.match(secret_name):
            raise ValidationError(
                f"Invalid secret name: {secret_name}. "
                "Can only contain alphanumeric and /_+=.@- characters."
            )
        
        if len(secret_name) > 512:
            raise ValidationError(f"Secret name too long: {len(secret_name)} chars (max 512)")
        
        return secret_name
    
    @staticmethod
    def validate_severity(severity: str) -> str:
        """
        Validate severity level
        
        Args:
            severity: Severity string
            
        Returns:
            Validated severity (uppercase)
            
        Raises:
            ValidationError: If severity is invalid
        """
        valid_severities = {'CRITICAL', 'HIGH', 'MEDIUM', 'LOW', 'INFO'}
        
        if not severity:
            raise ValidationError("Severity cannot be empty")
        
        severity = severity.strip().upper()
        
        if severity not in valid_severities:
            raise ValidationError(
                f"Invalid severity: {severity}. "
                f"Must be one of: {', '.join(valid_severities)}"
            )
        
        return severity
    
    @staticmethod
    def validate_risk_score(score: float) -> float:
        """
        Validate risk score
        
        Args:
            score: Risk score to validate
            
        Returns:
            Validated score (clamped to 0-10)
            
        Raises:
            ValidationError: If score is invalid type
        """
        try:
            score = float(score)
        except (TypeError, ValueError) as e:
            raise ValidationError(f"Risk score must be a number: {score}") from e
        
        # Clamp to valid range
        score = max(0.0, min(10.0, score))
        
        return score
    
    @staticmethod
    def sanitize_string(value: str, max_length: int = 1000) -> str:
        """
        Sanitize string input
        
        Args:
            value: String to sanitize
            max_length: Maximum allowed length
            
        Returns:
            Sanitized string
        """
        if not value:
            return ""
        
        # Strip whitespace
        value = str(value).strip()
        
        # Truncate if too long
        if len(value) > max_length:
            logger.warning(f"String truncated from {len(value)} to {max_length} chars")
            value = value[:max_length]
        
        return value
    
    @staticmethod
    def sanitize_dict(
        data: Dict[str, Any],
        allowed_keys: Optional[List[str]] = None,
        max_depth: int = 5
    ) -> Dict[str, Any]:
        """
        Sanitize dictionary, removing dangerous content
        
        Args:
            data: Dictionary to sanitize
            allowed_keys: Optional list of allowed keys
            max_depth: Maximum nesting depth
            
        Returns:
            Sanitized dictionary
        """
        if not isinstance(data, dict):
            return {}
        
        if max_depth <= 0:
            logger.warning("Maximum dictionary depth exceeded, truncating")
            return {}
        
        sanitized = {}
        
        for key, value in data.items():
            # Skip if not in allowed keys
            if allowed_keys and key not in allowed_keys:
                continue
            
            # Sanitize key
            safe_key = Validator.sanitize_string(str(key), max_length=100)
            
            # Sanitize value based on type
            if isinstance(value, dict):
                sanitized[safe_key] = Validator.sanitize_dict(value, max_depth=max_depth - 1)
            elif isinstance(value, list):
                sanitized[safe_key] = [
                    Validator.sanitize_dict(item, max_depth=max_depth - 1)
                    if isinstance(item, dict)
                    else Validator.sanitize_string(str(item))
                    for item in value[:100]  # Limit list size
                ]
            elif isinstance(value, str):
                sanitized[safe_key] = Validator.sanitize_string(value)
            elif isinstance(value, (int, float, bool, type(None))):
                sanitized[safe_key] = value
            elif isinstance(value, datetime):
                sanitized[safe_key] = value.isoformat()
            else:
                # Convert unknown types to string
                sanitized[safe_key] = Validator.sanitize_string(str(value))
        
        return sanitized


class RateLimiter:
    """Simple rate limiter for API calls"""
    
    def __init__(self, max_calls: int = 100, time_window: int = 60):
        """
        Initialize rate limiter
        
        Args:
            max_calls: Maximum calls allowed in time window
            time_window: Time window in seconds
        """
        self.max_calls = max_calls
        self.time_window = time_window
        self.calls = []
    
    def can_proceed(self) -> bool:
        """
        Check if a new call can proceed
        
        Returns:
            True if within rate limit, False otherwise
        """
        now = datetime.now().timestamp()
        
        # Remove old calls outside time window
        self.calls = [call_time for call_time in self.calls if now - call_time < self.time_window]
        
        # Check if under limit
        if len(self.calls) < self.max_calls:
            self.calls.append(now)
            return True
        
        logger.warning(f"Rate limit exceeded: {len(self.calls)} calls in {self.time_window}s")
        return False
    
    def wait_time(self) -> float:
        """
        Get time to wait before next call
        
        Returns:
            Seconds to wait, or 0 if can proceed
        """
        if self.can_proceed():
            return 0.0
        
        now = datetime.now().timestamp()
        oldest_call = min(self.calls) if self.calls else now
        
        return max(0.0, self.time_window - (now - oldest_call))


# Global validator instance
validator = Validator()
