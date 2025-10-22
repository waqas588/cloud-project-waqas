"""
Custom exceptions for CodeGuardian
"""


class CodeGuardianException(Exception):
    """Base exception for all CodeGuardian errors"""
    pass


class ConfigurationError(CodeGuardianException):
    """Configuration related errors"""
    pass


class AWSClientError(CodeGuardianException):
    """AWS client related errors"""
    pass


class BedrockError(CodeGuardianException):
    """Bedrock service errors"""
    pass


class NovaError(BedrockError):
    """Amazon Nova specific errors"""
    pass


class ScannerError(CodeGuardianException):
    """Scanner related errors"""
    pass


class RemediationError(CodeGuardianException):
    """Remediation related errors"""
    pass


class ValidationError(CodeGuardianException):
    """Input validation errors"""
    pass


class RetryExhaustedError(CodeGuardianException):
    """All retry attempts exhausted"""
    def __init__(self, message: str, attempts: int, last_error: Exception):
        self.attempts = attempts
        self.last_error = last_error
        super().__init__(f"{message} (after {attempts} attempts): {str(last_error)}")
