"""
Configuration management for CodeGuardian
Loads settings from environment variables and .env file
"""

import os
from pathlib import Path
from typing import List, Optional

from dotenv import load_dotenv
from pydantic import Field
from pydantic_settings import BaseSettings

# Load environment variables from .env file
env_path = Path(__file__).parent.parent / '.env'
load_dotenv(dotenv_path=env_path)


class Config(BaseSettings):
    """Application configuration"""
    
    # AWS Configuration
    AWS_REGION: str = Field(default='us-east-1', env='AWS_REGION')
    AWS_ACCOUNT_ID: Optional[str] = Field(default=None, env='AWS_ACCOUNT_ID')
    AWS_ACCESS_KEY_ID: Optional[str] = Field(default=None, env='AWS_ACCESS_KEY_ID')
    AWS_SECRET_ACCESS_KEY: Optional[str] = Field(default=None, env='AWS_SECRET_ACCESS_KEY')
    
    # Amazon Bedrock Configuration
    BEDROCK_REGION: str = Field(default='us-east-1', env='BEDROCK_REGION')
    BEDROCK_AGENT_ID: Optional[str] = Field(default=None, env='BEDROCK_AGENT_ID')
    BEDROCK_AGENT_ALIAS_ID: Optional[str] = Field(default=None, env='BEDROCK_AGENT_ALIAS_ID')
    
    # Amazon Nova Configuration
    NOVA_MODEL_ID: str = Field(
        default='amazon.nova-pro-v1:0',
        env='NOVA_MODEL_ID'
    )
    NOVA_MAX_TOKENS: int = Field(default=4096, env='NOVA_MAX_TOKENS')
    NOVA_TEMPERATURE: float = Field(default=0.7, env='NOVA_TEMPERATURE')
    
    # Claude Configuration (Backup)
    CLAUDE_MODEL_ID: str = Field(
        default='anthropic.claude-3-5-sonnet-20241022-v2:0',
        env='CLAUDE_MODEL_ID'
    )
    
    # Agent Configuration
    AGENT_NAME: str = Field(default='CodeGuardian', env='AGENT_NAME')
    AGENT_DESCRIPTION: str = Field(
        default='Autonomous AWS Security & Compliance Agent',
        env='AGENT_DESCRIPTION'
    )
    SCAN_INTERVAL_MINUTES: int = Field(default=60, env='SCAN_INTERVAL_MINUTES')
    AUTO_REMEDIATE: bool = Field(default=True, env='AUTO_REMEDIATE')
    REQUIRE_APPROVAL_FOR_CRITICAL: bool = Field(default=True, env='REQUIRE_APPROVAL_FOR_CRITICAL')
    AUTO_APPROVE: bool = Field(default=False)  # Set via CLI flag, skips interactive prompt
    
    # S3 Configuration
    S3_BUCKET_REPORTS: str = Field(
        default='codeguardian-reports',
        env='S3_BUCKET_REPORTS'
    )
    S3_BUCKET_LOGS: str = Field(
        default='codeguardian-logs',
        env='S3_BUCKET_LOGS'
    )
    S3_BUCKET_KNOWLEDGE_BASE: str = Field(
        default='codeguardian-kb',
        env='S3_BUCKET_KNOWLEDGE_BASE'
    )
    
    # Lambda Configuration
    LAMBDA_WEBHOOK_FUNCTION: str = Field(
        default='codeguardian-webhook-handler',
        env='LAMBDA_WEBHOOK_FUNCTION'
    )
    LAMBDA_REMEDIATION_FUNCTION: str = Field(
        default='codeguardian-remediation-executor',
        env='LAMBDA_REMEDIATION_FUNCTION'
    )
    LAMBDA_TIMEOUT: int = Field(default=300, env='LAMBDA_TIMEOUT')
    LAMBDA_MEMORY: int = Field(default=1024, env='LAMBDA_MEMORY')
    
    # API Gateway Configuration
    API_GATEWAY_ENDPOINT: Optional[str] = Field(default=None, env='API_GATEWAY_ENDPOINT')
    API_GATEWAY_KEY: Optional[str] = Field(default=None, env='API_GATEWAY_KEY')
    
    # Security Configuration
    ENCRYPTION_KEY_ID: Optional[str] = Field(default=None, env='ENCRYPTION_KEY_ID')
    LOG_RETENTION_DAYS: int = Field(default=90, env='LOG_RETENTION_DAYS')
    
    # Notification Configuration
    SLACK_WEBHOOK_URL: Optional[str] = Field(default=None, env='SLACK_WEBHOOK_URL')
    SLACK_CHANNEL: str = Field(default='#security-alerts', env='SLACK_CHANNEL')
    TEAMS_WEBHOOK_URL: Optional[str] = Field(default=None, env='TEAMS_WEBHOOK_URL')
    EMAIL_NOTIFICATIONS: bool = Field(default=True, env='EMAIL_NOTIFICATIONS')
    EMAIL_RECIPIENTS: str = Field(
        default='security-team@example.com',
        env='EMAIL_RECIPIENTS'
    )
    
    # GitHub Integration
    GITHUB_TOKEN: Optional[str] = Field(default=None, env='GITHUB_TOKEN')
    GITHUB_ORG: Optional[str] = Field(default=None, env='GITHUB_ORG')
    GITHUB_REPOS: str = Field(default='', env='GITHUB_REPOS')
    
    # Compliance Frameworks
    COMPLIANCE_FRAMEWORKS: str = Field(default='CIS,NIST,SOC2', env='COMPLIANCE_FRAMEWORKS')
    COMPLIANCE_LEVEL: str = Field(default='strict', env='COMPLIANCE_LEVEL')
    
    # Risk Thresholds
    RISK_THRESHOLD_CRITICAL: float = Field(default=9.0, env='RISK_THRESHOLD_CRITICAL')
    RISK_THRESHOLD_HIGH: float = Field(default=7.0, env='RISK_THRESHOLD_HIGH')
    RISK_THRESHOLD_MEDIUM: float = Field(default=5.0, env='RISK_THRESHOLD_MEDIUM')
    RISK_THRESHOLD_LOW: float = Field(default=3.0, env='RISK_THRESHOLD_LOW')
    
    # Logging
    LOG_LEVEL: str = Field(default='INFO', env='LOG_LEVEL')
    LOG_FORMAT: str = Field(default='json', env='LOG_FORMAT')
    ENABLE_CLOUDWATCH_LOGS: bool = Field(default=True, env='ENABLE_CLOUDWATCH_LOGS')
    
    # Development Settings
    DEBUG: bool = Field(default=False, env='DEBUG')
    ENVIRONMENT: str = Field(default='production', env='ENVIRONMENT')
    DRY_RUN: bool = Field(default=False, env='DRY_RUN')
    
    # Cost Optimization
    MAX_DAILY_COST: float = Field(default=50.0, env='MAX_DAILY_COST')
    ALERT_ON_HIGH_COST: bool = Field(default=True, env='ALERT_ON_HIGH_COST')
    
    # Feature Flags
    ENABLE_S3_SCANNING: bool = Field(default=True, env='ENABLE_S3_SCANNING')
    ENABLE_IAM_SCANNING: bool = Field(default=True, env='ENABLE_IAM_SCANNING')
    ENABLE_SECRETS_SCANNING: bool = Field(default=True, env='ENABLE_SECRETS_SCANNING')
    ENABLE_CLOUDTRAIL_MONITORING: bool = Field(default=True, env='ENABLE_CLOUDTRAIL_MONITORING')
    ENABLE_AUTO_REMEDIATION: bool = Field(default=True, env='ENABLE_AUTO_REMEDIATION')
    ENABLE_COMPLIANCE_REPORTING: bool = Field(default=True, env='ENABLE_COMPLIANCE_REPORTING')
    
    class Config:
        env_file = '.env'
        case_sensitive = True
    
    @property
    def github_repos_list(self) -> List[str]:
        """Parse GitHub repos string into list"""
        if not self.GITHUB_REPOS:
            return []
        return [repo.strip() for repo in self.GITHUB_REPOS.split(',')]
    
    @property
    def compliance_frameworks_list(self) -> List[str]:
        """Parse compliance frameworks string into list"""
        return [fw.strip() for fw in self.COMPLIANCE_FRAMEWORKS.split(',')]
    
    @property
    def email_recipients_list(self) -> List[str]:
        """Parse email recipients string into list"""
        return [email.strip() for email in self.EMAIL_RECIPIENTS.split(',')]
    
    def get_risk_severity(self, score: float) -> str:
        """Determine risk severity based on score"""
        if score >= self.RISK_THRESHOLD_CRITICAL:
            return 'CRITICAL'
        elif score >= self.RISK_THRESHOLD_HIGH:
            return 'HIGH'
        elif score >= self.RISK_THRESHOLD_MEDIUM:
            return 'MEDIUM'
        elif score >= self.RISK_THRESHOLD_LOW:
            return 'LOW'
        else:
            return 'INFO'
    
    def is_production(self) -> bool:
        """Check if running in production environment"""
        return self.ENVIRONMENT.lower() == 'production'
    
    def should_auto_remediate(self, severity: str) -> bool:
        """Determine if vulnerability should be auto-remediated"""
        if not self.AUTO_REMEDIATE or not self.ENABLE_AUTO_REMEDIATION:
            return False
        
        if self.REQUIRE_APPROVAL_FOR_CRITICAL and severity == 'CRITICAL':
            return False
        
        return True


# Global config instance
config = Config()
