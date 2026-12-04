"""
CodeGuardian Dashboard API Server
"""

import asyncio
import logging
from collections import deque
from pathlib import Path
from typing import Dict, Any, List, Optional
import uuid
import webbrowser

from fastapi import FastAPI, HTTPException, Request
from fastapi.responses import HTMLResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel

from config import config, Config
from utils.logger import setup_logger
from utils.setup_checker import SetupChecker
from agents.orchestrator import OrchestratorAgent

# Set up logging interceptor
log_queue = deque(maxlen=200)

class DashboardLogHandler(logging.Handler):
    def emit(self, record):
        try:
            msg = self.format(record)
            log_queue.append(msg)
        except Exception:
            self.handleError(record)

# Initialize handler
handler = DashboardLogHandler()
formatter = logging.Formatter('%(levelname)s - %(name)s - %(message)s')
handler.setFormatter(formatter)
logging.getLogger().addHandler(handler)

# FastAPI initialization
app = FastAPI(title="CodeGuardian Technical Dashboard API")

# Mount static folder
static_dir = Path(__file__).parent / "dashboard"
app.mount("/static", StaticFiles(directory=str(static_dir)), name="static")

# Memory store for simulation state
simulated_findings = [
    {
        "id": "s3_dev-web-public_9e8d7f",
        "service": "S3",
        "resource_type": "s3",
        "resource_id": "dev-web-public",
        "title": "Public access block configuration disabled",
        "issue": "Public access block configuration disabled",
        "severity": "CRITICAL",
        "risk_score": 9.2,
        "impact": "Publicly accessible buckets expose web assets or codebase secrets to direct internet access, enabling third-party attacks.",
        "remediation_steps": [
            "Enable Public Access Block on S3 bucket",
            "Set all 4 settings to True",
            "Ensure bucket policy does not permit public reads unless verified"
        ],
        "rollback": "Disable public access block configurations",
        "remediated": False,
        "remediation_failed": False
    },
    {
        "id": "iam_admin-wildcard-policy_1a2b3c",
        "service": "IAM",
        "resource_type": "iam",
        "resource_id": "arn:aws:iam::123456789012:policy/AdminWildcardAccess",
        "title": "Overly permissive admin policy with wildcards (*:*)",
        "issue": "Overly permissive admin policy with wildcards (*:*)",
        "severity": "CRITICAL",
        "risk_score": 9.8,
        "impact": "An IAM policy granting admin access allows any identity assuming the associated role to perform any action on any resource, bypassing security guardrails.",
        "remediation_steps": [
            "Review users/groups/roles attached to this policy",
            "Detach policy from unnecessary identities",
            "Replace policy with scoped-down permissions (least privilege)"
        ],
        "rollback": "Attach AdminWildcardAccess policy back to role/user",
        "remediated": False,
        "remediation_failed": False
    },
    {
        "id": "s3_prod-customer-data-unencrypted_5a6b7c",
        "service": "S3",
        "resource_type": "s3",
        "resource_id": "prod-customer-data-unencrypted",
        "title": "Server-side encryption not enabled",
        "issue": "Server-side encryption not enabled",
        "severity": "HIGH",
        "risk_score": 8.0,
        "impact": "Unencrypted S3 buckets store data in clear text, exposing sensitive customer records to leakage if bucket permissions are misconfigured.",
        "remediation_steps": [
            "Enable server-side encryption configuration (SSE-S3 or SSE-KMS)",
            "Enforce encryption for all objects in transit via Bucket Policy"
        ],
        "rollback": "Disable server-side encryption",
        "remediated": False,
        "remediation_failed": False
    },
    {
        "id": "iam_developer-access-all-s3_4e5f6g",
        "service": "IAM",
        "resource_type": "iam",
        "resource_id": "arn:aws:iam::123456789012:policy/DevS3Access",
        "title": "Overly permissive wildcard policy for S3 (s3:*)",
        "issue": "Overly permissive wildcard policy for S3 (s3:*)",
        "severity": "HIGH",
        "risk_score": 7.5,
        "impact": "Allowing unrestricted S3 actions permits the bearer to write, read, or delete all S3 buckets in the account, bypassing resource-level access control.",
        "remediation_steps": [
            "Modify the policy actions from 's3:*' to specific API permissions",
            "Restrict resource lists to specific bucket ARNs"
        ],
        "rollback": "Revert actions list to 's3:*'",
        "remediated": False,
        "remediation_failed": False
    },
    {
        "id": "secrets_db-credentials-rotation-disabled_8h9i0j",
        "service": "Secrets Manager",
        "resource_type": "secret",
        "resource_id": "prod-database-credentials",
        "title": "Secrets Manager rotation not enabled",
        "issue": "Secrets Manager rotation not enabled",
        "severity": "MEDIUM",
        "risk_score": 6.2,
        "impact": "Stale credentials that are never rotated increase the risk of compromise through credential reuse or exfiltration.",
        "remediation_steps": [
            "Configure rotation schedule in AWS Secrets Manager Console",
            "Define Lambda rotation helper function"
        ],
        "rollback": "Disable automatic credential rotation",
        "remediated": False,
        "remediation_failed": False
    },
    {
        "id": "secrets_api-key-unencrypted_1k2l3m",
        "service": "Secrets Manager",
        "resource_type": "secret",
        "resource_id": "thirdparty-api-token",
        "title": "Secret not encrypted with customer-managed KMS key",
        "issue": "Secret not encrypted with customer-managed KMS key",
        "severity": "MEDIUM",
        "risk_score": 5.5,
        "impact": "Relying on default AWS-managed keys does not permit granular key-rotation policies or cross-account audit logs.",
        "remediation_steps": [
            "Create a customer-managed KMS key",
            "Update Secrets Manager encryption configuration to use the key ARN"
        ],
        "rollback": "Revert secret encryption to default key aws/secretsmanager",
        "remediated": False,
        "remediation_failed": False
    },
    {
        "id": "s3_backup-archive-no-version_3c4d5e",
        "service": "S3",
        "resource_type": "s3",
        "resource_id": "backup-archive-no-version",
        "title": "Versioning not enabled",
        "issue": "Versioning not enabled",
        "severity": "LOW",
        "risk_score": 3.5,
        "impact": "Without bucket versioning, files deleted or overwritten are permanently lost with no rollback trail.",
        "remediation_steps": [
            "Enable S3 Bucket versioning configuration"
        ],
        "rollback": "Suspend bucket versioning",
        "remediated": False,
        "remediation_failed": False
    }
]

# Real-mode global store
real_findings = []
scan_history = []

class ScanRequest(BaseModel):
    services: List[str]
    use_simulation: bool
    dry_run: bool
    auto_approve: bool

class RemediateRequest(BaseModel):
    vulnerability_id: str
    use_simulation: bool

class ConfigSaveRequest(BaseModel):
    AGENT_NAME: str
    NOVA_MODEL_ID: str
    AWS_REGION: str
    SCAN_INTERVAL_MINUTES: int
    AUTO_REMEDIATE: bool
    REQUIRE_APPROVAL_FOR_CRITICAL: bool
    SLACK_WEBHOOK_URL: Optional[str] = None

# Routes
@app.get("/", response_class=HTMLResponse)
async def get_index():
    index_file = static_dir / "index.html"
    if index_file.exists():
        return HTMLResponse(content=index_file.read_text(), status_code=200)
    raise HTTPException(status_code=404, detail="index.html not found")

@app.get("/api/status")
async def get_status():
    checker = SetupChecker()
    aws_check = checker.check_aws_credentials()
    
    # Return overall system config/connection details
    return {
        "aws_connected": aws_check["success"],
        "aws_account": aws_check.get("account_id"),
        "aws_region": config.AWS_REGION,
        "agent_name": config.AGENT_NAME,
        "nova_model": config.NOVA_MODEL_ID
    }

@app.get("/api/setup")
async def get_setup():
    checker = SetupChecker()
    results = checker.run_all_checks()
    return results

@app.get("/api/config")
async def get_config():
    return {
        "AGENT_NAME": config.AGENT_NAME,
        "NOVA_MODEL_ID": config.NOVA_MODEL_ID,
        "AWS_REGION": config.AWS_REGION,
        "SCAN_INTERVAL_MINUTES": config.SCAN_INTERVAL_MINUTES,
        "AUTO_REMEDIATE": config.AUTO_REMEDIATE,
        "REQUIRE_APPROVAL_FOR_CRITICAL": config.REQUIRE_APPROVAL_FOR_CRITICAL,
        "SLACK_WEBHOOK_URL": config.SLACK_WEBHOOK_URL
    }

@app.post("/api/config")
async def save_config(req: ConfigSaveRequest):
    try:
        config.AGENT_NAME = req.AGENT_NAME
        config.NOVA_MODEL_ID = req.NOVA_MODEL_ID
        config.AWS_REGION = req.AWS_REGION
        config.SCAN_INTERVAL_MINUTES = req.SCAN_INTERVAL_MINUTES
        config.AUTO_REMEDIATE = req.AUTO_REMEDIATE
        config.REQUIRE_APPROVAL_FOR_CRITICAL = req.REQUIRE_APPROVAL_FOR_CRITICAL
        config.SLACK_WEBHOOK_URL = req.SLACK_WEBHOOK_URL
        return {"success": True}
    except Exception as e:
        return {"success": False, "error": str(e)}

@app.get("/api/logs")
async def get_logs():
    logs = list(log_queue)
    log_queue.clear()
    return {"logs": logs}

@app.post("/api/scan")
async def run_scan(req: ScanRequest):
    logging.info(f"Scan API requested services: {req.services} (Simulation: {req.use_simulation})")
    
    # If Simulation Mode is requested, or if AWS credentials are not configured
    checker = SetupChecker()
    aws_check = checker.check_aws_credentials()
    
    if req.use_simulation or not aws_check["success"]:
        # Simulation Mode
        logging.info("Executing simulated scan...")
        
        # Simulate logs output
        logging.info("[1/3] Simulated Scanner: Discovering AWS resources...")
        await asyncio.sleep(0.5)
        
        # S3 Logs
        if 's3' in req.services:
            logging.info("Simulated S3 Scanner: Found 3 S3 buckets to inspect")
            logging.info("Simulated S3 Scanner: s3_dev-web-public: Public access block config missing! [VULNERABILITY]")
            logging.info("Simulated S3 Scanner: s3_prod-customer-data-unencrypted: SSE-S3 Server-side encryption not enabled! [VULNERABILITY]")
            logging.info("Simulated S3 Scanner: s3_backup-archive-no-version: Versioning suspended! [VULNERABILITY]")
        
        # IAM Logs
        if 'iam' in req.services:
            logging.info("Simulated IAM Scanner: Checking IAM policies...")
            await asyncio.sleep(0.5)
            logging.info("Simulated IAM Scanner: Policy AdminWildcardAccess has administrative privileges with wildcard scope! [VULNERABILITY]")
            logging.info("Simulated IAM Scanner: Policy DevS3Access has unrestricted S3 write/delete access! [VULNERABILITY]")
            
        # Secrets Logs
        if 'secrets' in req.services:
            logging.info("Simulated Secrets Scanner: Fetching secrets credentials...")
            await asyncio.sleep(0.5)
            logging.info("Simulated Secrets Scanner: Secret prod-database-credentials rotation interval is disabled! [VULNERABILITY]")
            logging.info("Simulated Secrets Scanner: Secret thirdparty-api-token is not associated with customer KMS key [VULNERABILITY]")
        
        logging.info("[2/3] Simulated Risk Analysis: Invoking Amazon Bedrock Nova Pro...")
        await asyncio.sleep(0.8)
        logging.info("Simulated Bedrock Nova Pro: Completed risk score calculation and business impact assessments.")
        
        logging.info("[3/3] Simulated Orchestrator: Compiling and prioritizing findings...")
        await asyncio.sleep(0.4)
        
        # Filter mock vulnerabilities based on requested services
        vulnerabilities = []
        for v in simulated_findings:
            # Match service
            if v["resource_type"] == "s3" and "s3" in req.services:
                vulnerabilities.append(v)
            elif v["resource_type"] == "iam" and "iam" in req.services:
                vulnerabilities.append(v)
            elif v["resource_type"] == "secret" and "secrets" in req.services:
                vulnerabilities.append(v)
                
        # Reset remediation states for simulation
        if not req.dry_run and req.auto_approve:
            for v in vulnerabilities:
                # Automate fixes for CRITICAL and HIGH in auto-approve mode
                if v["severity"] in ["CRITICAL", "HIGH"]:
                    v["remediated"] = True
                    v["remediation_failed"] = False
                    logging.info(f"Simulated Remediation Agent: Autonomous Auto-Remediation successfully applied to resource {v['resource_id']}")
                else:
                    logging.info(f"Simulated Remediation Agent: Skipped low priority resource {v['resource_id']}. Awaiting user approval.")
        elif req.dry_run:
            for v in vulnerabilities:
                v["remediated"] = False
                v["remediation_failed"] = False
                
        # Calculate stats
        total = len(vulnerabilities)
        critical = len([v for v in vulnerabilities if v["severity"] == "CRITICAL"])
        high = len([v for v in vulnerabilities if v["severity"] == "HIGH"])
        medium = len([v for v in vulnerabilities if v["severity"] == "MEDIUM"])
        low = len([v for v in vulnerabilities if v["severity"] == "LOW"])
        
        remediated_count = len([v for v in vulnerabilities if v.get("remediated")])
        
        remediation_stats = {
            "successful": remediated_count,
            "failed": 0,
            "skipped": total - remediated_count
        }
        
        results = {
            "success": True,
            "total": total,
            "critical": critical,
            "high": high,
            "medium": medium,
            "low": low,
            "vulnerabilities": vulnerabilities,
            "remediation": remediation_stats
        }
        
        return results

    else:
        # Real Mode
        logging.info("Executing real scan against active AWS APIs...")
        try:
            custom_config = Config()
            custom_config.DRY_RUN = req.dry_run
            custom_config.AUTO_APPROVE = req.auto_approve
            
            orchestrator = OrchestratorAgent(custom_config)
            
            # Run scan in thread/executor to prevent blocking FastAPI
            loop = asyncio.get_event_loop()
            results = await loop.run_in_executor(None, lambda: asyncio.run(orchestrator.run_scan(req.services)))
            
            if results.get("success"):
                global real_findings
                real_findings = results.get("vulnerabilities", [])
                
                # Transform real findings to format UI expects if necessary
                for f in real_findings:
                    f["remediated"] = False
                    f["remediation_failed"] = False
                
                # If auto-remediate ran, mark remediated findings
                if results.get("remediation") and results["remediation"].get("successful", 0) > 0:
                    # Mark all critical/high S3/IAM issues as remediated
                    for f in real_findings:
                        if f.get("severity") in ["CRITICAL", "HIGH"]:
                            f["remediated"] = True
                            
                results["vulnerabilities"] = real_findings
                
            return results
        except Exception as e:
            logging.error(f"Real mode scan failed: {str(e)}")
            return {"success": False, "error": str(e)}

@app.post("/api/remediate")
async def remediate_vuln(req: RemediateRequest):
    logging.info(f"Remediate API requested for {req.vulnerability_id} (Simulation: {req.use_simulation})")
    
    if req.use_simulation:
        # Simulation Mode
        logging.info(f"Executing simulated remediation for {req.vulnerability_id}...")
        await asyncio.sleep(1.0)
        
        # Find vuln in simulated list
        target = None
        for v in simulated_findings:
            if v["id"] == req.vulnerability_id:
                target = v
                break
                
        if target:
            target["remediated"] = True
            target["remediation_failed"] = False
            logging.info(f"Simulated Remediation Agent: Applied fix: {target['remediation_steps'][0]}")
            return {
                "success": True,
                "action": target["remediation_steps"][0]
            }
        else:
            return {"success": False, "error": "Vulnerability not found"}
            
    else:
        # Real Mode
        logging.info(f"Executing real AWS remediation for {req.vulnerability_id}...")
        try:
            # Trigger real remediation
            orchestrator = OrchestratorAgent()
            loop = asyncio.get_event_loop()
            result = await loop.run_in_executor(
                None, 
                lambda: asyncio.run(orchestrator.remediate_vulnerability(req.vulnerability_id, auto_approve=True))
            )
            
            if result.get("success"):
                # Mark as remediated in real list
                for f in real_findings:
                    if f.get("id") == req.vulnerability_id:
                        f["remediated"] = True
            return result
        except Exception as e:
            return {"success": False, "error": str(e)}

def start_server(host: str = "127.0.0.1", port: int = 8000):
    """Start uvicorn server"""
    import uvicorn
    uvicorn.run("dashboard_api:app", host=host, port=port, reload=False)
