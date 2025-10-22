"""
Amazon Nova LLM Client
Handles communication with Amazon Nova reasoning models via Bedrock
"""

import json
from typing import Dict, Any, List, Optional

from config import config
from utils.logger import setup_logger
from utils.aws_client import aws_client

logger = setup_logger(__name__)


class NovaClient:
    """Client for Amazon Nova reasoning LLM"""
    
    def __init__(self, model_id: Optional[str] = None):
        """
        Initialize Nova client
        
        Args:
            model_id: Nova model ID (defaults to config.NOVA_MODEL_ID)
        """
        self.model_id = model_id or config.NOVA_MODEL_ID
        self.bedrock_runtime = aws_client.get_client('bedrock-runtime')
        
        logger.info(f"Nova client initialized with model: {self.model_id}")
    
    async def invoke(
        self,
        prompt: str,
        system_prompt: Optional[str] = None,
        max_tokens: Optional[int] = None,
        temperature: Optional[float] = None,
        **kwargs
    ) -> Dict[str, Any]:
        """
        Invoke Nova model for reasoning
        
        Args:
            prompt: User prompt/question
            system_prompt: Optional system instructions
            max_tokens: Maximum tokens to generate
            temperature: Sampling temperature (0.0-1.0)
            **kwargs: Additional model parameters
        
        Returns:
            Model response with reasoning
            
        Raises:
            ValueError: If prompt is empty or invalid parameters
        """
        # Input validation
        if not prompt or not prompt.strip():
            raise ValueError("Prompt cannot be empty")
        
        if max_tokens and (max_tokens < 1 or max_tokens > 100000):
            raise ValueError("max_tokens must be between 1 and 100000")
        
        if temperature is not None and (temperature < 0 or temperature > 1):
            raise ValueError("temperature must be between 0.0 and 1.0")
        
        try:
            # Prepare request body for Nova
            # Note: Nova uses inferenceConfig structure, not top-level parameters
            body = {
                "messages": [
                    {
                        "role": "user", 
                        "content": [{"text": prompt.strip()}]
                    }
                ],
                "inferenceConfig": {
                    "temperature": temperature if temperature is not None else config.NOVA_TEMPERATURE,
                    "maxTokens": max_tokens or config.NOVA_MAX_TOKENS
                }
            }
            
            # Add system prompt if provided
            if system_prompt:
                body["system"] = [{"text": system_prompt.strip()}]
            
            logger.debug(f"Invoking Nova model: {self.model_id}")
            
            # Invoke model with retry logic
            response = aws_client.execute_with_retry(
                self.bedrock_runtime.invoke_model,
                modelId=self.model_id,
                body=json.dumps(body)
            )
            
            # Parse response
            if 'body' not in response:
                raise ValueError("Invalid response from Bedrock: missing body")
            
            response_body = json.loads(response['body'].read())
            
            # Nova response structure: output.message.content
            if 'output' in response_body and 'message' in response_body['output']:
                message = response_body['output']['message']
                content_list = message.get('content', [])
                if isinstance(content_list, list) and len(content_list) > 0:
                    content = content_list[0].get('text', '')
                else:
                    logger.warning("Empty content list in Nova response")
                    content = ""
            else:
                logger.warning("Response missing 'output.message' structure, using empty string")
                content = ""
            
            if not content:
                logger.warning("Empty response from Nova")
            
            logger.debug(f"Nova invocation successful, tokens used: {response_body.get('usage', {}).get('totalTokens', 'unknown')}")
            
            return {
                'success': True,
                'content': content,
                'stop_reason': response_body.get('stopReason', 'unknown'),
                'usage': response_body.get('usage', {}),
                'raw_response': response_body
            }
            
        except ValueError as e:
            logger.error(f"Validation error: {str(e)}")
            raise
        except json.JSONDecodeError as e:
            logger.error(f"Failed to parse Nova response: {str(e)}")
            return {
                'success': False,
                'error': f'JSON decode error: {str(e)}',
                'content': None
            }
        except Exception as e:
            error_msg = str(e)
            logger.error(f"Nova invocation failed: {error_msg}", exc_info=True)
            
            # Provide helpful error messages
            if 'ValidationException' in error_msg:
                error_msg = f"Invalid request parameters: {error_msg}"
            elif 'ModelNotReadyException' in error_msg:
                error_msg = "Nova model is not ready. Please enable it in AWS Console."
            elif 'AccessDeniedException' in error_msg:
                error_msg = "Access denied to Bedrock. Check IAM permissions."
            elif 'ThrottlingException' in error_msg:
                error_msg = "Rate limit exceeded. Please try again later."
            
            return {
                'success': False,
                'error': error_msg,
                'content': None
            }
    
    async def analyze_security_risk(
        self,
        vulnerability: Dict[str, Any]
    ) -> Dict[str, Any]:
        """
        Analyze security risk using Nova reasoning
        
        Args:
            vulnerability: Vulnerability details
        
        Returns:
            Risk analysis with score and recommendations
            
        Raises:
            ValueError: If vulnerability data is invalid
        """
        # Input validation
        if not vulnerability:
            raise ValueError("Vulnerability data cannot be empty")
        
        required_fields = ['resource_type', 'resource_id', 'issue']
        missing_fields = [field for field in required_fields if field not in vulnerability]
        if missing_fields:
            raise ValueError(f"Vulnerability missing required fields: {', '.join(missing_fields)}")
        
        try:
            system_prompt = """You are a cybersecurity expert AI analyzing AWS security vulnerabilities.
Your task is to:
1. Analyze the severity and potential impact
2. Provide a risk score (0-10)
3. Recommend remediation actions
4. Explain your reasoning

Be concise, precise, and actionable. Always respond with valid JSON."""

            user_prompt = f"""Analyze this AWS security vulnerability:

Resource Type: {vulnerability.get('resource_type')}
Resource ID: {vulnerability.get('resource_id')}
Issue: {vulnerability.get('issue')}
Details: {json.dumps(vulnerability.get('details', {}), indent=2)}

Provide a JSON response with:
1. risk_score (0-10, float)
2. severity (CRITICAL/HIGH/MEDIUM/LOW)
3. impact_assessment (string)
4. remediation_steps (array of strings)
5. priority (IMMEDIATE/HIGH/MEDIUM/LOW)

Example format:
{{
  "risk_score": 8.5,
  "severity": "HIGH",
  "impact_assessment": "...",
  "remediation_steps": ["Step 1", "Step 2"],
  "priority": "HIGH"
}}"""

            response = await self.invoke(
                prompt=user_prompt,
                system_prompt=system_prompt,
                temperature=0.3,  # Lower temperature for more consistent analysis
                max_tokens=2000
            )
            
            if not response.get('success'):
                logger.warning(f"Nova analysis failed: {response.get('error')}")
                # Return safe default instead of failing
                return self._get_default_analysis(vulnerability)
            
            try:
                # Parse JSON response
                content = response['content']
                
                if not content or not content.strip():
                    logger.warning("Empty response from Nova")
                    return self._get_default_analysis(vulnerability)
                
                # Extract JSON from response (handle markdown code blocks)
                if '```json' in content:
                    content = content.split('```json')[1].split('```')[0].strip()
                elif '```' in content:
                    content = content.split('```')[1].split('```')[0].strip()
                
                analysis = json.loads(content)
                
                # Validate and sanitize response
                risk_score = float(analysis.get('risk_score', 5.0))
                risk_score = max(0.0, min(10.0, risk_score))  # Clamp to 0-10
                
                severity = analysis.get('severity', 'MEDIUM').upper()
                if severity not in ['CRITICAL', 'HIGH', 'MEDIUM', 'LOW', 'INFO']:
                    severity = 'MEDIUM'
                
                priority = analysis.get('priority', 'MEDIUM').upper()
                if priority not in ['IMMEDIATE', 'HIGH', 'MEDIUM', 'LOW']:
                    priority = 'MEDIUM'
                
                return {
                    'success': True,
                    'risk_score': risk_score,
                    'severity': severity,
                    'impact': analysis.get('impact_assessment', 'Impact assessment not available'),
                    'remediation_steps': analysis.get('remediation_steps', []),
                    'priority': priority,
                    'reasoning': content
                }
                
            except (json.JSONDecodeError, ValueError, KeyError) as e:
                # Fallback to text parsing
                logger.warning(f"Failed to parse JSON from Nova response: {str(e)}")
                return self._get_default_analysis(vulnerability, response.get('content', ''))
                
        except ValueError as e:
            logger.error(f"Validation error in analyze_security_risk: {str(e)}")
            raise
        except Exception as e:
            logger.error(f"Unexpected error in analyze_security_risk: {str(e)}", exc_info=True)
            return self._get_default_analysis(vulnerability)
    
    def _get_default_analysis(
        self,
        vulnerability: Dict[str, Any],
        reasoning: str = ""
    ) -> Dict[str, Any]:
        """
        Provide safe default analysis when Nova fails
        
        Args:
            vulnerability: Vulnerability data
            reasoning: Optional reasoning text
        
        Returns:
            Default risk analysis
        """
        # Simple heuristic based on issue keywords
        issue = vulnerability.get('issue', '').lower()
        
        risk_score = 5.0
        severity = 'MEDIUM'
        
        if any(word in issue for word in ['public', 'exposed', 'open', 'admin']):
            risk_score = 8.0
            severity = 'HIGH'
        elif any(word in issue for word in ['encryption', 'unencrypted', 'cleartext']):
            risk_score = 7.0
            severity = 'HIGH'
        elif any(word in issue for word in ['old', 'outdated', 'rotation']):
            risk_score = 6.0
            severity = 'MEDIUM'
        
        return {
            'success': True,
            'risk_score': risk_score,
            'severity': severity,
            'impact': reasoning or 'Automated risk assessment based on issue type',
            'remediation_steps': [
                'Review the security issue',
                'Apply recommended fixes',
                'Verify remediation'
            ],
            'priority': 'MEDIUM',
            'reasoning': reasoning or 'Default analysis (Nova unavailable)'
        }
    
    async def generate_remediation_plan(
        self,
        vulnerability: Dict[str, Any],
        risk_analysis: Dict[str, Any]
    ) -> Dict[str, Any]:
        """
        Generate detailed remediation plan
        
        Args:
            vulnerability: Vulnerability details
            risk_analysis: Risk analysis from Nova
        
        Returns:
            Detailed remediation plan
        """
        system_prompt = """You are an AWS security automation expert.
Generate a precise, executable remediation plan for the security issue.
Include specific AWS CLI commands, IAM policies, or API calls needed."""

        user_prompt = f"""Create a remediation plan for:

Vulnerability: {json.dumps(vulnerability, indent=2)}
Risk Analysis: {json.dumps(risk_analysis, indent=2)}

Provide:
1. Remediation Strategy
2. Specific Actions (AWS CLI commands or API calls)
3. Rollback Plan
4. Verification Steps
5. Estimated Time
6. Risks/Considerations

Format as JSON with 'actions' array."""

        response = await self.invoke(
            prompt=user_prompt,
            system_prompt=system_prompt,
            temperature=0.2
        )
        
        if not response['success']:
            return {
                'success': False,
                'error': response.get('error')
            }
        
        try:
            content = response['content']
            
            # Extract JSON
            if '```json' in content:
                content = content.split('```json')[1].split('```')[0].strip()
            elif '```' in content:
                content = content.split('```')[1].split('```')[0].strip()
            
            plan = json.loads(content)
            
            return {
                'success': True,
                'strategy': plan.get('remediation_strategy', ''),
                'actions': plan.get('actions', []),
                'rollback': plan.get('rollback_plan', ''),
                'verification': plan.get('verification_steps', []),
                'estimated_time': plan.get('estimated_time', 'Unknown'),
                'considerations': plan.get('risks_considerations', []),
                'full_plan': content
            }
            
        except json.JSONDecodeError:
            logger.warning("Failed to parse remediation JSON")
            return {
                'success': True,
                'strategy': response['content'],
                'actions': [],
                'rollback': '',
                'verification': [],
                'estimated_time': 'Unknown',
                'considerations': [],
                'full_plan': response['content']
            }
    
    async def explain_decision(
        self,
        decision: str,
        context: Dict[str, Any]
    ) -> str:
        """
        Generate human-readable explanation for autonomous decision
        
        Args:
            decision: Decision made by agent
            context: Context information
        
        Returns:
            Human-readable explanation
        """
        prompt = f"""Explain this autonomous security decision in simple terms:

Decision: {decision}
Context: {json.dumps(context, indent=2)}

Provide a brief, clear explanation that a non-technical person could understand.
Include why this decision was made and what it accomplishes."""

        response = await self.invoke(
            prompt=prompt,
            temperature=0.5,
            max_tokens=500
        )
        
        if response['success']:
            return response['content']
        else:
            return f"Decision: {decision}"


# Global Nova client instance
nova_client = NovaClient()
