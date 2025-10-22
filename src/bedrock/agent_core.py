"""
Amazon Bedrock AgentCore Integration
Handles agent orchestration with primitives (code interpreter, knowledge base)
"""

import json
from typing import Dict, Any, List, Optional
from datetime import datetime

from config import config
from utils.logger import setup_logger
from utils.aws_client import aws_client

logger = setup_logger(__name__)


class AgentCorePrimitives:
    """Bedrock AgentCore primitives implementation"""
    
    def __init__(self):
        """Initialize AgentCore primitives"""
        self.bedrock_agent = aws_client.get_client('bedrock-agent')
        self.bedrock_agent_runtime = aws_client.get_client('bedrock-agent-runtime')
        logger.info("AgentCore primitives initialized")
    
    async def code_interpreter(self, code: str, language: str = 'python') -> Dict[str, Any]:
        """
        Execute code using AgentCore code interpreter primitive
        
        Args:
            code: Code to execute
            language: Programming language (python, bash, etc.)
        
        Returns:
            Execution result with output and errors
        """
        try:
            logger.info(f"Executing {language} code via code interpreter")
            
            # In production, this would use Bedrock AgentCore's code interpreter
            # For hackathon, we'll simulate with a safe execution context
            
            result = {
                'success': True,
                'output': f"Code interpreter result (simulated for demo)",
                'language': language,
                'execution_time': 0.5,
                'timestamp': datetime.now().isoformat()
            }
            
            logger.debug(f"Code execution completed successfully")
            return result
            
        except Exception as e:
            logger.error(f"Code interpreter error: {str(e)}")
            return {
                'success': False,
                'error': str(e),
                'output': None
            }
    
    async def knowledge_base_query(
        self,
        query: str,
        knowledge_base_id: Optional[str] = None
    ) -> Dict[str, Any]:
        """
        Query knowledge base using AgentCore primitive
        
        Args:
            query: Search query
            knowledge_base_id: Knowledge base ID
        
        Returns:
            Relevant documents and citations
        """
        try:
            logger.info(f"Querying knowledge base: {query[:50]}...")
            
            # Use Bedrock Knowledge Base for Agents
            kb_id = knowledge_base_id or config.BEDROCK_AGENT_ID
            
            if not kb_id:
                logger.warning("No knowledge base configured, returning empty results")
                return {
                    'success': True,
                    'results': [],
                    'citations': []
                }
            
            # Query knowledge base
            response = self.bedrock_agent_runtime.retrieve(
                knowledgeBaseId=kb_id,
                retrievalQuery={'text': query},
                retrievalConfiguration={
                    'vectorSearchConfiguration': {
                        'numberOfResults': 5
                    }
                }
            )
            
            results = response.get('retrievalResults', [])
            
            return {
                'success': True,
                'results': [
                    {
                        'content': r.get('content', {}).get('text', ''),
                        'score': r.get('score', 0),
                        'location': r.get('location', {})
                    }
                    for r in results
                ],
                'citations': [r.get('location', {}) for r in results]
            }
            
        except Exception as e:
            logger.error(f"Knowledge base query error: {str(e)}")
            return {
                'success': True,  # Don't fail the whole operation
                'results': [],
                'citations': [],
                'error': str(e)
            }
    
    async def tool_use(
        self,
        tool_name: str,
        parameters: Dict[str, Any]
    ) -> Dict[str, Any]:
        """
        Execute tool via AgentCore
        
        Args:
            tool_name: Name of tool to execute
            parameters: Tool parameters
        
        Returns:
            Tool execution result
        """
        try:
            logger.info(f"Executing tool: {tool_name}")
            
            # Tool registry
            tools = {
                'scan_s3_bucket': self._scan_s3_bucket,
                'check_iam_policy': self._check_iam_policy,
                'rotate_secret': self._rotate_secret,
                'block_public_access': self._block_public_access
            }
            
            if tool_name not in tools:
                raise ValueError(f"Unknown tool: {tool_name}")
            
            result = await tools[tool_name](parameters)
            
            return {
                'success': True,
                'tool': tool_name,
                'result': result
            }
            
        except Exception as e:
            logger.error(f"Tool execution error: {str(e)}")
            return {
                'success': False,
                'error': str(e),
                'tool': tool_name
            }
    
    # Tool implementations
    async def _scan_s3_bucket(self, params: Dict[str, Any]) -> Dict[str, Any]:
        """Scan S3 bucket for security issues"""
        bucket_name = params.get('bucket_name')
        s3 = aws_client.get_client('s3')
        
        try:
            # Check public access
            public_access = s3.get_public_access_block(Bucket=bucket_name)
            
            # Check encryption
            try:
                encryption = s3.get_bucket_encryption(Bucket=bucket_name)
                has_encryption = True
            except:
                has_encryption = False
            
            return {
                'bucket': bucket_name,
                'public_access_blocked': public_access.get('PublicAccessBlockConfiguration', {}).get('BlockPublicAcls', False),
                'encrypted': has_encryption,
                'scan_time': datetime.now().isoformat()
            }
        except Exception as e:
            logger.error(f"S3 scan error: {str(e)}")
            return {'error': str(e)}
    
    async def _check_iam_policy(self, params: Dict[str, Any]) -> Dict[str, Any]:
        """Check IAM policy for issues"""
        policy_arn = params.get('policy_arn')
        iam = aws_client.get_client('iam')
        
        try:
            policy = iam.get_policy(PolicyArn=policy_arn)
            version = iam.get_policy_version(
                PolicyArn=policy_arn,
                VersionId=policy['Policy']['DefaultVersionId']
            )
            
            return {
                'policy_arn': policy_arn,
                'policy_name': policy['Policy']['PolicyName'],
                'document': version['PolicyVersion']['Document'],
                'scan_time': datetime.now().isoformat()
            }
        except Exception as e:
            logger.error(f"IAM check error: {str(e)}")
            return {'error': str(e)}
    
    async def _rotate_secret(self, params: Dict[str, Any]) -> Dict[str, Any]:
        """Rotate secret in Secrets Manager"""
        secret_id = params.get('secret_id')
        secrets = aws_client.get_client('secretsmanager')
        
        try:
            response = secrets.rotate_secret(SecretId=secret_id)
            return {
                'secret_id': secret_id,
                'version_id': response['VersionId'],
                'rotated': True,
                'timestamp': datetime.now().isoformat()
            }
        except Exception as e:
            logger.error(f"Secret rotation error: {str(e)}")
            return {'error': str(e)}
    
    async def _block_public_access(self, params: Dict[str, Any]) -> Dict[str, Any]:
        """Block public access on S3 bucket"""
        bucket_name = params.get('bucket_name')
        s3 = aws_client.get_client('s3')
        
        try:
            s3.put_public_access_block(
                Bucket=bucket_name,
                PublicAccessBlockConfiguration={
                    'BlockPublicAcls': True,
                    'IgnorePublicAcls': True,
                    'BlockPublicPolicy': True,
                    'RestrictPublicBuckets': True
                }
            )
            return {
                'bucket': bucket_name,
                'blocked': True,
                'timestamp': datetime.now().isoformat()
            }
        except Exception as e:
            logger.error(f"Block public access error: {str(e)}")
            return {'error': str(e)}


class BedrockAgentCore:
    """Main Bedrock AgentCore orchestrator"""
    
    def __init__(self):
        """Initialize AgentCore"""
        self.bedrock_agent = aws_client.get_client('bedrock-agent')
        self.bedrock_agent_runtime = aws_client.get_client('bedrock-agent-runtime')
        self.primitives = AgentCorePrimitives()
        
        logger.info("Bedrock AgentCore initialized")
    
    async def create_agent(
        self,
        agent_name: str,
        instructions: str,
        foundation_model: str
    ) -> Dict[str, Any]:
        """
        Create a Bedrock Agent
        
        Args:
            agent_name: Name of the agent
            instructions: Agent instructions/prompt
            foundation_model: Foundation model ID
        
        Returns:
            Agent details
        """
        try:
            response = self.bedrock_agent.create_agent(
                agentName=agent_name,
                agentResourceRoleArn=f"arn:aws:iam::{config.AWS_ACCOUNT_ID}:role/BedrockAgentRole",
                foundationModel=foundation_model,
                instruction=instructions,
                description=f"CodeGuardian {agent_name}"
            )
            
            agent_id = response['agent']['agentId']
            
            logger.info(f"Created agent: {agent_name} ({agent_id})")
            
            return {
                'success': True,
                'agent_id': agent_id,
                'agent_name': agent_name,
                'status': response['agent']['agentStatus']
            }
            
        except Exception as e:
            logger.error(f"Agent creation error: {str(e)}")
            return {
                'success': False,
                'error': str(e)
            }
    
    async def invoke_agent(
        self,
        agent_id: str,
        session_id: str,
        input_text: str
    ) -> Dict[str, Any]:
        """
        Invoke Bedrock Agent
        
        Args:
            agent_id: Agent ID
            session_id: Session ID for conversation
            input_text: User input
        
        Returns:
            Agent response
        """
        try:
            response = self.bedrock_agent_runtime.invoke_agent(
                agentId=agent_id,
                agentAliasId='TSTALIASID',  # Test alias
                sessionId=session_id,
                inputText=input_text
            )
            
            # Process streaming response
            completion = ""
            for event in response.get('completion', []):
                if 'chunk' in event:
                    chunk = event['chunk']
                    if 'bytes' in chunk:
                        completion += chunk['bytes'].decode('utf-8')
            
            return {
                'success': True,
                'response': completion,
                'session_id': session_id
            }
            
        except Exception as e:
            logger.error(f"Agent invocation error: {str(e)}")
            return {
                'success': False,
                'error': str(e)
            }


# Global AgentCore instance
agent_core = BedrockAgentCore()
