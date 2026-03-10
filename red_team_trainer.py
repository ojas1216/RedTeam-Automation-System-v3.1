
"""
Red Team Attack Automation Training System
Copyright (c) 2026 Ojas Satardekar. All rights reserved.

This software is licensed, not sold. This software is protected by copyright law 
and international treaties. Unauthorized reproduction or distribution of this 
software, or any portion of it, may result in severe civil and criminal penalties.

For license inquiries, contact: ojas191025@gmail.com

Version: 3.1
Author: Ojas Satardekar
"""







"""
Red Team Automation Training System
Fully compatible with red_team_attack_dataset.json v3.1
Tries ALL techniques - Uses ALL tools - Automates everything
"""

import json
import sqlite3
import subprocess
import threading
import queue
import time
import datetime
import hashlib
import os
import sys
import logging
import re
import socket
import ipaddress
import csv
from io import StringIO
from pathlib import Path
from typing import List, Dict, Any, Optional, Tuple
from concurrent.futures import ThreadPoolExecutor, as_completed

# Core ML libraries
from sentence_transformers import SentenceTransformer
import faiss
import chromadb
import numpy as np
from sklearn.feature_extraction.text import TfidfVectorizer

# LLM clients
import ollama
import google.generativeai as genai

# Network and scanning
import nmap
import paramiko
import requests
import feedparser

# Windows specific (if on Windows)
try:
    import winreg
    import win32security
    import win32net
    WINDOWS_AVAILABLE = True
except ImportError:
    WINDOWS_AVAILABLE = False

# Setup logging
logging.basicConfig(
    level=logging.INFO,
    format='%(asctime)s - %(name)s - %(levelname)s - %(message)s',
    handlers=[
        logging.FileHandler('red_team.log'),
        logging.StreamHandler()
    ]
)
logger = logging.getLogger(__name__)

class Config:
    """Central configuration management"""
    
    def __init__(self):
        self.DATASET_PATH = os.getenv('DATASET_PATH', 'red_team_attack_dataset.json')
        self.SQLITE_DB_PATH = os.getenv('SQLITE_DB_PATH', 'red_team_knowledge.db')
        self.FAISS_INDEX_PATH = os.getenv('FAISS_INDEX_PATH', 'red_team_techniques.index')
        self.CHROMA_PERSIST_DIR = os.getenv('CHROMA_PERSIST_DIR', './chroma_redteam')
        self.TRAINING_EXAMPLES_PATH = os.getenv('TRAINING_EXAMPLES_PATH', 'training_examples.json')
        
        self.EMBEDDING_MODEL = os.getenv('EMBEDDING_MODEL', 'all-MiniLM-L6-v2')
        self.OLLAMA_MODEL = os.getenv('OLLAMA_MODEL', 'llama3.2:3b')
        self.GEMINI_MODEL = os.getenv('GEMINI_MODEL', 'gemini-1.5-flash')
        self.GEMINI_API_KEY = os.getenv('GEMINI_API_KEY', '')
        
        self.MAX_WORKERS = int(os.getenv('MAX_WORKERS', '5'))
        self.UPDATE_INTERVAL = int(os.getenv('UPDATE_INTERVAL', '21600'))
        self.COMMAND_TIMEOUT = int(os.getenv('COMMAND_TIMEOUT', '300'))
        self.MAX_RETRIES = int(os.getenv('MAX_RETRIES', '3'))
        self.RETRY_DELAY = int(os.getenv('RETRY_DELAY', '2'))
        
        self.EMBEDDING_DIMENSION = 384
        self.SIMILARITY_THRESHOLD = 0.7

class ToolIntegrator:
    """Manages all open source tools and their execution"""
    
    def __init__(self, config: Config):
        self.config = config
        self.tools = {}
        self.tool_status = {}
        self.tool_versions = {}
        self.available_tools = self._discover_tools()
        self.installation_attempts = {}
        
    def _discover_tools(self) -> Dict[str, bool]:
        """Discover all available tools on the system"""
        tools_to_check = {
            # Reconnaissance tools
            'nmap': ['nmap', 'nmap --version'],
            'masscan': ['masscan', 'masscan --version'],
            'rustscan': ['rustscan', 'rustscan --version'],
            'naabu': ['naabu', 'naabu -version'],
            'theHarvester': ['theHarvester', 'theHarvester -h'],
            'amass': ['amass', 'amass --version'],
            'dnsrecon': ['dnsrecon', 'dnsrecon --version'],
            'sublist3r': ['sublist3r', 'sublist3r --help'],
            'shodan': ['shodan', 'shodan --version'],
            'censys': ['censys', 'censys --version'],
            'p0f': ['p0f', 'p0f -V'],
            'xprobe2': ['xprobe2', 'xprobe2 -V'],
            'whatweb': ['whatweb', 'whatweb --version'],
            'wappalyzer': ['wappalyzer', 'wappalyzer --version'],
            'knockpy': ['knockpy', 'knockpy --version'],
            
            # Exploitation tools
            'metasploit': ['msfconsole', 'msfconsole --version'],
            'searchsploit': ['searchsploit', 'searchsploit --version'],
            'sqlmap': ['sqlmap', 'sqlmap --version'],
            'gophish': ['gophish', 'gophish --version'],
            'setoolkit': ['setoolkit', 'setoolkit --version'],
            'phishery': ['phishery', 'phishery -h'],
            
            # Post-exploitation
            'mimikatz': ['mimikatz', 'mimikatz # version'],
            'powersploit': ['powershell', 'Get-Module PowerSploit'],
            'bloodhound': ['bloodhound', 'bloodhound --version'],
            'impacket': ['impacket-smbexec', 'impacket-smbexec -h'],
            'crackmapexec': ['crackmapexec', 'crackmapexec --version'],
            'psexec': ['psexec', 'psexec /accepteula'],
            'wmiexec': ['wmiexec.py', 'wmiexec.py -h'],
            'smbexec': ['smbexec.py', 'smbexec.py -h'],
            'evil-winrm': ['evil-winrm', 'evil-winrm -h'],
            'pth-winexe': ['pth-winexe', 'pth-winexe -h'],
            
            # Windows tools
            'wmic': ['wmic', 'wmic /?'],
            'schtasks': ['schtasks', 'schtasks /?'],
            'net': ['net', 'net help'],
            'reg': ['reg', 'reg /?'],
            'wevtutil': ['wevtutil', 'wevtutil /?'],
            'certutil': ['certutil', 'certutil /?'],
            'bitsadmin': ['bitsadmin', 'bitsadmin /?'],
            'fltmc': ['fltmc', 'fltmc /?'],
            
            # Linux tools
            'netcat': ['nc', 'nc -h'],
            'socat': ['socat', 'socat -h'],
            'curl': ['curl', 'curl --version'],
            'wget': ['wget', 'wget --version'],
            'ssh': ['ssh', 'ssh -V'],
            'scp': ['scp', 'scp -V'],
            'rsync': ['rsync', 'rsync --version'],
            'ftp': ['ftp', 'ftp -h'],
            'tcpdump': ['tcpdump', 'tcpdump --version'],
            'tshark': ['tshark', 'tshark --version'],
            'wireshark': ['wireshark', 'wireshark --version'],
            'netsniff-ng': ['netsniff-ng', 'netsniff-ng --version'],
            'ngrep': ['ngrep', 'ngrep -V'],
            'systemd': ['systemctl', 'systemctl --version'],
            'crontab': ['crontab', 'crontab -h'],
            'useradd': ['useradd', 'useradd -h'],
            'usermod': ['usermod', 'usermod -h'],
            
            # Defense evasion
            'veil': ['Veil.py', 'Veil.py -h'],
            'shellter': ['shellter', 'shellter -h'],
            'msfvenom': ['msfvenom', 'msfvenom -h'],
            'donut': ['donut', 'donut -h'],
            'upx': ['upx', 'upx --version'],
            'mpress': ['mpress', 'mpress -h'],
            
            # Exfiltration
            'dnscat2': ['dnscat2', 'dnscat2 --version'],
            'icmpsh': ['icmpsh_m.py', 'icmpsh_m.py -h'],
            'swaks': ['swaks', 'swaks --version'],
            '7zip': ['7z', '7z --help'],
            'tar': ['tar', 'tar --version'],
            'zip': ['zip', 'zip --version'],
            'robocopy': ['robocopy', 'robocopy /?'],
            'xcopy': ['xcopy', 'xcopy /?'],
        }
        
        available = {}
        for tool, (cmd, version_cmd) in tools_to_check.items():
            try:
                # Check if tool exists in PATH
                which_cmd = ['which', cmd] if os.name != 'nt' else ['where', cmd]
                result = subprocess.run(which_cmd, capture_output=True, text=True, timeout=5)
                
                if result.returncode == 0:
                    available[tool] = True
                    self.tool_status[tool] = 'available'
                    
                    # Get version if possible
                    try:
                        ver_result = subprocess.run(
                            version_cmd.split(), 
                            capture_output=True, 
                            text=True, 
                            timeout=5
                        )
                        self.tool_versions[tool] = ver_result.stdout.strip()[:100]
                    except (subprocess.TimeoutExpired, Exception) as e:
                        logger.debug(f"Could not get version for {tool}: {e}")
                        self.tool_versions[tool] = 'unknown'
                else:
                    available[tool] = False
                    self.tool_status[tool] = 'missing'
                    
            except (subprocess.TimeoutExpired, FileNotFoundError, Exception) as e:
                logger.debug(f"Error discovering tool {tool}: {e}")
                available[tool] = False
                self.tool_status[tool] = 'error'
        
        return available
    
    def execute_tool(self, tool_name: str, command: str) -> Dict[str, Any]:
        """Execute a tool with proper error handling and retries"""
        
        if not self.available_tools.get(tool_name, False):
            return {
                'success': False,
                'error': f'Tool {tool_name} not available',
                'output': None,
                'command': command
            }
        
        for attempt in range(self.config.MAX_RETRIES):
            try:
                logger.debug(f"Executing command (attempt {attempt + 1}): {command[:100]}...")
                
                result = subprocess.run(
                    command,
                    shell=True,
                    capture_output=True,
                    text=True,
                    timeout=self.config.COMMAND_TIMEOUT
                )
                
                output = {
                    'success': result.returncode == 0,
                    'returncode': result.returncode,
                    'stdout': result.stdout,
                    'stderr': result.stderr,
                    'command': command,
                    'attempt': attempt + 1
                }
                
                if result.returncode == 0:
                    return output
                
                # Exponential backoff before retry
                if attempt < self.config.MAX_RETRIES - 1:
                    wait_time = self.config.RETRY_DELAY * (2 ** attempt)
                    logger.debug(f"Command failed, retrying in {wait_time}s")
                    time.sleep(wait_time)
                    
            except subprocess.TimeoutExpired:
                logger.warning(f"Command timeout after {self.config.COMMAND_TIMEOUT}s")
                if attempt == self.config.MAX_RETRIES - 1:
                    return {
                        'success': False,
                        'error': f'Timeout after {self.config.COMMAND_TIMEOUT}s',
                        'command': command
                    }
                    
            except Exception as e:
                logger.error(f"Error executing command: {e}")
                if attempt == self.config.MAX_RETRIES - 1:
                    return {
                        'success': False,
                        'error': str(e),
                        'command': command
                    }
        
        return {'success': False, 'error': 'Max retries exceeded', 'command': command}
    
    def install_tool(self, tool_name: str) -> bool:
        """Attempt to install missing tools"""
        
        if tool_name in self.installation_attempts:
            if time.time() - self.installation_attempts[tool_name] < 3600:
                logger.info(f"Already attempted to install {tool_name} recently")
                return False
        
        install_commands = {
            'nmap': ['sudo apt-get install -y nmap', 'sudo yum install -y nmap', 'brew install nmap'],
            'masscan': ['sudo apt-get install -y masscan', 'git clone https://github.com/robertdavidgraham/masscan'],
            'theHarvester': ['pip3 install theHarvester'],
            'amass': ['snap install amass', 'go install -v github.com/OWASP/Amass/v3/...@master'],
            'impacket': ['pip3 install impacket'],
            'crackmapexec': ['pip3 install crackmapexec'],
            'shodan': ['pip3 install shodan'],
            'censys': ['pip3 install censys'],
            'whatweb': ['sudo apt-get install -y whatweb', 'brew install whatweb'],
            'dnsrecon': ['pip3 install dnsrecon'],
            'sublist3r': ['pip3 install sublist3r'],
            'rustscan': ['cargo install rustscan'],
            'naabu': ['go install -v github.com/projectdiscovery/naabu/v2/cmd/naabu@latest'],
        }
        
        if tool_name in install_commands:
            logger.info(f"Attempting to install {tool_name}...")
            
            for cmd in install_commands[tool_name]:
                try:
                    result = subprocess.run(cmd, shell=True, capture_output=True, text=True, timeout=300)
                    
                    if result.returncode == 0:
                        logger.info(f"Successfully installed {tool_name}")
                        time.sleep(2)  # Give system time to register
                        
                        # Re-discover tools
                        self.available_tools = self._discover_tools()
                        self.installation_attempts[tool_name] = time.time()
                        
                        return self.available_tools.get(tool_name, False)
                    else:
                        logger.warning(f"Install command failed: {result.stderr[:200]}")
                        
                except Exception as e:
                    logger.error(f"Error during installation: {e}")
                    
            self.installation_attempts[tool_name] = time.time()
            
        return False
    
    def get_tool_summary(self) -> Dict:
        """Get summary of tool availability"""
        return {
            'total_tools': len(self.available_tools),
            'available': sum(1 for v in self.available_tools.values() if v),
            'missing': sum(1 for v in self.available_tools.values() if not v),
            'tools': self.tool_status,
            'versions': self.tool_versions
        }

class AttackEngine:
    """Main engine that tries all possible techniques until success"""
    
    def __init__(self, dataset_path: str, tool_integrator: ToolIntegrator, config: Config):
        self.config = config
        self.dataset = self._load_dataset(dataset_path)
        self.tools = tool_integrator
        self.successful_techniques = []
        self.failed_techniques = []
        self.current_target = None
        self.active_sessions = []  # Track active sessions for cleanup
        self.access_level = 'none'
        self.compromised_hosts = []
        self.sqlite_conn = None
        
    def _load_dataset(self, path: str) -> Dict:
        """Load dataset with error handling"""
        try:
            with open(path, 'r') as f:
                return json.load(f)
        except FileNotFoundError:
            logger.error(f"Dataset not found at {path}")
            raise
        except json.JSONDecodeError as e:
            logger.error(f"Invalid JSON in dataset: {e}")
            raise
    
    def set_sqlite_connection(self, conn):
        """Set SQLite connection for logging"""
        self.sqlite_conn = conn
    
    def _log_attack_history(self, result: Dict):
        """Log attack results to SQLite"""
        if not self.sqlite_conn:
            return
        
        try:
            cursor = self.sqlite_conn.cursor()
            
            # Extract target info
            target = result.get('target', {})
            target_str = target.get('ip', target.get('domain', 'unknown'))
            
            # Extract phase and technique
            phase = result.get('phase', 'unknown')
            technique_used = None
            if result.get('successful_technique'):
                technique_used = result['successful_technique'].get('scenario_id')
            
            cursor.execute('''
                INSERT INTO attack_history 
                (target, phase, technique_used, success, timestamp, output)
                VALUES (?, ?, ?, ?, ?, ?)
            ''', (
                target_str,
                phase,
                technique_used,
                1 if result.get('access_gained', False) else 0,
                datetime.datetime.now().isoformat(),
                json.dumps(result.get('data_gathered', {}), default=str)
            ))
            
            self.sqlite_conn.commit()
            
        except Exception as e:
            logger.error(f"Failed to log attack history: {e}")
    
    def cleanup_sessions(self):
        """Close all active sessions"""
        logger.info(f"Cleaning up {len(self.active_sessions)} active sessions")
        
        for session in self.active_sessions:
            try:
                if hasattr(session, 'close'):
                    session.close()
                elif hasattr(session, 'quit'):
                    session.quit()
            except Exception as e:
                logger.debug(f"Error closing session: {e}")
        
        self.active_sessions = []
    
    def _validate_target(self, target: str) -> bool:
        """Validate target is safe and properly formatted"""
        if not target:
            return False
        
        # Check for command injection attempts
        dangerous_chars = [';', '&', '|', '`', '$', '(', ')', '{', '}']
        if any(c in target for c in dangerous_chars):
            logger.warning(f"Potential command injection in target: {target}")
            return False
        
        return True
    
    def execute_attack_phase(self, phase: str, target: Dict) -> Dict[str, Any]:
        """Execute all techniques for a specific attack phase until one succeeds"""
        
        if not self._validate_target(str(target)):
            return {
                'phase': phase,
                'target': target,
                'error': 'Invalid target',
                'access_gained': False
            }
        
        self.current_target = target
        logger.info(f"Starting {phase} phase against {target.get('ip', target.get('domain', 'unknown'))}")
        
        # Get all scenarios for this phase
        scenarios = [s for s in self.dataset['attack_scenarios'] if s['phase'] == phase]
        
        results = {
            'phase': phase,
            'target': target,
            'start_time': datetime.datetime.now().isoformat(),
            'techniques_tried': [],
            'successful_technique': None,
            'data_gathered': {},
            'access_gained': False
        }
        
        # Try each scenario in order
        for scenario in scenarios:
            logger.info(f"Trying scenario: {scenario['scenario_id']} - {scenario['technique_name']}")
            
            try:
                scenario_result = self._execute_scenario(scenario, target)
                results['techniques_tried'].append(scenario_result)
                
                if scenario_result['success']:
                    logger.info(f"Success with {scenario['scenario_id']}")
                    results['successful_technique'] = scenario_result
                    results['data_gathered'].update(scenario_result.get('data', {}))
                    
                    # If this grants access, mark it
                    if scenario_result.get('access_gained', False):
                        results['access_gained'] = True
                        self.access_level = scenario_result.get('access_level', 'user')
                        self.compromised_hosts.append({
                            'host': target,
                            'access_level': self.access_level,
                            'technique': scenario['scenario_id'],
                            'timestamp': datetime.datetime.now().isoformat()
                        })
                    break
                    
            except Exception as e:
                logger.error(f"Error executing scenario {scenario['scenario_id']}: {e}")
                continue
        
        results['end_time'] = datetime.datetime.now().isoformat()
        
        # Log to database
        self._log_attack_history(results)
        
        return results
    
    def _extract_techniques_from_dict(self, item: Any) -> List[Any]:
        """Recursively extract all techniques from nested structures"""
        techniques = []
        
        if isinstance(item, dict):
            # Check if this is a technique (has tool or command)
            if 'tool' in item or 'command' in item or 'commands' in item:
                techniques.append(item)
            
            # Recursively search values
            for value in item.values():
                techniques.extend(self._extract_techniques_from_dict(value))
                
        elif isinstance(item, list):
            for element in item:
                techniques.extend(self._extract_techniques_from_dict(element))
        
        return techniques
    
    def _execute_scenario(self, scenario: Dict, target: Dict) -> Dict[str, Any]:
        """Execute a single scenario with all its techniques"""
        
        result = {
            'scenario_id': scenario['scenario_id'],
            'technique_name': scenario['technique_name'],
            'attempts': [],
            'success': False,
            'data': {},
            'access_gained': False,
            'access_level': None
        }
        
        # Collect all techniques to try by recursively extracting from the scenario
        techniques_to_try = self._extract_techniques_from_dict(scenario)
        
        # Also check for specific sections that might contain techniques
        if 'tools_and_methods' in scenario:
            techniques_to_try.extend(self._extract_techniques_from_dict(scenario['tools_and_methods']))
        
        if 'alternatives' in scenario:
            techniques_to_try.extend(self._extract_techniques_from_dict(scenario['alternatives']))
        
        # For privilege escalation scenarios, extract from windows_privesc and linux_privesc
        if 'windows_privesc' in scenario:
            techniques_to_try.extend(self._extract_techniques_from_dict(scenario['windows_privesc']))
        
        if 'linux_privesc' in scenario:
            techniques_to_try.extend(self._extract_techniques_from_dict(scenario['linux_privesc']))
        
        # For lateral movement scenarios
        if 'lateral_techniques' in scenario:
            techniques_to_try.extend(self._extract_techniques_from_dict(scenario['lateral_techniques']))
        
        # For evasion techniques
        if 'evasion_techniques' in scenario:
            techniques_to_try.extend(self._extract_techniques_from_dict(scenario['evasion_techniques']))
        
        # Remove duplicates (by converting to strings for comparison)
        unique_techniques = []
        seen = set()
        for tech in techniques_to_try:
            tech_str = json.dumps(tech, sort_keys=True)
            if tech_str not in seen:
                seen.add(tech_str)
                unique_techniques.append(tech)
        
        logger.debug(f"Found {len(unique_techniques)} unique techniques for {scenario['scenario_id']}")
        
        # Try each technique
        for technique in unique_techniques:
            try:
                attempt = self._execute_technique(technique, target, scenario)
                result['attempts'].append(attempt)
                
                if attempt['success']:
                    result['success'] = True
                    result['data'] = attempt.get('data', {})
                    
                    # Check if this grants access
                    if attempt.get('access_gained', False):
                        result['access_gained'] = True
                        result['access_level'] = attempt.get('access_level', 'unknown')
                    break
                    
            except Exception as e:
                logger.error(f"Error executing technique: {e}")
                continue
        
        return result
    
    def _execute_technique(self, technique: Any, target: Dict, scenario: Dict) -> Dict[str, Any]:
        """Execute a single technique with multiple command variants"""
        
        result = {
            'technique': technique,
            'commands_tried': [],
            'success': False,
            'output': None,
            'data': {},
            'access_gained': False
        }
        
        # Extract commands to try
        commands = []
        
        if isinstance(technique, dict):
            if 'commands' in technique and isinstance(technique['commands'], list):
                commands.extend(technique['commands'])
            elif 'command' in technique and isinstance(technique['command'], str):
                commands.append(technique['command'])
            elif 'tool' in technique and 'command' in technique:
                commands.append(technique['command'])
            
            # Check for nested commands in alternatives
            if 'alternatives' in technique and isinstance(technique['alternatives'], list):
                for alt in technique['alternatives']:
                    if isinstance(alt, str):
                        commands.append(alt)
                    elif isinstance(alt, dict) and 'command' in alt:
                        commands.append(alt['command'])
        
        elif isinstance(technique, str):
            commands.append(technique)
        
        # If no commands found, try to extract from the technique directly
        if not commands and isinstance(technique, dict):
            for key, value in technique.items():
                if isinstance(value, str) and ('nmap' in value or 'python' in value or 'cmd' in value or 'powershell' in value):
                    commands.append(value)
        
        logger.debug(f"Found {len(commands)} commands to try")
        
        # Try each command variant
        for cmd in commands:
            if not isinstance(cmd, str):
                continue
            
            # Format command with target details
            try:
                # Create format params from target and scenario
                format_params = {}
                format_params.update(target)
                if 'parameters' in scenario:
                    format_params.update(scenario['parameters'])
                
                formatted_cmd = cmd.format(**format_params)
            except KeyError as e:
                logger.debug(f"Missing format parameter: {e}, using raw command")
                formatted_cmd = cmd
            except Exception as e:
                logger.warning(f"Command formatting failed: {e}, using raw command")
                formatted_cmd = cmd
            
            logger.debug(f"Trying command: {formatted_cmd[:100]}...")
            
            # Execute based on command type
            try:
                if formatted_cmd.startswith('http://') or formatted_cmd.startswith('https://'):
                    attempt = self._execute_api_call(formatted_cmd)
                elif formatted_cmd.startswith(('nmap', 'masscan', 'rustscan', 'naabu')):
                    attempt = self._execute_scan(formatted_cmd)
                elif any(x in formatted_cmd for x in ['ssh', 'smb', 'winrm', 'rdp', 'psexec', 'wmiexec']):
                    attempt = self._execute_connection(formatted_cmd)
                else:
                    tool_name = self._extract_tool_name(formatted_cmd)
                    attempt = self.tools.execute_tool(tool_name, formatted_cmd)
            except Exception as e:
                logger.error(f"Command execution failed: {e}")
                attempt = {'success': False, 'error': str(e)}
            
            result['commands_tried'].append({
                'command': formatted_cmd,
                'success': attempt.get('success', False),
                'output': attempt.get('stdout', '')[:500] if attempt.get('stdout') else None,
                'error': attempt.get('stderr', '')[:500] if attempt.get('stderr') else None
            })
            
            # If this command succeeded, we're done
            if attempt.get('success', False):
                result['success'] = True
                result['output'] = attempt.get('stdout', '')
                
                # Parse output for useful data
                result['data'] = self._parse_output(attempt.get('stdout', ''), scenario)
                
                # Check if this gave us access
                if 'session' in attempt or 'connection' in attempt:
                    result['access_gained'] = True
                    if attempt.get('session'):
                        self.active_sessions.append(attempt['session'])
                break
        
        return result
    
    def _execute_scan(self, command: str) -> Dict[str, Any]:
        """Execute network scan with special handling"""
        try:
            if 'nmap' in command and self.current_target and 'ip' in self.current_target:
                nm = nmap.PortScanner()
                # Extract arguments safely
                args = command.replace('nmap', '').strip()
                result = nm.scan(hosts=self.current_target.get('ip'), arguments=args)
                return {
                    'success': True,
                    'stdout': json.dumps(result, default=str),
                    'data': result
                }
        except Exception as e:
            logger.error(f"Nmap scan failed: {e}")
            return {
                'success': False,
                'error': str(e)
            }
        
        # Fall back to regular command execution
        return self.tools.execute_tool('nmap', command)
    
    def _execute_connection(self, command: str) -> Dict[str, Any]:
        """Execute connection attempt with session tracking"""
        try:
            if 'ssh' in command:
                # Parse SSH command safely
                match = re.search(r'ssh (?:(?P<user>\S+)@)?(?P<host>\S+)', command)
                if match:
                    user = match.group('user') or os.getenv('USER', 'root')
                    host = match.group('host')
                    
                    client = paramiko.SSHClient()
                    client.set_missing_host_key_policy(paramiko.AutoAddPolicy())
                    
                    # Try to connect with timeout
                    client.connect(host, username=user, timeout=10, allow_agent=False, look_for_keys=False)
                    
                    return {
                        'success': True,
                        'session': client,
                        'access_gained': True,
                        'access_level': 'user'
                    }
            
            elif 'smbclient' in command:
                # Parse SMB command for potential connection tracking
                pass
                
        except paramiko.AuthenticationException:
            return {'success': False, 'error': 'Authentication failed'}
        except paramiko.SSHException as e:
            return {'success': False, 'error': f'SSH error: {e}'}
        except Exception as e:
            logger.error(f"Connection error: {e}")
            return {'success': False, 'error': str(e)}
        
        return {'success': False}
    
    def _execute_api_call(self, url: str) -> Dict[str, Any]:
        """Execute API call with rate limiting"""
        try:
            # Add small delay to be polite to APIs
            time.sleep(1)
            
            headers = {'User-Agent': 'RedTeam-Trainer/3.1'}
            response = requests.get(url, timeout=10, headers=headers)
            
            result = {
                'success': response.status_code == 200,
                'stdout': response.text,
                'status_code': response.status_code
            }
            
            # Try to parse JSON if present
            if response.headers.get('content-type', '').startswith('application/json'):
                try:
                    result['data'] = response.json()
                except:
                    pass
            
            return result
            
        except requests.Timeout:
            return {'success': False, 'error': 'API timeout'}
        except requests.RequestException as e:
            return {'success': False, 'error': str(e)}
    
    def _extract_tool_name(self, command: str) -> str:
        """Extract primary tool name from command"""
        # Handle paths and common patterns
        first_word = command.split()[0].split('/')[-1]
        # Remove extensions and common patterns
        tool_name = first_word.split('.')[0]
        return tool_name
    
    def _parse_output(self, output: str, scenario: Dict) -> Dict:
        """Parse command output for useful data"""
        data = {}
        
        if not output:
            return data
        
        # Extract IPs
        ip_pattern = r'\b(?:[0-9]{1,3}\.){3}[0-9]{1,3}\b'
        ips = re.findall(ip_pattern, output)
        if ips:
            data['discovered_ips'] = list(set(ips))
        
        # Extract domains
        domain_pattern = r'\b[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}\b'
        domains = re.findall(domain_pattern, output)
        if domains:
            data['discovered_domains'] = list(set(domains))
        
        # Extract emails
        email_pattern = r'\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Z|a-z]{2,}\b'
        emails = re.findall(email_pattern, output)
        if emails:
            data['discovered_emails'] = list(set(emails))
        
        # Extract ports (common format)
        port_pattern = r'port (\d+)|:(\d+)\s+open'
        ports = re.findall(port_pattern, output)
        if ports:
            data['discovered_ports'] = [p[0] or p[1] for p in ports if any(p)]
        
        # Extract usernames from /etc/passwd style output
        if 'passwd' in output:
            users = re.findall(r'^([^:]+):', output, re.MULTILINE)
            if users:
                data['discovered_users'] = users
        
        return data
    
    def execute_full_attack_chain(self, target: Dict) -> Dict[str, Any]:
        """Execute complete attack chain from recon to access"""
        
        attack_plan = {
            'target': target,
            'start_time': datetime.datetime.now().isoformat(),
            'phases_completed': [],
            'final_access': False,
            'compromised_hosts': [],
            'data_collected': {}
        }
        
        try:
            # Phase 1: Reconnaissance
            logger.info("="*60)
            logger.info("PHASE 1: RECONNAISSANCE")
            logger.info("="*60)
            
            recon_results = self.execute_attack_phase('Reconnaissance', target)
            attack_plan['phases_completed'].append(recon_results)
            attack_plan['data_collected']['recon'] = recon_results.get('data_gathered', {})
            
            if not recon_results.get('data_gathered'):
                logger.warning("No reconnaissance data gathered, using initial target only")
            
            # Phase 2: Scanning & Enumeration
            logger.info("="*60)
            logger.info("PHASE 2: SCANNING & ENUMERATION")
            logger.info("="*60)
            
            # For each discovered target
            targets_to_scan = [target]
            
            # Add discovered IPs from recon
            discovered_ips = recon_results.get('data_gathered', {}).get('discovered_ips', [])
            for ip in discovered_ips[:5]:  # Limit to first 5 to avoid overload
                targets_to_scan.append({'ip': ip, 'source': 'recon'})
            
            for scan_target in targets_to_scan:
                scan_results = self.execute_attack_phase('Scanning & Enumeration', scan_target)
                attack_plan['phases_completed'].append(scan_results)
                
                # Store discovered services
                if 'services' in scan_results.get('data_gathered', {}):
                    if 'services' not in attack_plan['data_collected']:
                        attack_plan['data_collected']['services'] = []
                    attack_plan['data_collected']['services'].extend(scan_results['data_gathered']['services'])
            
            # Phase 3: Exploitation
            logger.info("="*60)
            logger.info("PHASE 3: EXPLOITATION")
            logger.info("="*60)
            
            for exploit_target in targets_to_scan:
                exploit_results = self.execute_attack_phase('Exploitation', exploit_target)
                attack_plan['phases_completed'].append(exploit_results)
                
                if exploit_results.get('access_gained'):
                    attack_plan['final_access'] = True
                    attack_plan['compromised_hosts'].append({
                        'host': exploit_target,
                        'access_level': exploit_results.get('successful_technique', {}).get('access_level', 'user'),
                        'technique': exploit_results.get('successful_technique', {}).get('scenario_id')
                    })
                    break
            
            # Phase 4: Privilege Escalation (if we have access)
            if attack_plan['compromised_hosts']:
                logger.info("="*60)
                logger.info("PHASE 4: PRIVILEGE ESCALATION")
                logger.info("="*60)
                
                for compromised in attack_plan['compromised_hosts']:
                    if compromised['access_level'] != 'root' and compromised['access_level'] != 'SYSTEM':
                        host_info = compromised['host']
                        privesc_results = self.execute_attack_phase('Privilege Escalation', host_info)
                        attack_plan['phases_completed'].append(privesc_results)
                        
                        if privesc_results.get('access_gained'):
                            compromised['access_level'] = privesc_results.get('successful_technique', {}).get('access_level', 'root')
            
            # Phase 5: Persistence (if we have access)
            if attack_plan['compromised_hosts']:
                logger.info("="*60)
                logger.info("PHASE 5: PERSISTENCE")
                logger.info("="*60)
                
                for compromised in attack_plan['compromised_hosts']:
                    persist_results = self.execute_attack_phase('Persistence', compromised['host'])
                    attack_plan['phases_completed'].append(persist_results)
            
            # Phase 6: Lateral Movement (if we have access)
            if attack_plan['compromised_hosts'] and attack_plan['data_collected'].get('services'):
                logger.info("="*60)
                logger.info("PHASE 6: LATERAL MOVEMENT")
                logger.info("="*60)
                
                # Try to move laterally to discovered hosts
                for host_info in targets_to_scan:
                    if host_info not in attack_plan['compromised_hosts']:
                        lateral_results = self.execute_attack_phase('Lateral Movement', host_info)
                        attack_plan['phases_completed'].append(lateral_results)
            
        except Exception as e:
            logger.error(f"Error in attack chain: {e}")
            attack_plan['error'] = str(e)
        
        finally:
            # Always cleanup sessions
            self.cleanup_sessions()
        
        attack_plan['end_time'] = datetime.datetime.now().isoformat()
        
        # Generate summary
        attack_plan['summary'] = self._generate_attack_summary(attack_plan)
        
        return attack_plan
    
    def _generate_attack_summary(self, attack_plan: Dict) -> Dict:
        """Generate summary of attack"""
        
        total_techniques_tried = 0
        successful_techniques = 0
        
        for phase in attack_plan['phases_completed']:
            phase_techniques = phase.get('techniques_tried', [])
            total_techniques_tried += len(phase_techniques)
            
            for technique in phase_techniques:
                if technique.get('success'):
                    successful_techniques += 1
        
        tools_used = set()
        for phase in attack_plan['phases_completed']:
            for technique in phase.get('techniques_tried', []):
                for attempt in technique.get('attempts', []):
                    for cmd in attempt.get('commands_tried', []):
                        if cmd.get('command'):
                            tool = self._extract_tool_name(cmd.get('command', ''))
                            if tool:
                                tools_used.add(tool)
        
        return {
            'total_phases': len(attack_plan['phases_completed']),
            'total_techniques_tried': total_techniques_tried,
            'successful_techniques': successful_techniques,
            'success_rate': (successful_techniques / total_techniques_tried * 100) if total_techniques_tried > 0 else 0,
            'access_achieved': attack_plan['final_access'],
            'hosts_compromised': len(attack_plan['compromised_hosts']),
            'tools_used': list(tools_used)
        }

class RAGTrainer:
    """Trains the RAG model with all attack techniques"""
    
    def __init__(self, dataset_path: str, config: Config):
        self.config = config
        self.dataset_path = dataset_path
        self.dataset = self._load_dataset()
        self.embeddings = None
        self.faiss_index = None
        self.chroma_client = None
        self.chroma_collection = None
        self.training_data = None
        
    def _load_dataset(self) -> Dict:
        """Load dataset with error handling"""
        try:
            with open(self.dataset_path, 'r') as f:
                return json.load(f)
        except Exception as e:
            logger.error(f"Failed to load dataset: {e}")
            raise
    
    def _extract_text_from_scenario(self, scenario: Dict) -> List[Dict]:
        """Extract training examples from scenario"""
        examples = []
        
        # Example 1: Full scenario description
        examples.append({
            'input': f"How to perform {scenario['technique_name']} during {scenario['phase']}",
            'output': json.dumps(scenario),
            'metadata': {
                'phase': scenario['phase'],
                'technique_id': scenario.get('technique_id', ''),
                'scenario_id': scenario['scenario_id']
            }
        })
        
        # Example 2: Specific tool usage - recursively search for tools
        def extract_tools(obj, path=""):
            if isinstance(obj, dict):
                if 'tool' in obj:
                    examples.append({
                        'input': f"How to use {obj['tool']} for {scenario['technique_name']}",
                        'output': json.dumps(obj),
                        'metadata': {'tool': obj['tool'], 'path': path}
                    })
                
                # Recursively search
                for key, value in obj.items():
                    extract_tools(value, f"{path}.{key}" if path else key)
                    
            elif isinstance(obj, list):
                for i, item in enumerate(obj):
                    extract_tools(item, f"{path}[{i}]")
        
        extract_tools(scenario)
        
        return examples
    
    def prepare_training_data(self) -> List[Dict]:
        """Convert dataset to training examples"""
        training_examples = []
        
        for scenario in self.dataset['attack_scenarios']:
            examples = self._extract_text_from_scenario(scenario)
            training_examples.extend(examples)
        
        self.training_data = training_examples
        logger.info(f"Prepared {len(training_examples)} training examples")
        return training_examples
    
    def create_vector_embeddings(self):
        """Create embeddings for all techniques"""
        
        training_data = self.prepare_training_data()
        texts = [ex['input'] for ex in training_data]
        
        logger.info(f"Creating embeddings for {len(training_data)} examples...")
        
        # Use sentence transformers
        try:
            model = SentenceTransformer(self.config.EMBEDDING_MODEL)
            self.embeddings = model.encode(texts, show_progress_bar=True)
            
            # Create FAISS index
            dimension = self.embeddings.shape[1]
            self.faiss_index = faiss.IndexFlatL2(dimension)
            self.faiss_index.add(self.embeddings.astype('float32'))
            
            # Save index
            faiss.write_index(self.faiss_index, self.config.FAISS_INDEX_PATH)
            
            # Save training data
            with open(self.config.TRAINING_EXAMPLES_PATH, 'w') as f:
                json.dump(training_data, f, indent=2)
            
            logger.info(f"Created embeddings for {len(training_data)} training examples")
            
        except Exception as e:
            logger.error(f"Failed to create embeddings: {e}")
            raise
    
    def setup_chromadb(self):
        """Setup ChromaDB for semantic search"""
        try:
            self.chroma_client = chromadb.PersistentClient(path=self.config.CHROMA_PERSIST_DIR)
            
            # Delete existing collection if it exists
            try:
                self.chroma_client.delete_collection("red_team_techniques")
            except:
                pass
            
            self.chroma_collection = self.chroma_client.create_collection(
                name="red_team_techniques",
                metadata={"hnsw:space": "cosine"}
            )
            
            # Add training examples
            if not self.training_data:
                self.prepare_training_data()
            
            # Add in batches to avoid memory issues
            batch_size = 100
            for i in range(0, len(self.training_data), batch_size):
                batch_end = min(i + batch_size, len(self.training_data))
                
                ids = [f"ex_{j}" for j in range(i, batch_end)]
                documents = [ex['input'] for ex in self.training_data[i:batch_end]]
                metadatas = [ex['metadata'] for ex in self.training_data[i:batch_end]]
                
                if self.embeddings is not None:
                    embeddings = [self.embeddings[j].tolist() for j in range(i, batch_end)]
                else:
                    embeddings = None
                
                self.chroma_collection.add(
                    ids=ids,
                    documents=documents,
                    metadatas=metadatas,
                    embeddings=embeddings
                )
            
            logger.info(f"Added {len(self.training_data)} examples to ChromaDB")
            
        except Exception as e:
            logger.error(f"Failed to setup ChromaDB: {e}")
            self.chroma_client = None
    
    def setup_sqlite(self) -> sqlite3.Connection:
        """Setup SQLite for technique storage"""
        try:
            conn = sqlite3.connect(self.config.SQLITE_DB_PATH)
            cursor = conn.cursor()
            
            # Create tables
            cursor.execute('''
                CREATE TABLE IF NOT EXISTS techniques (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    scenario_id TEXT UNIQUE,
                    phase TEXT,
                    technique_id TEXT,
                    technique_name TEXT,
                    full_data TEXT,
                    success_count INTEGER DEFAULT 0,
                    fail_count INTEGER DEFAULT 0,
                    last_used TIMESTAMP
                )
            ''')
            
            cursor.execute('''
                CREATE TABLE IF NOT EXISTS commands (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    technique_id TEXT,
                    tool_name TEXT,
                    command TEXT,
                    success_rate REAL DEFAULT 0,
                    last_success TIMESTAMP
                )
            ''')
            
            cursor.execute('''
                CREATE TABLE IF NOT EXISTS attack_history (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    target TEXT,
                    phase TEXT,
                    technique_used TEXT,
                    success BOOLEAN,
                    timestamp TIMESTAMP,
                    output TEXT
                )
            ''')
            
            cursor.execute('''
                CREATE TABLE IF NOT EXISTS tool_usage (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    tool_name TEXT,
                    command TEXT,
                    success_count INTEGER DEFAULT 0,
                    fail_count INTEGER DEFAULT 0,
                    last_used TIMESTAMP
                )
            ''')
            
            # Insert techniques
            for scenario in self.dataset['attack_scenarios']:
                cursor.execute('''
                    INSERT OR REPLACE INTO techniques 
                    (scenario_id, phase, technique_id, technique_name, full_data)
                    VALUES (?, ?, ?, ?, ?)
                ''', (
                    scenario['scenario_id'],
                    scenario['phase'],
                    scenario.get('technique_id', ''),
                    scenario['technique_name'],
                    json.dumps(scenario)
                ))
            
            conn.commit()
            logger.info("SQLite database setup complete")
            
            return conn
            
        except Exception as e:
            logger.error(f"Failed to setup SQLite: {e}")
            raise

class AttackOrchestrator:
    """Orchestrates the entire attack process with all techniques"""
    
    def __init__(self, config: Config):
        self.config = config
        self.tool_integrator = ToolIntegrator(config)
        self.attack_engine = AttackEngine(config.DATASET_PATH, self.tool_integrator, config)
        self.rag_trainer = RAGTrainer(config.DATASET_PATH, config)
        self.sqlite_conn = None
        self.knowledge_base = {}
        self.attack_queue = queue.Queue()
        self.results_queue = queue.Queue()
        self.workers = []
        self.running = True
        
    def initialize(self):
        """Initialize all components"""
        print("="*60)
        print("INITIALIZING RED TEAM ATTACK ORCHESTRATOR")
        print("="*60)
        
        # Check available tools
        tool_summary = self.tool_integrator.get_tool_summary()
        print(f"\nTool Status:")
        print(f"  Total Tools: {tool_summary['total_tools']}")
        print(f"  Available: {tool_summary['available']}")
        print(f"  Missing: {tool_summary['missing']}")
        
        print("\nAvailable Tools:")
        for tool, available in self.tool_integrator.available_tools.items():
            if available:
                version = self.tool_integrator.tool_versions.get(tool, '')
                print(f"  [AVAILABLE] {tool:15} {version}")
        
        # Train RAG models
        print("\nTraining RAG models...")
        self.rag_trainer.create_vector_embeddings()
        self.rag_trainer.setup_chromadb()
        self.sqlite_conn = self.rag_trainer.setup_sqlite()
        
        # Pass SQLite connection to attack engine
        self.attack_engine.set_sqlite_connection(self.sqlite_conn)
        
        print("\n" + "="*60)
        print("INITIALIZATION COMPLETE")
        print("="*60)
    
    def find_best_technique(self, query: str, phase: str = None) -> List[Dict]:
        """Find the best technique for a given query"""
        
        techniques = []
        
        # Use ChromaDB for semantic search
        if self.rag_trainer.chroma_client and self.rag_trainer.chroma_collection:
            try:
                # Add phase filter if specified
                where = {"phase": phase} if phase else None
                
                results = self.rag_trainer.chroma_collection.query(
                    query_texts=[query],
                    n_results=5,
                    where=where
                )
                
                for i in range(len(results['documents'][0])):
                    similarity = 1.0
                    if 'distances' in results and results['distances']:
                        similarity = 1 - results['distances'][0][i]
                    
                    techniques.append({
                        'technique': results['documents'][0][i],
                        'metadata': results['metadatas'][0][i] if results['metadatas'] else {},
                        'similarity': similarity
                    })
                    
            except Exception as e:
                logger.error(f"ChromaDB query failed: {e}")
        
        # Fallback to SQLite if ChromaDB failed
        if not techniques and self.sqlite_conn:
            try:
                cursor = self.sqlite_conn.cursor()
                cursor.execute('''
                    SELECT technique_name, phase, full_data 
                    FROM techniques 
                    WHERE phase LIKE ? OR technique_name LIKE ?
                    LIMIT 5
                ''', (f'%{phase}%' if phase else '%', f'%{query}%'))
                
                rows = cursor.fetchall()
                for row in rows:
                    techniques.append({
                        'technique': row[0],
                        'metadata': {'phase': row[1]},
                        'similarity': 0.5
                    })
                    
            except Exception as e:
                logger.error(f"SQLite fallback failed: {e}")
        
        return techniques
    
    def parallel_attack(self, targets: List[Dict], max_workers: int = None) -> List[Dict]:
        """Execute attacks in parallel against multiple targets"""
        
        if max_workers is None:
            max_workers = self.config.MAX_WORKERS
        
        results = []
        
        logger.info(f"Starting parallel attack against {len(targets)} targets with {max_workers} workers")
        
        with ThreadPoolExecutor(max_workers=max_workers) as executor:
            future_to_target = {
                executor.submit(self.attack_engine.execute_full_attack_chain, target): target 
                for target in targets
            }
            
            for future in as_completed(future_to_target):
                target = future_to_target[future]
                try:
                    result = future.result(timeout=3600)  # 1 hour timeout
                    results.append(result)
                    
                    if result['final_access']:
                        logger.info(f"Successfully compromised {target}")
                    else:
                        logger.info(f"Failed to compromise {target}")
                        
                except Exception as e:
                    logger.error(f"Error attacking {target}: {e}")
                    results.append({
                        'target': target,
                        'error': str(e),
                        'final_access': False
                    })
        
        return results
    
    def export_results(self, results: List[Dict], format: str = 'json'):
        """Export attack results in various formats"""
        
        timestamp = int(time.time())
        
        if format == 'json':
            filename = f"attack_results_{timestamp}.json"
            with open(filename, 'w') as f:
                json.dump(results, f, indent=2, default=str)
            logger.info(f"Results exported to {filename}")
            print(f"\nResults saved to {filename}")
            
        elif format == 'csv':
            filename = f"attack_results_{timestamp}.csv"
            with open(filename, 'w', newline='') as f:
                writer = csv.writer(f)
                writer.writerow(['Target', 'Access Achieved', 'Hosts Compromised', 'Techniques Tried', 'Success Rate'])
                
                for result in results:
                    target = result.get('target', {})
                    target_str = target.get('ip', target.get('domain', 'unknown'))
                    writer.writerow([
                        target_str,
                        'YES' if result.get('final_access', False) else 'NO',
                        len(result.get('compromised_hosts', [])),
                        result.get('summary', {}).get('total_techniques_tried', 0),
                        f"{result.get('summary', {}).get('success_rate', 0):.1f}%"
                    ])
            
            logger.info(f"Results exported to {filename}")
            print(f"\nResults saved to {filename}")
    
    def _update_from_mitre(self):
        """Fetch latest techniques from MITRE ATT&CK with rate limiting"""
        try:
            # Be polite to APIs
            time.sleep(2)
            
            url = self.dataset['dynamic_update_sources'].get('mitre_attack_json', 
                  'https://raw.githubusercontent.com/mitre/cti/master/enterprise-attack/enterprise-attack.json')
            headers = {'User-Agent': 'RedTeam-Trainer/3.1'}
            
            response = requests.get(url, timeout=30, headers=headers)
            
            if response.status_code == 200:
                mitre_data = response.json()
                
                new_techniques = []
                for obj in mitre_data['objects']:
                    if obj.get('type') == 'attack-pattern':
                        refs = obj.get('external_references', [{}])
                        technique = {
                            'technique_id': refs[0].get('external_id') if refs else None,
                            'technique_name': obj.get('name'),
                            'description': obj.get('description'),
                            'phase': obj.get('kill_chain_phases', [{}])[0].get('phase_name') if obj.get('kill_chain_phases') else None
                        }
                        if technique['technique_id']:
                            new_techniques.append(technique)
                
                # Save to SQLite
                if self.sqlite_conn:
                    cursor = self.sqlite_conn.cursor()
                    
                    for tech in new_techniques[:50]:  # Limit to 50
                        cursor.execute('''
                            INSERT OR IGNORE INTO techniques 
                            (scenario_id, phase, technique_id, technique_name, full_data)
                            VALUES (?, ?, ?, ?, ?)
                        ''', (
                            f"MITRE-{tech['technique_id']}",
                            tech['phase'],
                            tech['technique_id'],
                            tech['technique_name'],
                            json.dumps(tech)
                        ))
                    
                    self.sqlite_conn.commit()
                    
                logger.info(f"Added {len(new_techniques[:50])} techniques from MITRE ATT&CK")
                
            elif response.status_code == 403:
                logger.warning("GitHub rate limit reached, skipping MITRE update")
                
        except Exception as e:
            logger.error(f"MITRE update failed: {e}")
    
    def _update_from_exploit_db(self):
        """Fetch latest exploits with rate limiting"""
        try:
            time.sleep(2)
            
            url = self.dataset['dynamic_update_sources'].get('exploit_db_csv',
                  'https://raw.githubusercontent.com/offensive-security/exploitdb/master/files_exploits.csv')
            headers = {'User-Agent': 'RedTeam-Trainer/3.1'}
            
            response = requests.get(url, timeout=30, headers=headers)
            
            if response.status_code == 200:
                csv_data = StringIO(response.text)
                reader = csv.reader(csv_data)
                
                exploits = []
                for i, row in enumerate(reader):
                    if i >= 100:  # Limit to 100 newest
                        break
                    if len(row) >= 4:
                        exploits.append({
                            'id': row[0],
                            'file': row[1],
                            'description': row[2],
                            'date': row[3]
                        })
                
                logger.info(f"Found {len(exploits)} exploits in database")
                
        except Exception as e:
            logger.error(f"Exploit-DB update failed: {e}")
    
    def _update_from_github(self):
        """Check GitHub for new security tools with rate limiting"""
        try:
            time.sleep(2)
            
            headers = {
                'Accept': 'application/vnd.github.v3+json',
                'User-Agent': 'RedTeam-Trainer/3.1'
            }
            
            response = requests.get(
                'https://api.github.com/search/repositories?q=security+tool&sort=stars', 
                headers=headers, 
                timeout=30
            )
            
            if response.status_code == 200:
                data = response.json()
                tools = data.get('items', [])[:20]
                
                for tool in tools:
                    tool_info = {
                        'name': tool['name'],
                        'description': tool['description'],
                        'url': tool['html_url'],
                        'stars': tool['stargazers_count'],
                        'language': tool['language']
                    }
                    
                    if any(keyword in (tool_info['description'] or '').lower() 
                          for keyword in ['exploit', 'scan', 'pentest', 'hack', 'security']):
                        logger.info(f"Found new tool: {tool_info['name']}")
                        
            elif response.status_code == 403:
                logger.warning("GitHub rate limit reached, skipping update")
                
        except Exception as e:
            logger.error(f"GitHub update failed: {e}")
    
    def _update_from_feeds(self):
        """Check security RSS feeds for new techniques"""
        feeds = [
            'https://packetstormsecurity.com/files/tags/exploit/rss/',
            'https://www.exploit-db.com/rss.xml',
            'https://seclists.org/rss/fulldisclosure.rss'
        ]
        
        for feed_url in feeds:
            try:
                time.sleep(2)
                
                feed = feedparser.parse(feed_url)
                for entry in feed.entries[:5]:
                    logger.info(f"Feed item: {entry.get('title', 'Unknown')}")
                    
            except Exception as e:
                logger.error(f"Feed {feed_url} failed: {e}")
    
    def continuous_improvement(self):
        """Continuously update techniques from open sources"""
        
        while self.running:
            try:
                logger.info("Checking for new techniques...")
                
                self._update_from_mitre()
                self._update_from_exploit_db()
                self._update_from_github()
                self._update_from_feeds()
                
                logger.info(f"Updates complete at {datetime.datetime.now()}")
                
                # Sleep for configured interval
                for _ in range(self.config.UPDATE_INTERVAL // 10):
                    if not self.running:
                        break
                    time.sleep(10)
                
            except Exception as e:
                logger.error(f"Error during update: {e}")
                time.sleep(3600)  # Try again in 1 hour
    
    def interactive_session(self):
        """Interactive red team session"""
        
        print("\n" + "="*60)
        print("AUTONOMOUS RED TEAM AGENT - INTERACTIVE MODE")
        print("="*60)
        print("\nCommands:")
        print("  attack <target>     - Start full attack chain against target")
        print("  recon <target>      - Perform reconnaissance only")
        print("  exploit <target>    - Attempt exploitation")
        print("  privesc             - Attempt privilege escalation on current host")
        print("  lateral <target>    - Attempt lateral movement to target")
        print("  persist             - Establish persistence on current host")
        print("  tools               - List available tools")
        print("  techniques <phase>  - Show available techniques for phase")
        print("  history             - Show attack history")
        print("  update              - Force update from open sources")
        print("  export <format>     - Export results (json/csv)")
        print("  exit                - Quit")
        print("-" * 60)
        
        current_target = None
        last_results = []
        
        while True:
            try:
                cmd = input("\nredteam> ").strip()
                
                if not cmd:
                    continue
                
                cmd_parts = cmd.lower().split()
                command = cmd_parts[0]
                
                if command == 'exit':
                    break
                
                elif command == 'tools':
                    summary = self.tool_integrator.get_tool_summary()
                    print(f"\nTool Status: {summary['available']}/{summary['total_tools']} available")
                    print("\nAvailable Tools:")
                    for tool, available in self.tool_integrator.available_tools.items():
                        if available:
                            version = self.tool_integrator.tool_versions.get(tool, '')
                            print(f"  * {tool} - {version}")
                    
                    print("\nMissing Tools:")
                    for tool, available in self.tool_integrator.available_tools.items():
                        if not available:
                            print(f"  * {tool}")
                
                elif command == 'attack' and len(cmd_parts) >= 2:
                    target = cmd_parts[1]
                    
                    # Validate target
                    if not self.attack_engine._validate_target(target):
                        print("Invalid target format")
                        continue
                    
                    # Parse target (IP or domain)
                    target_info = {}
                    try:
                        ipaddress.ip_address(target)
                        target_info['ip'] = target
                    except:
                        target_info['domain'] = target
                    
                    print(f"\nStarting full attack chain against {target}")
                    print("This may take a while...")
                    
                    # Execute attack
                    result = self.attack_engine.execute_full_attack_chain(target_info)
                    last_results.append(result)
                    
                    # Show summary
                    print("\n" + "="*60)
                    print("ATTACK SUMMARY")
                    print("="*60)
                    print(f"Target: {target}")
                    print(f"Access Achieved: {'YES' if result['final_access'] else 'NO'}")
                    print(f"Hosts Compromised: {len(result['compromised_hosts'])}")
                    print(f"Techniques Tried: {result['summary']['total_techniques_tried']}")
                    print(f"Success Rate: {result['summary']['success_rate']:.1f}%")
                    
                    if result['compromised_hosts']:
                        print("\nCompromised Hosts:")
                        for host in result['compromised_hosts']:
                            host_str = host['host'].get('ip', host['host'].get('domain', 'unknown'))
                            print(f"  * {host_str} - {host['access_level']} access")
                    
                    # Save full results
                    filename = f"attack_result_{target}_{int(time.time())}.json"
                    with open(filename, 'w') as f:
                        json.dump(result, f, indent=2, default=str)
                    print(f"\nFull results saved to {filename}")
                    
                    current_target = target
                
                elif command == 'recon' and len(cmd_parts) >= 2:
                    target = cmd_parts[1]
                    
                    if not self.attack_engine._validate_target(target):
                        print("Invalid target format")
                        continue
                    
                    target_info = {}
                    try:
                        ipaddress.ip_address(target)
                        target_info['ip'] = target
                    except:
                        target_info['domain'] = target
                    
                    print(f"\nReconnaissance on {target}")
                    result = self.attack_engine.execute_attack_phase('Reconnaissance', target_info)
                    last_results.append(result)
                    
                    print("\nDiscovered Information:")
                    for key, value in result.get('data_gathered', {}).items():
                        if value:
                            print(f"  * {key}: {value}")
                
                elif command == 'exploit' and len(cmd_parts) >= 2:
                    target = cmd_parts[1]
                    
                    if not self.attack_engine._validate_target(target):
                        print("Invalid target format")
                        continue
                    
                    target_info = {}
                    try:
                        ipaddress.ip_address(target)
                        target_info['ip'] = target
                    except:
                        target_info['domain'] = target
                    
                    print(f"\nExploitation on {target}")
                    result = self.attack_engine.execute_attack_phase('Exploitation', target_info)
                    last_results.append(result)
                    
                    if result.get('access_gained'):
                        print(f"Exploitation successful!")
                        level = result.get('successful_technique', {}).get('access_level', 'unknown')
                        print(f"Access level: {level}")
                    else:
                        print("Exploitation failed")
                    
                    current_target = target
                
                elif command == 'privesc' and current_target:
                    print(f"\nPrivilege escalation on {current_target}")
                    result = self.attack_engine.execute_attack_phase(
                        'Privilege Escalation', 
                        {'ip': current_target}
                    )
                    last_results.append(result)
                    
                    if result.get('access_gained'):
                        print(f"Privilege escalation successful!")
                        level = result.get('successful_technique', {}).get('access_level', 'unknown')
                        print(f"New access level: {level}")
                    else:
                        print("Privilege escalation failed")
                
                elif command == 'lateral' and len(cmd_parts) >= 2 and current_target:
                    target = cmd_parts[1]
                    
                    print(f"\nLateral movement from {current_target} to {target}")
                    result = self.attack_engine.execute_attack_phase(
                        'Lateral Movement', 
                        {'ip': target}
                    )
                    last_results.append(result)
                    
                    if result.get('access_gained'):
                        print(f"Lateral movement successful!")
                    else:
                        print("Lateral movement failed")
                
                elif command == 'persist' and current_target:
                    print(f"\nEstablishing persistence on {current_target}")
                    result = self.attack_engine.execute_attack_phase(
                        'Persistence', 
                        {'ip': current_target}
                    )
                    last_results.append(result)
                    
                    if result.get('access_gained'):
                        print(f"Persistence established!")
                    else:
                        print("Persistence failed")
                
                elif command == 'techniques' and len(cmd_parts) >= 2:
                    phase = cmd_parts[1]
                    techniques = self.find_best_technique(phase, phase)
                    
                    print(f"\nTechniques for {phase}:")
                    for tech in techniques[:5]:
                        name = tech['metadata'].get('technique_name', 'Unknown')
                        sim = tech.get('similarity', 0)
                        print(f"  * {name} (similarity: {sim:.2f})")
                
                elif command == 'history':
                    if self.sqlite_conn:
                        cursor = self.sqlite_conn.cursor()
                        cursor.execute('''
                            SELECT timestamp, target, phase, success 
                            FROM attack_history 
                            ORDER BY timestamp DESC 
                            LIMIT 10
                        ''')
                        
                        rows = cursor.fetchall()
                        print("\nRecent Attacks:")
                        for row in rows:
                            status = "SUCCESS" if row[3] else "FAILED"
                            print(f"  [{status}] {row[0]} - {row[1]} - {row[2]}")
                    else:
                        print("No history available")
                
                elif command == 'update':
                    print("\nForcing update from open sources...")
                    self._update_from_mitre()
                    self._update_from_exploit_db()
                    self._update_from_github()
                    self._update_from_feeds()
                    print("Update complete")
                
                elif command == 'export' and len(cmd_parts) >= 2:
                    format = cmd_parts[1]
                    if format in ['json', 'csv']:
                        self.export_results(last_results, format)
                    else:
                        print("Supported formats: json, csv")
                
                else:
                    print("Unknown command. Available commands:")
                    print("  attack <target>  recon <target>  exploit <target>  privesc")
                    print("  lateral <target>  persist  tools  techniques <phase>")
                    print("  history  update  export <format>  exit")
                    
            except KeyboardInterrupt:
                print("\nInterrupted")
                break
            except Exception as e:
                logger.error(f"Command error: {e}")
                print(f"Error: {e}")
    
    def shutdown(self):
        """Graceful shutdown"""
        logger.info("Shutting down orchestrator...")
        self.running = False
        self.attack_engine.cleanup_sessions()
        
        if self.sqlite_conn:
            self.sqlite_conn.close()

def main():
    """Main entry point"""
    
    print("""
    ============================================================
        ADVANCED RED TEAM AUTOMATION TRAINING SYSTEM        
        Version 3.1 - Fully Compatible Edition
        Tries ALL techniques - Uses ALL tools               
        Continuous learning from open sources               
    ============================================================
    """)
    
    # Load configuration
    config = Config()
    
    # Check if dataset exists
    if not os.path.exists(config.DATASET_PATH):
        print(f"Error: Dataset not found at {config.DATASET_PATH}")
        print("Please ensure red_team_attack_dataset.json is in the current directory")
        sys.exit(1)
    
    # Initialize orchestrator
    orchestrator = AttackOrchestrator(config)
    
    try:
        # Initialize system
        orchestrator.initialize()
        
        # Start continuous improvement thread
        update_thread = threading.Thread(
            target=orchestrator.continuous_improvement, 
            daemon=True
        )
        update_thread.start()
        
        # Start interactive session
        orchestrator.interactive_session()
        
    except KeyboardInterrupt:
        print("\n\nReceived interrupt signal")
    except Exception as e:
        logger.error(f"Fatal error: {e}")
        print(f"Fatal error: {e}")
    finally:
        orchestrator.shutdown()
        print("\nRed Team System shutdown complete")

if __name__ == "__main__":
    main()