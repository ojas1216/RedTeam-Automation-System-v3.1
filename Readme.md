


## License

This software is Copyright (c) 2026 Ojas Satardekar. All rights reserved.

This software is licensed, not sold. A lifetime commercial license is granted 
to the original purchaser for internal business use only. Redistribution, 
resale, or sharing of this software is strictly prohibited.

For license inquiries: ojas191025@gmail.com














# Red Team Attack Automation Training System - Version 3.1

A comprehensive system for training and deploying an autonomous red team agent using RAG (Retrieval-Augmented Generation) with Ollama, Gemini, FAISS, ChromaDB, Sentence Transformers, and SQLite.

## System Overview

This system provides:
- Complete dataset with 250+ attack scenarios covering all phases (Reconnaissance, Scanning and Enumeration, Exploitation, Privilege Escalation, Persistence, Lateral Movement, Defense Evasion, Exfiltration)
- Multi-technique approach - tries ALL possible methods until success
- Tool integration - automatically detects and uses 75+ open source security tools
- Continuous learning - updates from MITRE ATT and CK, Exploit-DB, GitHub, security feeds
- RAG training pipeline - creates vector embeddings for semantic search
- Parallel attack capability - attacks multiple targets simultaneously
- Comprehensive logging and result export (JSON, CSV)

## Version 3.1 Features

- Recursive technique extraction - finds ALL techniques regardless of nesting
- Complete tool discovery - detects 75+ security tools
- Session management - tracks and cleans up SSH sessions
- Multiple attack phases - recon, scan, exploit, privesc, persist, lateral, exfil
- Dynamic update sources - uses URLs from dataset
- Export formats - JSON and CSV results
- SQLite database - tracks all attacks and techniques
- ChromaDB plus FAISS - semantic search and fast retrieval
- Ollama plus Gemini integration - LLM-powered command generation
- Fallback mechanisms - tries alternatives when tools missing

## File Structure

Place these files in your working directory:

- red_team_attack_dataset.json - Complete attack scenarios dataset (250+ scenarios)
- red_team_trainer.py - Main training script (version 3.1)
- requirements.txt - Python dependencies
- README.md - This file
- .env - Configuration (optional, create your own)

The following files and folders are auto-generated when you run the system:

- red_team.log - Log file
- red_team_knowledge.db - SQLite database
- red_team_techniques.index - FAISS vector index
- training_examples.json - Training data
- chroma_redteam/ - ChromaDB data folder
- attack_results_*.json/csv - Attack results

## Installation Guide

### Step 1: System Requirements

- Python 3.8 or higher
- 4GB RAM minimum (8GB recommended)
- 2GB free disk space
- Internet connection for first setup and updates

### Step 2: Install System Dependencies

For Ubuntu/Debian systems:
```bash
sudo apt-get update
sudo apt-get install -y python3 python3-pip python3-venv nmap masscan whois dnsutils git curl wget
```

For CentOS/RHEL systems:
```bash
sudo yum install -y python3 python3-pip nmap whois bind-utils git curl wget
```

For macOS systems:
```bash
brew install python3 nmap masscan whois git curl wget
```

### Step 3: Python Environment Setup

Create a virtual environment:
```bash
python3 -m venv redteam_env
```
Activate the virtual environment:

On Linux/macOS:
```bash
source redteam_env/bin/activate
```
On Windows:
```bash
redteam_env\Scripts\activate
```
Upgrade pip:
```bash
pip install --upgrade pip
```

### Step 4: Install Python Dependencies

Create a file named requirements.txt with the content provided at the end of this document.

Then run:
```bash
pip install -r requirements.txt
```
### Step 5: LLM Setup (Optional but Recommended)

Ollama Installation (Linux/macOS):
```bash
curl -fsSL https://ollama.ai/install.sh | sh
```

Pull required models:
```bash
ollama pull llama3.2:3b
ollama pull mistral
```


Gemini API Setup:
1. Go to https://makersuite.google.com/app/apikey
2. Create a new API key
3. Set the API key as an environment variable:
   export GEMINI_API_KEY="your_actual_gemini_api_key_here"
   
   Or create a .env file in the same directory with:
   GEMINI_API_KEY=your_actual_gemini_api_key_here

### Step 6: Optional - Install Additional Security Tools

The system works with available tools. For best results, install:

Python tools:
```bash
pip install theHarvester shodan censys impacket crackmapexec
```

Go tools (requires Go):
```bash
go install -v github.com/OWASP/Amass/v3/...@master
go install -v github.com/projectdiscovery/naabu/v2/cmd/naabu@latest
```

Rust tools (requires Rust):
```bash
cargo install rustscan
```


Metasploit (Linux):
```bash
curl https://raw.githubusercontent.com/rapid7/metasploit-omnibus/master/config/templates/metasploit-framework-wrappers/msfupdate.erb > msfinstall
chmod 755 msfinstall
sudo ./msfinstall
```



## Running the System

### Initial Launch
Make sure your virtual environment is activated:
```bash
source redteam_env/bin/activate  (Linux/macOS)
or
redteam_env\Scripts\activate     (Windows)
```

Run the trainer:
```bash
python red_team_trainer.py
```


On first run, the system will:
1. Detect all available tools on your system
2. Create vector embeddings from the dataset
3. Setup ChromaDB and FAISS indexes
4. Initialize SQLite database
5. Start the interactive command interface

### Interactive Commands

Once running, you can use these commands:

attack <target>     - Start full attack chain against target (IP or domain)
recon <target>      - Perform reconnaissance only
exploit <target>    - Attempt exploitation
privesc             - Attempt privilege escalation on current host
lateral <target>    - Attempt lateral movement to target
persist             - Establish persistence on current host
tools               - List available tools
techniques <phase>  - Show available techniques for a specific phase
history             - Show attack history
update              - Force update from open sources
export <format>     - Export results (json or csv)
exit                - Quit

### Command Examples
```bash
redteam> attack 192.168.1.100
redteam> recon example.com
redteam> exploit 10.0.0.50
redteam> privesc
redteam> lateral 192.168.1.101
redteam> persist
redteam> tools
redteam> techniques reconnaissance
redteam> history
redteam> export csv
redteam> exit
```

## Attack Phases

The system executes attacks in these phases:

### Phase 1: Reconnaissance
- Passive OSINT gathering (theHarvester, Amass, dnsrecon)
- Active scanning (nmap, masscan, rustscan)
- OS fingerprinting (p0f, xprobe2)
- Web technology identification (whatweb, wappalyzer)

### Phase 2: Scanning and Enumeration
- Port scanning (nmap, masscan, naabu)
- Service detection and version fingerprinting
- Account discovery (net, powershell, enum4linux)
- System information discovery
- Network share discovery

### Phase 3: Exploitation
- Automatic exploit matching (searchsploit)
- Metasploit automation
- Custom exploit execution (EternalBlue, ProxyLogon)
- Command and script execution

### Phase 4: Privilege Escalation
- Windows techniques (token impersonation, UAC bypass, service exploitation, kernel exploits)
- Linux techniques (SUID, sudo, kernel exploits, capabilities, cron jobs)
- Automated enumeration (WinPEAS, LinPEAS, PowerUp)

### Phase 5: Persistence
- Windows persistence (registry, services, scheduled tasks, startup folder)
- Linux persistence (cron, systemd, SSH keys, bashrc)
- Account manipulation

### Phase 6: Lateral Movement
- SMB movement (psexec, wmiexec, smbexec)
- WinRM movement (evil-winrm)
- SSH movement
- RDP movement
- Pass-the-hash, pass-the-ticket

### Phase 7: Defense Evasion
- Antivirus evasion (Veil, Shellter, msfvenom)
- Logging disabling
- AMSI bypass
- AppLocker bypass
- Masquerading

### Phase 8: Exfiltration
- Exfiltration over C2 channels
- DNS exfiltration
- HTTP/HTTPS exfiltration
- ICMP exfiltration
- Physical medium exfiltration

## Output and Logging

- Attack results are saved to attack_result_<target>_<timestamp>.json
- SQLite database red_team_knowledge.db tracks all attempts
- Vector indexes are saved for quick retrieval
- Attack history is viewable with the history command
- Results can be exported to JSON or CSV with the export command
- Detailed logs are written to red_team.log

## Configuration

You can customize settings by creating a .env file:

DATASET_PATH=red_team_attack_dataset.json
SQLITE_DB_PATH=red_team_knowledge.db
FAISS_INDEX_PATH=red_team_techniques.index
CHROMA_PERSIST_DIR=./chroma_redteam
TRAINING_EXAMPLES_PATH=training_examples.json

EMBEDDING_MODEL=all-MiniLM-L6-v2
OLLAMA_MODEL=llama3.2:3b
GEMINI_MODEL=gemini-1.5-flash
GEMINI_API_KEY=your_key_here

MAX_WORKERS=5
UPDATE_INTERVAL=21600
COMMAND_TIMEOUT=300
MAX_RETRIES=3
RETRY_DELAY=2

## Continuous Learning

The system automatically updates from these sources every 6 hours:

- MITRE ATT and CK framework (new techniques)
- Exploit-DB (new exploits)
- GitHub trending security tools
- Security RSS feeds (Packet Storm, Seclists, Exploit-DB RSS)

To force an update manually, use the update command.

## Troubleshooting

### Issue: Module not found errors

Solution: Install missing dependencies
```bash
pip install -r requirements.txt --upgrade
```
### Issue: Tools not detected

Solution: Check if tool is installed
```bash
which nmap  (Linux/macOS)
where nmap  (Windows)
```

If not installed, install it:
```bash
sudo apt-get install nmap  (Ubuntu)
```

### Issue: SQLite database locked

Solution: Remove and recreate
```bash
rm red_team_knowledge.db
```
The system will recreate it on next run

### Issue: Out of memory during large scans

Solution: Edit .env file and reduce parallel workers
```bash
MAX_WORKERS=2
```

### Issue: Gemini API not working

Solution: Check API key is set correctly
The system will automatically fall back to Ollama

### Issue: Commands failing with formatting errors

Solution: The system handles formatting errors gracefully and falls back to raw commands

### Issue: No techniques found for a phase

Solution: Ensure the dataset file is complete and properly formatted
Check that the phase name matches exactly (case sensitive)

## Verifying Installation

Run this test to verify everything is working:
```bash
python -c "
import sys
print('Python version:', sys.version)
try:
    import sentence_transformers
    print('OK sentence-transformers')
except: print('MISSING sentence-transformers')
try:
    import faiss
    print('OK faiss')
except: print('MISSING faiss')
try:
    import chromadb
    print('OK chromadb')
except: print('MISSING chromadb')
try:
    import ollama
    print('OK ollama')
except: print('MISSING ollama')
try:
    import nmap
    print('OK python-nmap')
except: print('MISSING python-nmap')
"
```

## Security and Legal Notice

IMPORTANT: This tool is for authorized security testing only. By using this software, you agree to:

1. Only test systems you own or have explicit written permission to test
2. Comply with all applicable local, state, and federal laws
3. Not use for any illegal or unauthorized purpose
4. Accept full responsibility for any damages caused by misuse

The authors and contributors are not responsible for misuse or illegal activities.

## Support

If you encounter issues:

1. Check the troubleshooting section above
2. Review red_team.log for detailed error messages
3. Verify all dependencies are installed
4. Check system resources (memory, disk space)
5. Ensure target accessibility and permissions
6. Verify the dataset file is in the correct location

For bugs or feature requests, please provide:
- Full error message
- System information (OS, Python version)
- Steps to reproduce
- Relevant log output

## Version History

- Version 3.1 (Current) - Enhanced with recursive technique extraction, complete tool discovery, session management, multiple export formats
- Version 3.0 - Initial release with full RAG pipeline and tool integration
