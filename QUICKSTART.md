# Quick Start Guide

Get up and running with the Cybersecurity Utility in 5 minutes.

## Installation

```bash
# Clone or extract the project
cd cybersecurity_utility

# Create virtual environment
python -m venv venv
source venv/bin/activate  # On Windows: venv\Scripts\activate

# Install dependencies
pip install -r requirements.txt
```

## First Steps

### 1. Generate a Strong Password

```bash
python main.py password generate --length 16
```

Expected output:
```
Enter password prompt or see it displayed
Generated password: K#mP9@xL2$vR4nQw
Strength: EXCELLENT (Score: 10/10)
```

### 2. Encrypt a Text File

Create a file with sensitive content:
```bash
echo "My secret data here" > secret.txt
```

Encrypt it:
```bash
python main.py encrypt text secret_encrypted.bin --text "My secret data here"
```

### 3. Analyze Password Strength

```bash
python main.py password analyze "MyPassword123!"
```

Output:
```
Password Analysis:
  Length: 14
  Strength: GOOD
  Score: 8/10

Character Types:
  Lowercase: ✓
  Uppercase: ✓
  Digits: ✓
  Special: ✗

Suggestions:
  • Include special characters for better security
```

### 4. View Security Configuration

```bash
python main.py config show
```

### 5. Run All Tests

```bash
pytest tests/ -v
```

## Common Tasks

### Encrypt a Sensitive File

```bash
python main.py encrypt file my_document.pdf my_document.encrypted
```

When prompted, enter a strong password.

### Decrypt a File

```bash
python main.py encrypt decrypt_file my_document.encrypted my_document.pdf
```

### Scan Your Local Network (Linux/Mac)

```bash
python main.py network scan_network 192.168.1.0/24
```

### Scan Specific Host for Web Ports

```bash
python main.py network scan_host 192.168.1.100 --ports 80,443,8080
```

### Save Scan Report (Encrypted)

```bash
python main.py network scan_network 192.168.1.0/24 \
    --output scan_report.encrypted \
    --encrypt
```

## Using as a Library

```python
from cybersec.encryption_engine import EncryptionEngine
from cybersec.password_manager import PasswordManager

# Encrypt text
engine = EncryptionEngine()
encrypted = engine.encrypt_text("Secret", b"password")

# Generate password
manager = PasswordManager()
strong_pwd = manager.generate_password(20)
analysis = manager.analyze_password(strong_pwd)
print(f"Strength: {analysis['strength']}")
```

## Configuration

Edit `config/default_config.yaml` to customize:

```yaml
password:
  min_length: 20              # Increase password requirements
  require_special: true
  
encryption:
  algorithm: "ChaCha20"       # Use ChaCha20 instead of AES
  
network:
  common_ports_only: false    # Scan all ports (slower)
```

## Troubleshooting

### Import errors?
```bash
export PYTHONPATH="${PYTHONPATH}:$(pwd)/src"
python main.py --help
```

### Permission denied on network scan?
- May need admin/sudo on Windows/Linux
- Check firewall settings
- Ensure network permissions are granted

### Tests failing?
```bash
# See detailed output
pytest tests/ -v -s

# Run specific test
pytest tests/test_cybersec.py::TestEncryptionEngine -v
```

## Next Steps

1. Read [README.md](README.md) for comprehensive documentation
2. Check [examples.py](examples.py) for usage patterns
3. Review [config/default_config.yaml](config/default_config.yaml) for options
4. Explore API in [src/cybersec/](src/cybersec/)

## Key Features at a Glance

✅ **Encryption**: AES-256-GCM, ChaCha20, RSA  
✅ **Passwords**: Strong generation, strength analysis, compliance checking  
✅ **Network**: Async scanning, vulnerability detection  
✅ **Security**: Session management, access control, audit logging  
✅ **Configuration**: YAML/JSON config, structured logging  
✅ **CLI**: Full command-line interface  
✅ **Tests**: Comprehensive unit test coverage  

## Security Reminders

🔒 **NEVER**:
- Share your master password in plain text
- Commit encrypted files with weak passwords
- Log sensitive data (it's filtered by default)
- Use with unsecured network connections

✅ **ALWAYS**:
- Use strong master passwords (16+ characters)
- Keep passwords in secure password manager
- Run on trusted systems
- Review audit logs periodically

## Getting Help

1. Check logs: `tail -f logs/cybersec.log`
2. Enable debug mode: Edit config, set `log_level: DEBUG`
3. Run examples: `python examples.py`
4. Review test code: `tests/test_cybersec.py`

---

**Ready?** Start with: `python main.py password generate`
