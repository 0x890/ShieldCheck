# ShieldCheck

A comprehensive security scanning and compliance assessment tool that helps you monitor SSL/TLS certificates, network security, server configurations, and compliance with GDPR and PCI DSS standards.

## Features

- **SSL/TLS Certificate Analysis**: Comprehensive certificate validation, chain verification, protocol checks
- **Network Reconnaissance**: Port scanning, service detection, vulnerability identification
- **Server Security Assessment**: Security headers, configuration checks, version detection
- **Software Security Testing**: Common vulnerability checks, SQL injection/XSS testing
- **Compliance Validation**: GDPR and PCI DSS compliance checks
- **Professional Reporting**: PDF and HTML export capabilities with detailed visualizations
- **CI/CD Integration**: Command-line interface with JUnit XML output for automated testing

## Quick Start

### Installation

1. Clone the repository:
```bash
git clone <repository-url>
cd shieldcheck
```

2. Install dependencies:
```bash
pip install -r requirements.txt
```

3. Run the web interface:
```bash
python app.py
```

4. Open your browser to `http://localhost:5000`

### Using Docker

```bash
# Build the image
docker build -t shieldcheck .

# Run with docker-compose
docker-compose up

# Or pull from Docker Hub
docker pull yourusername/shieldcheck:latest
docker run -p 5000:5000 yourusername/shieldcheck:latest
```

## Usage

### Web Interface

1. Navigate to `http://localhost:5000`
2. Enter the target domain or IP address
3. Select the scans you want to run
4. Click "Start Scan"
5. View results and export to PDF or HTML

### Command-Line Interface (CI/CD)

The CLI is perfect for integrating security scans into your deployment pipeline:

```bash
# Basic scan
python cli.py --target example.com

# Scan with custom threshold
python cli.py --target example.com --threshold 80

# Scan with specific modules
python cli.py --target example.com --scans ssl_certificate network_recon

# Output in different formats
python cli.py --target example.com --format json --output report.json
python cli.py --target example.com --format junit --output results.xml

# Use configuration file
python cli.py --config .compliance.yml
```

#### CLI Options

```
--target, -t          Target domain or IP address to scan
--scans, -s           Specific scans to run (default: all scans)
--threshold           Minimum acceptable score (0-100, default: 75)
--config, -c          Path to configuration file (.compliance.yml)
--format, -f          Output format: json, text, junit (default: text)
--output, -o          Output file path (default: stdout)
--verbose, -v         Enable verbose output
--fail-on             When to fail: any, overall, critical (default: overall)
--ignore-checks       List of check names to ignore
```

#### Exit Codes

- `0` - Success: Score meets or exceeds threshold
- `1` - Failure: Score below threshold
- `2` - Error: Scan failed due to technical issues

### Configuration File

Create a `.compliance.yml` file for consistent scanning:

```yaml
# Target domain to scan
target: example.com

# Scans to run
scans:
  - ssl_certificate
  - network_recon
  - server_security
  - gdpr_compliance

# Minimum acceptable score
threshold: 75

# Output format
format: text

# When to fail
fail_on: overall

# Checks to ignore
ignore_checks:
  - "Server version disclosed in headers"
```

## CI/CD Integration

Integrate the compliance scanner into your deployment pipeline to automatically verify security after each deployment.

### Quick Integration

```bash
# Add to your deployment script
python cli.py --target $PRODUCTION_DOMAIN --threshold 75
```

### Platform-Specific Examples

We provide ready-to-use configuration files for popular CI/CD platforms:

- **GitHub Actions**: `.github/workflows/compliance-scan.yml`
- **GitLab CI/CD**: `.gitlab-ci.yml`
- **Jenkins**: `Jenkinsfile`
- **CircleCI**: `.circleci/config.yml`
- **Azure Pipelines**: `azure-pipelines.yml`

All examples are available in the `cicd_examples/` directory. See [cicd_examples/README.md](cicd_examples/README.md) for detailed instructions.

### GitHub Actions Example

```yaml
name: Security Compliance Scan

on:
  deployment:
  push:
    branches: [main]

jobs:
  compliance-scan:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v3
      - uses: actions/setup-python@v4
        with:
          python-version: '3.11'
      - run: pip install -r requirements.txt
      - run: |
          python cli.py \
            --target ${{ secrets.TARGET_DOMAIN }} \
            --threshold 75 \
            --format junit \
            --output compliance-results.xml
      - uses: EnricoMi/publish-unit-test-result-action@v2
        if: always()
        with:
          files: compliance-results.xml
```

### GitLab CI Example

```yaml
compliance-scan:
  stage: deploy
  image: python:3.11
  before_script:
    - pip install -r requirements.txt
  script:
    - python cli.py --target ${TARGET_DOMAIN} --threshold 75 --format junit --output compliance-results.xml
  artifacts:
    reports:
      junit: compliance-results.xml
```

### Post-Deployment Validation

Add compliance scanning as a post-deployment step:

```bash
#!/bin/bash
# deploy.sh

# Deploy your application
./deploy-app.sh

# Wait for deployment to complete
sleep 30

# Run compliance scan
python cli.py --target $PRODUCTION_DOMAIN --threshold 80 --verbose

if [ $? -eq 0 ]; then
  echo "✅ Deployment passed compliance checks"
else
  echo "❌ Deployment failed compliance checks"
  # Optionally rollback deployment
  # ./rollback.sh
  exit 1
fi
```

## Scoring System

The tool uses a deduction-based scoring system starting at 100 points:

### SSL Certificate (100 points max)
- `-50` Certificate expired
- `-25` Weak TLS protocol (TLS 1.0/1.1)
- `-25` Weak key strength (< 2048 bits RSA)
- `-20` Weak cipher suites
- `-20` Weak signature algorithm (MD5, SHA1)
- `-40` Domain mismatch
- `-30` Chain validation failure

### Network Security (100 points max)
- `-10` per risky open port (FTP, Telnet, RDP, databases)
- `-20` per known vulnerability (CVE)
- `-30` per critical vulnerability
- `-5` Server version disclosure
- `-5` Large attack surface (>10 open ports)

### Overall Score
The overall score is the average of all selected scan modules.

**Score Interpretation:**
- 90-100: Excellent
- 75-89: Good
- 50-74: Fair
- 0-49: Poor

## Available Scans

### ssl_certificate
Analyzes SSL/TLS certificates for:
- Certificate validity and expiration
- Chain of trust
- TLS protocol versions
- Cipher suites
- Key strength
- Signature algorithms

### network_recon
Performs network reconnaissance:
- Port scanning
- Service detection
- Version identification
- Known vulnerability checks (CVE)

### server_security
Checks server security:
- Security headers (HSTS, CSP, X-Frame-Options, etc.)
- Server configuration
- Version disclosure

### software_security
Tests for common vulnerabilities:
- SQL injection
- Cross-site scripting (XSS)
- Directory traversal
- File upload issues

### gdpr_compliance
Validates GDPR compliance:
- Privacy policy presence
- Cookie consent
- Data protection measures
- Contact information

### pci_dss_compliance
Checks PCI DSS compliance:
- SSL/TLS requirements
- Secure protocols
- Strong encryption
- Security headers

## API Endpoints

### POST /api/scan
Run a compliance scan.

**Request:**
```json
{
  "target": "example.com",
  "scan_types": [
    "ssl_certificate",
    "network_recon",
    "server_security"
  ]
}
```

**Response:**
```json
{
  "target": "example.com",
  "timestamp": "2025-11-04T12:00:00",
  "overall_score": 85,
  "status": "Good",
  "results": {
    "ssl_certificate": {
      "score": 90,
      "issues": [],
      "details": {}
    }
  }
}
```

### POST /api/export/pdf
Export scan results to PDF.

**Request:**
```json
{
  "results": { /* scan results */ }
}
```

**Response:** PDF file download

### POST /api/export/html
Export scan results to HTML.

**Request:**
```json
{
  "results": { /* scan results */ }
}
```

**Response:** HTML file download

## Python Module Usage

You can also import the scanner as a Python module:

```python
from scanner import ComplianceScanner

# Initialize scanner
scanner = ComplianceScanner("example.com")

# Run specific scans
results = scanner.run_scan([
    'ssl_certificate',
    'network_recon',
    'server_security'
])

# Access results
print(f"Overall score: {results['overall_score']}")
print(f"Status: {results['status']}")

# Check individual modules
ssl_score = results['results']['ssl_certificate']['score']
print(f"SSL score: {ssl_score}")
```

## Best Practices

### For CI/CD Integration

1. **Start with lower thresholds** (60-70) and gradually increase as you fix issues
2. **Run scans on every deployment** to catch regressions early
3. **Use scheduled scans** for continuous monitoring (daily/weekly)
4. **Store reports as artifacts** for compliance audits
5. **Set up notifications** for failed scans (email, Slack, etc.)
6. **Use configuration files** for consistency across environments
7. **Ignore known exceptions** using `--ignore-checks` to reduce noise

### For Security

1. **Store production domains in secrets** - Never hardcode in CI/CD config
2. **Limit scan frequency** - Respect rate limits and server resources
3. **Review reports regularly** - Don't just rely on pass/fail status
4. **Fix critical issues first** - Prioritize based on severity
5. **Monitor trends over time** - Track improvements and regressions

### For Development

1. **Scan staging before production** - Catch issues early
2. **Use relaxed thresholds for dev/test** - Focus on production compliance
3. **Run specific scans** - Only what's relevant for each environment
4. **Test locally first** - Verify scans work before adding to CI/CD

## Troubleshooting

### Scan fails with connection error
- Ensure the target is accessible from the scanner
- Check firewall rules
- Verify DNS resolution
- Try with `--verbose` flag for details

### SSL verification fails
- Check if the certificate is valid
- Verify the certificate chain
- Ensure system CA certificates are up to date

### Low scores
- Run with `--verbose` for detailed issues
- Check individual module scores
- Review the issues list in JSON output
- Use `--ignore-checks` for known exceptions

### CI/CD integration issues
- Verify exit codes are being checked correctly
- Ensure output file paths are correct for artifact collection
- Check that dependencies are installed in the CI environment
- Use verbose mode to debug in CI logs

## Requirements

- Python 3.11+
- See `requirements.txt` for Python dependencies
- Network access to target domains
- Optional: Docker for containerized deployment

## Development

### Running Tests

```bash
# Run all tests
python -m pytest

# Run specific test file
python test_ssl.py
python test_network_recon.py
```

### Project Structure

```
shieldcheck/
├── app.py                 # Flask web application
├── scanner.py            # Core scanning engine
├── cli.py                # Command-line interface
├── requirements.txt      # Python dependencies
├── Dockerfile           # Docker configuration
├── docker-compose.yml   # Docker Compose setup
├── templates/           # HTML templates
│   └── index.html      # Web interface
├── cicd_examples/       # CI/CD integration examples
│   ├── README.md       # CI/CD documentation
│   ├── github-actions.yml
│   ├── gitlab-ci.yml
│   ├── Jenkinsfile
│   ├── circleci-config.yml
│   └── azure-pipelines.yml
├── tests/               # Test files
│   ├── test_ssl.py
│   └── test_network_recon.py
└── .compliance.yml.example  # Example configuration
```

## Security Considerations

This tool performs active scanning and may:
- Generate network traffic
- Trigger security alerts
- Impact rate limits
- Be considered reconnaissance

**Always:**
- Get proper authorization before scanning
- Only scan systems you own or have permission to test
- Respect robots.txt and security policies
- Use responsibly and ethically

## License

[Your License Here]

## Contributing

Contributions are welcome! Please:
1. Fork the repository
2. Create a feature branch
3. Make your changes
4. Add tests if applicable
5. Submit a pull request

## Support

For issues, questions, or contributions:
- Create an issue on GitHub
- Check existing documentation
- Review CI/CD examples in `cicd_examples/`

## Roadmap

- [ ] Add support for more compliance frameworks (HIPAA, SOC 2)
- [ ] Implement baseline comparison
- [ ] Add webhook notifications
- [ ] Create web dashboard for historical tracking
- [ ] Add support for authenticated scans
- [ ] Implement plugin system for custom checks
