# CI/CD Integration Quick Start Guide

This guide will help you quickly integrate the Security Compliance Scanner into your CI/CD pipeline.

## Installation

```bash
pip install -r requirements.txt
```

## Basic Usage

### 1. Simple Command-Line Scan

```bash
python cli.py --target example.com --threshold 75
```

**Exit codes:**
- `0` = Passed (score >= threshold)
- `1` = Failed (score < threshold)
- `2` = Error during scan

### 2. Using a Configuration File

Create `.compliance.yml`:

```yaml
target: example.com
threshold: 75
scans:
  - ssl_certificate
  - network_recon
  - server_security
fail_on: overall
```

Then run:

```bash
python cli.py --config .compliance.yml
```

### 3. Generate Machine-Readable Output

For CI/CD integration, use JUnit XML format:

```bash
python cli.py --target example.com --format junit --output results.xml
```

## Platform-Specific Integration

### GitHub Actions

Add `.github/workflows/compliance-scan.yml`:

```yaml
name: Security Compliance

on: [push, deployment]

jobs:
  scan:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v3
      - uses: actions/setup-python@v4
        with:
          python-version: '3.11'
      - run: pip install -r requirements.txt
      - run: python cli.py --target ${{ secrets.DOMAIN }} --threshold 75
```

### GitLab CI

Add to `.gitlab-ci.yml`:

```yaml
compliance:
  stage: deploy
  script:
    - pip install -r requirements.txt
    - python cli.py --target ${DOMAIN} --threshold 75
  only:
    - main
```

### Jenkins

Add to `Jenkinsfile`:

```groovy
pipeline {
    agent any
    stages {
        stage('Compliance') {
            steps {
                sh 'pip install -r requirements.txt'
                sh 'python cli.py --target ${DOMAIN} --threshold 75'
            }
        }
    }
}
```

### Azure Pipelines

Add `azure-pipelines.yml`:

```yaml
trigger:
  - main

pool:
  vmImage: 'ubuntu-latest'

steps:
  - task: UsePythonVersion@0
    inputs:
      versionSpec: '3.11'
  - script: |
      pip install -r requirements.txt
      python cli.py --target $(DOMAIN) --threshold 75
    displayName: 'Run Compliance Scan'
```

## Post-Deployment Validation

Add to your deployment script:

```bash
#!/bin/bash

# Deploy your application
./deploy.sh

# Wait for deployment to stabilize
sleep 30

# Run compliance scan
python cli.py --target $PRODUCTION_DOMAIN --threshold 80 --verbose

if [ $? -eq 0 ]; then
  echo "Deployment passed compliance checks"
else
  echo "Deployment failed compliance checks"
  # Optional: rollback
  # ./rollback.sh
  exit 1
fi
```

## Advanced Features

### Selective Scanning

Only run specific security checks:

```bash
python cli.py --target example.com --scans ssl_certificate network_recon
```

### Different Failure Modes

```bash
# Fail on any module below threshold
python cli.py --target example.com --fail-on any

# Fail only on critical issues
python cli.py --target example.com --fail-on critical

# Fail on overall score (default)
python cli.py --target example.com --fail-on overall
```

### Ignoring Known Issues

```bash
python cli.py --target example.com \
  --ignore-checks "Server version disclosed" "Weak cipher suite"
```

### JSON Output for Custom Processing

```bash
python cli.py --target example.com --format json --output report.json

# Parse with jq
SCORE=$(jq '.results.overall_score' report.json)
echo "Compliance score: $SCORE"
```

## Best Practices

1. **Store domains in secrets**: Never hardcode production domains
2. **Start with low thresholds**: Begin at 60-70, gradually increase
3. **Run on every deployment**: Catch regressions early
4. **Archive reports**: Keep for compliance audits
5. **Set up notifications**: Alert on failures
6. **Use verbose mode**: For debugging in CI logs

## Troubleshooting

### Scan fails with connection error

```bash
# Run with verbose output to see detailed error
python cli.py --target example.com --verbose
```

### Exit code 2 (Error)

Check:
- Target is accessible
- Dependencies are installed
- Network connectivity
- Firewall rules

### Score unexpectedly low

```bash
# Generate JSON report to see specific issues
python cli.py --target example.com --format json --output report.json
cat report.json | jq '.results'
```

## Examples by Use Case

### Daily Security Audit

```bash
# Run comprehensive scan and store report
python cli.py \
  --target example.com \
  --threshold 85 \
  --format json \
  --output "compliance-$(date +%Y%m%d).json"
```

### Pre-Production Check

```bash
# Run with relaxed threshold for staging
python cli.py --target staging.example.com --threshold 60
```

### Production Deployment Gate

```bash
# Run with strict threshold and all scans
python cli.py \
  --target production.example.com \
  --threshold 90 \
  --verbose
```

### Multiple Targets

```bash
# Scan multiple domains in sequence
for domain in example.com api.example.com app.example.com; do
  echo "Scanning $domain..."
  python cli.py --target $domain --threshold 75 || exit 1
done
```

## Getting Help

- See full documentation: `README.md`
- CLI help: `python cli.py --help`
- CI/CD examples: `cicd_examples/` directory
- Configuration example: `.compliance.yml.example`

## Next Steps

1. Copy appropriate CI/CD example from `cicd_examples/`
2. Update target domain and threshold
3. Add to your repository
4. Configure secrets/variables in your CI/CD platform
5. Push and watch it run!

For detailed CI/CD integration examples, see [`cicd_examples/README.md`](cicd_examples/README.md)
