# CI/CD Integration Examples

This directory contains example configuration files for integrating ShieldCheck into various CI/CD platforms.

## Quick Start

1. Choose the appropriate configuration file for your CI/CD platform
2. Copy it to your repository root (or the specified location)
3. Update the `TARGET_DOMAIN` variable to your actual domain
4. Adjust the `COMPLIANCE_THRESHOLD` as needed (default: 75)
5. Commit and push to trigger the pipeline

## Available Platforms

### GitHub Actions
- **File**: `github-actions.yml`
- **Location**: Copy to `.github/workflows/compliance-scan.yml`
- **Features**:
  - Runs on deployments, pushes to main, and pull requests
  - Publishes JUnit test results
  - Comments on pull requests with scan results
  - Uploads artifacts for later review

### GitLab CI/CD
- **File**: `gitlab-ci.yml`
- **Location**: Copy to `.gitlab-ci.yml` in repository root
- **Features**:
  - Separate jobs for main branch and merge requests
  - Scheduled daily scans
  - JUnit test report integration
  - Artifact storage with 30-day retention

### Jenkins
- **File**: `Jenkinsfile`
- **Location**: Copy to `Jenkinsfile` in repository root
- **Features**:
  - Parameterized builds
  - Email notifications (configurable)
  - Build description with compliance score
  - Multiple report formats (XML, JSON, text)

### CircleCI
- **File**: `circleci-config.yml`
- **Location**: Copy to `.circleci/config.yml`
- **Features**:
  - Reusable commands
  - Scheduled nightly scans
  - Docker support
  - Test results and artifact storage

### Azure Pipelines
- **File**: `azure-pipelines.yml`
- **Location**: Copy to `azure-pipelines.yml` in repository root
- **Features**:
  - Multi-stage pipeline
  - PowerShell integration for Windows agents
  - Scheduled scans
  - Email notifications (configurable)

## Configuration

### Environment Variables / Secrets

All platforms support these common configuration variables:

- `TARGET_DOMAIN`: The domain or IP to scan (required)
- `COMPLIANCE_THRESHOLD`: Minimum acceptable score (default: 75)

**Security Note**: Store sensitive values like production domains in your CI/CD platform's secrets/variables feature.

#### GitHub Actions
```yaml
env:
  TARGET_DOMAIN: ${{ secrets.TARGET_DOMAIN }}
```

#### GitLab CI
```yaml
variables:
  TARGET_DOMAIN: "example.com"
```
Or set in Project Settings > CI/CD > Variables

#### Jenkins
```groovy
environment {
    TARGET_DOMAIN = credentials('target-domain')
}
```

#### CircleCI
Set in Project Settings > Environment Variables

#### Azure Pipelines
Set in Pipelines > Library > Variable Groups

### Using Configuration Files

Instead of environment variables, you can use a `.compliance.yml` file:

```yaml
# .compliance.yml
target: example.com
threshold: 75
scans:
  - ssl_certificate
  - network_recon
fail_on: overall
```

Then update your CI/CD command:
```bash
python cli.py --config .compliance.yml --verbose
```

## Output Formats

The scanner supports three output formats:

### 1. Text (Human-readable)
```bash
python cli.py --target example.com --format text
```
Best for: Console output, logs

### 2. JSON (Machine-readable)
```bash
python cli.py --target example.com --format json --output report.json
```
Best for: Post-processing, dashboards, custom integrations

### 3. JUnit XML (CI Integration)
```bash
python cli.py --target example.com --format junit --output results.xml
```
Best for: Native CI/CD test result reporting

## Exit Codes

The CLI returns standard exit codes:

- `0` - Success: Score meets or exceeds threshold
- `1` - Failure: Score below threshold
- `2` - Error: Scan failed due to technical issues

Use these codes to control pipeline behavior:

```bash
# Fail the build if compliance check fails
python cli.py --target example.com --threshold 75

# Continue build even if check fails (warning only)
python cli.py --target example.com --threshold 75 || true
```

## Common Scenarios

### Post-Deployment Validation
Run scan after successful deployment:

```yaml
# GitHub Actions
- name: Deploy application
  run: ./deploy.sh

- name: Validate compliance post-deployment
  run: python cli.py --target ${{ secrets.PRODUCTION_DOMAIN }} --threshold 80
```

### Pull Request Checks
Run on PRs with relaxed threshold:

```bash
python cli.py --target staging.example.com --threshold 60
```

### Scheduled Security Audits
Daily comprehensive scan:

```bash
python cli.py \
  --target example.com \
  --threshold 85 \
  --format json \
  --output "compliance-$(date +%Y%m%d).json"
```

### Selective Scanning
Only run specific scans:

```bash
python cli.py \
  --target example.com \
  --scans ssl_certificate network_recon \
  --threshold 90
```

## Docker Integration

All examples include optional Docker-based scanning. Benefits:

- Consistent environment across platforms
- Isolated dependencies
- Easier debugging

### Using Pre-built Docker Image

Pull and run the official ShieldCheck image:
```bash
docker pull 0x890/shieldcheck:v0.1
docker run --rm 0x890/shieldcheck:v0.1 \
  python cli.py --target example.com --threshold 75 --verbose
```

### Building from Source

Build your own image:
```bash
docker build -t shieldcheck .
docker run --rm shieldcheck \
  python cli.py --target example.com --threshold 75
```

## Troubleshooting

### Scan fails with connection error
- Ensure the target is accessible from CI/CD environment
- Check firewall rules and network policies
- Verify DNS resolution

### Score unexpectedly low
- Run with `--verbose` flag for detailed output
- Check individual module scores in the report
- Review specific issues in JSON output

### JUnit reports not appearing
- Verify output file path is correct
- Ensure `--format junit` is specified
- Check CI/CD platform's artifact/report settings

## Advanced Usage

### Comparing Against Baseline
Store a baseline score and fail if it drops:

```bash
# First run - store baseline
python cli.py --target example.com --format json --output baseline.json

# Subsequent runs - compare
BASELINE_SCORE=$(jq '.results.overall_score' baseline.json)
CURRENT_SCORE=$(python cli.py --target example.com --format json | jq '.results.overall_score')

if [ $CURRENT_SCORE -lt $BASELINE_SCORE ]; then
  echo "Score dropped from $BASELINE_SCORE to $CURRENT_SCORE"
  exit 1
fi
```

### Ignoring Specific Checks
```bash
python cli.py \
  --target example.com \
  --ignore-checks "Server version disclosed" "Weak cipher suite"
```

### Multiple Targets
Scan multiple targets in sequence:

```bash
for domain in example.com api.example.com app.example.com; do
  python cli.py --target $domain --threshold 75
done
```

## Best Practices

1. **Set Appropriate Thresholds**: Start low (60-70) and gradually increase
2. **Use Scheduled Scans**: Run daily to catch new issues early
3. **Store Reports**: Archive reports for compliance audits
4. **Monitor Trends**: Track scores over time
5. **Fail Gracefully**: Use `allow_failure` or `continue-on-error` for initial rollout
6. **Secure Secrets**: Never hardcode production domains in public repos

## Support

For issues or questions about CI/CD integration:
1. Check the main README.md
2. Review the CLI help: `python cli.py --help`
3. Enable verbose mode: `--verbose`
