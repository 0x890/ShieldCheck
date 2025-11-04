#!/usr/bin/env python3
"""
Compliance Scanner CLI - CI/CD Integration Tool

This CLI tool allows you to run security compliance scans as part of your CI/CD pipeline.
It provides exit codes and various output formats suitable for automated testing.

Exit Codes:
    0 - All checks passed (score >= threshold)
    1 - Checks failed (score < threshold)
    2 - Error occurred during scanning

Usage:
    python cli.py --target example.com --threshold 75
    python cli.py --config .compliance.yml
    python cli.py --target example.com --scans ssl_certificate network_recon --format junit
"""

import sys
import json
import argparse
import yaml
import os
from pathlib import Path
from datetime import datetime
from typing import Dict, List, Any, Optional
from scanner import ComplianceScanner


# Unicode support for cross-platform output
def safe_print(text, file=None):
    """Print text with fallback for Windows console encoding issues."""
    if file is None:
        file = sys.stdout
    try:
        print(text, file=file)
    except UnicodeEncodeError:
        # Fallback to ASCII-compatible characters
        text = text.replace('✓', '[OK]').replace('✗', '[X]').replace('🔍', '[SCAN]').replace('≥', '>=')
        print(text, file=file)


# Symbols with fallback for Windows
class Symbols:
    """Cross-platform symbols with ASCII fallback."""
    if os.name == 'nt':  # Windows
        CHECK = '[OK]'
        CROSS = '[X]'
        SEARCH = '[SCAN]'
        GTE = '>='
    else:  # Unix-like systems
        CHECK = '✓'
        CROSS = '✗'
        SEARCH = '🔍'
        GTE = '≥'


class CLIScanner:
    """CLI wrapper for ComplianceScanner with CI/CD integration features."""

    DEFAULT_SCANS = [
        'ssl_certificate',
        'network_recon',
        'server_security',
        'software_security',
        'gdpr_compliance',
        'pci_dss_compliance'
    ]

    def __init__(self):
        self.parser = self._create_parser()
        self.config: Dict[str, Any] = {}

    def _create_parser(self) -> argparse.ArgumentParser:
        """Create and configure argument parser."""
        parser = argparse.ArgumentParser(
            description='Security Compliance Scanner for CI/CD Integration',
            formatter_class=argparse.RawDescriptionHelpFormatter,
            epilog=__doc__
        )

        parser.add_argument(
            '--target', '-t',
            type=str,
            help='Target domain or IP address to scan'
        )

        parser.add_argument(
            '--scans', '-s',
            nargs='+',
            choices=self.DEFAULT_SCANS,
            help='Specific scans to run (default: all scans)'
        )

        parser.add_argument(
            '--threshold',
            type=int,
            default=75,
            help='Minimum acceptable score (0-100, default: 75)'
        )

        parser.add_argument(
            '--config', '-c',
            type=str,
            help='Path to configuration file (.compliance.yml)'
        )

        parser.add_argument(
            '--format', '-f',
            choices=['json', 'text', 'junit'],
            default='text',
            help='Output format (default: text)'
        )

        parser.add_argument(
            '--output', '-o',
            type=str,
            help='Output file path (default: stdout)'
        )

        parser.add_argument(
            '--verbose', '-v',
            action='store_true',
            help='Enable verbose output'
        )

        parser.add_argument(
            '--fail-on',
            choices=['any', 'overall', 'critical'],
            default='overall',
            help='When to fail: any module, overall score, or critical issues only'
        )

        parser.add_argument(
            '--ignore-checks',
            nargs='+',
            help='List of check names to ignore in pass/fail determination'
        )

        return parser

    def load_config(self, config_path: str) -> Dict[str, Any]:
        """Load configuration from YAML file."""
        try:
            with open(config_path, 'r') as f:
                config = yaml.safe_load(f)
                if self.verbose:
                    print(f"{Symbols.CHECK} Loaded configuration from {config_path}", file=sys.stderr)
                return config or {}
        except FileNotFoundError:
            print(f"{Symbols.CROSS} Configuration file not found: {config_path}", file=sys.stderr)
            sys.exit(2)
        except yaml.YAMLError as e:
            print(f"{Symbols.CROSS} Error parsing configuration file: {e}", file=sys.stderr)
            sys.exit(2)

    def merge_config(self, args: argparse.Namespace) -> Dict[str, Any]:
        """Merge configuration from file and command-line arguments."""
        config = {}

        # Load config file if provided
        if args.config:
            config = self.load_config(args.config)

        # Command-line arguments override config file
        if args.target:
            config['target'] = args.target
        if args.scans:
            config['scans'] = args.scans
        if args.threshold:
            config['threshold'] = args.threshold
        if args.format:
            config['format'] = args.format
        if args.output:
            config['output'] = args.output
        if args.fail_on:
            config['fail_on'] = args.fail_on
        if args.ignore_checks:
            config['ignore_checks'] = args.ignore_checks

        # Set defaults
        config.setdefault('scans', self.DEFAULT_SCANS)
        config.setdefault('threshold', 75)
        config.setdefault('format', 'text')
        config.setdefault('fail_on', 'overall')
        config.setdefault('ignore_checks', [])

        return config

    def run_scan(self, target: str, scans: List[str]) -> Dict[str, Any]:
        """Execute the compliance scan."""
        try:
            if self.verbose:
                print(f"\n{Symbols.SEARCH} Starting compliance scan for: {target}", file=sys.stderr)
                print(f"   Scans: {', '.join(scans)}", file=sys.stderr)
                print(f"   Timestamp: {datetime.now().isoformat()}\n", file=sys.stderr)

            scanner = ComplianceScanner(target)
            results = scanner.run_scan(scans)

            if self.verbose:
                print(f"\n{Symbols.CHECK} Scan completed successfully", file=sys.stderr)

            return results

        except Exception as e:
            print(f"\n{Symbols.CROSS} Error during scan: {str(e)}", file=sys.stderr)
            if self.verbose:
                import traceback
                traceback.print_exc()
            sys.exit(2)

    def evaluate_results(self, results: Dict[str, Any], threshold: int,
                        fail_on: str, ignore_checks: List[str]) -> tuple[bool, str]:
        """
        Evaluate scan results against threshold.

        Returns:
            (passed: bool, reason: str)
        """
        overall_score = results.get('overall_score', 0)

        # Check overall score
        if fail_on == 'overall':
            passed = overall_score >= threshold
            reason = f"Overall score {overall_score} {Symbols.GTE if passed else '<'} threshold {threshold}"
            return passed, reason

        # Check for critical issues
        if fail_on == 'critical':
            critical_issues = []
            for module_name, module_data in results.get('results', {}).items():
                if isinstance(module_data, dict):
                    issues = module_data.get('issues', [])
                    for issue in issues:
                        if issue.get('severity') == 'critical' and issue.get('description') not in ignore_checks:
                            critical_issues.append(f"{module_name}: {issue.get('description')}")

            if critical_issues:
                return False, f"Critical issues found: {'; '.join(critical_issues)}"
            return True, "No critical issues found"

        # Check if any module failed
        if fail_on == 'any':
            failed_modules = []
            for module_name, module_data in results.get('results', {}).items():
                if isinstance(module_data, dict):
                    score = module_data.get('score', 0)
                    if score < threshold:
                        failed_modules.append(f"{module_name} ({score})")

            if failed_modules:
                return False, f"Modules below threshold: {'; '.join(failed_modules)}"
            return True, f"All modules {Symbols.GTE} threshold {threshold}"

        return False, "Invalid fail_on configuration"

    def format_text_output(self, results: Dict[str, Any], passed: bool, reason: str) -> str:
        """Format results as human-readable text."""
        output = []
        output.append("=" * 60)
        output.append("Security Compliance Scan Results")
        output.append("=" * 60)
        output.append(f"Target: {results['target']}")
        output.append(f"Timestamp: {results['timestamp']}")
        output.append(f"Overall Score: {results['overall_score']}/100 ({results['status']})")
        output.append("")

        # Module scores
        output.append("Module Scores:")
        output.append("-" * 60)
        for module_name, module_data in results.get('results', {}).items():
            if isinstance(module_data, dict) and 'score' in module_data:
                score = module_data['score']
                status_icon = Symbols.CHECK if score >= self.config['threshold'] else Symbols.CROSS
                output.append(f"  {status_icon} {module_name}: {score}/100")

        output.append("")
        output.append("-" * 60)
        output.append(f"Result: {'PASSED ' + Symbols.CHECK if passed else 'FAILED ' + Symbols.CROSS}")
        output.append(f"Reason: {reason}")
        output.append("=" * 60)

        return "\n".join(output)

    def format_json_output(self, results: Dict[str, Any], passed: bool, reason: str) -> str:
        """Format results as JSON."""
        output = {
            'passed': passed,
            'reason': reason,
            'results': results
        }
        return json.dumps(output, indent=2)

    def format_junit_output(self, results: Dict[str, Any], passed: bool, reason: str) -> str:
        """Format results as JUnit XML."""
        test_count = len([m for m in results.get('results', {}).values() if isinstance(m, dict)])
        failure_count = 0 if passed else 1

        xml_lines = [
            '<?xml version="1.0" encoding="UTF-8"?>',
            f'<testsuites name="Security Compliance Scan" tests="{test_count}" failures="{failure_count}" time="0">',
            f'  <testsuite name="Compliance Tests for {results["target"]}" tests="{test_count}" failures="{failure_count}">',
        ]

        for module_name, module_data in results.get('results', {}).items():
            if isinstance(module_data, dict) and 'score' in module_data:
                score = module_data['score']
                threshold = self.config['threshold']
                test_passed = score >= threshold

                xml_lines.append(f'    <testcase name="{module_name}" classname="ComplianceScan">')

                if not test_passed:
                    xml_lines.append(f'      <failure message="Score {score} below threshold {threshold}">')
                    xml_lines.append(f'        Module: {module_name}')
                    xml_lines.append(f'        Score: {score}/100')
                    xml_lines.append(f'        Threshold: {threshold}')

                    # Add issues
                    if 'issues' in module_data:
                        xml_lines.append(f'        Issues:')
                        for issue in module_data['issues']:
                            xml_lines.append(f'          - {issue.get("severity", "N/A")}: {issue.get("description", "N/A")}')

                    xml_lines.append('      </failure>')

                xml_lines.append('    </testcase>')

        # Add overall test case
        xml_lines.append('    <testcase name="Overall Compliance Score" classname="ComplianceScan">')
        if not passed:
            xml_lines.append(f'      <failure message="{reason}">')
            xml_lines.append(f'        {reason}')
            xml_lines.append('      </failure>')
        xml_lines.append('    </testcase>')

        xml_lines.append('  </testsuite>')
        xml_lines.append('</testsuites>')

        return '\n'.join(xml_lines)

    def output_results(self, content: str, output_path: Optional[str] = None):
        """Write results to file or stdout."""
        if output_path:
            try:
                with open(output_path, 'w') as f:
                    f.write(content)
                if self.verbose:
                    print(f"\n{Symbols.CHECK} Results written to {output_path}", file=sys.stderr)
            except Exception as e:
                print(f"\n{Symbols.CROSS} Error writing output file: {e}", file=sys.stderr)
                sys.exit(2)
        else:
            print(content)

    def run(self, args: List[str] = None):
        """Main CLI execution flow."""
        parsed_args = self.parser.parse_args(args)
        self.verbose = parsed_args.verbose

        # Merge configuration
        self.config = self.merge_config(parsed_args)

        # Validate required parameters
        if 'target' not in self.config:
            print(f"{Symbols.CROSS} Error: Target is required (use --target or specify in config file)", file=sys.stderr)
            self.parser.print_help()
            sys.exit(2)

        # Run scan
        results = self.run_scan(self.config['target'], self.config['scans'])

        # Evaluate results
        passed, reason = self.evaluate_results(
            results,
            self.config['threshold'],
            self.config['fail_on'],
            self.config['ignore_checks']
        )

        # Format output
        if self.config['format'] == 'json':
            output = self.format_json_output(results, passed, reason)
        elif self.config['format'] == 'junit':
            output = self.format_junit_output(results, passed, reason)
        else:  # text
            output = self.format_text_output(results, passed, reason)

        # Write output
        self.output_results(output, self.config.get('output'))

        # Exit with appropriate code
        sys.exit(0 if passed else 1)


def main():
    """Entry point for CLI."""
    cli = CLIScanner()
    cli.run()


if __name__ == '__main__':
    main()
