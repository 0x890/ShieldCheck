#!/usr/bin/env python3
"""Test script for network reconnaissance functionality"""

from scanner import ComplianceScanner
import json

def test_network_recon():
    """Test network reconnaissance on a known target"""

    # Test with scanme.nmap.org - a host specifically set up for testing port scans
    target = "scanme.nmap.org"
    print(f"Testing network reconnaissance on {target}...")
    print("=" * 80)
    print("Note: This may take 30-60 seconds to scan all ports...")
    print("=" * 80)

    scanner = ComplianceScanner(target)
    result = scanner.scan_network_reconnaissance()

    print(f"\n{'='*80}")
    print(f"SCAN RESULTS FOR {target.upper()}")
    print(f"{'='*80}\n")

    print(f"Overall Score: {result['score']}/100")
    print(f"Status: {result['status']}")
    print(f"\nIssues found: {result['issues_count']}")
    print(f"Warnings found: {result['warnings_count']}")

    # DNS Information
    print(f"\n{'-'*80}")
    print("DNS INFORMATION")
    print(f"{'-'*80}")
    dns_info = result['details'].get('dns_info', {})
    print(f"  Hostname: {dns_info.get('hostname', 'N/A')}")
    print(f"  Resolved IP: {dns_info.get('resolved_ip', 'N/A')}")
    print(f"  Reverse DNS: {dns_info.get('reverse_dns', 'N/A')}")
    if dns_info.get('aliases'):
        print(f"  Aliases: {', '.join(dns_info.get('aliases', []))}")

    # Port Scan Results
    print(f"\n{'-'*80}")
    print("OPEN PORTS & SERVICES")
    print(f"{'-'*80}")
    open_ports = result['details'].get('open_ports', [])
    if open_ports:
        print(f"\n  Found {len(open_ports)} open ports:\n")
        for port_info in open_ports:
            port = port_info['port']
            service = port_info['service']
            banner = port_info.get('banner', 'No banner')
            version = port_info.get('version', 'Unknown')

            print(f"  Port {port:5d} ({service:15s}) - {port_info['state']}")
            if banner and banner != 'No banner':
                banner_preview = banner[:80] + '...' if len(banner) > 80 else banner
                print(f"           Banner: {banner_preview}")
            if version and version != 'Unknown':
                print(f"           Version: {version}")
            print()
    else:
        print("  No open ports found")

    # Server Information
    print(f"\n{'-'*80}")
    print("SERVER INFORMATION")
    print(f"{'-'*80}")
    server_info = result['details'].get('server_info', {})
    if server_info:
        for key, value in server_info.items():
            print(f"  {key.replace('_', ' ').title()}: {value}")
    else:
        print("  No server information detected")

    # Vulnerabilities
    print(f"\n{'-'*80}")
    print("VULNERABILITIES")
    print(f"{'-'*80}")
    vulnerabilities = result['details'].get('vulnerabilities', [])
    if vulnerabilities:
        print(f"\n  WARNING: Found {len(vulnerabilities)} known vulnerabilities:\n")
        for vuln in vulnerabilities:
            print(f"  [{vuln['severity']}] {vuln['cve']}")
            print(f"  Description: {vuln['description']}\n")
    else:
        print("  OK - No known vulnerabilities detected")

    # Summary Statistics
    print(f"\n{'-'*80}")
    print("SUMMARY STATISTICS")
    print(f"{'-'*80}")
    summary = result['details'].get('summary', {})
    print(f"  Total Ports Scanned: {summary.get('total_ports_scanned', 0)}")
    print(f"  Open Ports: {summary.get('open_ports_count', 0)}")
    print(f"  Risky Ports: {summary.get('risky_ports_count', 0)}")
    print(f"  Vulnerabilities: {summary.get('vulnerabilities_count', 0)}")

    # Issues
    if result['issues']:
        print(f"\n{'-'*80}")
        print("ISSUES")
        print(f"{'-'*80}")
        for i, issue in enumerate(result['issues'], 1):
            print(f"  {i}. {issue}")

    # Warnings
    if result['warnings']:
        print(f"\n{'-'*80}")
        print("WARNINGS")
        print(f"{'-'*80}")
        for i, warning in enumerate(result['warnings'], 1):
            print(f"  {i}. {warning}")

    print(f"\n{'='*80}")
    print("Test completed!")
    print(f"{'='*80}\n")

    # Optionally save full results to JSON
    save_option = input("Save full results to JSON file? (y/n): ")
    if save_option.lower() == 'y':
        filename = f"network_recon_{target.replace('.', '_')}.json"
        with open(filename, 'w') as f:
            json.dump(result, f, indent=2)
        print(f"\n✓ Results saved to {filename}")

if __name__ == "__main__":
    test_network_recon()
