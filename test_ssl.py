#!/usr/bin/env python3
"""Test script for SSL certificate checking functionality"""

from scanner import ComplianceScanner
import json

def test_ssl_check():
    """Test SSL certificate check on a known good domain"""

    # Test with google.com - should have excellent SSL configuration
    print("Testing SSL certificate check on google.com...")
    print("=" * 60)

    scanner = ComplianceScanner("google.com")
    result = scanner.check_ssl_certificate()

    print(f"\nScore: {result['score']}/100")
    print(f"Status: {result['status']}")
    print(f"\nIssues found: {result['issues_count']}")
    print(f"Warnings found: {result['warnings_count']}")

    if result['issues']:
        print("\nIssues:")
        for issue in result['issues']:
            print(f"  - {issue}")

    if result['warnings']:
        print("\nWarnings:")
        for warning in result['warnings']:
            print(f"  - {warning}")

    print("\nCertificate Details:")
    print(f"  Protocol: {result['details'].get('protocol_version', 'N/A')}")
    print(f"  Cipher Suite: {result['details'].get('cipher_suite', 'N/A')}")
    print(f"  Key Size: {result['details'].get('key_size', 'N/A')} bits")
    print(f"  Signature Algorithm: {result['details'].get('signature_algorithm', 'N/A')}")

    if 'subject' in result['details']:
        print(f"  Subject CN: {result['details']['subject'].get('common_name', 'N/A')}")

    if 'issuer' in result['details']:
        print(f"  Issuer: {result['details']['issuer'].get('organization', 'N/A')}")

    print(f"  Valid From: {result['details'].get('valid_from', 'N/A')}")
    print(f"  Valid Until: {result['details'].get('valid_until', 'N/A')}")
    print(f"  Days Until Expiry: {result['details'].get('days_until_expiry', 'N/A')}")
    print(f"  Chain Length: {result['details'].get('chain_length', 'N/A')}")
    print(f"  Chain Trusted: {result['details'].get('chain_trusted', 'N/A')}")

    if 'certificate_chain' in result['details']:
        print(f"\n  Certificate Chain:")
        for cert_info in result['details']['certificate_chain']:
            print(f"    [{cert_info['position']}] {cert_info['subject']} (issued by: {cert_info['issuer']})")

    print("\n" + "=" * 60)
    print("Test completed!")

if __name__ == "__main__":
    test_ssl_check()
