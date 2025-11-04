#!/usr/bin/env python3
"""Test script for detailed SSL certificate checking functionality"""

from scanner import ComplianceScanner
import json

def print_section(title):
    print(f"\n{'='*80}")
    print(f" {title}")
    print(f"{'='*80}\n")

def test_ssl_detailed():
    """Test detailed SSL certificate check on google.com"""

    target = "google.com"
    print(f"Testing detailed SSL certificate analysis on {target}...")
    print("="*80)

    scanner = ComplianceScanner(target)
    result = scanner.check_ssl_certificate()

    print_section("OVERALL SCORE")
    print(f"Score: {result['score']}/100")
    print(f"Status: {result['status']}")
    print(f"Issues: {result['issues_count']}")
    print(f"Warnings: {result['warnings_count']}")

    # Certificate Information
    print_section("CERTIFICATE INFORMATION")
    cert_info = result['details'].get('certificate', {})
    print(f"Domain: {cert_info.get('domain', 'N/A')}")
    print(f"Serial Number: {cert_info.get('serial_number', 'N/A')}")
    print(f"Serial Number (Hex): {cert_info.get('serial_number_hex', 'N/A')}")
    print(f"Signature Algorithm: {cert_info.get('signature_algorithm', 'N/A')}")
    print(f"Domain Match: {cert_info.get('domain_match', 'N/A')}")
    print(f"\nFingerprints:")
    print(f"  SHA-1:   {cert_info.get('fingerprint_sha1', 'N/A')}")
    print(f"  SHA-256: {cert_info.get('fingerprint_sha256', 'N/A')}")

    # Subject Details
    print_section("SUBJECT DETAILS")
    subject = result['details'].get('subject_details', {})
    for key, value in subject.items():
        if value:
            print(f"  {key.replace('_', ' ').title()}: {value}")

    # Issuer Details
    print_section("ISSUER DETAILS")
    issuer = result['details'].get('issuer_details', {})
    for key, value in issuer.items():
        if value:
            print(f"  {key.replace('_', ' ').title()}: {value}")

    # Validity
    print_section("VALIDITY PERIOD")
    validity = result['details'].get('validity', {})
    print(f"Status: {validity.get('status', 'N/A')}")
    print(f"Issued On: {validity.get('issued_on', 'N/A')}")
    print(f"Expires On: {validity.get('expires_on', 'N/A')}")
    print(f"Validity Period: {validity.get('period_days', 'N/A')} days")
    if validity.get('days_until_expiry'):
        print(f"Days Until Expiry: {validity['days_until_expiry']}")

    # TLS Protocols
    print_section("TLS PROTOCOLS")
    tls = result['details'].get('tls_protocols', {})
    print(f"Negotiated: {tls.get('negotiated', 'N/A')}")
    print(f"Supported: {', '.join(tls.get('supported', []))}")
    print(f"Protocol Score: {tls.get('score', 'N/A')}")

    # Key Information
    print_section("PUBLIC KEY INFORMATION")
    key_info = result['details'].get('key_info', {})
    print(f"Algorithm: {key_info.get('algorithm', 'N/A')}")
    print(f"Type: {key_info.get('type', 'N/A')}")
    print(f"Size: {key_info.get('size', 'N/A')} bits")
    print(f"Strength: {key_info.get('strength', 'N/A')}")

    # Certificate Chain
    print_section("CERTIFICATE CHAIN")
    chain = result['details'].get('chain', {})
    print(f"Length: {chain.get('length', 'N/A')}")
    print(f"Trusted: {chain.get('trusted', 'N/A')}")
    print(f"Validation Status: {chain.get('validation_status', 'N/A')}")
    print(f"Summary: {chain.get('summary', 'N/A')}")

    certificates = chain.get('certificates', [])
    if certificates:
        print(f"\nCertificate Chain Details:")
        for cert in certificates:
            print(f"\n  [{cert.get('level')}] {cert.get('type')}")
            subject = cert.get('subject', {})
            print(f"      Subject: {subject.get('common_name', 'N/A')}")
            if subject.get('organization'):
                print(f"      Organization: {subject.get('organization')}")
            issuer = cert.get('issuer', {})
            print(f"      Issuer: {issuer.get('common_name', 'N/A')}")
            if cert.get('serial_number'):
                print(f"      Serial: {cert.get('serial_number')}")

    # Extensions
    print_section("CERTIFICATE EXTENSIONS")
    extensions = result['details'].get('extensions', {})

    print(f"Certificate Transparency: {extensions.get('certificate_transparency', 'N/A')}")
    if extensions.get('sct_count'):
        print(f"  SCT Count: {extensions.get('sct_count')}")

    print(f"Is CA Certificate: {extensions.get('is_ca', 'N/A')}")

    san_list = extensions.get('subject_alternative_names', [])
    if san_list:
        print(f"\nSubject Alternative Names ({extensions.get('san_count', 0)} total):")
        # Show first 10 SANs
        for san in san_list[:10]:
            print(f"  - {san}")
        if len(san_list) > 10:
            print(f"  ... and {len(san_list) - 10} more")

    eku = extensions.get('extended_key_usage', [])
    if eku:
        print(f"\nExtended Key Usage:")
        for usage in eku:
            print(f"  - {usage}")

    ocsp_urls = extensions.get('ocsp_urls', [])
    if ocsp_urls:
        print(f"\nOCSP URLs:")
        for url in ocsp_urls:
            print(f"  - {url}")

    crl_urls = extensions.get('crl_distribution_points', [])
    if crl_urls:
        print(f"\nCRL Distribution Points:")
        for url in crl_urls:
            print(f"  - {url}")

    # Issues and Warnings
    if result['issues']:
        print_section("ISSUES")
        for i, issue in enumerate(result['issues'], 1):
            print(f"  {i}. {issue}")

    if result['warnings']:
        print_section("WARNINGS")
        for i, warning in enumerate(result['warnings'], 1):
            print(f"  {i}. {warning}")

    print("\n" + "="*80)
    print("Test completed!")
    print("="*80)

    # Ask to save
    save = input("\nSave full JSON results? (y/n): ")
    if save.lower() == 'y':
        filename = f"ssl_detailed_{target.replace('.', '_')}.json"
        with open(filename, 'w') as f:
            json.dump(result, f, indent=2)
        print(f"Results saved to {filename}")

if __name__ == "__main__":
    test_ssl_detailed()
