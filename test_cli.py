#!/usr/bin/env python3
"""
Quick test script to verify CLI functionality
"""

import subprocess
import sys
import json

def test_cli_help():
    """Test that CLI help works"""
    result = subprocess.run(
        [sys.executable, "cli.py", "--help"],
        capture_output=True,
        text=True
    )
    assert result.returncode == 0
    assert "Security Compliance Scanner" in result.stdout
    print("[PASS] CLI help works")

def test_cli_no_target():
    """Test that CLI requires target"""
    result = subprocess.run(
        [sys.executable, "cli.py"],
        capture_output=True,
        text=True
    )
    assert result.returncode == 2
    assert "Error: Target is required" in result.stderr
    print("[PASS] CLI properly validates required target")

def test_cli_with_config_example():
    """Test that example config file format is valid"""
    import yaml
    with open('.compliance.yml.example', 'r') as f:
        config = yaml.safe_load(f)
    assert 'target' in config
    assert 'scans' in config
    assert 'threshold' in config
    print("[PASS] Example config file is valid YAML")

if __name__ == '__main__':
    print("Testing CLI functionality...\n")
    test_cli_help()
    test_cli_no_target()
    test_cli_with_config_example()
    print("\n[SUCCESS] All CLI tests passed!")
