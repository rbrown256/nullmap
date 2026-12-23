#!/usr/bin/env python3
"""Smoke tests for nullmap.py covering no-API and fake-API-key modes."""

import os
import subprocess
import sys
import tempfile
import unittest
import xml.etree.ElementTree as ET
from pathlib import Path

SCRIPT_NAME = "nullmap.py"
SCRIPT_PATH = Path(__file__).resolve().parent.parent / SCRIPT_NAME


class TestNullmapSmoke(unittest.TestCase):
    def run_nullmap(self, args, clear_api_env=True):
        env = os.environ.copy()
        if clear_api_env:
            env.pop("SHODAN_API_KEY", None)
        return subprocess.run(
            [sys.executable, str(SCRIPT_PATH), *args],
            capture_output=True,
            text=True,
            env=env,
            timeout=60,
            check=False,
        )

    def assert_valid_outputs(self, base_path: Path):
        for ext in (".nmap", ".xml", ".gnmap"):
            out_file = base_path.with_suffix(ext)
            self.assertTrue(out_file.is_file(), f"Missing output file: {out_file}")
            self.assertGreater(out_file.stat().st_size, 0, f"Empty output file: {out_file}")

        tree = ET.parse(base_path.with_suffix(".xml"))
        root = tree.getroot()
        self.assertEqual(root.tag, "nmaprun")
        self.assertIsNotNone(root.find("runstats/finished"))

    def test_no_api_single_ip(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            base = Path(tmpdir) / "single_ip"
            proc = self.run_nullmap(["8.8.8.8", "-t", "1", "-oA", str(base)])
            self.assertEqual(proc.returncode, 0, proc.stderr)
            self.assertIn("Starting Nmap", proc.stdout)
            self.assertIn("8.8.8.8", proc.stdout)
            self.assertIn("Host is up.", proc.stdout)
            self.assertIn("Nmap done: 1 IP address", proc.stdout)
            self.assert_valid_outputs(base)

    def test_no_api_ip_range(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            base = Path(tmpdir) / "ip_range"
            proc = self.run_nullmap(["8.8.8.8-9", "-t", "1", "-oA", str(base)])
            self.assertEqual(proc.returncode, 0, proc.stderr)
            self.assertIn("Starting Nmap", proc.stdout)
            self.assertIn("Host is up.", proc.stdout)
            self.assertIn("Nmap done: 2 IP addresses", proc.stdout)
            self.assert_valid_outputs(base)

    def test_no_api_domain_name(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            base = Path(tmpdir) / "domain"
            proc = self.run_nullmap(["dns.google", "-t", "1", "-oA", str(base)])
            self.assertEqual(proc.returncode, 0, proc.stderr)
            self.assertIn("Starting Nmap", proc.stdout)
            self.assertIn("Host is up.", proc.stdout)
            self.assertRegex(proc.stdout, r"Nmap done: [1-9]\d* IP address(es)?")
            self.assert_valid_outputs(base)

    def test_fake_api_key_mode(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            base = Path(tmpdir) / "fake_key"
            proc = self.run_nullmap(
                ["8.8.8.8", "-k", "FAKE_API_KEY_FOR_CI_TEST", "-t", "1", "-oA", str(base)]
            )
            self.assertEqual(proc.returncode, 0, proc.stderr)
            if proc.stderr:
                self.assertRegex(proc.stderr, r"HTTP (401|403)", proc.stderr)
                self.assertIn("Falling back to InternetDB", proc.stderr, proc.stderr)
            self.assertIn("Starting Nmap", proc.stdout, proc.stderr)
            self.assertIn("8.8.8.8", proc.stdout, proc.stderr)
            self.assertIn("Host is up.", proc.stdout, proc.stderr)
            self.assertIn("Nmap done: 1 IP address", proc.stdout, proc.stderr)
            self.assert_valid_outputs(base)


if __name__ == "__main__":
    unittest.main()
