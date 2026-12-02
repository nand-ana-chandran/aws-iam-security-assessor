"""Tests for loading and validating multi-account scan configuration."""

import json
import tempfile
import unittest
from pathlib import Path

from src.multi_account import MultiAccountConfigError, load_multi_account_config


class MultiAccountConfigTests(unittest.TestCase):
    def test_loads_generated_style_yaml_with_comments(self):
        content = """# Account list
accounts:
  default_account: 123456789012
  prod: 123456789013 # production
"""
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "accounts.yml"
            path.write_text(content, encoding="utf-8")
            self.assertEqual(
                load_multi_account_config(path),
                (("default_account", "123456789012"), ("prod", "123456789013")),
            )

    def test_loads_json_config(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "accounts.json"
            path.write_text(json.dumps({"accounts": {"dev": "123456789012", "prod": 123456789013}}), encoding="utf-8")
            self.assertEqual(
                load_multi_account_config(path),
                (("dev", "123456789012"), ("prod", "123456789013")),
            )

    def test_rejects_missing_or_empty_accounts(self):
        for config in ({}, {"accounts": {}}, {"accounts": []}):
            with self.subTest(config=config), tempfile.TemporaryDirectory() as directory:
                path = Path(directory) / "accounts.json"
                path.write_text(json.dumps(config), encoding="utf-8")
                with self.assertRaises(MultiAccountConfigError):
                    load_multi_account_config(path)

    def test_rejects_unsafe_alias_and_malformed_account_id(self):
        for line in ("../prod: 123456789012", "prod: 12345"):
            with self.subTest(line=line), tempfile.TemporaryDirectory() as directory:
                path = Path(directory) / "accounts.yml"
                path.write_text(f"accounts:\n  {line}\n", encoding="utf-8")
                with self.assertRaises(MultiAccountConfigError):
                    load_multi_account_config(path)

    def test_rejects_duplicate_alias_and_unsupported_yaml(self):
        for content in (
            "accounts:\n  dev: 123456789012\n  dev: 123456789013\n",
            "accounts: {dev: 123456789012}\n",
            "other:\n  dev: 123456789012\n",
        ):
            with self.subTest(content=content), tempfile.TemporaryDirectory() as directory:
                path = Path(directory) / "accounts.yml"
                path.write_text(content, encoding="utf-8")
                with self.assertRaises(MultiAccountConfigError):
                    load_multi_account_config(path)


if __name__ == "__main__":
    unittest.main()
