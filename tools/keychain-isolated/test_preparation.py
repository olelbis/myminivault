"""Offline checks for safety boundaries; no Security.framework calls."""
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import sys
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch

HERE = Path(__file__).resolve().parent


def load(name):
    spec = importlib.util.spec_from_file_location(name, HERE / (name + ".py"))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


class PreparationSafetyTests(unittest.TestCase):
    def test_backend_drift_outside_substitution_anchors_is_rejected(self):
        module = load("prepare")
        source = (module.ROOT / "internal/keychain/save_darwin.go").read_text()
        self.assertNotEqual(module.scoped_source(source), source)
        with self.assertRaises(SystemExit):
            module.scoped_source(source.replace('CFSTR("myminivault")', 'CFSTR("changed-service")'))

    def test_personal_account_is_rejected_before_reading_manifest(self):
        module = load("run")
        with patch.object(module.pwd, "getpwuid", return_value=SimpleNamespace(pw_name="personal")):
            with self.assertRaisesRegex(SystemExit, "dedicated"):
                module.check_stage(Path("/nonexistent"))

    @unittest.skipUnless(sys.platform == "darwin" and os.getuid() != 0, "requires unprivileged macOS preparation")
    def test_changed_artifact_and_symlink_are_rejected(self):
        module = load("run")
        with tempfile.TemporaryDirectory(prefix="myminivault-keychain-", dir="/tmp") as directory:
            stage = Path(directory).resolve()
            artifact = stage / "probe.test"
            artifact.write_bytes(b"reviewed fake artifact")
            manifest = {"artifacts": {artifact.name: hashlib.sha256(artifact.read_bytes()).hexdigest()}}
            (stage / "manifest.json").write_text(json.dumps(manifest))
            fake = SimpleNamespace(pw_name="myminivault-test")
            with patch.object(module.pwd, "getpwuid", return_value=fake):
                self.assertIs(module.check_stage(stage), fake)
                artifact.write_bytes(b"altered artifact")
                with self.assertRaisesRegex(SystemExit, "changed"):
                    module.check_stage(stage)
                artifact.unlink()
                artifact.symlink_to(stage / "manifest.json")
                with self.assertRaisesRegex(SystemExit, "changed"):
                    module.check_stage(stage)


if __name__ == "__main__":
    unittest.main()
