"""The console's extension service (mvp/): local only, token required, and held to its own folder."""

from __future__ import annotations

import hashlib
import importlib.util
import json
import os
import subprocess
import sys
import tempfile
import unittest
import zipfile
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
MVP = ROOT / "mvp"


def load(name: str):
    spec = importlib.util.spec_from_file_location(name, MVP / f"{name}.py")
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    spec.loader.exec_module(module)
    return module


installer_module = load("iac_extension_installer")
HAS_FLASK = all(importlib.util.find_spec(m) for m in ("flask", "flask_cors"))


class InstallerPathTest(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.home = Path(tmp.name).resolve()
        self.installer = installer_module.ExtensionInstaller(str(self.home / ".iac"))
        self.folder = self.home / ".iac" / "extensions" / "my-ext"
        self.outside = self.home / "documents"
        self.outside.mkdir()
        (self.outside / "keep.txt").write_text("keep")

    def package(self, members) -> tuple:
        path = self.home / "source.zip"
        with zipfile.ZipFile(path, "w") as z:
            for name, text in members.items():
                z.writestr(name, text)
        copy = self.home / "download.zip"  # install() deletes what it downloaded
        copy.write_bytes(path.read_bytes())
        return copy, hashlib.sha256(path.read_bytes()).hexdigest()

    def test_the_extension_folder_is_accepted_with_or_without_a_path(self):
        self.assertEqual(self.installer.extension_dir("my-ext"), self.folder)
        self.assertEqual(self.installer.extension_dir("my-ext", str(self.folder)), self.folder)

    def test_other_folders_and_ids_are_refused(self):
        root = self.folder.parent
        for ext, path in (("my-ext", str(self.outside)), ("my-ext", str(root)), ("my-ext", str(root / "other")),
                          ("my-ext", f"{self.folder}/../../.."), ("..", None), (".", None), ("", None),
                          ("a/b", None), ("../documents", None), ("a" * 65, None), ("a\n", None), (["a"], None)):
            with self.subTest(ext=ext, path=path):
                with self.assertRaises(ValueError):
                    self.installer.extension_dir(ext, path)

    def test_uninstall_deletes_only_the_extension(self):
        self.folder.mkdir(parents=True)
        with self.assertRaises(ValueError):
            self.installer.uninstall("my-ext", str(self.outside))
        self.assertTrue((self.outside / "keep.txt").exists())
        self.installer.uninstall("my-ext", str(self.folder))
        self.assertFalse(self.folder.exists())

    def test_a_link_out_of_the_extensions_folder_is_refused(self):
        self.folder.parent.mkdir(parents=True)
        self.folder.symlink_to(self.outside)
        with self.assertRaises(ValueError):
            self.installer.uninstall("my-ext")
        self.assertTrue((self.outside / "keep.txt").exists())

    def test_install_writes_inside_the_folder_even_from_a_hostile_zip(self):
        path, digest = self.package({"app.py": "x", "../../../documents/keep.txt": "changed", "/abs.txt": "x"})
        with mock.patch.object(self.installer, "download_zip", return_value=path):
            self.installer.install("my-ext", "https://x.example/a.zip", digest)
        self.assertTrue((self.folder / "app.py").exists())
        self.assertEqual((self.outside / "keep.txt").read_text(), "keep")

    def test_install_refuses_another_folder_before_it_downloads(self):
        with mock.patch.object(self.installer, "download_zip") as download:
            with self.assertRaises(ValueError):
                self.installer.install("my-ext", "https://x.example/a.zip", "0", str(self.outside))
        download.assert_not_called()

    def test_only_web_urls_are_downloaded(self):
        for url in ("file:///etc/hosts", "ftp://x.example/a.zip", "/etc/hosts"):
            with self.subTest(url=url), self.assertRaises(ValueError):
                self.installer.download_zip(url)


@unittest.skipUnless(HAS_FLASK, "flask and flask-cors not installed")
class ExtensionApiTest(unittest.TestCase):
    ROUTES = (("POST", "/api/extensions/install"), ("POST", "/api/extensions/uninstall"),
              ("POST", "/api/extensions/runtime/start"), ("POST", "/api/extensions/runtime/stop"),
              ("GET", "/api/extensions/runtime/status"))

    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.home = Path(tmp.name).resolve()
        with mock.patch.dict("os.environ", {"HOME": str(self.home), "EXTENSION_API_TOKEN": "right"}):
            self.api = load("extension_api")
        self.client = self.api.app.test_client()
        self.auth = {"Authorization": "Bearer right"}

    def call(self, method, path, headers=None, body=None, base="http://localhost:5001"):
        return self.client.open(path, method=method, headers=headers or {}, json=body or {}, base_url=base)

    def test_every_api_route_needs_the_token(self):
        listed = {r.rule for r in self.api.app.url_map.iter_rules() if r.rule.startswith("/api/")}
        self.assertEqual(listed, {path for _, path in self.ROUTES}, "add the new route to ROUTES")
        for method, path in self.ROUTES:
            for headers in ({}, {"Authorization": "Bearer wrong"}, {"Authorization": "right"},
                            {"Authorization": "Bearer "}):
                with self.subTest(path=path, headers=headers):
                    self.assertEqual(self.call(method, path, headers).status_code, 401)
            with self.subTest(path=path, headers="right"):
                self.assertNotEqual(self.call(method, path, self.auth).status_code, 401)

    def test_other_host_names_are_refused_even_with_the_token(self):
        for base in ("http://evil.example:5001", "http://192.168.1.20:5001", "http://localhost.evil.example"):
            with self.subTest(base=base):
                self.assertEqual(self.call("GET", "/api/extensions/runtime/status", self.auth, base=base).status_code, 421)

    def test_without_a_token_the_app_stays_closed_and_the_service_does_not_start(self):
        with mock.patch.dict("os.environ", {"HOME": str(self.home), "EXTENSION_API_TOKEN": " "}):
            first, second = load("extension_api").app.config["TOKEN"], load("extension_api").app.config["TOKEN"]
        self.assertGreaterEqual(len(first), 32)
        self.assertNotEqual(first, second)
        env = {**os.environ, "HOME": str(self.home), "EXTENSION_API_TOKEN": ""}
        run = subprocess.run([sys.executable, str(MVP / "extension_api.py")], env=env, capture_output=True, text=True,
                             timeout=30)
        self.assertNotEqual(run.returncode, 0)
        self.assertIn("Set EXTENSION_API_TOKEN first", run.stderr)

    def test_start_runs_only_code_in_the_extension_folder(self):
        elsewhere = self.home / "elsewhere"
        folder = self.home / ".iac" / "extensions" / "my-ext"
        for place in (elsewhere, folder):
            place.mkdir(parents=True)
            (place / "app.py").write_text("x")
        with mock.patch.object(self.api.subprocess, "Popen") as popen, \
                mock.patch.dict("os.environ", {"EXTENSION_API_TOKEN": "right"}):
            popen.return_value.pid = 1
            popen.return_value.poll.return_value = None
            body = {"extensionId": "my-ext", "port": 8501, "installPath": str(elsewhere)}
            reply = self.call("POST", "/api/extensions/runtime/start", self.auth, body)
            self.assertEqual(reply.status_code, 400, reply.get_json())
            popen.assert_not_called()
            body["installPath"] = str(folder)
            self.assertEqual(self.call("POST", "/api/extensions/runtime/start", self.auth, body).status_code, 200)
            self.assertNotIn("EXTENSION_API_TOKEN", popen.call_args.kwargs["env"])


class ExposureTest(unittest.TestCase):
    def test_nothing_in_the_launch_file_listens_on_the_network(self):
        launch = json.loads((ROOT / ".vscode" / "launch.json").read_text(encoding="utf-8"))
        for config in launch["configurations"]:
            args = [str(a) for key in ("args", "runtimeArgs") for a in config.get(key, [])]
            hosts = [args[i + 1] if i + 1 < len(args) else "" for i, a in enumerate(args) if a == "--host"]
            hosts += [a.split("=", 1)[1] for a in args if a.startswith("--host=")]
            with self.subTest(config=config["name"]):
                self.assertLessEqual(set(hosts), {"127.0.0.1", "localhost"})

    def test_the_extension_service_listens_on_loopback(self):
        source = (MVP / "extension_api.py").read_text(encoding="utf-8")
        self.assertIn('app.run(host="127.0.0.1"', source)
        self.assertNotIn("0.0.0.0", source)
