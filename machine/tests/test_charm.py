# Copyright 2021 Canonical Ltd.
# Licensed under the GPLv3, see LICENSE file for details.

"""Tests for the machine charm's local jujud snap installation."""

import gzip
import io
import pathlib
import shutil
import tarfile
import tempfile
import unittest
from contextlib import nullcontext
from types import SimpleNamespace
from unittest.mock import Mock, patch

import yaml
from ops.model import ModelError
from ops.testing import Harness

import charm
from charm import SnapArchiveException, SnapCommandException

REPO_ROOT = pathlib.Path(__file__).resolve().parents[2]

SNAP_BYTES = b"jujud-squashfs-bytes"
ASSERT_BYTES = b"jujud-assertion-bytes"


def regular_info(name, content):
    """Return a (TarInfo, content) pair for a regular archive member."""
    info = tarfile.TarInfo(name)
    info.size = len(content)
    info.mode = 0o644
    info.uid = 0
    info.gid = 0
    info.mtime = 0
    return info, content


def build_raw_archive(entries):
    """Return an uncompressed USTAR archive from (TarInfo, content) pairs."""
    buffer = io.BytesIO()
    with tarfile.open(fileobj=buffer, mode="w", format=tarfile.USTAR_FORMAT) as archive:
        for info, content in entries:
            if content is None:
                archive.addfile(info)
            else:
                info.size = len(content)
                archive.addfile(info, io.BytesIO(content))
    return buffer.getvalue()


def build_archive(members):
    """Return an uncompressed USTAR archive with the given regular members."""
    return build_raw_archive([regular_info(name, content) for name, content in members.items()])


class SnapRunner:
    """A fake subprocess.run that records snap commands and returns canned results."""

    def __init__(self, list_installed=False, failures=None, config_path=None):
        self.calls = []
        self.list_installed = list_installed
        self.failures = failures or {}
        self.config_path = config_path
        self.exec_error = None
        self.config_existed_at_list = None

    def __call__(self, cmd, **_kwargs):
        self.calls.append(list(cmd))
        if self.exec_error is not None:
            raise self.exec_error
        subcommand = cmd[1]
        if subcommand in self.failures:
            returncode, stderr = self.failures[subcommand]
            return Mock(returncode=returncode, stdout="", stderr=stderr)
        if subcommand == "list":
            if self.config_path is not None:
                self.config_existed_at_list = self.config_path.exists()
            if self.list_installed:
                return Mock(returncode=0, stdout="jujud  6.0  stable\n", stderr="")
            return Mock(returncode=1, stdout="", stderr="error: no matching snaps installed")
        return Mock(returncode=0, stdout="", stderr="")

    def subcommands(self):
        return [cmd[1] for cmd in self.calls]

    def command_args(self):
        return [arg for cmd in self.calls for arg in cmd]


class TestJujudSnapInstall(unittest.TestCase):
    def setUp(self):
        self.workdir = pathlib.Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.workdir)
        self.controller_conf = self.workdir / "controller.conf"
        self.extract_dir = self.workdir / "extract"
        self.extract_dir.mkdir()
        config_patcher = patch.object(
            charm.MachinesControllerCharm, "_data_dir", return_value=str(self.workdir)
        )
        config_patcher.start()
        self.addCleanup(config_patcher.stop)
        self.runner = SnapRunner(config_path=self.controller_conf)
        run_patcher = patch("subprocess.run", self.runner)
        run_patcher.start()
        self.addCleanup(run_patcher.stop)
        self.harness = Harness(charm.MachinesControllerCharm)
        self.addCleanup(self.harness.cleanup)
        self.harness.begin()

    def fresh_harness(self, archive_bytes):
        """Return a new harness with the given bytes registered as the resource."""
        harness = Harness(charm.MachinesControllerCharm)
        self.addCleanup(harness.cleanup)
        harness.begin()
        harness.add_resource("jujud-snap", archive_bytes)
        return harness

    def emit_install_in(self, extract_dir):
        """Emit the install hook with extraction placed into the given directory.

        Only the charm module's tempfile reference is replaced, so the ops
        Harness internals keep using the real tempfile machinery.
        """
        fake_tempfile = SimpleNamespace(TemporaryDirectory=lambda: nullcontext(str(extract_dir)))
        with patch.object(charm, "tempfile", fake_tempfile):
            self.harness.charm.on.install.emit()

    def assert_connects(self):
        connects = [cmd for cmd in self.runner.calls if cmd[1] == "connect"]
        self.assertEqual(
            connects,
            [
                ["snap", "connect", "jujud:network"],
                ["snap", "connect", "jujud:network-bind"],
            ],
        )

    def test_install_unsigned_archive(self):
        self.harness.add_resource("jujud-snap", build_archive({"jujud.snap": SNAP_BYTES}))

        self.emit_install_in(self.extract_dir)

        self.assertEqual(self.runner.subcommands(), ["list", "install", "connect", "connect"])
        installs = [cmd for cmd in self.runner.calls if cmd[1] == "install"]
        self.assertEqual(installs[0][:3], ["snap", "install", "--dangerous"])
        self.assertTrue(installs[0][3].endswith("/jujud.snap"))
        self.assertNotIn("ack", self.runner.subcommands())
        self.assertEqual((self.extract_dir / "jujud.snap").read_bytes(), SNAP_BYTES)
        self.assertFalse((self.extract_dir / "jujud.assert").exists())
        self.assert_connects()
        # The common install action still runs, and before the snap work.
        self.assertTrue(self.controller_conf.exists())
        self.assertTrue(self.runner.config_existed_at_list)

    def test_install_signed_archive(self):
        self.harness.add_resource(
            "jujud-snap", build_archive({"jujud.snap": SNAP_BYTES, "jujud.assert": ASSERT_BYTES})
        )

        self.emit_install_in(self.extract_dir)

        self.assertEqual(
            self.runner.subcommands(), ["list", "ack", "install", "connect", "connect"]
        )
        acks = [cmd for cmd in self.runner.calls if cmd[1] == "ack"]
        installs = [cmd for cmd in self.runner.calls if cmd[1] == "install"]
        self.assertEqual(acks[0][:2], ["snap", "ack"])
        self.assertTrue(acks[0][2].endswith("/jujud.assert"))
        self.assertEqual(installs[0][:2], ["snap", "install"])
        self.assertTrue(installs[0][2].endswith("/jujud.snap"))
        # A signed snap must be installed by snapd's normal file-install path.
        self.assertNotIn("--dangerous", self.runner.command_args())
        self.assertEqual((self.extract_dir / "jujud.snap").read_bytes(), SNAP_BYTES)
        self.assertEqual((self.extract_dir / "jujud.assert").read_bytes(), ASSERT_BYTES)
        self.assert_connects()

    def test_replayed_install_does_not_reinstall(self):
        self.runner.list_installed = True

        self.harness.charm.on.install.emit()

        # No resource is registered, so any fetch attempt would fail the hook.
        self.assertEqual(self.runner.subcommands(), ["list", "connect", "connect"])
        self.assert_connects()

    def test_replayed_install_preserves_controller_conf_after_connect_failure(self):
        content = 'db-bind-addresses:\n  "0": 10.0.0.1\n'
        self.controller_conf.write_text(content)
        self.harness.add_resource("jujud-snap", build_archive({"jujud.snap": SNAP_BYTES}))
        self.runner.failures["connect"] = (2, "error: cannot connect plug")

        with self.assertRaises(SnapCommandException):
            self.harness.charm.on.install.emit()

        self.assertEqual(self.controller_conf.read_text(), content)
        # The snap was installed before the failed connect; replay reconnects
        # the plugs without reinstalling it or truncating the configuration.
        self.runner.list_installed = True
        self.runner.failures.clear()
        self.harness.charm.on.install.emit()

        self.assertEqual(self.controller_conf.read_text(), content)
        self.assertEqual(
            self.runner.subcommands(), ["list", "install", "connect", "list", "connect", "connect"]
        )

    def test_install_writes_controller_conf_before_snap_work(self):
        self.runner.list_installed = True

        self.harness.charm.on.install.emit()

        self.assertTrue(self.controller_conf.exists())
        self.assertTrue(self.runner.config_existed_at_list)

    def test_install_rejects_malformed_archives(self):
        unexpected = build_raw_archive([
            regular_info("jujud.snap", SNAP_BYTES),
            regular_info("extra.txt", b"unexpected"),
        ])
        directory_info = tarfile.TarInfo("jujud")
        directory_info.type = tarfile.DIRTYPE
        directory = build_raw_archive([
            (directory_info, None),
            regular_info("jujud.snap", SNAP_BYTES),
        ])
        symlink_info = tarfile.TarInfo("jujud.snap")
        symlink_info.type = tarfile.SYMTYPE
        symlink_info.linkname = "/etc"
        symlink = build_raw_archive([(symlink_info, None)])
        duplicate = build_raw_archive([
            regular_info("jujud.snap", SNAP_BYTES),
            regular_info("jujud.snap", SNAP_BYTES),
        ])
        missing_snap = build_archive({"jujud.assert": ASSERT_BYTES})
        traversal = build_archive({"../jujud.snap": SNAP_BYTES})
        compressed = gzip.compress(build_archive({"jujud.snap": SNAP_BYTES}))
        cases = {
            "unexpected member": unexpected,
            "directory member": directory,
            "symlink member": symlink,
            "duplicate member": duplicate,
            "missing snap": missing_snap,
            "path traversal": traversal,
            "compressed archive": compressed,
        }

        for name, archive_bytes in cases.items():
            with self.subTest(case=name):
                self.runner.calls.clear()
                harness = self.fresh_harness(archive_bytes)

                with self.assertRaises(SnapArchiveException):
                    harness.charm.on.install.emit()

                # The malformed archive is rejected before any snap install work.
                self.assertEqual(self.runner.subcommands(), ["list"])

    def test_install_reports_truncated_archive(self):
        archive = build_archive({"jujud.snap": SNAP_BYTES})[: tarfile.BLOCKSIZE + 5]
        self.harness.add_resource("jujud-snap", archive)

        with self.assertRaisesRegex(
            SnapArchiveException, "jujud-snap.*unexpected end of data"
        ) as caught:
            self.harness.charm.on.install.emit()

        self.assertIsInstance(caught.exception.__cause__, tarfile.ReadError)
        self.assertEqual(self.runner.subcommands(), ["list"])

    def test_install_reports_archive_extraction_error(self):
        self.harness.add_resource("jujud-snap", build_archive({"jujud.snap": SNAP_BYTES}))
        error = OSError("failed to copy archive member")

        with patch.object(charm.shutil, "copyfileobj", side_effect=error):
            with self.assertRaisesRegex(
                SnapArchiveException, "jujud-snap.*failed to copy"
            ) as caught:
                self.harness.charm.on.install.emit()

        self.assertIs(caught.exception.__cause__, error)
        self.assertEqual(self.runner.subcommands(), ["list"])

    def test_install_reports_missing_resource(self):
        with self.assertRaises(ModelError):
            self.harness.charm.on.install.emit()

        self.assertEqual(self.runner.subcommands(), ["list"])

    def test_install_reports_missing_snap_executable(self):
        self.harness.add_resource("jujud-snap", build_archive({"jujud.snap": SNAP_BYTES}))
        self.runner.exec_error = FileNotFoundError(2, "No such file or directory")

        with self.assertRaises(SnapCommandException) as caught:
            self.harness.charm.on.install.emit()

        self.assertIn("could not execute", str(caught.exception))
        self.assertIn("snap list", str(caught.exception))

    def test_install_reports_missing_snap_executable_at_install(self):
        self.harness.add_resource("jujud-snap", build_archive({"jujud.snap": SNAP_BYTES}))

        def snap_vanishes_after_list(cmd, **_kwargs):
            if cmd[1] == "list":
                return Mock(returncode=1, stdout="", stderr="error: no matching snaps installed")
            raise FileNotFoundError(2, "No such file or directory")

        with patch("subprocess.run", snap_vanishes_after_list):
            with self.assertRaises(SnapCommandException) as caught:
                self.harness.charm.on.install.emit()

        self.assertIn("could not execute snap install", str(caught.exception))

    def test_install_reports_failed_snap_list(self):
        self.runner.failures["list"] = (1, "error: cannot communicate with server")
        self.runner.list_installed = False

        with self.assertRaises(SnapCommandException) as caught:
            self.harness.charm.on.install.emit()

        self.assertIn("snap list jujud", str(caught.exception))
        self.assertIn("cannot communicate with server", str(caught.exception))
        self.assertEqual(self.runner.subcommands(), ["list"])

    def test_install_reports_failed_snap_ack(self):
        self.harness.add_resource(
            "jujud-snap", build_archive({"jujud.snap": SNAP_BYTES, "jujud.assert": ASSERT_BYTES})
        )
        self.runner.failures["ack"] = (1, "error: cannot accept assertions")

        with self.assertRaises(SnapCommandException) as caught:
            self.harness.charm.on.install.emit()

        self.assertIn("snap ack", str(caught.exception))
        self.assertIn("cannot accept assertions", str(caught.exception))
        self.assertEqual(self.runner.subcommands(), ["list", "ack"])

    def test_install_reports_failed_snap_install(self):
        self.harness.add_resource("jujud-snap", build_archive({"jujud.snap": SNAP_BYTES}))
        self.runner.failures["install"] = (1, "error: cannot perform install")

        with self.assertRaises(SnapCommandException) as caught:
            self.harness.charm.on.install.emit()

        self.assertIn("snap install", str(caught.exception))
        self.assertIn("cannot perform install", str(caught.exception))
        self.assertEqual(self.runner.subcommands(), ["list", "install"])

    def test_install_reports_failed_snap_connect(self):
        self.harness.add_resource("jujud-snap", build_archive({"jujud.snap": SNAP_BYTES}))
        self.runner.failures["connect"] = (2, "error: no matching plug or slot")

        with self.assertRaises(SnapCommandException) as caught:
            self.harness.charm.on.install.emit()

        self.assertIn("snap connect", str(caught.exception))
        self.assertIn("no matching plug or slot", str(caught.exception))
        self.assertEqual(self.runner.subcommands(), ["list", "install", "connect"])


class TestCharmcraftMetadata(unittest.TestCase):
    def test_machine_descriptor_declares_the_jujud_snap_resource(self):
        meta = yaml.safe_load((REPO_ROOT / "machine" / "charmcraft.yaml").read_text())

        self.assertEqual(set(meta["resources"]), {"jujud-snap"})
        self.assertEqual(meta["resources"]["jujud-snap"]["type"], "file")
        self.assertEqual(meta["resources"]["jujud-snap"]["filename"], "jujud-snap.tar")

    def test_harness_loads_the_resource_from_the_descriptor(self):
        harness = Harness(charm.MachinesControllerCharm)
        self.addCleanup(harness.cleanup)

        harness.begin()

        resource = harness.charm.meta.resources["jujud-snap"]
        self.assertEqual(resource.type, "file")
        self.assertEqual(resource.filename, "jujud-snap.tar")
