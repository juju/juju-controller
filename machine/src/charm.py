#!/usr/bin/env python3
# Copyright 2021 Canonical Ltd.
# Licensed under the GPLv3, see LICENSE file for details.

import logging
import shlex
import shutil
import subprocess
import tarfile
import tempfile
from pathlib import Path

from ops.main import main

from controller_charm import JujuControllerCharm

logger = logging.getLogger(__name__)


class SnapCommandException(Exception):
    """A snap command failed or could not be executed."""


class SnapArchiveException(Exception):
    """The jujud-snap resource archive does not have the required shape."""


class MachinesControllerCharm(JujuControllerCharm):
    """Controller charm for a controller running from the jujud snap.

    The machine charm owns the local installation of the jujud snap. The snap
    material is delivered as the jujud-snap file resource, a deterministic
    archive holding the snap and, when bootstrap selected signed material, the
    assertion snapd must acknowledge before the file install.
    """

    RESOURCE_NAME = "jujud-snap"
    SNAP_FILE_NAME = "jujud.snap"
    ASSERT_FILE_NAME = "jujud.assert"
    SNAP_NAME = "jujud"

    @classmethod
    def _data_dir(cls) -> str:
        return "/var/snap/jujud/common"

    @classmethod
    def _runtime_config_path(cls) -> str:
        return "/var/snap/jujud/current/runtime.conf"

    def _on_install(self, event):
        """Create the controller configuration file, then install the snap."""
        super()._on_install(event)
        self._install_jujud_snap()

    def _install_jujud_snap(self):
        """Install the jujud snap from the jujud-snap resource and connect plugs.

        A replayed install hook does not reinstall an already installed snap,
        but always re-runs the plug connections, which are idempotent, so a
        hook that crashed between install and connect is repaired on replay.
        """
        if not self._jujud_installed():
            archive_path = self.model.resources.fetch(self.RESOURCE_NAME)
            with tempfile.TemporaryDirectory() as extract_dir:
                members = self._extract_jujud_archive(archive_path, Path(extract_dir))
                if self.ASSERT_FILE_NAME in members:
                    logger.info("acknowledging the jujud snap assertion")
                    self._run_snap(["snap", "ack", str(members[self.ASSERT_FILE_NAME])])
                    self._run_snap(["snap", "install", str(members[self.SNAP_FILE_NAME])])
                else:
                    logger.info("installing the jujud snap without an assertion")
                    self._run_snap([
                        "snap",
                        "install",
                        "--dangerous",
                        str(members[self.SNAP_FILE_NAME]),
                    ])
        else:
            logger.info("jujud snap already installed; skipping installation")
        for plug in ("network", "network-bind"):
            self._run_snap(["snap", "connect", f"{self.SNAP_NAME}:{plug}"])

    def _jujud_installed(self) -> bool:
        """Report whether the jujud snap is already installed."""
        cmd = ["snap", "list", self.SNAP_NAME]
        try:
            result = subprocess.run(cmd, capture_output=True, text=True, check=False)
        except OSError as exc:
            raise SnapCommandException(f"could not execute {shlex.join(cmd)}: {exc}") from exc
        if result.returncode == 0:
            return True
        # snap reports a missing snap distinctly from every other failure, so
        # a genuine snap list failure still surfaces as an actionable error.
        if "no matching snaps installed" in (result.stderr + result.stdout).lower():
            return False
        raise SnapCommandException(
            f"command {shlex.join(cmd)} failed "
            f"(exit {result.returncode}): {(result.stderr or result.stdout).strip()}"
        )

    def _extract_jujud_archive(self, archive_path, extract_dir: Path) -> dict[str, Path]:
        """Safely extract the jujud snap and optional assertion from the archive.

        The archive must be an uncompressed archive holding exactly jujud.snap
        and, optionally, jujud.assert, all regular files. Unexpected, duplicate,
        non-regular, or traversal members are rejected before any data is
        written.
        """
        allowed = (self.SNAP_FILE_NAME, self.ASSERT_FILE_NAME)
        try:
            with tarfile.open(archive_path, mode="r:") as archive:
                members: dict[str, tarfile.TarInfo] = {}
                for member in archive:
                    if member.name not in allowed:
                        raise SnapArchiveException(
                            f"{self.RESOURCE_NAME} contains unexpected member {member.name!r}"
                        )
                    if not member.isfile():
                        raise SnapArchiveException(
                            f"{self.RESOURCE_NAME} member {member.name!r} is not a regular file"
                        )
                    if member.name in members:
                        raise SnapArchiveException(
                            f"{self.RESOURCE_NAME} contains duplicate member {member.name!r}"
                        )
                    members[member.name] = member

                if self.SNAP_FILE_NAME not in members:
                    raise SnapArchiveException(
                        f"{self.RESOURCE_NAME} does not contain {self.SNAP_FILE_NAME}"
                    )

                extracted: dict[str, Path] = {}
                for name, member in members.items():
                    source = archive.extractfile(member)
                    if source is None:  # pragma: no cover - members are validated above
                        raise SnapArchiveException(
                            f"{self.RESOURCE_NAME} member {name!r} could not be read"
                        )
                    target = extract_dir / name
                    with open(target, "wb") as target_file:
                        shutil.copyfileobj(source, target_file)
                    extracted[name] = target
        except (tarfile.TarError, EOFError, OSError) as exc:
            raise SnapArchiveException(
                f"could not read or extract {self.RESOURCE_NAME} as an uncompressed archive: {exc}"
            ) from exc
        return extracted

    def _run_snap(self, cmd: list[str]) -> None:
        """Run a snap command, turning failure into an actionable hook error."""
        try:
            result = subprocess.run(cmd, capture_output=True, text=True, check=False)
        except OSError as exc:
            raise SnapCommandException(f"could not execute {shlex.join(cmd)}: {exc}") from exc
        if result.returncode != 0:
            raise SnapCommandException(
                f"command {shlex.join(cmd)} failed "
                f"(exit {result.returncode}): {(result.stderr or result.stdout).strip()}"
            )


if __name__ == "__main__":
    main(MachinesControllerCharm)
