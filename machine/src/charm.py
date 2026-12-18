#!/usr/bin/env python3
# Copyright 2021 Canonical Ltd.
# Licensed under the GPLv3, see LICENSE file for details.

import glob
import json
import logging
import os
import secrets
import shlex
import shutil
import subprocess
import sys
import tarfile
import tempfile
from pathlib import Path

import controlsocket
import yaml
from ops.charm import SecretRemoveEvent
from ops.main import main
from ops.model import ModelError, SecretNotFoundError
from unixsocket import APIError
from unixsocket import ConnectionError as SocketConnectionError

from controller_charm import JujuControllerCharm

logger = logging.getLogger(__name__)


class SnapCommandException(Exception):
    """A snap command failed or could not be executed."""


class SnapArchiveException(Exception):
    """The jujud-snap resource archive does not have the required shape."""


class HAContractException(Exception):
    """Raised when HA bootstrap-info contract data is malformed or mismatched.

    The message identifies the data type or field only; it must never
    include a private value from the rejected data.
    """


class HABootstrapInfoException(Exception):
    """A redacted, actionable HA bootstrap-info reconciliation failure.

    The message names the failed operation or data type only; it never
    carries a private value, an exception body, or a chained traceback.
    """


class MachineControlSocketClient(controlsocket.ControlSocketClient):
    """Client for the machine controller's HA administrative operations."""

    def get_controller_bootstrap_info(self):
        """Fetch the stable controller bootstrap information.

        The response contains the controller's private key material, so
        neither the response nor any part of it is logged, including at
        debug level. The decoded mapping is returned unchanged; payload
        validation belongs to the reconciliation layer.
        """
        return self.json_request(
            method="GET",
            path="/controller-bootstrap-info",
        )

    def ensure_controller_node(self, controller_id: str, password: str):
        """Ensure this controller node exists with the given credential.

        Posts the controller-node credential to the admission endpoint.
        The request body carries a plaintext password over the local
        protected Unix socket only; neither the request body nor the
        response is logged. A differing existing password hash reaches
        the caller as an APIError with code 409 and must never be
        converted to success or trigger credential replacement.
        """
        self.json_request(
            method="POST",
            path="/controller-node-admission",
            body={
                "controller_id": controller_id,
                "controller_node_password": password,
            },
        )


class MachinesControllerCharm(JujuControllerCharm):
    """Controller charm for a controller running from the jujud snap.

    The machine charm owns the local installation of the jujud snap. The snap
    material is delivered as the jujud-snap file resource, a deterministic
    archive holding the snap and, when bootstrap selected signed material, the
    assertion snapd must acknowledge before the file install. The machine
    charm also coordinates HA admission and stages joining runtime material.
    """

    RESOURCE_NAME = "jujud-snap"
    SNAP_FILE_NAME = "jujud.snap"
    ASSERT_FILE_NAME = "jujud.assert"
    SNAP_NAME = "jujud"

    _control_socket_client_class = MachineControlSocketClient
    # Bound the init hand-off so a wedged snap command is killed and the
    # temporary private staging directory is cleaned up before hook timeout.
    _HA_INIT_TIMEOUT_SECONDS = 60

    # HA bootstrap-info coordination keys. Application data on dbcluster:
    HA_BOOTSTRAP_INFO_SECRET_KEY = "ha-bootstrap-info-secret"
    HA_SHARED_MATERIAL_ID_KEY = "ha-shared-material-id"
    HA_RUNTIME_API_PORT_KEY = "ha-runtime-api-port"
    HA_JOIN_INFO_KEY = "ha-join-info"
    # A joining unit's acknowledgement, in its own databag:
    HA_RUNTIME_INFO_KEY = "ha-runtime-info"

    HA_SHARED_PAYLOAD_KEYS = frozenset({
        "shared-material-id",
        "controller-uuid",
        "controller-model-uuid",
        "ca-cert",
        "ca-private-key",
        "controller-cert",
        "controller-private-key",
    })
    HA_JOIN_PAYLOAD_KEYS = frozenset({
        "join-material-id",
        "unit-name",
        "controller-id",
        "controller-node-password",
        "shared-material-id",
    })
    HA_JOIN_INFO_KEYS = frozenset({
        "controller-id",
        "join-secret",
        "join-material-id",
        "phase",
    })
    HA_ACK_PAYLOAD_KEYS = frozenset({"phase", "shared-material-id", "join-material-id"})
    HA_PHASE_PREPARED = "prepared"
    HA_PHASE_ADMITTED = "admitted"
    HA_PHASE_RUNTIME_STAGED = "runtime-staged"
    HA_JOIN_PHASES = frozenset({HA_PHASE_PREPARED, HA_PHASE_ADMITTED})
    HA_ACK_PHASES = frozenset({HA_PHASE_ADMITTED, HA_PHASE_RUNTIME_STAGED})

    def __init__(self, *args):
        # Relation data and secrets created in this hook are not durable yet.
        # Do not admit a node in the same hook that prepared its join secret.
        self._ha_prepared_units_this_hook: set[str] = set()
        self._ha_shared_secret_created_this_hook = False
        super().__init__(*args)

    def _observe(self):
        super()._observe()
        self.framework.observe(self.on.secret_remove, self._on_secret_remove)

    def _on_start(self, event):
        for relation in self.model.relations["dbcluster"]:
            self._reconcile_local_runtime_info(relation)
        super()._on_start(event)

    def _on_leader_elected(self, event):
        # Recover machine HA independently of the optional shared S3 branch.
        for relation in self.model.relations["dbcluster"]:
            self._reconcile_leader_ha_bootstrap_info(relation)
            self._reconcile_local_runtime_info(relation)
        super()._on_leader_elected(event)

    def _on_dbcluster_relation_changed(self, event):
        super()._on_dbcluster_relation_changed(event)
        self._reconcile_leader_ha_bootstrap_info(event.relation)
        self._reconcile_local_runtime_info(event.relation)

    def _on_dbcluster_relation_departed(self, event):
        if event.departing_unit == self.unit:
            return
        super()._on_dbcluster_relation_departed(event)
        if event.departing_unit is not None:
            self._ha_cleanup_departed_unit(event.relation, event.departing_unit.name)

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

    # HA bootstrap-info contract helpers.

    def _ha_controller_id(self, unit_name: str) -> str:
        """Return the canonical controller ID for a unit name.

        The name must belong to the current application and carry a
        canonical non-negative decimal suffix. Malformed, signed,
        whitespace-padded, non-numeric, or wrong-application values are
        rejected, never coerced into another controller ID.
        """
        prefix = f"{self.app.name}/"
        if not isinstance(unit_name, str) or not unit_name.startswith(prefix):
            raise HAContractException("unit name does not belong to this application")
        suffix = unit_name[len(prefix) :]
        if not suffix.isascii() or not suffix.isdigit():
            raise HAContractException("controller ID suffix is not a decimal number")
        if len(suffix) > 1 and suffix.startswith("0"):
            raise HAContractException("controller ID suffix has a leading zero")
        return suffix

    @staticmethod
    def _ha_generate_password() -> str:
        """Generate a high-entropy controller-node password."""
        return secrets.token_urlsafe(32)

    @staticmethod
    def _ha_generate_material_id() -> str:
        """Generate an opaque identifier for shared or unit join material."""
        return secrets.token_urlsafe(16)

    def _ha_shared_secret_label(self) -> str:
        """Deterministic owner label for the shared bootstrap-info secret."""
        return f"{self.app.name}-ha-v1-bootstrap-info"

    _HA_JOIN_LABEL_PREFIX = "-ha-v1-join-"

    def _ha_join_secret_label(self, unit_name: str) -> str:
        """Deterministic owner label for a unit's join secret."""
        return f"{self.app.name}{self._HA_JOIN_LABEL_PREFIX}{unit_name.replace('/', '-')}"

    @staticmethod
    def _ha_require_exact_fields(data, keys, data_name: str):
        """Require a mapping with exactly keys, every value a non-empty string."""
        if not isinstance(data, dict):
            raise HAContractException(f"{data_name} is not a mapping")
        if set(data) != set(keys):
            raise HAContractException(f"{data_name} does not have the exact required fields")
        for key in keys:
            value = data[key]
            if not isinstance(value, str) or not value:
                raise HAContractException(f"{data_name} field {key!r} is not a non-empty string")

    @classmethod
    def _ha_validate_shared_payload(cls, content) -> None:
        """Validate the exact shared bootstrap-info secret payload."""
        cls._ha_require_exact_fields(
            content, cls.HA_SHARED_PAYLOAD_KEYS, "shared bootstrap-info payload"
        )

    @classmethod
    def _ha_validate_join_payload(
        cls, content, *, unit_name, controller_id, shared_material_id
    ) -> None:
        """Validate the join secret against the unit and shared material."""
        cls._ha_require_exact_fields(content, cls.HA_JOIN_PAYLOAD_KEYS, "join payload")
        if content["unit-name"] != unit_name:
            raise HAContractException("join payload unit name does not match its join info")
        if content["controller-id"] != controller_id:
            raise HAContractException("join payload controller ID does not match its join info")
        if content["shared-material-id"] != shared_material_id:
            raise HAContractException("join payload shared material ID does not match")

    @staticmethod
    def _ha_serialise_join_info(join_info_by_unit) -> str:
        """Serialise the join info by unit deterministically (sorted keys)."""
        return json.dumps(join_info_by_unit, sort_keys=True)

    def _ha_parse_join_info(self, raw):
        """Parse and strictly validate the ha-join-info relation data."""
        try:
            join_info_by_unit = json.loads(raw)
        except (TypeError, ValueError):
            raise HAContractException("join info is not valid JSON") from None
        if not isinstance(join_info_by_unit, dict):
            raise HAContractException("join info is not a mapping keyed by unit name")
        for unit_name, unit_join_info in join_info_by_unit.items():
            self._ha_require_exact_fields(unit_join_info, self.HA_JOIN_INFO_KEYS, "unit join info")
            if unit_join_info["phase"] not in self.HA_JOIN_PHASES:
                raise HAContractException("unit join info has an unknown phase")
            if self._ha_controller_id(unit_name) != unit_join_info["controller-id"]:
                raise HAContractException("join info controller ID does not match its unit name")
        return join_info_by_unit

    @classmethod
    def _ha_parse_runtime_ack(cls, raw):
        """Parse a unit's ha-runtime-info acknowledgement; None when absent."""
        if raw is None:
            return None
        try:
            ack = json.loads(raw)
        except (TypeError, ValueError):
            raise HAContractException("runtime acknowledgement is not valid JSON") from None
        cls._ha_require_exact_fields(ack, cls.HA_ACK_PAYLOAD_KEYS, "runtime acknowledgement")
        if ack["phase"] not in cls.HA_ACK_PHASES:
            raise HAContractException("runtime acknowledgement has an unknown phase")
        return ack

    @classmethod
    def _ha_ack_matches_join_info(cls, ack, unit_join_info, shared_material_id) -> bool:
        """Check that the unit staged the current shared and join material."""
        return (
            ack is not None
            and ack["phase"] == cls.HA_PHASE_RUNTIME_STAGED
            and ack["shared-material-id"] == shared_material_id
            and ack["join-material-id"] == unit_join_info["join-material-id"]
        )

    @staticmethod
    def _ha_parse_api_port(raw) -> int:
        """Parse the ha-runtime-api-port relation value."""
        if not isinstance(raw, str) or not raw.isascii() or not raw.isdigit():
            raise HAContractException("runtime API port is not a decimal integer")
        port = int(raw)
        if not 1 <= port <= 65535:
            raise HAContractException("runtime API port is outside the valid TCP range")
        return port

    def _ha_owner_secret(self, label: str):
        """Look up an application-owned secret by its deterministic label."""
        return self.model.get_secret(label=label)

    def _ha_create_owner_secret(self, label: str, content: dict):
        """Create an application-owned secret; valid only under leadership."""
        if not self.unit.is_leader():
            raise HAContractException("owner secret creation requires charm leadership")
        return self.app.add_secret(content, label=label)

    def _ha_consumer_secret(self, reference: str):
        """Fetch a secret by its published reference only.

        The reference is used without a label: pairing an ID with a
        different label would re-label the application-owned secret and
        destroy the deterministic owner label used for leader recovery.
        """
        return self.model.get_secret(id=reference)

    # The leader commits prepared join secrets before admitting their nodes.
    _HA_EXPORT_TO_SHARED_KEY = {
        "controller_uuid": "controller-uuid",
        "controller_model_uuid": "controller-model-uuid",
        "ca_cert": "ca-cert",
        "ca_private_key": "ca-private-key",
        "controller_cert": "controller-cert",
        "controller_private_key": "controller-private-key",
    }

    def _reconcile_leader_ha_bootstrap_info(self, relation):
        """Reconcile shared bootstrap info and join identities as leader.

        Non-leaders and absent relations are ordinary ordering gaps. Real
        failures are redacted hook errors, retried through Juju's lifecycle.
        """
        if not self.unit.is_leader() or relation is None:
            return

        payload, api_port = self._ha_export_shared_values()
        shared_material_id = self._reconcile_shared_bootstrap_secret(relation, payload, api_port)
        self._reconcile_join_info(relation, shared_material_id)
        self._ha_clean_stale_join_info(relation)

    def _ha_export_shared_values(self):
        """Export and validate the stable shared bootstrap-info values.

        Returns the six shared payload values and the API port, using
        only the local control socket's export operation and the B2
        strict validators.
        """
        try:
            exported = self._control_socket.get_controller_bootstrap_info()
        except APIError:
            raise HABootstrapInfoException(
                "controller bootstrap info export failed: control socket rejected the request"
            ) from None
        except SocketConnectionError:
            raise HABootstrapInfoException(
                "controller bootstrap info export failed: local control socket unavailable"
            ) from None

        if not isinstance(exported, dict) or set(exported) != set(
            self._HA_EXPORT_TO_SHARED_KEY
        ) | {"api_port"}:
            raise HABootstrapInfoException(
                "controller bootstrap info export has an invalid schema"
            )
        payload = {
            shared_key: exported[export_key]
            for export_key, shared_key in self._HA_EXPORT_TO_SHARED_KEY.items()
        }
        self._ha_require_exact_fields(
            payload,
            self.HA_SHARED_PAYLOAD_KEYS - {"shared-material-id"},
            "exported bootstrap info",
        )
        api_port = exported["api_port"]
        if isinstance(api_port, bool) or not isinstance(api_port, int):
            raise HABootstrapInfoException(
                "controller bootstrap info export has an invalid API port type"
            )
        if not 1 <= api_port <= 65535:
            raise HABootstrapInfoException(
                "controller bootstrap info export has an API port outside the TCP range"
            )
        return payload, api_port

    def _reconcile_shared_bootstrap_secret(self, relation, exported_payload, api_port):
        """Create or validate the shared secret and publish its reference."""
        label = self._ha_shared_secret_label()
        try:
            secret = self._ha_owner_secret(label)
        except SecretNotFoundError:
            shared_material_id = self._ha_generate_material_id()
            content = dict(exported_payload, **{"shared-material-id": shared_material_id})
            self._ha_validate_shared_payload(content)
            secret = self._ha_create_owner_secret(label, content)
            self._ha_shared_secret_created_this_hook = True
        else:
            content = secret.get_content()
            self._ha_validate_shared_payload(content)
            stable = {key: value for key, value in content.items() if key != "shared-material-id"}
            if stable != exported_payload:
                raise HABootstrapInfoException(
                    "shared bootstrap-info secret conflicts with exported controller state"
                )
            shared_material_id = content["shared-material-id"]

        relation.data[self.app].update({
            self.HA_BOOTSTRAP_INFO_SECRET_KEY: self._ha_secret_reference(secret),
            self.HA_SHARED_MATERIAL_ID_KEY: shared_material_id,
            self.HA_RUNTIME_API_PORT_KEY: str(api_port),
        })
        return shared_material_id

    def _reconcile_join_info(self, relation, shared_material_id):
        """Prepare secrets in one hook and admit their nodes in a later hook."""
        app_data = relation.data[self.app]
        raw = app_data.get(self.HA_JOIN_INFO_KEY)
        join_info_by_unit = self._ha_parse_join_info(raw) if raw is not None else {}
        ready, join_info_changed = self._ha_prepare_join_candidates(
            relation, join_info_by_unit, shared_material_id
        )
        if join_info_changed:
            self._ha_write_join_info(app_data, join_info_by_unit)

        # The peer application-data change triggers another relation-changed
        # hook. Neither the prepared join info nor its secret is durable until
        # this whole hook commits.
        if self._ha_prepared_units_this_hook or self._ha_shared_secret_created_this_hook:
            return

        join_info_changed = False
        for unit, previous, content in ready:
            unit_join_info = self._ha_admit_join_info(
                relation, unit, previous, content, shared_material_id
            )
            if unit_join_info != previous:
                join_info_by_unit[unit.name] = unit_join_info
                join_info_changed = True
        if join_info_changed:
            self._ha_write_join_info(app_data, join_info_by_unit)

    def _ha_prepare_join_candidates(self, relation, join_info_by_unit, shared_material_id):
        """Ensure each live join candidate has stable join info."""
        candidates = sorted(relation.units | {self.unit}, key=lambda unit: unit.name)
        ready = []
        join_info_changed = False
        for unit in candidates:
            unit_name = unit.name
            controller_id = self._ha_controller_id(unit_name)
            # The bootstrap identity keeps its bootstrap-local configuration
            # and never gains a machine join secret.
            if controller_id == "0":
                continue

            previous = join_info_by_unit.get(unit_name)
            unit_join_info, content = self._ha_prepare_join_info(
                relation, unit, previous, shared_material_id
            )
            if unit_join_info is None:
                continue
            if unit_join_info != previous:
                join_info_by_unit[unit_name] = unit_join_info
                join_info_changed = True
            ready.append((unit, unit_join_info, content))
        return ready, join_info_changed

    def _ha_write_join_info(self, app_data, join_info_by_unit):
        """Publish prepared and admitted join info in the peer app data."""
        app_data[self.HA_JOIN_INFO_KEY] = self._ha_serialise_join_info(join_info_by_unit)

    def _ha_prepare_join_info(self, relation, unit, unit_join_info, shared_material_id):
        """Recover or create a join secret and its non-secret join info."""
        unit_name = unit.name
        controller_id = self._ha_controller_id(unit_name)
        label = self._ha_join_secret_label(unit_name)
        created = False
        try:
            secret = self._ha_owner_secret(label)
        except SecretNotFoundError:
            if unit_join_info is not None:
                # A previously admitted node may still rely on the missing
                # credential; silently generating another one is unsafe.
                raise HABootstrapInfoException(
                    f"controller join secret missing for controller {controller_id}"
                ) from None
            content = {
                "join-material-id": self._ha_generate_material_id(),
                "unit-name": unit_name,
                "controller-id": controller_id,
                "controller-node-password": self._ha_generate_password(),
                "shared-material-id": shared_material_id,
            }
            self._ha_validate_join_payload(
                content,
                unit_name=unit_name,
                controller_id=controller_id,
                shared_material_id=shared_material_id,
            )
            secret = self._ha_create_owner_secret(label, content)
            created = True
        else:
            content = secret.get_content()
            self._ha_validate_join_payload(
                content,
                unit_name=unit_name,
                controller_id=controller_id,
                shared_material_id=shared_material_id,
            )

        expected = {
            "controller-id": controller_id,
            "join-secret": self._ha_secret_reference(secret),
            "join-material-id": content["join-material-id"],
            "phase": self.HA_PHASE_PREPARED,
        }
        if unit_join_info is not None:
            self._ha_validate_join_info(unit_join_info, expected)
            return unit_join_info, content

        # Preserve an already staged unit's material even if its join info is
        # missing. A new or hook-local secret cannot prove
        # that an acknowledgement belongs to a previously admitted identity.
        if not created and unit_name not in self._ha_prepared_units_this_hook:
            ack = self._ha_parse_runtime_ack(relation.data[unit].get(self.HA_RUNTIME_INFO_KEY))
            if not self._ha_shared_secret_created_this_hook and self._ha_ack_matches_join_info(
                ack, expected, shared_material_id
            ):
                return None, content

        self._ha_prepared_units_this_hook.add(unit_name)
        return expected, content

    def _ha_validate_join_info(self, unit_join_info, expected):
        """Require the published join info to identify its owner secret."""
        for key in ("controller-id", "join-material-id"):
            if unit_join_info[key] != expected[key]:
                raise HAContractException("join info does not match its owner secret")
        if unit_join_info["join-secret"] == expected["join-secret"]:
            return

        # Juju can represent the same local secret with a short or a
        # model-qualified URI. Resolve the published form before comparing.
        try:
            reference = self._ha_consumer_secret(unit_join_info["join-secret"]).get_info().id
            expected_reference = self._ha_consumer_secret(expected["join-secret"]).get_info().id
        except ModelError:
            raise HAContractException("join info does not match its owner secret") from None
        if reference != expected_reference:
            raise HAContractException("join info does not match its owner secret")

    def _ha_admit_join_info(self, relation, unit, unit_join_info, content, shared_material_id):
        """Admit prepared join info or preserve a healthy unit."""
        ack = self._ha_parse_runtime_ack(relation.data[unit].get(self.HA_RUNTIME_INFO_KEY))
        if unit_join_info["phase"] != self.HA_PHASE_PREPARED and self._ha_ack_matches_join_info(
            ack, unit_join_info, shared_material_id
        ):
            return unit_join_info
        self._ha_ensure_admission(
            unit_join_info["controller-id"], content["controller-node-password"]
        )
        return dict(unit_join_info, phase=self.HA_PHASE_ADMITTED)

    def _ha_ensure_admission(self, controller_id, password):
        """Send the idempotent controller-node admission request."""
        try:
            self._control_socket.ensure_controller_node(controller_id, password)
        except APIError as exc:
            if exc.code == 409:
                raise HABootstrapInfoException(
                    f"controller node credential conflict for controller {controller_id}"
                ) from None
            raise HABootstrapInfoException(
                f"controller node admission failed for controller {controller_id}"
            ) from None
        except SocketConnectionError:
            raise HABootstrapInfoException(
                "controller node admission failed: local control socket unavailable"
            ) from None

    @staticmethod
    def _ha_secret_reference(secret) -> str:
        """Return the owner-visible reference/URI of an owned secret.

        Secrets freshly created via add_secret carry their id; secrets
        recovered by label do not expose it directly, so fall back to
        their owner metadata.
        """
        return secret.id if secret.id is not None else secret.get_info().id

    # A joining unit stages private runtime material without starting jujud.
    _HA_STAGED_RUNTIME_CONF = "runtime.conf"

    def _reconcile_local_runtime_info(self, relation):
        """Stage this unit's runtime.conf from its join info and secrets.

        Safe for leaders and non-leaders. Returns on ordinary ordering gaps
        (no relation or no admitted join info for this unit). Malformed
        non-secret data fails before any secret is fetched; mismatched secret
        data fails before a file is written.
        """
        if relation is None:
            return

        runtime_config_info, unit_join_info, ack = self._ha_local_join_info(relation)
        if runtime_config_info is None:
            return
        if self._ha_ack_matches_join_info(
            ack, unit_join_info, runtime_config_info["shared_material_id"]
        ):
            return

        shared = self._ha_consumer_secret(runtime_config_info["shared_reference"]).get_content()
        self._ha_validate_shared_payload(shared)
        if shared["shared-material-id"] != runtime_config_info["shared_material_id"]:
            raise HAContractException("shared secret material ID does not match the application")

        join = self._ha_consumer_secret(runtime_config_info["join_reference"]).get_content()
        self._ha_validate_join_payload(
            join,
            unit_name=self.unit.name,
            controller_id=runtime_config_info["controller_id"],
            shared_material_id=runtime_config_info["shared_material_id"],
        )
        if join["join-material-id"] != runtime_config_info["join_material_id"]:
            raise HAContractException("join secret material ID does not match the join info")

        self._ha_stage_runtime_conf(runtime_config_info, shared, join)

        # Acknowledge only after init and stage cleanup both succeeded.
        relation.data[self.unit][self.HA_RUNTIME_INFO_KEY] = json.dumps(
            {
                "phase": self.HA_PHASE_RUNTIME_STAGED,
                "shared-material-id": runtime_config_info["shared_material_id"],
                "join-material-id": runtime_config_info["join_material_id"],
            },
            sort_keys=True,
        )

    def _ha_local_join_info(self, relation):
        """Parse and validate the non-secret join info for this unit.

        Returns (runtime_config_info, unit_join_info, ack); (None, None,
        None) when this unit has no admitted join info yet (including
        controller/0).
        """
        app_data = relation.data[self.app]
        raw = app_data.get(self.HA_JOIN_INFO_KEY)
        if raw is None:
            return None, None, None
        join_info_by_unit = self._ha_parse_join_info(raw)
        unit_join_info = join_info_by_unit.get(self.unit.name)
        if unit_join_info is None or unit_join_info["phase"] == self.HA_PHASE_PREPARED:
            return None, None, None

        shared_reference = app_data.get(self.HA_BOOTSTRAP_INFO_SECRET_KEY)
        shared_material_id = app_data.get(self.HA_SHARED_MATERIAL_ID_KEY)
        port_raw = app_data.get(self.HA_RUNTIME_API_PORT_KEY)
        if shared_reference is None or shared_material_id is None or port_raw is None:
            return None, None, None

        controller_id = self._ha_controller_id(self.unit.name)
        if unit_join_info["controller-id"] != controller_id:
            raise HAContractException("join info controller ID does not match the local unit")

        ack = self._ha_parse_runtime_ack(relation.data[self.unit].get(self.HA_RUNTIME_INFO_KEY))
        runtime_config_info = {
            "controller_id": controller_id,
            "shared_material_id": shared_material_id,
            "shared_reference": shared_reference,
            "join_material_id": unit_join_info["join-material-id"],
            "join_reference": unit_join_info["join-secret"],
            "api_port": self._ha_parse_api_port(port_raw),
        }
        return runtime_config_info, unit_join_info, ack

    def _ha_stage_runtime_conf(self, runtime_config_info, shared, join):
        """Write the private staged runtime.conf and run jujud init.

        The staged YAML contains exactly the joining-controller values
        and is removed before this method returns, success or failure.
        A stage directory left behind by a hook that died before its
        cleanup ran is swept here as well.
        """
        config = {
            "controller-id": runtime_config_info["controller_id"],
            "controller-uuid": shared["controller-uuid"],
            "controller-model-uuid": shared["controller-model-uuid"],
            "data-dir": "@SNAP_DATA@",
            "log-dir": "@SNAP_COMMON@/logs",
            "socket-dir": "@SNAP_COMMON@/sockets",
            "shared-agent-dir": "@SNAP_COMMON@",
            "api-port": runtime_config_info["api_port"],
            "agent-password": join["controller-node-password"],
            "ca-cert": shared["ca-cert"],
            "ca-private-key": shared["ca-private-key"],
            "controller-cert": shared["controller-cert"],
            "controller-private-key": shared["controller-private-key"],
        }
        self._ha_sweep_stale_stage_dirs()
        staged_dir = None
        try:
            staged_dir = tempfile.mkdtemp(prefix="jujud-init-", dir=self._data_dir())
            # mkdtemp always creates the directory 0700; the explicit
            # chmod re-asserts the staging contract's mode rather than
            # relying on the process environment.
            os.chmod(staged_dir, 0o700)
            path = os.path.join(staged_dir, self._HA_STAGED_RUNTIME_CONF)
            fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
            with os.fdopen(fd, "w") as staged_file:
                yaml.safe_dump(config, staged_file, default_flow_style=False)

            result = self._ha_run_init(staged_dir)
            if result.returncode != 0:
                raise HABootstrapInfoException(
                    f"controller-join init failed with exit status {result.returncode}"
                )
        except OSError:
            # Filesystem or YAML-write failure: the path may be private,
            # so the message stays generic.
            raise HABootstrapInfoException(
                "staging the local runtime configuration failed"
            ) from None
        finally:
            in_flight = sys.exc_info()[0] is not None
            if staged_dir is not None:
                try:
                    shutil.rmtree(staged_dir)
                except OSError:
                    if not in_flight:
                        # The cleanup failure is the only failure, so it
                        # must fail the hook: no acknowledgement is
                        # written while a stage directory remains.
                        raise HABootstrapInfoException(
                            "failed to remove the runtime configuration staging directory"
                        ) from None
                    # Another error is already propagating and is the
                    # actionable one; the leftover directory is swept by
                    # the next reconciliation.
                    logger.error(
                        "failed to remove the runtime configuration staging "
                        "directory; it will be removed on the next reconciliation"
                    )

    def _ha_sweep_stale_stage_dirs(self):
        """Remove stage directories left behind by hooks that died.

        Staging is serial per unit, so every jujud-init-* directory below
        the shared snap area is a corpse from a hook that was killed
        before its cleanup could run. Removal is best effort: a corpse
        that cannot be removed now is retried by the next reconciliation.
        """
        for path in glob.glob(os.path.join(self._data_dir(), "jujud-init-*")):
            try:
                shutil.rmtree(path)
            except OSError:
                continue

    @classmethod
    def _ha_run_init(cls, staged_dir):
        """Run the controller-join jujud init hand-off without a shell."""
        try:
            return subprocess.run(
                ["snap", "run", "jujud.init", "--mode=controller-join", staged_dir],
                capture_output=True,
                text=True,
                check=False,
                timeout=cls._HA_INIT_TIMEOUT_SECONDS,
            )
        except subprocess.TimeoutExpired:
            # The child is killed and reaped by subprocess.run on
            # timeout; the redacted message names the operation only,
            # never the captured output or the staged path.
            raise HABootstrapInfoException("controller-join init command timed out") from None
        except OSError:
            # e.g. the snap command is missing; never include the OS error
            # text, which may embed the staged path.
            raise HABootstrapInfoException(
                "failed to run the controller-join init command"
            ) from None

    # Generic controller-node removal remains Juju's responsibility; the
    # machine leader only cleans up its application-owned join secrets.
    def _on_secret_remove(self, event: SecretRemoveEvent):
        """Remove only the notified obsolete revision of an owned HA secret.

        No rotation policy exists in this slice: normal reconciliation
        never creates a new revision, so this only ever retires the
        single revision Juju reports as obsolete. Unrelated labels are
        ignored, and no secret content or metadata is logged.
        """
        if not self._ha_is_owned_secret_label(event.secret.label):
            return
        try:
            event.remove_revision()
        except SecretNotFoundError:
            # The revision is already gone: an idempotent outcome.
            pass

    def _ha_is_owned_secret_label(self, label) -> bool:
        """True when label is one of this app's deterministic HA owner labels."""
        if not isinstance(label, str):
            return False
        if label == self._ha_shared_secret_label():
            return True
        return label.startswith(f"{self.app.name}{self._HA_JOIN_LABEL_PREFIX}")

    def _ha_remove_join_secret(self, unit_name):
        """Remove a unit's application-owned join secret, idempotently."""
        label = self._ha_join_secret_label(unit_name)
        try:
            secret = self._ha_owner_secret(label)
        except SecretNotFoundError:
            return
        try:
            secret.remove_all_revisions()
        except SecretNotFoundError:
            return
        except ModelError:
            raise HABootstrapInfoException("failed to remove a controller join secret") from None

    def _ha_cleanup_departed_unit(self, relation, unit_name):
        """Delete a departed unit's join secret, then its join info.

        The secret is removed first; a removal failure leaves the join info
        in place so a successor leader can find and retry the cleanup.
        """
        if not self.unit.is_leader():
            return
        self._ha_remove_join_secret(unit_name)
        app_data = relation.data[self.app]
        raw = app_data.get(self.HA_JOIN_INFO_KEY)
        if raw is None:
            return
        join_info_by_unit = self._ha_parse_join_info(raw)
        if unit_name not in join_info_by_unit:
            return
        del join_info_by_unit[unit_name]
        self._ha_write_join_info(app_data, join_info_by_unit)

    def _ha_clean_stale_join_info(self, relation):
        """Drop join info for units that are no longer live members.

        A successor leader uses this to clean up after a departed leader
        that left persisted join info behind: each stale unit's join
        secret is removed (idempotently) before its join info, and a
        removal failure leaves the info in place for the next retry.
        """
        if not self.unit.is_leader():
            return
        app_data = relation.data[self.app]
        raw = app_data.get(self.HA_JOIN_INFO_KEY)
        if raw is None:
            return
        join_info_by_unit = self._ha_parse_join_info(raw)
        live = {unit.name for unit in relation.units} | {self.unit.name}
        stale = sorted(set(join_info_by_unit) - live)
        if not stale:
            return
        for unit_name in stale:
            self._ha_remove_join_secret(unit_name)
        for unit_name in stale:
            del join_info_by_unit[unit_name]
        self._ha_write_join_info(app_data, join_info_by_unit)


if __name__ == "__main__":
    main(MachinesControllerCharm)
