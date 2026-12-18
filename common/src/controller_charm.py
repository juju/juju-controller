#!/usr/bin/env python3
# Copyright 2021 Canonical Ltd.
# Licensed under the GPLv3, see LICENSE file for details.

import abc
import glob
import json
import logging
import os
import secrets
import shutil
import subprocess
import sys
import tempfile
import urllib.parse
from pathlib import Path

import yaml
from charms.certificate_transfer_interface.v1.certificate_transfer import (
    CertificateTransferRequires,
)
from charms.data_platform_libs.v0.s3 import CredentialsChangedEvent, S3Requirer
from charms.grafana_k8s.v0.grafana_dashboard import (
    GrafanaDashboardEvent,
    GrafanaDashboardProvider,
)
from charms.loki_k8s.v1.loki_push_api import LokiPushApiConsumer
from charms.prometheus_k8s.v0.prometheus_scrape import MetricsEndpointProvider
from charms.tempo_coordinator_k8s.v0.tracing import TracingEndpointRequirer
from ops.charm import (
    CharmBase,
    CollectStatusEvent,
    InstallEvent,
    LeaderElectedEvent,
    SecretRemoveEvent,
)
from ops.framework import StoredState
from ops.model import (
    ActiveStatus,
    BlockedStatus,
    MaintenanceStatus,
    ModelError,
    Relation,
    SecretNotFoundError,
)

import configchangesocket
import controlsocket
from unixsocket import APIError
from unixsocket import ConnectionError as SocketConnectionError

logger = logging.getLogger(__name__)

# Bound on the controller-join jujud.init hand-off: a wedged snap run is
# killed here, well before Juju's own hook timeout, so the staging
# cleanup always runs and no stage directory is left behind.
_HA_INIT_TIMEOUT_SECONDS = 60


class JujuControllerCharm(CharmBase, metaclass=abc.ABCMeta):
    METRICS_USERNAME_KEY = "metrics-username"
    METRICS_PASSWORD_KEY = "metrics-password"
    DB_BIND_ADDR_KEY = "db-bind-address"
    ALL_BIND_ADDRS_KEY = "db-bind-addresses"
    AGENT_ID_KEY = "agent-id"

    # HA bootstrap-info coordination keys. Application data
    # on the dbcluster peer relation:
    HA_BOOTSTRAP_INFO_SECRET_KEY = "ha-bootstrap-info-secret"
    HA_BOOTSTRAP_INFO_GENERATION_KEY = "ha-bootstrap-info-generation"
    HA_RUNTIME_API_PORT_KEY = "ha-runtime-api-port"
    HA_JOIN_RECORDS_KEY = "ha-join-records"
    # Older charm revisions read HA_JOIN_RECORDS_KEY and only understand
    # admitted selections, so publish preparations separately.
    HA_PREPARED_JOIN_RECORDS_KEY = "ha-prepared-join-records"
    # A joining unit's acknowledgement, in its own databag:
    HA_RUNTIME_INFO_KEY = "ha-runtime-info"

    # Exact secret payload and record key sets for the same contract.
    HA_SHARED_PAYLOAD_KEYS = frozenset({
        "bootstrap-info-generation",
        "controller-uuid",
        "controller-model-uuid",
        "ca-cert",
        "ca-private-key",
        "controller-cert",
        "controller-private-key",
    })
    HA_JOIN_PAYLOAD_KEYS = frozenset({
        "join-generation",
        "unit-name",
        "controller-id",
        "controller-node-password",
        "bootstrap-info-generation",
    })
    HA_JOIN_RECORD_KEYS = frozenset({
        "controller-id",
        "join-secret",
        "join-generation",
        "bootstrap-info-generation",
        "phase",
    })
    HA_ACK_PAYLOAD_KEYS = frozenset({"phase", "bootstrap-info-generation", "join-generation"})
    HA_PHASE_PREPARED = "prepared"
    HA_PHASE_ADMITTED = "admitted"
    HA_PHASE_RUNTIME_STAGED = "runtime-staged"
    HA_PHASES = frozenset({HA_PHASE_ADMITTED, HA_PHASE_RUNTIME_STAGED})
    HA_JOIN_PHASES = HA_PHASES | {HA_PHASE_PREPARED}

    _stored = StoredState()

    @classmethod
    @abc.abstractmethod
    def _data_dir(cls) -> str:
        """Return the root data directory for the running controller."""
        ...

    @classmethod
    @abc.abstractmethod
    def _runtime_config_path(cls) -> str:
        """Return the path to the controller runtime.conf file."""
        ...

    @classmethod
    def _sockets_dir(cls) -> str:
        """Return the directory containing control.socket and configchange.socket."""
        return os.path.join(cls._data_dir(), "sockets")

    def __init__(self, *args):
        super().__init__(*args)

        # Juju can return secrets and relation data created earlier in the
        # current hook before either has been committed. Keep admission out of
        # that hook, including when several events are handled in one process.
        self._ha_prepared_this_hook: set[str] = set()
        self._ha_shared_secret_created_this_hook = False

        self.charm_tracing_requirer = TracingEndpointRequirer(
            self, protocols=["otlp_http", "otlp_grpc"], relation_name="charm-tracing"
        )
        self.charm_certificate_transfer = CertificateTransferRequires(
            self, relationship_name="charm-tracing-ca-cert"
        )
        self.workload_tracing_requirer = TracingEndpointRequirer(
            self, protocols=["otlp_http", "otlp_grpc"], relation_name="workload-tracing"
        )
        self.workload_certificate_transfer = CertificateTransferRequires(
            self, relationship_name="workload-tracing-ca-cert"
        )
        self._s3 = S3Requirer(self, "s3-backend")
        self._loki_consumer = LokiPushApiConsumer(self, "loki-push-api")
        self._grafana_dashboard = GrafanaDashboardProvider(self)
        self.loki_certificate_transfer = CertificateTransferRequires(
            self, relationship_name="loki-push-api-ca-cert"
        )

        self._stored.set_default(
            last_bind_addresses=[],
            tracing_status_error=None,
            workload_tracing_status_error=None,
            s3_status_pending=False,
            loki_status_error=None,
            grafana_status_error=None,
            loki_endpoint_seen=False,
        )

        # TODO (manadart 2024-03-05): Get these at need.
        # No need to instantiate them for every invocation.
        sockets_dir = self._sockets_dir()
        self._control_socket = controlsocket.ControlSocketClient(
            socket_path=os.path.join(sockets_dir, "control.socket")
        )
        self._config_change_socket = configchangesocket.ConfigChangeSocketClient(
            socket_path=os.path.join(sockets_dir, "configchange.socket")
        )

        self._observe()

    def _observe(self):
        """Set up all framework event observers."""
        self.framework.observe(self.on.install, self._on_install)
        self.framework.observe(self.on.start, self._on_start)
        self.framework.observe(self.on.leader_elected, self._on_leader_elected)
        self.framework.observe(self.on.collect_unit_status, self._on_collect_status)
        self.framework.observe(self.on.config_changed, self._on_config_changed)

        # Dashboard and website relation events are observed to set relation
        # data for the dashboard and website charms, so that they can connect to
        # the controller API and display the correct information about the
        # controller.
        self.framework.observe(self.on.leader_elected, self._on_dbcluster_leader_elected)
        self.framework.observe(self.on.leader_elected, self._on_metrics_reconcile)
        self.framework.observe(self.on.upgrade_charm, self._on_metrics_reconcile)
        self.framework.observe(
            self.on.dashboard_relation_joined, self._on_dashboard_relation_joined
        )
        self.framework.observe(self.on.website_relation_joined, self._on_website_relation_joined)

        # Metrics endpoint relation events are observed to manage users for the
        # metrics endpoint, and to maintain the correct scrape configuration for
        # the controller API in the Prometheus scrape config provided to related
        # Prometheus charms.
        self.framework.observe(
            self.on.metrics_endpoint_relation_created,
            self._on_metrics_endpoint_relation_created,
        )
        self.framework.observe(
            self.on.metrics_endpoint_relation_changed, self._on_metrics_reconcile
        )
        self.framework.observe(
            self.on.metrics_endpoint_relation_broken,
            self._on_metrics_endpoint_relation_broken,
        )

        self.framework.observe(
            self._grafana_dashboard.on.dashboard_status_changed,
            self._on_grafana_dashboard_status_changed,
        )

        # DB cluster relation events are observed to maintain the current set of
        # bind addresses for the controller cluster in the charm's stored state,
        # and to apply it to the charm configuration when it changes.
        self.framework.observe(
            self.on.dbcluster_relation_changed, self._on_dbcluster_relation_changed
        )
        self.framework.observe(
            self.on.dbcluster_relation_departed, self._on_dbcluster_relation_departed
        )

        # Secret-remove events are observed to retire only the notified
        # obsolete revision of an owned HA bootstrap-info/join secret.
        self.framework.observe(self.on.secret_remove, self._on_secret_remove)

        # Tracing relation events are observed to maintain the current tracing
        # endpoint information in the charm's stored state, and to apply it to
        # the charm configuration when it changes.
        self.framework.observe(
            self.charm_tracing_requirer.on.endpoint_changed,
            self._on_tracing_relation_changed,
        )
        self.framework.observe(
            self.charm_tracing_requirer.on.endpoint_removed,
            self._on_tracing_relation_removed,
        )
        self.framework.observe(
            self.charm_certificate_transfer.on.certificate_set_updated,
            self._on_receive_ca_cert_updated,
        )
        self.framework.observe(
            self.charm_certificate_transfer.on.certificates_removed,
            self._on_receive_ca_cert_removed,
        )
        self.framework.observe(
            self.workload_tracing_requirer.on.endpoint_changed,
            self._on_workload_tracing_relation_changed,
        )
        self.framework.observe(
            self.workload_tracing_requirer.on.endpoint_removed,
            self._on_workload_tracing_relation_removed,
        )
        self.framework.observe(
            self.workload_certificate_transfer.on.certificate_set_updated,
            self._on_receive_workload_ca_cert_updated,
        )
        self.framework.observe(
            self.workload_certificate_transfer.on.certificates_removed,
            self._on_receive_workload_ca_cert_removed,
        )
        # S3 credential events are observed to maintain the current S3
        # config in the charm's stored state, and to apply it via the
        # control socket when they change.
        self.framework.observe(self._s3.on.credentials_changed, self._on_s3_credentials_changed)
        self.framework.observe(self._s3.on.credentials_gone, self._on_s3_credentials_gone)

        # Loki Push API events are observed to maintain the correct controller
        # API port in the config file, which is needed for Loki to push logs to
        # the correct place.
        self.framework.observe(
            self._loki_consumer.on.loki_push_api_endpoint_joined,
            self._on_loki_push_api_endpoint_joined,
        )
        self.framework.observe(
            self._loki_consumer.on.loki_push_api_endpoint_departed,
            self._on_loki_push_api_endpoint_departed,
        )
        self.framework.observe(
            self.loki_certificate_transfer.on.certificate_set_updated,
            self._on_receive_loki_ca_cert_updated,
        )
        self.framework.observe(
            self.loki_certificate_transfer.on.certificates_removed,
            self._on_receive_loki_ca_cert_removed,
        )

        self._metrics_endpoint = None

    def _on_install(self, event: InstallEvent):
        """Ensure that the controller configuration file exists."""
        file_path = self._controller_config_path()
        Path(file_path).parent.mkdir(parents=True, exist_ok=True)
        open(file_path, "a").close()

    def _on_start(self, _):
        for relation in self.model.relations["dbcluster"]:
            self._reconcile_local_runtime_info(relation)
        self.unit.status = ActiveStatus()

    def _on_leader_elected(self, _event: LeaderElectedEvent):
        # Bootstrap-info recovery must run on every leadership change,
        # independently of the optional S3 branch below. The local
        # runtime staging covers the newly elected unit's own state.
        for relation in self.model.relations["dbcluster"]:
            self._reconcile_leader_ha_bootstrap_info(relation)
            self._reconcile_local_runtime_info(relation)

        self._update_charm_tracing_config()
        self._update_workload_tracing_config()
        self._reconcile_loki_endpoint()

        config = self._current_s3_config()
        if config is None:
            return
        self._stored.s3_status_pending = True

        logger.info("reapplying S3 config after leadership change")
        self._control_socket.add_s3_config(config)

    def _on_collect_status(self, event: CollectStatusEvent):
        has_blocking_status = False
        if len(self._stored.last_bind_addresses) > 1:
            event.add_status(
                BlockedStatus(
                    "multiple possible DB bind addresses; set a suitable dbcluster network binding"
                )
            )
            has_blocking_status = True

        try:
            self.api_port()
        except AgentConfException as e:
            event.add_status(
                BlockedStatus(f"cannot read controller API port from agent configuration: {e}")
            )
            has_blocking_status = True

        if self._stored.tracing_status_error:
            event.add_status(BlockedStatus(self._stored.tracing_status_error))
            has_blocking_status = True

        if self._stored.workload_tracing_status_error:
            event.add_status(BlockedStatus(self._stored.workload_tracing_status_error))
            has_blocking_status = True

        if self._stored.loki_status_error:
            event.add_status(BlockedStatus(self._stored.loki_status_error))
            has_blocking_status = True

        if self._stored.grafana_status_error:
            event.add_status(BlockedStatus(self._stored.grafana_status_error))
            has_blocking_status = True

        if self._stored.s3_status_pending:
            if not has_blocking_status:
                event.add_status(MaintenanceStatus("applying s3 config"))
            self._stored.s3_status_pending = False
            return

        if not has_blocking_status:
            event.add_status(ActiveStatus())

    def _on_config_changed(self, _):
        controller_url = self.config["controller-url"]
        logger.info("got a new controller-url: %r", controller_url)
        self._update_workload_tracing_config()

    def _on_dashboard_relation_joined(self, event):
        logger.info("got a new dashboard relation: %r", event)
        if self.unit.is_leader():
            event.relation.data[self.app].update({
                "controller-url": self.config["controller-url"],
                "identity-provider-url": self.config["identity-provider-url"],
                "is-juju": str(self.config["is-juju"]),
            })
        # TODO: do we need to poke something on the controller so that the `juju
        # dashboard` command will work?

    def _on_website_relation_joined(self, event):
        """Connect a website relation."""
        logger.info("got a new website relation: %r", event)
        port = self.api_port()
        if port is None:
            logger.error("machine does not appear to be a controller")
            self.unit.status = BlockedStatus("machine does not appear to be a controller")
            return

        address = None
        binding = self.model.get_binding(event.relation)
        if binding:
            address = binding.network.ingress_address
            if self.unit.is_leader():
                event.relation.data[self.unit].update({
                    "hostname": str(address),
                    "private-address": str(address),
                    "port": str(port),
                })

    def _metrics_credentials(self, relations):
        for relation in relations:
            data = relation.data[self.app]
            username = data.get(self.METRICS_USERNAME_KEY)
            password = data.get(self.METRICS_PASSWORD_KEY)
            if username and password:
                return username, password

            try:
                jobs = json.loads(data.get("scrape_jobs", "[]"))
                basic_auth = jobs[0]["basic_auth"]
                username = basic_auth["username"]
                # Use removeprefix once Python 3.8 support is dropped.
                if username.startswith("user-"):
                    username = username[len("user-") :]
                return username, basic_auth["password"]
            except (IndexError, KeyError, TypeError, ValueError):
                continue
        return None

    def _metrics_jobs(self, username, password):
        try:
            api_port = self.api_port()
        except AgentConfException as e:
            self.unit.status = BlockedStatus(
                f"can't read controller API port from agent.conf: {e}"
            )
            logger.error("cannot read controller API port from agent configuration: %s", e)
            return None
        return [
            {
                "metrics_path": "/introspection/metrics",
                "scheme": "https",
                "static_configs": [{"targets": [f"*:{api_port}"]}],
                "basic_auth": {
                    "username": f"user-{username}",
                    "password": password,
                },
                "tls_config": {
                    "ca_file": self.ca_cert(),
                    "server_name": "juju-apiserver",
                },
            }
        ]

    def _configure_metrics_endpoint(self, username, password):
        jobs = self._metrics_jobs(username, password)
        try:
            if self._metrics_endpoint is None:
                self._metrics_endpoint = MetricsEndpointProvider(self, jobs=jobs)
                self._metrics_endpoint.set_scrape_job_spec()
            else:
                self._metrics_endpoint.update_scrape_job_spec(jobs)
        except ValueError as e:
            logger.warning("metrics-endpoint binding not IP-resolvable yet; will retry: %s", e)
            raise BindingPendingException() from e

    def _configure_metrics_as_unit(self):
        if self._metrics_endpoint is None:
            self._metrics_endpoint = MetricsEndpointProvider(self, jobs=[])
        try:
            self._metrics_endpoint.set_scrape_job_spec()
        except ValueError as e:
            logger.warning(
                "metrics-endpoint binding not IP-resolvable yet (unit); will retry: %s",
                e,
            )
            raise BindingPendingException() from e

    def _remove_metrics_user(self, username):
        try:
            self._control_socket.remove_metrics_user(username)
        except controlsocket.APIError as e:
            if e.code != 404:
                raise

    def _ensure_metrics_user(self, username, password):
        try:
            self._control_socket.add_metrics_user(username, password)
        except controlsocket.APIError as e:
            if e.code not in (409, 500):
                raise
            self._remove_metrics_user(username)
            self._control_socket.add_metrics_user(username, password)

    def _reconcile_metrics_as_leader(self, relations):
        credentials = self._metrics_credentials(relations)
        if credentials is None:
            # MetricsEndpointProvider publishes one scrape job to every
            # metrics-endpoint relation, so all Prometheus applications share
            # one controller user. The oldest relation only seeds its name.
            username = metrics_username(min(relations, key=lambda r: r.id))
            password = generate_password()
        else:
            username, password = credentials

        for relation in relations:
            relation.data[self.app].update({
                self.METRICS_USERNAME_KEY: username,
                self.METRICS_PASSWORD_KEY: password,
            })
        self._ensure_metrics_user(username, password)
        for relation in relations:
            old_username = metrics_username(relation)
            if old_username != username:
                self._remove_metrics_user(old_username)
        self._configure_metrics_endpoint(username, password)

    def _reconcile_metrics(self, relations):
        if not relations:
            return False
        try:
            if self.unit.is_leader():
                self._reconcile_metrics_as_leader(relations)
            else:
                self._configure_metrics_as_unit()
        except BindingPendingException:
            return False
        return True

    def _on_metrics_endpoint_relation_created(self, event):
        relations = self.model.relations["metrics-endpoint"]
        if not self._reconcile_metrics(relations):
            event.defer()

    def _on_metrics_reconcile(self, _event):
        self._reconcile_metrics(self.model.relations["metrics-endpoint"])

    def _on_metrics_endpoint_relation_broken(self, event):
        relations = [
            relation
            for relation in self.model.relations["metrics-endpoint"]
            if relation.id != event.relation.id
        ]
        credentials = self._metrics_credentials([event.relation] + relations)
        if relations:
            self._reconcile_metrics(relations)
            if self.unit.is_leader() and credentials:
                old_username = metrics_username(event.relation)
                if old_username != credentials[0]:
                    self._remove_metrics_user(old_username)
            return

        if not self.unit.is_leader():
            return
        usernames = {metrics_username(event.relation)}
        if credentials:
            usernames.add(credentials[0])
        for username in usernames:
            self._remove_metrics_user(username)

    def _on_dbcluster_relation_changed(self, event):
        relation = event.relation
        self._update_bind_addresses(relation)
        self._reconcile_leader_ha_bootstrap_info(relation)
        self._reconcile_local_runtime_info(relation)

    def _on_dbcluster_relation_departed(self, event):
        # A departing unit receives this event once for each remaining peer.
        # It must not publish an aggregate from its shrinking view of the
        # relation, and must not attempt application secret management
        # while it is leaving.
        if event.departing_unit == self.unit:
            return
        relation = event.relation
        self._update_bind_addresses(relation)
        if event.departing_unit is not None:
            self._ha_cleanup_departed_unit(relation, event.departing_unit.name)

    def _on_dbcluster_leader_elected(self, _event):
        for relation in self.model.relations["dbcluster"]:
            self._update_bind_addresses(relation)

    # ------------------------------------------------------------------
    # HA bootstrap-info contract helpers.
    #
    # These helpers are the single source of truth for the secret and
    # relation-data contract used by the scale-out reconciliation. They
    # are strict, redacted parsers and thin lookups: they never mutate a
    # secret (no set_content), never write relation data, and never log
    # parsed content. Contract violations raise HAContractException with
    # a message naming only the record/field class, never its value.
    # ------------------------------------------------------------------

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
        """Generate a controller-node password.

        The token size is explicit so the result always clears Juju's
        minimum agent-password length (24 characters) with high entropy.
        """
        return secrets.token_urlsafe(32)

    @staticmethod
    def _ha_generate_generation_id() -> str:
        """Generate an opaque, unpredictable generation identifier."""
        return secrets.token_urlsafe(16)

    def _ha_shared_secret_label(self) -> str:
        """Deterministic owner label for the shared bootstrap-info secret."""
        return f"{self.app.name}-ha-v1-bootstrap-info"

    _HA_JOIN_LABEL_PREFIX = "-ha-v1-join-"

    def _ha_join_secret_label(self, unit_name: str) -> str:
        """Deterministic owner label for a unit's join secret."""
        return f"{self.app.name}{self._HA_JOIN_LABEL_PREFIX}{unit_name.replace('/', '-')}"

    @staticmethod
    def _ha_require_exact_fields(record, keys, record_name: str):
        """Require a mapping with exactly keys, every value a non-empty string."""
        if not isinstance(record, dict):
            raise HAContractException(f"{record_name} is not a mapping")
        if set(record) != set(keys):
            raise HAContractException(f"{record_name} does not have the exact required fields")
        for key in keys:
            value = record[key]
            if not isinstance(value, str) or not value:
                raise HAContractException(f"{record_name} field {key!r} is not a non-empty string")

    @classmethod
    def _ha_validate_shared_payload(cls, content) -> None:
        """Validate the exact shared bootstrap-info secret payload."""
        cls._ha_require_exact_fields(
            content, cls.HA_SHARED_PAYLOAD_KEYS, "shared bootstrap-info payload"
        )

    @classmethod
    def _ha_validate_join_payload(
        cls, content, *, unit_name, controller_id, bootstrap_info_generation
    ) -> None:
        """Validate the join secret payload against its selected record."""
        cls._ha_require_exact_fields(content, cls.HA_JOIN_PAYLOAD_KEYS, "join payload")
        if content["unit-name"] != unit_name:
            raise HAContractException("join payload unit name does not match its record")
        if content["controller-id"] != controller_id:
            raise HAContractException("join payload controller ID does not match its record")
        if content["bootstrap-info-generation"] != bootstrap_info_generation:
            raise HAContractException(
                "join payload bootstrap-info generation does not match its record"
            )

    @staticmethod
    def _ha_serialise_join_records(records) -> str:
        """Serialise the join-record map deterministically (sorted keys)."""
        return json.dumps(records, sort_keys=True)

    def _ha_parse_join_records(self, raw):
        """Parse and strictly validate the ha-join-records relation data."""
        try:
            records = json.loads(raw)
        except (TypeError, ValueError):
            raise HAContractException("join records are not valid JSON") from None
        if not isinstance(records, dict):
            raise HAContractException("join records are not a mapping keyed by unit name")
        for unit_name, record in records.items():
            self._ha_require_exact_fields(record, self.HA_JOIN_RECORD_KEYS, "join record")
            if record["phase"] not in self.HA_JOIN_PHASES:
                raise HAContractException("join record has an unknown phase")
            if self._ha_controller_id(unit_name) != record["controller-id"]:
                raise HAContractException("join record controller ID does not match its unit name")
        return records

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
        if ack["phase"] not in cls.HA_PHASES:
            raise HAContractException("runtime acknowledgement has an unknown phase")
        return ack

    @staticmethod
    def _ha_selection(record) -> tuple[str, str, str]:
        """Return the immutable selection tuple for a join record."""
        return (
            record["bootstrap-info-generation"],
            record["join-generation"],
            record["controller-id"],
        )

    @classmethod
    def _ha_ack_selection(cls, ack, controller_id: str) -> tuple[str, str, str]:
        """Selection tuple for a unit acknowledgement paired with its controller ID."""
        return (ack["bootstrap-info-generation"], ack["join-generation"], controller_id)

    @classmethod
    def _ha_ack_matches_selection(cls, ack, record) -> bool:
        """True when the acknowledgement equals the record's selection."""
        return ack is not None and cls._ha_ack_selection(
            ack, record["controller-id"]
        ) == cls._ha_selection(record)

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

    # ------------------------------------------------------------------
    # HA bootstrap-info leader reconciliation. The machine
    # charm leader is the sole coordinator of shared bootstrap info and
    # immutable per-unit join identities. A successful hook commits each
    # secret and its prepared record before another hook admits the node.
    # A failed admission never rotates a credential or creates a revision.
    # ------------------------------------------------------------------

    # Mapping of the A2 control-socket export field names to the shared
    # secret payload field names.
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

        Returns immediately on Kubernetes (Pebble environment), for
        non-leaders, and when no usable dbcluster relation exists; those
        are ordinary ordering gaps, not errors. Real failures raise a
        redacted HABootstrapInfoException so the hook fails with an
        actionable message; Juju's hook retry is the convergence
        mechanism, so no event is deferred and no private retry loop
        exists.
        """
        if "PEBBLE_SOCKET" in os.environ:
            return
        if not self.unit.is_leader() or relation is None:
            return

        payload, api_port = self._ha_export_shared_values()
        bootstrap_generation = self._reconcile_shared_bootstrap_secret(relation, payload, api_port)
        self._reconcile_join_records(relation, bootstrap_generation)
        self._ha_clean_stale_join_records(relation)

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
            self.HA_SHARED_PAYLOAD_KEYS - {"bootstrap-info-generation"},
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
        """Create or validate the shared secret; publish the selection."""
        label = self._ha_shared_secret_label()
        try:
            secret = self._ha_owner_secret(label)
        except SecretNotFoundError:
            generation = self._ha_generate_generation_id()
            content = dict(exported_payload, **{"bootstrap-info-generation": generation})
            self._ha_validate_shared_payload(content)
            secret = self._ha_create_owner_secret(label, content)
            self._ha_shared_secret_created_this_hook = True
        else:
            content = secret.get_content()
            self._ha_validate_shared_payload(content)
            stable = {
                key: value for key, value in content.items() if key != "bootstrap-info-generation"
            }
            if stable != exported_payload:
                raise HABootstrapInfoException(
                    "shared bootstrap-info secret conflicts with exported controller state"
                )
            generation = content["bootstrap-info-generation"]

        relation.data[self.app].update({
            self.HA_BOOTSTRAP_INFO_SECRET_KEY: self._ha_secret_reference(secret),
            self.HA_BOOTSTRAP_INFO_GENERATION_KEY: generation,
            self.HA_RUNTIME_API_PORT_KEY: str(api_port),
        })
        return generation

    def _reconcile_join_records(self, relation, bootstrap_generation):
        """Prepare secrets in one hook and admit their nodes in a later hook."""
        app_data = relation.data[self.app]
        raw = app_data.get(self.HA_JOIN_RECORDS_KEY)
        records = self._ha_parse_join_records(raw) if raw is not None else {}
        preparations = self._ha_read_join_preparations(app_data)
        ready, preparations_dirty = self._ha_prepare_join_candidates(
            relation, records, preparations, bootstrap_generation
        )
        if preparations_dirty:
            self._ha_write_join_preparations(app_data, preparations)

        # A peer application-data change triggers another relation-changed
        # hook on the leader. Until this whole hook commits, neither the
        # prepared record nor its secret is a durable admission input.
        if self._ha_prepared_this_hook or self._ha_shared_secret_created_this_hook:
            return

        records_dirty = False
        for unit, previous, content in ready:
            record = self._ha_admit_join_record(relation, unit, previous, content)
            if records.get(unit.name) != record:
                records[unit.name] = record
                records_dirty = True
            if unit.name in preparations:
                del preparations[unit.name]
                preparations_dirty = True
        if records_dirty:
            app_data[self.HA_JOIN_RECORDS_KEY] = self._ha_serialise_join_records(records)
        if preparations_dirty:
            self._ha_write_join_preparations(app_data, preparations)

    def _ha_read_join_preparations(self, app_data):
        """Read and validate the separate pending selection map."""
        raw_prepared = app_data.get(self.HA_PREPARED_JOIN_RECORDS_KEY)
        if raw_prepared is None:
            return {}
        preparations = self._ha_parse_join_records(raw_prepared)
        if any(record["phase"] != self.HA_PHASE_PREPARED for record in preparations.values()):
            raise HAContractException("prepared join record has an invalid phase")
        return preparations

    def _ha_prepare_join_candidates(self, relation, records, preparations, bootstrap_generation):
        """Ensure each live join candidate has a stable selection."""
        candidates = sorted(relation.units | {self.unit}, key=lambda unit: unit.name)
        ready = []
        preparations_dirty = False
        for unit in candidates:
            unit_name = unit.name
            controller_id = self._ha_controller_id(unit_name)
            # The bootstrap identity keeps its bootstrap-local configuration
            # and never gains a machine join secret.
            if controller_id == "0":
                continue

            previous = records.get(unit_name)
            preparation = preparations.get(unit_name)
            selected = previous if previous is not None else preparation
            record, content = self._ha_prepare_join_record(
                relation, unit, selected, bootstrap_generation
            )
            if record is None:
                continue
            if previous is not None and preparation is not None:
                # An older leader may have admitted the same selection while
                # leaving our preparation behind. Never replace either secret.
                self._ha_validate_join_record(preparation, previous)
                del preparations[unit_name]
                preparations_dirty = True
            elif selected is None:
                preparations[unit_name] = record
                preparations_dirty = True
            ready.append((unit, record, content))
        return ready, preparations_dirty

    def _ha_write_join_preparations(self, app_data, preparations):
        """Publish pending selections separately from admitted join records."""
        if preparations:
            app_data[self.HA_PREPARED_JOIN_RECORDS_KEY] = self._ha_serialise_join_records(
                preparations
            )
        else:
            app_data.pop(self.HA_PREPARED_JOIN_RECORDS_KEY, None)

    def _ha_prepare_join_record(self, relation, unit, record, bootstrap_generation):
        """Recover or create a join secret and its non-secret selection."""
        unit_name = unit.name
        controller_id = self._ha_controller_id(unit_name)
        label = self._ha_join_secret_label(unit_name)
        created = False
        try:
            secret = self._ha_owner_secret(label)
        except SecretNotFoundError:
            if record is not None:
                # A previously admitted node may still rely on the missing
                # credential; silently generating another one is unsafe.
                raise HABootstrapInfoException(
                    f"controller join secret missing for controller {controller_id}"
                ) from None
            content = {
                "join-generation": self._ha_generate_generation_id(),
                "unit-name": unit_name,
                "controller-id": controller_id,
                "controller-node-password": self._ha_generate_password(),
                "bootstrap-info-generation": bootstrap_generation,
            }
            self._ha_validate_join_payload(
                content,
                unit_name=unit_name,
                controller_id=controller_id,
                bootstrap_info_generation=bootstrap_generation,
            )
            secret = self._ha_create_owner_secret(label, content)
            created = True
        else:
            content = secret.get_content()
            self._ha_validate_join_payload(
                content,
                unit_name=unit_name,
                controller_id=controller_id,
                bootstrap_info_generation=bootstrap_generation,
            )

        expected = {
            "controller-id": controller_id,
            "join-secret": self._ha_secret_reference(secret),
            "join-generation": content["join-generation"],
            "bootstrap-info-generation": bootstrap_generation,
            "phase": self.HA_PHASE_PREPARED,
        }
        if record is not None:
            self._ha_validate_join_record(record, expected)
            return record, content

        # Preserve an already staged unit's immutable selection even if its
        # relation record is missing. A new or hook-local secret cannot prove
        # that an acknowledgement belongs to a previously admitted identity.
        if not created and unit_name not in self._ha_prepared_this_hook:
            ack = self._ha_parse_runtime_ack(relation.data[unit].get(self.HA_RUNTIME_INFO_KEY))
            if not self._ha_shared_secret_created_this_hook and self._ha_ack_matches_selection(
                ack, expected
            ):
                return None, content

        self._ha_prepared_this_hook.add(unit_name)
        return expected, content

    def _ha_validate_join_record(self, record, expected):
        """Require a published selection to identify its owner secret."""
        for key in ("controller-id", "join-generation", "bootstrap-info-generation"):
            if record[key] != expected[key]:
                raise HAContractException("join record does not match its owner secret")
        if record["join-secret"] == expected["join-secret"]:
            return

        # Juju can represent the same local secret with a short or a
        # model-qualified URI. Resolve the published form before comparing.
        try:
            reference = self._ha_consumer_secret(record["join-secret"]).get_info().id
            expected_reference = self._ha_consumer_secret(expected["join-secret"]).get_info().id
        except ModelError:
            raise HAContractException("join record does not match its owner secret") from None
        if reference != expected_reference:
            raise HAContractException("join record does not match its owner secret")

    def _ha_admit_join_record(self, relation, unit, record, content):
        """Admit a previously prepared selection or preserve a healthy unit."""
        ack = self._ha_parse_runtime_ack(relation.data[unit].get(self.HA_RUNTIME_INFO_KEY))
        if record["phase"] != self.HA_PHASE_PREPARED and self._ha_ack_matches_selection(
            ack, record
        ):
            return record
        self._ha_ensure_admission(record["controller-id"], content["controller-node-password"])
        return dict(record, phase=self.HA_PHASE_ADMITTED)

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

    # ------------------------------------------------------------------
    # HA joining-unit local runtime staging. Consumes the selected
    # bootstrap info and stages the private tokenised runtime.conf
    # through jujud init; never starts a service or touches topology.
    # ------------------------------------------------------------------

    _HA_STAGED_RUNTIME_CONF = "runtime.conf"

    def _reconcile_local_runtime_info(self, relation):
        """Stage this unit's runtime.conf from its selected secrets.

        Safe for leaders and non-leaders. Returns on ordinary ordering
        gaps (Kubernetes, no relation, or no admitted record for this unit). A
        malformed or mismatched selection fails the hook with a redacted
        contract error before any secret is fetched or file is written.
        """
        if "PEBBLE_SOCKET" in os.environ or relation is None:
            return

        selection, record, ack = self._ha_local_selection(relation)
        if selection is None:
            return
        if self._ha_ack_matches_selection(ack, record):
            return

        shared = self._ha_consumer_secret(selection["shared_reference"]).get_content()
        self._ha_validate_shared_payload(shared)
        if shared["bootstrap-info-generation"] != selection["generation"]:
            raise HAContractException("shared secret generation does not match the selection")

        join = self._ha_consumer_secret(selection["join_reference"]).get_content()
        self._ha_validate_join_payload(
            join,
            unit_name=self.unit.name,
            controller_id=selection["controller_id"],
            bootstrap_info_generation=selection["generation"],
        )
        if join["join-generation"] != selection["join_generation"]:
            raise HAContractException("join secret generation does not match the selection")

        self._ha_stage_runtime_conf(selection, shared, join)

        # Acknowledge only after init and stage cleanup both succeeded.
        relation.data[self.unit][self.HA_RUNTIME_INFO_KEY] = json.dumps(
            {
                "phase": self.HA_PHASE_RUNTIME_STAGED,
                "bootstrap-info-generation": selection["generation"],
                "join-generation": selection["join_generation"],
            },
            sort_keys=True,
        )

    def _ha_local_selection(self, relation):
        """Parse and validate the non-secret selection for this unit.

        Returns (selection, record, ack); (None, None, None) when this
        unit has no admitted join record yet (including controller/0).
        """
        app_data = relation.data[self.app]
        records_raw = app_data.get(self.HA_JOIN_RECORDS_KEY)
        if records_raw is None:
            return None, None, None
        records = self._ha_parse_join_records(records_raw)
        record = records.get(self.unit.name)
        if record is None or record["phase"] == self.HA_PHASE_PREPARED:
            return None, None, None

        shared_reference = app_data.get(self.HA_BOOTSTRAP_INFO_SECRET_KEY)
        generation = app_data.get(self.HA_BOOTSTRAP_INFO_GENERATION_KEY)
        port_raw = app_data.get(self.HA_RUNTIME_API_PORT_KEY)
        if shared_reference is None or generation is None or port_raw is None:
            return None, None, None

        controller_id = self._ha_controller_id(self.unit.name)
        if record["controller-id"] != controller_id:
            raise HAContractException("join record controller ID does not match the local unit")
        if record["bootstrap-info-generation"] != generation:
            raise HAContractException("join record generation does not match the selection")

        ack = self._ha_parse_runtime_ack(relation.data[self.unit].get(self.HA_RUNTIME_INFO_KEY))
        selection = {
            "controller_id": controller_id,
            "generation": generation,
            "shared_reference": shared_reference,
            "join_generation": record["join-generation"],
            "join_reference": record["join-secret"],
            "api_port": self._ha_parse_api_port(port_raw),
        }
        return selection, record, ack

    def _ha_stage_runtime_conf(self, selection, shared, join):
        """Write the private staged runtime.conf and run jujud init.

        The staged YAML contains exactly the joining-controller values
        and is removed before this method returns, success or failure.
        A stage directory left behind by a hook that died before its
        cleanup ran is swept here as well.
        """
        config = {
            "controller-id": selection["controller_id"],
            "controller-uuid": shared["controller-uuid"],
            "controller-model-uuid": shared["controller-model-uuid"],
            "data-dir": "@SNAP_DATA@",
            "log-dir": "@SNAP_COMMON@/logs",
            "socket-dir": "@SNAP_COMMON@/sockets",
            "shared-agent-dir": "@SNAP_COMMON@",
            "api-port": selection["api_port"],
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

    @staticmethod
    def _ha_run_init(staged_dir):
        """Run the controller-join jujud init hand-off without a shell."""
        try:
            return subprocess.run(
                ["snap", "run", "jujud.init", "--mode=controller-join", staged_dir],
                capture_output=True,
                text=True,
                check=False,
                timeout=_HA_INIT_TIMEOUT_SECONDS,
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

    # ------------------------------------------------------------------
    # HA leader recovery and departure cleanup. Leadership changes and
    # peer departures converge only the unfinished part of a join: an
    # immutable completed selection is never touched, and a departed
    # unit's join secret is removed before its selection records. Generic
    # controller-node/hash removal stays with Juju's removal flow.
    # ------------------------------------------------------------------

    def _on_secret_remove(self, event: SecretRemoveEvent):
        """Remove only the notified obsolete revision of an owned HA secret.

        No rotation policy exists in this slice: normal reconciliation
        never creates a new revision, so this only ever retires the
        single revision Juju reports as obsolete. Unrelated labels are
        ignored, and no secret content or metadata is logged.
        """
        if "PEBBLE_SOCKET" in os.environ:
            return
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
        """Delete a departed unit's join secret, then its selection records.

        The secret is removed first; a removal failure leaves the record
        in place so a successor leader can find and retry the cleanup.
        """
        if "PEBBLE_SOCKET" in os.environ or not self.unit.is_leader():
            return
        self._ha_remove_join_secret(unit_name)
        app_data = relation.data[self.app]
        for key in (self.HA_JOIN_RECORDS_KEY, self.HA_PREPARED_JOIN_RECORDS_KEY):
            raw = app_data.get(key)
            if raw is None:
                continue
            records = self._ha_parse_join_records(raw)
            if unit_name not in records:
                continue
            del records[unit_name]
            if key == self.HA_PREPARED_JOIN_RECORDS_KEY:
                self._ha_write_join_preparations(app_data, records)
            else:
                app_data[key] = self._ha_serialise_join_records(records)

    def _ha_clean_stale_join_records(self, relation):
        """Drop join records whose units are no longer live members.

        A successor leader uses this to clean up after a departed leader
        that left persisted records behind: each stale unit's join
        secret is removed (idempotently) before its records, and a
        removal failure leaves every record in place for the next retry.
        """
        if "PEBBLE_SOCKET" in os.environ or not self.unit.is_leader():
            return
        app_data = relation.data[self.app]
        record_sets = {}
        for key in (self.HA_JOIN_RECORDS_KEY, self.HA_PREPARED_JOIN_RECORDS_KEY):
            raw = app_data.get(key)
            if raw is not None:
                record_sets[key] = self._ha_parse_join_records(raw)
        live = {unit.name for unit in relation.units} | {self.unit.name}
        stale = sorted({name for records in record_sets.values() for name in records} - live)
        if not stale:
            return
        for unit_name in stale:
            self._ha_remove_join_secret(unit_name)
        for key, records in record_sets.items():
            if not any(unit_name in records for unit_name in stale):
                continue
            for unit_name in stale:
                records.pop(unit_name, None)
            if key == self.HA_PREPARED_JOIN_RECORDS_KEY:
                self._ha_write_join_preparations(app_data, records)
            else:
                app_data[key] = self._ha_serialise_join_records(records)

    def _on_tracing_relation_changed(self, event):
        if not self.charm_tracing_requirer.is_ready(event.relation):
            return

        endpoints = {
            "otlp_grpc": self.charm_tracing_requirer.get_endpoint("otlp_grpc", event.relation),
            "otlp_http": self.charm_tracing_requirer.get_endpoint("otlp_http", event.relation),
        }
        logger.info("tracing endpoints updated: %s", endpoints)
        self._update_charm_tracing_config()

    def _on_tracing_relation_removed(self, event):
        logger.info("tracing endpoints cleared")
        self._update_charm_tracing_config()

    def _on_receive_ca_cert_updated(self, event):
        ca_list = event.certificates
        if not ca_list:
            return

        logger.info("CA certificate updated from relation id %s", event.relation_id)
        self._update_charm_tracing_config()

    def _on_receive_ca_cert_removed(self, event):
        logger.info("CA certificate removed from relation id %s", event.relation_id)
        self._update_charm_tracing_config()

    def _on_workload_tracing_relation_changed(self, event):
        if not self.workload_tracing_requirer.is_ready(event.relation):
            return

        endpoints = {
            "otlp_grpc": self.workload_tracing_requirer.get_endpoint("otlp_grpc", event.relation),
            "otlp_http": self.workload_tracing_requirer.get_endpoint("otlp_http", event.relation),
        }
        logger.info("workload tracing endpoints updated: %s", endpoints)
        self._update_workload_tracing_config(allow_endpoint_only=True)

    def _on_workload_tracing_relation_removed(self, event):
        logger.info("workload tracing endpoints cleared")
        self._update_workload_tracing_config(allow_endpoint_only=True)

    def _on_receive_workload_ca_cert_updated(self, event):
        ca_list = event.certificates
        if not ca_list:
            return

        logger.info("workload CA certificate updated from relation id %s", event.relation_id)
        self._update_workload_tracing_config(allow_endpoint_only=True)

    def _on_receive_workload_ca_cert_removed(self, event):
        logger.info("workload CA certificate removed from relation id %s", event.relation_id)
        self._update_workload_tracing_config(allow_endpoint_only=True)

    def _update_bind_addresses(self, relation):
        """Maintain our own bind address in relation data.
        If we are the leader, aggregate the bind addresses for all the peers,
        and ensure the result is set in the application data bag.
        If the aggregate addresses have changed, rewrite the config file.
        """

        try:
            ip = self._set_db_bind_address(relation)
        except DBBindAddressException as e:
            logger.error(e)
            ip = None

        if self.unit.is_leader():
            # The event only has *other* units so include this
            # unit's bind address if we have managed to set it.
            all_bind_addresses = {self._controller_agent_id(): ip} if ip else dict()

            for unit in relation.units:
                unit_data = relation.data[unit]
                if self.DB_BIND_ADDR_KEY in unit_data:
                    agent_id = unit_data[self.AGENT_ID_KEY]
                    all_bind_addresses[agent_id] = unit_data[self.DB_BIND_ADDR_KEY]

            relation.data[self.app][self.ALL_BIND_ADDRS_KEY] = json.dumps(
                all_bind_addresses, sort_keys=True
            )
            self._update_config_file(all_bind_addresses)
        else:
            app_data = relation.data[self.app]
            if self.ALL_BIND_ADDRS_KEY in app_data:
                all_bind_addresses = json.loads(app_data[self.ALL_BIND_ADDRS_KEY])
            else:
                all_bind_addresses = dict()

            self._update_config_file(all_bind_addresses)

    def _set_db_bind_address(self, relation):
        """Set a db bind address for Dqlite in relation data, if we can
        determine a unique one from the relation's bound space.

        Returns the db bind address, or None when publication must wait.
        """
        try:
            ips = [str(ip) for ip in self.model.get_binding(relation).network.ingress_addresses]
        except ValueError:
            # In Kubernetes, ingress addresses may be Kubernetes service
            # hostnames rather than IPs. Dqlite clustering is not used in
            # Kubernetes, so skip setting the bind address.
            logger.warning(
                "cannot resolve db bind address: ingress addresses are not IPs; "
                "skipping dbcluster configuration"
            )
            return None
        self._stored.last_bind_addresses = ips
        ip = ips[0]

        if len(ips) > 1:
            raise DBBindAddressException(
                "multiple possible DB bind addresses;set a suitable cluster network binding"
            )

        try:
            agent_id = self._controller_agent_id()
        except SocketConnectionError as e:
            if not self._config_socket_absent(e):
                raise
            # The controller workload is not running yet, so there is
            # no config-change socket and no agent ID to publish with
            # the bind address. Publishing the address alone would
            # leave the leader's aggregate with a bind address and no
            # key, so wait for a relation event from the running
            # workload instead of failing the hook.
            logger.info(
                "config-change socket unavailable; deferring dbcluster bind "
                "address publication until the controller workload is running"
            )
            return None

        logger.info("setting DB bind address: %s", ip)
        relation.data[self.unit].update({
            self.DB_BIND_ADDR_KEY: ip,
            self.AGENT_ID_KEY: agent_id,
        })
        return ip

    def _update_config_file(self, bind_addresses):
        logger.info("writing new DB cluster to config file: %s", bind_addresses)

        file_path = self._controller_config_path()
        with open(file_path) as conf_file:
            conf = yaml.safe_load(conf_file)

        if not conf:
            conf = dict()
        conf[self.ALL_BIND_ADDRS_KEY] = bind_addresses

        with open(file_path, "w") as conf_file:
            yaml.dump(conf, conf_file)

        self._request_config_reload()
        self._stored.all_bind_addresses = bind_addresses

    def api_port(self) -> int:
        """Return the port on which the controller API server is listening."""
        api_addresses = self._controller_runtime_config("api-addresses")
        if not api_addresses:
            raise AgentConfException("runtime.conf key 'api-addresses' missing")
        if not isinstance(api_addresses, list):
            raise AgentConfException("runtime.conf key 'api-addresses' is not a list")

        parsed_url = urllib.parse.urlsplit("//" + api_addresses[0])
        if not parsed_url.port:
            raise AgentConfException("API address does not include port")
        return parsed_url.port

    def ca_cert(self) -> str:
        """Return the controller's CA certificate."""
        return self._controller_runtime_config("ca-cert")

    def _controller_runtime_config(self, key: str):
        """Read a value (by key) from the runtime.conf file on disk.

        A joining unit stages its runtime.conf only after the leader
        publishes its join record, so the file is legitimately absent on
        such a unit until it is admitted. An unreadable file raises
        AgentConfException so that a hook collecting status reports a
        blocked status instead of failing the whole hook.
        """
        try:
            with open(self._runtime_config_path()) as runtime_conf_file:
                runtime_conf = yaml.safe_load(runtime_conf_file) or {}
        except OSError as e:
            raise AgentConfException(f"runtime.conf not readable: {e}") from None
        return runtime_conf.get(key)

    @classmethod
    def _controller_config_path(cls) -> str:
        """Return the path to the controller configuration file."""
        return os.path.join(
            cls._data_dir(),
            "controller.conf",
        )

    def _controller_agent_id(self):
        return self._config_change_socket.get_controller_agent_id()

    def _request_config_reload(self):
        """Send a reload request to the config reload socket.

        A unit whose controller workload is not started yet has no
        socket to answer the reload request: the written configuration
        file applies when the workload starts, so the reload is skipped
        rather than failing the hook. Any other connection failure
        still fails the hook.
        """
        try:
            self._config_change_socket.reload_config()
        except SocketConnectionError as e:
            if not self._config_socket_absent(e):
                raise
            logger.info(
                "config-change socket unavailable; the controller "
                "configuration file update applies at workload start"
            )

    @staticmethod
    def _config_socket_absent(error: SocketConnectionError) -> bool:
        """True when a socket error means the config-change socket file
        does not exist: the ordinary state of a controller workload that
        is not started yet. Any other connection failure is a real
        error and must fail the hook.
        """
        reason = error.args[0] if error.args else None
        return isinstance(reason, FileNotFoundError)

    @staticmethod
    def _endpoint_requires_ca_cert(endpoint: str | None) -> bool:
        return bool(endpoint) and endpoint.startswith(("https://", "grpcs://"))

    def _current_tracing_config(
        self,
        tracing_requirer: TracingEndpointRequirer,
        certificate_transfer: CertificateTransferRequires,
    ) -> tuple[str | None, str | None, str | None]:
        grpc_endpoint: str | None = None
        http_endpoint: str | None = None

        tracing_data = tracing_requirer.get_all_endpoints()
        if tracing_data:
            for receiver in tracing_data.receivers:
                if receiver.protocol.name == "otlp_grpc" and grpc_endpoint is None:
                    grpc_endpoint = receiver.url
                if receiver.protocol.name == "otlp_http" and http_endpoint is None:
                    http_endpoint = receiver.url

        return grpc_endpoint, http_endpoint, self._current_ca_cert(certificate_transfer)

    def _current_ca_cert(self, certificate_transfer: CertificateTransferRequires) -> str | None:
        certificates = certificate_transfer.get_all_certificates()
        return "\n".join(sorted(certificates)) if certificates else None

    def _current_charm_tracing_config(
        self,
    ) -> tuple[str | None, str | None, str | None]:
        return self._current_tracing_config(
            tracing_requirer=self.charm_tracing_requirer,
            certificate_transfer=self.charm_certificate_transfer,
        )

    def _current_workload_tracing_config(
        self,
    ) -> tuple[str | None, str | None, str | None]:
        return self._current_tracing_config(
            tracing_requirer=self.workload_tracing_requirer,
            certificate_transfer=self.workload_certificate_transfer,
        )

    def _validate_open_telemetry_sample_ratio(self, sample_ratio: float):
        if sample_ratio < 0 or sample_ratio > 1:
            raise ValueError("invalid workload-tracing-sample-ratio: must be between 0 and 1")

    def _current_open_telemetry_config(self) -> tuple[bool, float, str, bool]:
        sample_ratio = float(self.config["workload-tracing-sample-ratio"])
        self._validate_open_telemetry_sample_ratio(sample_ratio)
        return (
            self.config["workload-tracing-stack-traces"],
            sample_ratio,
            self.config["workload-tracing-tail-sampling-threshold"],
            self.config["workload-tracing-insecure-skip-verify"],
        )

    def _current_s3_config(self):
        # Read current relation data rather than relying on locally cached
        # state. This avoids replaying stale config if this unit becomes leader
        # before processing delayed relation events.
        s3_connection_info = self._s3.get_s3_connection_info()
        access_key = s3_connection_info.get("access-key")
        secret_key = s3_connection_info.get("secret-key")
        if not access_key or not secret_key:
            return None

        # Juju's current socket path is still credentials-specific, but the
        # payload is full S3 config. Optional values may be explicit nulls.
        return {
            "access_key": access_key,
            "secret_key": secret_key,
            "bucket": s3_connection_info.get("bucket"),
            "region": s3_connection_info.get("region"),
            "endpoint": s3_connection_info.get("endpoint"),
        }

    def _update_charm_tracing_config(self):
        """Update charm configuration with current tracing endpoint and CA cert information."""
        if not self.unit.is_leader():
            return

        grpc_endpoint, http_endpoint, ca_cert = self._current_charm_tracing_config()
        if (
            any(
                self._endpoint_requires_ca_cert(endpoint)
                for endpoint in (grpc_endpoint, http_endpoint)
            )
            and not ca_cert
        ):
            self._stored.tracing_status_error = (
                "charm tracing endpoint requires a CA cert, but none is available"
            )
            self.unit.status = BlockedStatus(self._stored.tracing_status_error)
            return

        self._control_socket.set_charm_tracing_config(
            grpc_endpoint=grpc_endpoint,
            http_endpoint=http_endpoint,
            ca_cert=ca_cert,
        )
        self._stored.tracing_status_error = None

    def _update_workload_tracing_config(self, allow_endpoint_only=False):
        """Update workload tracing configuration with current endpoint and CA cert information."""
        if not self.unit.is_leader():
            return

        grpc_endpoint, http_endpoint, ca_cert = self._current_workload_tracing_config()
        try:
            (
                open_telemetry_stack_traces,
                open_telemetry_sample_ratio,
                open_telemetry_tail_sampling_threshold,
                insecure_skip_verify,
            ) = self._current_open_telemetry_config()
            open_telemetry_config = {
                "stack_traces": open_telemetry_stack_traces,
                "sample_ratio": open_telemetry_sample_ratio,
                "tail_sampling_threshold": open_telemetry_tail_sampling_threshold,
                "insecure_skip_verify": insecure_skip_verify,
            }
        except ValueError as exc:
            logger.error("%s", exc)
            self._stored.workload_tracing_status_error = str(exc)
            if not allow_endpoint_only:
                return
            open_telemetry_config = None
            insecure_skip_verify = False

        if (
            any(
                self._endpoint_requires_ca_cert(endpoint)
                for endpoint in (grpc_endpoint, http_endpoint)
            )
            and not ca_cert
            and not insecure_skip_verify
        ):
            if open_telemetry_config is not None:
                self._stored.workload_tracing_status_error = (
                    "workload tracing endpoint requires a CA cert, but none is available"
                )
            return

        self._control_socket.set_workload_tracing_config(
            grpc_endpoint=grpc_endpoint,
            http_endpoint=http_endpoint,
            ca_cert=ca_cert,
            **(open_telemetry_config or {}),
        )
        if open_telemetry_config is not None:
            self._stored.workload_tracing_status_error = None

    def _on_s3_credentials_changed(self, _event: CredentialsChangedEvent):
        """Handle new or updated S3 config."""
        config = self._current_s3_config()
        if config is None:
            return

        if not self.unit.is_leader():
            return

        self._stored.s3_status_pending = True
        logger.info("applying new S3 config")
        self._control_socket.add_s3_config(config)

    def _on_s3_credentials_gone(self, _event):
        """Handle removal of S3 config."""
        if not self.unit.is_leader():
            return

        try:
            self._control_socket.remove_s3_config()
        except APIError as exc:
            if exc.code != 404:
                raise

    def _on_loki_push_api_endpoint_joined(self, _event):
        """Handle new or updated Loki push API endpoint."""
        self._stored.loki_endpoint_seen = bool(self.model.relations["loki-push-api"])
        if not self._loki_consumer.loki_endpoints:
            return
        self._reconcile_loki_endpoint(report_applying_status=True)

    def _on_loki_push_api_endpoint_departed(self, _event):
        """Handle removal of Loki push API endpoint."""
        self._reconcile_loki_endpoint()

    def _on_grafana_dashboard_status_changed(self, event: GrafanaDashboardEvent):
        """Surface dashboard validation failures reported by Grafana."""
        if event.valid and not event.errors:
            self._stored.grafana_status_error = None
            return

        error_message = event.error_message or "dashboard validation failed"
        self._stored.grafana_status_error = f"grafana dashboard error: {error_message}"

    def _on_receive_loki_ca_cert_updated(self, event):
        ca_list = event.certificates
        if not ca_list:
            return

        logger.info("Loki CA certificate updated from relation id %s", event.relation_id)
        self._stored.loki_endpoint_seen = True
        self._reconcile_loki_endpoint(report_applying_status=True)

    def _on_receive_loki_ca_cert_removed(self, event):
        logger.info("Loki CA certificate removed from relation id %s", event.relation_id)
        self._reconcile_loki_endpoint()

    def _current_loki_endpoint(self) -> dict | None:
        endpoints = self._loki_consumer.loki_endpoints
        if not endpoints:
            self._stored.loki_status_error = None
            return None
        endpoint = endpoints[0]["url"]
        ca_cert = self._current_ca_cert(self.loki_certificate_transfer)
        insecure_skip_verify = self.config["loki-insecure-skip-verify"]

        if self._endpoint_requires_ca_cert(endpoint) and (
            not ca_cert and not insecure_skip_verify
        ):
            self._stored.loki_status_error = (
                "loki endpoint requires a CA cert, but none is available"
            )
            self.unit.status = BlockedStatus(self._stored.loki_status_error)
            return None

        self._stored.loki_status_error = None
        return {
            "url": endpoint,
            "ca_cert": ca_cert,
            "insecure_skip_verify": insecure_skip_verify,
            "org_id": self.config["loki-org-id"],
        }

    def _reconcile_loki_endpoint(self, report_applying_status: bool = False):
        if not self.unit.is_leader():
            return

        endpoint = self._current_loki_endpoint()
        if endpoint:
            logger.info("applying Loki push API endpoint")
            self._control_socket.set_loki_endpoint(endpoint)
            self._stored.loki_status_error = None
            if report_applying_status:
                self.unit.status = MaintenanceStatus("applying loki endpoint")
            return

        if self._stored.loki_status_error:
            return

        if not self._stored.loki_endpoint_seen:
            return

        try:
            self._control_socket.remove_loki_endpoint()
            self._stored.loki_status_error = None
            self._stored.loki_endpoint_seen = False
        except APIError as exc:
            if exc.code == 404:
                self._stored.loki_status_error = None
                self._stored.loki_endpoint_seen = False
                return
            raise


def metrics_username(relation: Relation) -> str:
    """
    Return the username used to access the metrics endpoint, for the given
    relation. This username has the form
        juju-metrics-r1
    """
    return f"juju-metrics-r{relation.id}"


def generate_password() -> str:
    return secrets.token_urlsafe(16)


class AgentConfException(Exception):
    """Raised when there are errors regarding agent configuration."""


class HAContractException(Exception):
    """Raised when HA bootstrap-info contract data is malformed or mismatched.

    The message identifies the record or field class only; it must never
    include a private value from the rejected record.
    """


class HABootstrapInfoException(Exception):
    """A redacted, actionable HA bootstrap-info reconciliation failure.

    The message names the failed operation or record only; it never
    carries a private value, an exception body, or a chained traceback.
    """


class ControllerProcessException(Exception):
    """Raised when there are errors regarding detection of controller service or process."""


class DBBindAddressException(Exception):
    """Raised when there are errors regarding the database bind addresses"""


class BindingPendingException(Exception):
    """Raised when the relation network binding is not yet IP-resolvable."""
