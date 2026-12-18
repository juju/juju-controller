# Copyright 2021 Canonical Ltd.
# Licensed under the GPLv3, see LICENSE file for details.

import errno
import ipaddress
import json
import logging
import os
import pathlib
import stat
import subprocess
import tempfile
import unittest
from types import SimpleNamespace
from unittest.mock import Mock, mock_open, patch
from unittest.mock import call as mock_call

import yaml
from charms.certificate_transfer_interface.v1.certificate_transfer import (
    ProviderApplicationData,
)
from charms.grafana_k8s.v0.grafana_dashboard import LZMABase64
from charms.tempo_coordinator_k8s.v0.tracing import (
    ProtocolType,
    Receiver,
    TracingProviderAppData,
    TransportProtocolType,
)
from ops.model import (
    ActiveStatus,
    Application,
    BlockedStatus,
    MaintenanceStatus,
    Model,
    ModelError,
    Secret,
    SecretNotFoundError,
)
from ops.testing import Harness

import controller_charm
import controlsocket
from controller_charm import (
    AgentConfException,
    JujuControllerCharm,
)
from controlsocket import APIError
from tests.test_paths import load_entry_point_module
from unixsocket import ConnectionError as SocketConnectionError

machine_charm = load_entry_point_module("machine")
MachinesControllerCharm = machine_charm.MachinesControllerCharm
HABootstrapInfoException = machine_charm.HABootstrapInfoException
HAContractException = machine_charm.HAContractException
KubernetesControllerCharm = load_entry_point_module("kubernetes").KubernetesControllerCharm

runtime_conf = """
api-addresses:
- localhost:17070
ca-cert: fake
"""

runtime_conf_api_addresses_missing = """
ca-cert: fake
"""

runtime_conf_api_addresses_not_list = """
api-addresses:
  foo: bar
ca-cert: fake
"""

runtime_conf_ipv4 = """
api-addresses:
- "127.0.0.1:17070"
ca-cert: fake
"""

runtime_conf_ipv6 = """
api-addresses:
- "[::1]:17070"
ca-cert: fake
"""

agent_conf = """
api-addresses:
- localhost:17070
ca-cert: fake
"""

# The charm source lives in common/, which intentionally has no
# charmcraft.yaml: the packable descriptors are machine/charmcraft.yaml and
# kubernetes/charmcraft.yaml. ops.testing.Harness looks for charm metadata
# next to the charm module, so the schema the tests rely on is declared here
# and must be kept in sync with the descriptors. The name matches the
# packaged metadata: "controller" is the application name used by the charm
# in both topologies, while the Charmhub package names (juju-controller,
# juju-controller-k8s) are selected at upload time.
APP_NAME = "controller"

CHARM_META = """
name: controller
provides:
  dashboard:
    interface: juju-dashboard
    optional: true
  website:
    interface: http
    optional: true
  metrics-endpoint:
    interface: prometheus_scrape
    optional: true
  grafana-dashboard:
    interface: grafana_dashboard
    optional: true
requires:
  charm-tracing:
    interface: tracing
    limit: 1
    optional: true
  charm-tracing-ca-cert:
    interface: certificate_transfer
    limit: 1
    optional: true
  workload-tracing:
    interface: tracing
    limit: 1
    optional: true
  workload-tracing-ca-cert:
    interface: certificate_transfer
    limit: 1
    optional: true
  s3-backend:
    interface: s3
    limit: 1
    optional: true
  loki-push-api:
    interface: loki_push_api
    limit: 1
    optional: true
  loki-push-api-ca-cert:
    interface: certificate_transfer
    limit: 1
    optional: true
peers:
  dbcluster:
    interface: dbcluster
"""

CHARM_CONFIG = """
options:
  controller-url:
    default: ""
    description: The URL used to access the controller API.
    type: string
  identity-provider-url:
    default: ""
    description: The URL used to access an external identity provider.
    type: string
  is-juju:
    default: true
    description: Whether this is a standalone Juju controller
    type: boolean
  workload-tracing-stack-traces:
    default: false
    description: Whether stack traces should be added per workload tracing span.
    type: boolean
  workload-tracing-sample-ratio:
    default: 0.1
    description: The workload tracing sampling ratio (must be between 0 and 1).
    type: float
  workload-tracing-tail-sampling-threshold:
    default: "1ms"
    description: The workload tracing tail sampling threshold as a duration string.
    type: string
  workload-tracing-insecure-skip-verify:
    default: false
    description: Whether workload tracing should skip TLS certificate verification.
    type: boolean
  loki-insecure-skip-verify:
    default: false
    description: Whether Loki should skip TLS certificate verification.
    type: boolean
  loki-org-id:
    default: ""
    description: The Loki organization ID to use when pushing logs.
    type: string
"""

# Fixture response for the bootstrap-info export operation
# (A2 wire contract); sentinel private values, in-memory only.
HA_EXPORT_INFO = {
    "controller_uuid": "sentinel-export-controller-uuid",
    "controller_model_uuid": "sentinel-export-model-uuid",
    "api_port": 17070,
    "ca_cert": "sentinel-export-ca-cert",
    "ca_private_key": "sentinel-export-ca-private-key",
    "controller_cert": "sentinel-export-controller-cert",
    "controller_private_key": "sentinel-export-controller-private-key",
}


class FixedPathControllerCharm(JujuControllerCharm):
    """Test charm with the controller paths of the Kubernetes artifact fixed."""

    @classmethod
    def _data_dir(cls) -> str:
        return "/var/lib/juju/controller"

    @classmethod
    def _runtime_config_path(cls) -> str:
        return "/var/lib/juju/controller/runtime.conf"


REPO_ROOT = pathlib.Path(__file__).resolve().parents[2]


class TestHarnessSchemaMatchesDescriptors(unittest.TestCase):
    """The inline Harness schema must stay in sync with both descriptors.

    The packable descriptors live in machine/charmcraft.yaml and
    kubernetes/charmcraft.yaml while common/ intentionally has none, so the
    schema the Harness tests rely on is declared inline above. These tests
    prove the inline copies still match the real descriptors, so a
    descriptor-only edit cannot leave the tests exercising a stale schema.
    """

    def test_charm_meta_matches_both_descriptors(self):
        inline = yaml.safe_load(CHARM_META)
        self.assertEqual(set(inline), {"name", "provides", "requires", "peers"})
        for topology in ("machine", "kubernetes"):
            with self.subTest(topology=topology):
                descriptor = yaml.safe_load((REPO_ROOT / topology / "charmcraft.yaml").read_text())
                for section in ("name", "provides", "requires", "peers"):
                    self.assertEqual(descriptor[section], inline[section])

    def test_charm_config_matches_both_descriptors(self):
        # Full dict equality covers the option types, defaults, and
        # descriptions, not just the option names.
        inline = yaml.safe_load(CHARM_CONFIG)
        self.assertEqual(set(inline), {"options"})
        for topology in ("machine", "kubernetes"):
            with self.subTest(topology=topology):
                descriptor = yaml.safe_load((REPO_ROOT / topology / "charmcraft.yaml").read_text())
                self.assertEqual(descriptor["config"], inline)


class TestKubernetesHABoundary(unittest.TestCase):
    def test_hooks_never_run_machine_ha_regardless_of_pebble_environment(self):
        for pebble_socket in (None, "", "/tmp/pebble.sock"):
            with self.subTest(pebble_socket=pebble_socket), patch.dict(os.environ, {}):
                if pebble_socket is None:
                    os.environ.pop("PEBBLE_SOCKET", None)
                else:
                    os.environ["PEBBLE_SOCKET"] = pebble_socket

                with (
                    patch.object(JujuControllerCharm, "_update_bind_addresses") as topology,
                    patch.object(JujuControllerCharm, "_update_charm_tracing_config"),
                    patch.object(JujuControllerCharm, "_update_workload_tracing_config"),
                    patch.object(JujuControllerCharm, "_reconcile_loki_endpoint"),
                    patch.object(JujuControllerCharm, "_current_s3_config", return_value=None),
                    patch.object(
                        machine_charm.MachineControlSocketClient, "get_controller_bootstrap_info"
                    ) as export,
                    patch.object(
                        machine_charm.MachineControlSocketClient, "ensure_controller_node"
                    ) as admission,
                    patch.object(MachinesControllerCharm, "_ha_run_init") as init,
                    patch.object(Secret, "remove_all_revisions", autospec=True) as remove,
                ):
                    harness = Harness(
                        KubernetesControllerCharm, meta=CHARM_META, config=CHARM_CONFIG
                    )
                    self.addCleanup(harness.cleanup)
                    harness.begin()
                    harness.set_leader(True)
                    secret = harness.charm.app.add_secret(
                        {"value": "retained"}, label="controller-ha-v1-join-controller-1"
                    )
                    self.assertIs(
                        type(harness.charm._control_socket), controlsocket.ControlSocketClient
                    )
                    self.assertFalse(hasattr(harness.charm, "_reconcile_local_runtime_info"))

                    with patch.object(Application, "add_secret", autospec=True) as add_secret:
                        relation_id = harness.add_relation("dbcluster", APP_NAME)
                        harness.add_relation_unit(relation_id, f"{APP_NAME}/1")
                        harness.update_relation_data(
                            relation_id, f"{APP_NAME}/1", {"db-bind-address": "192.0.2.1"}
                        )
                        harness.update_relation_data(
                            relation_id, APP_NAME, {"ha-join-info": "not-machine-join-info"}
                        )
                        harness.set_leader(False)
                        harness.set_leader(True)
                        harness.charm.on.start.emit()
                        harness.remove_relation_unit(relation_id, f"{APP_NAME}/1")
                        harness.trigger_secret_removal(secret.id, revision=1)
                    add_secret.assert_not_called()

                    self.assertGreaterEqual(topology.call_count, 2)
                    export.assert_not_called()
                    admission.assert_not_called()
                    init.assert_not_called()
                    remove.assert_not_called()
                    self.assertEqual(harness.get_secret_revisions(secret.id), [1])


def tracing_provider_data(http_url="http://tempo-http:4318", grpc_url="tempo-grpc:4317"):
    return TracingProviderAppData(
        receivers=[
            Receiver(
                protocol=ProtocolType(name="otlp_grpc", type=TransportProtocolType.grpc),
                url=grpc_url,
            ),
            Receiver(
                protocol=ProtocolType(name="otlp_http", type=TransportProtocolType.http),
                url=http_url,
            ),
        ]
    ).dump()


def certificate_provider_data(certificates):
    return ProviderApplicationData(certificates=certificates).dump()


class TestCharm(unittest.TestCase):
    def setUp(self):
        for method in (
            "set_charm_tracing_config",
            "set_workload_tracing_config",
            "set_loki_endpoint",
        ):
            patcher = patch(f"controlsocket.ControlSocketClient.{method}")
            patcher.start()
            self.addCleanup(patcher.stop)
        self.harness = Harness(FixedPathControllerCharm, meta=CHARM_META, config=CHARM_CONFIG)
        self.addCleanup(self.harness.cleanup)
        self.harness.begin()

    def test_install_creates_controller_config(self):
        with tempfile.TemporaryDirectory() as directory:
            data_dir = pathlib.Path(directory) / "controller"
            with patch.object(FixedPathControllerCharm, "_data_dir", return_value=str(data_dir)):
                self.harness.charm.on.install.emit()

            self.assertEqual((data_dir / "controller.conf").read_text(), "")

    def test_install_preserves_existing_controller_config(self):
        with tempfile.TemporaryDirectory() as directory:
            config_path = pathlib.Path(directory) / "controller.conf"
            content = 'db-bind-addresses:\n  "0": 10.0.0.1\n'
            config_path.write_text(content)

            with patch.object(FixedPathControllerCharm, "_data_dir", return_value=directory):
                self.harness.charm.on.install.emit()

            self.assertEqual(config_path.read_text(), content)

    def test_start_sets_active_status(self):
        harness = Harness(FixedPathControllerCharm, meta=CHARM_META, config=CHARM_CONFIG)
        self.addCleanup(harness.cleanup)
        harness.begin()
        harness.charm.on.start.emit()
        self.assertIsInstance(harness.charm.unit.status, ActiveStatus)

    def test_incomplete_subclass_fails_to_instantiate(self):
        class IncompleteControllerCharm(JujuControllerCharm):
            """A subclass that forgot to define the fixed topology paths."""

        with self.assertRaises(TypeError):
            Harness(IncompleteControllerCharm, meta=CHARM_META, config=CHARM_CONFIG).begin()

    def test_dashboard_relation_joined(self):
        harness = self.harness

        harness.set_leader(True)
        harness.update_config({"controller-url": "wss://controller/api"})
        harness.update_config({"identity-provider-url": ""})
        harness.update_config({"is-juju": True})
        relation_id = harness.add_relation("dashboard", "juju-dashboard")
        harness.add_relation_unit(relation_id, "juju-dashboard/0")

        data = harness.get_relation_data(relation_id, APP_NAME)
        self.assertEqual(data["controller-url"], "wss://controller/api")
        self.assertEqual(data["is-juju"], "True")
        self.assertEqual(data.get("identity-provider-url"), None)

    def test_grafana_dashboard_relation_publishes_controller_dashboard(self):
        harness = self.harness
        harness.set_leader(True)
        relation_id = harness.add_relation("grafana-dashboard", "grafana-k8s")

        relation_data = harness.get_relation_data(relation_id, APP_NAME)
        templates = json.loads(relation_data["dashboards"])["templates"]
        dashboard = json.loads(LZMABase64.decompress(templates["file:juju_controller"]["content"]))

        self.assertEqual(dashboard["title"], "Juju Controller")
        self.assertTrue(
            any(
                "juju_apiserver_request_duration_seconds_count" in target["expr"]
                for panel in dashboard["panels"]
                for target in panel["targets"]
            )
        )

    def test_grafana_dashboard_relation_replayed_on_leader_elected(self):
        harness = self.harness
        harness.set_leader(False)
        relation_id = harness.add_relation("grafana-dashboard", "grafana-k8s")

        relation_data = harness.get_relation_data(relation_id, APP_NAME)
        self.assertNotIn("dashboards", relation_data)

        harness.set_leader(True)

        relation_data = harness.get_relation_data(relation_id, APP_NAME)
        self.assertIn("dashboards", relation_data)

    @patch("builtins.open", new_callable=mock_open, read_data=agent_conf)
    @patch("controlsocket.ControlSocketClient.add_metrics_user")
    def test_metrics_relation_publishes_prometheus_alerts(self, _add_user, _open):
        self.harness.set_leader(True)
        self.harness.add_network(address="192.168.1.17", endpoint="metrics-endpoint")
        relation_id = self.harness.add_relation("metrics-endpoint", "prometheus-k8s")

        relation_data = self.harness.get_relation_data(relation_id, APP_NAME)
        rules = json.loads(relation_data["alert_rules"])
        names = {
            rule["alert"]
            for group in rules["groups"]
            for rule in group["rules"]
            if rule["alert"].startswith("JujuController")
        }
        self.assertEqual(
            names,
            {
                "JujuControllerMetricsUnavailable",
                "JujuControllerHighAPIErrorRate",
                "JujuControllerDatabaseErrors",
                "JujuControllerDatabaseSlow",
            },
        )
        for group in rules["groups"]:
            for rule in group["rules"]:
                self.assertNotIn("%%juju_topology%%", rule["expr"])

    def test_grafana_dashboard_validation_error_sets_blocked_status(self):
        harness = self.harness
        harness.set_leader(True)
        relation_id = harness.add_relation("grafana-dashboard", "grafana-k8s")
        harness.add_relation_unit(relation_id, "grafana-k8s/0")
        harness.charm._stored.tracing_status_error = None
        harness.charm._stored.workload_tracing_status_error = None

        harness.update_relation_data(
            relation_id,
            "grafana-k8s",
            {"event": json.dumps({"valid": False, "errors": [{"error": "invalid query"}]})},
        )

        with patch.object(harness.charm, "api_port", return_value=17070):
            harness.evaluate_status()
        self.assertIsInstance(harness.charm.unit.status, BlockedStatus)
        self.assertIn("grafana dashboard error: invalid query", harness.charm.unit.status.message)

        harness.update_relation_data(
            relation_id,
            "grafana-k8s",
            {"event": json.dumps({"valid": True, "errors": []})},
        )
        with patch.object(harness.charm, "api_port", return_value=17070):
            harness.evaluate_status()
        self.assertIsInstance(harness.charm.unit.status, ActiveStatus)

    @patch.dict(os.environ, {"JUJU_MACHINE_ID": "machine-0", "JUJU_UNIT_NAME": "controller/0"})
    @patch("ops.model.Model.get_binding")
    @patch("builtins.open", new_callable=mock_open, read_data=runtime_conf)
    def test_website_relation_joined(self, _, binding):
        harness = self.harness
        binding.return_value = MockBinding(["192.168.1.17"])

        harness.set_leader()
        relation_id = harness.add_relation("website", "haproxy")
        harness.add_relation_unit(relation_id, "haproxy/0")

        data = harness.get_relation_data(relation_id, f"{APP_NAME}/0")
        self.assertEqual(data["hostname"], "192.168.1.17")
        self.assertEqual(data["private-address"], "192.168.1.17")
        self.assertEqual(data["port"], "17070")

    @patch("builtins.open", new_callable=mock_open, read_data=runtime_conf)
    @patch("controller_charm.MetricsEndpointProvider", autospec=True)
    @patch("controller_charm.generate_password", new=lambda: "passwd")
    @patch("controlsocket.ControlSocketClient.add_metrics_user")
    @patch("controlsocket.ControlSocketClient.remove_metrics_user")
    def test_metrics_endpoint_relation(
        self, mock_remove_user, mock_add_user, mock_metrics_provider, _
    ):
        harness = self.harness
        harness.set_leader(True)
        harness.add_network(address="192.168.1.17", endpoint="metrics-endpoint")

        relation_id = harness.add_relation("metrics-endpoint", "prometheus-k8s")
        mock_add_user.assert_called_once_with(f"juju-metrics-r{relation_id}", "passwd")

        mock_metrics_provider.assert_called_once_with(
            harness.charm,
            jobs=[
                {
                    "metrics_path": "/introspection/metrics",
                    "scheme": "https",
                    "static_configs": [{"targets": ["*:17070"]}],
                    "basic_auth": {
                        "username": f"user-juju-metrics-r{relation_id}",
                        "password": "passwd",
                    },
                    "tls_config": {
                        "ca_file": "fake",
                        "server_name": "juju-apiserver",
                    },
                }
            ],
        )
        mock_metrics_provider.return_value.set_scrape_job_spec.assert_called_once()

        harness.remove_relation(relation_id)
        mock_remove_user.assert_called_once_with(f"juju-metrics-r{relation_id}")

    @patch("controller_charm.MetricsEndpointProvider", autospec=True)
    @patch("controlsocket.ControlSocketClient.add_metrics_user")
    def test_metrics_endpoint_non_leader_only_sets_unit_data(
        self, mock_add_user, mock_metrics_provider
    ):
        harness = self.harness
        harness.add_relation("metrics-endpoint", "prometheus-k8s")

        mock_add_user.assert_not_called()
        mock_metrics_provider.assert_called_once_with(harness.charm, jobs=[])
        mock_metrics_provider.return_value.set_scrape_job_spec.assert_called_once()

    @patch("builtins.open", new_callable=mock_open, read_data=agent_conf)
    @patch("controller_charm.MetricsEndpointProvider", autospec=True)
    @patch("controller_charm.generate_password", new=lambda: "passwd")
    @patch("controlsocket.ControlSocketClient.add_metrics_user")
    @patch("controlsocket.ControlSocketClient.remove_metrics_user")
    def test_metrics_relations_share_user(
        self, mock_remove_user, mock_add_user, _mock_metrics_provider, _
    ):
        harness = self.harness
        harness.set_leader(True)

        first_id = harness.add_relation("metrics-endpoint", "prometheus-one")
        second_id = harness.add_relation("metrics-endpoint", "prometheus-two")

        # The provider publishes one scrape job to all relations, so separate
        # Prometheus applications intentionally share one controller user.
        username = f"juju-metrics-r{first_id}"
        self.assertEqual(
            harness.get_relation_data(second_id, APP_NAME),
            {"metrics-username": username, "metrics-password": "passwd"},
        )
        mock_add_user.assert_called_with(username, "passwd")
        mock_remove_user.assert_any_call(f"juju-metrics-r{second_id}")

        mock_remove_user.reset_mock()
        harness.remove_relation(first_id)
        self.assertNotIn(
            username,
            [call.args[0] for call in mock_remove_user.call_args_list],
        )
        mock_remove_user.reset_mock()
        harness.remove_relation(second_id)
        mock_remove_user.assert_any_call(username)

    @patch("builtins.open", new_callable=mock_open, read_data=agent_conf)
    @patch("controller_charm.MetricsEndpointProvider", autospec=True)
    @patch("controller_charm.generate_password", new=lambda: "passwd")
    @patch("controlsocket.ControlSocketClient.add_metrics_user")
    def test_metrics_endpoint_binding_unresolved_defers_and_retries(
        self, mock_add_user, mock_metrics_provider, _
    ):
        harness = self.harness
        harness.set_leader(True)

        mock_provider_instance = mock_metrics_provider.return_value
        mock_provider_instance.set_scrape_job_spec.side_effect = ValueError(
            "'controller-0.controller-service-endpoints.controller-ctrl-xyz.svc.cluster.local' "
            "does not appear to be an IPv4 or IPv6 network"
        )

        relation_id = harness.add_relation("metrics-endpoint", "prometheus-k8s")
        mock_add_user.assert_called_once_with(f"juju-metrics-r{relation_id}", "passwd")
        self.assertIn(
            f"juju-metrics-r{relation_id}",
            harness.get_relation_data(relation_id, APP_NAME)["metrics-username"],
        )

        notices = [n[0] for n in harness.framework._storage.notices("")]
        self.assertTrue(any("metrics_endpoint_relation_created" in n for n in notices))

        mock_provider_instance.update_scrape_job_spec.side_effect = None
        harness.charm._on_metrics_reconcile(None)
        mock_provider_instance.update_scrape_job_spec.assert_called_once()

    @patch("controller_charm.MetricsEndpointProvider", autospec=True)
    def test_metrics_endpoint_non_leader_binding_unresolved_defers(self, mock_metrics_provider):
        harness = self.harness
        mock_provider_instance = mock_metrics_provider.return_value
        mock_provider_instance.set_scrape_job_spec.side_effect = ValueError(
            "'controller-0.controller-service-endpoints.controller-ctrl-xyz.svc.cluster.local' "
            "does not appear to be an IPv4 or IPv6 network"
        )

        harness.add_relation("metrics-endpoint", "prometheus-k8s")

        notices = [n[0] for n in harness.framework._storage.notices("")]
        self.assertTrue(any("metrics_endpoint_relation_created" in n for n in notices))

    @patch("builtins.open", new_callable=mock_open, read_data=agent_conf)
    @patch("controller_charm.MetricsEndpointProvider", autospec=True)
    @patch("controller_charm.generate_password", new=lambda: "passwd")
    @patch("controlsocket.ControlSocketClient.add_metrics_user")
    def test_metrics_endpoint_update_scrape_job_spec_binding_unresolved(
        self, mock_add_user, mock_metrics_provider, _
    ):
        harness = self.harness
        harness.set_leader(True)

        mock_provider_instance = mock_metrics_provider.return_value
        harness.add_relation("metrics-endpoint", "prometheus-k8s")
        mock_provider_instance.set_scrape_job_spec.assert_called_once()

        mock_provider_instance.update_scrape_job_spec.side_effect = ValueError(
            "not an IPv4 or IPv6 network"
        )
        harness.charm._on_metrics_reconcile(None)
        mock_provider_instance.update_scrape_job_spec.assert_called_once()

    @patch("builtins.open", new_callable=mock_open, read_data=agent_conf)
    @patch("controller_charm.MetricsEndpointProvider", autospec=True)
    @patch("controller_charm.generate_password", new=lambda: "passwd")
    @patch("controlsocket.ControlSocketClient.add_metrics_user")
    @patch("controlsocket.ControlSocketClient.remove_metrics_user")
    def test_metrics_ensure_user_recovers_from_409(
        self, mock_remove_user, mock_add_user, mock_metrics_provider, _
    ):
        harness = self.harness
        harness.set_leader(True)

        mock_add_user.side_effect = [
            APIError({}, 409, "Conflict", "user already exists"),
            None,
        ]

        relation_id = harness.add_relation("metrics-endpoint", "prometheus-k8s")
        mock_remove_user.assert_called_once_with(f"juju-metrics-r{relation_id}")
        self.assertEqual(mock_add_user.call_count, 2)

    @patch("builtins.open", new_callable=mock_open, read_data=agent_conf)
    @patch("controller_charm.MetricsEndpointProvider", autospec=True)
    @patch("controller_charm.generate_password", new=lambda: "passwd")
    @patch("controlsocket.ControlSocketClient.add_metrics_user")
    @patch("controlsocket.ControlSocketClient.remove_metrics_user")
    def test_metrics_ensure_user_recovers_from_500(
        self, mock_remove_user, mock_add_user, mock_metrics_provider, _
    ):
        harness = self.harness
        harness.set_leader(True)

        mock_add_user.side_effect = [
            APIError(
                {},
                500,
                "Internal Server Error",
                'retrieving existing user "juju-metrics-r1": password destroyed',
            ),
            None,
        ]

        relation_id = harness.add_relation("metrics-endpoint", "prometheus-k8s")
        mock_remove_user.assert_called_once_with(f"juju-metrics-r{relation_id}")
        self.assertEqual(mock_add_user.call_count, 2)

    @patch("builtins.open", new_callable=mock_open, read_data=agent_conf)
    @patch("controller_charm.MetricsEndpointProvider", autospec=True)
    @patch("controller_charm.generate_password", new=lambda: "passwd")
    @patch("controlsocket.ControlSocketClient.add_metrics_user")
    @patch("controlsocket.ControlSocketClient.remove_metrics_user")
    def test_metrics_remove_user_ignores_404(
        self, mock_remove_user, mock_add_user, mock_metrics_provider, _
    ):
        harness = self.harness
        harness.set_leader(True)

        mock_remove_user.side_effect = APIError({}, 404, "Not Found", "not found")
        mock_add_user.side_effect = [
            APIError({}, 409, "Conflict", "user already exists"),
            None,
        ]

        relation_id = harness.add_relation("metrics-endpoint", "prometheus-k8s")
        mock_remove_user.assert_called_once_with(f"juju-metrics-r{relation_id}")
        self.assertEqual(mock_add_user.call_count, 2)

    @patch("builtins.open", new_callable=mock_open, read_data=agent_conf)
    @patch("controller_charm.MetricsEndpointProvider", autospec=True)
    @patch("controller_charm.generate_password", new=lambda: "passwd")
    @patch("controlsocket.ControlSocketClient.add_metrics_user")
    @patch("controlsocket.ControlSocketClient.remove_metrics_user")
    def test_metrics_ensure_user_reraises_non_recoverable_error(
        self, mock_remove_user, mock_add_user, mock_metrics_provider, _
    ):
        harness = self.harness
        harness.set_leader(True)

        mock_add_user.side_effect = APIError({}, 403, "Forbidden", "forbidden")

        with self.assertRaises(APIError):
            harness.add_relation("metrics-endpoint", "prometheus-k8s")

        mock_remove_user.assert_not_called()

    @patch("builtins.open", new_callable=mock_open, read_data=agent_conf)
    @patch("controller_charm.MetricsEndpointProvider", autospec=True)
    @patch("controller_charm.generate_password", new=lambda: "passwd")
    @patch("controlsocket.ControlSocketClient.add_metrics_user")
    @patch("controlsocket.ControlSocketClient.remove_metrics_user")
    def test_metrics_remove_user_reraises_non_404_error(
        self, mock_remove_user, mock_add_user, mock_metrics_provider, _
    ):
        harness = self.harness
        harness.set_leader(True)

        mock_add_user.side_effect = [
            APIError({}, 409, "Conflict", "user already exists"),
            None,
        ]
        mock_remove_user.side_effect = APIError({}, 500, "Internal Server Error", "server error")

        with self.assertRaises(APIError):
            harness.add_relation("metrics-endpoint", "prometheus-k8s")

        mock_remove_user.assert_called_once()

    @patch("builtins.open", new_callable=mock_open, read_data=agent_conf)
    @patch("controller_charm.MetricsEndpointProvider", autospec=True)
    @patch("controller_charm.generate_password", new=lambda: "passwd")
    @patch("controlsocket.ControlSocketClient.add_metrics_user")
    @patch("controlsocket.ControlSocketClient.remove_metrics_user")
    def test_metrics_ensure_user_retry_failure_propagates(
        self, mock_remove_user, mock_add_user, mock_metrics_provider, _
    ):
        harness = self.harness
        harness.set_leader(True)

        mock_add_user.side_effect = [
            APIError({}, 500, "Internal Server Error", "password destroyed"),
            APIError({}, 500, "Internal Server Error", "password destroyed"),
        ]

        with self.assertRaises(APIError):
            harness.add_relation("metrics-endpoint", "prometheus-k8s")

        self.assertEqual(mock_add_user.call_count, 2)
        mock_remove_user.assert_called_once()

    @patch("builtins.open", new_callable=mock_open, read_data=agent_conf)
    @patch("controller_charm.MetricsEndpointProvider", autospec=True)
    @patch("controller_charm.generate_password", new=lambda: "passwd")
    @patch("controlsocket.ControlSocketClient.add_metrics_user")
    def test_metrics_endpoint_redefers_until_resolved(
        self, mock_add_user, mock_metrics_provider, _
    ):
        harness = self.harness
        harness.set_leader(True)

        mock_provider_instance = mock_metrics_provider.return_value
        mock_provider_instance.set_scrape_job_spec.side_effect = ValueError(
            "not an IPv4 or IPv6 network"
        )
        mock_provider_instance.update_scrape_job_spec.side_effect = ValueError(
            "not an IPv4 or IPv6 network"
        )

        harness.add_relation("metrics-endpoint", "prometheus-k8s")

        notices = [n[0] for n in harness.framework._storage.notices("")]
        self.assertTrue(any("metrics_endpoint_relation_created" in n for n in notices))

        mock_provider_instance.update_scrape_job_spec.side_effect = None
        harness.charm._on_metrics_reconcile(None)
        mock_provider_instance.update_scrape_job_spec.assert_called_once()

    @patch("builtins.open", new_callable=mock_open, read_data=agent_conf)
    @patch("controller_charm.MetricsEndpointProvider", autospec=True)
    @patch("controller_charm.generate_password")
    @patch("controlsocket.ControlSocketClient.add_metrics_user")
    def test_metrics_endpoint_password_stable_across_deferred_retry(
        self, mock_add_user, mock_generate_password, mock_metrics_provider, _
    ):
        harness = self.harness
        harness.set_leader(True)

        mock_generate_password.return_value = "first-pass"

        mock_provider_instance = mock_metrics_provider.return_value
        mock_provider_instance.set_scrape_job_spec.side_effect = ValueError(
            "not an IPv4 or IPv6 network"
        )

        relation_id = harness.add_relation("metrics-endpoint", "prometheus-k8s")

        self.assertEqual(
            harness.get_relation_data(relation_id, APP_NAME)["metrics-password"],
            "first-pass",
        )

        mock_provider_instance.update_scrape_job_spec.side_effect = None
        mock_generate_password.return_value = "second-pass"
        harness.charm._on_metrics_reconcile(None)

        self.assertEqual(
            harness.get_relation_data(relation_id, APP_NAME)["metrics-password"],
            "first-pass",
        )
        for call in mock_add_user.call_args_list:
            self.assertEqual(call.args[1], "first-pass")

    @patch("builtins.open", new_callable=mock_open, read_data=runtime_conf)
    @patch("controlsocket.ControlSocketClient.set_charm_tracing_config")
    def test_tracing_relation_updates_endpoints(self, mock_set_tracing_config, *_):
        harness = self.harness
        harness.set_leader(True)
        mock_set_tracing_config.reset_mock()

        relation_id = harness.add_relation("charm-tracing", "tempo-coordinator")
        harness.add_relation_unit(relation_id, "tempo-coordinator/0")

        provider_data = tracing_provider_data()

        harness.update_relation_data(relation_id, "tempo-coordinator", provider_data)

        mock_set_tracing_config.assert_called_once_with(
            grpc_endpoint="tempo-grpc:4317",
            http_endpoint="http://tempo-http:4318",
            ca_cert=None,
        )

    @patch("builtins.open", new_callable=mock_open, read_data=runtime_conf)
    @patch("controlsocket.ControlSocketClient.set_charm_tracing_config")
    def test_tracing_relation_cleared_on_leader_elected_without_relations(
        self, mock_set_tracing_config, *_
    ):
        harness = self.harness

        harness.set_leader(True)

        mock_set_tracing_config.assert_called_once_with(
            grpc_endpoint=None,
            http_endpoint=None,
            ca_cert=None,
        )

    @patch("builtins.open", new_callable=mock_open, read_data=runtime_conf)
    @patch("controlsocket.ControlSocketClient.set_charm_tracing_config")
    def test_tracing_relation_replayed_on_leader_elected(self, mock_set_tracing_config, *_):
        harness = self.harness

        relation_id = harness.add_relation("charm-tracing", "tempo-coordinator")
        harness.add_relation_unit(relation_id, "tempo-coordinator/0")

        harness.update_relation_data(relation_id, "tempo-coordinator", tracing_provider_data())

        mock_set_tracing_config.assert_not_called()

        harness.set_leader(True)

        mock_set_tracing_config.assert_called_once_with(
            grpc_endpoint="tempo-grpc:4317",
            http_endpoint="http://tempo-http:4318",
            ca_cert=None,
        )

    @patch("builtins.open", new_callable=mock_open, read_data=runtime_conf)
    @patch("controlsocket.ControlSocketClient.set_charm_tracing_config")
    def test_tracing_relation_change_ignores_not_ready(self, mock_set_tracing_config, *_):
        harness = self.harness

        event = type("Event", (), {"relation": object()})()
        with patch.object(harness.charm.charm_tracing_requirer, "is_ready", return_value=False):
            harness.charm._on_tracing_relation_changed(event)

        mock_set_tracing_config.assert_not_called()

    @patch("builtins.open", new_callable=mock_open, read_data=runtime_conf)
    @patch("controlsocket.ControlSocketClient.set_charm_tracing_config")
    def test_tracing_https_endpoint_waits_for_ca_cert(self, mock_set_tracing_config, *_):
        harness = self.harness
        harness.set_leader(True)
        harness.charm._stored.workload_tracing_status_error = None
        mock_set_tracing_config.reset_mock()

        relation_id = harness.add_relation("charm-tracing", "tempo-coordinator")
        harness.add_relation_unit(relation_id, "tempo-coordinator/0")

        harness.update_relation_data(
            relation_id,
            "tempo-coordinator",
            tracing_provider_data(http_url="https://tempo-http:4318"),
        )

        mock_set_tracing_config.assert_not_called()
        with patch.object(harness.charm, "api_port", return_value=17070):
            harness.evaluate_status()
        self.assertIsInstance(harness.charm.unit.status, BlockedStatus)
        self.assertEqual(
            harness.charm.unit.status.message,
            "charm tracing endpoint requires a CA cert, but none is available",
        )

    @patch("builtins.open", new_callable=mock_open, read_data=runtime_conf)
    @patch("controlsocket.ControlSocketClient.set_charm_tracing_config")
    def test_tracing_https_endpoint_applies_when_ca_cert_arrives(
        self, mock_set_tracing_config, *_
    ):
        harness = self.harness
        harness.set_leader(True)
        harness.charm._stored.workload_tracing_status_error = None
        mock_set_tracing_config.reset_mock()

        relation_id = harness.add_relation("charm-tracing", "tempo-coordinator")
        harness.add_relation_unit(relation_id, "tempo-coordinator/0")
        harness.update_relation_data(
            relation_id,
            "tempo-coordinator",
            tracing_provider_data(http_url="https://tempo-http:4318"),
        )
        mock_set_tracing_config.assert_not_called()

        cert_relation_id = harness.add_relation("charm-tracing-ca-cert", "cert-provider")
        harness.add_relation_unit(cert_relation_id, "cert-provider/0")

        cert = "-----BEGIN CERTIFICATE-----\na\n-----END CERTIFICATE-----"
        harness.update_relation_data(
            cert_relation_id,
            "cert-provider",
            certificate_provider_data({cert}),
        )

        mock_set_tracing_config.assert_called_once_with(
            grpc_endpoint="tempo-grpc:4317",
            http_endpoint="https://tempo-http:4318",
            ca_cert=cert,
        )
        with patch.object(harness.charm, "api_port", return_value=17070):
            harness.evaluate_status()
        self.assertIsInstance(harness.charm.unit.status, ActiveStatus)

    @patch("builtins.open", new_callable=mock_open, read_data=runtime_conf)
    @patch("controlsocket.ControlSocketClient.set_charm_tracing_config")
    def test_tracing_relation_update_raises_on_socket_error(self, mock_set_tracing_config, *_):
        harness = self.harness
        harness.set_leader(True)
        harness.charm._stored.workload_tracing_status_error = None
        mock_set_tracing_config.reset_mock()
        mock_set_tracing_config.side_effect = SocketConnectionError("could not connect to socket")

        relation_id = harness.add_relation("charm-tracing", "tempo-coordinator")
        harness.add_relation_unit(relation_id, "tempo-coordinator/0")

        with self.assertRaisesRegex(SocketConnectionError, "could not connect to socket"):
            harness.update_relation_data(relation_id, "tempo-coordinator", tracing_provider_data())

    @patch("builtins.open", new_callable=mock_open, read_data=runtime_conf)
    @patch("controlsocket.ControlSocketClient.set_charm_tracing_config")
    def test_tracing_socket_error_succeeds_on_retry(self, mock_set_tracing_config, *_):
        harness = self.harness
        harness.set_leader(True)
        harness.charm._stored.workload_tracing_status_error = None
        mock_set_tracing_config.reset_mock()

        relation_id = harness.add_relation("charm-tracing", "tempo-coordinator")
        harness.add_relation_unit(relation_id, "tempo-coordinator/0")

        mock_set_tracing_config.side_effect = [
            SocketConnectionError("could not connect to socket"),
            None,
        ]
        with self.assertRaisesRegex(SocketConnectionError, "could not connect to socket"):
            harness.update_relation_data(relation_id, "tempo-coordinator", tracing_provider_data())

        harness.update_relation_data(
            relation_id,
            "tempo-coordinator",
            tracing_provider_data(http_url="http://tempo-http:4319"),
        )
        self.assertEqual(mock_set_tracing_config.call_count, 2)

    @patch("builtins.open", new_callable=mock_open, read_data=runtime_conf)
    @patch("controlsocket.ControlSocketClient.set_charm_tracing_config")
    def test_tracing_relation_removed_clears_endpoints(self, mock_set_tracing_config, *_):
        harness = self.harness
        harness.set_leader(True)
        mock_set_tracing_config.reset_mock()

        relation_id = harness.add_relation("charm-tracing", "tempo-coordinator")
        harness.add_relation_unit(relation_id, "tempo-coordinator/0")

        harness.update_relation_data(relation_id, "tempo-coordinator", tracing_provider_data())
        mock_set_tracing_config.assert_called_once_with(
            grpc_endpoint="tempo-grpc:4317",
            http_endpoint="http://tempo-http:4318",
            ca_cert=None,
        )

        harness.remove_relation(relation_id)

        self.assertEqual(mock_set_tracing_config.call_count, 2)
        mock_set_tracing_config.assert_called_with(
            grpc_endpoint=None,
            http_endpoint=None,
            ca_cert=None,
        )

    @patch("builtins.open", new_callable=mock_open, read_data=runtime_conf)
    @patch("controlsocket.ControlSocketClient.set_charm_tracing_config")
    def test_receive_ca_cert_updates_tracing_config(self, mock_set_tracing_config, *_):
        harness = self.harness
        harness.set_leader(True)
        mock_set_tracing_config.reset_mock()

        relation_id = harness.add_relation("charm-tracing-ca-cert", "cert-provider")
        harness.add_relation_unit(relation_id, "cert-provider/0")

        cert_a = "-----BEGIN CERTIFICATE-----\na\n-----END CERTIFICATE-----"
        cert_b = "-----BEGIN CERTIFICATE-----\nb\n-----END CERTIFICATE-----"
        harness.update_relation_data(
            relation_id,
            "cert-provider",
            certificate_provider_data({cert_b, cert_a}),
        )

        mock_set_tracing_config.assert_called_once_with(
            grpc_endpoint=None,
            http_endpoint=None,
            ca_cert="\n".join([cert_a, cert_b]),
        )

    @patch("builtins.open", new_callable=mock_open, read_data=runtime_conf)
    @patch("controlsocket.ControlSocketClient.set_charm_tracing_config")
    def test_receive_ca_cert_update_ignores_empty_cert_list(self, mock_set_tracing_config, *_):
        harness = self.harness

        event = type("Event", (), {"certificates": set(), "relation_id": 1})()
        harness.charm._on_receive_ca_cert_updated(event)

        mock_set_tracing_config.assert_not_called()

    @patch("builtins.open", new_callable=mock_open, read_data=runtime_conf)
    @patch("controlsocket.ControlSocketClient.set_charm_tracing_config")
    def test_receive_ca_cert_removed_clears_tracing_ca_cert(self, mock_set_tracing_config, *_):
        harness = self.harness
        harness.set_leader(True)
        mock_set_tracing_config.reset_mock()

        relation_id = harness.add_relation("charm-tracing-ca-cert", "cert-provider")
        harness.add_relation_unit(relation_id, "cert-provider/0")

        cert = "-----BEGIN CERTIFICATE-----\na\n-----END CERTIFICATE-----"
        harness.update_relation_data(
            relation_id,
            "cert-provider",
            certificate_provider_data({cert}),
        )
        mock_set_tracing_config.assert_called_once_with(
            grpc_endpoint=None,
            http_endpoint=None,
            ca_cert=cert,
        )

        harness.remove_relation(relation_id)

        self.assertEqual(mock_set_tracing_config.call_count, 2)
        mock_set_tracing_config.assert_called_with(
            grpc_endpoint=None,
            http_endpoint=None,
            ca_cert=None,
        )

    @patch("builtins.open", new_callable=mock_open, read_data=runtime_conf)
    @patch("controlsocket.ControlSocketClient.set_workload_tracing_config")
    @patch("controlsocket.ControlSocketClient.set_charm_tracing_config")
    @patch("controlsocket.ControlSocketClient.set_loki_endpoint")
    def test_config_changed_updates_open_telemetry_tracing_values(
        self,
        mock_set_loki_endpoint,
        mock_set_charm_tracing_config,
        mock_set_workload_tracing_config,
        *_,
    ):
        harness = self.harness
        harness.set_leader(True)
        mock_set_charm_tracing_config.reset_mock()
        mock_set_workload_tracing_config.reset_mock()

        harness.update_config({
            "workload-tracing-stack-traces": True,
            "workload-tracing-sample-ratio": 0.5,
            "workload-tracing-tail-sampling-threshold": "250ms",
            "workload-tracing-insecure-skip-verify": True,
        })

        mock_set_charm_tracing_config.assert_not_called()
        mock_set_loki_endpoint.assert_not_called()
        mock_set_workload_tracing_config.assert_called_once_with(
            grpc_endpoint=None,
            http_endpoint=None,
            ca_cert=None,
            stack_traces=True,
            sample_ratio=0.5,
            tail_sampling_threshold="250ms",
            insecure_skip_verify=True,
        )

    @patch("builtins.open", new_callable=mock_open, read_data=runtime_conf)
    @patch("controlsocket.ControlSocketClient.set_workload_tracing_config")
    @patch("controlsocket.ControlSocketClient.set_charm_tracing_config")
    @patch("controlsocket.ControlSocketClient.set_loki_endpoint")
    def test_config_changed_updates_loki_insecure_skip_verify(
        self,
        mock_set_loki_endpoint,
        mock_set_charm_tracing_config,
        mock_set_workload_tracing_config,
        *_,
    ):
        harness = self.harness
        harness.set_leader(True)
        mock_set_charm_tracing_config.reset_mock()
        mock_set_workload_tracing_config.reset_mock()
        mock_set_loki_endpoint.reset_mock()

        relation_id = harness.add_relation("loki-push-api", "loki")
        harness.add_relation_unit(relation_id, "loki/0")
        harness.update_relation_data(
            relation_id,
            "loki/0",
            {"endpoint": json.dumps({"url": "http://loki:3100/loki/api/v1/push"})},
        )
        mock_set_loki_endpoint.assert_called_once_with({
            "url": "http://loki:3100/loki/api/v1/push",
            "ca_cert": None,
            "insecure_skip_verify": False,
            "org_id": "",
        })

        mock_set_loki_endpoint.reset_mock()
        harness.update_config({"loki-insecure-skip-verify": True})

        mock_set_charm_tracing_config.assert_not_called()
        mock_set_workload_tracing_config.assert_called_once_with(
            grpc_endpoint=None,
            http_endpoint=None,
            ca_cert=None,
            stack_traces=False,
            sample_ratio=0.1,
            tail_sampling_threshold="1ms",
            insecure_skip_verify=False,
        )
        self.assertEqual(mock_set_loki_endpoint.call_count, 1)
        mock_set_loki_endpoint.assert_called_with({
            "url": "http://loki:3100/loki/api/v1/push",
            "ca_cert": None,
            "insecure_skip_verify": True,
            "org_id": "",
        })

    @patch("builtins.open", new_callable=mock_open, read_data=runtime_conf)
    @patch("controlsocket.ControlSocketClient.set_workload_tracing_config")
    @patch("controlsocket.ControlSocketClient.set_charm_tracing_config")
    @patch("controlsocket.ControlSocketClient.set_loki_endpoint")
    def test_config_changed_updates_loki_org_id(
        self,
        mock_set_loki_endpoint,
        mock_set_charm_tracing_config,
        mock_set_workload_tracing_config,
        *_,
    ):
        harness = self.harness
        harness.set_leader(True)
        mock_set_charm_tracing_config.reset_mock()
        mock_set_workload_tracing_config.reset_mock()
        mock_set_loki_endpoint.reset_mock()

        relation_id = harness.add_relation("loki-push-api", "loki")
        harness.add_relation_unit(relation_id, "loki/0")
        harness.update_relation_data(
            relation_id,
            "loki/0",
            {"endpoint": json.dumps({"url": "http://loki:3100/loki/api/v1/push"})},
        )
        mock_set_loki_endpoint.assert_called_once_with({
            "url": "http://loki:3100/loki/api/v1/push",
            "ca_cert": None,
            "insecure_skip_verify": False,
            "org_id": "",
        })

        mock_set_loki_endpoint.reset_mock()
        harness.update_config({"loki-org-id": "12345"})

        mock_set_charm_tracing_config.assert_not_called()
        mock_set_workload_tracing_config.assert_called_once_with(
            grpc_endpoint=None,
            http_endpoint=None,
            ca_cert=None,
            stack_traces=False,
            sample_ratio=0.1,
            tail_sampling_threshold="1ms",
            insecure_skip_verify=False,
        )
        self.assertEqual(mock_set_loki_endpoint.call_count, 1)
        mock_set_loki_endpoint.assert_called_with({
            "url": "http://loki:3100/loki/api/v1/push",
            "ca_cert": None,
            "insecure_skip_verify": False,
            "org_id": "12345",
        })

    @patch("builtins.open", new_callable=mock_open, read_data=runtime_conf)
    @patch("controlsocket.ControlSocketClient.set_workload_tracing_config")
    @patch("controlsocket.ControlSocketClient.set_charm_tracing_config")
    def test_config_changed_invalid_open_telemetry_sample_ratio_sets_blocked(
        self,
        mock_set_charm_tracing_config,
        mock_set_workload_tracing_config,
        *_,
    ):
        harness = self.harness
        harness.set_leader(True)
        mock_set_charm_tracing_config.reset_mock()
        mock_set_workload_tracing_config.reset_mock()

        harness.update_config({"workload-tracing-sample-ratio": 1.1})

        mock_set_charm_tracing_config.assert_not_called()
        mock_set_workload_tracing_config.assert_not_called()
        with patch.object(harness.charm, "api_port", return_value=17070):
            harness.evaluate_status()
        self.assertIsInstance(harness.charm.unit.status, BlockedStatus)
        self.assertEqual(
            harness.charm.unit.status.message,
            "invalid workload-tracing-sample-ratio: must be between 0 and 1",
        )

    @patch("builtins.open", new_callable=mock_open, read_data=runtime_conf)
    @patch("controlsocket.ControlSocketClient.set_workload_tracing_config")
    @patch("controlsocket.ControlSocketClient.set_charm_tracing_config")
    def test_config_changed_invalid_open_telemetry_sample_ratio_recovers_on_valid_update(
        self,
        mock_set_charm_tracing_config,
        mock_set_workload_tracing_config,
        *_,
    ):
        harness = self.harness
        harness.set_leader(True)
        mock_set_charm_tracing_config.reset_mock()
        mock_set_workload_tracing_config.reset_mock()

        harness.update_config({"workload-tracing-sample-ratio": 1.1})
        with patch.object(harness.charm, "api_port", return_value=17070):
            harness.evaluate_status()
        self.assertEqual(
            harness.charm.unit.status.message,
            "invalid workload-tracing-sample-ratio: must be between 0 and 1",
        )
        mock_set_charm_tracing_config.assert_not_called()

        harness.update_config({"workload-tracing-sample-ratio": 0.25})

        mock_set_charm_tracing_config.assert_not_called()
        mock_set_workload_tracing_config.assert_called_once_with(
            grpc_endpoint=None,
            http_endpoint=None,
            ca_cert=None,
            stack_traces=False,
            sample_ratio=0.25,
            tail_sampling_threshold="1ms",
            insecure_skip_verify=False,
        )
        with patch.object(harness.charm, "api_port", return_value=17070):
            harness.evaluate_status()
        self.assertIsInstance(harness.charm.unit.status, ActiveStatus)

    @patch("builtins.open", new_callable=mock_open, read_data=runtime_conf)
    @patch("controlsocket.ControlSocketClient.set_workload_tracing_config")
    @patch("controlsocket.ControlSocketClient.set_charm_tracing_config")
    def test_config_changed_raises_on_socket_error(
        self,
        _mock_set_charm_tracing_config,
        mock_set_workload_tracing_config,
        *_,
    ):
        harness = self.harness
        harness.set_leader(True)
        _mock_set_charm_tracing_config.reset_mock()
        mock_set_workload_tracing_config.reset_mock()
        mock_set_workload_tracing_config.side_effect = SocketConnectionError(
            "could not connect to socket"
        )

        with self.assertRaisesRegex(SocketConnectionError, "could not connect to socket"):
            harness.update_config({"workload-tracing-sample-ratio": 0.5})

        mock_set_workload_tracing_config.assert_called_once_with(
            grpc_endpoint=None,
            http_endpoint=None,
            ca_cert=None,
            stack_traces=False,
            sample_ratio=0.5,
            tail_sampling_threshold="1ms",
            insecure_skip_verify=False,
        )

    @patch("builtins.open", new_callable=mock_open, read_data=runtime_conf)
    @patch("controlsocket.ControlSocketClient.set_workload_tracing_config")
    @patch("controlsocket.ControlSocketClient.set_charm_tracing_config")
    def test_config_changed_socket_error_succeeds_on_retry(
        self,
        mock_set_charm_tracing_config,
        mock_set_workload_tracing_config,
        *_,
    ):
        harness = self.harness
        harness.set_leader(True)
        mock_set_charm_tracing_config.reset_mock()
        mock_set_workload_tracing_config.reset_mock()

        mock_set_workload_tracing_config.side_effect = [
            SocketConnectionError("could not connect to socket"),
            None,
        ]
        with self.assertRaises(SocketConnectionError):
            harness.update_config({"workload-tracing-sample-ratio": 0.5})

        harness.update_config({"workload-tracing-stack-traces": True})
        self.assertEqual(mock_set_workload_tracing_config.call_count, 2)
        mock_set_charm_tracing_config.assert_not_called()

    @patch("builtins.open", new_callable=mock_open, read_data=runtime_conf)
    @patch("controlsocket.ControlSocketClient.set_charm_tracing_config")
    @patch("controlsocket.ControlSocketClient.set_workload_tracing_config")
    def test_charm_tracing_set_and_remove_do_not_change_workload_tracing(
        self,
        mock_set_workload_tracing_config,
        mock_set_charm_tracing_config,
        *_,
    ):
        harness = self.harness
        harness.set_leader(True)
        mock_set_charm_tracing_config.reset_mock()
        mock_set_workload_tracing_config.reset_mock()

        relation_id = harness.add_relation("charm-tracing", "tempo-coordinator")
        harness.add_relation_unit(relation_id, "tempo-coordinator/0")
        harness.update_relation_data(
            relation_id,
            "tempo-coordinator",
            tracing_provider_data(),
        )
        mock_set_charm_tracing_config.assert_called_once_with(
            grpc_endpoint="tempo-grpc:4317",
            http_endpoint="http://tempo-http:4318",
            ca_cert=None,
        )
        mock_set_workload_tracing_config.assert_not_called()

        harness.remove_relation(relation_id)
        self.assertEqual(mock_set_charm_tracing_config.call_count, 2)
        mock_set_charm_tracing_config.assert_called_with(
            grpc_endpoint=None,
            http_endpoint=None,
            ca_cert=None,
        )
        mock_set_workload_tracing_config.assert_not_called()

    @patch("builtins.open", new_callable=mock_open, read_data=runtime_conf)
    @patch("controlsocket.ControlSocketClient.set_charm_tracing_config")
    @patch("controlsocket.ControlSocketClient.set_workload_tracing_config")
    def test_workload_tracing_relation_updates_endpoints(
        self,
        mock_set_workload_tracing_config,
        _mock_set_charm_tracing_config,
        *_,
    ):
        harness = self.harness
        harness.set_leader(True)
        mock_set_workload_tracing_config.reset_mock()

        relation_id = harness.add_relation("workload-tracing", "tempo-coordinator")
        harness.add_relation_unit(relation_id, "tempo-coordinator/0")

        harness.update_relation_data(
            relation_id,
            "tempo-coordinator",
            tracing_provider_data(),
        )

        mock_set_workload_tracing_config.assert_called_once_with(
            grpc_endpoint="tempo-grpc:4317",
            http_endpoint="http://tempo-http:4318",
            ca_cert=None,
            stack_traces=False,
            sample_ratio=0.1,
            tail_sampling_threshold="1ms",
            insecure_skip_verify=False,
        )

    @patch("builtins.open", new_callable=mock_open, read_data=runtime_conf)
    @patch("controlsocket.ControlSocketClient.set_charm_tracing_config")
    @patch("controlsocket.ControlSocketClient.set_workload_tracing_config")
    def test_workload_tracing_relation_cleared_on_leader_elected_without_relations(
        self,
        mock_set_workload_tracing_config,
        _mock_set_charm_tracing_config,
        *_,
    ):
        harness = self.harness

        harness.set_leader(True)

        mock_set_workload_tracing_config.assert_called_once_with(
            grpc_endpoint=None,
            http_endpoint=None,
            ca_cert=None,
            stack_traces=False,
            sample_ratio=0.1,
            tail_sampling_threshold="1ms",
            insecure_skip_verify=False,
        )

    @patch("builtins.open", new_callable=mock_open, read_data=runtime_conf)
    @patch("controlsocket.ControlSocketClient.set_charm_tracing_config")
    @patch("controlsocket.ControlSocketClient.set_workload_tracing_config")
    def test_workload_tracing_relation_replayed_on_leader_elected(
        self,
        mock_set_workload_tracing_config,
        _mock_set_charm_tracing_config,
        *_,
    ):
        harness = self.harness

        relation_id = harness.add_relation("workload-tracing", "tempo-coordinator")
        harness.add_relation_unit(relation_id, "tempo-coordinator/0")

        harness.update_relation_data(
            relation_id,
            "tempo-coordinator",
            tracing_provider_data(),
        )

        mock_set_workload_tracing_config.assert_not_called()

        harness.set_leader(True)

        mock_set_workload_tracing_config.assert_called_once_with(
            grpc_endpoint="tempo-grpc:4317",
            http_endpoint="http://tempo-http:4318",
            ca_cert=None,
            stack_traces=False,
            sample_ratio=0.1,
            tail_sampling_threshold="1ms",
            insecure_skip_verify=False,
        )

    @patch("controlsocket.ControlSocketClient.set_workload_tracing_config")
    def test_workload_tracing_relation_change_ignores_not_ready(
        self, mock_set_workload_tracing_config
    ):
        harness = self.harness

        event = type("Event", (), {"relation": object()})()
        with patch.object(harness.charm.workload_tracing_requirer, "is_ready", return_value=False):
            harness.charm._on_workload_tracing_relation_changed(event)

        mock_set_workload_tracing_config.assert_not_called()

    @patch("builtins.open", new_callable=mock_open, read_data=runtime_conf)
    @patch("controlsocket.ControlSocketClient.set_charm_tracing_config")
    @patch("controlsocket.ControlSocketClient.set_workload_tracing_config")
    def test_workload_tracing_https_endpoint_waits_for_ca_cert(
        self,
        mock_set_workload_tracing_config,
        _mock_set_charm_tracing_config,
        *_,
    ):
        harness = self.harness
        harness.set_leader(True)
        mock_set_workload_tracing_config.reset_mock()

        relation_id = harness.add_relation("workload-tracing", "tempo-coordinator")
        harness.add_relation_unit(relation_id, "tempo-coordinator/0")

        harness.update_relation_data(
            relation_id,
            "tempo-coordinator",
            tracing_provider_data(http_url="https://tempo-http:4318"),
        )

        mock_set_workload_tracing_config.assert_not_called()
        with patch.object(harness.charm, "api_port", return_value=17070):
            harness.evaluate_status()
        self.assertIsInstance(harness.charm.unit.status, BlockedStatus)
        self.assertEqual(
            harness.charm.unit.status.message,
            "workload tracing endpoint requires a CA cert, but none is available",
        )

    @patch("builtins.open", new_callable=mock_open, read_data=runtime_conf)
    @patch("controlsocket.ControlSocketClient.set_charm_tracing_config")
    @patch("controlsocket.ControlSocketClient.set_workload_tracing_config")
    def test_workload_tracing_https_endpoint_applies_when_ca_cert_arrives(
        self,
        mock_set_workload_tracing_config,
        _mock_set_charm_tracing_config,
        *_,
    ):
        harness = self.harness
        harness.set_leader(True)
        mock_set_workload_tracing_config.reset_mock()

        relation_id = harness.add_relation("workload-tracing", "tempo-coordinator")
        harness.add_relation_unit(relation_id, "tempo-coordinator/0")
        harness.update_relation_data(
            relation_id,
            "tempo-coordinator",
            tracing_provider_data(http_url="https://tempo-http:4318"),
        )
        mock_set_workload_tracing_config.assert_not_called()

        cert_relation_id = harness.add_relation("workload-tracing-ca-cert", "cert-provider")
        harness.add_relation_unit(cert_relation_id, "cert-provider/0")

        cert = "-----BEGIN CERTIFICATE-----\na\n-----END CERTIFICATE-----"
        harness.update_relation_data(
            cert_relation_id,
            "cert-provider",
            certificate_provider_data({cert}),
        )

        mock_set_workload_tracing_config.assert_called_once_with(
            grpc_endpoint="tempo-grpc:4317",
            http_endpoint="https://tempo-http:4318",
            ca_cert=cert,
            stack_traces=False,
            sample_ratio=0.1,
            tail_sampling_threshold="1ms",
            insecure_skip_verify=False,
        )
        with patch.object(harness.charm, "api_port", return_value=17070):
            harness.evaluate_status()
        self.assertIsInstance(harness.charm.unit.status, ActiveStatus)

    @patch("builtins.open", new_callable=mock_open, read_data=runtime_conf)
    @patch("controlsocket.ControlSocketClient.set_charm_tracing_config")
    @patch("controlsocket.ControlSocketClient.set_workload_tracing_config")
    def test_workload_tracing_https_endpoint_applies_with_insecure_skip_verify(
        self,
        mock_set_workload_tracing_config,
        _mock_set_charm_tracing_config,
        *_,
    ):
        harness = self.harness
        harness.set_leader(True)
        harness.update_config({"workload-tracing-insecure-skip-verify": True})
        mock_set_workload_tracing_config.reset_mock()

        relation_id = harness.add_relation("workload-tracing", "tempo-coordinator")
        harness.add_relation_unit(relation_id, "tempo-coordinator/0")

        harness.update_relation_data(
            relation_id,
            "tempo-coordinator",
            tracing_provider_data(http_url="https://tempo-http:4318"),
        )

        mock_set_workload_tracing_config.assert_called_once_with(
            grpc_endpoint="tempo-grpc:4317",
            http_endpoint="https://tempo-http:4318",
            ca_cert=None,
            stack_traces=False,
            sample_ratio=0.1,
            tail_sampling_threshold="1ms",
            insecure_skip_verify=True,
        )

    @patch("builtins.open", new_callable=mock_open, read_data=runtime_conf)
    @patch("controlsocket.ControlSocketClient.set_charm_tracing_config")
    @patch("controlsocket.ControlSocketClient.set_workload_tracing_config")
    def test_workload_tracing_relation_update_raises_on_socket_error(
        self,
        mock_set_workload_tracing_config,
        _mock_set_charm_tracing_config,
        *_,
    ):
        harness = self.harness
        harness.set_leader(True)
        mock_set_workload_tracing_config.reset_mock()
        mock_set_workload_tracing_config.side_effect = SocketConnectionError(
            "could not connect to socket"
        )

        relation_id = harness.add_relation("workload-tracing", "tempo-coordinator")
        harness.add_relation_unit(relation_id, "tempo-coordinator/0")

        with self.assertRaisesRegex(SocketConnectionError, "could not connect to socket"):
            harness.update_relation_data(
                relation_id,
                "tempo-coordinator",
                tracing_provider_data(),
            )

    @patch("builtins.open", new_callable=mock_open, read_data=runtime_conf)
    @patch("controlsocket.ControlSocketClient.set_charm_tracing_config")
    @patch("controlsocket.ControlSocketClient.set_workload_tracing_config")
    def test_workload_tracing_socket_error_succeeds_on_retry(
        self,
        mock_set_workload_tracing_config,
        _mock_set_charm_tracing_config,
        *_,
    ):
        harness = self.harness
        harness.set_leader(True)
        mock_set_workload_tracing_config.reset_mock()

        relation_id = harness.add_relation("workload-tracing", "tempo-coordinator")
        harness.add_relation_unit(relation_id, "tempo-coordinator/0")

        mock_set_workload_tracing_config.side_effect = [
            SocketConnectionError("could not connect to socket"),
            None,
        ]
        with self.assertRaises(SocketConnectionError):
            harness.update_relation_data(
                relation_id,
                "tempo-coordinator",
                tracing_provider_data(),
            )

        harness.update_relation_data(
            relation_id,
            "tempo-coordinator",
            tracing_provider_data(http_url="http://tempo-http:4319"),
        )
        self.assertEqual(mock_set_workload_tracing_config.call_count, 2)

    @patch("builtins.open", new_callable=mock_open, read_data=runtime_conf)
    @patch("controlsocket.ControlSocketClient.set_charm_tracing_config")
    @patch("controlsocket.ControlSocketClient.set_workload_tracing_config")
    def test_workload_tracing_relation_removed_clears_endpoints(
        self,
        mock_set_workload_tracing_config,
        _mock_set_charm_tracing_config,
        *_,
    ):
        harness = self.harness
        harness.set_leader(True)
        mock_set_workload_tracing_config.reset_mock()

        relation_id = harness.add_relation("workload-tracing", "tempo-coordinator")
        harness.add_relation_unit(relation_id, "tempo-coordinator/0")

        harness.update_relation_data(
            relation_id,
            "tempo-coordinator",
            tracing_provider_data(),
        )
        mock_set_workload_tracing_config.assert_called_once_with(
            grpc_endpoint="tempo-grpc:4317",
            http_endpoint="http://tempo-http:4318",
            ca_cert=None,
            stack_traces=False,
            sample_ratio=0.1,
            tail_sampling_threshold="1ms",
            insecure_skip_verify=False,
        )

        harness.remove_relation(relation_id)

        self.assertEqual(mock_set_workload_tracing_config.call_count, 2)
        mock_set_workload_tracing_config.assert_called_with(
            grpc_endpoint=None,
            http_endpoint=None,
            ca_cert=None,
            stack_traces=False,
            sample_ratio=0.1,
            tail_sampling_threshold="1ms",
            insecure_skip_verify=False,
        )

    @patch("builtins.open", new_callable=mock_open, read_data=runtime_conf)
    @patch("controlsocket.ControlSocketClient.set_charm_tracing_config")
    @patch("controlsocket.ControlSocketClient.set_workload_tracing_config")
    def test_workload_tracing_relation_removed_clears_endpoints_with_invalid_config(
        self,
        mock_set_workload_tracing_config,
        _mock_set_charm_tracing_config,
        *_,
    ):
        harness = self.harness
        harness.set_leader(True)
        mock_set_workload_tracing_config.reset_mock()

        relation_id = harness.add_relation("workload-tracing", "tempo-coordinator")
        harness.add_relation_unit(relation_id, "tempo-coordinator/0")

        harness.update_relation_data(
            relation_id,
            "tempo-coordinator",
            tracing_provider_data(),
        )
        mock_set_workload_tracing_config.assert_called_once_with(
            grpc_endpoint="tempo-grpc:4317",
            http_endpoint="http://tempo-http:4318",
            ca_cert=None,
            stack_traces=False,
            sample_ratio=0.1,
            tail_sampling_threshold="1ms",
            insecure_skip_verify=False,
        )

        harness.update_config({"workload-tracing-sample-ratio": 1.1})
        self.assertEqual(mock_set_workload_tracing_config.call_count, 1)

        harness.remove_relation(relation_id)

        self.assertEqual(mock_set_workload_tracing_config.call_count, 2)
        mock_set_workload_tracing_config.assert_called_with(
            grpc_endpoint=None,
            http_endpoint=None,
            ca_cert=None,
        )
        with patch.object(harness.charm, "api_port", return_value=17070):
            harness.evaluate_status()
        self.assertIsInstance(harness.charm.unit.status, BlockedStatus)
        self.assertEqual(
            harness.charm.unit.status.message,
            "invalid workload-tracing-sample-ratio: must be between 0 and 1",
        )

    @patch("builtins.open", new_callable=mock_open, read_data=runtime_conf)
    @patch("controlsocket.ControlSocketClient.set_charm_tracing_config")
    @patch("controlsocket.ControlSocketClient.set_workload_tracing_config")
    def test_workload_tracing_set_and_remove_do_not_change_charm_tracing(
        self,
        mock_set_workload_tracing_config,
        mock_set_charm_tracing_config,
        *_,
    ):
        harness = self.harness
        harness.set_leader(True)
        mock_set_charm_tracing_config.reset_mock()
        mock_set_workload_tracing_config.reset_mock()

        relation_id = harness.add_relation("workload-tracing", "tempo-coordinator")
        harness.add_relation_unit(relation_id, "tempo-coordinator/0")
        harness.update_relation_data(
            relation_id,
            "tempo-coordinator",
            tracing_provider_data(),
        )
        mock_set_workload_tracing_config.assert_called_once_with(
            grpc_endpoint="tempo-grpc:4317",
            http_endpoint="http://tempo-http:4318",
            ca_cert=None,
            stack_traces=False,
            sample_ratio=0.1,
            tail_sampling_threshold="1ms",
            insecure_skip_verify=False,
        )
        mock_set_charm_tracing_config.assert_not_called()

        harness.remove_relation(relation_id)
        self.assertEqual(mock_set_workload_tracing_config.call_count, 2)
        mock_set_workload_tracing_config.assert_called_with(
            grpc_endpoint=None,
            http_endpoint=None,
            ca_cert=None,
            stack_traces=False,
            sample_ratio=0.1,
            tail_sampling_threshold="1ms",
            insecure_skip_verify=False,
        )
        mock_set_charm_tracing_config.assert_not_called()

    @patch("builtins.open", new_callable=mock_open, read_data=runtime_conf)
    @patch("controlsocket.ControlSocketClient.set_charm_tracing_config")
    @patch("controlsocket.ControlSocketClient.set_workload_tracing_config")
    def test_receive_workload_ca_cert_updates_tracing_config(
        self,
        mock_set_workload_tracing_config,
        _mock_set_charm_tracing_config,
        *_,
    ):
        harness = self.harness
        harness.set_leader(True)
        mock_set_workload_tracing_config.reset_mock()

        relation_id = harness.add_relation("workload-tracing-ca-cert", "cert-provider")
        harness.add_relation_unit(relation_id, "cert-provider/0")

        cert_a = "-----BEGIN CERTIFICATE-----\na\n-----END CERTIFICATE-----"
        cert_b = "-----BEGIN CERTIFICATE-----\nb\n-----END CERTIFICATE-----"
        harness.update_relation_data(
            relation_id,
            "cert-provider",
            certificate_provider_data({cert_b, cert_a}),
        )

        mock_set_workload_tracing_config.assert_called_once_with(
            grpc_endpoint=None,
            http_endpoint=None,
            ca_cert="\n".join([cert_a, cert_b]),
            stack_traces=False,
            sample_ratio=0.1,
            tail_sampling_threshold="1ms",
            insecure_skip_verify=False,
        )

    @patch("controlsocket.ControlSocketClient.set_workload_tracing_config")
    def test_receive_workload_ca_cert_update_ignores_empty_cert_list(
        self, mock_set_workload_tracing_config
    ):
        harness = self.harness

        event = type("Event", (), {"certificates": set(), "relation_id": 1})()
        harness.charm._on_receive_workload_ca_cert_updated(event)

        mock_set_workload_tracing_config.assert_not_called()

    @patch("builtins.open", new_callable=mock_open, read_data=runtime_conf)
    @patch("controlsocket.ControlSocketClient.set_charm_tracing_config")
    @patch("controlsocket.ControlSocketClient.set_workload_tracing_config")
    def test_receive_workload_ca_cert_removed_clears_tracing_ca_cert(
        self,
        mock_set_workload_tracing_config,
        _mock_set_charm_tracing_config,
        *_,
    ):
        harness = self.harness
        harness.set_leader(True)
        mock_set_workload_tracing_config.reset_mock()

        relation_id = harness.add_relation("workload-tracing-ca-cert", "cert-provider")
        harness.add_relation_unit(relation_id, "cert-provider/0")

        cert = "-----BEGIN CERTIFICATE-----\na\n-----END CERTIFICATE-----"
        harness.update_relation_data(
            relation_id,
            "cert-provider",
            certificate_provider_data({cert}),
        )
        mock_set_workload_tracing_config.assert_called_once_with(
            grpc_endpoint=None,
            http_endpoint=None,
            ca_cert=cert,
            stack_traces=False,
            sample_ratio=0.1,
            tail_sampling_threshold="1ms",
            insecure_skip_verify=False,
        )

        harness.remove_relation(relation_id)

        self.assertEqual(mock_set_workload_tracing_config.call_count, 2)
        mock_set_workload_tracing_config.assert_called_with(
            grpc_endpoint=None,
            http_endpoint=None,
            ca_cert=None,
            stack_traces=False,
            sample_ratio=0.1,
            tail_sampling_threshold="1ms",
            insecure_skip_verify=False,
        )

    @patch("builtins.open", new_callable=mock_open, read_data=runtime_conf_api_addresses_missing)
    def test_apiaddresses_missing(self, _):
        harness = self.harness

        with self.assertRaisesRegex(
            AgentConfException, "runtime.conf key 'api-addresses' missing"
        ):
            harness.charm.api_port()

    @patch("builtins.open", new_callable=mock_open, read_data=runtime_conf_api_addresses_not_list)
    def test_apiaddresses_not_list(self, _):
        harness = self.harness

        with self.assertRaisesRegex(
            AgentConfException, "runtime.conf key 'api-addresses' is not a list"
        ):
            harness.charm.api_port()

    @patch("builtins.open", new_callable=mock_open, read_data=runtime_conf_api_addresses_missing)
    @patch("controlsocket.ControlSocketClient.add_metrics_user")
    def test_apiaddresses_missing_status(self, *_):
        harness = self.harness
        harness.set_leader(True)

        harness.add_network(address="192.168.1.17", endpoint="metrics-endpoint")
        harness.add_relation("metrics-endpoint", "prometheus-k8s")
        harness.evaluate_status()
        self.assertIsInstance(harness.charm.unit.status, BlockedStatus)
        self.assertEqual(
            harness.charm.unit.status,
            BlockedStatus(
                "cannot read controller API port from agent configuration: "
                "runtime.conf key 'api-addresses' missing"
            ),
        )

    @patch(
        "builtins.open",
        side_effect=FileNotFoundError(errno.ENOENT, "No such file or directory"),
    )
    def test_runtime_conf_missing_is_agent_conf_exception(self, _):
        # A joining unit has no runtime.conf until it stages one from its
        # join info; the missing file must surface as the same typed
        # agent-configuration error as a missing key, never an OSError.
        with self.assertRaisesRegex(AgentConfException, "runtime.conf not readable"):
            self.harness.charm.api_port()

    @patch(
        "builtins.open",
        side_effect=FileNotFoundError(errno.ENOENT, "No such file or directory"),
    )
    def test_collect_status_survives_missing_runtime_conf(self, _):
        # collect-unit-status runs at the end of every hook, install
        # included, so a freshly added unit whose runtime.conf is not
        # staged yet must report a blocked status instead of crashing
        # the hook and wedging the unit before it joins the peer
        # relation.
        harness = self.harness
        harness.evaluate_status()
        self.assertEqual(
            harness.charm.unit.status,
            BlockedStatus(
                "cannot read controller API port from agent configuration: "
                "runtime.conf not readable: [Errno 2] No such file or directory"
            ),
        )

    @patch("builtins.open", new_callable=mock_open, read_data=runtime_conf_ipv4)
    def test_apiaddresses_ipv4(self, _):
        self.assertEqual(self.harness.charm.api_port(), 17070)

    @patch("builtins.open", new_callable=mock_open, read_data=runtime_conf_ipv6)
    def test_apiaddresses_ipv6(self, _):
        self.assertEqual(self.harness.charm.api_port(), 17070)

    @patch("builtins.open", new_callable=mock_open, read_data=runtime_conf)
    @patch("configchangesocket.ConfigChangeSocketClient.get_controller_agent_id")
    @patch("ops.model.Model.get_binding")
    @patch("configchangesocket.ConfigChangeSocketClient.reload_config")
    def test_dbcluster_relation_changed_single_addr(
        self, mock_reload_config, mock_get_binding, mock_get_agent_id, *__
    ):
        harness = self.harness
        mock_get_binding.return_value = MockBinding(["192.168.1.17"])

        # This unit's agent ID happens to correspond with the unit ID.
        mock_get_agent_id.return_value = "0"

        harness.set_leader()
        harness.charm._stored.tracing_status_error = None
        harness.charm._stored.workload_tracing_status_error = None

        # Have another unit enter the relation.
        # Its bind address should end up in the application data bindings list.
        # Note that the agent ID does not correspond with the unit's ID
        relation_id = harness.add_relation("dbcluster", harness.charm.app.name)
        harness.add_relation_unit(relation_id, f"{APP_NAME}/1")
        self.harness.update_relation_data(
            relation_id,
            f"{APP_NAME}/1",
            {
                "db-bind-address": "192.168.1.100",
                "agent-id": "9",
            },
        )

        mock_reload_config.assert_called_once()

        unit_data = harness.get_relation_data(relation_id, f"{APP_NAME}/0")
        self.assertEqual(unit_data["db-bind-address"], "192.168.1.17")
        self.assertEqual(unit_data["agent-id"], "0")

        app_data = harness.get_relation_data(relation_id, APP_NAME)
        exp = {"0": "192.168.1.17", "9": "192.168.1.100"}
        self.assertEqual(json.loads(app_data["db-bind-addresses"]), exp)

        harness.evaluate_status()
        self.assertIsInstance(harness.charm.unit.status, ActiveStatus)

    @patch("builtins.open", new_callable=mock_open, read_data=runtime_conf)
    @patch("configchangesocket.ConfigChangeSocketClient.get_controller_agent_id")
    @patch("ops.model.Model.get_binding")
    @patch("configchangesocket.ConfigChangeSocketClient.reload_config")
    def test_dbcluster_relation_changed_multi_addr_error(
        self, mock_reload_config, mock_get_binding, mock_get_agent_id, *_
    ):
        harness = self.harness
        mock_get_binding.return_value = MockBinding(["192.168.1.17", "192.168.1.18"])
        mock_get_agent_id.return_value = "0"

        relation_id = harness.add_relation("dbcluster", harness.charm.app.name)
        harness.add_relation_unit(relation_id, f"{APP_NAME}/1")

        self.harness.update_relation_data(
            relation_id, f"{APP_NAME}/1", {"db-bind-address": "192.168.1.100"}
        )

        harness.evaluate_status()
        self.assertIsInstance(harness.charm.unit.status, BlockedStatus)
        mock_reload_config.assert_called_once()

    @patch("builtins.open", new_callable=mock_open, read_data=runtime_conf)
    @patch("configchangesocket.ConfigChangeSocketClient.get_controller_agent_id")
    @patch("ops.model.Model.get_binding")
    @patch("configchangesocket.ConfigChangeSocketClient.reload_config")
    def test_dbcluster_relation_changed_before_workload_start_defers_bind_publication(
        self, mock_reload_config, mock_get_binding, mock_get_agent_id, _open
    ):
        # A joining unit's controller workload is not started yet, so
        # its config-change socket does not exist. The relation-changed
        # hook must run to completion: the bind publication defers and the
        # configuration file update still applies without a reload request.
        harness = self.harness
        mock_get_binding.return_value = MockBinding(["192.168.1.17"])

        relation_id = harness.add_relation("dbcluster", harness.charm.app.name)
        harness.add_relation_unit(relation_id, f"{APP_NAME}/1")
        absent_socket = SocketConnectionError(
            FileNotFoundError(errno.ENOENT, "No such file or directory")
        )
        mock_get_agent_id.side_effect = absent_socket
        mock_reload_config.side_effect = absent_socket

        harness.update_relation_data(
            relation_id,
            f"{APP_NAME}/1",
            {"db-bind-address": "192.168.1.100", "agent-id": "9"},
        )

        unit_data = harness.get_relation_data(relation_id, f"{APP_NAME}/0")
        self.assertNotIn("db-bind-address", unit_data)
        self.assertNotIn("agent-id", unit_data)
        # The config file write ran; only the reload request was
        # skipped, because no workload is listening to serve it.
        self.assertEqual(mock_reload_config.call_count, 1)
        self.assertEqual(harness.charm._stored.all_bind_addresses, {})

    def test_machine_dbcluster_change_reconciles_ha_before_workload_start(self):
        absent_socket = SocketConnectionError(
            FileNotFoundError(errno.ENOENT, "No such file or directory")
        )
        with (
            patch("builtins.open", mock_open(read_data=runtime_conf)),
            patch("ops.model.Model.get_binding", return_value=MockBinding(["192.168.1.17"])),
            patch(
                "configchangesocket.ConfigChangeSocketClient.get_controller_agent_id",
                side_effect=absent_socket,
            ),
            patch(
                "configchangesocket.ConfigChangeSocketClient.reload_config",
                side_effect=absent_socket,
            ) as reload_config,
            patch.object(MachinesControllerCharm, "_reconcile_local_runtime_info") as local,
            patch.object(MachinesControllerCharm, "_reconcile_leader_ha_bootstrap_info") as leader,
        ):
            harness = Harness(MachinesControllerCharm, meta=CHARM_META, config=CHARM_CONFIG)
            self.addCleanup(harness.cleanup)
            harness.begin()
            relation_id = harness.add_relation("dbcluster", APP_NAME)
            harness.add_relation_unit(relation_id, f"{APP_NAME}/1")
            local.reset_mock()
            leader.reset_mock()
            reload_config.reset_mock()

            harness.update_relation_data(
                relation_id,
                f"{APP_NAME}/1",
                {"db-bind-address": "192.168.1.100", "agent-id": "9"},
            )

            relation = harness.model.get_relation("dbcluster", relation_id)
            leader.assert_called_once_with(relation)
            local.assert_called_once_with(relation)
            reload_config.assert_called_once()
            self.assertNotIn("db-bind-address", relation.data[harness.charm.unit])

    @patch("configchangesocket.ConfigChangeSocketClient.get_controller_agent_id")
    @patch("ops.model.Model.get_binding")
    def test_dbcluster_relation_changed_stale_config_socket_fails(
        self, mock_get_binding, mock_get_agent_id
    ):
        # A socket that exists but refuses connections is a real error
        # for a unit whose workload should be running: the hook must
        # fail and Juju's retry is the convergence mechanism.
        harness = self.harness
        mock_get_binding.return_value = MockBinding(["192.168.1.17"])

        relation_id = harness.add_relation("dbcluster", harness.charm.app.name)
        harness.add_relation_unit(relation_id, f"{APP_NAME}/1")
        mock_get_agent_id.side_effect = SocketConnectionError(
            ConnectionRefusedError(errno.ECONNREFUSED, "Connection refused")
        )

        with self.assertRaises(SocketConnectionError):
            harness.update_relation_data(
                relation_id, f"{APP_NAME}/1", {"db-bind-address": "192.168.1.100"}
            )

    @patch.object(JujuControllerCharm, "_update_bind_addresses")
    @patch.object(MachinesControllerCharm, "_reconcile_local_runtime_info")
    @patch.object(MachinesControllerCharm, "_reconcile_leader_ha_bootstrap_info")
    def test_dbcluster_relation_changed_invokes_ha_reconcilers(
        self, leader_reconcile, local_reconcile, _update_bind
    ):
        # relation-changed is a retry trigger for both HA reconcilers:
        # after an incomplete join, the event must re-run the leader
        # bootstrap-info reconciliation and the local runtime staging
        # with the changed relation.
        harness = Harness(MachinesControllerCharm, meta=CHARM_META, config=CHARM_CONFIG)
        self.addCleanup(harness.cleanup)
        harness.begin()
        calls = Mock()
        calls.attach_mock(_update_bind, "topology")
        calls.attach_mock(leader_reconcile, "leader")
        calls.attach_mock(local_reconcile, "local")
        relation_id = harness.add_relation("dbcluster", harness.charm.app.name)
        harness.add_relation_unit(relation_id, f"{APP_NAME}/1")
        calls.reset_mock()

        harness.update_relation_data(
            relation_id, f"{APP_NAME}/1", {"db-bind-address": "192.168.1.100"}
        )

        leader_reconcile.assert_called_once()
        local_reconcile.assert_called_once()
        relation = leader_reconcile.call_args.args[0]
        self.assertIs(relation, local_reconcile.call_args.args[0])
        self.assertEqual(relation.name, "dbcluster")
        self.assertEqual(
            calls.mock_calls,
            [mock_call.topology(relation), mock_call.leader(relation), mock_call.local(relation)],
        )

    def test_machine_leader_reconciles_ha_before_shared_leader_work(self):
        with (
            patch.object(MachinesControllerCharm, "_reconcile_leader_ha_bootstrap_info") as leader,
            patch.object(MachinesControllerCharm, "_reconcile_local_runtime_info") as local,
            patch.object(JujuControllerCharm, "_update_bind_addresses"),
            patch.object(JujuControllerCharm, "_update_charm_tracing_config") as tracing,
            patch.object(JujuControllerCharm, "_update_workload_tracing_config") as workload,
            patch.object(JujuControllerCharm, "_reconcile_loki_endpoint") as loki,
            patch.object(JujuControllerCharm, "_current_s3_config", return_value=None) as s3,
        ):
            harness = Harness(MachinesControllerCharm, meta=CHARM_META, config=CHARM_CONFIG)
            self.addCleanup(harness.cleanup)
            harness.begin()
            relation_id = harness.add_relation("dbcluster", APP_NAME)
            relation = harness.model.get_relation("dbcluster", relation_id)
            calls = Mock()
            for name, mock in (
                ("leader", leader),
                ("local", local),
                ("tracing", tracing),
                ("workload", workload),
                ("loki", loki),
                ("s3", s3),
            ):
                calls.attach_mock(mock, name)
            calls.reset_mock()

            harness.set_leader(True)

            self.assertEqual(
                calls.mock_calls,
                [
                    mock_call.leader(relation),
                    mock_call.local(relation),
                    mock_call.tracing(),
                    mock_call.workload(),
                    mock_call.loki(),
                    mock_call.s3(),
                ],
            )

    def test_machine_start_failure_does_not_run_shared_start(self):
        with patch.object(
            MachinesControllerCharm,
            "_reconcile_local_runtime_info",
            side_effect=HABootstrapInfoException("staging failed"),
        ):
            harness = Harness(MachinesControllerCharm, meta=CHARM_META, config=CHARM_CONFIG)
            self.addCleanup(harness.cleanup)
            harness.begin()
            harness.add_relation("dbcluster", APP_NAME)

            with self.assertRaisesRegex(HABootstrapInfoException, "staging failed"):
                harness.charm.on.start.emit()

            self.assertNotIsInstance(harness.charm.unit.status, ActiveStatus)

    @patch("builtins.open", new_callable=mock_open, read_data=runtime_conf)
    @patch("configchangesocket.ConfigChangeSocketClient.get_controller_agent_id")
    @patch("ops.model.Model.get_binding")
    @patch("configchangesocket.ConfigChangeSocketClient.reload_config")
    def test_config_reload_stale_socket_fails(
        self, mock_reload_config, mock_get_binding, mock_get_agent_id, _open
    ):
        # The publication succeeded, so the unit expects its workload to
        # be running; a refused reload request is a real error and must
        # fail the hook rather than pass silently.
        harness = self.harness
        mock_get_binding.return_value = MockBinding(["192.168.1.17"])
        mock_get_agent_id.return_value = "0"
        mock_reload_config.side_effect = SocketConnectionError(
            ConnectionRefusedError(errno.ECONNREFUSED, "Connection refused")
        )

        relation_id = harness.add_relation("dbcluster", harness.charm.app.name)
        harness.add_relation_unit(relation_id, f"{APP_NAME}/1")

        with self.assertRaises(SocketConnectionError):
            harness.update_relation_data(
                relation_id, f"{APP_NAME}/1", {"db-bind-address": "192.168.1.100"}
            )

    def test_config_socket_absent_discriminates_socket_errors(self):
        # Only a missing socket file means the workload is not started;
        # every other connection failure is a real error.
        absent = SocketConnectionError(
            FileNotFoundError(errno.ENOENT, "No such file or directory")
        )
        stale = SocketConnectionError(
            ConnectionRefusedError(errno.ECONNREFUSED, "Connection refused")
        )
        forbidden = SocketConnectionError(PermissionError(errno.EACCES, "Permission denied"))
        reasonless = SocketConnectionError("socket unavailable")
        charm = self.harness.charm
        self.assertTrue(charm._config_socket_absent(absent))
        for error, case in (
            (stale, "stale socket"),
            (forbidden, "forbidden socket"),
            (reasonless, "non-OSError reason"),
        ):
            with self.subTest(case=case):
                self.assertFalse(charm._config_socket_absent(error))

    @patch("configchangesocket.ConfigChangeSocketClient.get_controller_agent_id")
    @patch("builtins.open", new_callable=mock_open)
    @patch("ops.model.Model.get_binding")
    @patch("configchangesocket.ConfigChangeSocketClient.reload_config")
    def test_dbcluster_relation_changed_write_file(
        self, mock_reload_config, mock_get_binding, mock_open, mock_get_agent_id
    ):

        harness = self.harness
        mock_get_binding.return_value = MockBinding(["192.168.1.17"])

        mock_get_agent_id.return_value = "0"

        relation_id = harness.add_relation("dbcluster", harness.charm.app.name)
        harness.add_relation_unit(relation_id, f"{APP_NAME}/1")
        bound = {f"{APP_NAME}/0": "192.168.1.17", f"{APP_NAME}/1": "192.168.1.100"}
        self.harness.update_relation_data(
            relation_id, harness.charm.app.name, {"db-bind-addresses": json.dumps(bound)}
        )

        file_path = os.path.join(
            FixedPathControllerCharm._data_dir(),
            "controller.conf",
        )
        self.assertEqual(mock_open.call_count, 2)

        # First call to read out the YAML
        first_open_args, _ = mock_open.call_args_list[0]
        self.assertEqual(first_open_args, (file_path,))

        # Second call to write the updated YAML.
        second_open_args, _ = mock_open.call_args_list[1]
        self.assertEqual(second_open_args, (file_path, "w"))

        # yaml.dump appears to write the the file incrementally,
        # so we need to hoover up the call args to reconstruct.
        written = ""
        for args in mock_open().write.call_args_list:
            written += args[0][0]

        self.assertEqual(yaml.safe_load(written), {"db-bind-addresses": bound})

        # The last thing we should have done is send a reload request via the
        # socket..
        mock_reload_config.assert_called_once()

    @patch("builtins.open", new_callable=mock_open, read_data=runtime_conf)
    @patch("configchangesocket.ConfigChangeSocketClient.get_controller_agent_id")
    @patch("ops.model.Model.get_binding")
    @patch("configchangesocket.ConfigChangeSocketClient.reload_config")
    def test_dbcluster_relation_departed(
        self, mock_reload_config, mock_get_binding, mock_get_agent_id, *__
    ):
        harness = self.harness
        mock_get_binding.return_value = MockBinding(["192.168.1.17"])

        # This unit's agent ID happens to correspond with the unit ID.
        mock_get_agent_id.return_value = "0"

        harness.set_leader()
        harness.charm._stored.tracing_status_error = None
        harness.charm._stored.workload_tracing_status_error = None

        # Have another unit enter the relation.
        relation_id = harness.add_relation("dbcluster", harness.charm.app.name)
        harness.add_relation_unit(relation_id, f"{APP_NAME}/1")
        self.harness.update_relation_data(
            relation_id,
            f"{APP_NAME}/1",
            {
                "db-bind-address": "192.168.1.100",
                "agent-id": "9",
            },
        )

        # Assert that the second units agent bind address is in the data bag.
        app_data = harness.get_relation_data(relation_id, APP_NAME)
        exp = {"0": "192.168.1.17", "9": "192.168.1.100"}
        self.assertEqual(json.loads(app_data["db-bind-addresses"]), exp)

        # Remove the second unit.
        harness.remove_relation_unit(relation_id, f"{APP_NAME}/1")

        # Assert that the second unit's address is gone from the data bag.
        app_data = harness.get_relation_data(relation_id, APP_NAME)
        exp = {"0": "192.168.1.17"}
        self.assertEqual(json.loads(app_data["db-bind-addresses"]), exp)

        harness.evaluate_status()
        self.assertIsInstance(harness.charm.unit.status, ActiveStatus)

    @patch("controlsocket.ControlSocketClient.add_s3_config")
    def test_s3_relation_credentials_changed(self, mock_add_s3_config):
        harness = self.harness
        harness.set_leader(True)
        harness.charm._stored.tracing_status_error = None
        harness.charm._stored.workload_tracing_status_error = None

        relation_id = harness.add_relation("s3-backend", "s3-integrator")
        harness.add_relation_unit(relation_id, "s3-integrator/0")

        harness.update_relation_data(
            relation_id,
            "s3-integrator",
            {
                "access-key": "ak",
                "secret-key": "sk",
                "bucket": "test-bucket",
                "region": "us-east-1",
                "endpoint": "https://s3.example",
            },
        )

        expected_credentials = {
            "access_key": "ak",
            "secret_key": "sk",
            "bucket": "test-bucket",
            "region": "us-east-1",
            "endpoint": "https://s3.example",
        }
        mock_add_s3_config.assert_called_once_with(expected_credentials)
        with patch.object(harness.charm, "api_port", return_value=17070):
            harness.evaluate_status()
        self.assertIsInstance(harness.charm.unit.status, MaintenanceStatus)

    @patch("controlsocket.ControlSocketClient.add_s3_config")
    def test_s3_status_pending_clears_after_collect(self, mock_add_s3_config):
        harness = self.harness
        harness.set_leader(True)
        harness.charm._stored.tracing_status_error = None
        harness.charm._stored.workload_tracing_status_error = None

        relation_id = harness.add_relation("s3-backend", "s3-integrator")
        harness.add_relation_unit(relation_id, "s3-integrator/0")

        harness.update_relation_data(
            relation_id,
            "s3-integrator",
            {
                "access-key": "ak",
                "secret-key": "sk",
                "bucket": "test-bucket",
                "region": "us-east-1",
            },
        )
        mock_add_s3_config.assert_called_once_with({
            "access_key": "ak",
            "secret_key": "sk",
            "bucket": "test-bucket",
            "region": "us-east-1",
            "endpoint": None,
        })

        with patch.object(harness.charm, "api_port", return_value=17070):
            harness.evaluate_status()
        self.assertIsInstance(harness.charm.unit.status, MaintenanceStatus)

        with patch.object(harness.charm, "api_port", return_value=17070):
            harness.evaluate_status()
        self.assertIsInstance(harness.charm.unit.status, ActiveStatus)

    @patch("controlsocket.ControlSocketClient.add_s3_config")
    def test_s3_relation_credentials_changed_failure_succeeds_on_retry(self, mock_add):
        harness = self.harness
        harness.set_leader(True)
        harness.charm._stored.tracing_status_error = None
        harness.charm._stored.workload_tracing_status_error = None
        mock_add.side_effect = [RuntimeError("boom"), None]

        relation_id = harness.add_relation("s3-backend", "s3-integrator")
        harness.add_relation_unit(relation_id, "s3-integrator/0")

        relation_data = {
            "access-key": "ak",
            "secret-key": "sk",
            "bucket": "test-bucket",
        }
        with self.assertRaisesRegex(RuntimeError, "boom"):
            harness.update_relation_data(relation_id, "s3-integrator", relation_data)

        relation_data["access-key"] = "ak2"
        harness.update_relation_data(relation_id, "s3-integrator", relation_data)
        self.assertEqual(mock_add.call_count, 2)

    @patch("controlsocket.ControlSocketClient.add_s3_config")
    def test_s3_relation_credentials_changed_without_region(self, mock_add_s3_config):
        harness = self.harness
        harness.set_leader(True)

        relation_id = harness.add_relation("s3-backend", "s3-integrator")
        harness.add_relation_unit(relation_id, "s3-integrator/0")

        harness.update_relation_data(
            relation_id,
            "s3-integrator",
            {
                "access-key": "ak",
                "secret-key": "sk",
                "bucket": "test-bucket",
            },
        )

        mock_add_s3_config.assert_called_once_with({
            "access_key": "ak",
            "secret_key": "sk",
            "bucket": "test-bucket",
            "region": None,
            "endpoint": None,
        })

    @patch("controlsocket.ControlSocketClient.add_s3_config")
    def test_s3_relation_credentials_changed_non_leader_no_set(self, mock_add_s3_config):
        harness = self.harness
        harness.set_leader(False)

        relation_id = harness.add_relation("s3-backend", "s3-integrator")
        harness.add_relation_unit(relation_id, "s3-integrator/0")

        harness.update_relation_data(
            relation_id,
            "s3-integrator",
            {"access-key": "ak", "secret-key": "sk", "bucket": "test-bucket"},
        )

        mock_add_s3_config.assert_not_called()

    @patch("controlsocket.ControlSocketClient.add_s3_config")
    def test_s3_relation_credentials_replayed_on_leader_elected(self, mock_add_s3_config):
        harness = self.harness

        relation_id = harness.add_relation("s3-backend", "s3-integrator")
        harness.add_relation_unit(relation_id, "s3-integrator/0")

        harness.update_relation_data(
            relation_id,
            "s3-integrator",
            {
                "access-key": "ak",
                "secret-key": "sk",
                "bucket": "test-bucket",
                "region": "us-east-1",
                "endpoint": "https://s3.example",
            },
        )
        expected_credentials = {
            "access_key": "ak",
            "secret_key": "sk",
            "bucket": "test-bucket",
            "region": "us-east-1",
            "endpoint": "https://s3.example",
        }
        mock_add_s3_config.assert_not_called()

        harness.set_leader(True)

        mock_add_s3_config.assert_called_once_with(expected_credentials)

    @patch("controlsocket.ControlSocketClient.add_s3_config")
    def test_s3_relation_credentials_replayed_without_optional_config(self, mock_add_s3_config):
        harness = self.harness

        relation_id = harness.add_relation("s3-backend", "s3-integrator")
        harness.add_relation_unit(relation_id, "s3-integrator/0")

        harness.update_relation_data(
            relation_id,
            "s3-integrator",
            {
                "access-key": "ak",
                "secret-key": "sk",
            },
        )

        harness.set_leader(True)

        mock_add_s3_config.assert_called_once_with({
            "access_key": "ak",
            "secret_key": "sk",
            "bucket": None,
            "region": None,
            "endpoint": None,
        })

    @patch("controlsocket.ControlSocketClient.add_s3_config")
    def test_s3_relation_replay_failure_succeeds_on_retry(self, mock_add):
        harness = self.harness
        mock_add.side_effect = [RuntimeError("boom"), None]

        relation_id = harness.add_relation("s3-backend", "s3-integrator")
        harness.add_relation_unit(relation_id, "s3-integrator/0")
        harness.update_relation_data(
            relation_id,
            "s3-integrator",
            {"access-key": "ak", "secret-key": "sk", "bucket": "test-bucket"},
        )

        with self.assertRaisesRegex(RuntimeError, "boom"):
            harness.set_leader(True)

        harness.charm.on.leader_elected.emit()
        self.assertEqual(mock_add.call_count, 2)

    @patch("controlsocket.ControlSocketClient.add_s3_config")
    def test_s3_relation_credentials_updated(self, mock_add_s3_config):
        harness = self.harness
        harness.set_leader(True)
        harness.charm._stored.tracing_status_error = None
        harness.charm._stored.workload_tracing_status_error = None

        relation_id = harness.add_relation("s3-backend", "s3-integrator")
        harness.add_relation_unit(relation_id, "s3-integrator/0")

        harness.update_relation_data(
            relation_id,
            "s3-integrator",
            {
                "access-key": "ak",
                "secret-key": "sk",
                "bucket": "test-bucket",
                "region": "us-east-1",
            },
        )

        harness.update_relation_data(
            relation_id,
            "s3-integrator",
            {
                "access-key": "ak2",
                "secret-key": "sk2",
                "bucket": "test-bucket",
                "region": "us-west-2",
            },
        )
        mock_add_s3_config.assert_called_with({
            "access_key": "ak2",
            "secret_key": "sk2",
            "bucket": "test-bucket",
            "region": "us-west-2",
            "endpoint": None,
        })
        with patch.object(harness.charm, "api_port", return_value=17070):
            harness.evaluate_status()
        self.assertIsInstance(harness.charm.unit.status, MaintenanceStatus)

    def test_s3_relation_sets_bucket_on_join(self):
        harness = self.harness
        harness.set_leader(True)

        relation_id = harness.add_relation("s3-backend", "s3-integrator")
        harness.add_relation_unit(relation_id, "s3-integrator/0")

        # Bucket is auto-set by the S3Requirer when bucket_name is not provided.
        data = harness.get_relation_data(relation_id, harness.charm.app.name)
        self.assertEqual(data["bucket"], f"relation-{relation_id}")

    @patch("controlsocket.ControlSocketClient.remove_s3_config")
    @patch("controlsocket.ControlSocketClient.add_s3_config")
    def test_s3_relation_credentials_gone(self, mock_add_s3_config, mock_remove_s3_config):
        harness = self.harness
        harness.set_leader(True)

        relation_id = harness.add_relation("s3-backend", "s3-integrator")
        harness.add_relation_unit(relation_id, "s3-integrator/0")

        harness.update_relation_data(
            relation_id,
            "s3-integrator",
            {"access-key": "ak", "secret-key": "sk"},
        )

        harness.remove_relation(relation_id)
        mock_add_s3_config.assert_called_once_with({
            "access_key": "ak",
            "secret_key": "sk",
            "bucket": None,
            "region": None,
            "endpoint": None,
        })
        mock_remove_s3_config.assert_called_once_with()

    @patch("controlsocket.ControlSocketClient.remove_s3_config")
    def test_s3_relation_credentials_gone_non_leader(self, mock_remove_s3_config):
        harness = self.harness
        harness.set_leader(False)

        relation_id = harness.add_relation("s3-backend", "s3-integrator")
        harness.add_relation_unit(relation_id, "s3-integrator/0")

        harness.update_relation_data(
            relation_id,
            "s3-integrator",
            {"access-key": "ak", "secret-key": "sk"},
        )
        harness.remove_relation(relation_id)

        mock_remove_s3_config.assert_not_called()

    @patch("controlsocket.ControlSocketClient.remove_s3_config")
    @patch("controlsocket.ControlSocketClient.add_s3_config")
    def test_s3_relation_credentials_gone_failure_succeeds_on_retry(self, _mock_add, mock_remove):
        harness = self.harness
        harness.set_leader(True)
        harness.charm._stored.tracing_status_error = None
        harness.charm._stored.workload_tracing_status_error = None
        mock_remove.side_effect = [RuntimeError("boom"), None]

        relation_id = harness.add_relation("s3-backend", "s3-integrator")
        harness.add_relation_unit(relation_id, "s3-integrator/0")

        harness.update_relation_data(
            relation_id,
            "s3-integrator",
            {"access-key": "ak", "secret-key": "sk"},
        )

        with self.assertRaisesRegex(RuntimeError, "boom"):
            harness.remove_relation(relation_id)

        harness.charm._on_s3_credentials_gone(None)
        self.assertEqual(mock_remove.call_count, 2)

    @patch("controlsocket.ControlSocketClient.set_loki_endpoint")
    def test_loki_push_api_endpoint_joined(self, mock_set_loki_endpoint):
        harness = self.harness
        harness.set_leader(True)

        relation_id = harness.add_relation("loki-push-api", "loki")
        harness.add_relation_unit(relation_id, "loki/0")

        harness.update_relation_data(
            relation_id,
            "loki/0",
            {"endpoint": json.dumps({"url": "http://loki:3100/loki/api/v1/push"})},
        )

        mock_set_loki_endpoint.assert_called_once_with({
            "url": "http://loki:3100/loki/api/v1/push",
            "ca_cert": None,
            "insecure_skip_verify": False,
            "org_id": "",
        })
        self.assertIsInstance(harness.charm.unit.status, MaintenanceStatus)
        self.assertIn("applying loki endpoint", harness.charm.unit.status.message)

    @patch("controlsocket.ControlSocketClient.set_loki_endpoint")
    def test_loki_push_api_endpoint_joined_non_leader_no_set(self, mock_set_loki_endpoint):
        harness = self.harness
        harness.set_leader(False)

        relation_id = harness.add_relation("loki-push-api", "loki")
        harness.add_relation_unit(relation_id, "loki/0")

        harness.update_relation_data(
            relation_id,
            "loki/0",
            {"endpoint": json.dumps({"url": "http://loki:3100/loki/api/v1/push"})},
        )

        mock_set_loki_endpoint.assert_not_called()

    @patch("controlsocket.ControlSocketClient.set_loki_endpoint")
    def test_loki_push_api_endpoint_replayed_on_leader_elected(self, mock_set_loki_endpoint):
        harness = self.harness
        harness.set_leader(False)

        relation_id = harness.add_relation("loki-push-api", "loki")
        harness.add_relation_unit(relation_id, "loki/0")
        harness.update_relation_data(
            relation_id,
            "loki/0",
            {"endpoint": json.dumps({"url": "http://loki:3100/loki/api/v1/push"})},
        )

        mock_set_loki_endpoint.assert_not_called()

        harness.set_leader(True)
        mock_set_loki_endpoint.assert_called_once_with({
            "url": "http://loki:3100/loki/api/v1/push",
            "ca_cert": None,
            "insecure_skip_verify": False,
            "org_id": "",
        })

    @patch("controlsocket.ControlSocketClient.remove_loki_endpoint")
    @patch("controlsocket.ControlSocketClient.set_loki_endpoint")
    def test_loki_push_api_endpoint_cleared_on_leader_elected_without_relations(
        self, mock_set_loki_endpoint, mock_remove_loki_endpoint
    ):
        harness = self.harness
        harness.set_leader(True)

        relation_id = harness.add_relation("loki-push-api", "loki")
        harness.add_relation_unit(relation_id, "loki/0")
        harness.update_relation_data(
            relation_id,
            "loki/0",
            {"endpoint": json.dumps({"url": "http://loki:3100/loki/api/v1/push"})},
        )
        mock_set_loki_endpoint.assert_called_once_with({
            "url": "http://loki:3100/loki/api/v1/push",
            "ca_cert": None,
            "insecure_skip_verify": False,
            "org_id": "",
        })

        mock_remove_loki_endpoint.reset_mock()
        harness.set_leader(False)
        harness.remove_relation(relation_id)
        mock_remove_loki_endpoint.assert_not_called()

        mock_set_loki_endpoint.reset_mock()
        harness.set_leader(True)

        mock_set_loki_endpoint.assert_not_called()
        mock_remove_loki_endpoint.assert_called_once_with()

    @patch("controlsocket.ControlSocketClient.set_loki_endpoint")
    def test_loki_push_api_endpoint_joined_no_endpoints(self, mock_set_loki_endpoint):
        harness = self.harness
        harness.set_leader(True)

        relation_id = harness.add_relation("loki-push-api", "loki")
        harness.add_relation_unit(relation_id, "loki/0")

        # Don't set any endpoint data on the relation unit.
        harness.update_relation_data(relation_id, "loki/0", {})

        mock_set_loki_endpoint.assert_not_called()

    @patch("controlsocket.ControlSocketClient.set_loki_endpoint")
    def test_loki_push_api_https_endpoint_waits_for_ca_cert(self, mock_set_loki_endpoint):
        harness = self.harness
        harness.set_leader(True)

        relation_id = harness.add_relation("loki-push-api", "loki")
        harness.add_relation_unit(relation_id, "loki/0")

        harness.update_relation_data(
            relation_id,
            "loki/0",
            {"endpoint": json.dumps({"url": "https://loki:3100/loki/api/v1/push"})},
        )

        mock_set_loki_endpoint.assert_not_called()
        self.assertIsInstance(harness.charm.unit.status, BlockedStatus)
        self.assertIn(
            "loki endpoint requires a CA cert, but none is available",
            harness.charm.unit.status.message,
        )

    @patch("controlsocket.ControlSocketClient.set_loki_endpoint")
    def test_loki_push_api_grpcs_endpoint_waits_for_ca_cert(self, mock_set_loki_endpoint):
        harness = self.harness
        harness.set_leader(True)

        relation_id = harness.add_relation("loki-push-api", "loki")
        harness.add_relation_unit(relation_id, "loki/0")

        harness.update_relation_data(
            relation_id,
            "loki/0",
            {"endpoint": json.dumps({"url": "grpcs://loki:9096"})},
        )

        mock_set_loki_endpoint.assert_not_called()
        self.assertIsInstance(harness.charm.unit.status, BlockedStatus)
        self.assertIn(
            "loki endpoint requires a CA cert, but none is available",
            harness.charm.unit.status.message,
        )

    @patch("builtins.open", new_callable=mock_open, read_data=runtime_conf)
    @patch("controlsocket.ControlSocketClient.set_loki_endpoint")
    def test_loki_push_api_https_endpoint_applies_when_ca_cert_arrives(
        self, mock_set_loki_endpoint, *_
    ):
        harness = self.harness
        harness.set_leader(True)

        relation_id = harness.add_relation("loki-push-api", "loki")
        harness.add_relation_unit(relation_id, "loki/0")
        harness.update_relation_data(
            relation_id,
            "loki/0",
            {"endpoint": json.dumps({"url": "https://loki:3100/loki/api/v1/push"})},
        )
        mock_set_loki_endpoint.assert_not_called()

        cert_relation_id = harness.add_relation("loki-push-api-ca-cert", "cert-provider")
        harness.add_relation_unit(cert_relation_id, "cert-provider/0")

        cert = "-----BEGIN CERTIFICATE-----\na\n-----END CERTIFICATE-----"
        harness.update_relation_data(
            cert_relation_id,
            "cert-provider",
            certificate_provider_data({cert}),
        )

        mock_set_loki_endpoint.assert_called_once_with({
            "url": "https://loki:3100/loki/api/v1/push",
            "ca_cert": cert,
            "insecure_skip_verify": False,
            "org_id": "",
        })
        self.assertIsInstance(harness.charm.unit.status, MaintenanceStatus)
        self.assertIn("applying loki endpoint", harness.charm.unit.status.message)

    @patch("controlsocket.ControlSocketClient.set_loki_endpoint")
    def test_loki_push_api_https_endpoint_applies_with_insecure_skip_verify(
        self, mock_set_loki_endpoint
    ):
        harness = self.harness
        harness.set_leader(True)
        harness.update_config({"loki-insecure-skip-verify": True})
        mock_set_loki_endpoint.reset_mock()

        relation_id = harness.add_relation("loki-push-api", "loki")
        harness.add_relation_unit(relation_id, "loki/0")

        harness.update_relation_data(
            relation_id,
            "loki/0",
            {"endpoint": json.dumps({"url": "https://loki:3100/loki/api/v1/push"})},
        )

        mock_set_loki_endpoint.assert_called_once_with({
            "url": "https://loki:3100/loki/api/v1/push",
            "ca_cert": None,
            "insecure_skip_verify": True,
            "org_id": "",
        })

    @patch("controlsocket.ControlSocketClient.set_loki_endpoint")
    def test_loki_push_api_endpoint_joined_uses_first_endpoint(self, mock_set_loki_endpoint):
        harness = self.harness
        harness.set_leader(True)

        relation_id = harness.add_relation("loki-push-api", "loki")
        harness.add_relation_unit(relation_id, "loki/0")
        harness.add_relation_unit(relation_id, "loki/1")

        harness.update_relation_data(
            relation_id,
            "loki/0",
            {"endpoint": json.dumps({"url": "http://loki-0:3100/loki/api/v1/push"})},
        )
        harness.update_relation_data(
            relation_id,
            "loki/1",
            {"endpoint": json.dumps({"url": "http://loki-1:3100/loki/api/v1/push"})},
        )

        # Only one endpoint URL should be sent (the first from the deduplicated list).
        last_call_args = mock_set_loki_endpoint.call_args[0][0]
        self.assertIn(
            last_call_args["url"],
            [
                "http://loki-0:3100/loki/api/v1/push",
                "http://loki-1:3100/loki/api/v1/push",
            ],
        )

    @patch("controlsocket.ControlSocketClient.set_loki_endpoint")
    def test_loki_push_api_endpoint_joined_failure_succeeds_on_retry(self, mock_set):
        harness = self.harness
        harness.set_leader(True)
        mock_set.side_effect = [RuntimeError("boom"), None]

        relation_id = harness.add_relation("loki-push-api", "loki")
        harness.add_relation_unit(relation_id, "loki/0")

        relation_data = {"endpoint": json.dumps({"url": "http://loki:3100/loki/api/v1/push"})}
        with self.assertRaisesRegex(RuntimeError, "boom"):
            harness.update_relation_data(relation_id, "loki/0", relation_data)

        relation_data["endpoint"] = json.dumps({"url": "http://loki:3101/loki/api/v1/push"})
        harness.update_relation_data(relation_id, "loki/0", relation_data)
        self.assertEqual(mock_set.call_count, 2)

    @patch("controlsocket.ControlSocketClient.remove_loki_endpoint")
    @patch("controlsocket.ControlSocketClient.set_loki_endpoint")
    def test_loki_push_api_endpoint_departed(self, _mock_set, mock_remove_loki_endpoint):
        harness = self.harness
        harness.set_leader(True)

        relation_id = harness.add_relation("loki-push-api", "loki")
        harness.add_relation_unit(relation_id, "loki/0")

        harness.update_relation_data(
            relation_id,
            "loki/0",
            {"endpoint": json.dumps({"url": "http://loki:3100/loki/api/v1/push"})},
        )

        harness.remove_relation(relation_id)
        self.assertGreaterEqual(mock_remove_loki_endpoint.call_count, 1)

    @patch("controlsocket.ControlSocketClient.remove_loki_endpoint")
    def test_loki_push_api_endpoint_departed_non_leader(self, mock_remove_loki_endpoint):
        harness = self.harness
        harness.set_leader(False)

        relation_id = harness.add_relation("loki-push-api", "loki")
        harness.add_relation_unit(relation_id, "loki/0")

        harness.remove_relation(relation_id)
        mock_remove_loki_endpoint.assert_not_called()

    @patch("controlsocket.ControlSocketClient.remove_loki_endpoint")
    @patch("controlsocket.ControlSocketClient.set_loki_endpoint")
    def test_loki_push_api_endpoint_departed_failure_succeeds_on_retry(
        self, _mock_set, mock_remove
    ):
        harness = self.harness
        harness.set_leader(True)
        mock_remove.side_effect = [RuntimeError("boom"), None]

        relation_id = harness.add_relation("loki-push-api", "loki")
        harness.add_relation_unit(relation_id, "loki/0")

        harness.update_relation_data(
            relation_id,
            "loki/0",
            {"endpoint": json.dumps({"url": "http://loki:3100/loki/api/v1/push"})},
        )

        with self.assertRaisesRegex(RuntimeError, "boom"):
            harness.remove_relation(relation_id)

        harness.charm._on_loki_push_api_endpoint_departed(None)
        self.assertEqual(mock_remove.call_count, 2)

    @patch(
        "controlsocket.ControlSocketClient.remove_loki_endpoint",
        side_effect=APIError(
            {"error": "loki endpoint not found"}, 404, "", "loki endpoint not found"
        ),
    )
    @patch("controlsocket.ControlSocketClient.set_loki_endpoint")
    def test_loki_push_api_endpoint_departed_404_is_ignored(self, _mock_set, _mock_remove):
        harness = self.harness
        harness.set_leader(True)

        relation_id = harness.add_relation("loki-push-api", "loki")
        harness.add_relation_unit(relation_id, "loki/0")

        harness.update_relation_data(
            relation_id,
            "loki/0",
            {"endpoint": json.dumps({"url": "http://loki:3100/loki/api/v1/push"})},
        )

        harness.remove_relation(relation_id)

        self.assertIsNone(harness.charm._stored.loki_status_error)

    @patch("controlsocket.ControlSocketClient.set_loki_endpoint")
    def test_loki_push_api_endpoint_updated(self, mock_set_loki_endpoint):
        harness = self.harness
        harness.set_leader(True)

        relation_id = harness.add_relation("loki-push-api", "loki")
        harness.add_relation_unit(relation_id, "loki/0")

        harness.update_relation_data(
            relation_id,
            "loki/0",
            {"endpoint": json.dumps({"url": "http://loki:3100/loki/api/v1/push"})},
        )

        mock_set_loki_endpoint.assert_called_with({
            "url": "http://loki:3100/loki/api/v1/push",
            "ca_cert": None,
            "insecure_skip_verify": False,
            "org_id": "",
        })

        # Update the endpoint URL.
        harness.update_relation_data(
            relation_id,
            "loki/0",
            {"endpoint": json.dumps({"url": "http://loki-new:3100/loki/api/v1/push"})},
        )

        mock_set_loki_endpoint.assert_called_with({
            "url": "http://loki-new:3100/loki/api/v1/push",
            "ca_cert": None,
            "insecure_skip_verify": False,
            "org_id": "",
        })
        self.assertEqual(mock_set_loki_endpoint.call_count, 2)

    @patch("builtins.open", new_callable=mock_open, read_data=runtime_conf)
    @patch("controlsocket.ControlSocketClient.set_loki_endpoint")
    def test_receive_loki_ca_cert_updates_loki_config(self, mock_set_loki_endpoint, *_):
        harness = self.harness
        harness.set_leader(True)

        relation_id = harness.add_relation("loki-push-api", "loki")
        harness.add_relation_unit(relation_id, "loki/0")
        harness.update_relation_data(
            relation_id,
            "loki/0",
            {"endpoint": json.dumps({"url": "http://loki:3100/loki/api/v1/push"})},
        )

        cert_relation_id = harness.add_relation("loki-push-api-ca-cert", "cert-provider")
        harness.add_relation_unit(cert_relation_id, "cert-provider/0")

        cert_a = "-----BEGIN CERTIFICATE-----\na\n-----END CERTIFICATE-----"
        cert_b = "-----BEGIN CERTIFICATE-----\nb\n-----END CERTIFICATE-----"
        mock_set_loki_endpoint.reset_mock()
        harness.update_relation_data(
            cert_relation_id,
            "cert-provider",
            certificate_provider_data({cert_b, cert_a}),
        )

        mock_set_loki_endpoint.assert_called_once_with({
            "url": "http://loki:3100/loki/api/v1/push",
            "ca_cert": "\n".join([cert_a, cert_b]),
            "insecure_skip_verify": False,
            "org_id": "",
        })

    @patch("controlsocket.ControlSocketClient.set_loki_endpoint")
    def test_receive_loki_ca_cert_update_ignores_empty_cert_list(self, mock_set_loki_endpoint):
        harness = self.harness

        event = type("Event", (), {"certificates": set(), "relation_id": 1})()
        harness.charm._on_receive_loki_ca_cert_updated(event)

        mock_set_loki_endpoint.assert_not_called()

    @patch("builtins.open", new_callable=mock_open, read_data=runtime_conf)
    @patch("controlsocket.ControlSocketClient.set_loki_endpoint")
    def test_receive_loki_ca_cert_removed_clears_loki_ca_cert(self, mock_set_loki_endpoint, *_):
        harness = self.harness
        harness.set_leader(True)

        endpoint_relation_id = harness.add_relation("loki-push-api", "loki")
        harness.add_relation_unit(endpoint_relation_id, "loki/0")
        harness.update_relation_data(
            endpoint_relation_id,
            "loki/0",
            {"endpoint": json.dumps({"url": "http://loki:3100/loki/api/v1/push"})},
        )

        cert_relation_id = harness.add_relation("loki-push-api-ca-cert", "cert-provider")
        harness.add_relation_unit(cert_relation_id, "cert-provider/0")

        cert = "-----BEGIN CERTIFICATE-----\na\n-----END CERTIFICATE-----"
        mock_set_loki_endpoint.reset_mock()
        harness.update_relation_data(
            cert_relation_id,
            "cert-provider",
            certificate_provider_data({cert}),
        )
        mock_set_loki_endpoint.assert_called_once_with({
            "url": "http://loki:3100/loki/api/v1/push",
            "ca_cert": cert,
            "insecure_skip_verify": False,
            "org_id": "",
        })

        harness.remove_relation(cert_relation_id)

        self.assertEqual(mock_set_loki_endpoint.call_count, 2)
        mock_set_loki_endpoint.assert_called_with({
            "url": "http://loki:3100/loki/api/v1/push",
            "ca_cert": None,
            "insecure_skip_verify": False,
            "org_id": "",
        })

    @patch("builtins.open", new_callable=mock_open, read_data=agent_conf)
    @patch("configchangesocket.ConfigChangeSocketClient.get_controller_agent_id")
    @patch("ops.model.Model.get_binding")
    @patch("configchangesocket.ConfigChangeSocketClient.reload_config")
    def test_dbcluster_relation_departed_ignores_departing_self(
        self, mock_reload_config, mock_get_binding, mock_get_agent_id, *__
    ):
        harness = self.harness
        mock_get_binding.return_value = MockBinding(["192.168.1.17"])
        mock_get_agent_id.return_value = "0"

        harness.set_leader()
        relation_id = harness.add_relation("dbcluster", harness.charm.app.name)
        harness.add_relation_unit(relation_id, f"{APP_NAME}/1")
        harness.update_relation_data(
            relation_id,
            f"{APP_NAME}/1",
            {
                "db-bind-address": "192.168.1.100",
                "agent-id": "9",
            },
        )

        app_data = harness.get_relation_data(relation_id, APP_NAME)
        expected = {"0": "192.168.1.17", "9": "192.168.1.100"}
        self.assertEqual(json.loads(app_data["db-bind-addresses"]), expected)

        mock_reload_config.reset_mock()
        event = Mock(
            relation=harness.model.get_relation("dbcluster", relation_id),
            departing_unit=harness.charm.unit,
        )
        harness.charm._on_dbcluster_relation_departed(event)

        app_data = harness.get_relation_data(relation_id, APP_NAME)
        self.assertEqual(json.loads(app_data["db-bind-addresses"]), expected)
        mock_reload_config.assert_not_called()

    @patch("builtins.open", new_callable=mock_open, read_data=agent_conf)
    @patch("configchangesocket.ConfigChangeSocketClient.get_controller_agent_id")
    @patch("ops.model.Model.get_binding")
    @patch("configchangesocket.ConfigChangeSocketClient.reload_config")
    def test_dbcluster_leader_elected_reconciles_bind_addresses(
        self, mock_reload_config, mock_get_binding, mock_get_agent_id, *__
    ):
        harness = self.harness
        mock_get_binding.return_value = MockBinding(["192.168.1.17"])
        mock_get_agent_id.return_value = "1"

        relation_id = harness.add_relation("dbcluster", harness.charm.app.name)
        harness.add_relation_unit(relation_id, f"{APP_NAME}/2")
        harness.update_relation_data(
            relation_id,
            f"{APP_NAME}/2",
            {
                "db-bind-address": "192.168.1.100",
                "agent-id": "2",
            },
        )
        stale = {
            "0": "192.168.1.16",
            "1": "192.168.1.17",
            "2": "192.168.1.100",
        }
        harness.update_relation_data(
            relation_id,
            harness.charm.app.name,
            {"db-bind-addresses": json.dumps(stale)},
        )

        app_data = harness.get_relation_data(relation_id, APP_NAME)
        self.assertEqual(json.loads(app_data["db-bind-addresses"]), stale)

        mock_reload_config.reset_mock()
        harness.set_leader()

        app_data = harness.get_relation_data(relation_id, APP_NAME)
        expected = {"1": "192.168.1.17", "2": "192.168.1.100"}
        self.assertEqual(json.loads(app_data["db-bind-addresses"]), expected)
        mock_reload_config.assert_called_once()


class MockNetwork:
    def __init__(self, addresses):
        self.ingress_addresses = [ipaddress.ip_address(addr) for addr in addresses]
        self.ingress_address = addresses[0]


class MockBinding:
    def __init__(self, addresses):
        self.network = MockNetwork(addresses)


class RecordingHandler(logging.Handler):
    """Capture formatted log records so tests can assert redaction."""

    def __init__(self, messages: list):
        super().__init__()
        self.messages = messages

    def emit(self, record):
        self.messages.append(self.format(record))


SHARED_PAYLOAD = {
    "shared-material-id": "sentinel-shared-material-id",
    "controller-uuid": "sentinel-controller-uuid",
    "controller-model-uuid": "sentinel-model-uuid",
    "ca-cert": "sentinel-ca-cert",
    "ca-private-key": "sentinel-ca-private-key",
    "controller-cert": "sentinel-controller-cert",
    "controller-private-key": "sentinel-controller-private-key",
}

JOIN_PAYLOAD = {
    "join-material-id": "sentinel-join-material-id",
    "unit-name": f"{APP_NAME}/1",
    "controller-id": "1",
    "controller-node-password": "sentinel-node-password",
    "shared-material-id": "sentinel-shared-material-id",
}

JOIN_INFO = {
    "controller-id": "1",
    "join-secret": "secret:sentinel-join-reference",
    "join-material-id": "sentinel-join-material-id",
    "phase": "admitted",
}


def begin_next_ha_hook(charm):
    """Model a new charm process; the legacy Harness reuses one instance."""
    charm._ha_prepared_units_this_hook.clear()
    charm._ha_shared_secret_created_this_hook = False


class TestHABootstrapInfoContract(unittest.TestCase):
    """Helper-level tests for the HA bootstrap-info contract."""

    def setUp(self):
        for method in (
            "set_charm_tracing_config",
            "set_workload_tracing_config",
            "set_loki_endpoint",
        ):
            patcher = patch(f"controlsocket.ControlSocketClient.{method}")
            patcher.start()
            self.addCleanup(patcher.stop)
        self.harness = Harness(MachinesControllerCharm, meta=CHARM_META, config=CHARM_CONFIG)
        self.addCleanup(self.harness.cleanup)
        self.harness.begin()
        self.charm = self.harness.charm

    def test_controller_id_parsing(self):
        for unit_name, controller_id in (
            (f"{APP_NAME}/0", "0"),
            (f"{APP_NAME}/1", "1"),
            (f"{APP_NAME}/42", "42"),
        ):
            with self.subTest(unit_name=unit_name):
                self.assertEqual(self.charm._ha_controller_id(unit_name), controller_id)

        malformed = [
            "",
            "controller",
            f"{APP_NAME}/",
            "mysql/0",
            f"{APP_NAME}/-1",
            f"{APP_NAME}/+1",
            f"{APP_NAME}/01",
            f"{APP_NAME}/ 1",
            f"{APP_NAME}/1 ",
            f"{APP_NAME}/1.0",
            f"{APP_NAME}/١",
        ]
        for unit_name in malformed:
            with self.subTest(unit_name=unit_name):
                with self.assertRaises(HAContractException):
                    self.charm._ha_controller_id(unit_name)

    def test_ha_labels_are_deterministic_and_distinct(self):
        shared = self.charm._ha_shared_secret_label()
        self.assertEqual(shared, f"{APP_NAME}-ha-v1-bootstrap-info")
        self.assertEqual(self.charm._ha_shared_secret_label(), shared)

        join1 = self.charm._ha_join_secret_label(f"{APP_NAME}/1")
        self.assertEqual(join1, f"{APP_NAME}-ha-v1-join-{APP_NAME}-1")
        self.assertEqual(self.charm._ha_join_secret_label(f"{APP_NAME}/1"), join1)
        self.assertNotEqual(join1, self.charm._ha_join_secret_label(f"{APP_NAME}/2"))
        self.assertNotEqual(join1, shared)

    def test_ha_generated_values(self):
        password = self.charm._ha_generate_password()
        material_id = self.charm._ha_generate_material_id()
        self.assertGreaterEqual(len(password), 24)
        self.assertNotEqual(password, self.charm._ha_generate_password())
        self.assertTrue(material_id)
        self.assertNotEqual(material_id, self.charm._ha_generate_material_id())

        # Generated values must never reach StoredState.
        stored_values = list(self.charm._stored._data._cache.values())
        self.assertNotIn(password, stored_values)
        self.assertNotIn(material_id, stored_values)

    def test_shared_payload_validation(self):
        self.charm._ha_validate_shared_payload(dict(SHARED_PAYLOAD))

        cases = []
        missing = dict(SHARED_PAYLOAD)
        del missing["ca-cert"]
        cases.append(("missing key", missing))
        extra = dict(SHARED_PAYLOAD, **{"system-identity": "sentinel-system-identity"})
        cases.append(("extra key", extra))
        empty = dict(SHARED_PAYLOAD, **{"ca-cert": ""})
        cases.append(("empty value", empty))
        non_string = dict(SHARED_PAYLOAD, **{"controller-uuid": 123})
        cases.append(("non-string value", non_string))

        for name, payload in cases:
            with self.subTest(case=name):
                with self.assertRaises(HAContractException) as cm:
                    self.charm._ha_validate_shared_payload(payload)
                self.assertNotIn("sentinel", str(cm.exception))

    def test_join_payload_validation(self):
        expected = {
            "unit_name": f"{APP_NAME}/1",
            "controller_id": "1",
            "shared_material_id": "sentinel-shared-material-id",
        }
        self.charm._ha_validate_join_payload(dict(JOIN_PAYLOAD), **expected)

        mismatched = [
            ("wrong unit name", dict(JOIN_PAYLOAD, **{"unit-name": f"{APP_NAME}/2"})),
            ("wrong controller id", dict(JOIN_PAYLOAD, **{"controller-id": "2"})),
            ("wrong shared material", dict(JOIN_PAYLOAD, **{"shared-material-id": "other"})),
        ]
        for name, payload in mismatched:
            with self.subTest(case=name):
                with self.assertRaises(HAContractException) as cm:
                    self.charm._ha_validate_join_payload(payload, **expected)
                self.assertNotIn("sentinel", str(cm.exception))

    def test_join_info_serialisation_is_canonical(self):
        join_info_by_unit = {
            f"{APP_NAME}/2": dict(
                JOIN_INFO, **{"controller-id": "2", "join-secret": "secret:other"}
            ),
            f"{APP_NAME}/1": dict(JOIN_INFO),
        }
        serialised = self.charm._ha_serialise_join_info(join_info_by_unit)
        # Deterministic: same input map, byte-identical output, unit keys sorted.
        self.assertEqual(serialised, self.charm._ha_serialise_join_info(dict(join_info_by_unit)))
        self.assertLess(serialised.index(f'"{APP_NAME}/1"'), serialised.index(f'"{APP_NAME}/2"'))
        self.assertEqual(self.charm._ha_parse_join_info(serialised), join_info_by_unit)

    def test_join_info_accepts_prepared_and_admitted_phases(self):
        for phase in ("prepared", "admitted"):
            with self.subTest(phase=phase):
                join_info_by_unit = {f"{APP_NAME}/1": dict(JOIN_INFO, phase=phase)}
                self.assertEqual(
                    self.charm._ha_parse_join_info(json.dumps(join_info_by_unit)),
                    join_info_by_unit,
                )

    def test_join_info_parsing_failures(self):
        valid_info = dict(JOIN_INFO)
        cases = [
            ("invalid json", "{not json"),
            ("not a mapping", "[]"),
            (
                "missing join info field",
                json.dumps({
                    f"{APP_NAME}/1": {k: v for k, v in valid_info.items() if k != "phase"}
                }),
            ),
            (
                "unknown phase",
                json.dumps({f"{APP_NAME}/1": dict(valid_info, **{"phase": "bootstrap"})}),
            ),
            (
                "unit acknowledgement phase",
                json.dumps({f"{APP_NAME}/1": dict(valid_info, phase="runtime-staged")}),
            ),
            (
                "controller id mismatch",
                json.dumps({f"{APP_NAME}/1": dict(valid_info, **{"controller-id": "2"})}),
            ),
            (
                "redundant shared material ID",
                json.dumps({
                    f"{APP_NAME}/1": dict(valid_info, **{"shared-material-id": "shared"})
                }),
            ),
        ]
        for name, raw in cases:
            with self.subTest(case=name):
                with self.assertRaises(HAContractException):
                    self.charm._ha_parse_join_info(raw)

    def test_runtime_ack_parsing(self):
        self.assertIsNone(self.charm._ha_parse_runtime_ack(None))

        ack = {
            "phase": "runtime-staged",
            "shared-material-id": "sentinel-shared-material-id",
            "join-material-id": "sentinel-join-material-id",
        }
        self.assertEqual(self.charm._ha_parse_runtime_ack(json.dumps(ack)), ack)
        admitted_ack = dict(ack, phase="admitted")
        self.assertEqual(self.charm._ha_parse_runtime_ack(json.dumps(admitted_ack)), admitted_ack)

        cases = [
            ("invalid json", "{not json"),
            ("missing field", '{"phase": "runtime-staged"}'),
            ("unknown phase", json.dumps(dict(ack, **{"phase": "bootstrap"}))),
            ("prepared is not an acknowledgement", json.dumps(dict(ack, phase="prepared"))),
            ("extra field", json.dumps(dict(ack, **{"extra": "value"}))),
        ]
        for name, raw in cases:
            with self.subTest(case=name):
                with self.assertRaises(HAContractException):
                    self.charm._ha_parse_runtime_ack(raw)

    def test_runtime_ack_matches_current_material_ids(self):
        unit_join_info = dict(JOIN_INFO)
        shared_material_id = "sentinel-shared-material-id"
        ack = {
            "phase": "runtime-staged",
            "shared-material-id": shared_material_id,
            "join-material-id": "sentinel-join-material-id",
        }
        self.assertTrue(
            self.charm._ha_ack_matches_join_info(ack, unit_join_info, shared_material_id)
        )
        self.assertFalse(
            self.charm._ha_ack_matches_join_info(
                dict(ack, **{"join-material-id": "other"}), unit_join_info, shared_material_id
            )
        )
        self.assertFalse(
            self.charm._ha_ack_matches_join_info(
                dict(ack, **{"shared-material-id": "other"}), unit_join_info, shared_material_id
            )
        )
        self.assertFalse(
            self.charm._ha_ack_matches_join_info(ack, unit_join_info, "different-shared-material")
        )
        self.assertFalse(
            self.charm._ha_ack_matches_join_info(
                dict(ack, phase="admitted"), unit_join_info, shared_material_id
            )
        )
        self.assertFalse(
            self.charm._ha_ack_matches_join_info(None, unit_join_info, shared_material_id)
        )

    def test_api_port_parsing(self):
        self.assertEqual(self.charm._ha_parse_api_port("17070"), 17070)
        self.assertEqual(self.charm._ha_parse_api_port("1"), 1)
        self.assertEqual(self.charm._ha_parse_api_port("65535"), 65535)
        for bad in ("0", "65536", "-1", "1707o", " 17070", "17070.0", None):
            with self.subTest(raw=bad):
                with self.assertRaises(HAContractException):
                    self.charm._ha_parse_api_port(bad)

    def test_secret_ownership_helpers(self):
        shared_label = self.charm._ha_shared_secret_label()

        with self.assertRaises(HAContractException):
            self.charm._ha_create_owner_secret(shared_label, dict(SHARED_PAYLOAD))
        with self.assertRaises(SecretNotFoundError):
            self.charm._ha_owner_secret(shared_label)

        self.harness.set_leader(True)
        with patch.object(Secret, "set_content", autospec=True) as mock_set_content:
            created = self.charm._ha_create_owner_secret(shared_label, dict(SHARED_PAYLOAD))
            looked_up = self.charm._ha_owner_secret(shared_label)
        mock_set_content.assert_not_called()
        self.assertEqual(looked_up.get_info().id, created.id)
        self.assertEqual(looked_up.get_content(), SHARED_PAYLOAD)

        # Consumer reads take the published reference only, never a label.
        model = self.charm.model
        with patch.object(Model, "get_secret", Mock(wraps=model.get_secret)) as get_secret:
            fetched = self.charm._ha_consumer_secret(created.id)
        get_secret.assert_called_once_with(id=created.id)
        self.assertEqual(fetched.get_content(), SHARED_PAYLOAD)

    def test_owner_labels_preserved_by_consumer_reads(self):
        self.harness.set_leader(True)
        join_label = self.charm._ha_join_secret_label(f"{APP_NAME}/1")
        shared = self.charm._ha_create_owner_secret(
            self.charm._ha_shared_secret_label(), dict(SHARED_PAYLOAD)
        )
        join = self.charm._ha_create_owner_secret(join_label, dict(JOIN_PAYLOAD))

        for reference in (shared.id, join.id):
            self.charm._ha_consumer_secret(reference)

        self.assertEqual(
            self.charm._ha_owner_secret(self.charm._ha_shared_secret_label()).get_info().id,
            shared.id,
        )
        self.assertEqual(self.charm._ha_owner_secret(join_label).get_info().id, join.id)


class TestHABootstrapInfoReconciliation(unittest.TestCase):
    """Leader reconciliation sequencing tests."""

    def setUp(self):
        for method in (
            "set_charm_tracing_config",
            "set_workload_tracing_config",
            "set_loki_endpoint",
        ):
            patcher = patch(f"controlsocket.ControlSocketClient.{method}")
            patcher.start()
            self.addCleanup(patcher.stop)
        export_patcher = patch.object(
            machine_charm.MachineControlSocketClient,
            "get_controller_bootstrap_info",
            return_value=HA_EXPORT_INFO,
        )
        self.mock_export = export_patcher.start()
        self.addCleanup(export_patcher.stop)
        admission_patcher = patch.object(
            machine_charm.MachineControlSocketClient, "ensure_controller_node"
        )
        self.mock_admission = admission_patcher.start()
        self.addCleanup(admission_patcher.stop)
        agent_id_patcher = patch(
            "configchangesocket.ConfigChangeSocketClient.get_controller_agent_id",
            return_value="1",
        )
        agent_id_patcher.start()
        self.addCleanup(agent_id_patcher.stop)
        reload_patcher = patch("configchangesocket.ConfigChangeSocketClient.reload_config")
        reload_patcher.start()
        self.addCleanup(reload_patcher.stop)
        open_patcher = patch("builtins.open", mock_open(read_data=agent_conf))
        open_patcher.start()
        self.addCleanup(open_patcher.stop)

        self.harness = Harness(MachinesControllerCharm, meta=CHARM_META, config=CHARM_CONFIG)
        self.addCleanup(self.harness.cleanup)
        self.harness.begin()
        self.charm = self.harness.charm

    def _relation(self, units=()):
        relation_id = self.harness.add_relation("dbcluster", APP_NAME)
        for unit in units:
            self.harness.add_relation_unit(relation_id, unit)
        return self.harness.model.get_relation("dbcluster", relation_id)

    def _join_secret_content(self, unit_number):
        label = self.charm._ha_join_secret_label(f"{APP_NAME}/{unit_number}")
        return self.charm._ha_owner_secret(label).get_content()

    def test_bootstrap_leader_export_creates_secret_and_publishes_info(self):
        self.harness.set_leader(True)
        relation = self._relation()

        self.charm._reconcile_leader_ha_bootstrap_info(relation)

        self.mock_export.assert_called_once_with()
        secret = self.charm._ha_owner_secret(self.charm._ha_shared_secret_label())
        content = secret.get_content()
        self.assertEqual(
            set(content),
            {
                "shared-material-id",
                "controller-uuid",
                "controller-model-uuid",
                "ca-cert",
                "ca-private-key",
                "controller-cert",
                "controller-private-key",
            },
        )
        self.assertEqual(content["ca-private-key"], "sentinel-export-ca-private-key")
        self.assertTrue(content["shared-material-id"])

        app_data = relation.data[self.charm.app]
        # The published application data contains exactly three non-secret keys.
        self.assertEqual(
            set(app_data),
            {
                "ha-bootstrap-info-secret",
                "ha-shared-material-id",
                "ha-runtime-api-port",
            },
        )
        self.assertEqual(app_data[self.charm.HA_BOOTSTRAP_INFO_SECRET_KEY], secret.get_info().id)
        self.assertEqual(
            app_data[self.charm.HA_SHARED_MATERIAL_ID_KEY],
            content["shared-material-id"],
        )
        self.assertEqual(app_data[self.charm.HA_RUNTIME_API_PORT_KEY], "17070")
        # controller/0 never gains a join secret, and no join info is written
        # when there is no join candidate.
        with self.assertRaises(SecretNotFoundError):
            self.charm._ha_owner_secret(self.charm._ha_join_secret_label(f"{APP_NAME}/0"))
        self.assertNotIn(self.charm.HA_JOIN_INFO_KEY, app_data)
        self.mock_admission.assert_not_called()

    def test_leader_elected_without_s3_still_reconciles(self):
        relation = self._relation()
        with (
            patch("ops.model.Model.get_binding", return_value=MockBinding(["192.168.1.17"])),
            patch("builtins.open", new_callable=mock_open, read_data=agent_conf),
        ):
            self.harness.set_leader(True)

        self.mock_export.assert_called_once_with()
        app_data = relation.data[self.charm.app]
        self.assertIn(self.charm.HA_BOOTSTRAP_INFO_SECRET_KEY, app_data)
        self.assertIn(self.charm.HA_SHARED_MATERIAL_ID_KEY, app_data)
        self.assertIn(self.charm.HA_RUNTIME_API_PORT_KEY, app_data)

    def test_join_secret_commits_before_admission(self):
        self.harness.set_leader(True)
        relation = self._relation([f"{APP_NAME}/1"])
        calls = []
        join_info_at_admission = {}

        def admission_spy(controller_id, password):
            calls.append("admit")
            app_data = relation.data[self.charm.app]
            join_info_at_admission["raw"] = app_data.get(self.charm.HA_JOIN_INFO_KEY)
            self.assertEqual(controller_id, "1")

        self.mock_admission.side_effect = admission_spy

        original_add_secret = type(self.charm.app).add_secret

        def add_secret_spy(owner, content, *, label=None):
            calls.append(("create", label))
            return original_add_secret(owner, content, label=label)

        with patch.object(Application, "add_secret", add_secret_spy):
            self.charm._reconcile_leader_ha_bootstrap_info(relation)
            join_content = self._join_secret_content(1)
            prepared_raw = relation.data[self.charm.app][self.charm.HA_JOIN_INFO_KEY]
            prepared = self.charm._ha_parse_join_info(prepared_raw)[f"{APP_NAME}/1"]
            self.assertEqual(prepared["phase"], "prepared")
            self.assertEqual(prepared["controller-id"], "1")
            self.assertEqual(prepared["join-material-id"], join_content["join-material-id"])
            self.assertEqual(
                relation.data[self.charm.app][self.charm.HA_SHARED_MATERIAL_ID_KEY],
                join_content["shared-material-id"],
            )
            self.assertIn("ha-join-info", relation.data[self.charm.app])
            self.assertNotIn("ha-join-records", relation.data[self.charm.app])
            self.assertNotIn("ha-prepared-join-records", relation.data[self.charm.app])
            self.assertEqual(
                set(prepared), {"controller-id", "join-secret", "join-material-id", "phase"}
            )
            self.assertNotIn(join_content["controller-node-password"], prepared_raw)
            self.mock_admission.assert_not_called()

            # The same hook can read its own uncommitted secret and relation
            # data, including when multiple events are handled in one process.
            self.charm._reconcile_leader_ha_bootstrap_info(relation)
            self.mock_admission.assert_not_called()
            self.assertEqual(
                relation.data[self.charm.app][self.charm.HA_JOIN_INFO_KEY],
                prepared_raw,
            )

            # Juju emits this event for the leader's committed peer-app data.
            # Harness does not emit that self-event, so simulate a new hook.
            begin_next_ha_hook(self.charm)
            with patch.object(JujuControllerCharm, "_update_bind_addresses"):
                self.charm.on.dbcluster_relation_changed.emit(relation, self.charm.app)

        self.assertEqual(
            calls,
            [
                ("create", "controller-ha-v1-bootstrap-info"),
                ("create", "controller-ha-v1-join-controller-1"),
                "admit",
            ],
        )
        self.mock_admission.assert_called_once()
        self.assertEqual(self.mock_admission.call_args.args[0], "1")
        self.assertEqual(
            self.mock_admission.call_args.args[1],
            join_content["controller-node-password"],
        )
        self.assertEqual(join_info_at_admission["raw"], prepared_raw)

        join_info_by_unit = self.charm._ha_parse_join_info(
            relation.data[self.charm.app][self.charm.HA_JOIN_INFO_KEY]
        )
        unit_join_info = join_info_by_unit[f"{APP_NAME}/1"]
        self.assertEqual(unit_join_info["phase"], "admitted")
        self.assertEqual(dict(unit_join_info, phase="prepared"), prepared)

    def test_replay_reuses_secret_and_material_ids(self):
        self.harness.set_leader(True)
        relation = self._relation([f"{APP_NAME}/1"])
        add_secret_calls = []
        original_add_secret = type(self.charm.app).add_secret

        def add_secret_spy(owner, content, *, label=None):
            add_secret_calls.append(label)
            return original_add_secret(owner, content, label=label)

        with patch.object(Application, "add_secret", add_secret_spy):
            self.charm._reconcile_leader_ha_bootstrap_info(relation)
            first_join_content = self._join_secret_content(1)
            first_info = relation.data[self.charm.app][self.charm.HA_JOIN_INFO_KEY]
            with patch.object(Secret, "set_content", autospec=True) as mock_set_content:
                self.charm._reconcile_leader_ha_bootstrap_info(relation)
                self.mock_admission.assert_not_called()
                begin_next_ha_hook(self.charm)
                self.charm._reconcile_leader_ha_bootstrap_info(relation)
                self.charm._reconcile_leader_ha_bootstrap_info(relation)
            mock_set_content.assert_not_called()

        self.assertEqual(
            add_secret_calls,
            ["controller-ha-v1-bootstrap-info", "controller-ha-v1-join-controller-1"],
        )
        self.assertEqual(self._join_secret_content(1), first_join_content)
        first = self.charm._ha_parse_join_info(first_info)[f"{APP_NAME}/1"]
        latest = self.charm._ha_parse_join_info(
            relation.data[self.charm.app][self.charm.HA_JOIN_INFO_KEY]
        )[f"{APP_NAME}/1"]
        self.assertEqual(first["phase"], "prepared")
        self.assertEqual(latest, dict(first, phase="admitted"))
        self.assertEqual(self.mock_admission.call_count, 2)
        for call in self.mock_admission.call_args_list:
            self.assertEqual(call.args, ("1", first_join_content["controller-node-password"]))

    def test_failed_preparation_can_generate_a_new_password_on_retry(self):
        self.harness.set_leader(True)
        relation = self._relation([f"{APP_NAME}/1"])
        passwords = ["first-password-before-failed-flush", "second-password-after-failed-flush"]
        with patch.object(MachinesControllerCharm, "_ha_generate_password", side_effect=passwords):
            self.charm._reconcile_leader_ha_bootstrap_info(relation)
            self.assertEqual(
                self._join_secret_content(1)["controller-node-password"], passwords[0]
            )
            self.mock_admission.assert_not_called()

            # Discard the first Harness to model Juju losing the pending secret
            # and relation changes when its hook flush fails.
            retry = Harness(MachinesControllerCharm, meta=CHARM_META, config=CHARM_CONFIG)
            self.addCleanup(retry.cleanup)
            retry.begin()
            retry.set_leader(True)
            relation_id = retry.add_relation("dbcluster", APP_NAME)
            retry.add_relation_unit(relation_id, f"{APP_NAME}/1")
            retry_relation = retry.model.get_relation("dbcluster", relation_id)
            retry.charm._reconcile_leader_ha_bootstrap_info(retry_relation)
            retry_secret = retry.charm._ha_owner_secret(
                retry.charm._ha_join_secret_label(f"{APP_NAME}/1")
            ).get_content()
            self.assertEqual(retry_secret["controller-node-password"], passwords[1])
            self.mock_admission.assert_not_called()

        begin_next_ha_hook(retry.charm)
        retry.charm._reconcile_leader_ha_bootstrap_info(retry_relation)
        self.mock_admission.assert_called_once_with("1", passwords[1])

    def test_admission_lost_response_reuses_committed_password(self):
        self.harness.set_leader(True)
        relation = self._relation([f"{APP_NAME}/1"])
        self.charm._reconcile_leader_ha_bootstrap_info(relation)
        join_content = self._join_secret_content(1)
        prepared = relation.data[self.charm.app][self.charm.HA_JOIN_INFO_KEY]
        admitted = {}

        def lose_first_response(controller_id, password):
            if controller_id not in admitted:
                admitted[controller_id] = password
                raise SocketConnectionError("response lost after admission")
            self.assertEqual(password, admitted[controller_id])

        self.mock_admission.side_effect = lose_first_response
        begin_next_ha_hook(self.charm)
        with self.assertRaises(HABootstrapInfoException):
            self.charm._reconcile_leader_ha_bootstrap_info(relation)
        self.assertEqual(relation.data[self.charm.app][self.charm.HA_JOIN_INFO_KEY], prepared)

        begin_next_ha_hook(self.charm)
        self.charm._reconcile_leader_ha_bootstrap_info(relation)
        self.assertEqual(self.mock_admission.call_count, 2)
        for call in self.mock_admission.call_args_list:
            self.assertEqual(call.args, ("1", join_content["controller-node-password"]))
        join_info_by_unit = self.charm._ha_parse_join_info(
            relation.data[self.charm.app][self.charm.HA_JOIN_INFO_KEY]
        )
        self.assertEqual(join_info_by_unit[f"{APP_NAME}/1"]["phase"], "admitted")
        self.assertEqual(self._join_secret_content(1), join_content)

    def test_partial_batch_admission_retries_with_the_same_passwords(self):
        self.harness.set_leader(True)
        relation = self._relation([f"{APP_NAME}/1", f"{APP_NAME}/2"])
        self.charm._reconcile_leader_ha_bootstrap_info(relation)
        prepared = relation.data[self.charm.app][self.charm.HA_JOIN_INFO_KEY]
        passwords = {
            str(number): self._join_secret_content(number)["controller-node-password"]
            for number in (1, 2)
        }
        self.mock_admission.side_effect = [
            None,
            SocketConnectionError("response lost"),
            None,
            None,
        ]

        begin_next_ha_hook(self.charm)
        with self.assertRaises(HABootstrapInfoException):
            self.charm._reconcile_leader_ha_bootstrap_info(relation)
        self.assertEqual(relation.data[self.charm.app][self.charm.HA_JOIN_INFO_KEY], prepared)

        begin_next_ha_hook(self.charm)
        self.charm._reconcile_leader_ha_bootstrap_info(relation)

        self.assertEqual(
            [call.args for call in self.mock_admission.call_args_list],
            [
                ("1", passwords["1"]),
                ("2", passwords["2"]),
                ("1", passwords["1"]),
                ("2", passwords["2"]),
            ],
        )
        join_info_by_unit = self.charm._ha_parse_join_info(
            relation.data[self.charm.app][self.charm.HA_JOIN_INFO_KEY]
        )
        self.assertEqual(set(join_info_by_unit), {f"{APP_NAME}/1", f"{APP_NAME}/2"})
        self.assertTrue(all(info["phase"] == "admitted" for info in join_info_by_unit.values()))
        for number in (1, 2):
            self.assertEqual(
                self._join_secret_content(number)["controller-node-password"],
                passwords[str(number)],
            )

    def test_successor_leader_resumes_prepared_join(self):
        self.harness.set_leader(True)
        relation = self._relation([f"{APP_NAME}/1"])
        self.charm._reconcile_leader_ha_bootstrap_info(relation)
        join_content = self._join_secret_content(1)
        prepared = self.charm._ha_parse_join_info(
            relation.data[self.charm.app][self.charm.HA_JOIN_INFO_KEY]
        )[f"{APP_NAME}/1"]

        self.harness.set_leader(False)
        begin_next_ha_hook(self.charm)
        with patch.object(JujuControllerCharm, "_update_bind_addresses"):
            self.harness.set_leader(True)

        self.mock_admission.assert_called_once_with("1", join_content["controller-node-password"])
        join_info_by_unit = self.charm._ha_parse_join_info(
            relation.data[self.charm.app][self.charm.HA_JOIN_INFO_KEY]
        )
        self.assertEqual(join_info_by_unit[f"{APP_NAME}/1"], dict(prepared, phase="admitted"))
        self.assertEqual(self._join_secret_content(1), join_content)

    def test_multiple_new_peers_are_prepared_before_any_admission(self):
        self.harness.set_leader(True)
        relation = self._relation([f"{APP_NAME}/1", f"{APP_NAME}/2"])
        self.charm._reconcile_leader_ha_bootstrap_info(relation)
        join_info_by_unit = self.charm._ha_parse_join_info(
            relation.data[self.charm.app][self.charm.HA_JOIN_INFO_KEY]
        )
        passwords = {
            str(number): self._join_secret_content(number)["controller-node-password"]
            for number in (1, 2)
        }
        self.assertEqual(set(join_info_by_unit), {f"{APP_NAME}/1", f"{APP_NAME}/2"})
        self.assertTrue(all(info["phase"] == "prepared" for info in join_info_by_unit.values()))
        self.mock_admission.assert_not_called()

        begin_next_ha_hook(self.charm)
        self.charm._reconcile_leader_ha_bootstrap_info(relation)
        self.assertEqual(
            [call.args for call in self.mock_admission.call_args_list],
            [("1", passwords["1"]), ("2", passwords["2"])],
        )
        join_info_by_unit = self.charm._ha_parse_join_info(
            relation.data[self.charm.app][self.charm.HA_JOIN_INFO_KEY]
        )
        self.assertTrue(all(info["phase"] == "admitted" for info in join_info_by_unit.values()))

    def test_new_peer_does_not_re_admit_a_completed_peer(self):
        self.harness.set_leader(True)
        relation = self._relation([f"{APP_NAME}/1"])
        self.charm._reconcile_leader_ha_bootstrap_info(relation)
        begin_next_ha_hook(self.charm)
        self.charm._reconcile_leader_ha_bootstrap_info(relation)
        content = self._join_secret_content(1)
        ack = {
            "phase": "runtime-staged",
            "shared-material-id": content["shared-material-id"],
            "join-material-id": content["join-material-id"],
        }
        with patch.object(JujuControllerCharm, "_update_bind_addresses"):
            self.harness.update_relation_data(
                relation.id, f"{APP_NAME}/1", {self.charm.HA_RUNTIME_INFO_KEY: json.dumps(ack)}
            )
            self.harness.add_relation_unit(relation.id, f"{APP_NAME}/2")
        relation = self.harness.model.get_relation("dbcluster", relation.id)

        begin_next_ha_hook(self.charm)
        self.mock_admission.reset_mock()
        self.charm._reconcile_leader_ha_bootstrap_info(relation)
        self.mock_admission.assert_not_called()
        join_info_by_unit = self.charm._ha_parse_join_info(
            relation.data[self.charm.app][self.charm.HA_JOIN_INFO_KEY]
        )
        self.assertEqual(join_info_by_unit[f"{APP_NAME}/1"]["phase"], "admitted")
        self.assertEqual(join_info_by_unit[f"{APP_NAME}/2"]["phase"], "prepared")

        begin_next_ha_hook(self.charm)
        self.charm._reconcile_leader_ha_bootstrap_info(relation)
        self.mock_admission.assert_called_once_with(
            "2", self._join_secret_content(2)["controller-node-password"]
        )
        self.assertEqual(self._join_secret_content(1), content)

    def test_new_shared_secret_is_not_used_for_admission_in_the_same_hook(self):
        self.harness.set_leader(True)
        relation = self._relation([f"{APP_NAME}/1"])
        join = self.charm._ha_create_owner_secret(
            self.charm._ha_join_secret_label(f"{APP_NAME}/1"), dict(JOIN_PAYLOAD)
        )
        unit_join_info = dict(JOIN_INFO, **{"join-secret": join.id, "phase": "prepared"})
        relation.data[self.charm.app][self.charm.HA_JOIN_INFO_KEY] = json.dumps({
            f"{APP_NAME}/1": unit_join_info
        })

        with patch.object(
            MachinesControllerCharm,
            "_ha_generate_material_id",
            return_value=JOIN_PAYLOAD["shared-material-id"],
        ):
            self.charm._reconcile_leader_ha_bootstrap_info(relation)
            self.charm._reconcile_leader_ha_bootstrap_info(relation)
        self.mock_admission.assert_not_called()

        begin_next_ha_hook(self.charm)
        self.charm._reconcile_leader_ha_bootstrap_info(relation)
        self.mock_admission.assert_called_once_with("1", JOIN_PAYLOAD["controller-node-password"])

    def test_prepared_join_info_requires_its_owner_secret(self):
        self.harness.set_leader(True)
        relation = self._relation([f"{APP_NAME}/1"])
        self.charm._reconcile_leader_ha_bootstrap_info(relation)
        prepared_raw = relation.data[self.charm.app][self.charm.HA_JOIN_INFO_KEY]
        unit_join_info = self.charm._ha_parse_join_info(prepared_raw)[f"{APP_NAME}/1"]
        other = self.charm.app.add_secret({"value": "different"}, label="other-join-secret")

        begin_next_ha_hook(self.charm)
        for field, value in (
            ("controller-id", "2"),
            ("join-material-id", "different-material-id"),
            ("shared-material-id", "redundant-material-id"),
            ("join-secret", other.id),
            ("join-secret", "secret:missing"),
            (
                "join-secret",
                "secret://00000000-0000-4000-8000-000000000002/"
                + unit_join_info["join-secret"].rsplit("/", 1)[-1].removeprefix("secret:"),
            ),
        ):
            with self.subTest(field=field, value=value):
                wrong = dict(unit_join_info, **{field: value})
                relation.data[self.charm.app][self.charm.HA_JOIN_INFO_KEY] = json.dumps({
                    f"{APP_NAME}/1": wrong
                })
                with self.assertRaises(HAContractException):
                    self.charm._reconcile_leader_ha_bootstrap_info(relation)
                self.mock_admission.assert_not_called()

        relation.data[self.charm.app][self.charm.HA_JOIN_INFO_KEY] = prepared_raw
        self.charm._reconcile_leader_ha_bootstrap_info(relation)
        self.mock_admission.assert_called_once()

    def test_join_info_rejects_unknown_phase_before_admission(self):
        self.harness.set_leader(True)
        relation = self._relation([f"{APP_NAME}/1"])
        self.charm._reconcile_leader_ha_bootstrap_info(relation)
        join_info_by_unit = self.charm._ha_parse_join_info(
            relation.data[self.charm.app][self.charm.HA_JOIN_INFO_KEY]
        )
        begin_next_ha_hook(self.charm)
        for phase in ("unknown", "runtime-staged"):
            with self.subTest(phase=phase):
                join_info_by_unit[f"{APP_NAME}/1"]["phase"] = phase
                relation.data[self.charm.app][self.charm.HA_JOIN_INFO_KEY] = json.dumps(
                    join_info_by_unit
                )
                with self.assertRaises(HAContractException):
                    self.charm._reconcile_leader_ha_bootstrap_info(relation)
                self.mock_admission.assert_not_called()

    def test_prepared_join_info_accepts_equivalent_secret_references(self):
        self.harness.set_leader(True)
        relation = self._relation([f"{APP_NAME}/1"])
        self.charm._reconcile_leader_ha_bootstrap_info(relation)
        join_info_by_unit = self.charm._ha_parse_join_info(
            relation.data[self.charm.app][self.charm.HA_JOIN_INFO_KEY]
        )
        unit_join_info = join_info_by_unit[f"{APP_NAME}/1"]
        secret_id = unit_join_info["join-secret"].rsplit("/", 1)[-1].removeprefix("secret:")
        references = (
            secret_id,
            f"secret:{secret_id}",
            f"secret://{self.charm.model.uuid}/{secret_id}",
        )
        for reference in references:
            with self.subTest(reference=reference):
                unit_join_info["join-secret"] = reference
                unit_join_info["phase"] = "prepared"
                relation.data[self.charm.app][self.charm.HA_JOIN_INFO_KEY] = json.dumps(
                    join_info_by_unit
                )

                begin_next_ha_hook(self.charm)
                self.mock_admission.reset_mock()
                self.charm._reconcile_leader_ha_bootstrap_info(relation)
                self.mock_admission.assert_called_once_with(
                    "1", self._join_secret_content(1)["controller-node-password"]
                )
                updated = self.charm._ha_parse_join_info(
                    relation.data[self.charm.app][self.charm.HA_JOIN_INFO_KEY]
                )[f"{APP_NAME}/1"]
                self.assertEqual(updated, dict(unit_join_info, phase="admitted"))

    def test_missing_prepared_secret_does_not_generate_a_replacement(self):
        self.harness.set_leader(True)
        relation = self._relation([f"{APP_NAME}/1"])
        self.charm._reconcile_leader_ha_bootstrap_info(relation)
        prepared = relation.data[self.charm.app][self.charm.HA_JOIN_INFO_KEY]
        self.charm._ha_owner_secret(
            self.charm._ha_join_secret_label(f"{APP_NAME}/1")
        ).remove_all_revisions()

        begin_next_ha_hook(self.charm)
        with patch.object(Application, "add_secret") as add_secret:
            with self.assertRaises(HABootstrapInfoException) as cm:
                self.charm._reconcile_leader_ha_bootstrap_info(relation)
        self.assertEqual(str(cm.exception), "controller join secret missing for controller 1")
        add_secret.assert_not_called()
        self.mock_admission.assert_not_called()
        self.assertEqual(relation.data[self.charm.app][self.charm.HA_JOIN_INFO_KEY], prepared)

    def test_prepared_join_info_is_admitted_even_with_matching_runtime_ack(self):
        self.harness.set_leader(True)
        relation = self._relation([f"{APP_NAME}/1"])
        self.charm._reconcile_leader_ha_bootstrap_info(relation)
        content = self._join_secret_content(1)
        ack = {
            "phase": "runtime-staged",
            "shared-material-id": content["shared-material-id"],
            "join-material-id": content["join-material-id"],
        }
        # A peer event while the preparation hook is still running must not
        # make the locally visible, uncommitted secret eligible for admission.
        with patch.object(JujuControllerCharm, "_update_bind_addresses"):
            self.harness.update_relation_data(
                relation.id, f"{APP_NAME}/1", {self.charm.HA_RUNTIME_INFO_KEY: json.dumps(ack)}
            )
        self.mock_admission.assert_not_called()

        begin_next_ha_hook(self.charm)
        self.charm._reconcile_leader_ha_bootstrap_info(relation)
        self.mock_admission.assert_called_once_with("1", content["controller-node-password"])
        join_info_by_unit = self.charm._ha_parse_join_info(
            relation.data[self.charm.app][self.charm.HA_JOIN_INFO_KEY]
        )
        self.assertEqual(join_info_by_unit[f"{APP_NAME}/1"]["phase"], "admitted")

    def test_admission_conflict_fails_redacted_and_preserves_secret(self):
        self.harness.set_leader(True)
        relation = self._relation([f"{APP_NAME}/1"])
        self.mock_admission.side_effect = APIError(
            {"error": "sentinel-error-body"}, 409, "Conflict", "sentinel-error-message"
        )
        self.charm._reconcile_leader_ha_bootstrap_info(relation)
        prepared = relation.data[self.charm.app][self.charm.HA_JOIN_INFO_KEY]
        begin_next_ha_hook(self.charm)

        with self.assertRaises(HABootstrapInfoException) as cm:
            self.charm._reconcile_leader_ha_bootstrap_info(relation)

        self.assertEqual(str(cm.exception), "controller node credential conflict for controller 1")
        self.assertIsNone(cm.exception.__cause__)
        for private_value in HA_EXPORT_INFO.values():
            if isinstance(private_value, str):
                self.assertNotIn(private_value, str(cm.exception))
        join_content = self._join_secret_content(1)
        self.assertTrue(join_content["controller-node-password"])
        self.assertEqual(relation.data[self.charm.app][self.charm.HA_JOIN_INFO_KEY], prepared)

    def test_export_socket_absent_fails_redacted_without_mutation(self):
        self.harness.set_leader(True)
        relation = self._relation()
        self.mock_export.side_effect = SocketConnectionError("sentinel-socket-error")

        with self.assertRaises(HABootstrapInfoException) as cm:
            self.charm._reconcile_leader_ha_bootstrap_info(relation)

        self.assertIn("local control socket unavailable", str(cm.exception))
        self.assertIsNone(cm.exception.__cause__)
        self.assertNotIn("sentinel-socket-error", str(cm.exception))
        with self.assertRaises(SecretNotFoundError):
            self.charm._ha_owner_secret(self.charm._ha_shared_secret_label())
        self.assertEqual(relation.data[self.charm.app], {})
        self.mock_admission.assert_not_called()

    def test_admission_socket_absent_fails_redacted_and_keeps_secret(self):
        self.harness.set_leader(True)
        relation = self._relation([f"{APP_NAME}/1"])
        self.mock_admission.side_effect = SocketConnectionError("sentinel-socket-error")
        self.charm._reconcile_leader_ha_bootstrap_info(relation)
        prepared = relation.data[self.charm.app][self.charm.HA_JOIN_INFO_KEY]
        begin_next_ha_hook(self.charm)

        with self.assertRaises(HABootstrapInfoException) as cm:
            self.charm._reconcile_leader_ha_bootstrap_info(relation)

        self.assertIn("local control socket unavailable", str(cm.exception))
        join_content = self._join_secret_content(1)
        self.assertTrue(join_content["controller-node-password"])
        self.assertEqual(relation.data[self.charm.app][self.charm.HA_JOIN_INFO_KEY], prepared)

    def test_machine_reconciliation_does_not_depend_on_pebble_environment(self):
        self.harness.set_leader(True)
        relation = self._relation([f"{APP_NAME}/1"])
        for value in ("/tmp/pebble.sock", ""):
            with self.subTest(pebble_socket=value):
                with patch.dict(os.environ, {"PEBBLE_SOCKET": value}):
                    self.charm._reconcile_leader_ha_bootstrap_info(relation)
        self.assertEqual(self.mock_export.call_count, 2)
        self.mock_admission.assert_not_called()
        self.charm._ha_owner_secret(self.charm._ha_shared_secret_label())
        join_info = self.charm._ha_parse_join_info(
            relation.data[self.charm.app][self.charm.HA_JOIN_INFO_KEY]
        )
        self.assertEqual(join_info[f"{APP_NAME}/1"]["phase"], "prepared")
        begin_next_ha_hook(self.charm)
        with patch.dict(os.environ, {"PEBBLE_SOCKET": ""}):
            self.charm._reconcile_leader_ha_bootstrap_info(relation)
        self.mock_admission.assert_called_once()

    def test_completed_acknowledgement_prevents_second_admission(self):
        self.harness.set_leader(True)
        relation = self._relation([f"{APP_NAME}/1"])
        relation_id = next(iter(int(k) for k in [relation.id]))
        self.charm._reconcile_leader_ha_bootstrap_info(relation)
        begin_next_ha_hook(self.charm)
        self.charm._reconcile_leader_ha_bootstrap_info(relation)

        join_content = self._join_secret_content(1)
        ack = {
            "phase": "runtime-staged",
            "shared-material-id": join_content["shared-material-id"],
            "join-material-id": join_content["join-material-id"],
        }
        before_join_info = relation.data[self.charm.app][self.charm.HA_JOIN_INFO_KEY]
        self.harness.update_relation_data(
            relation_id, f"{APP_NAME}/1", {"ha-runtime-info": json.dumps(ack)}
        )

        self.mock_admission.reset_mock()
        self.charm._reconcile_leader_ha_bootstrap_info(relation)
        self.mock_admission.assert_not_called()
        self.assertEqual(
            relation.data[self.charm.app][self.charm.HA_JOIN_INFO_KEY], before_join_info
        )

    def test_incomplete_or_stale_ack_retries_admission_with_current_material(self):
        self.harness.set_leader(True)
        relation = self._relation([f"{APP_NAME}/1"])
        self.charm._reconcile_leader_ha_bootstrap_info(relation)
        begin_next_ha_hook(self.charm)
        self.charm._reconcile_leader_ha_bootstrap_info(relation)
        content = self._join_secret_content(1)
        before_join_info = relation.data[self.charm.app][self.charm.HA_JOIN_INFO_KEY]

        for field in ("phase", "shared-material-id", "join-material-id"):
            with self.subTest(field=field):
                ack = {
                    "phase": "runtime-staged",
                    "shared-material-id": content["shared-material-id"],
                    "join-material-id": content["join-material-id"],
                }
                ack[field] = "admitted" if field == "phase" else "stale-material-id"
                with (
                    patch.object(JujuControllerCharm, "_update_bind_addresses"),
                    patch.object(MachinesControllerCharm, "_reconcile_leader_ha_bootstrap_info"),
                ):
                    self.harness.update_relation_data(
                        relation.id,
                        f"{APP_NAME}/1",
                        {self.charm.HA_RUNTIME_INFO_KEY: json.dumps(ack)},
                    )
                self.mock_admission.reset_mock()

                self.charm._reconcile_leader_ha_bootstrap_info(relation)

                self.mock_admission.assert_called_once_with(
                    "1", content["controller-node-password"]
                )
                self.assertEqual(
                    relation.data[self.charm.app][self.charm.HA_JOIN_INFO_KEY], before_join_info
                )

    def test_non_leader_is_noop(self):
        relation = self._relation([f"{APP_NAME}/1"])
        self.charm._reconcile_leader_ha_bootstrap_info(relation)
        self.mock_export.assert_not_called()
        self.assertEqual(relation.data[self.charm.app], {})
        with self.assertRaises(SecretNotFoundError):
            self.charm._ha_owner_secret(self.charm._ha_shared_secret_label())


class TestLocalRuntimeStaging(unittest.TestCase):
    """Joining-unit runtime staging tests."""

    def setUp(self):
        for method in (
            "set_charm_tracing_config",
            "set_workload_tracing_config",
            "set_loki_endpoint",
        ):
            patcher = patch(f"controlsocket.ControlSocketClient.{method}")
            patcher.start()
            self.addCleanup(patcher.stop)
        leader_reconcile_patcher = patch.object(
            MachinesControllerCharm, "_reconcile_leader_ha_bootstrap_info"
        )
        leader_reconcile_patcher.start()
        self.addCleanup(leader_reconcile_patcher.stop)
        for target in (
            "configchangesocket.ConfigChangeSocketClient.get_controller_agent_id",
            "configchangesocket.ConfigChangeSocketClient.reload_config",
        ):
            patcher = patch(target, return_value="0")
            patcher.start()
            self.addCleanup(patcher.stop)
        open_patcher = patch("builtins.open", mock_open(read_data=agent_conf))
        open_patcher.start()
        self.addCleanup(open_patcher.stop)

        self.stage_root = tempfile.TemporaryDirectory()
        self.addCleanup(self.stage_root.cleanup)
        data_dir_patcher = patch.object(
            MachinesControllerCharm, "_data_dir", classmethod(lambda cls: self.stage_root.name)
        )
        data_dir_patcher.start()
        self.addCleanup(data_dir_patcher.stop)

        self.init_commands = []
        self.staged_state = {}
        self.init_result = {"returncode": 0}

        def fake_run(command, **kwargs):
            self.assertEqual(
                kwargs,
                {
                    "capture_output": True,
                    "text": True,
                    "check": False,
                    "timeout": MachinesControllerCharm._HA_INIT_TIMEOUT_SECONDS,
                },
            )
            self.init_commands.append(command)
            staged_dir = command[-1]
            conf = os.path.join(staged_dir, "runtime.conf")
            fd = os.open(conf, os.O_RDONLY)
            with os.fdopen(fd) as staged_file:
                self.staged_state["yaml"] = yaml.safe_load(staged_file)
            self.staged_state["dir_mode"] = stat.S_IMODE(os.stat(staged_dir).st_mode)
            self.staged_state["file_mode"] = stat.S_IMODE(os.stat(conf).st_mode)
            return SimpleNamespace(
                returncode=self.init_result["returncode"],
                stdout="sentinel-stdout",
                stderr="sentinel-stderr",
            )

        run_patcher = patch.object(machine_charm.subprocess, "run", fake_run)
        run_patcher.start()
        self.addCleanup(run_patcher.stop)

        self.harness = Harness(MachinesControllerCharm, meta=CHARM_META, config=CHARM_CONFIG)
        self.addCleanup(self.harness.cleanup)
        self.harness.begin()
        self.charm = self.harness.charm

    def _relation(self):
        relation_id = self.harness.add_relation("dbcluster", APP_NAME)
        return self.harness.model.get_relation("dbcluster", relation_id)

    def _seed_join_info(
        self,
        relation,
        join_info_override=None,
        *,
        shared_material_id=None,
        join_content_override=None,
    ):
        """Create owner secrets as leader and publish the app join info."""
        with (
            patch.object(MachinesControllerCharm, "_reconcile_local_runtime_info"),
            patch.object(MachinesControllerCharm, "_reconcile_leader_ha_bootstrap_info"),
            patch(
                "configchangesocket.ConfigChangeSocketClient.get_controller_agent_id",
                return_value="0",
            ),
            patch("configchangesocket.ConfigChangeSocketClient.reload_config"),
            patch("builtins.open", mock_open(read_data=agent_conf)),
        ):
            self.harness.set_leader(True)
            shared = self.charm._ha_create_owner_secret(
                self.charm._ha_shared_secret_label(), dict(SHARED_PAYLOAD)
            )
            join_content = dict(
                JOIN_PAYLOAD, **{"unit-name": self.charm.unit.name, "controller-id": "0"}
            )
            if join_content_override:
                join_content.update(join_content_override)
            join = self.charm._ha_create_owner_secret(
                self.charm._ha_join_secret_label(self.charm.unit.name), join_content
            )
            unit_join_info = {
                "controller-id": "0",
                "join-secret": join.id,
                "join-material-id": join_content["join-material-id"],
                "phase": "admitted",
            }
            if join_info_override:
                unit_join_info.update(join_info_override)
            self.harness.update_relation_data(
                relation.id,
                APP_NAME,
                {
                    self.charm.HA_BOOTSTRAP_INFO_SECRET_KEY: shared.id,
                    self.charm.HA_SHARED_MATERIAL_ID_KEY: shared_material_id
                    or SHARED_PAYLOAD["shared-material-id"],
                    self.charm.HA_RUNTIME_API_PORT_KEY: "17070",
                    self.charm.HA_JOIN_INFO_KEY: self.charm._ha_serialise_join_info({
                        self.charm.unit.name: unit_join_info
                    }),
                },
            )
            self.harness.set_leader(False)
        return shared, join_content, unit_join_info

    def test_missing_join_info_is_noop(self):
        relation = self._relation()
        model = self.charm.model
        with patch.object(Model, "get_secret", Mock(wraps=model.get_secret)) as get_secret:
            self.charm._reconcile_local_runtime_info(relation)
        get_secret.assert_not_called()
        self.assertEqual(self.init_commands, [])
        self.assertEqual(os.listdir(self.stage_root.name), [])
        self.assertNotIn(self.charm.HA_RUNTIME_INFO_KEY, relation.data[self.charm.unit])

    def test_prepared_join_info_waits_until_admitted(self):
        relation = self._relation()
        self._seed_join_info(relation, join_info_override={"phase": "prepared"})
        model = self.charm.model

        with patch.object(Model, "get_secret", Mock(wraps=model.get_secret)) as get_secret:
            self.charm._reconcile_local_runtime_info(relation)
        get_secret.assert_not_called()
        self.assertEqual(self.init_commands, [])
        self.assertNotIn(self.charm.HA_RUNTIME_INFO_KEY, relation.data[self.charm.unit])

        join_info_by_unit = self.charm._ha_parse_join_info(
            relation.data[self.charm.app][self.charm.HA_JOIN_INFO_KEY]
        )
        join_info_by_unit[self.charm.unit.name]["phase"] = "admitted"
        # The joining unit observes the leader's committed admission info.
        with patch.object(JujuControllerCharm, "_update_bind_addresses"):
            self.harness.update_relation_data(
                relation.id,
                APP_NAME,
                {
                    self.charm.HA_JOIN_INFO_KEY: self.charm._ha_serialise_join_info(
                        join_info_by_unit
                    )
                },
            )
        self.assertEqual(len(self.init_commands), 1)
        ack = json.loads(relation.data[self.charm.unit][self.charm.HA_RUNTIME_INFO_KEY])
        self.assertEqual(ack["phase"], "runtime-staged")

    def test_runtime_staged_join_info_is_rejected_before_staging(self):
        relation = self._relation()
        self._seed_join_info(relation, join_info_override={"phase": "runtime-staged"})
        model = self.charm.model

        with patch.object(Model, "get_secret", Mock(wraps=model.get_secret)) as get_secret:
            with self.assertRaises(HAContractException):
                self.charm._reconcile_local_runtime_info(relation)

        get_secret.assert_not_called()
        self.assertEqual(self.init_commands, [])
        self.assertNotIn(self.charm.HA_RUNTIME_INFO_KEY, relation.data[self.charm.unit])

    def test_prepared_join_info_ignores_matching_runtime_ack(self):
        relation = self._relation()
        _, join_content, _ = self._seed_join_info(
            relation, join_info_override={"phase": "prepared"}
        )
        ack = {
            "phase": "runtime-staged",
            "shared-material-id": SHARED_PAYLOAD["shared-material-id"],
            "join-material-id": join_content["join-material-id"],
        }
        self.harness.update_relation_data(
            relation.id, self.charm.unit.name, {self.charm.HA_RUNTIME_INFO_KEY: json.dumps(ack)}
        )

        self.charm._reconcile_local_runtime_info(relation)

        self.assertEqual(self.init_commands, [])
        self.assertEqual(
            json.loads(relation.data[self.charm.unit][self.charm.HA_RUNTIME_INFO_KEY]), ack
        )

    def test_partial_publication_is_a_silent_gap(self):
        relation = self._relation()
        unit_join_info = {
            "controller-id": "0",
            "join-secret": "secret:missing-shared-keys",
            "join-material-id": "sentinel-join-material-id",
            "phase": "admitted",
        }
        with (
            patch.object(MachinesControllerCharm, "_reconcile_local_runtime_info"),
            patch(
                "configchangesocket.ConfigChangeSocketClient.get_controller_agent_id",
                return_value="0",
            ),
            patch("configchangesocket.ConfigChangeSocketClient.reload_config"),
        ):
            self.harness.update_relation_data(
                relation.id,
                APP_NAME,
                {self.charm.HA_JOIN_INFO_KEY: json.dumps({self.charm.unit.name: unit_join_info})},
            )
        self.charm._reconcile_local_runtime_info(relation)
        self.assertEqual(self.init_commands, [])
        self.assertEqual(os.listdir(self.stage_root.name), [])
        self.assertNotIn(self.charm.HA_RUNTIME_INFO_KEY, relation.data[self.charm.unit])

    def test_mismatched_join_info_or_secret_fails_before_staging(self):
        for join_info, shared_id, join_content, case in (
            ({"controller-id": "9"}, None, None, "controller id mismatch"),
            ({"join-material-id": "other"}, None, None, "join material ID mismatch"),
            (None, "other", None, "shared secret material ID mismatch"),
            (None, None, {"shared-material-id": "other"}, "join secret shared ID mismatch"),
        ):
            with self.subTest(case=case):
                relation = self._relation()
                self._seed_join_info(
                    relation,
                    join_info_override=join_info,
                    shared_material_id=shared_id,
                    join_content_override=join_content,
                )
                with self.assertRaises(HAContractException):
                    self.charm._reconcile_local_runtime_info(relation)
                self.assertEqual(self.init_commands, [])
                self.assertEqual(os.listdir(self.stage_root.name), [])
                self.assertNotIn(self.charm.HA_RUNTIME_INFO_KEY, relation.data[self.charm.unit])

    def test_matching_acknowledgement_skips_fetch_and_replay(self):
        relation = self._relation()
        _, join_content, _ = self._seed_join_info(relation)
        ack = {
            "phase": "runtime-staged",
            "shared-material-id": SHARED_PAYLOAD["shared-material-id"],
            "join-material-id": join_content["join-material-id"],
        }
        model = self.charm.model
        # Writing the ack fires relation-changed, whose handler must skip
        # the healthy unit; the direct call below proves the same.
        with patch.object(Model, "get_secret", Mock(wraps=model.get_secret)) as get_secret:
            self.harness.update_relation_data(
                relation.id,
                self.charm.unit.name,
                {self.charm.HA_RUNTIME_INFO_KEY: json.dumps(ack)},
            )
            self.charm._reconcile_local_runtime_info(relation)
        get_secret.assert_not_called()
        self.assertEqual(self.init_commands, [])
        self.assertEqual(os.listdir(self.stage_root.name), [])

    def test_changed_app_shared_id_invalidates_a_completed_acknowledgement(self):
        relation = self._relation()
        shared, _, _ = self._seed_join_info(relation)
        self.charm._reconcile_local_runtime_info(relation)
        ack = relation.data[self.charm.unit][self.charm.HA_RUNTIME_INFO_KEY]
        self.assertEqual(len(self.init_commands), 1)

        # A changed application ID must not be hidden by an old unit ack,
        # even though the per-unit join info and join ID did not change.
        with (
            patch.object(JujuControllerCharm, "_update_bind_addresses"),
            patch.object(MachinesControllerCharm, "_reconcile_local_runtime_info"),
        ):
            self.harness.update_relation_data(
                relation.id, APP_NAME, {self.charm.HA_SHARED_MATERIAL_ID_KEY: "new-shared-id"}
            )

        model = self.charm.model
        with patch.object(Model, "get_secret", Mock(wraps=model.get_secret)) as get_secret:
            with self.assertRaisesRegex(HAContractException, "shared secret material ID"):
                self.charm._reconcile_local_runtime_info(relation)

        get_secret.assert_called_once_with(id=shared.id)
        self.assertEqual(len(self.init_commands), 1)
        self.assertEqual(relation.data[self.charm.unit][self.charm.HA_RUNTIME_INFO_KEY], ack)
        self.assertEqual(os.listdir(self.stage_root.name), [])

    def test_incomplete_or_stale_acknowledgement_does_not_skip_staging(self):
        for field in ("phase", "shared-material-id", "join-material-id"):
            with self.subTest(field=field):
                relation = self._relation()
                _, join_content, _ = self._seed_join_info(relation)
                ack = {
                    "phase": "runtime-staged",
                    "shared-material-id": SHARED_PAYLOAD["shared-material-id"],
                    "join-material-id": join_content["join-material-id"],
                }
                ack[field] = "admitted" if field == "phase" else "stale-material-id"
                self.harness.update_relation_data(
                    relation.id,
                    self.charm.unit.name,
                    {self.charm.HA_RUNTIME_INFO_KEY: json.dumps(ack)},
                )
                self.init_commands.clear()

                self.charm._reconcile_local_runtime_info(relation)

                self.assertEqual(len(self.init_commands), 1)
                updated = json.loads(
                    relation.data[self.charm.unit][self.charm.HA_RUNTIME_INFO_KEY]
                )
                self.assertEqual(
                    updated["shared-material-id"], SHARED_PAYLOAD["shared-material-id"]
                )
                self.assertEqual(updated["join-material-id"], join_content["join-material-id"])

    def test_valid_join_info_stages_tokenised_config_and_acks(self):
        relation = self._relation()
        _, join_content, _ = self._seed_join_info(relation)
        model = self.charm.model

        with patch.object(Model, "get_secret", Mock(wraps=model.get_secret)) as get_secret:
            self.charm._reconcile_local_runtime_info(relation)

        self.assertEqual(get_secret.call_count, 2)
        for call in get_secret.call_args_list:
            self.assertEqual(set(call.kwargs), {"id"})

        self.assertEqual(len(self.init_commands), 1)
        command = self.init_commands[0]
        self.assertEqual(command[:4], ["snap", "run", "jujud.init", "--mode=controller-join"])
        staged_dir = command[4]
        self.assertTrue(staged_dir.startswith(os.path.join(self.stage_root.name, "")))
        self.assertEqual(self.staged_state["dir_mode"], 0o700)
        self.assertEqual(self.staged_state["file_mode"], 0o600)

        staged = self.staged_state["yaml"]
        self.assertEqual(
            set(staged),
            {
                "controller-id",
                "controller-uuid",
                "controller-model-uuid",
                "data-dir",
                "log-dir",
                "socket-dir",
                "shared-agent-dir",
                "api-port",
                "agent-password",
                "ca-cert",
                "ca-private-key",
                "controller-cert",
                "controller-private-key",
            },
        )
        self.assertEqual(staged["controller-id"], "0")
        self.assertEqual(staged["api-port"], 17070)
        self.assertEqual(staged["data-dir"], "@SNAP_DATA@")
        self.assertEqual(staged["log-dir"], "@SNAP_COMMON@/logs")
        self.assertEqual(staged["socket-dir"], "@SNAP_COMMON@/sockets")
        self.assertEqual(staged["shared-agent-dir"], "@SNAP_COMMON@")
        self.assertEqual(staged["agent-password"], join_content["controller-node-password"])
        self.assertEqual(staged["ca-cert"], SHARED_PAYLOAD["ca-cert"])

        # The stage directory is removed; only the ack is published.
        self.assertEqual(os.listdir(self.stage_root.name), [])
        expected_ack = {
            "phase": "runtime-staged",
            "shared-material-id": SHARED_PAYLOAD["shared-material-id"],
            "join-material-id": JOIN_PAYLOAD["join-material-id"],
        }
        self.assertEqual(
            json.loads(relation.data[self.charm.unit][self.charm.HA_RUNTIME_INFO_KEY]),
            expected_ack,
        )

    def test_leader_local_fetch_preserves_owner_labels(self):
        relation = self._relation()
        self._seed_join_info(relation)
        model = self.charm.model

        # Leadership fires leader_elected, whose local reconcile performs
        # both consumer fetches for the (leader) local unit.
        with patch.object(Model, "get_secret", Mock(wraps=model.get_secret)) as get_secret:
            self.harness.set_leader(True)

        # Every consumer fetch passes the reference only, never a label.
        self.assertEqual(get_secret.call_count, 2)
        for call in get_secret.call_args_list:
            self.assertEqual(set(call.kwargs), {"id"})
        self.assertEqual(len(self.init_commands), 1)
        # The deterministic owner labels remain retrievable afterwards.
        self.assertEqual(
            self.charm._ha_owner_secret(self.charm._ha_shared_secret_label()).get_content(),
            SHARED_PAYLOAD,
        )
        self.assertEqual(
            self.charm._ha_owner_secret(
                self.charm._ha_join_secret_label(self.charm.unit.name)
            ).get_content()["unit-name"],
            self.charm.unit.name,
        )

    def test_init_failure_is_redacted_and_leaves_no_ack(self):
        relation = self._relation()
        self._seed_join_info(relation)
        self.init_result["returncode"] = 1

        with self.assertRaises(HABootstrapInfoException) as cm:
            self.charm._reconcile_local_runtime_info(relation)

        self.assertEqual(str(cm.exception), "controller-join init failed with exit status 1")
        self.assertNotIn("sentinel-stdout", str(cm.exception))
        self.assertNotIn("sentinel-stderr", str(cm.exception))
        self.assertNotIn(self.stage_root.name, str(cm.exception))
        self.assertEqual(os.listdir(self.stage_root.name), [])
        self.assertNotIn(self.charm.HA_RUNTIME_INFO_KEY, relation.data[self.charm.unit])

    def test_init_timeout_is_redacted_and_leaves_no_ack(self):
        relation = self._relation()
        self._seed_join_info(relation)

        with patch.object(
            machine_charm.subprocess,
            "run",
            side_effect=subprocess.TimeoutExpired(
                cmd=["snap", "run", "sentinel-staged-path"],
                timeout=MachinesControllerCharm._HA_INIT_TIMEOUT_SECONDS,
            ),
        ):
            with self.assertRaises(HABootstrapInfoException) as cm:
                self.charm._reconcile_local_runtime_info(relation)

        self.assertEqual(str(cm.exception), "controller-join init command timed out")
        # The timeout exception carries the command line; it must not
        # reach the hook error.
        self.assertNotIn("sentinel-staged-path", str(cm.exception))
        self.assertEqual(os.listdir(self.stage_root.name), [])
        self.assertNotIn(self.charm.HA_RUNTIME_INFO_KEY, relation.data[self.charm.unit])

    def test_stale_stage_dirs_are_swept_before_staging(self):
        relation = self._relation()
        self._seed_join_info(relation)
        corpse = os.path.join(self.stage_root.name, "jujud-init-corpse")
        os.makedirs(corpse)
        with open(os.path.join(corpse, "runtime.conf"), "w") as corpse_file:
            corpse_file.write("sentinel-corpse")

        self.charm._reconcile_local_runtime_info(relation)

        # The corpse from a killed hook is gone, the fresh stage ran and
        # was cleaned up, and the acknowledgement is written.
        self.assertFalse(os.path.exists(corpse))
        self.assertEqual(len(self.init_commands), 1)
        self.assertEqual(os.listdir(self.stage_root.name), [])
        ack = json.loads(relation.data[self.charm.unit][self.charm.HA_RUNTIME_INFO_KEY])
        self.assertEqual(ack["phase"], "runtime-staged")

    def test_cleanup_failure_after_init_failure_preserves_init_error(self):
        relation = self._relation()
        self._seed_join_info(relation)
        self.init_result["returncode"] = 1

        with patch.object(machine_charm.shutil, "rmtree", side_effect=OSError("sentinel-path")):
            with self.assertRaises(HABootstrapInfoException) as cm:
                self.charm._reconcile_local_runtime_info(relation)

        # The init exit status is the actionable error; the cleanup
        # failure does not replace it.
        self.assertEqual(str(cm.exception), "controller-join init failed with exit status 1")
        self.assertNotIn("sentinel-path", str(cm.exception))
        self.assertNotIn(self.charm.HA_RUNTIME_INFO_KEY, relation.data[self.charm.unit])

    def test_cleanup_failure_on_success_fails_hook_without_ack(self):
        relation = self._relation()
        self._seed_join_info(relation)

        with patch.object(machine_charm.shutil, "rmtree", side_effect=OSError("sentinel-path")):
            with self.assertRaises(HABootstrapInfoException) as cm:
                self.charm._reconcile_local_runtime_info(relation)

        self.assertEqual(
            str(cm.exception),
            "failed to remove the runtime configuration staging directory",
        )
        self.assertNotIn("sentinel-path", str(cm.exception))
        self.assertNotIn(self.charm.HA_RUNTIME_INFO_KEY, relation.data[self.charm.unit])

    def test_machine_staging_does_not_depend_on_pebble_environment(self):
        relation = self._relation()
        self._seed_join_info(relation)
        with patch.dict(os.environ, {"PEBBLE_SOCKET": "/tmp/pebble.sock"}):
            self.charm._reconcile_local_runtime_info(relation)
        self.assertEqual(len(self.init_commands), 1)
        self.assertEqual(os.listdir(self.stage_root.name), [])
        self.assertIn(self.charm.HA_RUNTIME_INFO_KEY, relation.data[self.charm.unit])

    def test_start_wiring_stages_local_runtime(self):
        relation = self._relation()
        self._seed_join_info(relation)

        self.harness.charm.on.start.emit()
        self.assertEqual(len(self.init_commands), 1)
        ack = json.loads(relation.data[self.charm.unit][self.charm.HA_RUNTIME_INFO_KEY])
        self.assertEqual(ack["phase"], "runtime-staged")


EXPORT_SHARED_MATERIAL_ID = "sentinel-export-shared-material-id"


def shared_payload_from_export(shared_material_id):
    """A shared payload whose stable values match the export fixture."""
    return {
        "shared-material-id": shared_material_id,
        "controller-uuid": HA_EXPORT_INFO["controller_uuid"],
        "controller-model-uuid": HA_EXPORT_INFO["controller_model_uuid"],
        "ca-cert": HA_EXPORT_INFO["ca_cert"],
        "ca-private-key": HA_EXPORT_INFO["ca_private_key"],
        "controller-cert": HA_EXPORT_INFO["controller_cert"],
        "controller-private-key": HA_EXPORT_INFO["controller_private_key"],
    }


def join_payload_for(unit_number, shared_material_id, password="sentinel-node-password"):
    """A join payload for controller/<unit_number> with the given shared material."""
    return {
        "join-material-id": f"sentinel-join-material-id-{unit_number}",
        "unit-name": f"{APP_NAME}/{unit_number}",
        "controller-id": str(unit_number),
        "controller-node-password": password,
        "shared-material-id": shared_material_id,
    }


def join_info_for(unit_number, join_reference):
    return {
        "controller-id": str(unit_number),
        "join-secret": join_reference,
        "join-material-id": f"sentinel-join-material-id-{unit_number}",
        "phase": "admitted",
    }


class TestRecoveryAndCleanup(unittest.TestCase):
    """Leader recovery and departure cleanup tests."""

    def setUp(self):
        for method in (
            "set_charm_tracing_config",
            "set_workload_tracing_config",
            "set_loki_endpoint",
        ):
            patcher = patch(f"controlsocket.ControlSocketClient.{method}")
            patcher.start()
            self.addCleanup(patcher.stop)
        export_patcher = patch.object(
            machine_charm.MachineControlSocketClient,
            "get_controller_bootstrap_info",
            return_value=HA_EXPORT_INFO,
        )
        self.mock_export = export_patcher.start()
        self.addCleanup(export_patcher.stop)
        admission_patcher = patch.object(
            machine_charm.MachineControlSocketClient, "ensure_controller_node"
        )
        self.mock_admission = admission_patcher.start()
        self.addCleanup(admission_patcher.stop)
        for target in (
            "configchangesocket.ConfigChangeSocketClient.get_controller_agent_id",
            "configchangesocket.ConfigChangeSocketClient.reload_config",
        ):
            patcher = patch(target, return_value="1")
            patcher.start()
            self.addCleanup(patcher.stop)
        open_patcher = patch("builtins.open", mock_open(read_data=agent_conf))
        open_patcher.start()
        self.addCleanup(open_patcher.stop)

        self.harness = Harness(MachinesControllerCharm, meta=CHARM_META, config=CHARM_CONFIG)
        self.addCleanup(self.harness.cleanup)
        self.harness.begin()
        self.charm = self.harness.charm

    def _relation(self, units=()):
        relation_id = self.harness.add_relation("dbcluster", APP_NAME)
        for unit in units:
            self.harness.add_relation_unit(relation_id, unit)
        return self.harness.model.get_relation("dbcluster", relation_id)

    def _publish(self, relation, updates):
        with (
            patch.object(MachinesControllerCharm, "_reconcile_leader_ha_bootstrap_info"),
            patch.object(MachinesControllerCharm, "_reconcile_local_runtime_info"),
            patch("ops.model.Model.get_binding"),
        ):
            self.harness.update_relation_data(relation.id, APP_NAME, updates)

    def _seed_unit(self, unit_number, shared_material_id=EXPORT_SHARED_MATERIAL_ID):
        """Create a unit's owner join secret and return (secret, content)."""
        unit_name = f"{APP_NAME}/{unit_number}"
        content = join_payload_for(unit_number, shared_material_id)
        secret = self.charm._ha_create_owner_secret(
            self.charm._ha_join_secret_label(unit_name), content
        )
        return secret, content

    def _departed_event(self, relation, unit_number=None):
        event = Mock()
        event.relation = relation
        if unit_number is None:
            event.departing_unit = self.charm.unit
        else:
            departing = Mock()
            departing.name = f"{APP_NAME}/{unit_number}"
            event.departing_unit = departing
        return event

    def test_join_secret_without_join_info_is_reused_not_replaced(self):
        self.harness.set_leader(True)
        relation = self._relation([f"{APP_NAME}/1"])
        shared = self.charm._ha_create_owner_secret(
            self.charm._ha_shared_secret_label(),
            shared_payload_from_export(EXPORT_SHARED_MATERIAL_ID),
        )
        join, join_content = self._seed_unit(1)
        self._publish(
            relation,
            {
                self.charm.HA_BOOTSTRAP_INFO_SECRET_KEY: shared.id,
                self.charm.HA_SHARED_MATERIAL_ID_KEY: EXPORT_SHARED_MATERIAL_ID,
                self.charm.HA_RUNTIME_API_PORT_KEY: "17070",
            },
        )

        with (
            patch.object(Application, "add_secret") as mock_add,
            patch.object(Secret, "set_content", autospec=True) as mock_set_content,
        ):
            self.charm._reconcile_leader_ha_bootstrap_info(relation)
            self.mock_admission.assert_not_called()
            prepared = self.charm._ha_parse_join_info(
                relation.data[self.charm.app][self.charm.HA_JOIN_INFO_KEY]
            )[f"{APP_NAME}/1"]
            self.assertEqual(prepared["phase"], "prepared")
            self.assertEqual(prepared["join-secret"], join.id)
            begin_next_ha_hook(self.charm)
            self.charm._reconcile_leader_ha_bootstrap_info(relation)
        mock_add.assert_not_called()
        mock_set_content.assert_not_called()

        self.mock_admission.assert_called_once()
        self.assertEqual(self.mock_admission.call_args.args[0], "1")
        self.assertEqual(
            self.mock_admission.call_args.args[1],
            join_content["controller-node-password"],
        )
        join_info_by_unit = self.charm._ha_parse_join_info(
            relation.data[self.charm.app][self.charm.HA_JOIN_INFO_KEY]
        )
        unit_join_info = join_info_by_unit[f"{APP_NAME}/1"]
        self.assertEqual(unit_join_info["phase"], "admitted")
        self.assertEqual(unit_join_info["join-material-id"], join_content["join-material-id"])
        self.assertEqual(unit_join_info["join-secret"], join.id)

    def test_completed_ack_without_join_info_does_not_re_admit(self):
        self.harness.set_leader(True)
        relation = self._relation([f"{APP_NAME}/1"])
        shared = self.charm._ha_create_owner_secret(
            self.charm._ha_shared_secret_label(),
            shared_payload_from_export(EXPORT_SHARED_MATERIAL_ID),
        )
        join, _ = self._seed_unit(1)
        self._publish(
            relation,
            {
                self.charm.HA_BOOTSTRAP_INFO_SECRET_KEY: shared.id,
                self.charm.HA_SHARED_MATERIAL_ID_KEY: EXPORT_SHARED_MATERIAL_ID,
                self.charm.HA_RUNTIME_API_PORT_KEY: "17070",
            },
        )
        ack = {
            "phase": "runtime-staged",
            "shared-material-id": EXPORT_SHARED_MATERIAL_ID,
            "join-material-id": "sentinel-join-material-id-1",
        }
        with (
            patch.object(JujuControllerCharm, "_update_bind_addresses"),
            patch.object(MachinesControllerCharm, "_reconcile_leader_ha_bootstrap_info"),
        ):
            self.harness.update_relation_data(
                relation.id, f"{APP_NAME}/1", {self.charm.HA_RUNTIME_INFO_KEY: json.dumps(ack)}
            )

        self.charm._reconcile_leader_ha_bootstrap_info(relation)

        self.mock_admission.assert_not_called()
        self.assertNotIn(self.charm.HA_JOIN_INFO_KEY, relation.data[self.charm.app])
        recovered = self.charm._ha_owner_secret(self.charm._ha_join_secret_label(f"{APP_NAME}/1"))
        self.assertEqual(recovered.get_info().id, join.id)

    def test_completed_unit_is_untouched(self):
        self.harness.set_leader(True)
        relation = self._relation([f"{APP_NAME}/1"])
        shared = self.charm._ha_create_owner_secret(
            self.charm._ha_shared_secret_label(),
            shared_payload_from_export(EXPORT_SHARED_MATERIAL_ID),
        )
        join, _ = self._seed_unit(1)
        join_info = self.charm._ha_serialise_join_info({
            f"{APP_NAME}/1": join_info_for(1, join.id)
        })
        self._publish(
            relation,
            {
                self.charm.HA_BOOTSTRAP_INFO_SECRET_KEY: shared.id,
                self.charm.HA_SHARED_MATERIAL_ID_KEY: EXPORT_SHARED_MATERIAL_ID,
                self.charm.HA_RUNTIME_API_PORT_KEY: "17070",
                self.charm.HA_JOIN_INFO_KEY: join_info,
            },
        )
        ack = {
            "phase": "runtime-staged",
            "shared-material-id": EXPORT_SHARED_MATERIAL_ID,
            "join-material-id": "sentinel-join-material-id-1",
        }
        self._publish(relation, {})
        self.harness.update_relation_data(
            relation.id, f"{APP_NAME}/1", {"ha-runtime-info": json.dumps(ack)}
        )

        with patch.object(Secret, "set_content", autospec=True) as mock_set_content:
            self.charm._reconcile_leader_ha_bootstrap_info(relation)
        mock_set_content.assert_not_called()
        self.mock_admission.assert_not_called()
        self.assertEqual(relation.data[self.charm.app][self.charm.HA_JOIN_INFO_KEY], join_info)

    def test_successor_preserves_completed_join_info_with_qualified_reference(self):
        self.harness.set_leader(True)
        relation = self._relation([f"{APP_NAME}/1"])
        shared = self.charm._ha_create_owner_secret(
            self.charm._ha_shared_secret_label(),
            shared_payload_from_export(EXPORT_SHARED_MATERIAL_ID),
        )
        join, content = self._seed_unit(1)
        secret_id = join.id.removeprefix("secret:")
        qualified = f"secret://{self.charm.model.uuid}/{secret_id}"
        admitted = join_info_for(1, qualified)
        self._publish(
            relation,
            {
                self.charm.HA_BOOTSTRAP_INFO_SECRET_KEY: shared.id,
                self.charm.HA_SHARED_MATERIAL_ID_KEY: EXPORT_SHARED_MATERIAL_ID,
                self.charm.HA_RUNTIME_API_PORT_KEY: "17070",
                self.charm.HA_JOIN_INFO_KEY: json.dumps({f"{APP_NAME}/1": admitted}),
            },
        )
        ack = {
            "phase": "runtime-staged",
            "shared-material-id": EXPORT_SHARED_MATERIAL_ID,
            "join-material-id": content["join-material-id"],
        }
        with (
            patch.object(JujuControllerCharm, "_update_bind_addresses"),
            patch.object(MachinesControllerCharm, "_reconcile_leader_ha_bootstrap_info"),
        ):
            self.harness.update_relation_data(
                relation.id, f"{APP_NAME}/1", {self.charm.HA_RUNTIME_INFO_KEY: json.dumps(ack)}
            )

        self.charm._reconcile_leader_ha_bootstrap_info(relation)

        self.mock_admission.assert_not_called()
        join_info_by_unit = self.charm._ha_parse_join_info(
            relation.data[self.charm.app][self.charm.HA_JOIN_INFO_KEY]
        )
        self.assertEqual(join_info_by_unit[f"{APP_NAME}/1"], admitted)
        self.assertEqual(self.harness.get_secret_revisions(join.id), [1])

    def test_join_secret_with_wrong_shared_material_fails_before_admission(self):
        self.harness.set_leader(True)
        relation = self._relation([f"{APP_NAME}/1"])
        shared = self.charm._ha_create_owner_secret(
            self.charm._ha_shared_secret_label(),
            shared_payload_from_export(EXPORT_SHARED_MATERIAL_ID),
        )
        join, _ = self._seed_unit(1, shared_material_id="different-shared-material")
        prepared = dict(join_info_for(1, join.id), phase="prepared")
        self._publish(
            relation,
            {
                self.charm.HA_BOOTSTRAP_INFO_SECRET_KEY: shared.id,
                self.charm.HA_SHARED_MATERIAL_ID_KEY: EXPORT_SHARED_MATERIAL_ID,
                self.charm.HA_RUNTIME_API_PORT_KEY: "17070",
                self.charm.HA_JOIN_INFO_KEY: json.dumps({f"{APP_NAME}/1": prepared}),
            },
        )

        with self.assertRaises(HAContractException):
            self.charm._reconcile_leader_ha_bootstrap_info(relation)

        self.mock_admission.assert_not_called()
        self.assertEqual(
            self.charm._ha_parse_join_info(
                relation.data[self.charm.app][self.charm.HA_JOIN_INFO_KEY]
            ),
            {f"{APP_NAME}/1": prepared},
        )
        self.assertEqual(self.harness.get_secret_revisions(join.id), [1])

    def test_socket_absent_successor_fails_redacted_then_resumes(self):
        self.harness.set_leader(True)
        relation = self._relation([f"{APP_NAME}/1"])
        shared = self.charm._ha_create_owner_secret(
            self.charm._ha_shared_secret_label(),
            shared_payload_from_export(EXPORT_SHARED_MATERIAL_ID),
        )
        join_live, _ = self._seed_unit(1)
        stale_secret, _ = self._seed_unit(2)
        join_info = self.charm._ha_serialise_join_info({
            f"{APP_NAME}/2": join_info_for(2, stale_secret.id),
        })
        self._publish(
            relation,
            {
                self.charm.HA_BOOTSTRAP_INFO_SECRET_KEY: shared.id,
                self.charm.HA_SHARED_MATERIAL_ID_KEY: EXPORT_SHARED_MATERIAL_ID,
                self.charm.HA_RUNTIME_API_PORT_KEY: "17070",
                self.charm.HA_JOIN_INFO_KEY: join_info,
            },
        )

        self.mock_export.side_effect = SocketConnectionError("sentinel-socket-error")
        with self.assertRaises(HABootstrapInfoException) as cm:
            self.harness.charm.on.leader_elected.emit()
        self.assertIn("local control socket unavailable", str(cm.exception))
        self.assertNotIn("sentinel-socket-error", str(cm.exception))
        self.mock_admission.assert_not_called()
        self.assertEqual(relation.data[self.charm.app][self.charm.HA_JOIN_INFO_KEY], join_info)
        self.charm._ha_owner_secret(self.charm._ha_join_secret_label(f"{APP_NAME}/2"))

        # Once the socket exists, the same durable join info drives recovery.
        self.mock_export.side_effect = None
        self.charm._reconcile_leader_ha_bootstrap_info(relation)
        self.mock_admission.assert_not_called()
        join_info_by_unit = self.charm._ha_parse_join_info(
            relation.data[self.charm.app][self.charm.HA_JOIN_INFO_KEY]
        )
        self.assertEqual(set(join_info_by_unit), {f"{APP_NAME}/1"})
        self.assertEqual(join_info_by_unit[f"{APP_NAME}/1"]["phase"], "prepared")
        with self.assertRaises(SecretNotFoundError):
            self.charm._ha_owner_secret(self.charm._ha_join_secret_label(f"{APP_NAME}/2"))

        begin_next_ha_hook(self.charm)
        self.charm._reconcile_leader_ha_bootstrap_info(relation)
        self.mock_admission.assert_called_once()
        self.assertEqual(self.mock_admission.call_args.args[0], "1")

    def test_departure_cleans_join_secret_after_topology(self):
        self.harness.set_leader(True)
        relation = self._relation([f"{APP_NAME}/1"])
        shared = self.charm._ha_create_owner_secret(
            self.charm._ha_shared_secret_label(),
            shared_payload_from_export(EXPORT_SHARED_MATERIAL_ID),
        )
        join, _ = self._seed_unit(1)
        join_info = self.charm._ha_serialise_join_info({
            f"{APP_NAME}/1": join_info_for(1, join.id)
        })
        self._publish(relation, {self.charm.HA_JOIN_INFO_KEY: join_info})

        calls = []
        original_remove = Secret.remove_all_revisions

        def remove_spy(secret_self):
            calls.append("remove-secret")
            return original_remove(secret_self)

        with (
            patch.object(
                JujuControllerCharm,
                "_update_bind_addresses",
                lambda charm_self, rel: calls.append("topology"),
            ),
            patch.object(Secret, "remove_all_revisions", remove_spy),
        ):
            self.charm._on_dbcluster_relation_departed(self._departed_event(relation, 1))

        self.assertEqual(calls, ["topology", "remove-secret"])
        with self.assertRaises(SecretNotFoundError):
            self.charm._ha_owner_secret(self.charm._ha_join_secret_label(f"{APP_NAME}/1"))
        # The shared secret is retained and no socket call was made.
        self.assertEqual(
            self.charm._ha_owner_secret(self.charm._ha_shared_secret_label()).get_content(),
            shared.get_content(),
        )
        self.mock_export.assert_not_called()
        self.mock_admission.assert_not_called()
        join_info_after = self.charm._ha_parse_join_info(
            relation.data[self.charm.app][self.charm.HA_JOIN_INFO_KEY]
        )
        self.assertNotIn(f"{APP_NAME}/1", join_info_after)

    def test_departure_cleans_prepared_secret_and_join_info(self):
        self.harness.set_leader(True)
        relation = self._relation([f"{APP_NAME}/1"])
        join, _ = self._seed_unit(1)
        prepared = dict(join_info_for(1, join.id), phase="prepared")
        self._publish(
            relation,
            {self.charm.HA_JOIN_INFO_KEY: json.dumps({f"{APP_NAME}/1": prepared})},
        )

        with patch.object(JujuControllerCharm, "_update_bind_addresses"):
            self.charm._on_dbcluster_relation_departed(self._departed_event(relation, 1))

        with self.assertRaises(SecretNotFoundError):
            self.charm._ha_owner_secret(self.charm._ha_join_secret_label(f"{APP_NAME}/1"))
        self.assertEqual(
            self.charm._ha_parse_join_info(
                relation.data[self.charm.app][self.charm.HA_JOIN_INFO_KEY]
            ),
            {},
        )
        self.mock_admission.assert_not_called()

    def test_departure_failure_preserves_join_info_for_all_units(self):
        self.harness.set_leader(True)
        relation = self._relation([f"{APP_NAME}/1", f"{APP_NAME}/2"])
        first, _ = self._seed_unit(1)
        second, _ = self._seed_unit(2)
        join_info = json.dumps({
            f"{APP_NAME}/1": dict(join_info_for(1, first.id), phase="prepared"),
            f"{APP_NAME}/2": join_info_for(2, second.id),
        })
        self._publish(relation, {self.charm.HA_JOIN_INFO_KEY: join_info})

        with patch.object(Secret, "remove_all_revisions", side_effect=ModelError("remove failed")):
            with self.assertRaises(HABootstrapInfoException):
                self.charm._on_dbcluster_relation_departed(self._departed_event(relation, 1))

        app_data = relation.data[self.charm.app]
        self.assertEqual(app_data[self.charm.HA_JOIN_INFO_KEY], join_info)
        self.charm._ha_owner_secret(self.charm._ha_join_secret_label(f"{APP_NAME}/1"))
        self.charm._ha_owner_secret(self.charm._ha_join_secret_label(f"{APP_NAME}/2"))

    def test_second_departure_is_idempotent_noop(self):
        self.harness.set_leader(True)
        relation = self._relation([f"{APP_NAME}/1"])
        join, _ = self._seed_unit(1)
        join_info = self.charm._ha_serialise_join_info({
            f"{APP_NAME}/1": join_info_for(1, join.id)
        })
        self._publish(relation, {self.charm.HA_JOIN_INFO_KEY: join_info})

        self.charm._on_dbcluster_relation_departed(self._departed_event(relation, 1))
        after_first = relation.data[self.charm.app][self.charm.HA_JOIN_INFO_KEY]

        with patch.object(Secret, "remove_all_revisions", autospec=True) as mock_remove:
            self.charm._on_dbcluster_relation_departed(self._departed_event(relation, 1))
        mock_remove.assert_not_called()
        self.assertEqual(relation.data[self.charm.app][self.charm.HA_JOIN_INFO_KEY], after_first)

    def test_departing_unit_performs_no_secret_management(self):
        self.harness.set_leader(True)
        relation = self._relation([f"{APP_NAME}/1"])
        join, _ = self._seed_unit(1)
        join_info = self.charm._ha_serialise_join_info({
            f"{APP_NAME}/1": join_info_for(1, join.id)
        })
        self._publish(relation, {self.charm.HA_JOIN_INFO_KEY: join_info})

        with (
            patch.object(MachinesControllerCharm, "_ha_owner_secret") as mock_owner,
            patch.object(JujuControllerCharm, "_update_bind_addresses") as mock_topology,
        ):
            self.charm._on_dbcluster_relation_departed(self._departed_event(relation))
        # The pre-existing early return keeps the departing unit inert:
        # no topology aggregate and no application-secret management.
        mock_owner.assert_not_called()
        mock_topology.assert_not_called()
        self.assertEqual(relation.data[self.charm.app][self.charm.HA_JOIN_INFO_KEY], join_info)

    def test_removal_failure_keeps_join_info_for_successor(self):
        self.harness.set_leader(True)
        relation = self._relation([f"{APP_NAME}/1"])
        join, _ = self._seed_unit(1)
        join_info = self.charm._ha_serialise_join_info({
            f"{APP_NAME}/1": join_info_for(1, join.id)
        })
        self._publish(relation, {self.charm.HA_JOIN_INFO_KEY: join_info})

        with patch.object(
            Secret, "remove_all_revisions", side_effect=ModelError("sentinel-model-error")
        ):
            with self.assertRaises(HABootstrapInfoException) as cm:
                self.charm._on_dbcluster_relation_departed(self._departed_event(relation, 1))
        self.assertEqual(str(cm.exception), "failed to remove a controller join secret")
        self.assertNotIn("sentinel-model-error", str(cm.exception))
        self.assertEqual(relation.data[self.charm.app][self.charm.HA_JOIN_INFO_KEY], join_info)
        self.charm._ha_owner_secret(self.charm._ha_join_secret_label(f"{APP_NAME}/1"))

    def test_successor_cleans_stale_join_info_of_departed_leader(self):
        self.harness.set_leader(True)
        relation = self._relation([f"{APP_NAME}/1"])
        shared = self.charm._ha_create_owner_secret(
            self.charm._ha_shared_secret_label(),
            shared_payload_from_export(EXPORT_SHARED_MATERIAL_ID),
        )
        join_live, _ = self._seed_unit(1)
        stale_secret, _ = self._seed_unit(2)
        join_info = self.charm._ha_serialise_join_info({
            f"{APP_NAME}/1": join_info_for(1, join_live.id),
            f"{APP_NAME}/2": join_info_for(2, stale_secret.id),
        })
        self._publish(
            relation,
            {
                self.charm.HA_BOOTSTRAP_INFO_SECRET_KEY: shared.id,
                self.charm.HA_SHARED_MATERIAL_ID_KEY: EXPORT_SHARED_MATERIAL_ID,
                self.charm.HA_RUNTIME_API_PORT_KEY: "17070",
                self.charm.HA_JOIN_INFO_KEY: join_info,
            },
        )

        self.charm._reconcile_leader_ha_bootstrap_info(relation)

        self.assertEqual(self.mock_admission.call_count, 1)
        self.assertEqual(self.mock_admission.call_args.args[0], "1")
        join_info_after = self.charm._ha_parse_join_info(
            relation.data[self.charm.app][self.charm.HA_JOIN_INFO_KEY]
        )
        self.assertEqual(set(join_info_after), {f"{APP_NAME}/1"})
        self.assertEqual(
            join_info_after[f"{APP_NAME}/1"]["join-material-id"],
            "sentinel-join-material-id-1",
        )
        with self.assertRaises(SecretNotFoundError):
            self.charm._ha_owner_secret(self.charm._ha_join_secret_label(f"{APP_NAME}/2"))
        self.charm._ha_owner_secret(self.charm._ha_join_secret_label(f"{APP_NAME}/1"))

    def test_successor_cleans_stale_join_info_in_both_phases(self):
        self.harness.set_leader(True)
        relation = self._relation([f"{APP_NAME}/1"])
        shared = self.charm._ha_create_owner_secret(
            self.charm._ha_shared_secret_label(),
            shared_payload_from_export(EXPORT_SHARED_MATERIAL_ID),
        )
        live, live_content = self._seed_unit(1)
        stale_prepared, _ = self._seed_unit(2)
        stale_admitted, _ = self._seed_unit(3)
        live_info = dict(join_info_for(1, live.id), phase="prepared")
        self._publish(
            relation,
            {
                self.charm.HA_BOOTSTRAP_INFO_SECRET_KEY: shared.id,
                self.charm.HA_SHARED_MATERIAL_ID_KEY: EXPORT_SHARED_MATERIAL_ID,
                self.charm.HA_RUNTIME_API_PORT_KEY: "17070",
                self.charm.HA_JOIN_INFO_KEY: json.dumps({
                    f"{APP_NAME}/1": live_info,
                    f"{APP_NAME}/2": dict(join_info_for(2, stale_prepared.id), phase="prepared"),
                    f"{APP_NAME}/3": join_info_for(3, stale_admitted.id),
                }),
            },
        )
        removed = []
        original_remove = Secret.remove_all_revisions

        def remove_spy(secret):
            removed.append(secret.get_info().id)
            return original_remove(secret)

        with patch.object(Secret, "remove_all_revisions", remove_spy):
            self.charm._reconcile_leader_ha_bootstrap_info(relation)

        self.mock_admission.assert_called_once_with("1", live_content["controller-node-password"])
        self.assertEqual(removed, [stale_prepared.id, stale_admitted.id])
        join_info_by_unit = self.charm._ha_parse_join_info(
            relation.data[self.charm.app][self.charm.HA_JOIN_INFO_KEY]
        )
        self.assertEqual(join_info_by_unit, {f"{APP_NAME}/1": dict(live_info, phase="admitted")})

    def test_machine_departure_cleanup_does_not_depend_on_pebble_environment(self):
        self.harness.set_leader(True)
        relation = self._relation([f"{APP_NAME}/1"])
        join, _ = self._seed_unit(1)
        join_info = self.charm._ha_serialise_join_info({
            f"{APP_NAME}/1": join_info_for(1, join.id)
        })
        self._publish(relation, {self.charm.HA_JOIN_INFO_KEY: join_info})

        with (
            patch.dict(os.environ, {"PEBBLE_SOCKET": "/tmp/pebble.sock"}),
            patch.object(Secret, "remove_all_revisions", autospec=True) as mock_remove,
            patch.object(JujuControllerCharm, "_update_bind_addresses") as mock_topology,
        ):
            self.charm._on_dbcluster_relation_departed(self._departed_event(relation, 1))
        mock_remove.assert_called_once()
        mock_topology.assert_called_once()
        self.assertEqual(
            self.charm._ha_parse_join_info(
                relation.data[self.charm.app][self.charm.HA_JOIN_INFO_KEY]
            ),
            {},
        )

    def _assert_no_sentinel(self, values, surface):
        """Assert no export sentinel appears in any of the given strings."""
        for value in values:
            for sentinel in HA_EXPORT_INFO.values():
                if isinstance(sentinel, str):
                    self.assertNotIn(sentinel, value, f"private value in {surface}")

    def test_private_sentinels_absent_from_relation_data_and_logs(self):
        """No private export value reaches any databag or charm log record."""
        self.harness.set_leader(True)
        relation = self._relation([f"{APP_NAME}/1"])
        password = "sentinel-controller-node-password"

        captured: list = []
        handler = RecordingHandler(captured)
        loggers = (controller_charm.logger, machine_charm.logger)
        original_levels = [logger.level for logger in loggers]
        for logger in loggers:
            logger.addHandler(handler)
            logger.setLevel(logging.DEBUG)
        try:
            with patch.object(
                MachinesControllerCharm, "_ha_generate_password", return_value=password
            ):
                self.charm._reconcile_leader_ha_bootstrap_info(relation)
                app_data = relation.data[self.charm.app]
                self.assertIn(self.charm.HA_JOIN_INFO_KEY, app_data)
                prepared_values = list(app_data.values())
                begin_next_ha_hook(self.charm)
                self.charm._reconcile_leader_ha_bootstrap_info(relation)
        finally:
            for logger, original_level in zip(loggers, original_levels):
                logger.setLevel(original_level)
                logger.removeHandler(handler)

        app_data = relation.data[self.charm.app]
        self.assertIn(self.charm.HA_JOIN_INFO_KEY, app_data)
        self._assert_no_sentinel(prepared_values, "prepared application data")
        self._assert_no_sentinel(app_data.values(), "application data")
        for unit in relation.units:
            self._assert_no_sentinel(relation.data[unit].values(), "a peer databag")
        self._assert_no_sentinel(captured, "charm log record")
        for value in prepared_values + list(app_data.values()) + captured:
            self.assertNotIn(password, value)

    def test_secret_remove_retires_only_notified_revision(self):
        self.harness.set_leader(True)
        shared = self.charm._ha_create_owner_secret(
            self.charm._ha_shared_secret_label(),
            shared_payload_from_export(EXPORT_SHARED_MATERIAL_ID),
        )
        # A second revision exists so removing one leaves the other.
        shared.set_content(dict(SHARED_PAYLOAD))
        self.assertEqual(self.harness.get_secret_revisions(shared.id), [1, 2])

        self.harness.trigger_secret_removal(
            shared.id, revision=1, label=self.charm._ha_shared_secret_label()
        )
        self.assertEqual(self.harness.get_secret_revisions(shared.id), [2])

        # An already-removed revision is an idempotent no-op.
        self.harness.trigger_secret_removal(
            shared.id, revision=1, label=self.charm._ha_shared_secret_label()
        )
        self.assertEqual(self.harness.get_secret_revisions(shared.id), [2])

        # Unrelated labels are ignored entirely.
        unrelated = self.charm.app.add_secret({"key": "value"}, label="unrelated-secret")
        self.harness.trigger_secret_removal(unrelated.id, revision=1, label="unrelated-secret")
        self.assertEqual(self.harness.get_secret_revisions(unrelated.id), [1])

        # The selected artifact, not the ambient Pebble environment, owns HA.
        shared.set_content(dict(SHARED_PAYLOAD, **{"ca-cert": "rotated-ca-cert"}))
        with patch.dict(os.environ, {"PEBBLE_SOCKET": "/tmp/pebble.sock"}):
            self.harness.trigger_secret_removal(
                shared.id, revision=2, label=self.charm._ha_shared_secret_label()
            )
        self.assertEqual(self.harness.get_secret_revisions(shared.id), [3])
