#!/usr/bin/env python3
# Copyright 2023 Canonical Ltd.
# Licensed under the GPLv3, see LICENSE file for details.
import logging
import urllib

import unixsocket
from unixsocket import APIError  # noqa: F401, re-exported for charm.py

logger = logging.getLogger(__name__)


class ControlSocketClient(unixsocket.SocketClient):
    """
    Client to Juju control socket.
    """

    def __init__(self, socket_path: str, opener: urllib.request.OpenerDirector | None = None):
        super().__init__(socket_path, opener=opener)

    def add_metrics_user(self, username: str, password: str):
        resp = self.json_request(
            method="POST",
            path="/metrics-users",
            body={"username": username, "password": password},
        )
        logger.debug("result of add_metrics_user request: %r", resp)

    def remove_metrics_user(self, username: str):
        resp = self.json_request(
            method="DELETE",
            path=f"/metrics-users/{username}",
        )
        logger.debug("result of remove_metrics_user request: %r", resp)

    def set_charm_tracing_config(
        self,
        grpc_endpoint: str | None,
        http_endpoint: str | None,
        ca_cert: str | None,
    ):
        """Set the tracing configuration for the charm."""
        body = {
            "grpc_endpoint": grpc_endpoint,
            "http_endpoint": http_endpoint,
            "ca_cert": ca_cert,
        }
        resp = self.json_request(
            method="POST",
            path="/charm-tracing-config",
            body=body,
        )
        logger.debug("result of set_charm_tracing_config request: %r", resp)

    def set_workload_tracing_config(
        self,
        grpc_endpoint: str | None,
        http_endpoint: str | None,
        ca_cert: str | None,
        stack_traces: bool | None = None,
        sample_ratio: float | None = None,
        tail_sampling_threshold: str | None = None,
        insecure_skip_verify: bool | None = None,
    ):
        """Set the tracing configuration for the controller workload."""
        body = {
            "grpc_endpoint": grpc_endpoint,
            "http_endpoint": http_endpoint,
            "ca_cert": ca_cert,
        }
        if stack_traces is not None:
            body["stack_traces"] = stack_traces
        if sample_ratio is not None:
            body["sample_ratio"] = sample_ratio
        if tail_sampling_threshold is not None:
            body["tail_sampling_threshold"] = tail_sampling_threshold
        if insecure_skip_verify is not None:
            body["insecure_skip_verify"] = insecure_skip_verify
        resp = self.json_request(
            method="POST",
            path="/workload-tracing-config",
            body=body,
        )
        logger.debug("result of set_workload_tracing_config request: %r", resp)

    def add_s3_config(self, config: dict):
        resp = self.json_request(
            method="POST",
            path="/s3-config",
            body=config,
        )
        logger.debug("result of add_s3_config request: %r", resp)

    def remove_s3_config(self):
        resp = self.json_request(
            method="DELETE",
            path="/s3-config",
        )
        logger.debug("result of remove_s3_config request: %r", resp)

    def set_loki_endpoint(self, endpoint: dict):
        resp = self.json_request(
            method="POST",
            path="/loki-endpoint",
            body=endpoint,
        )
        logger.debug("result of set_loki_endpoint request: %r", resp)

    def remove_loki_endpoint(self):
        resp = self.json_request(
            method="DELETE",
            path="/loki-endpoint",
        )
        logger.debug("result of remove_loki_endpoint request: %r", resp)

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
