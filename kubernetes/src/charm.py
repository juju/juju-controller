#!/usr/bin/env python3
# Copyright 2021 Canonical Ltd.
# Licensed under the GPLv3, see LICENSE file for details.

from ops.main import main

from controller_charm import JujuControllerCharm


class KubernetesControllerCharm(JujuControllerCharm):
    """Controller charm for a controller running on a Kubernetes volume."""

    @classmethod
    def _data_dir(cls) -> str:
        return "/var/lib/juju/controller"

    @classmethod
    def _runtime_config_path(cls) -> str:
        return "/var/lib/juju/controller/runtime.conf"


if __name__ == "__main__":
    main(KubernetesControllerCharm)
