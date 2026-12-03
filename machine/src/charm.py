#!/usr/bin/env python3
# Copyright 2021 Canonical Ltd.
# Licensed under the GPLv3, see LICENSE file for details.

from ops.main import main

from controller_charm import JujuControllerCharm


class MachinesControllerCharm(JujuControllerCharm):
    """Controller charm for a controller running from the jujud snap."""

    @classmethod
    def _data_dir(cls) -> str:
        return "/var/snap/jujud/common"

    @classmethod
    def _runtime_config_path(cls) -> str:
        return "/var/snap/jujud/current/runtime.conf"


if __name__ == "__main__":
    main(MachinesControllerCharm)
