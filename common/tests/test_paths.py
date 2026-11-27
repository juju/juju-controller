# Copyright 2021 Canonical Ltd.
# Licensed under the GPLv3, see LICENSE file for details.

"""Verify the fixed topology paths declared by the artifact entry points.

The common charm source owns all controller behaviour; the only
topology-specific code is the pair of path classmethods in each entry
point. These tests load the real entry point modules and check that they
subclass the common charm, declare nothing beyond those two methods, and
produce the documented paths.
"""

import importlib.util
import pathlib
import unittest

from controller_charm import JujuControllerCharm

REPO_ROOT = pathlib.Path(__file__).resolve().parents[2]

EXPECTED_PATHS = {
    "machines": {
        "class_name": "MachinesControllerCharm",
        "data_dir": "/var/snap/jujud/common",
        "runtime_config_path": "/var/snap/jujud/current/runtime.conf",
    },
    "kubernetes": {
        "class_name": "KubernetesControllerCharm",
        "data_dir": "/var/lib/juju/controller",
        "runtime_config_path": "/var/lib/juju/controller/runtime.conf",
    },
}


def load_entry_point_class(topology):
    """Load the charm class defined by a topology entry point module."""
    path = REPO_ROOT / topology / "src" / "charm.py"
    spec = importlib.util.spec_from_file_location(f"{topology}_entry_point", path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return getattr(module, EXPECTED_PATHS[topology]["class_name"])


class TopologyPathsTest(unittest.TestCase):
    def test_entry_point_paths(self):
        for topology, expected in EXPECTED_PATHS.items():
            with self.subTest(topology=topology):
                charm_cls = load_entry_point_class(topology)

                self.assertEqual(charm_cls._data_dir(), expected["data_dir"])
                self.assertEqual(
                    charm_cls._runtime_config_path(),
                    expected["runtime_config_path"],
                )
                # The derived paths keep coming from the common base.
                self.assertEqual(
                    charm_cls._sockets_dir(),
                    f"{expected['data_dir']}/sockets",
                )
                self.assertEqual(
                    charm_cls._controller_config_path(),
                    f"{expected['data_dir']}/controller.conf",
                )

    def test_entry_points_only_override_paths(self):
        for topology, expected in EXPECTED_PATHS.items():
            with self.subTest(topology=topology):
                charm_cls = load_entry_point_class(topology)

                self.assertTrue(issubclass(charm_cls, JujuControllerCharm))
                own_names = {
                    name for name in vars(charm_cls) if not name.startswith("__")
                }
                self.assertEqual(
                    own_names,
                    {"_data_dir", "_runtime_config_path"},
                )
