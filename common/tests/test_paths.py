# Copyright 2021 Canonical Ltd.
# Licensed under the GPLv3, see LICENSE file for details.

"""Verify the fixed topology paths declared by the artifact entry points.

The common charm source owns all controller behaviour; the only
topology-specific code is the pair of path classmethods in each entry
point. These tests load the real entry point modules and check that they
subclass the common charm, declare nothing beyond those two methods at
class or module level, execute nothing beyond imports, the class
definition, and the startup guard, leave the shared base class untouched,
and produce the documented paths.
"""

import ast
import importlib.util
import pathlib
import unittest

from controller_charm import JujuControllerCharm

REPO_ROOT = pathlib.Path(__file__).resolve().parents[2]

# Captured before any entry point module is executed: an entry point must
# never monkeypatch the shared base class.
PRISTINE_BASE_CLASS_NAMES = frozenset(vars(JujuControllerCharm))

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


def load_entry_point_module(topology):
    """Load a topology entry point module from its source file."""
    path = REPO_ROOT / topology / "src" / "charm.py"
    spec = importlib.util.spec_from_file_location(f"{topology}_entry_point", path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def load_entry_point_class(topology):
    """Load the charm class defined by a topology entry point module."""
    return getattr(load_entry_point_module(topology), EXPECTED_PATHS[topology]["class_name"])


def _is_main_guard(node):
    """Report whether an If node is the `if __name__ == "__main__"` guard."""
    test = node.test
    return (
        isinstance(test, ast.Compare)
        and isinstance(test.left, ast.Name)
        and test.left.id == "__name__"
        and len(test.ops) == 1
        and isinstance(test.ops[0], ast.Eq)
        and len(test.comparators) == 1
        and isinstance(test.comparators[0], ast.Constant)
        and test.comparators[0].value == "__main__"
    )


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
                # _abc_impl is the private cache that the ABCMeta metaclass
                # adds to every class; it is machinery, not authored content.
                own_names = {
                    name
                    for name in vars(charm_cls)
                    if not name.startswith("__") and name != "_abc_impl"
                }
                self.assertEqual(
                    own_names,
                    {"_data_dir", "_runtime_config_path"},
                )

    def test_entry_point_modules_export_only_the_entry_surface(self):
        """The module namespace holds only the imports and the charm class."""
        for topology, expected in EXPECTED_PATHS.items():
            with self.subTest(topology=topology):
                module = load_entry_point_module(topology)

                names = {name for name in vars(module) if not name.startswith("__")}
                self.assertEqual(
                    names,
                    {"main", "JujuControllerCharm", expected["class_name"]},
                )
                # The base class must be the shared one, not a rebinding.
                self.assertIs(module.JujuControllerCharm, JujuControllerCharm)

    def test_entry_point_modules_have_no_top_level_side_effects(self):
        """Top-level code is imports, the charm class, and the startup guard."""
        for topology, expected in EXPECTED_PATHS.items():
            with self.subTest(topology=topology):
                tree = ast.parse((REPO_ROOT / topology / "src" / "charm.py").read_text())

                # A second class or helper function at module level would
                # be module-level behaviour outside the common source.
                classes = [node for node in tree.body if isinstance(node, ast.ClassDef)]
                self.assertEqual([node.name for node in classes], [expected["class_name"]])

                violations = []
                for node in tree.body:
                    if isinstance(node, (ast.Import, ast.ImportFrom, ast.ClassDef)):
                        continue
                    if isinstance(node, ast.If) and _is_main_guard(node):
                        non_calls = [
                            type(statement).__name__
                            for statement in node.body + node.orelse
                            if not isinstance(statement, ast.Expr)
                        ]
                        if non_calls:
                            violations.append(
                                f"non-call statements in the __main__ guard: {non_calls}"
                            )
                        continue
                    if (
                        isinstance(node, ast.Expr)
                        and isinstance(node.value, ast.Constant)
                        and isinstance(node.value.value, str)
                    ):
                        # A module docstring is documentation, not a side effect.
                        continue
                    violations.append(f"unexpected top-level {type(node).__name__}")

                self.assertEqual(
                    violations,
                    [],
                    f"{topology}: an entry point may only import, define the charm "
                    "class, carry a docstring, and call main() under the "
                    "__main__ guard",
                )

    def test_entry_points_do_not_mutate_the_shared_base(self):
        """Loading an entry point must not monkeypatch the shared base class."""
        for topology in EXPECTED_PATHS:
            with self.subTest(topology=topology):
                load_entry_point_class(topology)

                self.assertEqual(set(vars(JujuControllerCharm)), PRISTINE_BASE_CLASS_NAMES)
