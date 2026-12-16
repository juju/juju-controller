# Development guide

You will need to have Python 3, Charmcraft and [uv](https://docs.astral.sh/uv/) installed.
```
sudo snap install charmcraft --classic --channel latest/stable
sudo snap install astral-uv --classic
```

## Setting up the environment

The charm source lives under `common/`. Create and activate a virtualenv with
the development requirements:

```
cd common
uv venv
source .venv/bin/activate
uv pip install ".[dev]"
```

Create the machines test virtualenv (it shares the common source and the
checked-in libraries):

```
cd ../machine
uv sync --all-groups
```

## Testing

The Python operator framework includes a very nice harness for testing
operator behaviour without full deployment. Just `run_tests` from the
repository root:

    ./run_tests

The `run_tests` script runs `ruff` lint and format checks per project. They
will report error but don't fix any file. To let `ruff` fix trivial errors
automatically, activate the project's virtualenv and run from the project
directory:

```console
$ ruff check --preview --fix src/ tests/
$ ruff format --preview src/ tests/
```

We run format after check to make sure all fixes from ruff are re-formatted correctly.

## Deploying

Before you deploy your modified controller charm, you will need to pack it using Charmcraft. Both `machine/` and `kubernetes/` pack the shared source in `common/`, which requires Charmcraft's monorepo mode:
```console
$ cd machine  # or kubernetes
$ CHARMCRAFT_EXPERIMENTAL_MONOREPO=1 charmcraft pack
...
Charms packed:
    controller_[...].charm
```

The packed archive names use the charm metadata name (`controller_...charm`),
while the Charmhub packages are topology-specific: `juju-controller` for the
machines artifacts and `juju-controller-k8s` for the Kubernetes artifacts.

If deploying on LXD, you can bootstrap Juju using the `--controller-charm-path` flag, and providing the path to your packed charm.
```console
$ juju bootstrap lxd c --controller-charm-path=[path/to/packed/charm]
```

If deploying on k8s, you need to upload the charm to Charmhub first. Register a new charm name for testing:
```console
$ charmcraft register [new-name]
```
and upload the Kubernetes artifacts under this name. `charmcraft upload`
accepts a single file, so loop over the platform artifacts:
```console
$ for FILE in kubernetes/*.charm; do charmcraft upload "$FILE" --name [new-name] --release latest/stable; done
Revision 1 of [new-name] created
Revision released to latest/stable
```

Then, you can bootstrap a new k8s controller, providing the Charmhub name and channel:
```console
$ juju bootstrap microk8s c \
--controller-charm-path=[new-name] \
--controller-charm-channel=latest/stable
```

## Releasing

To release a new version of the controller charm, pack each topology you intend to publish:
```console
$ cd machine  # or kubernetes
$ CHARMCRAFT_EXPERIMENTAL_MONOREPO=1 charmcraft pack
...
Charms packed:
    controller_[...].charm
```

Each topology publishes as its own Charmhub package: the machines artifacts
under `juju-controller` and the Kubernetes artifacts under
`juju-controller-k8s` (the packed metadata name is `controller`; the upload
target selects the Charmhub identity). `charmcraft upload` accepts a single
file, so loop over the platform artifacts:
```console
$ for FILE in machine/*.charm; do charmcraft upload "$FILE" --name juju-controller; done
Revision [XX] of 'juju-controller' created
...
$ for FILE in kubernetes/*.charm; do charmcraft upload "$FILE" --name juju-controller-k8s; done
Revision [XX] of 'juju-controller-k8s' created
...
```

Finally, release the new revisions to the relevant channels, for each package. Along with a `latest` track, we maintain a track for every minor version of Juju, e.g. `3.6`, `4.1`, etc.
```console
$ charmcraft release juju-controller --revision [XX] --channel latest/stable --channel 3.0/stable
Revision [XX] of charm 'juju-controller' released to latest/stable, 3.0/stable
$ charmcraft release juju-controller-k8s --revision [XX] --channel latest/stable --channel 3.0/stable
Revision [XX] of charm 'juju-controller-k8s' released to latest/stable, 3.0/stable
```

You can also do the upload and release in a single step per topology if you'd like:
```console
$ for FILE in machine/*.charm; do charmcraft upload "$FILE" --name juju-controller --release latest/stable --release 3.0/stable; done
Revision [XX] of 'juju-controller' created
Revision [XX] of charm 'juju-controller' released to latest/stable, 3.0/stable
...
$ for FILE in kubernetes/*.charm; do charmcraft upload "$FILE" --name juju-controller-k8s --release latest/stable --release 3.0/stable; done
Revision [XX] of 'juju-controller-k8s' created
Revision [XX] of charm 'juju-controller-k8s' released to latest/stable, 3.0/stable
...
```
