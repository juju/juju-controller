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

## Testing

The Python operator framework includes a very nice harness for testing
operator behaviour without full deployment. Just `run_tests`:

    cd common
    ./run_tests

The `run_tests` script runs `ruff` lint and format checks. They will report
error but don't fix any file. To let `ruff` fix trivial errors automatically,
activate the virtualenv and run from `common/`:

```console
$ ruff check --preview --fix src/ tests/
$ ruff format --preview src/ tests/
```

We run format after check to make sure all fixes from ruff are re-formatted correctly.

## Deploying

Before you deploy your modified controller charm, you will need to pack it using Charmcraft. Both `machines/` and `kubernetes/` pack the shared source in `common/`, which requires Charmcraft's monorepo mode:
```console
$ cd machines  # or kubernetes
$ CHARMCRAFT_EXPERIMENTAL_MONOREPO=1 charmcraft pack
...
Charms packed:
    controller_[...].charm
```

If deploying on LXD, you can bootstrap Juju using the `--controller-charm-path` flag, and providing the path to your packed charm.
```console
$ juju bootstrap lxd c --controller-charm-path=[path/to/packed/charm]
```

If deploying on k8s, you need to upload the charm to Charmhub first. Register a new charm name for testing:
```console
$ charmcraft register [new-name]
```
and upload the modified charm under this name:
```console
$ charmcraft upload kubernetes/*.charm --name [new-name] --release latest/stable
Revision 1 of [new-name] created
Revision released to latest/stable
```

Then, you can bootstrap a new k8s controller, providing the Charmhub name and channel:
```console
$ juju bootstrap microk8s c \
--controller-charm-path=[new-name]
--controller-charm-channel=latest/stable
```

## Releasing

To release a new version of the controller charm, first pack the charm as above:
```console
$ CHARMCRAFT_EXPERIMENTAL_MONOREPO=1 charmcraft pack
...
Charms packed:
    controller_[...].charm
```

Then, upload under the name `juju-controller` (the packed metadata name is
`controller`; the upload target selects the Charmhub identity):
```console
$ charmcraft upload machines/*.charm --name juju-controller
Revision [XX] of 'juju-controller' created
```

Finally, release it to the relevant channels. Along with a `latest` track, we maintain a track for every minor version of Juju, e.g. `3.0`, `3.1`, etc.
```console
$ charmcraft release juju-controller --revision [XX] --channel latest/stable --channel 3.0/stable
Revision [XX] of charm 'juju-controller' released to latest/stable, 3.0/stable
```

You can also do the upload and release in a single step if you'd like:
```console
$ charmcraft upload machines/*.charm --name juju-controller --release latest/stable --release 3.0/stable
Revision [XX] of 'juju-controller' created
Revision [XX] of charm 'juju-controller' released to latest/stable, 3.0/stable
```
