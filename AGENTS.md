# juju-controller Agent Rules Index

Ensure that the following documents have been read:

 - [Juju Hook Lifecycle](https://documentation.ubuntu.com/juju/3.6/reference/hook/)
 - [Operator Framework](https://documentation.ubuntu.com/ops/latest/reference/)

If guidance conflicts, Juju Hook Lifecycle rules take precedence.

The controller charms share source and libraries under `common/`. Each
topology descriptor packs that source and overlays its own `src/charm.py`
entry point. Machine-only snap installation and HA lifecycle code belong in
`machine/src/charm.py`.

## Setup

Create and activate a virtualenv, and install the development requirements:

```
cd common
virtualenv -p python3 venv
source venv/bin/activate
uv pip install ".[dev]"
```

Create the machines test virtualenv (it shares the common source and the
checked-in libraries):

```
cd ../machine
uv sync --all-groups
```

Install `astral-uv` using snaps:

```
sudo snap install astral-uv --classic
```

## Build

Install `charmcraft` using snaps:

```
sudo snap install charmcraft --classic
```

Then run charmcraft pack from a topology project directory. Both descriptors
use `../common` as their Charmcraft source, which requires Charmcraft's
monorepo mode:

```
cd machine  # or kubernetes
CHARMCRAFT_EXPERIMENTAL_MONOREPO=1 charmcraft pack -v
```

Verify the packed archives against their descriptors before uploading (the
CI build job blocks the upload on the same check):

```
./scripts/check_charm_archives.sh machine kubernetes
```

## Updating libs

The `charm-libs` declarations live in the descriptors, while the library files
belong to `common/lib`. Refresh them from a descriptor project and move the
result into the common source:

```
cd machine
charmcraft fetch-libs
rsync -a lib/charms/ ../common/lib/charms/
rm -rf lib
```

## Running Tests

- `./run_tests` — from the repository root; runs each project suite in that
  project's own virtualenv.
