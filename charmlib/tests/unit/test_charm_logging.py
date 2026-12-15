# Copyright 2026 Canonical Ltd.
#
# SPDX-License-Identifier: LGPL-3.0-only
#
# Learn more about testing at: https://juju.is/docs/sdk/testing

"""Charm library log lines name what they act on, never secrets or relation data values.

Charm code logs through ops' JujuLogHandler, which sends only the formatted
message to ``juju debug-log``, so names and counts belong in the message.
"""

import logging
import os
import pathlib
import pwd
import subprocess
import types
import typing

import ops
import pytest
import yaml
from ops import testing

from charmlibs.seceng import base
from charmlibs.seceng.base import SecEngCharmBase
from charmlibs.seceng.server import ServerProvider, ServerRequirer

#: A relation data value shaped like a credential; no log line may carry it.
CREDENTIAL = 'sk-live-hunter2-0123456789abcdef'


class ProviderCharm(ops.CharmBase):
    """Charm fixture providing the local server relation."""

    def __init__(self, framework: ops.Framework):
        super().__init__(framework)
        self.server = ServerProvider(self)


class RequirerCharm(ops.CharmBase):
    """Charm fixture requiring the local server relation."""

    def __init__(self, framework: ops.Framework):
        super().__init__(framework)
        self.server = ServerRequirer(self)


def _provider() -> testing.Context[ProviderCharm]:
    return testing.Context(ProviderCharm, meta={'name': 'server', 'provides': {'server': {'interface': 'server'}}})


def _requirer() -> testing.Context[RequirerCharm]:
    return testing.Context(RequirerCharm, meta={'name': 'client', 'requires': {'server': {'interface': 'server'}}})


def test_a_failed_relation_update_names_the_relation_and_gives_jujus_reason(
    monkeypatch: pytest.MonkeyPatch,
    caplog: pytest.LogCaptureFixture,
) -> None:
    def refused(relation: ops.Relation, *args: object, **kwargs: object) -> typing.NoReturn:
        raise ops.ModelError('ERROR permission denied (fixture)')

    monkeypatch.setattr(ops.Relation, 'save', refused)
    relation = testing.Relation(endpoint='server', remote_app_name='client')
    context = _provider()

    caplog.set_level(logging.ERROR)
    context.run(context.on.relation_created(relation), testing.State(relations={relation}))

    [record] = [record for record in caplog.records if record.levelno == logging.ERROR]
    assert record.getMessage() == (
        f'Failed to update local service relation server/{relation.id} data: ERROR permission denied (fixture)'
    )
    assert record.exc_info is not None and isinstance(record.exc_info[1], ops.ModelError)


def test_invalid_requirer_data_names_the_unit_and_fields_but_not_the_values(
    caplog: pytest.LogCaptureFixture,
) -> None:
    relation = testing.Relation(
        endpoint='server',
        remote_app_name='client',
        remote_units_data={0: {'machine-id': CREDENTIAL}},
    )
    context = _provider()

    caplog.set_level(logging.WARNING)
    context.run(context.on.relation_changed(relation, remote_unit=0), testing.State(relations={relation}))

    assert "Local service requirer 'client/0' provided invalid relation data: ValidationError in machine-id" in (
        caplog.messages
    )
    assert CREDENTIAL not in caplog.text


def test_invalid_provider_data_names_the_unit_and_fields_but_not_the_values(
    caplog: pytest.LogCaptureFixture,
) -> None:
    relation = testing.Relation(
        endpoint='server',
        remote_app_name='server',
        remote_units_data={0: {'machine-id': CREDENTIAL, 'ready': f'"{CREDENTIAL}"'}},
    )
    context = _requirer()

    caplog.set_level(logging.WARNING)
    context.run(context.on.relation_changed(relation, remote_unit=0), testing.State(relations={relation}))

    assert (
        "Local service provider 'server/0' supplied invalid relation data: ValidationError in machine-id, ready"
        in caplog.messages
    )
    assert CREDENTIAL not in caplog.text


class SecretInstallCharm(SecEngCharmBase):
    """Charm fixture installing only its configured secrets."""

    def _install_templates(self, *, dirty_secrets: set[str] = set()) -> None:
        pass


def test_secret_installation_names_each_option_file_and_count(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: pathlib.Path,
    caplog: pytest.LogCaptureFixture,
) -> None:
    value = 'hunter2-secret-value'
    name = str(tmp_path / 'directory!mode=700,uid' / 'credentials')
    secrets_config = tmp_path / 'secrets.yaml'
    secrets_config.write_text(
        yaml.dump(  # type: ignore[no-untyped-call]
            {
                'fixture-credentials': {
                    'user': pwd.getpwuid(os.getuid()).pw_name,
                    'debconf': [{'name': 'fixture/password', 'package': 'fixture-pkg', 'template': '{password}'}],
                    'files': [{'name': name, 'template': '{password}\n'}],
                }
            }
        )
    )
    monkeypatch.setattr(SecretInstallCharm, 'secrets_config', str(secrets_config))
    selections: list[str] = []

    def escape(argv: list[str], *, input: str, **kwargs: object) -> str:
        return input

    def run(argv: list[str], *, input: str, **kwargs: object) -> subprocess.CompletedProcess[str]:
        selections.append(input)
        return subprocess.CompletedProcess(argv, 0)

    fake = types.SimpleNamespace(check_output=escape, run=run, CalledProcessError=subprocess.CalledProcessError)
    monkeypatch.setattr(base, 'subprocess', fake)
    secret = testing.Secret({'password': value})
    context = testing.Context(
        SecretInstallCharm,
        config={'options': {'fixture-credentials': {'type': 'secret'}}},
        meta={'name': 'secret-install-charm'},
    )
    state = testing.State(config={'fixture-credentials': secret.id}, secrets={secret})

    caplog.set_level(logging.DEBUG)
    context.run(context.on.config_changed(), state)

    created = tmp_path / 'directory' / 'credentials'
    assert created.read_text() == f'{value}\n' and selections == [f'fixture-pkg fixture/password password {value}']
    for expected in (
        f"Reading secrets configuration '{secrets_config}'",
        "Installing configured secret 'fixture-credentials'",
        "Queued debconf option 'fixture/password' for package 'fixture-pkg'",
        f"Created configured secrets file '{name}'",
        'Applied 1 debconf options',
    ):
        assert expected in caplog.messages
    assert value not in caplog.text, 'the secret content must never be logged'
