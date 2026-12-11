# Copyright 2026 Canonical Ltd.
# SPDX-License-Identifier: LGPL-3.0-only

"""Journal policy isolation, idempotence and recovery."""

from pathlib import Path
import subprocess
from unittest.mock import Mock

import pytest

from charmlibs.seceng import journal


@pytest.mark.parametrize('name', ['', '../api', 'x@y', 'a\nb', '*', '+', 'a' * 201])
def test_rejects_invalid_names(name: str) -> None:
    with pytest.raises(ValueError):
        journal.namespace(name)


def test_budget_and_recovery(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    def write(path: Path, content: str, mode: int) -> None:
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(content)
        path.chmod(mode)

    monkeypatch.setattr(journal, '_write', write)
    runtime = tmp_path / 'run'
    monkeypatch.setattr(journal, '_RUNTIME', runtime)
    systemd = tmp_path / 'etc/systemd'
    call = Mock(return_value=subprocess.CompletedProcess([], 0, b'', b''))
    monkeypatch.setattr(subprocess, 'run', call)
    journal.ensure_limits('api', systemd)
    journal.ensure_limits('web', systemd)
    call.assert_not_called()
    policy = systemd / 'journald@api.conf.d/60-seceng-retention.conf'
    original = policy.read_bytes()
    assert original == b'[Journal]\nStorage=persistent\nSystemMaxUse=2G\nRuntimeMaxUse=2G\n'
    (runtime / 'journal.api').mkdir(parents=True)
    (runtime / 'journal.api/stdout').touch()
    policy.write_text('[Journal]\nSystemMaxUse=4G\n')
    call.side_effect = subprocess.TimeoutExpired('systemctl', 60)
    with pytest.raises(OSError):
        journal.ensure_limits('api', systemd)
    call.side_effect = None
    journal.ensure_limits('api', systemd)
    journal.ensure_limits('api', systemd)
    assert call.call_count == 2
    assert call.call_args.args[0] == ['/usr/bin/systemctl', 'try-restart', 'systemd-journald@api.service']
    assert policy.read_bytes() == original
    assert (systemd / 'journald@web.conf.d/60-seceng-retention.conf').read_bytes() == original
    assert not (systemd / 'journald.conf').exists()
