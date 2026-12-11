"""The runtime image alias moves only when a worker of the staged release starts."""

import hashlib
import json
import os
import pathlib
import runpy
import subprocess

import pytest

from charmlibs.seceng import _image_switch, runtime_image

from conftest import FakeSubprocess


@pytest.fixture
def root(tmp_path: pathlib.Path, writable_root: None) -> pathlib.Path:
    for version in ('1.0', '2.0'):
        (tmp_path / 'venvs' / version).mkdir(parents=True)
    return tmp_path


def _current(root: pathlib.Path, version: str) -> None:
    (root / 'current').unlink(missing_ok=True)
    os.symlink(f'venvs/{version}', root / 'current')


def _stage(root: pathlib.Path, fake_subprocess: FakeSubprocess, version: str) -> str:
    tarball = root / f'image-{version}.tar.gz'
    tarball.write_bytes(version.encode())
    calls = fake_subprocess(lambda argv: 1 if argv[1:3] == ['image', 'info'] else 0)
    fingerprint = runtime_image.stage(root, alias='runtime', version=version, tarball=tarball)
    assert fingerprint == hashlib.sha256(version.encode()).hexdigest()
    # Imported by content, the alias left where the running worker has it.
    assert [call.argv[1:3] for call in calls] == [['image', 'info'], ['image', 'import']]
    assert not any('query' in call.argv for call in calls)
    return fingerprint


def test_a_staged_image_takes_the_alias_only_when_its_release_starts(
    root: pathlib.Path, fake_subprocess: FakeSubprocess
) -> None:
    _current(root, '2.0')
    (root / runtime_image.APPLIED).write_text('1.0\n')
    fingerprint = _stage(root, fake_subprocess, '2.0')
    assert runtime_image.staged(root) == {'alias': 'runtime', 'fingerprint': fingerprint, 'version': '2.0'}
    # The old worker restarting keeps the image it launches, wherever 'current' points.
    calls = fake_subprocess(lambda argv: 0)
    assert _image_switch.switch(root, '1.0') and calls == []
    # The new release starts: the alias moves to its image, and the stage is spent.
    calls = fake_subprocess(lambda argv: 0)
    assert _image_switch.switch(root, '2.0')
    assert [call.argv[1:] for call in calls] == [
        ['query', '/1.0/images/aliases/runtime'],
        ['query', '--request', 'PUT', '--data', json.dumps({'target': fingerprint}), '/1.0/images/aliases/runtime'],
    ]
    assert (root / runtime_image.APPLIED).read_text() == '2.0\n' and runtime_image.staged(root) is None
    # Restarts of that release need nothing more.
    calls = fake_subprocess(lambda argv: 0)
    assert _image_switch.switch(root, '2.0') and calls == []


def test_a_release_whose_image_is_not_in_place_does_not_start(
    root: pathlib.Path, fake_subprocess: FakeSubprocess, monkeypatch: pytest.MonkeyPatch
) -> None:
    copy = root / runtime_image.SWITCH
    runtime_image.install(root)
    assert copy.read_text() == pathlib.Path(_image_switch.__file__).read_text()
    assert copy.stat().st_mode & 0o777 == 0o700
    assert runtime_image.prestart_command(root, '2.0') == f'/usr/bin/python3 -I {copy} 2.0'
    with pytest.raises(ValueError, match='invalid'):
        runtime_image.prestart_command(root, '../2.0')
    # A unit that names no release starts none.
    monkeypatch.setattr('sys.argv', [str(copy)])
    with pytest.raises(SystemExit) as exited:
        runpy.run_path(str(copy), run_name='__main__')
    assert exited.value.code == 1
    # 2.0 starts, its image still being imported.
    monkeypatch.setattr('sys.argv', [str(copy), '2.0'])
    (root / runtime_image.APPLIED).write_text('1.0\n')
    fake_subprocess(lambda argv: 0)
    with pytest.raises(SystemExit) as exited:
        runpy.run_path(str(copy), run_name='__main__')
    assert exited.value.code == 1
    with pytest.raises(OSError, match='could not be moved'):
        runtime_image.switch_now(root, '2.0')
    # A first alias needs creating; lxc refusing it fails the start, and the stage stays.
    _stage(root, fake_subprocess, '2.0')
    calls = fake_subprocess(lambda argv: 1)
    with pytest.raises(SystemExit) as exited:
        runpy.run_path(str(copy), run_name='__main__')
    assert exited.value.code == 1
    assert calls[-1].argv[1:4] == ['query', '--request', 'POST'] and runtime_image.staged(root) is not None
    calls = fake_subprocess(lambda argv: 1 if argv[1:] == ['query', '/1.0/images/aliases/runtime'] else 0)
    with pytest.raises(SystemExit) as exited:
        runpy.run_path(str(copy), run_name='__main__')
    assert exited.value.code == 0 and (root / runtime_image.APPLIED).read_text() == '2.0\n'


def test_an_unmanaged_alias_never_stops_a_start(root: pathlib.Path, fake_subprocess: FakeSubprocess) -> None:
    _current(root, '2.0')
    (root / runtime_image.APPLIED).write_text('1.0\n')
    runtime_image.unmanaged(root)
    calls = fake_subprocess(lambda argv: 0)
    assert _image_switch.switch(root, '2.0') and calls == []
    (root / runtime_image.PENDING).write_text('{')
    with pytest.raises(ValueError, match='unreadable'):
        _image_switch.switch(root, '2.0')


class _Lxd:
    """A stand-in for lxc that keeps images and the runtime alias as LXD would."""

    def __init__(self, monkeypatch: pytest.MonkeyPatch) -> None:
        self.images: dict[str, list[str]] = {}
        self.target: str | None = None
        self.undeletable: set[str] = set()
        self.calls: list[list[str]] = []
        monkeypatch.setattr(subprocess, 'run', self.run)

    def run(self, argv: list[str], **_kwargs: object) -> subprocess.CompletedProcess[bytes]:
        command = list(argv[1:])
        self.calls.append(command)
        rc, out, err = 0, b'', b''
        if command[:2] == ['image', 'info']:
            rc = 0 if command[2] in self.images else 1
        elif command[:2] == ['image', 'import']:
            self.images.setdefault(hashlib.sha256(pathlib.Path(command[2]).read_bytes()).hexdigest(), [])
        elif command[:2] == ['image', 'delete']:
            rc = 1 if command[2] in self.undeletable else 0
            if rc == 0:
                del self.images[command[2]]
        elif command == ['query', '/1.0/images/aliases/runtime']:
            rc, out = (0, json.dumps({'target': self.target}).encode()) if self.target else (1, b'')
        elif command[:3] == ['query', '--request', 'PUT'] or command[:3] == ['query', '--request', 'POST']:
            self.target = json.loads(command[4])['target']
        elif command[0] == 'query' and command[1].startswith('/1.0/images/'):
            fingerprint = command[1].rsplit('/', 1)[1]
            if fingerprint not in self.images:
                rc, err = 1, b'Error: Image not found'
            else:
                names = self.images[fingerprint] + (['runtime'] if fingerprint == self.target else [])
                out = json.dumps({'fingerprint': fingerprint, 'aliases': [{'name': n} for n in names]}).encode()
        return subprocess.CompletedProcess(argv, rc, out, err)


def _release(root: pathlib.Path, version: str) -> str:
    """Stage ``version``'s image and start a worker of it."""
    tarball = root / f'image-{version}.tar.gz'
    tarball.write_bytes(version.encode())
    fingerprint = runtime_image.stage(root, alias='runtime', version=version, tarball=tarball)
    _current(root, version)
    assert _image_switch.switch(root, version)
    return fingerprint


def test_pruning_keeps_the_current_and_previous_images_and_deletes_older_ones(
    root: pathlib.Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    for version in ('3.0', '4.0'):
        (root / 'venvs' / version).mkdir()
    lxd = _Lxd(monkeypatch)
    # An image the alias named before the charm recorded any.
    lxd.images['0' * 64] = []
    lxd.target = '0' * 64
    first = _release(root, '1.0')
    assert runtime_image.prune(root) == [] and set(lxd.images) == {'0' * 64, first}
    second = _release(root, '2.0')
    assert runtime_image.prune(root) == ['0' * 64]
    assert set(lxd.images) == {first, second}
    third = _release(root, '3.0')
    assert runtime_image.prune(root) == [first] and set(lxd.images) == {second, third}
    # A revert switches back to the previous image, and keeps the one it left.
    _current(root, '2.0')
    (root / runtime_image.APPLIED).write_text('3.0\n')
    tarball = root / 'image-2.0.tar.gz'
    runtime_image.stage(root, alias='runtime', version='2.0', tarball=tarball)
    assert _image_switch.switch(root, '2.0') and lxd.target == second
    assert runtime_image.prune(root) == [] and set(lxd.images) == {second, third}
    # Nothing left to prune asks lxc nothing.
    lxd.calls.clear()
    assert runtime_image.prune(root) == [] and lxd.calls == []


def test_pruning_keeps_an_image_in_use_or_beyond_reach_and_retries_it(
    root: pathlib.Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    for version in ('3.0', '4.0'):
        (root / 'venvs' / version).mkdir()
    lxd = _Lxd(monkeypatch)
    first, second, third = (_release(root, version) for version in ('1.0', '2.0', '3.0'))
    # Another alias names the first, so it stays.
    lxd.images[first].append('pinned-by-an-operator')
    staged = runtime_image.stage(root, alias='runtime', version='4.0', tarball=_tarball(root, '4.0'))
    assert runtime_image.prune(root) == [] and set(lxd.images) == {first, second, third, staged}
    assert _image_switch.read_history(root)[0] == first
    # The staged image starts; the second is now older than previous, and lxc refuses it.
    lxd.undeletable.add(second)
    _current(root, '4.0')
    assert _image_switch.switch(root, '4.0')
    assert runtime_image.prune(root) == [] and second in lxd.images
    lxd.undeletable.clear()
    lxd.images[first].clear()
    assert sorted(runtime_image.prune(root)) == sorted([first, second])
    # One deleted out of band leaves the record, never raises.
    _release(root, '1.0')
    del lxd.images[third]
    assert runtime_image.prune(root) == [] and _image_switch.read_history(root)[-2:] == [staged, first]
    assert third not in _image_switch.read_history(root)


def test_a_stage_replaced_before_any_start_is_pruned(root: pathlib.Path, monkeypatch: pytest.MonkeyPatch) -> None:
    for version in ('3.0',):
        (root / 'venvs' / version).mkdir()
    lxd = _Lxd(monkeypatch)
    first, second = _release(root, '1.0'), _release(root, '2.0')
    abandoned = runtime_image.stage(root, alias='runtime', version='3.0', tarball=_tarball(root, '3.0'))
    # A refresh to another release before the drained restart: its image is staged instead.
    (root / 'image-3.1.tar.gz').write_bytes(b'3.1 rebuilt')
    replacement = runtime_image.stage(root, alias='runtime', version='3.0', tarball=root / 'image-3.1.tar.gz')
    _current(root, '3.0')
    assert _image_switch.switch(root, '3.0') and lxd.target == replacement
    assert sorted(runtime_image.prune(root)) == sorted([abandoned, first])
    assert set(lxd.images) == {second, replacement}


def test_an_unrecorded_history_never_stops_a_start_and_unmanaged_prunes_nothing(
    root: pathlib.Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    lxd = _Lxd(monkeypatch)
    _release(root, '1.0')
    original = _image_switch.write_history

    def refuse(_root: pathlib.Path, _history: list[str]) -> None:
        raise PermissionError

    monkeypatch.setattr(_image_switch, 'write_history', refuse)
    second = _release(root, '2.0')
    assert lxd.target == second and (root / runtime_image.APPLIED).read_text() == '2.0\n'
    monkeypatch.setattr(_image_switch, 'write_history', original)
    (root / 'venvs' / '3.0').mkdir()
    _release(root, '3.0')
    runtime_image.unmanaged(root)
    lxd.calls.clear()
    assert runtime_image.prune(root) == [] and lxd.calls == []


def _tarball(root: pathlib.Path, version: str) -> pathlib.Path:
    tarball = root / f'image-{version}.tar.gz'
    tarball.write_bytes(version.encode())
    return tarball
