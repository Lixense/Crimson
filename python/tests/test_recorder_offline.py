"""Recorder file checks must work without a browser or a license."""
import json
import math
import os
import stat
from unittest.mock import Mock

import pytest
from click.testing import CliRunner

import crimsonbrowser as sdk
from crimson import __main__ as cli


def recording():
    return {
        'format': 'crimson.recording.v1',
        'start_url': 'https://private.example.test/',
        'steps': [
            {'type': 'navigate', 'url': 'https://private.example.test/'},
            {'type': 'input', 'redacted': True, 'value': 'private fixture'},
        ],
        'summary': {'total_steps': 999},
        'network': [{'id': 'private', 'url': 'https://private.example.test/'}],
        'websockets': [{'frames': [{}, {}]}],
    }


def test_inspect_recomputes_counts_and_omits_recorded_content(tmp_path):
    expected = {
        'format': 'crimson.recording.v1', 'total_steps': 2, 'total_requests': 1,
        'websocket_frames': 2, 'redacted_steps': 1, 'actions': {'navigate': 1, 'input': 1},
    }
    data = recording()
    sdk.save_recording(data, tmp_path / 'recording.json')
    assert sdk.inspect_recording(data) == expected
    result = CliRunner().invoke(cli.cli, ['inspect', str(tmp_path), '--json'])
    assert result.exit_code == 0
    assert json.loads(result.output) == expected
    result = CliRunner().invoke(cli.cli, ['inspect', str(tmp_path / 'recording.json')])
    assert result.exit_code == 0
    assert '2 steps' in result.output and 'private' not in result.output
    assert '1 request, 2 WebSocket frames, 1 redacted step\n' in result.output


@pytest.mark.parametrize('command', ['inspect', 'replay', 'codegen'])
def test_invalid_recording_stops_before_launch(tmp_path, monkeypatch, command):
    launch = Mock(side_effect=AssertionError('Browser launch attempted'))
    monkeypatch.setattr('crimson.sync_api.Crimson', launch)
    path = tmp_path / 'recording.json'
    for source, hint in [
        ('{"private":', 'JSON'),
        (json.dumps({'format': 'private'}), 'crimson.recording.v1'),
        (json.dumps({**recording(), 'steps': [{'type': 'click'}, {'type': 'private'}]}), 'Step 2'),
        (json.dumps({**recording(), 'network': 'private'}), 'network'),
    ]:
        path.write_text(source, encoding='utf-8')
        result = CliRunner().invoke(cli.cli, [command, str(path)])
        assert result.exit_code != 0
        assert hint in result.output and 'private' not in result.output
        launch.assert_not_called()


def test_recording_save_preserves_unrelated_sibling_and_previous_file(tmp_path):
    dest = tmp_path / 'recording.json'
    other = tmp_path / 'recording.json.tmp'
    other.write_text('existing', encoding='utf-8')
    sdk.save_recording(recording(), dest)
    assert other.read_text(encoding='utf-8') == 'existing'
    with pytest.raises(TypeError):
        sdk.save_recording({'invalid': object()}, dest)
    assert sdk.load_recording(dest) == recording()
    assert set(tmp_path.iterdir()) == {dest, other}


def test_recording_save_preserves_utf8_and_existing_numeric_semantics(tmp_path):
    dest = tmp_path / 'flow.json'
    data = {**recording(), 'label': 'Café 東京', 'ratio': 1.25}
    sdk.save_recording(data, dest)
    assert dest.read_bytes() == (json.dumps(data, ensure_ascii=False, indent=2) + '\n').encode()
    data['extra'] = [float('nan'), float('inf'), -float('inf'), 2**80]
    sdk.save_recording(data, dest)
    values = sdk.load_recording(dest)['extra']
    assert math.isnan(values[0]) and values[1:] == data['extra'][1:]
    if os.name == 'posix':
        assert stat.S_IMODE(dest.stat().st_mode) == 0o600


def test_shared_private_writer_keeps_canonical_format_and_replacement_safety(tmp_path, monkeypatch):
    from crimson.licensing import _write_private_json_atomic

    dest = tmp_path / 'fixture.json'
    record = {'z': 'Café', 'a': 'plain'}
    assert _write_private_json_atomic(dest, record) == dest
    existing = (json.dumps(record, indent=2, sort_keys=True) + '\n').encode()
    assert dest.read_bytes() == existing
    if os.name == 'posix':
        assert stat.S_IMODE(dest.stat().st_mode) == 0o600
    monkeypatch.setattr(os, 'replace', Mock(side_effect=OSError('fixture')))
    for save in (lambda: _write_private_json_atomic(dest, {}), lambda: sdk.save_recording(recording(), dest)):
        with pytest.raises(OSError):
            save()
        assert dest.read_bytes() == existing
    assert list(tmp_path.iterdir()) == [dest]
