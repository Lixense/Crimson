"""Humanize launch configuration: myuri(), with the parts it is passed, or raw()
per channel, run by the driver. Nothing of it reaches the browser's config."""


import pytest

from crimson import utils
from crimson.humanize import CHANNELS, cursory, myuri, neuromotor_all, normalize, raw


def noop(*_args, **_kwargs):
    return None


@pytest.fixture
def captured_launch_config(options, monkeypatch):
    captured = {}
    real = utils.get_env_vars

    def capture_env(config, *args, **kwargs):
        captured.clear()
        captured.update(config)
        return real(config, *args, **kwargs)

    monkeypatch.setattr(utils, "OS_NAME", "lin")
    monkeypatch.setattr(utils, "get_env_vars", capture_env)

    def launch(humanize):
        options(humanize=humanize, os="linux", i_know_what_im_doing=True)
        return captured.copy()

    return launch


@pytest.mark.parametrize(
    "humanize",
    [
        None,
        False,
        True,
        {},
        {"mouse": raw()},
        {"mouse": myuri(move=noop), "keyboard": myuri(type=noop, wpm=70), "scroll": myuri(wheel=noop), "seed": 9},
        {"keyboard": raw(), "seed": 2**32 - 1},
    ],
)
def test_no_humanize_key_reaches_the_browser(captured_launch_config, humanize) -> None:
    config = captured_launch_config(humanize)
    assert not [key for key in config if key.startswith("humanize")]


def test_no_humanize_is_raw_and_humanize_true_is_neuromotor() -> None:
    for off in (None, False):
        engines, seed = normalize(off)
        assert engines == {channel: raw() for channel in CHANNELS} and seed is None
    engines, seed = normalize(True)
    assert seed is None
    expected = neuromotor_all()
    for channel in CHANNELS:
        assert engines[channel]["engine"] == "myuri"
        assert set(engines[channel]["options"]) == set(expected[channel]["options"])
        assert all(callable(fn) for fn in engines[channel]["options"].values())
    assert set(engines["mouse"]["options"]) == {"move", "point", "press"}
    assert set(engines["keyboard"]["options"]) == {"type", "key"}
    assert set(engines["scroll"]["options"]) == {"wheel"}

    # Omitted channel defaults to Neuromotor v3; explicit myuri() and raw() stay exact.
    engines, seed = normalize({"scroll": myuri(into_view=noop), "keyboard": {"engine": "myuri", "options": {"wpm": 70}}, "seed": 5})
    assert set(engines["mouse"]["options"]) == {"move", "point", "press"}
    assert engines["keyboard"] == myuri(wpm=70)
    assert engines["scroll"] == myuri(into_view=noop)
    assert seed == 5

    # Explicit myuri() on every channel remains supported.
    explicit_myuri, _ = normalize({channel: myuri() for channel in CHANNELS})
    assert explicit_myuri == {channel: myuri() for channel in CHANNELS}


def test_cursory_is_myuri() -> None:
    assert cursory() == myuri() and cursory(move=noop) == myuri(move=noop)
    engines, _seed = normalize({"mouse": {"engine": "cursory", "options": {"move": noop}}, "scroll": cursory()})
    assert engines["mouse"] == myuri(move=noop)
    assert set(engines["keyboard"]["options"]) == {"type", "key"}
    assert engines["scroll"] == myuri()


@pytest.mark.parametrize(
    "humanize",
    [1.5, 2, {"mouse": "cursory"}, {"mouse": {"engine": "auto", "options": {}}}],
)
def test_in_browser_humanization_is_refused(humanize) -> None:
    with pytest.raises(ValueError, match="the browser does not humanize input"):
        normalize(humanize)


@pytest.mark.parametrize(
    "humanize, message",
    [
        ({"touch": raw()}, "no channel"),
        ({"seed": -1}, "seed"),
        ({"seed": 2**32}, "seed"),
        ({"seed": True}, "seed"),
        ({"seed": "1"}, "seed"),
        ({"mouse": 3}, "is not an engine"),
        ({"mouse": {"engine": "myuri", "options": {"speed": 1}}}, r"myuri\(\) has no part 'speed'"),
        ({"mouse": {"engine": "cursory", "options": {"maxTime": 1}}}, r"myuri\(\) has no part 'maxTime'"),
        ({"mouse": myuri(type=noop)}, r'humanize\["mouse"\]: myuri\(type=...\) is not a mouse part'),
        ({"mouse": {"engine": "myuri", "options": {"wpm": 70}}}, r"myuri\(wpm=...\) is not a mouse part"),
        ({"keyboard": {"engine": "myuri", "options": {"type": "fast"}}}, "takes the function that replaces the part"),
        ({"mouse": {"engine": "custom", "fn": noop}}, "is not an engine"),
        ({"mouse": {"engine": "raw", "options": {"speed": 1}}}, "takes no options"),
    ],
)
def test_malformed_settings_are_refused(humanize, message) -> None:
    with pytest.raises(ValueError, match=message):
        normalize(humanize)


def test_launch_options_refuses_in_browser_humanization(captured_launch_config) -> None:
    with pytest.raises(ValueError, match="the browser does not humanize input"):
        captured_launch_config(1.5)
