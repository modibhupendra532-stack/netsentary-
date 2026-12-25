"""CLI mode parsing and compatibility checks."""

import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from run_netsentry import _parse_args


def test_multiple_capture_interfaces():
    args = _parse_args(["--collect", "--interface", "Wi-Fi", "--interface", "Ethernet 2"])
    assert args.interface == "Wi-Fi,Ethernet 2"


@pytest.mark.parametrize(("arguments", "mode"), [
    (["--live", "--interface", "Ethernet"], "live"),
    (["--collect", "--interface", "Ethernet"], "collect"),
    (["--analyze"], "analyze"),
    (["--analyze", "--forecast"], "analyze_forecast"),
])
def test_process_mode_arguments(arguments, mode):
    args = _parse_args(arguments)

    if mode == "live":
        assert args.live and args.interface == "Ethernet"
    elif mode == "collect":
        assert args.collect and args.interface == "Ethernet"
    elif mode == "analyze":
        assert args.analyze and not args.forecast
    else:
        assert args.analyze and args.forecast


@pytest.mark.parametrize("arguments", [
    ["--collect"],
    ["--collect", "--analyze", "--interface", "Ethernet"],
    ["--collect", "--live", "--interface", "Ethernet"],
    ["--collect", "--detect", "--interface", "Ethernet"],
    ["--analyze", "--interface", "Ethernet"],
    ["--analyze", "--capture"],
    ["--analyze", "--host"],
    ["--analyze", "--features"],
])
def test_invalid_process_mode_combinations(arguments):
    with pytest.raises(SystemExit) as exc:
        _parse_args(arguments)

    assert exc.value.code == 2
