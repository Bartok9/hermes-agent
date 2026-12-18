"""Regression (#68247): top-level ``hermes start|stop|restart`` aliases.

Users (and agent-generated scripts) often expect supervisor-style verbs at the
root CLI. Historically only ``hermes gateway start|stop`` worked, and
``hermes stop`` printed ``invalid choice: 'stop'``. These aliases parse to the
same ``cmd_gateway`` handler with ``gateway_command`` set.
"""

from __future__ import annotations

import argparse

import pytest

from hermes_cli.subcommands.gateway import build_gateway_parser


def _parser():
    parser = argparse.ArgumentParser(prog="hermes")
    sub = parser.add_subparsers(dest="command")
    calls = []

    def _cmd_gateway(args):
        calls.append(
            (
                args.gateway_command,
                bool(getattr(args, "system", False)),
                bool(getattr(args, "all", False)),
                bool(getattr(args, "interrupt", False)),
            )
        )
        return 0

    build_gateway_parser(
        sub,
        cmd_gateway=_cmd_gateway,
        cmd_proxy=lambda _a: None,
        cmd_gateway_enroll=lambda _a: None,
    )
    return parser, calls


def test_root_stop_dispatches_like_gateway_stop():
    parser, calls = _parser()
    ns = parser.parse_args(["stop"])
    assert ns.command == "stop"
    assert ns.gateway_command == "stop"
    ns.func(ns)
    assert calls == [("stop", False, False, False)]


def test_root_start_system_all_flags():
    parser, calls = _parser()
    ns = parser.parse_args(["start", "--system", "--all"])
    ns.func(ns)
    assert calls == [("start", True, True, False)]


def test_root_restart_parity_with_nested():
    parser, calls = _parser()
    nested = parser.parse_args(["gateway", "restart", "--all", "--interrupt"])
    root = parser.parse_args(["restart", "--all", "--interrupt"])
    nested.func(nested)
    root.func(root)
    assert calls[0] == calls[1] == ("restart", False, True, True)


def test_platform_flag_parity_with_nested_parsers():
    """``--platform`` is a hidden compat flag accepted only by start/restart."""
    for verb in ("start", "restart"):
        parser, _ = _parser()
        parser.parse_args(["gateway", verb, "--platform", "linux"])
        parser.parse_args([verb, "--platform", "linux"])

    for argv in (["gateway", "stop", "--platform", "linux"], ["stop", "--platform", "linux"]):
        parser, _ = _parser()
        with pytest.raises(SystemExit):
            parser.parse_args(argv)


def test_nested_gateway_stop_still_works():
    parser, calls = _parser()
    ns = parser.parse_args(["gateway", "stop"])
    assert ns.command == "gateway"
    assert ns.gateway_command == "stop"
    ns.func(ns)
    assert calls == [("stop", False, False, False)]


def test_root_aliases_are_registered_command_names():
    from hermes_cli.subcommands._registry import SUBCOMMAND_BY_NAME

    for name in ("start", "stop", "restart"):
        assert name in SUBCOMMAND_BY_NAME
        assert "gateway" in SUBCOMMAND_BY_NAME[name].names
