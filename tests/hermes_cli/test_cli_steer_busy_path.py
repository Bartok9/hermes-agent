"""Regression tests for classic-CLI mid-run /steer dispatch.

Background
----------
/steer sent while the agent is running used to be queued through
``self._pending_input`` alongside ordinary user input.  ``process_loop``
pulls from that queue and calls ``process_command()`` — but while the
agent is running, ``process_loop`` is blocked inside ``self.chat()``.
By the time the queued /steer was pulled, ``_agent_running`` had
already flipped back to False, so ``process_command()`` took the idle
fallback (``"No agent running; queued as next turn"``) and delivered
the steer as an ordinary next-turn message.

The fix dispatches /steer inline on the UI thread when the agent is
running — matching the existing pattern for /model — so the steer
reaches ``agent.steer()`` (thread-safe) without touching the queue.

These tests exercise the detector + inline dispatch without starting a
prompt_toolkit app.
"""

from __future__ import annotations

import importlib
import sys
from unittest.mock import MagicMock, patch


def _make_cli():
    """Create a HermesCLI instance with prompt_toolkit stubbed out."""
    _clean_config = {
        "model": {
            "default": "anthropic/claude-opus-4.6",
            "base_url": "https://openrouter.ai/api/v1",
            "provider": "auto",
        },
        "display": {"compact": False, "tool_progress": "all"},
        "agent": {},
        "terminal": {"env_type": "local"},
    }
    clean_env = {"LLM_MODEL": "", "HERMES_MAX_ITERATIONS": ""}
    with patch.dict("os.environ", clean_env, clear=False):
        import cli as _cli_mod

        with patch.object(_cli_mod, "get_tool_definitions", return_value=[]), patch.dict(
            _cli_mod.__dict__, {"CLI_CONFIG": _clean_config}
        ):
            return _cli_mod.HermesCLI()


class TestSteerInlineDetector:
    """_should_handle_steer_command_inline gates the busy-path fast dispatch."""

    def test_detects_steer_when_agent_running(self):
        cli = _make_cli()
        cli._agent_running = True
        assert cli._should_handle_steer_command_inline("/steer focus on error handling") is True
        # /queue edits the next-turn queue mid-run instead of being queued as a raw command itself.
        assert cli._should_handle_steer_command_inline("/queue list") is True
        assert cli._should_handle_steer_command_inline("/q follow up later") is True



    def test_ignores_steer_with_attached_images(self):
        """Image payloads take the normal path; steer doesn't accept images."""
        cli = _make_cli()
        cli._agent_running = True
        assert cli._should_handle_steer_command_inline("/steer text", has_images=True) is False


class TestSteerBusyPathDispatch:
    """When the detector fires, process_command('/steer ...') must call
    agent.steer() directly rather than the idle-path fallback."""

    def test_process_command_routes_to_agent_steer(self):
        """With _agent_running=True and agent.steer present, /steer reaches
        agent.steer(payload), NOT _pending_input."""
        cli = _make_cli()
        cli._agent_running = True
        cli.agent = MagicMock()
        cli.agent.steer = MagicMock(return_value=True)
        # Make sure the idle-path fallback would be observable if taken
        cli._pending_input = MagicMock()

        cli.process_command("/steer focus on errors")

        cli.agent.steer.assert_called_once_with("focus on errors")
        cli._pending_input.put.assert_not_called()

    def test_idle_path_queues_as_next_turn(self):
        """Control — when the agent is NOT running, /steer correctly falls
        back to next-turn queue semantics.  Demonstrates why the fix was
        needed: the queue path only works when you can actually drain it."""
        cli = _make_cli()
        cli._agent_running = False
        cli.agent = MagicMock()
        cli.agent.steer = MagicMock(return_value=True)
        cli._pending_input = MagicMock()

        cli.process_command("/steer would-be-next-turn")

        # Idle path does NOT call agent.steer
        cli.agent.steer.assert_not_called()
        # It puts the payload in the queue as a normal next-turn message
        cli._pending_input.put.assert_called_once_with("would-be-next-turn")


class _FakeBuffer:
    """Records reset() text so tests can assert ordering against dispatch."""

    def __init__(self, text: str = ""):
        self.text = text
        self.reset_calls: list[str] = []
        self.append_to_history_flags: list[bool] = []

    def reset(self, append_to_history: bool = False):
        self.reset_calls.append(self.text)
        self.append_to_history_flags.append(append_to_history)
        self.text = ""


class TestInlineSteerBufferClear:
    """Regression for #34569: submitted /steer must not linger in the input box."""

    def test_buffer_cleared_before_dispatch(self):
        from types import SimpleNamespace

        from hermes_cli.cli_tui.inline_commands import enter_inline_command

        cli = _make_cli()
        cli._agent_running = True
        cli.agent = MagicMock()
        cli.agent.steer = MagicMock(return_value=True)
        buf = _FakeBuffer("/steer focus on errors")
        observed = {}

        def _spy(cmd):
            observed["text_at_dispatch"] = buf.text
            observed["resets_at_dispatch"] = len(buf.reset_calls)
            return True

        event = SimpleNamespace(
            app=SimpleNamespace(current_buffer=buf, invalidate=lambda: None, is_running=False)
        )
        with patch.object(cli, "process_command", side_effect=_spy):
            handled = enter_inline_command(cli, event, "/steer focus on errors", False)

        assert handled is True
        assert observed["text_at_dispatch"] == ""
        assert observed["resets_at_dispatch"] == 1
        assert buf.reset_calls == ["/steer focus on errors"]
        assert buf.append_to_history_flags == [True]
        assert buf.text == ""

    def test_buffer_cleared_even_if_dispatch_raises(self):
        from types import SimpleNamespace

        from hermes_cli.cli_tui.inline_commands import enter_inline_command

        cli = _make_cli()
        cli._agent_running = True
        buf = _FakeBuffer("/steer do the thing")
        event = SimpleNamespace(
            app=SimpleNamespace(current_buffer=buf, invalidate=lambda: None, is_running=False)
        )
        with patch.object(cli, "process_command", side_effect=RuntimeError("boom")):
            try:
                enter_inline_command(cli, event, "/steer do the thing", False)
            except RuntimeError:
                pass
        assert buf.reset_calls == ["/steer do the thing"]
        assert buf.text == ""

    def test_non_steer_still_resets_after_dispatch(self):
        from types import SimpleNamespace

        from hermes_cli.cli_tui.inline_commands import enter_inline_command

        cli = _make_cli()
        cli._agent_running = True
        buf = _FakeBuffer("/stop")
        observed = {}

        def _spy(cmd):
            observed["text_at_dispatch"] = buf.text
            return True

        event = SimpleNamespace(
            app=SimpleNamespace(current_buffer=buf, invalidate=lambda: None, is_running=False)
        )
        with patch.object(cli, "_should_handle_stop_command_inline", return_value=True), patch.object(
            cli, "process_command", side_effect=_spy
        ):
            handled = enter_inline_command(cli, event, "/stop", False)

        assert handled is True
        assert observed["text_at_dispatch"] == "/stop"
        assert buf.reset_calls == ["/stop"]
        assert buf.text == ""


if __name__ == "__main__":  # pragma: no cover
    import pytest

    pytest.main([__file__, "-v"])
