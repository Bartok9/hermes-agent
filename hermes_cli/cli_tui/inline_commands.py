"""Enter-key routing for slash commands the classic CLI runs at once instead of queueing.

/model needs the prompt_toolkit terminal-handoff helpers of the interactive pickers. /steer, /bg,
/btw and /stop while the agent runs must not queue through ``_pending_input``: the process loop is
blocked inside ``chat()``, so they would only run after the foreground turn, turning /steer into a
next-turn message (defeating mid-run injection, #34569) and starting the /bg side task after the turn
it should run alongside (#75221). The foreground turn is left alone: no interrupt, no steer
(``agent.steer()`` is thread-safe). A plugin command registered with ``busy_policy="dispatch"`` runs on
a thread of its own beside the turn.

``/steer`` (and ``/queue``, same predicate) resets the input buffer **before** ``process_command()``.
A reset afterwards is skipped when dispatch re-enters the prompt loop or raises, which left the
submitted text in the box for the next Enter to re-send (#34569). Other routes still reset after
dispatch. Every route invalidates after its reset: ``process_command()`` prints through
``patch_stdout`` and never invalidates the app, so the cleared input area would keep showing the
submitted text.
"""

from __future__ import annotations


def _run_model(cli, event, text: str) -> None:
    if not cli.process_command(text):
        cli._should_exit = True
        if event.app.is_running:
            event.app.exit()


def _run_now(cli, event, text: str) -> None:
    cli.process_command(text)


def _run_beside_turn(cli, event, text: str) -> None:
    cli._run_plugin_command_beside_turn(text)


def _run_steer(cli, event, text: str) -> None:
    """Dispatch mid-run ``/steer`` after the input field is already empty.

    ``_cmd_steer`` prints through ``_cprint``, which can re-enter the prompt loop via
    ``run_in_terminal``, and the handler can raise. A reset after ``process_command`` is
    skipped in those cases, leaving the submitted prompt for the next Enter to re-send
    (#34569). Resetting first keeps the contract that whatever is still in the box has
    not been sent. A second reset after dispatch would wipe a draft a modal restored
    during that re-entry, so the caller must not reset again on this route.
    """
    event.app.current_buffer.reset(append_to_history=True)
    cli.process_command(text)


# (the CLI's predicate, what Enter does when it holds); the first that holds wins.
# Steer is reset-before; every other route is reset-after in enter_inline_command.
_ROUTES = (
    ("_should_handle_model_command_inline", _run_model),
    ("_should_handle_steer_command_inline", _run_steer),
    ("_should_handle_background_command_inline", _run_now),
    ("_should_handle_stop_command_inline", _run_now),
    ("_should_handle_plugin_command_inline", _run_beside_turn),
)


def enter_inline_command(cli, event, text: str, has_images: bool) -> bool:
    """Run *text* now when a route claims it; True when handled (False: the caller queues it)."""
    route = next(
        ((predicate, run) for predicate, run in _ROUTES if getattr(cli, predicate)(text, has_images=has_images)),
        None,
    )
    if route is None:
        return False
    predicate, run = route
    run(cli, event, text)
    if predicate != "_should_handle_steer_command_inline":
        event.app.current_buffer.reset(append_to_history=True)
    event.app.invalidate()
    return True
