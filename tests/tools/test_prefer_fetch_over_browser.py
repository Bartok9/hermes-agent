"""web.prefer_fetch_over_browser rewrites browser_exec only when web_extract is present."""

import pytest

from tools.schemas import _apply_dynamic_schemas, _prefer_fetch_over_browser


def _defs(*names):
    return [{"type": "function", "function": {"name": n, "description": f"{n}."}} for n in names]


def _browser_desc(defs):
    return next(d["function"]["description"] for d in defs if d["function"]["name"] == "browser_exec")


def test_flag_off_leaves_description_unchanged(monkeypatch):
    monkeypatch.delenv("HERMES_PREFER_FETCH_OVER_BROWSER", raising=False)
    monkeypatch.setattr("tools.schemas._prefer_fetch_over_browser", lambda: False)
    rendered = _apply_dynamic_schemas(_defs("browser_exec", "terminal", "web_extract"))
    assert _browser_desc(rendered) == "browser_exec."


def test_directive_when_flag_on_and_web_extract_available(monkeypatch):
    monkeypatch.setattr("tools.schemas._prefer_fetch_over_browser", lambda: True)
    rendered = _apply_dynamic_schemas(_defs("browser_exec", "terminal", "web_extract"))
    desc = _browser_desc(rendered)
    assert "prefer web_extract" in desc
    assert "browser_exec" in desc


def test_no_directive_when_web_extract_absent(monkeypatch):
    monkeypatch.setattr("tools.schemas._prefer_fetch_over_browser", lambda: True)
    rendered = _apply_dynamic_schemas(_defs("browser_exec", "terminal"))
    assert "prefer web_extract" not in _browser_desc(rendered)


def test_directive_not_duplicated(monkeypatch):
    monkeypatch.setattr("tools.schemas._prefer_fetch_over_browser", lambda: True)
    once = _apply_dynamic_schemas(_defs("browser_exec", "terminal", "web_extract"))
    twice = _apply_dynamic_schemas(once)
    desc = _browser_desc(twice)
    assert desc.count("IMPORTANT: this deployment is configured to prefer web_extract") == 1


@pytest.mark.parametrize("env,expected", [
    ("1", True),
    ("true", True),
    ("yes", True),
    ("on", True),
    ("0", False),
    ("false", False),
    ("", False),
])
def test_env_override(monkeypatch, env, expected):
    monkeypatch.setenv("HERMES_PREFER_FETCH_OVER_BROWSER", env)
    assert _prefer_fetch_over_browser() is expected


def test_config_true_when_env_unset(monkeypatch):
    monkeypatch.delenv("HERMES_PREFER_FETCH_OVER_BROWSER", raising=False)
    monkeypatch.setattr("hermes_cli.config.load_config", lambda: {"web": {"prefer_fetch_over_browser": True}})
    assert _prefer_fetch_over_browser() is True


def test_config_missing_stays_false(monkeypatch):
    monkeypatch.delenv("HERMES_PREFER_FETCH_OVER_BROWSER", raising=False)
    monkeypatch.setattr("hermes_cli.config.load_config", lambda: {})
    assert _prefer_fetch_over_browser() is False


def test_load_failure_stays_false(monkeypatch):
    monkeypatch.delenv("HERMES_PREFER_FETCH_OVER_BROWSER", raising=False)

    def _boom():
        raise RuntimeError("no config")

    monkeypatch.setattr("hermes_cli.config.load_config", _boom)
    assert _prefer_fetch_over_browser() is False
