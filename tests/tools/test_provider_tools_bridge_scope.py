"""Provider tools reach the tool_call bridge only when this session was granted them.

Memory-provider tools (fact_store) and context-engine tools (lcm_*) are claimed on
the agent and never registered, so a registry-only bridge rejects them as unknown
(#34520). The union follows the injection gate (#5544): a disabled memory toolset
must not leak, and a name the registry now owns is not forced back in.
"""

from types import SimpleNamespace

from agent.tool_executor import _tool_search_scoped_names, _unwrap_tool_search_call
from tools.deferral import TOOL_CALL_NAME, resolve_underlying_call


def _agent(*, enabled=None, disabled=None, memory=None, context=None, tools=None):
    return SimpleNamespace(
        enabled_toolsets=enabled,
        disabled_toolsets=disabled,
        tools=[{"type": "function", "function": {"name": "memory"}}] if tools is None else tools,
        _memory_provider_tool_names=set(memory or ()),
        _context_engine_tool_names=set(context or ()),
    )


def _scoped(agent):
    return _tool_search_scoped_names(agent)


def _bridge(name, arguments=None):
    return {"name": name, "arguments": arguments or {}}


class TestProviderToolsBridgeScope:
    def test_memory_tools_in_scope_when_unfiltered(self):
        names = _scoped(_agent(enabled=None, memory={"fact_store", "fact_feedback"}))
        assert {"fact_store", "fact_feedback"} <= names

    def test_memory_tools_in_scope_when_memory_toolset_enabled(self):
        names = _scoped(_agent(enabled=["terminal", "memory"], memory={"fact_store"}))
        assert "fact_store" in names

    def test_memory_tools_excluded_when_memory_disabled(self):
        names = _scoped(_agent(enabled=None, disabled=["memory"], memory={"fact_store"}))
        assert "fact_store" not in names

    def test_memory_tools_excluded_when_toolsets_empty(self):
        names = _scoped(_agent(enabled=[], tools=[], memory={"fact_store"}))
        assert "fact_store" not in names

    def test_context_engine_tools_are_in_scope_when_granted(self):
        names = _scoped(_agent(enabled=[], tools=[], memory={"fact_store"}, context={"lcm_grep"}))
        assert "lcm_grep" in names
        assert "fact_store" not in names

    def test_no_provider_claim_is_a_noop(self):
        names = _scoped(_agent(enabled=None))
        assert "fact_store" not in names and "lcm_grep" not in names

    def test_resolve_admits_only_allowed_unregistered_names(self):
        name, args, err = resolve_underlying_call(
            _bridge("fact_store", {"text": "remember"}),
            allowed_names=frozenset({"fact_store"}),
        )
        assert (name, args, err) == ("fact_store", {"text": "remember"}, None)
        name, _args, err = resolve_underlying_call(_bridge("fact_store"))
        assert name is None and err

    def test_unwrap_admits_granted_memory_tool(self):
        agent = _agent(enabled=None, memory={"fact_store"})
        name, args, block = _unwrap_tool_search_call(
            agent, TOOL_CALL_NAME, _bridge("fact_store", {"text": "x"}),
        )
        assert (name, args, block) == ("fact_store", {"text": "x"}, None)

    def test_unwrap_does_not_admit_ungranted_memory_tool(self):
        agent = _agent(enabled=[], tools=[], memory={"fact_store"})
        payload = _bridge("fact_store")
        name, args, block = _unwrap_tool_search_call(agent, TOOL_CALL_NAME, payload)
        assert (name, args, block) == (TOOL_CALL_NAME, payload, None)
