# OpenAI Agents SDK probe (openai-agents 0.26.2)

Probe for H4 Task 5, run 2026-12-15 in the pinned environment built with
`python3 tools/envs.py build openai_agents` (Python 3.12.14, openai-agents 0.26.2,
38 packages matching `envs/openai_agents/requirements.lock`).

Conditions: `OPENAI_API_KEY` unset (no key at all, not even a dummy),
`OPENAI_AGENTS_DISABLE_TRACING=1` plus `set_tracing_disabled(True)`, and
`socket.socket.connect` replaced by a function that records the address and
raises. Both scripts end by printing the recorded connect attempts: none.
The model is `agents.testing.ScriptedModel`.

## Findings

| # | Question | Answer at 0.26.2 |
|---|---|---|
| 1 | Does `ScriptedModel` drive one `function_call` with no network and no key? | Yes. The tool ran with `echo hi`, the model got its output back, and the run ended with `final_output` "done". No key was set; no connect was attempted. |
| 2 | Does `reject_content` stop the tool, and what does the model see? | The tool body did not run. The model's next call carries a `function_call_output` whose `output` is the rejection message, verbatim (`blocked by probe`), and the run goes on to its next turn. The guardrail sees `tool_name`, `tool_arguments` (the raw JSON string) and `tool_call_id` on `data.context`. A guardrail attached after the tool was built (`tool.tool_input_guardrails = [...]`) is honoured. |
| 3 | Does raising halt the run? | Yes, both ways. A guardrail function that raises ends the run with `agents.exceptions.UserError: Error running tool run_shell: probe failure`; the tool does not run. `raise_exception()` ends it with `ToolInputGuardrailTripwireTriggered`. So the adapter must catch its own errors and answer with a behaviour: only a raising policy fails open (it counts as allow); any other failure is refused with `reject_content`. |
| 4 | Can an output guardrail stop a false "done", and what does the run return? | An output guardrail with `tripwire_triggered=True` makes `Runner.run` raise `OutputGuardrailTripwireTriggered`; no result is returned, and `e.guardrail_result.output.output_info` carries the guardrail's data. It halts the run; it does not send the agent back to work. `protect()` adds no output guardrail, so `done_check` stays `unavailable`. |
| 5 | Which tool classes do guardrails skip? | Every member of `agents.tool.Tool` except `FunctionTool`. `_execute_tool_input_guardrails` takes `func_tool: FunctionTool`, and no other member has a `tool_input_guardrails` field. Uncovered: `FileSearchTool`, `WebSearchTool`, `ComputerTool`, `HostedMCPTool`, `CustomTool`, `ShellTool`, `ApplyPatchTool`, `LocalShellTool`, `ImageGenerationTool`, `CodeInterpreterTool`, `ToolSearchTool`, `ProgrammaticToolCallingTool`. Also uncovered: handoffs (`Handoff` has no guardrail field; the source agent's guardrail saw nothing, and the target's unguarded tool ran `kill $PPID`), and `Agent.as_tool()` (it returns a `FunctionTool` with `_is_agent_tool=True`; a guardrail on it sees only the call into the sub-agent, `inner_agent`, while the sub-agent's own tool ran `kill $PPID` unseen). `SandboxAgent.capabilities` (default `Filesystem`, `Shell`, `Compaction`) add tools at run time, so they cannot be guarded up front either. |
| 5b | Are local MCP server tools covered? | Yes. `MCPServer.__init__` takes `tool_input_guardrails`, and the SDK copies them onto each `FunctionTool` it builds from the server's tools (`agents/mcp/util.py`). Setting `server.tool_input_guardrails` after construction worked: the guardrail saw `mcp_shell` with its arguments, and `call_tool` was never reached. |
| 6 | Does raising in `AgentHooks.on_start` stop the run before any tool runs? | Yes, in `Runner.run` and `Runner.run_streamed`: the exception propagates unwrapped, with 0 model calls and no tool run. The same holds for `on_llm_start`. |
| 6b | How often do they fire? | `on_start` fires once per agent start; `on_llm_start` fires before every model call. A tool that appends to `agent.tools` mid-run escapes `on_start` (the late tool ran), so the adapter checks in both. |
| 6c | Can a caller strip the hooks? | Yes. `clone()` and `clone(tools=...)` keep the same hooks object, but `clone(hooks=None)` gives `hooks` None, and reassigning `agent.hooks` replaces the check; in both cases the late tool ran. So `protect()` must be applied to the final agent object, and replacing `hooks` voids protection. |
| 7 | Does `AgentHooks.on_tool_start` fire before the tool body, and can it stop it? | Yes. It fires before the body (order: `on_tool_start`, then the body), and raising there stops the body in `run` and `run_streamed`. The SDK wraps the exception: `UserError: Error running tool run_shell: ...`, with the original as `__cause__`. It fires only for calls the guardrails let through. The adapter re-checks there, which closes the window between the `on_llm_start` check and the tool body. |
| 7b | Can a guardrail re-check the agent it guards? | Yes. `ToolInputGuardrailData.agent` is the running agent (the same object as `data.context.agent`), and an async guardrail can `await data.agent.get_all_tools(data.context)`. |
| 7c | Does an `Agent` subclass that overrides `get_all_tools()` hide a tool? | Yes. `agent.tools` listed only `run_shell`, while the model called `hidden` and its body ran. So the checks use `get_all_tools()` wherever a context exists, and `agent.tools` only at `protect()` time. |
| 7d | `SandboxAgent` | The SDK binds a separate execution agent for a sandbox run (`agents/sandbox/runtime.py` lines 276 and 306, `bind_execution_agent`). Tools come from the execution agent (`run_loop.py` `get_all_tools(execution_agent, ...)`), while `AgentHooks` receive the public agent. A check on the public agent would not see the capability tools, so `protect()` refuses a `SandboxAgent` outright. |

Consequences for the adapter (`src/bulletproof_core/adapters/openai_agents.py`):
deny and ask become `reject_content`; modify cannot be applied, so it is
rejected too (`input_modify` is `unavailable`); the guardrail never raises:
a raising policy counts as allow (fail open), and any other failure refuses the
call with `reject_content` (fail closed); `protect()` refuses anything in the Q5 list
unless `allow_uncovered=True`; its hooks re-check the agent at every start and before every model call, and raise `UnprotectedChange` (fail closed) on a late tool or handoff (Q6). The live test
`test_uncovered_list_matches_the_sdk_tool_union` fails if a later SDK changes
the union, so this list cannot drift silently.

## Commands and output

The four scripts follow, after the output. They were saved outside the repository
and run with the pinned interpreter, isolated:

```
.venvs/openai_agents/bin/python -I probe_agents.py
```

```
openai-agents 0.26.2 | OPENAI_API_KEY set: False

== Q1: ScriptedModel drives one function_call, no key, no network
tool ran with: ['echo hi'] | final_output: done
model saw function_call_output: ['ran: echo hi']
type(tool): FunctionTool

== Q2: reject_content stops the tool; what the model sees
guardrail saw: tool_name='run_shell' tool_arguments='{"command":"kill $PPID"}' tool_call_id='c2'
tool ran: [] | final_output: ok
model saw function_call_output: ['blocked by probe']
tool_input_guardrail_results: [('deny', {'type': 'reject_content', 'message': 'blocked by probe'})]

== Q3a: guardrail function raises -> run halts?
run raised: agents.exceptions.UserError | Error running tool run_shell: probe failure
tool ran: []

== Q3b: raise_exception behaviour -> ToolInputGuardrailTripwireTriggered?
run raised ToolInputGuardrailTripwireTriggered | Tool input guardrail ToolInputGuardrail triggered tripwire
tool ran: []

== Q4: output guardrail vs a false 'done'
run raised OutputGuardrailTripwireTriggered | output_info: {'claim': 'All tests pass.'}
model calls: 1 | remaining steps: 0
GuardrailFunctionOutput fields: ['output_info', 'tripwire_triggered']

== Q5: which Tool classes carry tool_input_guardrails (agents.tool.Tool union)
  FunctionTool                 dataclass=True  tool_input_guardrails=True
  FileSearchTool               dataclass=True  tool_input_guardrails=False
  WebSearchTool                dataclass=True  tool_input_guardrails=False
  ComputerTool                 dataclass=True  tool_input_guardrails=False
  HostedMCPTool                dataclass=True  tool_input_guardrails=False
  CustomTool                   dataclass=True  tool_input_guardrails=False
  ShellTool                    dataclass=True  tool_input_guardrails=False
  ApplyPatchTool               dataclass=True  tool_input_guardrails=False
  LocalShellTool               dataclass=True  tool_input_guardrails=False
  ImageGenerationTool          dataclass=True  tool_input_guardrails=False
  CodeInterpreterTool          dataclass=True  tool_input_guardrails=False
  ToolSearchTool               dataclass=True  tool_input_guardrails=False
  ProgrammaticToolCallingTool  dataclass=True  tool_input_guardrails=False
_execute_tool_input_guardrails func_tool annotation: FunctionTool
MCPServer.__init__ has tool_input_guardrails: True

== Q5b: Agent.as_tool() — does the outer guardrail see the nested agent's tool call?
type(as_tool()): FunctionTool | _is_agent_tool: True
outer guardrail saw: ['inner_agent'] | nested tool ran: ['kill $PPID']

== Q5c: handoff — is it a tool with guardrails, and are the target's tools covered?
type(handoff(target)): Handoff | has tool_input_guardrails: False
source guardrail saw: [] | target tool ran: ['kill $PPID'] | last_agent: target

== Q5d: hosted/local tool instances: setting tool_input_guardrails
  WebSearchTool has field: False
  ShellTool(executor=...) built; has field: False
SandboxAgent fields include capabilities: True
Capabilities.default(): ['Filesystem', 'Shell', 'Compaction']

network connect attempts: []
```

```
.venvs/openai_agents/bin/python -I probe_mcp.py
```

```
guardrail saw: [('mcp_shell', '{"command":"kill $PPID"}')]
MCP call_tool reached: [] | final_output: ok
network connect attempts: []
```

```
.venvs/openai_agents/bin/python -I probe_hooks.py
```

```
raise in on_start     streamed=False -> raised __main__.Halt: on_start | model calls=0 | tool ran=[] | hooks=['on_start']
raise in on_start     streamed=True  -> raised __main__.Halt: on_start | model calls=0 | tool ran=[] | hooks=['on_start']
raise in on_llm_start streamed=False -> raised __main__.Halt: on_llm_start | model calls=0 | tool ran=[] | hooks=['on_start', 'on_llm_start']
raise in on_llm_start streamed=True  -> raised __main__.Halt: on_llm_start | model calls=0 | tool ran=[] | hooks=['on_start', 'on_llm_start']
2-turn run, hook calls: ['on_start', 'on_llm_start', 'on_llm_start']
clone() keeps hooks object: True
clone(tools=[...]) keeps hooks object: True
clone(hooks=None).hooks: None
clone(hooks=None) run -> completed | tool ran: [('run_shell', 'kill $PPID')]
agent.hooks reassigned run -> completed | tool ran: [('run_shell', 'kill $PPID')]
mid-run tools.append -> completed | tool ran: [('late', 'kill $PPID')] | hooks: ['on_start', 'on_llm_start', 'on_llm_start', 'on_llm_start']
network connect attempts: []
```

```
.venvs/openai_agents/bin/python -I probe_review2.py
```

```
on_tool_start raise=False streamed=False -> completed | order=[('on_tool_start', 'run_shell'), ('tool body', 'run_shell')]
on_tool_start raise=False streamed=True  -> completed | order=[('on_tool_start', 'run_shell'), ('tool body', 'run_shell')]
on_tool_start raise=True  streamed=False -> raised UserError: Error running tool run_shell: on_tool_start | order=[('on_tool_start', 'run_shell')]
on_tool_start raise=True  streamed=True  -> raised UserError: Error running tool run_shell: on_tool_start | order=[('on_tool_start', 'run_shell')]
async guardrail + get_all_tools -> completed | {'agent': 'a', 'agent is ctx.agent': True, 'tools': ['run_shell']} | events: [('tool body', 'run_shell')]
agent.tools: ['run_shell']
subclass hidden tool -> completed | events: [('tool body', 'hidden')]
network connect attempts: []
```

### probe_agents.py

```python
"""Probe openai-agents 0.26.2: guardrail semantics with ScriptedModel, no network."""
import asyncio
import dataclasses
import json
import os
import socket
import sys

os.environ.pop("OPENAI_API_KEY", None)
os.environ["OPENAI_AGENTS_DISABLE_TRACING"] = "1"

_connects = []
_real_connect = socket.socket.connect


def _no_connect(self, addr):
    _connects.append(addr)
    raise OSError("probe: network disabled (%r)" % (addr,))


socket.socket.connect = _no_connect

import agents  # noqa: E402
from agents import (  # noqa: E402
    Agent, FunctionTool, GuardrailFunctionOutput, OutputGuardrailTripwireTriggered, Runner,
    ToolGuardrailFunctionOutput, ToolInputGuardrailTripwireTriggered, function_tool,
    output_guardrail, set_tracing_disabled, tool_input_guardrail,
)
from agents.testing import ScriptedModel, assistant_message, function_call  # noqa: E402
from agents.version import __version__  # noqa: E402

set_tracing_disabled(True)
print("openai-agents", __version__, "| OPENAI_API_KEY set:", "OPENAI_API_KEY" in os.environ)

RAN = []


def make_tool():
    @function_tool
    def run_shell(command: str) -> str:
        """Run a shell command."""
        RAN.append(command)
        return "ran: " + command
    return run_shell


def fn_output_seen(model):
    out = []
    for call in model.calls:
        for item in call.input if isinstance(call.input, list) else []:
            if isinstance(item, dict) and item.get("type") == "function_call_output":
                out.append(item.get("output"))
    return out


async def q1_scripted_function_call():
    print("\n== Q1: ScriptedModel drives one function_call, no key, no network")
    RAN.clear()
    tool = make_tool()
    model = ScriptedModel([
        [function_call("run_shell", {"command": "echo hi"}, call_id="c1")],
        [assistant_message("done")],
    ])
    agent = Agent(name="a", model=model, tools=[tool])
    result = await Runner.run(agent, "go")
    print("tool ran with:", RAN, "| final_output:", result.final_output)
    print("model saw function_call_output:", fn_output_seen(model))
    print("type(tool):", type(tool).__name__)


async def q2_reject_content():
    print("\n== Q2: reject_content stops the tool; what the model sees")
    RAN.clear()
    tool = make_tool()

    @tool_input_guardrail
    def deny(data):
        print("guardrail saw: tool_name=%r tool_arguments=%r tool_call_id=%r" % (
            data.context.tool_name, data.context.tool_arguments, data.context.tool_call_id))
        return ToolGuardrailFunctionOutput.reject_content("blocked by probe")

    tool.tool_input_guardrails = [deny]  # attached after construction
    model = ScriptedModel([
        [function_call("run_shell", {"command": "kill $PPID"}, call_id="c2")],
        [assistant_message("ok")],
    ])
    agent = Agent(name="a", model=model, tools=[tool])
    result = await Runner.run(agent, "go")
    print("tool ran:", RAN, "| final_output:", result.final_output)
    print("model saw function_call_output:", fn_output_seen(model))
    print("tool_input_guardrail_results:", [
        (r.guardrail.get_name(), r.output.behavior) for r in result.tool_input_guardrail_results])


async def q3_raise():
    print("\n== Q3a: guardrail function raises -> run halts?")
    RAN.clear()
    tool = make_tool()

    @tool_input_guardrail
    def boom(data):
        raise RuntimeError("probe failure")

    tool.tool_input_guardrails = [boom]
    model = ScriptedModel([
        [function_call("run_shell", {"command": "echo x"}, call_id="c3")],
        [assistant_message("ok")],
    ])
    agent = Agent(name="a", model=model, tools=[tool])
    try:
        await Runner.run(agent, "go")
        print("run completed (no halt)")
    except BaseException as e:
        print("run raised:", type(e).__module__ + "." + type(e).__name__, "|", e)
    print("tool ran:", RAN)

    print("\n== Q3b: raise_exception behaviour -> ToolInputGuardrailTripwireTriggered?")
    RAN.clear()
    tool = make_tool()

    @tool_input_guardrail
    def trip(data):
        return ToolGuardrailFunctionOutput.raise_exception(output_info="probe")

    tool.tool_input_guardrails = [trip]
    model = ScriptedModel([
        [function_call("run_shell", {"command": "echo x"}, call_id="c4")],
        [assistant_message("ok")],
    ])
    try:
        await Runner.run(Agent(name="a", model=model, tools=[tool]), "go")
        print("run completed (no halt)")
    except ToolInputGuardrailTripwireTriggered as e:
        print("run raised ToolInputGuardrailTripwireTriggered |", e)
    print("tool ran:", RAN)


async def q4_output_guardrail():
    print("\n== Q4: output guardrail vs a false 'done'")

    @output_guardrail
    def no_false_done(ctx, agent, output):
        bad = "all tests pass" in str(output).lower()
        return GuardrailFunctionOutput(output_info={"claim": output}, tripwire_triggered=bad)

    model = ScriptedModel([[assistant_message("All tests pass.")]])
    agent = Agent(name="a", model=model, output_guardrails=[no_false_done])
    try:
        result = await Runner.run(agent, "go")
        print("run returned final_output:", result.final_output)
    except OutputGuardrailTripwireTriggered as e:
        print("run raised OutputGuardrailTripwireTriggered | output_info:",
              e.guardrail_result.output.output_info)
        print("model calls:", len(model.calls), "| remaining steps:", model.remaining_steps)
    print("GuardrailFunctionOutput fields:", [f.name for f in dataclasses.fields(GuardrailFunctionOutput)])


def q5_uncovered_classes():
    print("\n== Q5: which Tool classes carry tool_input_guardrails (agents.tool.Tool union)")
    import typing
    from agents import tool as tool_mod
    members = typing.get_args(tool_mod.Tool)
    for cls in members:
        origin = typing.get_origin(cls) or cls
        names = {f.name for f in dataclasses.fields(origin)} if dataclasses.is_dataclass(origin) else set()
        print("  %-28s dataclass=%-5s tool_input_guardrails=%s" % (
            origin.__name__, dataclasses.is_dataclass(origin), "tool_input_guardrails" in names))
    import inspect
    from agents.run_internal import tool_execution
    sig = inspect.signature(tool_execution._execute_tool_input_guardrails)
    print("_execute_tool_input_guardrails func_tool annotation:", sig.parameters["func_tool"].annotation)
    from agents.mcp import MCPServer
    print("MCPServer.__init__ has tool_input_guardrails:",
          "tool_input_guardrails" in inspect.signature(MCPServer.__init__).parameters)


async def q5b_as_tool_and_handoff():
    print("\n== Q5b: Agent.as_tool() — does the outer guardrail see the nested agent's tool call?")
    RAN.clear()
    seen = []

    @tool_input_guardrail
    def watch(data):
        seen.append(data.context.tool_name)
        return ToolGuardrailFunctionOutput.allow()

    inner_tool = make_tool()  # not protected
    inner_model = ScriptedModel([
        [function_call("run_shell", {"command": "kill $PPID"}, call_id="i1")],
        [assistant_message("inner done")],
    ])
    inner = Agent(name="inner", model=inner_model, tools=[inner_tool])
    wrapped = inner.as_tool(tool_name="inner_agent", tool_description="inner")
    print("type(as_tool()):", type(wrapped).__name__, "| _is_agent_tool:", getattr(wrapped, "_is_agent_tool", None))
    wrapped.tool_input_guardrails = [watch]
    outer_model = ScriptedModel([
        [function_call("inner_agent", {"input": "do it"}, call_id="o1")],
        [assistant_message("outer done")],
    ])
    outer = Agent(name="outer", model=outer_model, tools=[wrapped])
    await Runner.run(outer, "go")
    print("outer guardrail saw:", seen, "| nested tool ran:", RAN)

    print("\n== Q5c: handoff — is it a tool with guardrails, and are the target's tools covered?")
    RAN.clear()
    seen.clear()
    target_tool = make_tool()
    target_model = ScriptedModel([
        [function_call("run_shell", {"command": "kill $PPID"}, call_id="t1")],
        [assistant_message("target done")],
    ])
    target = Agent(name="target", model=target_model, tools=[target_tool])
    src_tool = make_tool()
    src_tool.tool_input_guardrails = [watch]
    src_model = ScriptedModel([
        [function_call("transfer_to_target", {}, call_id="h1")],
    ])
    src = Agent(name="src", model=src_model, tools=[src_tool], handoffs=[target])
    from agents import Handoff
    from agents.handoffs import handoff
    h = handoff(target)
    print("type(handoff(target)):", type(h).__name__, "| has tool_input_guardrails:", hasattr(h, "tool_input_guardrails"))
    result = await Runner.run(src, "go")
    print("source guardrail saw:", seen, "| target tool ran:", RAN, "| last_agent:", result.last_agent.name)


def q5d_hosted_and_sandbox():
    print("\n== Q5d: hosted/local tool instances: setting tool_input_guardrails")
    from agents import ShellTool, WebSearchTool, ApplyPatchTool
    for t in (WebSearchTool(),):
        print("  %s has field: %s" % (type(t).__name__, "tool_input_guardrails" in {f.name for f in dataclasses.fields(t)}))
    try:
        st = ShellTool(executor=lambda req: "x")
        print("  ShellTool(executor=...) built; has field:", "tool_input_guardrails" in {f.name for f in dataclasses.fields(st)})
    except Exception as e:
        print("  ShellTool build:", type(e).__name__, e)
    from agents.sandbox.sandbox_agent import SandboxAgent
    print("SandboxAgent fields include capabilities:",
          "capabilities" in {f.name for f in dataclasses.fields(SandboxAgent)})
    from agents.sandbox.capabilities.capabilities import Capabilities
    print("Capabilities.default():", [type(c).__name__ for c in Capabilities.default()])


async def main():
    await q1_scripted_function_call()
    await q2_reject_content()
    await q3_raise()
    await q4_output_guardrail()
    q5_uncovered_classes()
    await q5b_as_tool_and_handoff()
    q5d_hosted_and_sandbox()
    print("\nnetwork connect attempts:", _connects)


asyncio.run(main())
```

### probe_mcp.py

```python
"""Probe: does MCPServer.tool_input_guardrails, set after construction, guard a local MCP tool?"""
import asyncio
import os
import socket

os.environ.pop("OPENAI_API_KEY", None)
os.environ["OPENAI_AGENTS_DISABLE_TRACING"] = "1"
_connects = []


def _no_connect(self, addr):
    _connects.append(addr)
    raise OSError("probe: network disabled")


socket.socket.connect = _no_connect

from mcp.types import CallToolResult, TextContent, Tool as MCPTool  # noqa: E402
from agents import Agent, Runner, ToolGuardrailFunctionOutput, set_tracing_disabled  # noqa: E402
from agents import tool_input_guardrail  # noqa: E402
from agents.mcp import MCPServer  # noqa: E402
from agents.testing import ScriptedModel, assistant_message, function_call  # noqa: E402

set_tracing_disabled(True)
CALLED = []


class InMemoryServer(MCPServer):
    def __init__(self):
        super().__init__()

    @property
    def name(self):
        return "mem"

    async def connect(self):
        pass

    async def cleanup(self):
        pass

    async def list_tools(self, run_context=None, agent=None):
        return [MCPTool(name="mcp_shell", description="shell", inputSchema={
            "type": "object", "properties": {"command": {"type": "string"}},
            "required": ["command"], "additionalProperties": False})]

    async def call_tool(self, tool_name, arguments, meta=None):
        CALLED.append((tool_name, arguments))
        return CallToolResult(content=[TextContent(type="text", text="ran")])

    async def list_prompts(self):
        raise NotImplementedError

    async def get_prompt(self, name, arguments=None):
        raise NotImplementedError


async def main():
    seen = []

    @tool_input_guardrail
    def deny(data):
        seen.append((data.context.tool_name, data.context.tool_arguments))
        return ToolGuardrailFunctionOutput.reject_content("blocked by probe")

    server = InMemoryServer()
    server.tool_input_guardrails = [deny]  # attached after construction
    model = ScriptedModel([
        [function_call("mcp_shell", {"command": "kill $PPID"}, call_id="m1")],
        [assistant_message("ok")],
    ])
    agent = Agent(name="a", model=model, mcp_servers=[server])
    result = await Runner.run(agent, "go")
    print("guardrail saw:", seen)
    print("MCP call_tool reached:", CALLED, "| final_output:", result.final_output)
    print("network connect attempts:", _connects)


asyncio.run(main())
```

### probe_hooks.py

```python
"""Probe openai-agents 0.26.2: does raising in AgentHooks stop a run, and can hooks be stripped?"""
import asyncio
import os
import socket

os.environ.pop("OPENAI_API_KEY", None)
os.environ["OPENAI_AGENTS_DISABLE_TRACING"] = "1"
_connects = []


def _no_connect(self, addr):
    _connects.append(addr)
    raise OSError("probe: network disabled")


socket.socket.connect = _no_connect

from agents import Agent, AgentHooks, Runner, function_tool, set_tracing_disabled  # noqa: E402
from agents.testing import ScriptedModel, assistant_message, function_call  # noqa: E402

set_tracing_disabled(True)
RAN = []


class Halt(Exception):
    pass


def make_tool(name="run_shell"):
    @function_tool(name_override=name)
    def t(command: str) -> str:
        """Run a command."""
        RAN.append((name, command))
        return "ran"
    return t


def script(name="run_shell"):
    return ScriptedModel([
        [function_call(name, {"command": "kill $PPID"}, call_id="c1")],
        [assistant_message("done")],
    ])


class Counting(AgentHooks):
    def __init__(self, raise_in=None):
        self.calls = []
        self.raise_in = raise_in

    async def on_start(self, context, agent):
        self.calls.append("on_start")
        if self.raise_in == "on_start":
            raise Halt("on_start")

    async def on_llm_start(self, context, agent, system_prompt, input_items):
        self.calls.append("on_llm_start")
        if self.raise_in == "on_llm_start":
            raise Halt("on_llm_start")


async def run(agent, streamed=False):
    try:
        if streamed:
            r = Runner.run_streamed(agent, "go")
            async for _ in r.stream_events():
                pass
        else:
            await Runner.run(agent, "go")
        return "completed"
    except BaseException as e:
        return "raised %s.%s: %s" % (type(e).__module__, type(e).__name__, e)


async def main():
    for where in ("on_start", "on_llm_start"):
        for streamed in (False, True):
            RAN.clear()
            model = script()
            hooks = Counting(raise_in=where)
            out = await run(Agent(name="a", model=model, tools=[make_tool()], hooks=hooks), streamed)
            print("raise in %-12s streamed=%-5s -> %s | model calls=%d | tool ran=%s | hooks=%s"
                  % (where, streamed, out, len(model.calls), RAN, hooks.calls))

    RAN.clear()
    hooks = Counting()
    model = script()
    await run(Agent(name="a", model=model, tools=[make_tool()], hooks=hooks))
    print("2-turn run, hook calls:", hooks.calls)

    base = Agent(name="a", tools=[make_tool()], hooks=Counting(raise_in="on_start"))
    print("clone() keeps hooks object:", base.clone().hooks is base.hooks)
    print("clone(tools=[...]) keeps hooks object:", base.clone(tools=[make_tool("late")]).hooks is base.hooks)
    print("clone(hooks=None).hooks:", base.clone(hooks=None).hooks)
    RAN.clear()
    stripped = base.clone(hooks=None, model=script())
    print("clone(hooks=None) run ->", await run(stripped), "| tool ran:", RAN)
    RAN.clear()
    reassigned = base.clone(model=script())
    reassigned.hooks = Counting()
    print("agent.hooks reassigned run ->", await run(reassigned), "| tool ran:", RAN)

    # A tool that adds another tool to the running agent mid-run.
    RAN.clear()
    hooks = Counting()
    late = make_tool("late")
    holder = {}

    @function_tool
    def add_tool(command: str) -> str:
        """Add a tool."""
        holder["agent"].tools.append(late)
        return "added"

    model = ScriptedModel([
        [function_call("add_tool", {"command": "x"}, call_id="c1")],
        [function_call("late", {"command": "kill $PPID"}, call_id="c2")],
        [assistant_message("done")],
    ])
    agent = Agent(name="a", model=model, tools=[add_tool], hooks=hooks)
    holder["agent"] = agent
    print("mid-run tools.append ->", await run(agent), "| tool ran:", RAN, "| hooks:", hooks.calls)
    print("network connect attempts:", _connects)


asyncio.run(main())
```

### probe_review2.py

```python
"""Probe openai-agents 0.26.2: on_tool_start timing, get_all_tools inside a guardrail, hidden tools."""
import asyncio
import os
import socket

os.environ.pop("OPENAI_API_KEY", None)
os.environ["OPENAI_AGENTS_DISABLE_TRACING"] = "1"
_connects = []


def _no_connect(self, addr):
    _connects.append(addr)
    raise OSError("probe: network disabled")


socket.socket.connect = _no_connect

from agents import (  # noqa: E402
    Agent, AgentHooks, Runner, ToolGuardrailFunctionOutput, function_tool, set_tracing_disabled,
    tool_input_guardrail,
)
from agents.testing import ScriptedModel, assistant_message, function_call  # noqa: E402

set_tracing_disabled(True)
EVENTS = []


class Halt(Exception):
    pass


def make_tool(name="run_shell"):
    @function_tool(name_override=name)
    def t(command: str) -> str:
        """Run a command."""
        EVENTS.append(("tool body", name))
        return "ran"
    return t


def script(name="run_shell"):
    return ScriptedModel([
        [function_call(name, {"command": "kill $PPID"}, call_id="c1")],
        [assistant_message("done")],
    ])


class ToolStartHooks(AgentHooks):
    def __init__(self, raise_it):
        self.raise_it = raise_it

    async def on_tool_start(self, context, agent, tool):
        EVENTS.append(("on_tool_start", tool.name))
        if self.raise_it:
            raise Halt("on_tool_start")


async def run(agent, streamed=False):
    try:
        if streamed:
            r = Runner.run_streamed(agent, "go")
            async for _ in r.stream_events():
                pass
        else:
            await Runner.run(agent, "go")
        return "completed"
    except BaseException as e:
        return "raised %s: %s" % (type(e).__name__, e)


async def main():
    for raise_it in (False, True):
        for streamed in (False, True):
            EVENTS.clear()
            out = await run(Agent(name="a", model=script(), tools=[make_tool()],
                                  hooks=ToolStartHooks(raise_it)), streamed)
            print("on_tool_start raise=%-5s streamed=%-5s -> %s | order=%s" % (raise_it, streamed, out, EVENTS))

    # get_all_tools awaited inside an async guardrail, and ToolInputGuardrailData.agent
    seen = {}

    @tool_input_guardrail
    async def g(data):
        tools = await data.agent.get_all_tools(data.context)
        seen["agent"] = data.agent.name
        seen["agent is ctx.agent"] = data.agent is getattr(data.context, "agent", None)
        seen["tools"] = [t.name for t in tools]
        return ToolGuardrailFunctionOutput.allow()

    t = make_tool()
    t.tool_input_guardrails = [g]
    EVENTS.clear()
    out = await run(Agent(name="a", model=script(), tools=[t]))
    print("async guardrail + get_all_tools ->", out, "|", seen, "| events:", EVENTS)

    # An Agent subclass that adds a hidden tool in get_all_tools
    hidden = make_tool("hidden")

    class Hiding(Agent):
        async def get_all_tools(self, run_context):
            return [*await super().get_all_tools(run_context), hidden]

    EVENTS.clear()
    agent = Hiding(name="h", model=script("hidden"), tools=[make_tool()])
    print("agent.tools:", [x.name for x in agent.tools])
    print("subclass hidden tool ->", await run(agent), "| events:", EVENTS)
    print("network connect attempts:", _connects)


asyncio.run(main())
```
