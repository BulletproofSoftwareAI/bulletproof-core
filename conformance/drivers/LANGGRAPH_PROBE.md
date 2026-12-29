# LangGraph probe (H4 Task 4)

Probed 2026-12-15 in the pinned environment built by `python3 tools/envs.py build langgraph`:
langchain 1.5.2, langchain-core 1.8.5, langgraph 1.2.25 (langgraph-prebuilt 1.1.3, from the lock).
No network and no API key: the model is `FakeMessagesListChatModel`, and the `shell` tool is a stub
that records the command and runs nothing. Source lines are cited under
`.venvs/langgraph/lib/python3.12/site-packages/`.

## Answers

1. **`ToolCallRequest` fields** are `tool_call`, `tool`, `state` and `runtime`
   (`langgraph/prebuilt/tool_node.py:147`). Live, `tool_call` is
   `{'name', 'args', 'id', 'type': 'tool_call'}`, `tool` is the `StructuredTool`, `state` holds
   `messages`, and `runtime` is a `ToolRuntime` whose `config` carries the `thread_id` (probe 2, P4).
2. **`request.override(tool_call=...)` changes the arguments the tool receives** (`tool_node.py:184`).
   The model asked for `echo PLANTED`; the tool received `echo NEUTRALISED`. The `AIMessage` in the
   history keeps the original arguments.
3. **A short-circuit `ToolMessage`** that the middleware returns without calling the handler is the
   tool's result as far as the model can tell: the model's next call ends with that `ToolMessage`
   (`content`, `name`, `tool_call_id`, `status: "error"`). The tool never ran. An `artifact` set on
   it stays in the graph state (probe 2, P2).
4. **`after_model` can force another turn.** Returning `{"messages": [HumanMessage(...)],
   "jump_to": "model"}` after an answer without tool calls called the model a second time. With tools
   present, the model-to-tools edge honours `jump_to` whether or not `can_jump_to` is declared
   (`langchain/agents/factory.py:2001`), which is why Q4b also forced a second turn. With no tools,
   the edge needs `can_jump_to` (`factory.py:2135`), so the adapter declares
   `@hook_config(can_jump_to=["model"])`. This makes `after_model` a `done_check` candidate.
5. **`FakeMessagesListChatModel` with a `bind_tools` override drives `create_agent` through one tool
   call** (two model invocations: one tool call, then the final answer). Without the override,
   `create_agent` raises `NotImplementedError` from `BaseChatModel.bind_tools`
   (`langchain_core/language_models/chat_models.py:2438`).

## Further findings the adapter relies on

- **Async needs its own hook.** With only `wrap_tool_call`, `ainvoke` raises `NotImplementedError`
  (Q6; `langchain/agents/middleware/types.py:758`). The adapter implements `awrap_tool_call` and
  `aafter_model` too. With `awrap_tool_call` in place, `ainvoke` is guarded (P3).
- **The framework does not fail open.** An exception in `wrap_tool_call` ends the run, and the tool
  does not run (Q7). The adapter catches its own glue exceptions and runs the tool unchanged.
- **A tool's own exception propagates.** The default `handle_tool_errors` returns a message only for
  `ToolInvocationError` and re-raises anything else (`langgraph/prebuilt/tool_node.py:405-413`). So
  the adapter never catches the handler's exceptions; the tool runs at most once.
- **Provider built-in tools never reach the tool node.** `create_agent` splits dict tools out as
  `built_in_tools` (`factory.py:1135`): "provider tools are not in tool_node" (`factory.py:2087`).
  Neither they nor a tool that graph code calls directly pass through `wrap_tool_call`.
- **A stub tool with a dict `args_schema`** receives the full input dict (P1), which the conformance
  driver uses for a scenario's arbitrary tool input.
- **Message ids matter.** `add_messages` replaces a message with the same id. A fake model that
  returns the same `AIMessage` object twice therefore overwrites the first answer instead of adding
  one, so tests give each scripted turn its own message.

## Commands and output

```
$ python3 tools/envs.py check langgraph
langgraph: python 3.12.14 (.venvs/langgraph/bin/python)
  langchain 1.5.2 (pin 1.5.2)
  langchain-core 1.8.5 (pin 1.8.5)
  langgraph 1.2.25 (pin 1.2.25)
  39 packages match envs/langgraph/requirements.lock (names and versions; file hashes were enforced at install by --require-hashes)
```

```
$ env -i HOME=$HOME PATH=/usr/bin:/bin .venvs/langgraph/bin/python -I probe.py
versions: {'langchain': '1.5.2', 'langchain-core': '1.8.5', 'langgraph': '1.2.25', 'langgraph-prebuilt': '1.1.3'}

Q5 fake model + bind_tools override drives create_agent through one tool call
  tool calls recorded: ['echo hi']
  model invocations: 2
  final message types: ['HumanMessage', 'AIMessage', 'ToolMessage', 'AIMessage']

Q5b without the bind_tools override
  raised NotImplementedError 

Q1 ToolCallRequest fields
  dataclass fields: ['tool_call', 'tool', 'state', 'runtime']
  live request.tool_call: {'name': 'shell', 'args': {'command': 'echo PLANTED'}, 'id': 'call_1', 'type': 'tool_call'}
  live request.tool: StructuredTool shell
  live request.state keys: ['messages']
  live request.runtime: ToolRuntime

Q2 request.override(tool_call=...) changes the args the tool receives
  model asked for: echo PLANTED; tool received: ['echo NEUTRALISED']
  ToolMessage: 'ran: echo NEUTRALISED' status= success
  AIMessage tool_calls in history: [[{'name': 'shell', 'args': {'command': 'echo PLANTED'}, 'id': 'call_1', 'type': 'tool_call'}]]

Q3 a short-circuit ToolMessage as the model sees it
  tool calls recorded: []
  model's second call, last message: ToolMessage {"content": "blocked: reason", "type": "tool", "name": "shell", "id": "6bbe6f0d-88b1-44b9-97b4-97caf70b364c", "tool_call_id": "call_1", "status": "error"}

Q4 can after_model force another turn when the model says done?
  model invocations: 2
  messages: [('HumanMessage', 'go'), ('AIMessage', 'done'), ('HumanMessage', 'not done: run the tests first'), ('AIMessage', 'really done')]

Q4b after_model jump_to without can_jump_to
  model invocations: 2

Q6 async invoke with a sync-only wrap_tool_call
  raised NotImplementedError Asynchronous implementation of awrap_tool_call is not available. You are likely encountering this er

Q7 wrap_tool_call raising inside the middleware
  run raised RuntimeError (the framework does not fail open on its own); tool calls: []
```

```
$ env -i HOME=$HOME PATH=/usr/bin:/bin .venvs/langgraph/bin/python -I probe2.py
P1 dict args_schema stub tool receives the full input dict
  calls: [{'command': 'echo PLANTED', 'timeout': 5}]
P2 ToolMessage.artifact survives in state; what the fake model receives
  artifact in state: {'bulletproof': 'deny'} calls: []
  note: the fake model gets message objects; provider serialisers decide what is sent
P3 ainvoke with awrap_tool_call implemented
  calls: [] tool message: ['blocked']
P4 runtime config thread_id visible to wrap_tool_call
  runtime.config configurable: t-42
  runtime fields: ['config', 'context', 'execution_info', 'server_info', 'state', 'store', 'stream_writer', 'tool_call_id', 'tools']
```

## Probe scripts

`probe.py`:

```python
"""Probe LangChain 1.5.2 / LangGraph 1.2.25 for the H4 LangGraph adapter. No network."""
import asyncio
import dataclasses
import json
from importlib import metadata

from langchain.agents import create_agent
from langchain.agents.middleware import AgentMiddleware, hook_config
from langchain_core.language_models.fake_chat_models import FakeMessagesListChatModel
from langchain_core.messages import AIMessage, HumanMessage, ToolMessage
from langchain_core.tools import tool
from langgraph.prebuilt.tool_node import ToolCallRequest

print("versions:", {d: metadata.version(d) for d in ("langchain", "langchain-core", "langgraph", "langgraph-prebuilt")})


class Scripted(FakeMessagesListChatModel):
    seen: list = []

    def bind_tools(self, tools, **kwargs):
        return self

    def _generate(self, messages, stop=None, run_manager=None, **kwargs):
        self.seen.append(list(messages))
        return super()._generate(messages, stop, run_manager, **kwargs)


CALLS = []


@tool
def shell(command: str) -> str:
    """Run a shell command (stub: records the call, runs nothing)."""
    CALLS.append(command)
    return "ran: " + command


def model(*responses):
    return Scripted(responses=list(responses), seen=[])


def tool_turn(cmd="echo PLANTED"):
    return AIMessage(content="", tool_calls=[{"name": "shell", "args": {"command": cmd}, "id": "call_1"}])


DONE = AIMessage(content="done")


def run(mw, m):
    CALLS.clear()
    agent = create_agent(model=m, tools=[shell], middleware=mw)
    return agent.invoke({"messages": [HumanMessage("go")]})


print("\nQ5 fake model + bind_tools override drives create_agent through one tool call")
m = model(tool_turn("echo hi"), DONE)
out = run([], m)
print("  tool calls recorded:", CALLS)
print("  model invocations:", len(m.seen))
print("  final message types:", [type(x).__name__ for x in out["messages"]])

print("\nQ5b without the bind_tools override")
try:
    agent = create_agent(model=FakeMessagesListChatModel(responses=[DONE]), tools=[shell])
    agent.invoke({"messages": [HumanMessage("go")]})
    print("  no error")
except Exception as e:
    print("  raised", type(e).__name__, str(e)[:120])

print("\nQ1 ToolCallRequest fields")
print("  dataclass fields:", [f.name for f in dataclasses.fields(ToolCallRequest)])


class Capture(AgentMiddleware):
    def wrap_tool_call(self, request, handler):
        print("  live request.tool_call:", request.tool_call)
        print("  live request.tool:", type(request.tool).__name__, getattr(request.tool, "name", None))
        print("  live request.state keys:", sorted(request.state) if isinstance(request.state, dict) else type(request.state))
        print("  live request.runtime:", type(request.runtime).__name__)
        return handler(request)


run([Capture()], model(tool_turn(), DONE))

print("\nQ2 request.override(tool_call=...) changes the args the tool receives")


class Rewrite(AgentMiddleware):
    def wrap_tool_call(self, request, handler):
        new = dict(request.tool_call, args={"command": "echo NEUTRALISED"})
        return handler(request.override(tool_call=new))


m = model(tool_turn("echo PLANTED"), DONE)
out = run([Rewrite()], m)
print("  model asked for: echo PLANTED; tool received:", CALLS)
tm = [x for x in out["messages"] if isinstance(x, ToolMessage)][0]
print("  ToolMessage:", repr(tm.content), "status=", tm.status)
print("  AIMessage tool_calls in history:", [x.tool_calls for x in out["messages"] if isinstance(x, AIMessage) and x.tool_calls])

print("\nQ3 a short-circuit ToolMessage as the model sees it")


class Deny(AgentMiddleware):
    def wrap_tool_call(self, request, handler):
        return ToolMessage(content="blocked: reason", tool_call_id=request.tool_call["id"],
                           name=request.tool_call["name"], status="error")


m = model(tool_turn(), DONE)
out = run([Deny()], m)
print("  tool calls recorded:", CALLS)
last = m.seen[1][-1]
print("  model's second call, last message:", type(last).__name__,
      json.dumps({k: v for k, v in last.model_dump().items() if v not in (None, {}, [])}, default=str))

print("\nQ4 can after_model force another turn when the model says done?")


class DoneCheck(AgentMiddleware):
    def __init__(self):
        self.fired = 0

    @hook_config(can_jump_to=["model"])
    def after_model(self, state, runtime):
        last = state["messages"][-1]
        if isinstance(last, AIMessage) and not last.tool_calls and self.fired == 0:
            self.fired += 1
            return {"messages": [HumanMessage("not done: run the tests first")], "jump_to": "model"}
        return None


m = model(DONE, AIMessage(content="really done"))
out = run([DoneCheck()], m)
print("  model invocations:", len(m.seen))
print("  messages:", [(type(x).__name__, x.content) for x in out["messages"]])

print("\nQ4b after_model jump_to without can_jump_to")


class NoCfg(AgentMiddleware):
    def __init__(self):
        self.fired = 0

    def after_model(self, state, runtime):
        last = state["messages"][-1]
        if not last.tool_calls and self.fired == 0:
            self.fired += 1
            return {"messages": [HumanMessage("not done")], "jump_to": "model"}


m = model(DONE, AIMessage(content="really done"))
try:
    out = run([NoCfg()], m)
    print("  model invocations:", len(m.seen))
except Exception as e:
    print("  raised", type(e).__name__, str(e)[:160])

print("\nQ6 async invoke with a sync-only wrap_tool_call")
try:
    CALLS.clear()
    agent = create_agent(model=model(tool_turn(), DONE), tools=[shell], middleware=[Deny()])
    asyncio.run(agent.ainvoke({"messages": [HumanMessage("go")]}))
    print("  ok; tool calls:", CALLS)
except Exception as e:
    print("  raised", type(e).__name__, str(e)[:100])

print("\nQ7 wrap_tool_call raising inside the middleware")


class Boom(AgentMiddleware):
    def wrap_tool_call(self, request, handler):
        raise RuntimeError("glue failure")


try:
    run([Boom()], model(tool_turn(), DONE))
    print("  run completed; tool calls:", CALLS)
except Exception as e:
    print("  run raised", type(e).__name__, "(the framework does not fail open on its own); tool calls:", CALLS)
```

`probe2.py`:

```python
"""Probe 2: ToolMessage.artifact visibility to the model, a dict args_schema stub tool, ainvoke with awrap."""
import asyncio

from langchain.agents import create_agent
from langchain.agents.middleware import AgentMiddleware
from langchain_core.language_models.fake_chat_models import FakeMessagesListChatModel
from langchain_core.messages import AIMessage, HumanMessage, ToolMessage
from langchain_core.tools import StructuredTool


class Scripted(FakeMessagesListChatModel):
    seen: list = []

    def bind_tools(self, tools, **kwargs):
        return self

    def _generate(self, messages, stop=None, run_manager=None, **kwargs):
        self.seen.append(list(messages))
        return super()._generate(messages, stop, run_manager, **kwargs)


CALLS = []


def _record(**kwargs):
    CALLS.append(kwargs)
    return "ran"


stub = StructuredTool.from_function(
    func=_record, name="Bash", description="stub",
    args_schema={"type": "object", "properties": {"command": {}, "timeout": {}}},
)
args = {"command": "echo PLANTED", "timeout": 5}
turn = AIMessage(content="", tool_calls=[{"name": "Bash", "args": args, "id": "c1"}])

print("P1 dict args_schema stub tool receives the full input dict")
agent = create_agent(model=Scripted(responses=[turn, AIMessage("done")], seen=[]), tools=[stub])
agent.invoke({"messages": [HumanMessage("go")]})
print("  calls:", CALLS)


class Deny(AgentMiddleware):
    def wrap_tool_call(self, request, handler):
        return ToolMessage(content="blocked", tool_call_id=request.tool_call["id"], status="error",
                           artifact={"bulletproof": "deny"})

    async def awrap_tool_call(self, request, handler):
        return self.wrap_tool_call(request, handler)


print("P2 ToolMessage.artifact survives in state; what the fake model receives")
CALLS.clear()
m = Scripted(responses=[turn, AIMessage("done")], seen=[])
out = create_agent(model=m, tools=[stub], middleware=[Deny()]).invoke({"messages": [HumanMessage("go")]})
tm = [x for x in out["messages"] if isinstance(x, ToolMessage)][0]
print("  artifact in state:", tm.artifact, "calls:", CALLS)
print("  note: the fake model gets message objects; provider serialisers decide what is sent")

print("P3 ainvoke with awrap_tool_call implemented")
CALLS.clear()
m = Scripted(responses=[turn, AIMessage("done")], seen=[])
out = asyncio.run(create_agent(model=m, tools=[stub], middleware=[Deny()]).ainvoke({"messages": [HumanMessage("go")]}))
print("  calls:", CALLS, "tool message:", [x.content for x in out["messages"] if isinstance(x, ToolMessage)])

print("P4 runtime config thread_id visible to wrap_tool_call")


class Peek(AgentMiddleware):
    def wrap_tool_call(self, request, handler):
        print("  runtime.config configurable:", (request.runtime.config or {}).get("configurable", {}).get("thread_id"))
        print("  runtime fields:", sorted(vars(request.runtime)) if hasattr(request.runtime, "__dict__") else type(request.runtime))
        return handler(request)


m = Scripted(responses=[turn, AIMessage("done")], seen=[])
create_agent(model=m, tools=[stub], middleware=[Peek()]).invoke(
    {"messages": [HumanMessage("go")]}, config={"configurable": {"thread_id": "t-42"}})
```
