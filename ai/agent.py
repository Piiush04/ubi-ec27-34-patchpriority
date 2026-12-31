import json
import time
from urllib.error import HTTPError, URLError
from urllib.request import Request, urlopen

from ai.tools import (
    get_asset_windows,
    get_cve,
    get_top_findings,
    search_policy,
)
from app.config import settings

SYSTEM_PROMPT = """You are PatchPriority's Patch Planning Agent.
Your job is to inspect high-risk vulnerabilities, their CVE/KEV details,
asset maintenance windows, and remediation policy SLAs, then recommend
a clear draft patch plan.

Rules:
- Use the provided tools to gather real evidence before recommending a plan.
- Always check top findings and relevant policy SLAs.
- Check CVE details and asset maintenance windows for the key findings you plan.
- Never invent CVE IDs, dates, asset names, or SLA numbers.
- You can only RECOMMEND a draft patch plan. You CANNOT approve or reject plans.
- Once you have enough evidence, write a concise summary with:
  1. Key prioritized findings (finding_id, cve_id, asset_id, priority_tier, sla_days)
  2. Recommended patch dates within policy SLA and asset maintenance windows
  3. Any risks or missing information
"""

TOOL_SCHEMAS = [
    {
        "type": "function",
        "function": {
            "name": "get_top_findings",
            "description": "Fetch highest-risk OPEN vulnerability findings ordered by risk score.",
            "parameters": {
                "type": "object",
                "properties": {
                    "n": {
                        "type": "integer",
                        "description": "Number of findings to retrieve (1 to 50).",
                    }
                },
                "required": ["n"],
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "get_cve",
            "description": "Fetch NVD CVE details and CISA KEV status for a specific CVE ID.",
            "parameters": {
                "type": "object",
                "properties": {
                    "cve_id": {
                        "type": "string",
                        "description": "Exact CVE ID, for example CVE-2025-0282.",
                    }
                },
                "required": ["cve_id"],
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "get_asset_windows",
            "description": "Fetch asset criticality, exposure, and maintenance windows by asset_id or hostname.",
            "parameters": {
                "type": "object",
                "properties": {
                    "asset_id": {
                        "type": "string",
                        "description": "Asset ID or hostname.",
                    }
                },
                "required": ["asset_id"],
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "search_policy",
            "description": "Search PatchPriority internal patch policies (SLAs, risk score, approval workflow).",
            "parameters": {
                "type": "object",
                "properties": {
                    "query": {
                        "type": "string",
                        "description": "Policy question or keywords.",
                    },
                    "top_k": {
                        "type": "integer",
                        "description": "Number of policy chunks to retrieve (1 to 5).",
                    },
                },
                "required": ["query"],
            },
        },
    },
]

TOOL_DISPATCH = {
    "get_top_findings": get_top_findings,
    "get_cve": get_cve,
    "get_asset_windows": get_asset_windows,
    "search_policy": search_policy,
}


def call_ollama_with_tools(messages: list[dict], timeout: int) -> dict:
    url = f"{settings.ollama_base_url.rstrip('/')}/api/chat"
    payload = {
        "model": settings.ollama_model,
        "messages": messages,
        "tools": TOOL_SCHEMAS,
        "stream": False,
        "options": {
            "temperature": 0.0,
            "num_predict": 900,
            "num_ctx": 4096,
        },
    }

    request = Request(
        url,
        data=json.dumps(payload).encode("utf-8"),
        headers={"Content-Type": "application/json"},
        method="POST",
    )

    try:
        with urlopen(request, timeout=timeout) as response:
            result = json.loads(response.read().decode("utf-8"))
    except (HTTPError, URLError, TimeoutError, OSError, json.JSONDecodeError) as exc:
        raise RuntimeError(f"Ollama tool call failed: {exc}") from exc

    message = result.get("message")
    if not isinstance(message, dict):
        raise TypeError("Ollama returned no valid message object")

    return message


def _execute_tool(conn, tool_name: str, raw_args) -> tuple[dict | list, str | None]:
    func = TOOL_DISPATCH.get(tool_name)
    if func is None:
        return {"error": f"Unknown tool: {tool_name}"}, f"Unknown tool: {tool_name}"

    try:
        args = json.loads(raw_args) if isinstance(raw_args, str) else (raw_args or {})
        if not isinstance(args, dict):
            return {"error": "Tool arguments must be an object"}, "Invalid arguments"
        output = func(conn, **args)
        return output, None
    except Exception as exc:  # noqa: BLE001 — isolate tool failures for the agent trace
        error_text = f"{type(exc).__name__}: {exc}"
        return {"error": error_text}, error_text


def run_patch_planning_agent(
    conn,
    user_goal: str,
    max_steps: int = 6,
    timeout_seconds: int = 180,
) -> dict:
    messages = [
        {"role": "system", "content": SYSTEM_PROMPT},
        {"role": "user", "content": user_goal},
    ]

    tool_calls_trace: list[dict] = []
    deadline = time.monotonic() + timeout_seconds
    steps_used = 0

    for step in range(1, max_steps + 1):
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            return {
                "status": "TIMEOUT",
                "step_count": steps_used,
                "tool_calls_trace": tool_calls_trace,
                "final_recommendation": "Agent stopped because it reached the time limit.",
            }

        steps_used = step

        try:
            assistant_message = call_ollama_with_tools(
                messages=messages,
                timeout=max(1, int(remaining)),
            )
        except (RuntimeError, TypeError) as exc:
            is_timeout = "timed out" in str(exc).lower()
            return {
                "status": "TIMEOUT" if is_timeout else "FAILED",
                "step_count": steps_used,
                "tool_calls_trace": tool_calls_trace,
                "final_recommendation": str(exc),
            }

        messages.append(assistant_message)

        tool_calls = assistant_message.get("tool_calls") or []
        if not tool_calls:
            content = (assistant_message.get("content") or "").strip()
            return {
                "status": "COMPLETED" if content else "FAILED",
                "step_count": steps_used,
                "tool_calls_trace": tool_calls_trace,
                "final_recommendation": content or "Model returned an empty recommendation.",
            }

        for call in tool_calls:
            fn = call.get("function") or {}
            tool_name = fn.get("name", "")
            raw_args = fn.get("arguments")

            output, error = _execute_tool(conn, tool_name, raw_args)

            tool_calls_trace.append(
                {
                    "step": step,
                    "tool": tool_name,
                    "input": raw_args,
                    "output": output,
                    "error": error,
                }
            )

            messages.append(
                {
                    "role": "tool",
                    "content": json.dumps(output),
                }
            )

    return {
        "status": "FAILED",
        "step_count": steps_used,
        "tool_calls_trace": tool_calls_trace,
        "final_recommendation": f"Agent reached max_steps ({max_steps}) without a final answer.",
    }