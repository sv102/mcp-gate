# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2025-2026 Sergej Napalkov (@sv_102)
# https://github.com/sv102/mcp-gate
"""executor.py — Unified command execution logic for MCP Gate.
Single source of truth: auth check → rate limit → params → approval → secrets → SSH → audit → broadcast.

Changes vs previous:
  - Rate limiting enforced: host.rate_limit and agent.rate_limit are now checked here.
    Previously the fields existed in models but were never evaluated.
"""

import asyncio
import hashlib
import json
import functools
import html
import re
import shlex
import time
import logging
from typing import Optional, Callable

import storage
import ssh_client
import params
import notifications
import app_state

log = logging.getLogger("mcp-gate.executor")


def get_approval_mode(host: dict, wl_entry: dict) -> str:
    return wl_entry.get("approval", host.get("approval_mode", "pessimistic"))


def get_exec_delay(host: dict, wl_entry: dict) -> float:
    return wl_entry.get("exec_delay", host.get("exec_delay", 0))


# ── SV_MCPGATE_V015: generic output scrubber (applied to every SSH result) ──
_SCRUB = [
    (re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----.*?-----END [A-Z ]*PRIVATE KEY-----", re.S),
     "-----PRIVATE KEY REDACTED-----"),
    (re.compile(r"(?i)([\w.-]*(?:passw(?:or)?d|secret|token|api[_-]?key|private[_-]?key|access[_-]?key)[\w.-]*"
                r"[\"']?\s*[=:]\s*[\"']?)[^\s\"',;}]{4,}"), r"\1***"),
    (re.compile(r"(?i)\b(bearer|basic)\s+[a-z0-9._~+/=-]{12,}"), r"\1 ***"),
    (re.compile(r"\beyJ[\w-]{8,}\.[\w-]{8,}\.[\w-]{8,}"), "***JWT***"),
    (re.compile(r"(\b[a-z][a-z0-9+.-]*://[^:/\s@]+:)[^@\s/]+@"), r"\1***@"),
]


def scrub_generic(text: str) -> str:
    for rx, repl in _SCRUB:
        text = rx.sub(repl, text)
    return text


# ── SV_MCPGATE_V015: deny-sets are matched against the RESOLVED command ──
# A deny entry ("rm", "docker rm", "zfs destroy") matches as a word-prefix of any simple
# command in the list/pipeline/subshell; wrappers (sudo, env, timeout, ...) and VAR=val are skipped.
_SEG = re.compile(r"\|\||&&|[;|&\n]|\$\(|`")
_WRAPPERS = {"sudo", "env", "nohup", "exec", "command", "nice", "timeout", "busybox", "xargs"}


def deny_hit(cmd: str, deny: set) -> Optional[str]:
    rules = [d.split() for d in deny if d.strip()]
    for seg in _SEG.split(cmd):
        try:
            w = shlex.split(seg)
        except ValueError:
            w = seg.split()
        while w and (w[0].rsplit("/", 1)[-1] in _WRAPPERS or w[0].startswith("-")
                     or w[0].isdigit() or re.fullmatch(r"[A-Za-z_]\w*=.*", w[0])):
            w = w[1:]
        if not w:
            continue
        w[0] = w[0].rsplit("/", 1)[-1]
        for dw in rules:
            if w[:len(dw)] == dw:
                return " ".join(dw)
    return None


def approval_context(host: dict, wl: dict) -> str:
    # Привязка заявки к назначению и действующему шаблону.
    target = {k: host.get(k) for k in (
        "id", "hostname", "port", "user", "key_path", "sandbox_path", "platform")}
    raw = json.dumps([target, wl, get_approval_mode(host, wl)], sort_keys=True,
                     ensure_ascii=False, separators=(",", ":"))
    return hashlib.sha256(raw.encode()).hexdigest()


def recheck_queued(item: dict, trigger: str) -> tuple:
    # Запрещаем старые или неполные заявки; не используем старый resolved вслепую.
    if item.get("recheck_version") != 1:
        raise ValueError("approval must be resubmitted")
    h = storage.get_host(item["host_id"])
    if not h or not h.get("enabled", True) or h.get("dry_run"):
        raise ValueError("host unavailable or dry-run")
    aid = item.get("agent_id")
    if not isinstance(aid, str) or not aid or aid == "__global__":
        raise ValueError("named agent required for queued execution")
    agent = storage.get_agent(aid)
    ok, reason = storage.check_agent_host(h, agent)
    if not ok:
        raise ValueError(reason)
    cmd = item["command"]
    ok, _ = storage.check_command_authorized(h, agent, cmd)
    wl = storage.find_whitelist_entry(h, cmd)
    if not ok or not wl:
        raise ValueError("command access revoked")
    mode = get_approval_mode(h, wl)
    if item.get("policy_context") != approval_context(h, wl):
        raise ValueError("target or command policy changed")
    if mode != item.get("approval_mode"):
        raise ValueError("approval mode changed")
    if trigger == "timeout":
        if mode != "optimistic" or item.get("auto_resolved") != "timeout_approve":
            raise ValueError("automatic approval no longer allowed")
    elif trigger == "auto":
        if mode != "auto":
            raise ValueError("automatic execution not allowed")
    elif trigger == "manual":
        if mode not in ("pessimistic", "optimistic", "strict") or item.get("auto_resolved"):
            raise ValueError("manual approval mismatch")
    else:
        raise ValueError("unknown approval trigger")
    if trigger != "auto" and item.get("status") != "approved":
        raise ValueError("approval not resolved")
    kind = item.get("kind", "command")
    if kind == "write_sandbox":
        if cmd != "write_sandbox_file":
            raise ValueError("invalid operation kind")
        path = (h.get("sandbox_path") or "").strip() or "/tmp/mcp-sandbox"
        if item.get("sandbox_dir") != path:
            raise ValueError("sandbox path changed")
        name, payload = item.get("filename"), item.get("payload")
        if not isinstance(name, str) or not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._-]{0,99}", name):
            raise ValueError("invalid filename")
        if not isinstance(payload, str) or not payload or len(payload.encode()) > 102400:
            raise ValueError("invalid payload")
        if hashlib.sha256(payload.encode()).hexdigest() != item.get("sha256"):
            raise ValueError("payload changed")
        return h, None
    if kind != "command" or cmd == "write_sandbox_file":
        raise ValueError("invalid operation kind")
    args = item.get("validated_args")
    if not isinstance(args, dict):
        raise ValueError("approval arguments missing")
    resolved = params.validate_and_substitute(wl, args) if params.entry_has_params(wl) else cmd
    if resolved != item.get("resolved"):
        raise ValueError("resolved command changed")
    deny = storage.get_effective_deny(h) | storage._collect_commands_from_sets(agent.get("command_sets", []), "deny")
    if deny_hit(resolved, deny):
        raise ValueError("resolved command denied")
    return h, resolved


def run_queued(item: dict, trigger: str = "manual") -> dict:
    # Только один worker может получить каноническую заявку из БД.
    aid = item.get("approval_id")
    queued = trigger != "auto"
    if queued:
        item = storage.start_queue_execution(aid, trigger)
        if item is None:
            return {"status": "blocked", "error": "approval already claimed or unavailable"}
    try:
        with storage.fresh_policy():
            result = _execute_approved_item(item, trigger)
    except Exception:
        result = {"status": "error", "error": "execution outcome unconfirmed; do not retry automatically"}
    if queued:
        if not storage.finish_queue_execution(aid, result):
            raise RuntimeError("execution result not committed; do not retry")
    return result


def _execute_approved_item(item: dict, trigger: str = "manual") -> dict:
    """SV_MCPGATE_V015: the ONLY place an approved queue item is executed
    (main.api_approve / tasks.approval_loop). The MCP waiter never executes."""
    try:
        h, resolved = recheck_queued(item, trigger)
    except Exception:
        # Без содержимого команды, параметров или исключения в audit.
        return {"status": "blocked", "error": "approval recheck failed; resubmit request", "duration_ms": 0}
    if item.get("kind") == "write_sandbox":
        r = ssh_client.write_sandbox_file(h, item["filename"], item.get("payload", ""), item["sandbox_dir"])
        ok = bool(r.get("ok"))
        return {"status": "ok" if ok else "error", "exit_code": 0 if ok else 1,
                "output": f"{r.get('path', '')} ({r.get('bytes', 0)} B, sha256={item.get('sha256', '')[:16]})"
                          if ok else "",
                "error": r.get("error", ""), "duration_ms": r.get("duration_ms", 0)}
    try:
        return execute_with_secrets(h, resolved)
    except ValueError as ve:
        return {"status": "error", "error": str(ve), "duration_ms": 0}


def execute_with_secrets(host: dict, cmd: str) -> dict:
    """Execute command via SSH with secret substitution and output scrubbing.
    Synchronous — must be called via asyncio.to_thread() from async contexts.
    """
    resolved, scrub = storage.substitute_secrets(cmd, host["id"])
    result = ssh_client.execute(host, resolved)
    for k in ("output", "stderr"):
        if result.get(k):
            if scrub:
                result[k] = storage.scrub_output(result[k], scrub)
            result[k] = scrub_generic(result[k])  # SV_MCPGATE_V015
    return result


async def execute_command(
    host: dict,
    command: str,
    agent: Optional[dict],
    agent_id: str,
    source: str,
    args: Optional[dict] = None,
    skip_approval: bool = False,
    check_whitelist_only: bool = False,
    bcast_fn: Optional[Callable] = None,
) -> dict:
    """
    Unified command execution pipeline.

    Returns dict with "action" key:
      blocked  — command denied (whitelist/deny/params/secrets/rate-limit)
      dry_run  — host in dry_run mode
      executed — command ran, "result" has SSH output
      pending  — queued for approval
    """

    async def _bcast(entry):
        if bcast_fn:
            try:
                await bcast_fn(entry)
            except Exception:
                pass

    # ── 1. Authorization + find whitelist entry ──
    wl = storage.find_whitelist_entry(host, command)

    if check_whitelist_only:
        if not wl:
            entry = {"host_id": host["id"], "command": command, "source": source,
                     "status": "blocked", "reason": "not in whitelist"}
            storage.append_audit(entry)
            await _bcast(entry)
            return {"action": "blocked", "reason": "not in whitelist", "entry": entry}
    else:
        # Не допускаем анонимный или legacy global вызов.
        agent = storage.get_agent(agent_id) if agent_id and agent_id != "__global__" else None
        allowed, reason = storage.check_agent_host(host, agent)
        if allowed:
            allowed, reason = storage.check_command_authorized(host, agent, command)
        if not allowed:
            entry = {"host_id": host["id"], "command": command, "source": source,
                     "agent_id": agent_id, "status": "blocked", "reason": reason}
            storage.append_audit(entry)
            await _bcast(entry)
            await notifications.notify("blocked",
                                       f"Blocked\n{host['id']}: {command}\n{reason}")
            return {"action": "blocked", "reason": reason, "entry": entry}

    if not wl:
        wl = {"cmd": command, "category": "read"}

    # ── 2. Rate limiting ──
    # Checked after auth so rate limit violations are still auditable.
    if not check_whitelist_only:
        host_limit = host.get("rate_limit", 0)
        if not app_state.check_rate_limit(f"host:{host['id']}", host_limit):
            entry = {"host_id": host["id"], "command": command, "source": source,
                     "agent_id": agent_id, "status": "blocked",
                     "reason": f"rate limit exceeded (host: {host_limit}/min)"}
            storage.append_audit(entry)
            await _bcast(entry)
            return {"action": "blocked",
                    "reason": f"rate limit exceeded (host: {host_limit}/min)", "entry": entry}

        if agent:
            agent_limit = agent.get("rate_limit", 0)
            if not app_state.check_rate_limit(f"agent:{agent_id}", agent_limit):
                entry = {"host_id": host["id"], "command": command, "source": source,
                         "agent_id": agent_id, "status": "blocked",
                         "reason": f"rate limit exceeded (agent: {agent_limit}/min)"}
                storage.append_audit(entry)
                await _bcast(entry)
                return {"action": "blocked",
                        "reason": f"rate limit exceeded (agent: {agent_limit}/min)", "entry": entry}

    # ── 3. Parameterized command resolution ──
    resolved_cmd = command
    if params.entry_has_params(wl):
        try:
            resolved_cmd = params.validate_and_substitute(wl, args)
        except ValueError as ve:
            entry = {"host_id": host["id"], "command": command, "source": source,
                     "agent_id": agent_id, "status": "blocked",
                     "reason": f"param: {ve}"}
            storage.append_audit(entry)
            await _bcast(entry)
            return {"action": "blocked", "reason": str(ve), "entry": entry}

    # ── 3b. SV_MCPGATE_V015: deny-sets on the resolved command ──
    deny = storage.get_effective_deny(host)
    if agent:
        deny = deny | storage._collect_commands_from_sets(agent.get("command_sets", []), "deny")
    hit = deny_hit(resolved_cmd, deny)
    if hit:
        reason = f"blocked by deny rule '{hit}'"
        entry = {"host_id": host["id"], "command": command, "resolved": resolved_cmd, "source": source,
                 "agent_id": agent_id, "status": "blocked", "reason": reason}
        storage.append_audit(entry)
        await _bcast(entry)
        return {"action": "blocked", "reason": reason, "entry": entry}

    # ── 4. Approval mode routing ──
    mode = get_approval_mode(host, wl)
    delay = get_exec_delay(host, wl)

    # Dry run
    if host.get("dry_run") and not skip_approval:
        entry = {"host_id": host["id"], "command": command,
                 "resolved": resolved_cmd, "source": source,
                 "agent_id": agent_id, "status": "dry_run", "mode": mode}
        storage.append_audit(entry)
        await _bcast(entry)
        return {"action": "dry_run", "would_execute": resolved_cmd, "mode": mode}

    # Execute immediately if: admin (skip_approval) OR auto mode
    if skip_approval or mode == "auto":
        if delay > 0:
            await asyncio.sleep(delay)
        try:
            if skip_approval:
                result = await asyncio.to_thread(execute_with_secrets, host, resolved_cmd)
            else:
                immediate = {"host_id": host["id"], "agent_id": agent_id,
                             "command": command, "resolved": resolved_cmd,
                             "approval_mode": mode, "recheck_version": 1,
                             "policy_context": approval_context(host, wl),
                             "validated_args": dict(args or {})}
                result = await asyncio.to_thread(run_queued, immediate, "auto")
        except ValueError as ve:
            entry = {"host_id": host["id"], "command": command, "source": source,
                     "agent_id": agent_id, "status": "blocked", "reason": str(ve)}
            storage.append_audit(entry)
            await _bcast(entry)
            return {"action": "blocked", "reason": str(ve), "entry": entry}

        entry = {"host_id": host["id"], "command": command,
                 "resolved": resolved_cmd, "source": source,
                 "agent_id": agent_id, **result}
        storage.append_audit(entry)
        await _bcast(entry)
        return {"action": "executed", "result": result, "entry": entry}

    # ── 5. Queue for approval (pessimistic / optimistic / strict) ──
    timeout = host.get("approval_timeout", 300)
    item = {
        "host_id": host["id"], "command": command, "resolved": resolved_cmd,
        "source": source, "agent_id": agent_id, "approval_mode": mode,
        "timeout": timeout if mode != "strict" else 0,
        "recheck_version": 1, "policy_context": approval_context(host, wl),
        "validated_args": dict(args or {}),
    }
    aid = storage.add_to_queue(item)
    pending_event = {
        "host_id": host["id"], "command": command, "source": source,
        "agent_id": agent_id, "status": "pending", "approval_id": aid,
        "approval_mode": mode, "timeout": timeout if mode != "strict" else 0,
        "created_at": time.time(),
    }
    await _bcast(pending_event)
    await notifications.notify("approval",
                               f"Pending\n{host['id']}: <code>{html.escape(resolved_cmd)}</code>\nMode: {mode}")
    return {
        "action": "pending",
        "approval_id": aid,
        "approval_mode": mode,
        "expires_at": time.time() + timeout if mode != "strict" else None,
    }
