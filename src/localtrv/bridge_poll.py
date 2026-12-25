"""Bridge poll cycle, valve reads and topology re-walks (internal, see ``bridge``).

Per valve: ``try_acquire`` the transaction lock (busy -> skipped), then the plan
``FAST`` (+ ``SLOW`` every ``SLOW_EVERY_N_POLLS``-th poll, + ``STATIC`` when due), one request
at a time. The first request without any response (timeout, route error) ends the valve's
cycle: its remaining requests would only wait out the same timeouts. A ZCL Default Response
with an error status is still a response. A setpoint waiting for the lock ends the valve's
cycle early (between requests): the lock passes to it at once, and the valve counts as answered
if any response arrived this cycle, else as busy (never a miss).

``DAILY`` (optional diagnostics) comes last, in a ``SLOW`` poll at most every
``DAILY_REFRESH_S``. An attempt counts even without an answer: a valve that ignores these
requests must not hold the lock for their timeouts on every ``SLOW`` poll.

A ``STATIC`` refresh replaces the limits only with limits from an at least as good source
(``limits`` > ``abs`` > ``default``).

All-silent rejoin: every known valve silent for ``SILENT_POLLS_REJOIN`` polls in a row.

Partial silence (some valves silent while others answer, READY throughout): a router lost its
route back to us while the R0 and its own children are fine (live 2026-11-10: after a proxy
reconnect every coordinator child stayed silent, the R0's child answered, the coordinator kept
re-discovering a route to us). A valve silent for ``STUCK_POLLS_REFRESH`` consecutive polls of
the generation -> route refresh (Device_annce + MTORR burst, at most every
``ROUTE_REFRESH_INTERVAL``); one silent for ``STUCK_POLLS_REJOIN`` after a refresh -> rejoin
(``valves_silent``). Counts are per generation; a response or report resets the valve's count.

Rejoin backoff (both rules): if none of the valves silent at the last silent rejoin answered
since, the next one also waits ``SILENT_REJOIN_BACKOFF`` x 2^(n-1) after it (1 h, 2 h, 4 h,
capped at ``SILENT_REJOIN_BACKOFF_MAX`` = 6 h), so one dead valve cannot cause a rejoin loop.
One of those valves answering resets the backoff; other valves answering do not. Valves never
expire.
"""

from __future__ import annotations

import asyncio
import dataclasses
import logging
from typing import TYPE_CHECKING, Final, Literal

from localtrv import valves
from localtrv.bridge_types import (
    NO_RESPONSE,
    ROUTE_REFRESH_INTERVAL,
    SILENT_POLLS_REJOIN,
    SILENT_REJOIN_BACKOFF,
    SILENT_REJOIN_BACKOFF_MAX,
    STUCK_POLLS_REFRESH,
    STUCK_POLLS_REJOIN,
)
from localtrv.bridge_verify import adopt_walk
from localtrv.zigbee_direct.connection import ConnectionState
from localtrv.zigbee_direct.discovery import walk_topology
from localtrv.zigbee_direct.errors import ConnectionLostError, ZclStatusError

if TYPE_CHECKING:
    from collections.abc import Iterable

    from localtrv.bridge_state import BridgeCore
    from localtrv.bridge_types import BridgeSnapshot
    from localtrv.valves import ReadPlan, ReadRequest
    from localtrv.zigbee_direct.codec.zcl import ReadAttributeStatus
    from localtrv.zigbee_direct.connection import Generation
    from localtrv.zigbee_direct.types import Eui64

_LOGGER = logging.getLogger("localtrv.bridge")

type _Outcome = Literal["ok", "miss", "busy", "stale"]

#: The limits request of ``STATIC`` (everything in it except the Basic identification).
_LIMIT_REQUESTS = tuple(r for r in valves.STATIC if r != valves.IDENTIFY)
#: ``SetpointLimits.source`` quality: a refresh never downgrades. ``"cached"`` (a legacy cache
#: without a source) ranks lowest, so any fresh read replaces it.
_LIMIT_RANK: Final = {"cached": 0, "default": 0, "abs": 1, "limits": 2}


class StaleGenerationError(Exception):
    """Internal: the generation ended while a request was in flight."""


async def read(
    core: BridgeCore, gen: Generation, eui: Eui64, req: ReadRequest
) -> tuple[ReadAttributeStatus, ...] | None:
    """One read of a valve's ``req``; ``None`` for a Default Response error (a response).

    Raises ``StaleGenerationError`` if ``gen`` ended, ``NO_RESPONSE`` errors as they come;
    ``ValveAddressUnknownError`` (a ``RouteError``) if the valve's lease on its short does not
    hold before an attempt or at the answer (``bridge_owner``).
    """
    lease = core.owner.lease(eui)
    try:
        statuses = await gen.node.zcl_read(
            lease.short,
            core.valves[eui].endpoint,
            req.cluster,
            req.attrs,
            profile=valves.PROFILE,
            manufacturer=req.manufacturer,
            expect_ieee=eui,
            guard=lambda: core.owner.check(lease),
        )
    except ZclStatusError as exc:
        _LOGGER.debug(
            "valve %s: read of 0x%04X answered status 0x%02X", eui, req.cluster, exc.status
        )
        statuses = None
    except ConnectionLostError as exc:
        raise StaleGenerationError from exc
    if not core.is_current(gen):
        raise StaleGenerationError
    core.owner.check(lease)
    return statuses


def apply_result(
    core: BridgeCore, eui: Eui64, req: ReadRequest, statuses: tuple[ReadAttributeStatus, ...]
) -> bool:
    """Apply one read response to the valve's identity, limits or state; True if changed."""
    if req == valves.IDENTIFY:
        core.log_issues(eui, req.cluster, statuses, req.manufacturer)
        info = valves.parse_basic(statuses)
        valve = core.valves[eui]
        updated = dataclasses.replace(
            valve,
            manufacturer=info.manufacturer or valve.manufacturer,
            model=info.model or valve.model,
            sw_build=info.sw_build or valve.sw_build,
        )
    elif req in _LIMIT_REQUESTS:
        core.log_issues(eui, req.cluster, statuses, req.manufacturer)
        valve = core.valves[eui]
        limits = valves.SetpointLimits.from_reads(statuses)
        if _LIMIT_RANK[limits.source] < _LIMIT_RANK[valve.limits.source]:
            _LOGGER.debug("valve %s: refreshed limits (%s) kept out", eui, limits.source)
            return False
        updated = dataclasses.replace(valve, limits=limits)
    else:
        return core.apply(eui, req.cluster, statuses, req.manufacturer)
    if updated == valve:
        return False
    core.valves[eui] = updated
    return True


def plan_for(core: BridgeCore, eui: Eui64, *, slow: bool) -> tuple[ReadPlan, bool]:
    """The read plan of this cycle and whether it includes the (due) ``STATIC`` plan."""
    plan: ReadPlan = valves.FAST
    if slow:
        plan += valves.SLOW
    last = core.static_at.get(eui)
    static_due = last is None or core.clock.now() - last >= valves.STATIC_REFRESH_S
    if static_due:
        plan += valves.STATIC
    daily = core.daily_at.get(eui)
    if slow and (daily is None or core.clock.now() - daily >= valves.DAILY_REFRESH_S):
        plan += valves.DAILY
    return plan, static_due


async def poll_valve(core: BridgeCore, gen: Generation, eui: Eui64, *, slow: bool) -> _Outcome:
    tx = core.tx[eui]
    if not tx.lock.try_acquire():
        _LOGGER.debug("valve %s busy: skipped this cycle", eui)
        return "busy"
    try:
        plan, static_due = plan_for(core, eui, slow=slow)
        answered = False
        static_ok = static_due
        changed = False
        for req in plan:
            if tx.lock.has_waiters():
                _LOGGER.debug("valve %s: cycle ended early for a setpoint", eui)
                if not answered:
                    return "busy"
                static_ok = False
                break
            optional = req in valves.DAILY
            if optional:
                core.daily_at[eui] = core.clock.now()
            try:
                statuses = await read(core, gen, eui, req)
            except NO_RESPONSE as exc:
                _LOGGER.debug("valve %s: no response (%s)", eui, type(exc).__name__)
                static_ok = static_ok and optional  # STATIC came before DAILY
                break
            answered = True
            if statuses is None:
                static_ok = static_ok and req not in valves.STATIC
                continue
            changed = apply_result(core, eui, req, statuses) or changed
        if answered:
            changed = core.responded(eui) or changed
            if static_ok:
                core.static_at[eui] = core.clock.now()
        else:
            changed = True
            if core.missed(eui):
                spawn_rewalk(core, gen)
        if changed:
            core.changed()
        return "ok" if answered else "miss"
    except StaleGenerationError:
        return "stale"
    finally:
        tx.lock.release()


async def poll(core: BridgeCore) -> BridgeSnapshot:
    """One poll cycle (``bridge`` module docstring); never raises for valve failures."""
    conn = core.connection
    gen = conn.current
    if gen is None or conn.state is not ConnectionState.READY:
        core.silent_streak = 0
        if core.valves:
            for eui in list(core.valves):
                core.missed(eui)
            core.changed()
        return core.snapshot()
    slow = core.polls % valves.SLOW_EVERY_N_POLLS == 0
    core.polls += 1
    euis = list(core.valves)
    outcomes = await asyncio.gather(*(poll_valve(core, gen, e, slow=slow) for e in euis))
    if not core.is_current(gen) or "stale" in outcomes:
        return core.snapshot()
    for eui, outcome in zip(euis, outcomes, strict=True):
        if outcome == "miss":
            core.silent_polls[eui] = core.silent_polls.get(eui, 0) + 1
    if euis and all(o == "miss" for o in outcomes):
        core.silent_streak += 1
        if core.silent_streak >= SILENT_POLLS_REJOIN and _rejoin_allowed(core):
            _LOGGER.warning("all %d known valves silent: requesting a rejoin", len(euis))
            _rejoin(core, gen, euis, "all_valves_silent")
    else:
        core.silent_streak = 0
        _escalate_partial(core, gen)
    return core.snapshot()


def _escalate_partial(core: BridgeCore, gen: Generation) -> None:
    """Partial silence (module docstring): route refresh, then rejoin."""
    stuck = {
        e: n for e, n in core.silent_polls.items() if n >= STUCK_POLLS_REFRESH and e in core.valves
    }
    if not stuck:
        return
    if (
        max(stuck.values()) >= STUCK_POLLS_REJOIN
        and core.route_refresh_at is not None
        and _rejoin_allowed(core)
    ):
        _LOGGER.warning(
            "%d of %d valves silent after a route refresh: requesting a rejoin",
            len(stuck),
            len(core.valves),
        )
        _rejoin(core, gen, stuck, "valves_silent")
        return
    now = core.clock.now()
    last = core.route_refresh_at
    if last is not None and now - last < ROUTE_REFRESH_INTERVAL:
        return
    try:
        core.connection.spawn(gen, _refresh_routes(gen), name="vicare route refresh")
    except ConnectionLostError:
        _LOGGER.debug("generation %d gone: route refresh not started", gen.number)
        return
    core.route_refresh_at = now
    _LOGGER.warning(
        "%d of %d valves silent while others answer: refreshing routes",
        len(stuck),
        len(core.valves),
    )


async def _refresh_routes(gen: Generation) -> None:
    try:
        await gen.node.refresh_routes()
    except ConnectionLostError:
        _LOGGER.debug("generation %d lost: route refresh ends", gen.number)


def _rejoin(core: BridgeCore, gen: Generation, silent: Iterable[Eui64], reason: str) -> None:
    core.silent_streak = 0
    core.silent_rejoins += 1
    core.last_silent_rejoin = core.clock.now()
    core.rejoin_silent = frozenset(silent)
    core.connection.request_rejoin(gen, reason)


def _rejoin_allowed(core: BridgeCore) -> bool:
    """The all-silent rejoin backoff (module docstring)."""
    last = core.last_silent_rejoin
    if core.silent_rejoins == 0 or last is None:
        return True
    gap: float = min(
        SILENT_REJOIN_BACKOFF * 2.0 ** (core.silent_rejoins - 1), SILENT_REJOIN_BACKOFF_MAX
    )
    return core.clock.now() - last >= gap


def spawn_rewalk(core: BridgeCore, gen: Generation) -> None:
    """Spawn one topology re-walk on ``gen`` unless one is already running."""
    if core.walking:
        return
    try:
        task = core.connection.spawn(gen, rewalk(core, gen), name="vicare topology re-walk")
    except ConnectionLostError:
        _LOGGER.debug("generation %d gone: re-walk not started", gen.number)
        return
    core.walking = True

    def done(_task: asyncio.Task[None]) -> None:
        # A done callback, not ``finally``: it also runs if the task is cancelled before it
        # started, so the flag can never stick.
        core.walking = False

    task.add_done_callback(done)


async def rewalk(core: BridgeCore, gen: Generation) -> None:
    started = core.clock.now()
    try:
        topology = await walk_topology(gen.node)
    except ConnectionLostError:
        _LOGGER.debug("generation %d lost: re-walk ends", gen.number)
        return
    if core.is_current(gen):
        await adopt_walk(core, gen, topology, started=started)
        if core.is_current(gen):
            core.push_avoid_shorts()
            core.changed()


__all__ = [
    "NO_RESPONSE",
    "StaleGenerationError",
    "apply_result",
    "plan_for",
    "poll",
    "poll_valve",
    "read",
    "rewalk",
    "spawn_rewalk",
]
