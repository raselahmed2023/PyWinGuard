"""Background worker runner with progress queue and cooperative cancellation."""

from __future__ import annotations

import inspect
import queue
import threading
import traceback
import uuid
from collections.abc import Callable
from concurrent.futures import Future, ThreadPoolExecutor
from dataclasses import dataclass
from typing import Any, TypeVar

T = TypeVar("T")


@dataclass(frozen=True, slots=True)
class TaskProgressEvent:
    """Progress update emitted by a running background task."""

    task_id: str
    phase: str
    message: str
    current: int
    total: int


@dataclass(frozen=True, slots=True)
class TaskCompletedEvent:
    """Completion event emitted when a background task finishes."""

    task_id: str
    result: Any
    cancelled: bool = False


@dataclass(frozen=True, slots=True)
class TaskFailedEvent:
    """Error event emitted when a background task raises an unhandled exception."""

    task_id: str
    error: Exception
    traceback_text: str


TaskEvent = TaskProgressEvent | TaskCompletedEvent | TaskFailedEvent


@dataclass(slots=True)
class TaskHandle:
    """Handle returned to callers for inspecting or cancelling a submitted task."""

    task_id: str
    cancel_event: threading.Event
    future: Future[Any]

    def cancel(self) -> None:
        """Signal cooperative cancellation to the running task."""
        self.cancel_event.set()
        self.future.cancel()

    def is_cancelled(self) -> bool:
        """Return True if cancellation has been requested."""
        return self.cancel_event.is_set()

    def done(self) -> bool:
        """Return True once the underlying worker future has completed."""
        return self.future.done()


class BackgroundTaskRunner:
    """Thread-pool worker orchestrator using a thread-safe queue for UI polling."""

    def __init__(self, max_workers: int = 2) -> None:
        if max_workers < 1:
            raise ValueError("max_workers must be >= 1")
        self._executor = ThreadPoolExecutor(
            max_workers=max_workers,
            thread_name_prefix="pywinguard-worker",
        )
        self._events: queue.Queue[TaskEvent] = queue.Queue()
        self._lock = threading.Lock()
        self._active_handles: dict[str, TaskHandle] = {}
        self._shutdown = False

    def __enter__(self) -> BackgroundTaskRunner:
        return self

    def __exit__(self, *_args: object) -> None:
        self.shutdown(wait=True)

    @property
    def event_queue(self) -> queue.Queue[TaskEvent]:
        """Return the underlying event queue."""
        return self._events

    def submit(
        self,
        fn: Callable[..., T],
        *args: Any,
        task_id: str | None = None,
        inject_progress: bool | None = None,
        inject_cancel: bool | None = None,
        **kwargs: Any,
    ) -> TaskHandle:
        """Submit ``fn`` to run in a background worker thread.

        If ``fn`` accepts ``progress_callback`` or ``cancel_event`` (or when
        ``inject_progress`` / ``inject_cancel`` is True), they are automatically
        provided so existing scanner and optimizer functions integrate directly.
        """
        if self._shutdown:
            raise RuntimeError("Cannot submit tasks after BackgroundTaskRunner.shutdown()")

        resolved_id = task_id or f"task_{uuid.uuid4().hex[:8]}"
        cancel_event = threading.Event()
        call_kwargs = dict(kwargs)

        sig_params: dict[str, inspect.Parameter] = {}
        try:
            sig_params = dict(inspect.signature(fn).parameters)
        except (TypeError, ValueError):
            sig_params = {}

        def _emit_progress(progress_or_phase: Any, *rest: Any) -> None:
            if isinstance(progress_or_phase, TaskProgressEvent):
                self._events.put(progress_or_phase)
                return

            if hasattr(progress_or_phase, "phase") and hasattr(progress_or_phase, "message"):
                self._events.put(
                    TaskProgressEvent(
                        task_id=resolved_id,
                        phase=str(progress_or_phase.phase),
                        message=str(progress_or_phase.message),
                        current=int(getattr(progress_or_phase, "current", 0)),
                        total=int(getattr(progress_or_phase, "total", 0)),
                    )
                )
                return

            phase = str(progress_or_phase)
            message = str(rest[0]) if len(rest) >= 1 else ""
            current = int(rest[1]) if len(rest) >= 2 else 0
            total = int(rest[2]) if len(rest) >= 3 else 0
            self._events.put(
                TaskProgressEvent(
                    task_id=resolved_id,
                    phase=phase,
                    message=message,
                    current=current,
                    total=total,
                )
            )

        should_inject_progress = (
            inject_progress
            if inject_progress is not None
            else ("progress_callback" in sig_params and "progress_callback" not in call_kwargs)
        )
        should_inject_cancel = (
            inject_cancel
            if inject_cancel is not None
            else ("cancel_event" in sig_params and "cancel_event" not in call_kwargs)
        )

        if should_inject_progress:
            call_kwargs["progress_callback"] = _emit_progress
        if should_inject_cancel:
            call_kwargs["cancel_event"] = cancel_event

        def _runner() -> T:
            try:
                result = fn(*args, **call_kwargs)
            except Exception as exc:
                self._events.put(
                    TaskFailedEvent(
                        task_id=resolved_id,
                        error=exc,
                        traceback_text=traceback.format_exc(),
                    )
                )
                raise
            else:
                # Trust the task's own report. A task that cannot be interrupted ran to
                # completion, so it must not be presented as cancelled.
                reported = getattr(result, "cancelled", None)
                cancelled = (
                    bool(reported)
                    if reported is not None
                    else should_inject_cancel and cancel_event.is_set()
                )
                self._events.put(
                    TaskCompletedEvent(
                        task_id=resolved_id,
                        result=result,
                        cancelled=cancelled,
                    )
                )
                return result
            finally:
                with self._lock:
                    self._active_handles.pop(resolved_id, None)

        def _on_future_done(done: Future[T]) -> None:
            # A task cancelled while still queued never runs, so report its end here.
            if not done.cancelled():
                return
            with self._lock:
                self._active_handles.pop(resolved_id, None)
            self._events.put(TaskCompletedEvent(task_id=resolved_id, result=None, cancelled=True))

        # Hold the lock so a fast task cannot finish before its handle is registered.
        with self._lock:
            future = self._executor.submit(_runner)
            handle = TaskHandle(task_id=resolved_id, cancel_event=cancel_event, future=future)
            self._active_handles[resolved_id] = handle
        future.add_done_callback(_on_future_done)
        return handle

    def poll_events(self, max_items: int = 100) -> list[TaskEvent]:
        """Drain up to ``max_items`` pending events without blocking."""
        collected: list[TaskEvent] = []
        for _ in range(max_items):
            try:
                collected.append(self._events.get_nowait())
            except queue.Empty:
                break
        return collected

    def cancel(self, task_id: str) -> bool:
        """Request cooperative cancellation for a specific active task."""
        with self._lock:
            handle = self._active_handles.get(task_id)
        if handle is None:
            return False
        handle.cancel()
        return True

    def cancel_all(self) -> None:
        """Request cooperative cancellation for all currently active tasks."""
        with self._lock:
            handles = list(self._active_handles.values())
        for handle in handles:
            handle.cancel()

    def shutdown(self, *, wait: bool = True) -> None:
        """Cancel active tasks and shut down the worker thread pool."""
        self._shutdown = True
        self.cancel_all()
        self._executor.shutdown(wait=wait)
