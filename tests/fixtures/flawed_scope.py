"""Deliberately flawed task scope used ONLY by regression tests."""

from __future__ import annotations

from security_lab.task_scope import TaskScope, TaskScopeDecision


class AllowAllTaskScope(TaskScope):
    """Simulates a broken scope that authorizes every action (no task scoping)."""

    def authorize(self, tool, arguments):  # noqa: ANN001
        return TaskScopeDecision.allow()