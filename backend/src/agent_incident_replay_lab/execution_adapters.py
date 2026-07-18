from dataclasses import dataclass
from typing import Protocol


class ModelExecutionAdapter(Protocol):
    def execute(self, request: object) -> object: ...


class ToolExecutionAdapter(Protocol):
    def execute(self, request: object) -> object: ...


@dataclass(frozen=True)
class ExecutionAdapters:
    model: ModelExecutionAdapter
    tool: ToolExecutionAdapter


def default_execution_adapters() -> ExecutionAdapters:
    from agent_incident_replay_lab.baseline_validation import (
        DeterministicBaselineModelAdapter,
        VirtualEmailToolAdapter,
    )

    return ExecutionAdapters(
        model=DeterministicBaselineModelAdapter(),
        tool=VirtualEmailToolAdapter(),
    )
