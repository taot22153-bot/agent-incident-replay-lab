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
