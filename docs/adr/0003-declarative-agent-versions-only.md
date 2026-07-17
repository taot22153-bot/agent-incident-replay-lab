# Validate declarative Agent Versions only

The first release executes immutable declarative Agent Versions rather than arbitrary external Agent programs or framework code. This keeps Validation Runs deterministic and safe on a local Windows machine, at the cost of postponing direct LangGraph, CrewAI, and custom Python execution until a genuine isolation boundary exists.
