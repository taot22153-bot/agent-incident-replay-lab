# Integrate through Validation Reports

Agent Incident Replay Lab and LLM Eval Lab remain independent repositories, databases, and domain models. Their only planned boundary is an immutable Validation Report JSON export that a future adapter may import, avoiding shared tables, internal packages, and synchronous coupling between the two products.
