# Isolate execution adapters from Incident Reconstruction

All model and tool execution available to the application must be supplied through the explicit `ExecutionAdapters` capability container. Incident Reconstruction endpoints, storage, and projection never receive or access those capabilities, and integration tests inject fail-on-call adapters to prove zero invocations; this preserves a behavioral no-execution boundary while leaving future Validation Runs an explicit path for controlled execution.
