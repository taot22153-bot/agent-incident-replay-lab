# Use an Incident Bundle as the canonical input

The replay domain accepts an immutable, sanitized Incident Bundle as its authoritative input instead of adopting OpenTelemetry, Phoenix, or Langfuse data as the core model. The built-in deterministic scenario will produce this bundle first; external trace formats will be translated at the boundary only after replay semantics are stable, preventing vendor schemas from defining the product.
