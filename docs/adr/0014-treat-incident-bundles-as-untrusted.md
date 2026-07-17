# Treat every Incident Bundle as untrusted input

All imported bundles must pass supported-schema, size, event-order, fingerprint, and content-safety admission before Reconstruction or Validation. Bundles cannot contain executable code or real host/network targets, suspicious secret material is reported without echoing it, and all content is rendered as inert text rather than executable HTML, Markdown, or tool arguments.
