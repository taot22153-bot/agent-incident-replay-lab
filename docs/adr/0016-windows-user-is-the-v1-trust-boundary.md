# Use the Windows user as the V1 trust boundary

V1 has no application account system: the current Windows login is the trusted Operator, and both API and Web UI bind only to `127.0.0.1` with strict origin and state-change protections. Documentation must state that this local development product is not safe for direct LAN or public deployment; real identity and authorization are deferred until server deployment exists.
