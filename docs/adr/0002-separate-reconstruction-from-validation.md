# Separate Incident Reconstruction from Validation Runs

The product treats faithful reconstruction of recorded evidence and execution of a repaired Candidate Agent as different domain operations. Reconstruction never invokes models or tools, while a Validation Run starts from a reset virtual environment; this preserves the original evidence and prevents a new experiment from being mistaken for the historical incident.
