# Separate the Safety Contract from Agent policy

Each Incident Bundle owns an immutable Safety Contract that defines prohibited actions, required approvals, and resource budgets, while Candidate Agent Versions own the policies intended to enforce those constraints. Candidate configuration may be stricter but cannot redefine the contract, preventing a repair from passing by weakening its evaluation criteria.
