# Use the proven Web stack with SQLite

V1 reuses Python 3.12, FastAPI, SQLAlchemy/Alembic, React, TypeScript, Vite, pytest, Vitest, and Playwright from LLM Eval Lab, but uses a local SQLite database instead of MySQL. One Operator and one API process do not justify a database service, while SQLAlchemy preserves a migration path if concurrent server deployment becomes a real requirement; Docker is not required for the Windows demo.
