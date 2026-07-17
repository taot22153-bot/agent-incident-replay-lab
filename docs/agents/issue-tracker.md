# Issue tracker: GitHub

Issues and PRDs for this repository live as GitHub Issues. Use the `gh` CLI for issue operations and infer the repository from the configured GitHub remote.

## Conventions

- Create an issue with `gh issue create` and a complete multi-line body.
- Read an issue and its comments with `gh issue view <number> --comments`.
- List issues with `gh issue list` and include labels when filtering work.
- Comment, label, and close issues with the corresponding `gh issue` commands.
- When a skill says to publish to the issue tracker, create a GitHub Issue.
- When a skill says to fetch a ticket, read the full GitHub Issue body, labels, and comments.

## Pull requests as a triage surface

External pull requests are not a request surface. Review them as code contributions, but do not send them through the Issue triage state machine.
