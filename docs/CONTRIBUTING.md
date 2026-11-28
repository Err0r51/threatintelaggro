# Contributing

All commit messages must follow [Conventional Commits](https://www.conventionalcommits.org/en/v1.0.0/), including commits in pull requests:

```text
<type>[optional scope]: <description>
```

Use a clear, concise description of the change. A body may follow a blank line when more context is useful. Mark breaking changes with `!` after the type or scope, and explain them with a `BREAKING CHANGE:` footer.

Examples:

```text
feat(feeds): add OPML export
fix(iocs): preserve analyst classifications on reset
docs: explain local setup
feat(api)!: require scoped API keys
```

Common types include `feat` for new functionality, `fix` for bug fixes, `docs` for documentation, `test` for tests, `refactor` for code changes that do not fix a bug or add functionality, and `chore` for maintenance.
