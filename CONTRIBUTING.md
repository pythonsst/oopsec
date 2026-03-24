# Contributing to oopsec

Thanks for wanting to help make mobile apps more secure!

## Getting Started

1. Fork the repo
2. Clone your fork: `git clone https://github.com/YOUR_USERNAME/oopsec.git`
3. Install dependencies: `npm install`
4. Create a branch: `git checkout -b feature/my-feature`

## Adding a New Scanner

1. Create a new file in `packages/core/scanners/`
2. Export a function that takes `projectDir` and returns `{ findings, stats }`
3. Each finding should have: `rule`, `severity`, `source`, `description`, `fix`
4. Register it in `packages/core/index.js`
5. Add tests

## Adding New Secret Patterns

1. Edit `packages/core/rules/secret-patterns.js`
2. Add your pattern with: `name`, `severity`, `regex`, `description`
3. Test with real-world examples (use test keys, not real ones!)

## Severity Levels

- **critical** — Immediate risk. Secrets exposed, full access possible.
- **high** — Serious risk. Data can be intercepted or app can be compromised.
- **medium** — Moderate risk. Information disclosure or weak configuration.
- **low** — Informational. Best practice not followed.

## Pull Requests

- Keep PRs focused on a single change
- Include tests for new scanners/patterns
- Update README if adding user-facing features

## Code Style

- Use clear variable names
- Add JSDoc comments for exported functions
- No unnecessary dependencies
