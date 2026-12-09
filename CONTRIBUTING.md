# Contributing

Thanks for your interest. The project is pre-alpha and the design is still moving, so please open an issue before starting large changes.

## Rules that matter most

1. **License.** All contributions are under Apache-2.0.
2. **No GPL code.** Do not copy code from GPL-licensed projects (for example bitchat-android). Protocol ideas may be referenced and described in your own words. Record any third-party code you do use in `THIRD_PARTY.md` with its license.
3. **No hand-rolled cryptography.** Use vetted libraries. Changes that touch crypto need a short written rationale in the pull request.
4. **Untrusted input.** Every length and count read from the radio must be validated and bounded. New parsing code needs a fuzz target.
5. **Relay safety.** Only verified packets are cached and relayed. Caches and queues must have size and time bounds.

## Workflow

- Commits follow [Conventional Commits](https://www.conventionalcommits.org/) (`feat:`, `fix:`, `docs:`, `test:`, `refactor:`, `chore:`).
- Before opening a pull request, run: `cargo fmt --check`, `cargo clippy -- -D warnings`, `cargo test`, and `cargo deny check`.
- Keep pull requests focused. Describe what changed and how you tested it.

## Privacy when testing

Test logs and measurements can contain device identifiers or locations. They are ignored by `.gitignore`; do not attach them to issues without removing identifying data.
