# Contributing

Bug reports and pull requests are welcome. Open an [issue](https://github.com/reloading01/certstream-server-rust/issues) first for larger changes.

```bash
cargo test --release
cargo fmt --check
cargo clippy --all-targets -- -D warnings
```

`cargo test` skips the tests marked `#[ignore]`: seven in `tests/nats_output.rs` need a NATS server with JetStream, and two in `tests/parser_snapshot.rs` rewrite its fixtures. To run the first against a throwaway server:

```bash
NATS_URL=nats://127.0.0.1:4222 cargo test --test nats_output -- --ignored
```

`real_broker_restart_loses_and_repeats_nothing` also needs `NATS_RESTART`, the shell command that restarts that server.

- Add a test for bug fixes.
- Run changes that touch CT log fetching against live logs; unit tests do not cover operator behaviour.
- Use [Conventional Commits](https://www.conventionalcommits.org/) for commit messages.

You can also [sponsor the project](https://github.com/sponsors/reloading01).
