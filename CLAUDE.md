To implement a new sFlow specification extension, follow these steps:

1. Read the specification document. You can find it on the `README.md`.
2. Implement the models in the `src/models` directory for the flows and counters records. Please keep the ordering of the models based on the (enterprise, format) tuple. Also, please include a docstring for each model with the specification XDR record definition. Stay as close as possible to the specification, keeping the field names, types (adapting for Rust) and order.
3. Implement the parser in the `src/parsers` directory. Please keep the ordering of the parsers based on the (enterprise, format) tuple.
4. Add unit tests in the `tests/unit` directory. Particularly, implement at minimum one test for each parser in the `tests/unit/comprehensive` directory. Please keep the ordering of the tests based on the (enterprise, format) tuple.
5. See if the integration tests need to be updated in the `tests/integration` directory.
6. Update the documentation in the `README.md` file, checking newly implemented specifications, and the newly implemented flow and counter records sections.
7. Add the specification in the `tests/specs/specs_validation.rs` file (in the `SFLOW_SPECS` constant). Please keep the ordering of the specifications based on the year.

To implement records that are not part of a spec (such as sFlow discussions), you can follow the plan above but skip the steps related to the specification validation.

To check that the implementation is correct, please run:

1. `make test` to validate the unit tests.
2. `make test-integration` to validate the integration tests.
3. `make specs-validate` to validate the implementation against the official sFlow specifications. If there is any warning, please check if is due to the implementation or the validation script. In any case, please fix the issue until there is no warning. Avoid doing exception to make the tests pass unless it is really justified and well documented. Also make sure that all of the newly added models are validated.
4. `make coverage` to validate the coverage of the implementation.

Finally, run `make fmt` and `make clippy` and `make build` to validate the code quality and build the project.

## Releasing

Releases publish the `sflow-parser` crate on crates.io from a version tag, following the [nxthdr release process](https://github.com/nxthdr/.github#crate-releases). Nobody keeps a crates.io token: CI publishes with Trusted Publishing.

1. On a clean, up-to-date and green `main`, run `cargo release X.Y.Z --execute` (without `--execute` it is a dry run). [`cargo-release`](https://github.com/crate-ci/cargo-release) bumps the version, commits `chore: Release`, tags `vX.Y.Z` and pushes `main` and the tag. `release.toml` sets `publish = false`. `main` requires pull requests, but org admins bypass the ruleset, so the release commit lands on `main` directly.
2. The tag's CI (`cicd.yml`) runs the checks, then the `crate` job ([`crate.yml`](https://github.com/nxthdr/.github/blob/main/.github/workflows/crate.yml)) checks the tag against the version, publishes to crates.io and creates the GitHub Release with generated notes.
3. Check that the `crate` job is green and that crates.io shows the new version.

Gotchas:
- crates.io is publish-once: a version can be yanked, never replaced. A failed publish needs a new version.
- The trusted publisher of `sflow-parser` on crates.io is: GitHub, owner `nxthdr`, repository `sflow-parser`, workflow `cicd.yml` (the calling workflow, not `crate.yml`).
