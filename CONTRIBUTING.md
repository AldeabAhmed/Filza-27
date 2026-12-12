# Contributing

Contributions are welcome. Please keep changes focused and reviewable.

## Ground rules

- This is a security-research project. Do not add anything that targets systems or data you do not own or are not authorized to test.
- Do not commit the Filza IPA, provisioning profiles, signing identities, device identifiers, or personal data.
- Respect upstream licenses. Vendored code must keep its original headers and license notices.

## Workflow

1. Fork the repository and work on a branch.
2. Build with `make -j4` in `Filza27Tweak/` and verify the dylib is universal (`arm64` + `arm64e`).
3. If you change runtime behavior, repack with `build-jailed/repack.sh` and capture the launch console log.
4. Update `CHANGELOG.md` when behavior or supported iOS versions change.
5. Open a pull request describing the change, the iOS build tested, and the log lines that prove it works.

## Reporting bugs

Use the bug report template and include:

- iOS version and device model,
- the exact error or unexpected behavior,
- the relevant `[Filza-27]` / `[FM]` console lines,
- whether the dylib is loaded (`escape finished: …` present in the log).

## Code style

- Match the surrounding Objective-C/C style.
- Keep Objective-C sources ARC-compatible; `Tweak.m`, `Hotd0gShim.m` and `Filza27Escape.m` are built with ARC.
- Leave the upstream copyright headers in `Hotd0gShim.*` untouched.
