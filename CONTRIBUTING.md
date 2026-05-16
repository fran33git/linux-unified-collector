# Contributing

## Before opening a PR

- Run the test suite: `cmake --build build && ctest --test-dir build`
- Format code: `clang-format -i src/**/*.cpp include/**/*.hpp`
- Run tidy: `clang-tidy src/**/*.cpp`

## Commit style

Use [Conventional Commits](https://www.conventionalcommits.org):
`feat:`, `fix:`, `docs:`, `refactor:`, `test:`, `chore:`

## PR target

Open PRs against the `staging-public` branch, not `main`.