# Contributing to NetScope

Thanks for your interest! NetScope is a learning-friendly but serious systems project.
Correctness, safety and honesty about what works matter more than feature count.

## Ground rules

* **No fake data in product code.** UI and API must show real measurements or a clear
  empty state. Test fixtures live under `tests/`, `src/test/` or `*/tests/` only.
* **No non-functional controls.** If a feature is not implemented, the UI says so and does
  not show a button for it.
* **Safe parsing.** Every packet read is bounds-checked; see [docs/packet-engine.md](docs/packet-engine.md).
* **Least privilege.** Never require admin/root for anything except the engine's capture rights.
* **Tests with every change.** New parsers need malformed and truncated cases.

## Development setup

See [docs/windows-setup.md](docs/windows-setup.md) or [docs/linux-setup.md](docs/linux-setup.md).

## Before opening a pull request

```powershell
.\scripts\test-all.ps1
```

This must pass. It runs the engine build and ctest (with `-Werror`), `ruff check`,
`ruff format --check` and `pytest` for the API, and `tsc` and `vitest` for the dashboard.

## Style

* C++: C++20, 4-space indentation, no raw `new`/`delete`, no
  `reinterpret_cast` on packet buffers, `std::span` for byte ranges.
* Python: ruff (lint + format), type hints everywhere, Pydantic models at API boundaries.
* TypeScript: `strict` + `noUncheckedIndexedAccess`, components in `src/components`,
  data access in `src/lib`.

## Commits

Use clear, imperative commit messages, e.g. `engine: parse IPv6 extension headers`.
Prefix with the area: `engine:`, `api:`, `web:`, `docs:`, `build:`, `ci:`.

## Milestones

Work is organized in milestones (see [docs/architecture.md](docs/architecture.md#6-milestones)).
Please discuss larger changes in an issue first.
