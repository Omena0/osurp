# Development

## Repository layout

| Path | Purpose |
|---|---|
| runtime_patcher/ | Reusable patch engine, generic CLI, Linux watcher, and privileged worker entry point. |
| osurp/ | OSURP-specific configuration, launch workflow, and CLI. |
| osurp_watch.py | Compatibility import for the watcher module. |
| patches/*.patch | Declarative target-specific patch definitions. |
| osurp.toml | Local launch/configuration example and patch parameter values. |
| prejit/StartupHook.cs | Generic reflection-driven managed pre-JIT startup hook. |
| prejit/native/profiler.cpp | CoreCLR profiler that enables the normal startup-hook mechanism. |
| prejit/native/build.sh | Native profiler build. |
| prejit/native/tests/ | Native profiler probe and integration test. |
| tests/test_engine.py | Generic engine unit and ptrace integration tests. |
| docs/src/ | fr-docs source pages. |
| .github/workflows/ | CI and fr-docs Pages deployment. |

## Design boundary

The engine must remain target-agnostic:

- Do not add target assembly names, class names, methods, rendering logic, or application-specific byte signatures to the generic runtime_patcher package.
- Put JIT method selectors, pre-JIT reflection entries, byte signatures, parameters, and operations in .patch files.
- Keep the startup hook generic. Its input is the JSON pre-JIT plan generated from enabled patches.
- Keep runtime bootstrap requirements in the CoreCLR profiler; do not make it aware of individual patches.

A new target-specific patch should normally require only a new patches/name.patch file and optional values in osurp.toml. No engine changes should be necessary.

## Validation

Run the OSURP-specific CLI:

    py -m osurp --validate

Install the package from the repository with `python -m pip install -e .`. The generic CLI takes a PID and explicit patch file/directory arguments:

    runtime-patcher 1234 ./fix.patch ./patch-collection/
    runtime-patcher 1234 --validate ./fix.patch

It does not read config files or discover patches from an implicit directory. The `osurp` package and console command retain the config-driven workflow.

CI runs generic engine tests covering strict patch-schema validation (including integer bounds, RIP-relative expectation encodings, and expected-byte guards), non-empty pre-JIT plan generation, launch-command resolution, executable mapping checks, x86-64 instruction-boundary validation, assembler relocation rejection, ptrace attach/detach cleanup, queued signal redelivery, remote syscalls, and W^X memory-protection transitions. The suite includes a live child-process integration test for ptrace and remote memory operations. CI also builds the managed startup hook and native profiler and runs the profiler bootstrap probe.

## Native patch authoring principles

- Inspect the target JIT method and its live call site before selecting a patch offset.
- Use signatures that uniquely identify the intended code.
- Prefer the default unique target selection; opt into first/last only with a documented reason.
- Keep overwritten spans aligned to full machine instructions.
- Recreate the semantic effects of overwritten instructions in the detour assembly; OSURP does not relocate them.
- Use the fewest possible register and flag clobbers. Do not add generic save-all-register trampolines.
- Validate ABI, stack alignment, vector-state requirements, and register liveness at the insertion point.
- Validate a patch in a disposable target process before relying on it in normal use.

## Documentation and deployment

The docs site is built from docs/src/ by the Omena0/fr-docs GitHub Action in .github/workflows/pages.yml. The workflow deploys the generated site and commits docs/site/ after a successful build. Keep generated output committed: fr-docs uses repository history for version navigation.
