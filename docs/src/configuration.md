# Configuration

OSURP reads osurp.toml by default. Pass --config PATH to use another file.

## Global settings

All global settings live under [general].

| Setting | Type | Default | Description |
|---|---|---|---|
| command | string or string array | — | Target executable and arguments. Required when launching unless --launch is supplied. |
| working_directory | path | current directory | Working directory for the launched command. |
| patch_dir | path | patches | Directory containing *.patch files. Relative paths resolve from the config file. |
| timeout | integer seconds | 1800 | Maximum time to discover pending JIT targets. |
| poll_interval | number seconds | 0.02 | Interval between perf-map scans. |
| startup_gate_timeout | integer seconds | 15 | Grace period before releasing a prepared runtime's startup gate while continuing discovery. Valid range: 1–585. |

Example:

    [general]
    command = ["dotnet", "MyApplication.dll", "--feature", "enabled"]
    working_directory = "~/apps/my-application"
    patch_dir = "patches"
    timeout = 900
    poll_interval = 0.02
    startup_gate_timeout = 15

Commands are executed directly, without a shell. String commands use shell-like argument quoting but do not support expansions, pipelines, redirects, or command substitution.

## Patch settings

Every patch has a section named after its patch ID:

    [patches.argon-opacity]
    enabled = true
    circle_alpha = 0.15
    slider_ball_alpha = 0.15
    slider_body_alpha = 0.15

enabled turns the whole patch on or off. Other keys must match declared patch parameters. Unknown keys are rejected.

## CLI options

| Option | Description |
|---|---|
| --version | Print the OSURP version. |
| --config PATH | Select a config file. |
| --launch COMMAND | Launch this shell-quoted command line instead of general.command. |
| --cwd PATH | Set the working directory for the launch command. |
| --patch-dir PATH | Override the patch directory. |
| --set PATCH.PARAM=VALUE | Override a patch parameter; repeat as needed. |
| --validate | Validate config and enabled patches without launching or attaching. |
| --watch-patches | Watch memory ranges modified by patches and log accesses to osurp-debug.jsonl in the repository. |
| --live | Keep running after patching and apply changes to the config and patch files as they are saved. |
| --dry-run | Match every patch against the process without modifying it. Launches the target if it is not running. |
| --revert [PATCH[/TARGET]] | Restore original code for one patch, one target, or everything. |
| --list-methods REGEX | List compiled methods whose perf-map name matches. |
| --disasm TARGET | Disassemble a PATCH/TARGET, or the only method matching a regex. |
| --timeout SECONDS | Override target-discovery timeout. |
| --poll-interval SECONDS | Override perf-map scan interval. |
| --startup-gate-timeout SECONDS | Override startup-gate grace period. |

The --launch value is tokenized with shell-like quoting, but is not executed by a shell. The default config path is resolved from the OSURP repository. Relative patch-directory paths are resolved relative to the selected config file.

## Changing values while the target runs

Run `osurp --live`, then edit osurp.toml or a patch file. Changed targets are updated in place, disabled patches are reverted, and invalid files are reported while the previous patches stay active. Ctrl-C ends live mode and leaves the target running with its patches.

Without live mode, running `osurp` again updates the running process to the current values. `--revert` restores the original code. Both rely on the record described in [Architecture](architecture.md).

IL patches are the exception: they are applied when an assembly loads, so changing them requires a restart of the target.

`--list-methods`, `--disasm`, and `--revert` need a running target. They and `--live` and `--dry-run` are also available in `runtime-patcher`, which takes the PID first: `runtime-patcher 1234 --revert`.
