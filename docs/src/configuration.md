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
| --validate | Validate config and enabled patches without launching or attaching. |\n| --debug | Watch every memory range modified by patch operations and log write events to osurp-debug.jsonl beside osurp.py. |
| --timeout SECONDS | Override target-discovery timeout. |
| --poll-interval SECONDS | Override perf-map scan interval. |
| --startup-gate-timeout SECONDS | Override startup-gate grace period. |

The --launch value is tokenized with shell-like quoting, but is not executed by a shell. The default config path is resolved from the OSURP repository. Relative patch-directory paths are resolved relative to the selected config file.
