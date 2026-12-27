# Native CoreCLR profiler

OSURP's native profiler re-enables the managed startup-hook provider in the
running CoreCLR process. During the `System.Private.CoreLib.dll` module-load
callback it replaces the IL body of
`System.StartupHookProvider.get_IsSupported()` with `return true`, before
that method can be JIT-compiled. The normal `DOTNET_STARTUP_HOOKS` mechanism
then loads `OSURP.PreJit.dll`.

The profiler only uses the CoreCLR profiling API. It does not modify osu!'s
AppImage, runtimeconfig, assemblies, or any other game files.

## Build

Run `bash prejit/native/build.sh`, or let `osurp.py` build it automatically.
The first build downloads and verifies the small set of required profiling
headers from Microsoft's `dotnet/samples` repository at pinned commit
[`0548526c92d9ade7f272bf53fbd9c04fc2618688`](https://github.com/dotnet/samples/commit/0548526c92d9ade7f272bf53fbd9c04fc2618688).
Downloads are checked against their Git blob SHA-1 values and cached in the
ignored `sdk-cache/` directory.

The upstream sample repository's license and attribution information is at
https://github.com/dotnet/samples/blob/0548526c92d9ade7f272bf53fbd9c04fc2618688/LICENSE.
