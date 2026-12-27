# Native CoreCLR profiler

OSURP's native profiler enables the managed startup-hook provider in a running CoreCLR process when the runtime's published configuration disables that provider. It does this through the CoreCLR profiling API before the relevant getter can be JIT-compiled.

The profiler is target-application agnostic. It does not contain application assembly names, class names, or method names. It does not modify the target executable, runtime configuration, or managed assemblies on disk.

## Bootstrap behavior

The profiler receives CoreCLR module-load callbacks and only acts on System.Private.CoreLib.dll. It locates System.StartupHookProvider.get_IsSupported(), validates the exact static bool () metadata signature, and replaces the method body with a three-byte tiny IL body (ldc.i4.1; ret).

The implementation fails closed if the module, type, method, or signature does not match. ReadyToRun/NGen images are disabled so the relevant method is compiled from the replaced IL. A per-process readiness marker is written only after the IL replacement succeeds.

The managed startup hook then loads a pre-JIT plan generated from enabled patch files. Application-specific pre-JIT declarations live in those patch files, not in this profiler or the startup hook.

## Build

Run:

    bash prejit/native/build.sh

OSURP builds the profiler automatically when needed. The first build fetches pinned profiling headers from Microsoft's dotnet/samples repository at commit [0548526c92d9ade7f272bf53fbd9c04fc2618688](https://github.com/dotnet/samples/commit/0548526c92d9ade7f272bf53fbd9c04fc2618688). Downloads are verified against their Git blob SHA-1 values and cached in the ignored sdk-cache/ directory.

The upstream sample repository's license and attribution information is at:

https://github.com/dotnet/samples/blob/0548526c92d9ade7f272bf53fbd9c04fc2618688/LICENSE
