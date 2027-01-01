using System.Collections.Concurrent;
using System.Diagnostics;
using System.Reflection;
using System.Runtime.CompilerServices;
using System.Text.Json;
using System.Text.Json.Serialization;
using System.Text.RegularExpressions;
using System.Threading;

public static class StartupHook
{
    private sealed class PreJitSpec
    {
        public string Assembly { get; set; } = "";
        public string Type { get; set; } = "";
        public string Method { get; set; } = "";
        public string Kind { get; set; } = "method";
        [JsonPropertyName("parameter_types")]
        public string[]? ParameterTypes { get; set; }
        public Variant[]? Variants { get; set; }
    }

    private sealed class Variant
    {
        public string Assembly { get; set; } = "";
        public string[] Versions { get; set; } = Array.Empty<string>();
        public string[] Mvids { get; set; } = Array.Empty<string>();

        // An assembly which is not loaded yet cannot rule an entry out.
        public bool Matches()
        {
            Assembly? assembly = AppDomain.CurrentDomain.GetAssemblies()
                .FirstOrDefault(candidate => candidate.GetName().Name == Assembly);
            if (assembly is null)
                return true;
            string version = assembly.GetName().Version?.ToString() ?? "";
            string mvid = assembly.ManifestModule.ModuleVersionId.ToString();
            return (Versions.Length == 0 || Versions.Any(pattern => Regex.IsMatch(
                        version, "^" + Regex.Escape(pattern).Replace("\\*", ".*") + "$"))) &&
                   (Mvids.Length == 0 || Mvids.Contains(mvid));
        }
    }

    private static readonly ConcurrentDictionary<RuntimeMethodHandle, byte> preparedMethods = new();
    private static readonly ConcurrentDictionary<string, byte> preparingAssemblies = new(StringComparer.Ordinal);
    private static readonly ConcurrentDictionary<string, byte> completedAssemblies = new(StringComparer.Ordinal);
    private static IReadOnlyDictionary<string, PreJitSpec[]> plan =
        new Dictionary<string, PreJitSpec[]>(StringComparer.Ordinal);

    private static int patcherWaitStarted;
    private static bool planHadErrors;

    public static void Initialize()
    {
        string prefix = markerPrefix();
        try
        {
            File.Delete(prefix + ".log");
            if (Environment.GetEnvironmentVariable("OSURP_STARTUP_GATE") == "1")
            {
                File.Delete(prefix + ".ready");
                File.Delete(prefix + ".release");
            }
        }
        catch (Exception ex)
        {
            Log("could not clear stale startup-hook markers: " + ex.Message);
        }

        LoadPlan();
        AppDomain.CurrentDomain.AssemblyLoad += (_, args) => TryPrepare(args.LoadedAssembly);

        foreach (Assembly assembly in AppDomain.CurrentDomain.GetAssemblies())
            TryPrepare(assembly);

        TryEnterStartupGate();
        Log($"startup hook installed; {plan.Sum(group => group.Value.Length)} pre-JIT target(s) configured");
    }

    private static void LoadPlan()
    {
        string? path = Environment.GetEnvironmentVariable("OSURP_PREJIT_PLAN");
        if (string.IsNullOrWhiteSpace(path))
        {
            plan = new Dictionary<string, PreJitSpec[]>(StringComparer.Ordinal);
            return;
        }

        try
        {
            string json = File.ReadAllText(path);
            PreJitSpec[] entries = JsonSerializer.Deserialize<PreJitSpec[]>(
                json,
                new JsonSerializerOptions { PropertyNameCaseInsensitive = true }
            ) ?? Array.Empty<PreJitSpec>();

            foreach (PreJitSpec entry in entries)
            {
                if (string.IsNullOrWhiteSpace(entry.Assembly) ||
                    string.IsNullOrWhiteSpace(entry.Type) ||
                    string.IsNullOrWhiteSpace(entry.Method) ||
                    entry.Kind is not ("method" or "constructor"))
                    throw new InvalidDataException("A pre-JIT entry has missing or invalid fields.");
            }

            plan = entries
                .GroupBy(entry => entry.Assembly, StringComparer.Ordinal)
                .ToDictionary(group => group.Key, group => group.ToArray(), StringComparer.Ordinal);
            Log($"loaded {entries.Length} pre-JIT target(s) from {path}");
        }
        catch (Exception ex)
        {
            planHadErrors = true;
            plan = new Dictionary<string, PreJitSpec[]>(StringComparer.Ordinal);
            Log("could not load pre-JIT plan: " + ex);
        }
        finally
        {
            try
            {
                File.Delete(path);
            }
            catch (Exception ex)
            {
                Log("could not remove pre-JIT plan: " + ex.Message);
            }
        }
    }

    private static void TryPrepare(Assembly assembly)
    {
        string? assemblyName;
        try
        {
            assemblyName = assembly.GetName().Name;
        }
        catch (Exception ex)
        {
            Log("could not inspect loaded assembly: " + ex.Message);
            return;
        }

        if (assemblyName is null || !plan.TryGetValue(assemblyName, out PreJitSpec[]? entries))
        {
            TryEnterStartupGate();
            return;
        }

        if (!preparingAssemblies.TryAdd(assemblyName, 0))
            return;

        bool succeeded = true;
        foreach (PreJitSpec entry in entries)
            succeeded &= Prepare(assembly, entry);

        if (!succeeded)
            planHadErrors = true;

        completedAssemblies.TryAdd(assemblyName, 0);
        Log($"pre-JIT preparation for {assemblyName}: {(succeeded ? "complete" : "partial")}");
        TryEnterStartupGate();
    }

    private static bool Prepare(Assembly assembly, PreJitSpec entry)
    {
        try
        {
            if (entry.Variants is { Length: > 0 } && !entry.Variants.Any(variant => variant.Matches()))
            {
                Log($"pre-JIT skipped for this version: {entry.Type}.{entry.Method}");
                return true;
            }

            Type? targetType = assembly.GetType(entry.Type, throwOnError: false, ignoreCase: false);
            if (targetType is null)
            {
                Log($"pre-JIT type not found: {entry.Assembly}!{entry.Type}");
                return false;
            }

            BindingFlags flags = BindingFlags.Instance | BindingFlags.Static |
                                 BindingFlags.Public | BindingFlags.NonPublic |
                                 BindingFlags.DeclaredOnly;

            string[] parameterTypeNames = entry.ParameterTypes ?? Array.Empty<string>();
            Type[] parameterTypes = new Type[parameterTypeNames.Length];
            for (int i = 0; i < parameterTypeNames.Length; i++)
            {
                Type? parameterType = ResolveType(parameterTypeNames[i], assembly);
                if (parameterType is null)
                {
                    Log($"pre-JIT parameter type not found: {parameterTypeNames[i]}");
                    return false;
                }
                parameterTypes[i] = parameterType;
            }
            bool matchParameters = entry.ParameterTypes is not null;

            MethodBase[] candidates;
            if (entry.Kind == "constructor")
            {
                candidates = targetType.GetConstructors(flags)
                    .Where(method => method.Name == entry.Method)
                    .Where(method => !matchParameters ||
                                     ParametersMatch(method.GetParameters(), parameterTypes))
                    .Cast<MethodBase>()
                    .ToArray();
            }
            else
            {
                candidates = targetType.GetMethods(flags)
                    .Where(method => method.Name == entry.Method)
                    .Where(method => !matchParameters ||
                                     ParametersMatch(method.GetParameters(), parameterTypes))
                    .Cast<MethodBase>()
                    .ToArray();
            }

            if (candidates.Length != 1)
            {
                Log($"pre-JIT expected one match for {entry.Type}.{entry.Method}, found {candidates.Length}");
                return false;
            }

            MethodBase target = candidates[0];
            if (!preparedMethods.ContainsKey(target.MethodHandle))
            {
                RuntimeHelpers.PrepareMethod(target.MethodHandle);
                preparedMethods.TryAdd(target.MethodHandle, 0);
                Log($"pre-JIT compiled {entry.Type}.{entry.Method}");
            }
            return true;
        }
        catch (Exception ex)
        {
            Log($"could not pre-JIT {entry.Type}.{entry.Method}: {ex}");
            return false;
        }
    }

    private static Type? ResolveType(string name, Assembly context)
    {
        Type? resolved = context.GetType(name, throwOnError: false, ignoreCase: false)
                        ?? Type.GetType(name, throwOnError: false);
        if (resolved is not null)
            return resolved;

        foreach (Assembly assembly in AppDomain.CurrentDomain.GetAssemblies())
        {
            resolved = assembly.GetType(name, throwOnError: false, ignoreCase: false);
            if (resolved is not null)
                return resolved;
        }
        return null;
    }

    private static bool ParametersMatch(ParameterInfo[] actual, Type[] expected)
    {
        if (actual.Length != expected.Length)
            return false;

        for (int i = 0; i < actual.Length; i++)
        {
            if (actual[i].ParameterType != expected[i])
                return false;
        }
        return true;
    }

    private static void TryEnterStartupGate()
    {
        if (plan.Keys.Any(assembly => !completedAssemblies.ContainsKey(assembly)))
            return;

        if (Interlocked.CompareExchange(ref patcherWaitStarted, 1, 0) != 0)
            return;

        WaitForPatcher();
    }

    private static void WaitForPatcher()
    {
        if (Environment.GetEnvironmentVariable("OSURP_STARTUP_GATE") != "1")
            return;

        string prefix = markerPrefix();
        string readyPath = prefix + ".ready";
        string releasePath = prefix + ".release";

        try
        {
            File.WriteAllText(readyPath, planHadErrors ? "partial: pre-JIT preparation failed" : "complete");
            Log("pre-JIT plan resolved; waiting for OSURP to install patches");

            int timeoutSeconds = 30;
            string? configuredTimeout = Environment.GetEnvironmentVariable(
                "OSURP_STARTUP_GATE_TIMEOUT_SECONDS");
            if (int.TryParse(configuredTimeout, out int parsedTimeout))
                timeoutSeconds = Math.Clamp(parsedTimeout, 1, 600);

            Stopwatch timeout = Stopwatch.StartNew();
            while (!File.Exists(releasePath) &&
                   timeout.Elapsed < TimeSpan.FromSeconds(timeoutSeconds))
                Thread.Sleep(10);

            if (File.Exists(releasePath))
                Log("OSURP released startup gate: " + File.ReadAllText(releasePath).Trim());
            else
                Log($"startup gate timed out after {timeoutSeconds} seconds; continuing without waiting for OSURP");
        }
        catch (Exception ex)
        {
            Log("startup gate failed open: " + ex);
        }
    }

    private static string markerPrefix() =>
        Path.Combine(Path.GetTempPath(), "osurp-prejit-" + Environment.ProcessId);

    private static void Log(string message)
    {
        try
        {
            string path = Path.Combine(Path.GetTempPath(), "osurp-prejit-" + Environment.ProcessId + ".log");
            File.AppendAllText(path, "[" + DateTimeOffset.Now.ToString("O") + "] " + message + Environment.NewLine);
        }
        catch
        {
            // Diagnostics must never prevent the target runtime from starting.
        }
    }
}
