using System.Collections.Concurrent;
using System.Diagnostics;
using System.Reflection;
using System.Runtime.CompilerServices;
using System.Threading;

public static class StartupHook
{
    private static readonly ConcurrentDictionary<RuntimeMethodHandle, byte> prepared = new();

    private static int drawableAlphaPrepared;
    private static int osuRulesetPrepared;
    private static int patcherWaitStarted;

    public static void Initialize()
    {
        if (Environment.GetEnvironmentVariable("OSURP_STARTUP_GATE") == "1")
        {
            string prefix = markerPrefix();
            try
            {
                File.Delete(prefix + ".ready");
                File.Delete(prefix + ".release");
            }
            catch (Exception ex)
            {
                Log("could not clear startup-gate markers: " + ex.Message);
            }
        }

        AppDomain.CurrentDomain.AssemblyLoad += (_, args) => TryPrepare(args.LoadedAssembly);

        foreach (Assembly assembly in AppDomain.CurrentDomain.GetAssemblies())
            TryPrepare(assembly);

        WaitForPatcherIfReady();
        Log("startup hook installed; waiting for osu! ruleset assemblies");
    }

    private static void TryPrepare(Assembly assembly)
    {
        try
        {
            if (assembly.GetName().Name == "osu.Game.Rulesets.Osu")
            {
                PrepareOsuRuleset(assembly);
                Volatile.Write(ref osuRulesetPrepared, 1);
            }

            Type? drawableType = assembly.GetType("osu.Framework.Graphics.Drawable", throwOnError: false);
            if (drawableType != null)
            {
                MethodInfo? alphaGetter = drawableType.GetMethod(
                    "get_Alpha",
                    BindingFlags.Instance | BindingFlags.Public | BindingFlags.NonPublic | BindingFlags.DeclaredOnly);
                if (alphaGetter != null)
                {
                    Prepare(alphaGetter, "osu.Framework.Graphics.Drawable.get_Alpha");
                    Volatile.Write(ref drawableAlphaPrepared, 1);
                }
            }
        }
        catch (Exception ex)
        {
            Log("assembly inspection failed for " + assembly.GetName().Name + ": " + ex);
        }

        WaitForPatcherIfReady();
    }

    private static void WaitForPatcherIfReady()
    {
        if (Environment.GetEnvironmentVariable("OSURP_STARTUP_GATE") != "1")
            return;

        if (Volatile.Read(ref drawableAlphaPrepared) == 0 || Volatile.Read(ref osuRulesetPrepared) == 0)
            return;

        if (Interlocked.CompareExchange(ref patcherWaitStarted, 1, 0) != 0)
            return;

        string prefix = markerPrefix();
        string readyPath = prefix + ".ready";
        string releasePath = prefix + ".release";

        try
        {
            File.WriteAllText(readyPath, DateTimeOffset.UtcNow.ToString("O"));
            Log("all requested JIT methods prepared; waiting for OSURP to install patches");

            int timeoutSeconds = 30;
            string configuredTimeout = Environment.GetEnvironmentVariable(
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

    private static void PrepareOsuRuleset(Assembly assembly)
    {
        Type? circleType = assembly.GetType(
            "osu.Game.Rulesets.Osu.Skinning.Argon.ArgonMainCirclePiece",
            throwOnError: false);

        if (circleType != null)
        {
            const BindingFlags flags = BindingFlags.Instance | BindingFlags.Static |
                                       BindingFlags.Public | BindingFlags.NonPublic |
                                       BindingFlags.DeclaredOnly;

            foreach (MethodInfo method in circleType.GetMethods(flags))
            {
                if (!method.Name.StartsWith("<LoadComplete>b__", StringComparison.Ordinal))
                    continue;

                ParameterInfo[] parameters = method.GetParameters();
                if (parameters.Length != 1)
                    continue;

                Type parameterType = parameters[0].ParameterType;
                if (!parameterType.IsGenericType ||
                    parameterType.GetGenericTypeDefinition().FullName != "osu.Framework.Bindables.ValueChangedEvent`1")
                    continue;

                Type colourType = parameterType.GetGenericArguments()[0];
                if (colourType.FullName == "osuTK.Graphics.Color4")
                    Prepare(method, "ArgonMainCirclePiece." + method.Name);
            }
        }

        Type? transformerType = assembly.GetType(
            "osu.Game.Rulesets.Osu.Skinning.Argon.OsuArgonSkinTransformer",
            throwOnError: false);

        MethodInfo? transformer = transformerType?.GetMethod(
            "GetDrawableComponent",
            BindingFlags.Instance | BindingFlags.Public | BindingFlags.NonPublic);
        if (transformer != null)
            Prepare(transformer, "OsuArgonSkinTransformer.GetDrawableComponent");
    }

    private static void Prepare(MethodInfo method, string label)
    {
        if (prepared.ContainsKey(method.MethodHandle))
            return;

        try
        {
            RuntimeHelpers.PrepareMethod(method.MethodHandle);
            prepared.TryAdd(method.MethodHandle, 0);
            try
            {
                IntPtr entryPoint = method.MethodHandle.GetFunctionPointer();
                Log($"pre-JIT compiled {label}; entrypoint=0x{entryPoint.ToInt64():x}");
            }
            catch (Exception ex)
            {
                Log("pre-JIT compiled " + label + "; entrypoint unavailable: " + ex.Message);
            }
        }
        catch (Exception ex)
        {
            Log("could not pre-JIT " + label + ": " + ex.GetType().Name + ": " + ex.Message);
        }
    }

    private static void Log(string message)
    {
        try
        {
            string path = Path.Combine(Path.GetTempPath(), "osurp-prejit-" + Environment.ProcessId + ".log");
            File.AppendAllText(path, "[" + DateTimeOffset.Now.ToString("O") + "] " + message + Environment.NewLine);
        }
        catch
        {
            // Diagnostics must never prevent osu! from starting.
        }
    }
}
