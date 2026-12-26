using System.Collections.Concurrent;
using System.Reflection;
using System.Runtime.CompilerServices;

public static class StartupHook
{
    private static readonly ConcurrentDictionary<RuntimeMethodHandle, byte> prepared = new();

    public static void Initialize()
    {
        AppDomain.CurrentDomain.AssemblyLoad += (_, args) => TryPrepare(args.LoadedAssembly);

        foreach (Assembly assembly in AppDomain.CurrentDomain.GetAssemblies())
            TryPrepare(assembly);

        Log("startup hook installed; waiting for osu! ruleset assemblies");
    }

    private static void TryPrepare(Assembly assembly)
    {
        try
        {
            if (assembly.GetName().Name == "osu.Game.Rulesets.Osu")
                PrepareOsuRuleset(assembly);

            Type? drawableType = assembly.GetType("osu.Framework.Graphics.Drawable", throwOnError: false);
            if (drawableType != null)
            {
                MethodInfo? alphaGetter = drawableType.GetMethod(
                    "get_Alpha",
                    BindingFlags.Instance | BindingFlags.Public | BindingFlags.NonPublic | BindingFlags.DeclaredOnly);
                if (alphaGetter != null)
                    Prepare(alphaGetter, "osu.Framework.Graphics.Drawable.get_Alpha");
            }
        }
        catch (Exception ex)
        {
            Log("assembly inspection failed for " + assembly.GetName().Name + ": " + ex);
        }
    }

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
            Log("pre-JIT compiled " + label);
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
