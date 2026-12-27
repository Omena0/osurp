using System.Collections.Concurrent;
using System.Diagnostics;
using System.Reflection;
using System.Reflection.Emit;
using System.Runtime.CompilerServices;
using System.Threading;

public static class StartupHook
{
    private static readonly ConcurrentDictionary<RuntimeMethodHandle, byte> prepared = new();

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
                File.Delete(prefix + ".types");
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
            string? assemblyName = assembly.GetName().Name;
            if (assemblyName == "osu.Game.Rulesets.Osu")
            {
                PrepareOsuRuleset(assembly);
                Volatile.Write(ref osuRulesetPrepared, 1);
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

        if (Volatile.Read(ref osuRulesetPrepared) == 0)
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
            WriteCircleRuntimeMetadata(assembly, circleType);

            ConstructorInfo? constructor = circleType.GetConstructor(
                BindingFlags.Instance | BindingFlags.Public | BindingFlags.NonPublic,
                binder: null,
                types: new[] { typeof(bool) },
                modifiers: null);

            if (constructor != null)
                Prepare(constructor, "ArgonMainCirclePiece::.ctor(bool)");
            else
                Log("ArgonMainCirclePiece(bool) constructor was not found");

            MethodInfo? colourCallback = circleType.GetMethod(
                "<LoadComplete>b__23_1",
                BindingFlags.Instance | BindingFlags.Public | BindingFlags.NonPublic);
            if (colourCallback != null)
                Prepare(colourCallback, "ArgonMainCirclePiece.<LoadComplete>b__23_1");
            else
                Log("ArgonMainCirclePiece accent-colour callback was not found");
        }
        else
        {
            Log("ArgonMainCirclePiece type was not found");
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

    private static void WriteCircleRuntimeMetadata(Assembly assembly, Type circleType)
    {
        Type? sliderHeadType = assembly.GetType(
            "osu.Game.Rulesets.Osu.Objects.Drawables.DrawableSliderHead",
            throwOnError: false);

        if (sliderHeadType == null)
            throw new InvalidOperationException("DrawableSliderHead type was not found");

        FieldInfo? drawableObjectField = circleType.GetField(
            "<drawableObject>k__BackingField",
            BindingFlags.Instance | BindingFlags.NonPublic);

        if (drawableObjectField == null)
            throw new InvalidOperationException("ArgonMainCirclePiece.drawableObject backing field was not found");

        long drawableObjectOffset = GetFieldOffset(circleType, drawableObjectField);
        long sliderHeadMethodTable = sliderHeadType.TypeHandle.Value.ToInt64();

        if (drawableObjectOffset <= 0 || drawableObjectOffset > uint.MaxValue)
            throw new InvalidOperationException($"invalid drawableObject field offset: 0x{drawableObjectOffset:x}");

        if (sliderHeadMethodTable <= 0)
            throw new InvalidOperationException("invalid DrawableSliderHead MethodTable pointer");

        string path = markerPrefix() + ".types";
        string temporaryPath = path + ".tmp";
        File.WriteAllText(
            temporaryPath,
            $"drawable_object_offset=0x{drawableObjectOffset:x}\n" +
            $"slider_head_method_table=0x{sliderHeadMethodTable:x}\n");
        File.Move(temporaryPath, path, overwrite: true);

        Log(
            $"runtime type metadata: drawableObject offset=0x{drawableObjectOffset:x}; " +
            $"DrawableSliderHead MethodTable=0x{sliderHeadMethodTable:x}");
    }

    private static long GetFieldOffset(Type declaringType, FieldInfo field)
    {
        // Obtain the CLR's real instance-field offset instead of assuming object layout.
        // The dynamic method only takes the address of the field and subtracts the object base.
        var getter = new DynamicMethod(
            "OSURP_GetInstanceFieldOffset",
            typeof(IntPtr),
            new[] { typeof(object) },
            typeof(StartupHook).Module,
            skipVisibility: true);

        ILGenerator il = getter.GetILGenerator();
        il.Emit(OpCodes.Ldarg_0);
        il.Emit(OpCodes.Castclass, declaringType);
        il.Emit(OpCodes.Ldflda, field);
        il.Emit(OpCodes.Conv_I);
        il.Emit(OpCodes.Ldarg_0);
        il.Emit(OpCodes.Conv_I);
        il.Emit(OpCodes.Sub);
        il.Emit(OpCodes.Ret);

        var getOffset = (Func<object, IntPtr>)getter.CreateDelegate(typeof(Func<object, IntPtr>));
        object sample = RuntimeHelpers.GetUninitializedObject(declaringType);
        return getOffset(sample).ToInt64();
    }

    private static void Prepare(MethodBase method, string label)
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
