using System.Runtime.CompilerServices;

namespace OsurpFixture;

// Every method is called continuously, from several threads, so patches are
// applied and reverted while the code they change is running.
public static class Program
{
    public static void Main(string[] args)
    {
        for (int i = 0; i < 4; i++)
            new Thread(() => { while (true) Methods.Detoured(4f); }) { IsBackground = true }.Start();

        while (true)
        {
            string line = FormattableString.Invariant(
                $"detour={Methods.Detoured(4f)} first={Methods.Constants(true)} second={Methods.Constants(false)} nop={Methods.Padded(5)} ret={Methods.ReturnInt()} flag={Methods.Nested.ReturnBool()} il={Methods.IlConstant(2f)}");
            File.WriteAllText(args[0] + ".tmp", line);
            File.Move(args[0] + ".tmp", args[0], overwrite: true);
            Thread.Sleep(10);
        }
    }
}

public static class Methods
{
    [MethodImpl(MethodImplOptions.NoInlining)]
    public static float Detoured(float value) => value * 0.25f;

    [MethodImpl(MethodImplOptions.NoInlining)]
    public static float Constants(bool first) => first ? 0.92f : 0.98f;

    // xor eax, 0x11223344 is a 5-byte instruction which the test removes.
    [MethodImpl(MethodImplOptions.NoInlining)]
    public static int Padded(int value) => value ^ 0x11223344;

    public static int ReturnInt() => 1;

    public static float IlConstant(float value) => value * 1.5f;

    public static class Nested
    {
        public static bool ReturnBool() => false;
    }
}
