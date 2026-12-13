// Passwordkept - password manager
// Original project by TECH.TEAM Informatica - Stocco Thomas
// SPDX-License-Identifier: GPL-3.0-or-later (with additional terms, see LICENSE-ADDITIONAL-TERMS.md)

using System.Diagnostics;
using System.Security.Cryptography;

namespace Vault.Core.Kdbx;

/// <summary>
/// Chooses the Argon2id passes so that opening the archive takes about a second on this computer:
/// imperceptible to its owner, about a second per guess for anyone trying passwords on a stolen copy.
/// </summary>
public static class KdfCalibration
{
    public const ulong Memory = 64UL << 20;
    public const uint Parallelism = 2;

    public static VariantDictionary ForAboutOneSecond(double seconds = 1.0)
    {
        var probe = Kdf.NewArgon2id(iterations: 2, memory: Memory, parallelism: Parallelism);
        var key = RandomNumberGenerator.GetBytes(32);
        var sw = Stopwatch.StartNew();
        Kdf.Transform(probe, key);
        var perPass = sw.Elapsed.TotalSeconds / 2;
        var passes = (ulong)Math.Clamp(Math.Round(seconds / Math.Max(perPass, 1e-3)), 2, 100);
        return Kdf.NewArgon2id(iterations: passes, memory: Memory, parallelism: Parallelism);
    }
}
