using Vault.Core.Kdbx;
using Vault.Core.Model;

namespace Vault.Tests;

/// <summary>
/// Damaged files: whatever the damage, opening fails with one of the errors the program explains to
/// the user, never with an unexpected crash, and never opens with wrong contents.
/// </summary>
public class RobustnessTests
{
    private static readonly Type[] Expected =
        [typeof(InvalidDataException), typeof(InvalidKeyException), typeof(NotSupportedException), typeof(EndOfStreamException)];

    private static byte[] Sample(bool v3, bool chacha = false)
    {
        var db = VaultDatabase.Create("x", new CompositeKey("pw"), Kdf.NewArgon2id(iterations: 1, memory: 1 << 16));
        db.Root.AddEntry("uno", "u", "p ☃").Edit(e => e.AddAttachment("a", [1, 2, 3]));
        if (v3)
        {
            var kdf = new VariantDictionary();
            kdf.SetBytes("$UUID", Kdf.AesKdf); kdf.SetUInt64("R", 10); kdf.SetBytes("S", new byte[32]);
            db.File.KdfParameters = kdf;
            db.File.MajorVersion = 3; db.File.MinorVersion = 1;
        }
        if (chacha) db.File.Cipher = KdbxFile.CipherChaCha20;
        var ms = new MemoryStream();
        db.Save(ms);
        return ms.ToArray();
    }

    [Theory]
    [InlineData(false, false)]
    [InlineData(false, true)]
    [InlineData(true, false)]
    public void Damaged_files_fail_cleanly(bool v3, bool chacha)
    {
        var good = Sample(v3, chacha);
        var rng = new Random(v3 ? 31 : chacha ? 32 : 33);
        for (var i = 0; i < 400; i++)
        {
            var bad = (byte[])good.Clone();
            switch (i % 3)
            {
                case 0: bad[rng.Next(bad.Length)] ^= (byte)(1 << rng.Next(8)); break;               // one bit
                case 1: Array.Resize(ref bad, rng.Next(bad.Length)); break;                         // truncated
                default: for (var k = 0; k < 8; k++) bad[rng.Next(bad.Length)] = (byte)rng.Next(256); break;
            }
            try
            {
                var k = KdbxFile.Read(new MemoryStream(bad), new CompositeKey("pw"));
                // Opened anyway: only possible when the change hit something unchecked, and then the contents must be right.
                Assert.Equal("p ☃", new VaultDatabase(k).Entries().Single().Password);
            }
            catch (Exception e) when (Expected.Contains(e.GetType())) { }
        }
    }
}
