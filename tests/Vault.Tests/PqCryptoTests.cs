using System.Security.Cryptography;
using Vault.Core.Bitwarden;

namespace Vault.Tests;

public class PqCryptoTests
{
    [Fact]
    public void A_key_sealed_with_ML_KEM_opens_only_with_the_right_private_key()
    {
        var (pub, seed) = PqCrypto.NewKeyPair();
        Assert.Equal(1568, pub.Length);   // ML-KEM-1024
        Assert.True(PqCrypto.IsPublicKey(pub));
        var secret = RandomNumberGenerator.GetBytes(128);
        var sealedValue = PqCrypto.Seal(secret, pub);
        Assert.True(PqCrypto.IsSealed(sealedValue));
        Assert.Equal(secret, PqCrypto.Open(sealedValue, seed));
        // Two seals of the same secret differ: a new shared secret each time.
        Assert.NotEqual(sealedValue, PqCrypto.Seal(secret, pub));

        var (_, otherSeed) = PqCrypto.NewKeyPair();
        Assert.ThrowsAny<CryptographicException>(() => PqCrypto.Open(sealedValue, otherSeed));
        // Altered on the way: refused.
        var tampered = sealedValue[..10] + (sealedValue[10] == 'A' ? 'B' : 'A') + sealedValue[11..];
        Assert.ThrowsAny<CryptographicException>(() => PqCrypto.Open(tampered, seed));
    }

    [Fact]
    public void The_server_checks_the_shape_only()
    {
        Assert.False(PqCrypto.IsSealed(null));
        Assert.False(PqCrypto.IsSealed("2.abc|def|ghi"));
        Assert.False(PqCrypto.IsSealed("pq1.AAAA~2.a|b|c"));
        Assert.False(PqCrypto.IsPublicKey(new byte[100]));
    }
}
