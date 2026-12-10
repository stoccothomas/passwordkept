using System.Security.Cryptography;
using Vault.Core.Bitwarden;

namespace Vault.Tests;

public class BwCryptoTests
{
    /// <summary>
    /// The derivation follows the published description (PBKDF2-SHA256, e-mail as salt). Compatibility
    /// with the real Bitwarden apps is checked by the tests with the official client, not here.
    /// </summary>
    [Fact]
    public void Master_key_and_login_hash()
    {
        var mk = BwCrypto.MasterKey("password", "user@example.com", new KdfSettings(KdfType.Pbkdf2, 5000));
        var expected = Rfc2898DeriveBytes.Pbkdf2("password"u8.ToArray(), "user@example.com"u8.ToArray(), 5000, HashAlgorithmName.SHA256, 32);
        Assert.Equal(expected, mk);
        // E-mail is trimmed and lowercased before use.
        Assert.Equal(mk, BwCrypto.MasterKey("password", "  User@Example.COM ", new KdfSettings(KdfType.Pbkdf2, 5000)));
        var hash = BwCrypto.MasterPasswordHash(mk, "password");
        Assert.Equal(44, hash.Length);
        Assert.NotEqual(hash, BwCrypto.MasterPasswordHash(mk, "Password"));
    }

    [Fact]
    public void Sealed_values_round_trip_and_detect_changes()
    {
        var key = SymmetricKey.New();
        var sealedValue = BwCrypto.Encrypt("Pàss€ ☃", key);
        Assert.StartsWith("2.", sealedValue);
        Assert.True(BwCrypto.IsEncString(sealedValue));
        Assert.Equal("Pàss€ ☃", BwCrypto.DecryptString(sealedValue, key));
        var parts = sealedValue.Split('|');
        var ct = Convert.FromBase64String(parts[1]);
        ct[0] ^= 1;
        Assert.Throws<CryptographicException>(() => BwCrypto.DecryptString($"{parts[0]}|{Convert.ToBase64String(ct)}|{parts[2]}", key));
        Assert.Throws<CryptographicException>(() => BwCrypto.DecryptString(sealedValue, SymmetricKey.New()));
        Assert.False(BwCrypto.IsEncString("password in clear"));
        Assert.False(BwCrypto.IsEncString("2.abc"));
    }

    [Fact]
    public void A_key_handed_over_through_a_public_key()
    {
        var (pub, priv) = BwCrypto.NewKeyPair();
        var orgKey = SymmetricKey.New();
        var forMember = BwCrypto.EncryptRsa(orgKey.Bytes, pub);
        Assert.StartsWith("4.", forMember);
        Assert.Equal(orgKey.Bytes, BwCrypto.DecryptRsa(forMember, priv));
    }

    [Fact]
    public void User_key_sealed_with_the_stretched_master_key()
    {
        var mk = BwCrypto.MasterKey("correct horse", "mario@azienda.example", KdfSettings.Default with { Iterations = 1000 });
        var userKey = SymmetricKey.New();
        var protectedKey = BwCrypto.Encrypt(userKey.Bytes, BwCrypto.StretchMasterKey(mk));
        Assert.Equal(userKey.Bytes, BwCrypto.Decrypt(protectedKey, BwCrypto.StretchMasterKey(mk)));
        var wrong = BwCrypto.MasterKey("wrong horse", "mario@azienda.example", KdfSettings.Default with { Iterations = 1000 });
        Assert.Throws<CryptographicException>(() => BwCrypto.Decrypt(protectedKey, BwCrypto.StretchMasterKey(wrong)));
    }

    [Fact]
    public void Argon2id_master_key()
    {
        var kdf = new KdfSettings(KdfType.Argon2id, 2, 16, 2);
        var a = BwCrypto.MasterKey("pw", "a@b.it", kdf);
        Assert.Equal(32, a.Length);
        Assert.Equal(a, BwCrypto.MasterKey("pw", "A@B.it", kdf));
        Assert.NotEqual(a, BwCrypto.MasterKey("pw", "a@b.it", kdf with { Iterations = 3 }));
    }
}
