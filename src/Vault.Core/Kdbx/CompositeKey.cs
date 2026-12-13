// Passwordkept - password manager
// Original project by TECH.TEAM Informatica - Stocco Thomas
// SPDX-License-Identifier: GPL-3.0-or-later (with additional terms, see LICENSE-ADDITIONAL-TERMS.md)

using System.Security.Cryptography;
using System.Text;
using System.Xml.Linq;

namespace Vault.Core.Kdbx;

/// <summary>
/// What unlocks a KDBX file: the master password, a key file, or both, combined as KeePass does.
/// Only hashes are kept, never the password itself.
/// </summary>
public sealed class CompositeKey
{
    private readonly byte[]? _passwordHash;
    private readonly byte[]? _keyFileKey;

    public CompositeKey(string? password, byte[]? keyFile = null)
    {
        if (password is null && keyFile is null) throw new ArgumentException("A password or a key file is needed");
        if (password is not null) _passwordHash = SHA256.HashData(Encoding.UTF8.GetBytes(password));
        if (keyFile is not null) _keyFileKey = KeyFromFile(keyFile);
    }

    /// <summary>SHA-256 of the parts, password first: the input of the key derivation.</summary>
    public byte[] Raw()
    {
        var parts = new List<byte>();
        if (_passwordHash is not null) parts.AddRange(_passwordHash);
        if (_keyFileKey is not null) parts.AddRange(_keyFileKey);
        return SHA256.HashData(parts.ToArray());
    }

    /// <summary>
    /// The 32 bytes a key file stands for, in the formats KeePass accepts: XML version 1.0 (base64) or
    /// 2.0 (hexadecimal with a check hash), exactly 32 bytes, 64 hexadecimal digits, or any other file,
    /// which is hashed.
    /// </summary>
    public static byte[] KeyFromFile(byte[] file)
    {
        if (TryXml(file) is { } xml) return xml;
        if (file.Length == 32) return file;
        if (file.Length == 64 && file.All(b => Uri.IsHexDigit((char)b)))
            return Convert.FromHexString(Encoding.ASCII.GetString(file));
        return SHA256.HashData(file);
    }

    private static byte[]? TryXml(byte[] file)
    {
        if (file.Length > 1 << 20 || file.Length == 0 || file.All(b => b != (byte)'<')) return null;
        XDocument doc;
        try { doc = XDocument.Parse(Encoding.UTF8.GetString(file)); }
        catch (System.Xml.XmlException) { return null; }
        var root = doc.Root;
        if (root?.Name.LocalName != "KeyFile") return null;
        var version = root.Element("Meta")?.Element("Version")?.Value.Trim();
        var data = root.Element("Key")?.Element("Data");
        if (data is null) return null;
        if (version is not null && version.StartsWith("2."))
        {
            var hex = new string(data.Value.Where(c => !char.IsWhiteSpace(c)).ToArray());
            var key = Convert.FromHexString(hex);
            var hash = data.Attribute("Hash")?.Value;
            if (hash is not null && !Convert.ToHexString(SHA256.HashData(key).AsSpan(0, 4)).Equals(hash, StringComparison.OrdinalIgnoreCase))
                throw new InvalidDataException("The key file is damaged: its check hash does not match");
            return key;
        }
        return Convert.FromBase64String(data.Value.Trim());
    }
}
