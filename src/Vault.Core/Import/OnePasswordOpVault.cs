// Passwordkept - password manager
// Original project by TECH.TEAM Informatica - Stocco Thomas
// SPDX-License-Identifier: GPL-3.0-or-later (with additional terms, see LICENSE-ADDITIONAL-TERMS.md)

using System.IO.Compression;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using Vault.Core.IO;
using Vault.Core.Model;

namespace Vault.Core.Import;

/// <summary>The password given for a 1Password vault does not open it.</summary>
public sealed class OnePasswordWrongPasswordException() : Exception("Wrong 1Password password");

/// <summary>
/// Reads a 1Password vault in OPVault format with its password, so no export in clear text is needed:
/// the <c>.opvault</c> folder, its <c>profile.js</c>, or the <c>.opvault_zip</c> backups 1Password 4 for
/// Windows makes. Format as published by AgileBits (support.1password.com/opvault-design): PBKDF2-HMAC-SHA512
/// from the password to the derived keys, "opdata01" blocks (AES-256-CBC, HMAC-SHA256 over the whole block),
/// master and overview keys as SHA-512 of their decrypted bytes, item keys in "k". Every encrypted block is
/// checked against its MAC before it is decrypted. Each item becomes a 1PIF-shaped record and goes through the
/// 1PIF mapping. Attachments are not imported.
/// </summary>
public static class OnePasswordOpVault
{
    private static readonly byte[] Magic = "opdata01"u8.ToArray();

    /// <summary>True when the path looks like an OPVault vault (so the password must be asked for).</summary>
    public static bool IsOpVault(string path)
    {
        try
        {
            if (Directory.Exists(path)) return FindProfileInFolder(path) is not null;
            if (!File.Exists(path)) return false;
            if (Path.GetFileName(path).Equals("profile.js", StringComparison.OrdinalIgnoreCase)) return true;
            if (path.EndsWith(".opvault_zip", StringComparison.OrdinalIgnoreCase)) return true;
            if (!path.EndsWith(".zip", StringComparison.OrdinalIgnoreCase)) return false;
            using var zip = ZipFile.OpenRead(path);
            return FindProfileInZip(zip) is not null;
        }
        catch (Exception ex) when (ex is IOException or InvalidDataException or UnauthorizedAccessException)
        {
            return false;
        }
    }

    /// <summary>The most the files of a vault may give together once uncompressed.</summary>
    public const long MaxBytes = 256L * 1024 * 1024;

    public static List<ImportedItem> Read(string path, string password, string generatedFolderName, long maxBytes = MaxBytes)
    {
        var files = LoadFiles(path, maxBytes);
        var profile = Object(files.Profile);
        var salt = Bytes(profile, "salt");
        var iterations = profile["iterations"]?.GetValue<int>() ?? 0;
        if (salt.Length == 0 || iterations <= 0) throw new InvalidDataException("Not a 1Password vault (profile.js)");

        // Password → derived keys: PBKDF2-HMAC-SHA512, 64 bytes, first half encryption, second half MAC.
        // AgileBits passes the password as a null terminated C string; the terminator is not part of the key material.
        var derived = Rfc2898DeriveBytes.Pbkdf2(Encoding.UTF8.GetBytes(password), salt, iterations, HashAlgorithmName.SHA512, 64);
        var (derivedEnc, derivedMac) = (derived[..32], derived[32..]);
        byte[] masterPlain, overviewPlain;
        try
        {
            masterPlain = OpData(Bytes(profile, "masterKey"), derivedEnc, derivedMac);
            overviewPlain = OpData(Bytes(profile, "overviewKey"), derivedEnc, derivedMac);
        }
        catch (CryptographicException)
        {
            throw new OnePasswordWrongPasswordException();
        }
        var master = SHA512.HashData(masterPlain);
        var overview = SHA512.HashData(overviewPlain);
        var (masterEnc, masterMac) = (master[..32], master[32..]);
        var (overviewEnc, overviewMac) = (overview[..32], overview[32..]);

        var records = new List<JsonElement>();

        // Folders: name in the encrypted overview, parent (when there is one) in clear.
        if (files.Folders is { } foldersText)
            foreach (var (uuid, node) in Object(foldersText))
            {
                if (node is not JsonObject f || f["smart"]?.GetValue<bool>() == true) continue;
                var o = JsonNode.Parse(OpData(Bytes(f, "overview"), overviewEnc, overviewMac)) as JsonObject;
                records.Add(Record(new JsonObject
                {
                    ["typeName"] = "system.folder.Regular",
                    ["uuid"] = uuid,
                    ["title"] = Text(o, "title"),
                    ["folderUuid"] = Text(f, "parent"),
                }));
            }

        foreach (var band in files.Bands)
            foreach (var (uuid, node) in Object(band))
            {
                if (node is not JsonObject item) continue;
                var category = Text(item, "category");
                if (category == "099") continue; // tombstone of a deleted item

                // Item keys: IV (16) + AES-CBC ciphertext + HMAC-SHA256 of IV and ciphertext (32), under the master keys.
                var k = Bytes(item, "k");
                if (k.Length < 16 + 64 + 32) throw new InvalidDataException("Damaged 1Password item key");
                var kMac = k[^32..];
                if (!CryptographicOperations.FixedTimeEquals(HMACSHA256.HashData(masterMac, k[..^32]), kMac))
                    throw new InvalidDataException("Damaged 1Password item key");
                using var aes = Aes.Create();
                aes.Key = masterEnc;
                var keys = aes.DecryptCbc(k[16..^32], k[..16], PaddingMode.None);
                var (itemEnc, itemMac) = (keys[..32], keys[32..64]);

                var o = JsonNode.Parse(OpData(Bytes(item, "o"), overviewEnc, overviewMac)) as JsonObject ?? [];
                var d = JsonNode.Parse(OpData(Bytes(item, "d"), itemEnc, itemMac)) as JsonObject ?? [];

                // OPVault keeps the other URLs in the overview as {u, l}; 1PIF in the details as {url, label}.
                if (o["URLs"] is JsonArray urls && d["URLs"] is null)
                    d["URLs"] = new JsonArray(urls.OfType<JsonObject>()
                        .Select(u => (JsonNode)new JsonObject { ["url"] = Text(u, "u"), ["label"] = Text(u, "l") }).ToArray());

                var record = new JsonObject
                {
                    ["typeName"] = TypeName(category),
                    ["uuid"] = uuid,
                    ["title"] = Text(o, "title"),
                    ["location"] = Text(o, "url"),
                    ["folderUuid"] = Text(item, "folder"),
                    ["secureContents"] = d,
                };
                if (o["tags"] is JsonArray tags) record["openContents"] = new JsonObject { ["tags"] = tags.DeepClone() };
                if (item["trashed"]?.GetValueKind() == JsonValueKind.True) record["trashed"] = true;
                if (item["fave"] is not null) record["faveIndex"] = item["fave"]!.DeepClone();
                if (item["created"] is { } created) record["createdAt"] = created.DeepClone();
                if (item["updated"] is { } updated) record["updatedAt"] = updated.DeepClone();
                records.Add(Record(record));
            }

        return OnePasswordPif.FromRecords(records, generatedFolderName);
    }

    // 1PIF type names: only the ones the mapping looks at need to be exact.
    private static string TypeName(string category) => category switch
    {
        "001" => "webforms.WebForm",
        "003" => "securenotes.SecureNote",
        "005" => "passwords.Password",
        _ => "wallet.opvault." + category,
    };

    /// <summary>
    /// An "opdata01" block: magic (8), plaintext length (8, little endian), IV (16), ciphertext, HMAC-SHA256 (32)
    /// over everything before it. The plaintext is the end of the decrypted data, after random padding.
    /// </summary>
    internal static byte[] OpData(byte[] data, byte[] encKey, byte[] macKey)
    {
        if (data.Length < 8 + 8 + 16 + 16 + 32 || !data.AsSpan(0, 8).SequenceEqual(Magic))
            throw new InvalidDataException("Not an opdata01 block");
        var body = data.AsSpan(0, data.Length - 32);
        if (!CryptographicOperations.FixedTimeEquals(HMACSHA256.HashData(macKey, body), data.AsSpan(data.Length - 32)))
            throw new CryptographicException("opdata01 MAC does not match");
        var length = BitConverter.ToInt64(data, 8);
        var cipher = body[32..];
        if (cipher.Length % 16 != 0 || length < 0 || length > cipher.Length) throw new InvalidDataException("Damaged opdata01 block");
        using var aes = Aes.Create();
        aes.Key = encKey;
        var plain = aes.DecryptCbc(cipher, data.AsSpan(16, 16), PaddingMode.None);
        return plain[^(int)length..];
    }

    private sealed record VaultFiles(string Profile, string? Folders, List<string> Bands);

    private static VaultFiles LoadFiles(string path, long maxBytes)
    {
        // One allowance for all the files together, counted on the bytes really read.
        var left = maxBytes;
        string ReadText(Stream s)
        {
            using var limited = new LimitedReadStream(s, left, "The 1Password vault");
            using var reader = new StreamReader(limited, Encoding.UTF8);
            try { return reader.ReadToEnd(); }
            catch (InvalidDataException e) when (LimitedReadStream.IsTooLarge(e)) { throw LimitedReadStream.TooLarge("The 1Password vault", maxBytes); }
            finally { left -= limited.BytesRead; }
        }

        if (Directory.Exists(path))
        {
            var profile = FindProfileInFolder(path) ?? throw new InvalidDataException("Not a 1Password vault (profile.js)");
            return FromFolder(Path.GetDirectoryName(profile)!, ReadText);
        }
        if (Path.GetFileName(path).Equals("profile.js", StringComparison.OrdinalIgnoreCase))
            return FromFolder(Path.GetDirectoryName(Path.GetFullPath(path))!, ReadText);

        ZipArchive zip;
        try { zip = ZipFile.OpenRead(path); }
        catch (InvalidDataException) { throw new InvalidDataException("Not a 1Password vault"); }
        using (zip)
        {
            var profile = FindProfileInZip(zip) ?? throw new InvalidDataException("Not a 1Password vault (profile.js)");
            var prefix = profile.FullName[..^"profile.js".Length];
            string ReadEntry(ZipArchiveEntry e) => ReadText(e.Open());
            var inFolder = zip.Entries.Where(e => e.FullName.StartsWith(prefix, StringComparison.Ordinal)
                                                  && !e.FullName[prefix.Length..].Contains('/')).ToList();
            var folders = inFolder.FirstOrDefault(e => e.Name.Equals("folders.js", StringComparison.OrdinalIgnoreCase));
            return new VaultFiles(ReadEntry(profile), folders is null ? null : ReadEntry(folders),
                inFolder.Where(e => IsBand(e.Name)).OrderBy(e => e.Name, StringComparer.Ordinal).Select(ReadEntry).ToList());
        }
    }

    private static VaultFiles FromFolder(string folder, Func<Stream, string> read)
    {
        var folders = Path.Combine(folder, "folders.js");
        return new VaultFiles(read(File.OpenRead(Path.Combine(folder, "profile.js"))),
            File.Exists(folders) ? read(File.OpenRead(folders)) : null,
            Directory.EnumerateFiles(folder).Where(f => IsBand(Path.GetFileName(f))).Order(StringComparer.Ordinal)
                .Select(f => read(File.OpenRead(f))).ToList());
    }

    private static bool IsBand(string name) =>
        name.Length == "band_0.js".Length && name.StartsWith("band_", StringComparison.OrdinalIgnoreCase)
        && name.EndsWith(".js", StringComparison.OrdinalIgnoreCase) && Uri.IsHexDigit(name[5]);

    // The "default" profile when there is more than one.
    private static string? FindProfileInFolder(string folder) =>
        Directory.EnumerateFiles(folder, "profile.js", new EnumerationOptions { RecurseSubdirectories = true, MaxRecursionDepth = 3, MatchCasing = MatchCasing.CaseInsensitive })
            .OrderBy(p => Path.GetFileName(Path.GetDirectoryName(p)) == "default" ? 0 : 1).FirstOrDefault();

    private static ZipArchiveEntry? FindProfileInZip(ZipArchive zip) =>
        zip.Entries.Where(e => e.Name.Equals("profile.js", StringComparison.OrdinalIgnoreCase))
            .OrderBy(e => e.FullName.EndsWith("default/profile.js", StringComparison.OrdinalIgnoreCase) ? 0 : 1).FirstOrDefault();

    /// <summary>The JSON object inside <c>var profile={…};</c>, <c>ld({…});</c> or <c>loadFolders({…});</c>.</summary>
    private static JsonObject Object(string text)
    {
        var start = text.IndexOf('{');
        var end = text.LastIndexOf('}');
        if (start < 0 || end < start) throw new InvalidDataException("Not a 1Password vault file");
        return JsonNode.Parse(text[start..(end + 1)]) as JsonObject ?? throw new InvalidDataException("Not a 1Password vault file");
    }

    private static byte[] Bytes(JsonObject o, string name)
    {
        try { return Text(o, name) is { Length: > 0 } s ? Convert.FromBase64String(s) : []; }
        catch (FormatException) { throw new InvalidDataException($"Damaged 1Password field {name}"); }
    }

    private static string Text(JsonObject? o, string name) =>
        o?[name] is JsonValue v && v.GetValueKind() == JsonValueKind.String ? v.GetValue<string>() : "";

    private static JsonElement Record(JsonObject o) => JsonSerializer.SerializeToElement(o);
}
