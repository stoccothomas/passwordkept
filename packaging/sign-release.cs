// Passwordkept - password manager
// Original project by TECH.TEAM Informatica - Stocco Thomas
// SPDX-License-Identifier: GPL-3.0-or-later (with additional terms, see LICENSE-ADDITIONAL-TERMS.md)
//
// Signs SHA256SUMS.txt of a release with the Ed25519 key of the maintainer, so that the program accepts the update
// (see src/Vault.Core/Updates/SelfUpdate.cs). The private key never enters the repository.
//   dotnet run packaging/sign-release.cs -- new-key <key file>        a new key pair; prints the public key
//   dotnet run packaging/sign-release.cs -- sign <key file> <file>   writes <file>.sig (base64)
#:package BouncyCastle.Cryptography@2.7.0
#:property PublishAot=false
using Org.BouncyCastle.Crypto.Parameters;
using Org.BouncyCastle.Crypto.Signers;
using Org.BouncyCastle.Security;

if (args.Length >= 2 && args[0] == "new-key")
{
    if (File.Exists(args[1])) { Console.Error.WriteLine("The key file exists already: not overwritten."); return 1; }
    var priv = new Ed25519PrivateKeyParameters(new SecureRandom());
    Directory.CreateDirectory(Path.GetDirectoryName(Path.GetFullPath(args[1]))!);
    File.WriteAllText(args[1], Convert.ToBase64String(priv.GetEncoded()) + "\n");
    if (!OperatingSystem.IsWindows()) File.SetUnixFileMode(args[1], UnixFileMode.UserRead | UnixFileMode.UserWrite);
    Console.WriteLine(Convert.ToBase64String(priv.GeneratePublicKey().GetEncoded()));
    return 0;
}
if (args.Length >= 3 && args[0] == "sign")
{
    var priv = new Ed25519PrivateKeyParameters(Convert.FromBase64String(File.ReadAllText(args[1]).Trim()));
    var data = File.ReadAllBytes(args[2]);
    var signer = new Ed25519Signer();
    signer.Init(true, priv);
    signer.BlockUpdate(data, 0, data.Length);
    File.WriteAllText(args[2] + ".sig", Convert.ToBase64String(signer.GenerateSignature()) + "\n");
    Console.WriteLine("signed " + Path.GetFileName(args[2]) + ", public key " + Convert.ToBase64String(priv.GeneratePublicKey().GetEncoded()));
    return 0;
}
Console.Error.WriteLine("usage: new-key <key file> | sign <key file> <file>");
return 2;
