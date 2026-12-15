using System.Security.Cryptography;
using System.Text;
using Crypton.RemoteAccess.Core.Crypto;
using Crypton.RemoteAccess.Core.Model;
using Crypton.RemoteAccess.Core.Tools;
using Org.BouncyCastle.Crypto.Engines;
using Org.BouncyCastle.Crypto.Generators;
using Org.BouncyCastle.Crypto.Modes;
using Org.BouncyCastle.Crypto.Parameters;
using Org.BouncyCastle.Crypto;

namespace Crypton.RemoteAccess.Tests;

public class CredentialTests
{
    private static (RaData d, RaFolder top, RaFolder mid, RaFolder blocked, RaFolder underBlocked) Tree()
    {
        var d = new RaData();
        var top = new RaFolder { Name = "Şirket", Username = "ortak.kullanici", Password = "Ortak-Ornek-1", Domain = "ORNEK", ApplyCredentialsToChildren = true };
        var mid = new RaFolder { Name = "Sunucular", ParentId = top.Id };
        var blocked = new RaFolder { Name = "Müşteri", ParentId = top.Id, UseOwnCredentials = true };
        var underBlocked = new RaFolder { Name = "Alt", ParentId = blocked.Id };
        d.Folders.AddRange(new[] { top, mid, blocked, underBlocked });
        return (d, top, mid, blocked, underBlocked);
    }

    [Fact]
    public void ChildrenInheritFromTopFolder()
    {
        var (d, top, mid, _, _) = Tree();
        var c = new RaConnection { FolderId = mid.Id, Username = "kendi", Password = "kendi-pw" };
        var e = CredentialResolver.Resolve(d, c);
        Assert.Equal("ortak.kullanici", e.Username);
        Assert.Equal("Ortak-Ornek-1", e.Password);
        Assert.Equal("ORNEK", e.Domain);
        Assert.Same(top, e.Source);
    }

    [Fact]
    public void BlockingFolder_AndEverythingInside_UseOwnCredentials()
    {
        var (d, _, _, blocked, underBlocked) = Tree();
        var c1 = new RaConnection { FolderId = blocked.Id, Username = "musteri1", Password = "m1" };
        var c2 = new RaConnection { FolderId = underBlocked.Id, Username = "musteri2", Password = "m2" };
        Assert.Equal("musteri1", CredentialResolver.Resolve(d, c1).Username);
        Assert.False(CredentialResolver.Resolve(d, c1).Inherited);
        Assert.Equal("musteri2", CredentialResolver.Resolve(d, c2).Username);
    }

    [Fact]
    public void BlockingFolderWithOwnApply_ProvidesToItsChildren()
    {
        var (d, _, _, blocked, underBlocked) = Tree();
        blocked.Username = "musteri.ortak"; blocked.Password = "mo"; blocked.ApplyCredentialsToChildren = true;
        var c = new RaConnection { FolderId = underBlocked.Id };
        Assert.Equal("musteri.ortak", CredentialResolver.Resolve(d, c).Username);
    }

    [Fact]
    public void ConnectionOptOut_And_NoProvider()
    {
        var (d, _, mid, _, _) = Tree();
        var own = new RaConnection { FolderId = mid.Id, Username = "ozel", UseOwnCredentials = true };
        Assert.Equal("ozel", CredentialResolver.Resolve(d, own).Username);
        var root = new RaConnection { FolderId = null, Username = "kok" };
        Assert.Equal("kok", CredentialResolver.Resolve(d, root).Username);
    }
}

public class TreeOpsTests
{
    [Fact]
    public void MoveConnection_IntoFolder_AndReorder()
    {
        var d = new RaData();
        var f = new RaFolder { Name = "F" };
        d.Folders.Add(f);
        var a = new RaConnection { Name = "A" };
        var b = new RaConnection { Name = "B", FolderId = f.Id };
        var c = new RaConnection { Name = "C", FolderId = f.Id, SortOrder = 1 };
        d.Connections.AddRange(new[] { a, b, c });
        TreeOps.MoveConnection(d, a.Id, f.Id);
        Assert.Equal(f.Id, a.FolderId);
        Assert.Equal(new[] { "B", "C", "A" }, d.Connections.Where(x => x.FolderId == f.Id).OrderBy(x => x.SortOrder).Select(x => x.Name));
        TreeOps.MoveConnection(d, a.Id, null, b.Id, DropPosition.Before);
        Assert.Equal(new[] { "A", "B", "C" }, d.Connections.Where(x => x.FolderId == f.Id).OrderBy(x => x.SortOrder).Select(x => x.Name));
        TreeOps.MoveConnection(d, a.Id, null);
        Assert.Null(a.FolderId);
    }

    [Fact]
    public void MoveFolder_ReorderAndNest_NoCycles()
    {
        var d = new RaData();
        var x = new RaFolder { Name = "X", SortOrder = 0 };
        var y = new RaFolder { Name = "Y", SortOrder = 1 };
        var z = new RaFolder { Name = "Z", SortOrder = 2 };
        d.Folders.AddRange(new[] { x, y, z });
        TreeOps.MoveFolder(d, z.Id, x.Id, DropPosition.Before);
        Assert.Equal(new[] { "Z", "X", "Y" }, d.Folders.Where(f => f.ParentId == null).OrderBy(f => f.SortOrder).Select(f => f.Name));
        TreeOps.MoveFolder(d, z.Id, y.Id, DropPosition.After);
        Assert.Equal(new[] { "X", "Y", "Z" }, d.Folders.Where(f => f.ParentId == null).OrderBy(f => f.SortOrder).Select(f => f.Name));
        TreeOps.MoveFolder(d, y.Id, x.Id, DropPosition.Inside);
        Assert.Equal(x.Id, y.ParentId);
        Assert.Throws<CryptonException>(() => TreeOps.MoveFolder(d, x.Id, y.Id, DropPosition.Inside));
        Assert.Equal(x.Id, y.ParentId); // döngü reddedildi, yapı bozulmadı
        TreeOps.MoveFolder(d, y.Id, null, DropPosition.Inside);
        Assert.Null(y.ParentId);
    }
}

public class MRemoteNgImportTests
{
    // mRemoteNG AeadCryptographyProvider ile aynı şema: salt(16) | nonce(16) | GCM(şifreli+etiket), AAD = salt, PBKDF2-HMAC-SHA1.
    private static string EncryptGcm(string plain, string password, int iterations)
    {
        var salt = RandomNumberGenerator.GetBytes(16);
        var nonce = RandomNumberGenerator.GetBytes(16);
        var gen = new Pkcs5S2ParametersGenerator();
        gen.Init(PbeParametersGenerator.Pkcs5PasswordToBytes(password.ToCharArray()), salt, iterations);
        var key = (KeyParameter)gen.GenerateDerivedMacParameters(256);
        var cipher = new GcmBlockCipher(new AesEngine());
        cipher.Init(true, new AeadParameters(key, 128, nonce, salt));
        var input = Encoding.UTF8.GetBytes(plain);
        var output = new byte[cipher.GetOutputSize(input.Length)];
        var len = cipher.ProcessBytes(input, 0, input.Length, output, 0);
        len += cipher.DoFinal(output, len);
        return Convert.ToBase64String(salt.Concat(nonce).Concat(output.Take(len)).ToArray());
    }

    // Eski sürümler (ConfVersion < 2.6): AES-CBC, anahtar = MD5(parola), IV = ilk 16 bayt.
    private static string EncryptLegacy(string plain, string password)
    {
        using var aes = Aes.Create();
        aes.Key = MD5.HashData(Encoding.UTF8.GetBytes(password));
        var iv = RandomNumberGenerator.GetBytes(16);
        var ct = aes.EncryptCbc(Encoding.UTF8.GetBytes(plain), iv, PaddingMode.PKCS7);
        return Convert.ToBase64String(iv.Concat(ct).ToArray());
    }

    private static string SampleXml(Func<string, string> enc, bool gcm, string protectedText)
    {
        var header = gcm
            ? $"EncryptionEngine=\"AES\" BlockCipherMode=\"GCM\" KdfIterations=\"1000\" FullFileEncryption=\"false\" Protected=\"{enc(protectedText)}\" ConfVersion=\"2.6\""
            : $"Protected=\"{enc(protectedText)}\" ConfVersion=\"2.5\"";
        return $"""
        <?xml version="1.0" encoding="utf-8"?>
        <Connections Name="Connections" Export="false" {header}>
          <Node Name="Şirket" Type="Container" Expanded="True" Username="ortak.kullanici" Domain="ORNEK" Password="{enc("Ortak-Örnek-1")}" InheritUsername="False" InheritPassword="False">
            <Node Name="Sunucular" Type="Container" Username="" Password="" InheritUsername="True" InheritPassword="True">
              <Node Name="DC01" Type="Connection" Protocol="RDP" Hostname="dc01.ornek.local" Port="3389" Username="" Password="" InheritUsername="True" InheritPassword="True" RedirectDiskDrives="True" UseConsoleSession="True" Colors="Colors16Bit" Descr="Çok satırlı
        açıklama"/>
              <Node Name="Linux Web" Type="Connection" Protocol="SSH2" Hostname="10.0.0.20" Port="2222" Username="root" Password="{enc("Kok-Örnek-2")}" InheritUsername="False" InheritPassword="False"/>
            </Node>
            <Node Name="VNC Makinesi" Type="Connection" Protocol="VNC" Hostname="10.0.0.30" Port="5900"/>
          </Node>
          <Node Name="Kök RDP" Type="Connection" Protocol="RDP" Hostname="kok.ornek.local" Port="3390" Username="yonetici" Password="{enc("Yonetici-Örnek-3")}" InheritUsername="False" InheritPassword="False"/>
        </Connections>
        """;
    }

    private static void AssertSample(MRemoteNgImportResult r)
    {
        Assert.Equal(2, r.Folders.Count);
        Assert.Equal(3, r.Connections.Count);
        Assert.Equal(1, r.Skipped);
        Assert.Contains(r.Warnings, w => w.Contains("VNC"));

        var sirket = r.Folders.Single(f => f.Name == "Şirket");
        Assert.True(sirket.ApplyCredentialsToChildren);
        Assert.Equal("Ortak-Örnek-1", sirket.Password);
        var sunucular = r.Folders.Single(f => f.Name == "Sunucular");
        Assert.Equal(sirket.Id, sunucular.ParentId);
        Assert.False(sunucular.ApplyCredentialsToChildren);

        var dc = r.Connections.Single(c => c.Name == "DC01");
        Assert.Equal(sunucular.Id, dc.FolderId);
        Assert.False(dc.UseOwnCredentials);
        Assert.Null(dc.Port);
        Assert.True(dc.RdpRedirectDrives);
        Assert.True(dc.RdpAdminSession);
        Assert.Equal(16, dc.RdpColorDepth);
        Assert.Contains("açıklama", dc.Notes);

        var data = new RaData();
        data.Folders.AddRange(r.Folders);
        data.Connections.AddRange(r.Connections);
        Assert.Equal("ortak.kullanici", CredentialResolver.Resolve(data, dc).Username);

        var ssh = r.Connections.Single(c => c.Name == "Linux Web");
        Assert.Equal(RemoteProtocol.Ssh, ssh.Protocol);
        Assert.Equal(2222, ssh.Port);
        Assert.True(ssh.UseOwnCredentials);
        Assert.Equal("Kok-Örnek-2", ssh.Password);

        var root = r.Connections.Single(c => c.Name == "Kök RDP");
        Assert.Null(root.FolderId);
        Assert.Equal("Yonetici-Örnek-3", root.Password);
    }

    [Fact]
    public void Gcm_DefaultPassword_ImportsTreeCredentialsAndOptions()
    {
        var xml = SampleXml(p => EncryptGcm(p, "mR3m", 1000), gcm: true, "ThisIsNotProtected");
        AssertSample(MRemoteNgImporter.Parse(xml, null));
    }

    [Fact]
    public void Gcm_CustomMasterPassword_RequiresPassword()
    {
        var xml = SampleXml(p => EncryptGcm(p, "Ozel-mRemote-Parola", 1000), gcm: true, "ThisIsProtected");
        Assert.Throws<MRemoteNgPasswordException>(() => MRemoteNgImporter.Parse(xml, null));
        Assert.Throws<MRemoteNgPasswordException>(() => MRemoteNgImporter.Parse(xml, "yanlis"));
        AssertSample(MRemoteNgImporter.Parse(xml, "Ozel-mRemote-Parola"));
    }

    [Fact]
    public void Legacy_Cbc_Format()
    {
        var xml = SampleXml(p => EncryptLegacy(p, "mR3m"), gcm: false, "ThisIsNotProtected");
        AssertSample(MRemoteNgImporter.Parse(xml, null));
    }

    [Fact]
    public void FullFileEncryption()
    {
        string Enc(string p) => EncryptGcm(p, "mR3m", 1000);
        var inner = """<Node Name="Tek" Type="Connection" Protocol="RDP" Hostname="tek.ornek.local" Username="u" Password="" InheritUsername="False" InheritPassword="False"/>""";
        var xml = $"""<Connections Name="Connections" EncryptionEngine="AES" BlockCipherMode="GCM" KdfIterations="1000" FullFileEncryption="true" Protected="{Enc("ThisIsNotProtected")}" ConfVersion="2.6">{Enc(inner)}</Connections>""";
        var r = MRemoteNgImporter.Parse(xml, null);
        Assert.Equal("tek.ornek.local", r.Connections.Single().Host);
    }

    [Fact]
    public void Xxe_And_WrongFile_Rejected()
    {
        var xxe = """<?xml version="1.0"?><!DOCTYPE Connections [<!ENTITY x SYSTEM "file:///c:/windows/win.ini">]><Connections>&x;</Connections>""";
        Assert.Throws<CryptonException>(() => MRemoteNgImporter.Parse(xxe, null));
        Assert.Throws<CryptonException>(() => MRemoteNgImporter.Parse("<KeePassFile/>", null));
    }
}

public class ConnectionsPackTests
{
    private static RaData Sample()
    {
        var d = new RaData();
        var root = new RaFolder
        {
            Name = "Şirket",
            Username = "ortak",
            Password = "Gizli-1",
            Domain = "ORNEK",
            ApplyCredentialsToChildren = true,
        };
        var sub = new RaFolder { Name = "DC", ParentId = root.Id, SortOrder = 0 };
        d.Folders.Add(root);
        d.Folders.Add(sub);
        d.Connections.Add(new RaConnection
        {
            Name = "DC01",
            FolderId = sub.Id,
            Protocol = RemoteProtocol.Rdp,
            Host = "dc01.ornek.local",
            Username = "",
            Password = "",
            RdpRedirectDrives = true,
            RdpAdminSession = true,
            RdpColorDepth = 16,
        });
        d.Connections.Add(new RaConnection
        {
            Name = "Linux",
            FolderId = root.Id,
            Protocol = RemoteProtocol.Ssh,
            Host = "10.0.0.20",
            Port = 2222,
            Username = "root",
            Password = "Kok-2",
            UseOwnCredentials = true,
            SortOrder = 1,
        });
        return d;
    }

    [Fact]
    public void RoundTrip_PreservesTreeCredentialsAndRdp()
    {
        var src = Sample();
        var pw = Encoding.UTF8.GetBytes("Paket-Parola-42");
        var kdf = Crypton.RemoteAccess.Core.Crypto.KdfParameters.TestFast;
        var bytes = ConnectionsPack.Export(src, pw, kdf);
        Assert.True(bytes.AsSpan()[..8].SequenceEqual("CRYPCON1"u8));

        var imported = ConnectionsPack.Import(bytes, pw).Data;
        Assert.Equal(2, imported.Folders.Count);
        Assert.Equal(2, imported.Connections.Count);

        var sirket = imported.Folders.Single(f => f.Name == "Şirket");
        Assert.Equal("Gizli-1", sirket.Password);
        Assert.True(sirket.ApplyCredentialsToChildren);
        var dc = imported.Folders.Single(f => f.Name == "DC");
        Assert.Equal(sirket.Id, dc.ParentId);

        var dc01 = imported.Connections.Single(c => c.Name == "DC01");
        Assert.Equal(dc.Id, dc01.FolderId);
        Assert.True(dc01.RdpRedirectDrives);
        Assert.True(dc01.RdpAdminSession);
        Assert.Equal(16, dc01.RdpColorDepth);

        var ssh = imported.Connections.Single(c => c.Name == "Linux");
        Assert.Equal(RemoteProtocol.Ssh, ssh.Protocol);
        Assert.Equal(2222, ssh.Port);
        Assert.Equal("Kok-2", ssh.Password);
        Assert.True(ssh.UseOwnCredentials);
    }

    [Fact]
    public void WrongPassword_Rejected()
    {
        var bytes = ConnectionsPack.Export(Sample(), "dogru"u8, Crypton.RemoteAccess.Core.Crypto.KdfParameters.TestFast);
        Assert.Throws<WrongPasswordException>(() => ConnectionsPack.Import(bytes, "yanlis"u8));
    }

    [Fact]
    public void ApplyImport_NewRoot_KeepsExisting()
    {
        var target = Sample();
        var existingFolders = target.Folders.Count;
        var pack = ConnectionsPack.Import(
            ConnectionsPack.Export(Sample(), "pw"u8, Crypton.RemoteAccess.Core.Crypto.KdfParameters.TestFast),
            "pw"u8).Data;
        var packFolderCount = pack.Folders.Count;
        ConnectionsPack.ApplyImport(target, pack, ConnectionsPack.ImportMode.NewRootFolder, "İçe aktarım (test)");
        Assert.Equal(existingFolders + 1 + packFolderCount, target.Folders.Count);
        Assert.Contains(target.Folders, f => f.Name == "İçe aktarım (test)" && f.ParentId == null);
    }

    [Fact]
    public void ApplyImport_Replace_ClearsExisting()
    {
        var target = Sample();
        target.Connections.Add(new RaConnection { Name = "Eski", Host = "eski.local" });
        var pack = ConnectionsPack.Import(
            ConnectionsPack.Export(Sample(), "pw"u8, Crypton.RemoteAccess.Core.Crypto.KdfParameters.TestFast),
            "pw"u8).Data;
        var expectedFolders = pack.Folders.Count;
        var expectedConns = pack.Connections.Count;
        ConnectionsPack.ApplyImport(target, pack, ConnectionsPack.ImportMode.Replace);
        Assert.Equal(expectedFolders, target.Folders.Count);
        Assert.Equal(expectedConns, target.Connections.Count);
        Assert.DoesNotContain(target.Connections, c => c.Name == "Eski");
    }

    [Fact]
    public void NotAVaultFile()
    {
        Assert.Throws<VaultFormatException>(() => ConnectionsPack.Import("CRYPTRA1"u8.ToArray().Concat(new byte[100]).ToArray(), "x"u8));
    }
}
