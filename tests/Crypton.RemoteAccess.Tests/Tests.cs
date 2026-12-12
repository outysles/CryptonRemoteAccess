using System.Runtime.InteropServices;
using System.Text;
using Crypton.RemoteAccess.App.Sessions;
using Crypton.RemoteAccess.Core.Crypto;
using Crypton.RemoteAccess.Core.Model;
using Crypton.RemoteAccess.Core.Store;
using Crypton.RemoteAccess.Core.Tools;

namespace Crypton.RemoteAccess.Tests;

public sealed class TempDir : IDisposable
{
    public string Path { get; } = System.IO.Path.Combine(System.IO.Path.GetTempPath(), "cra-test-" + Guid.NewGuid().ToString("N"));
    public TempDir() => Directory.CreateDirectory(Path);
    public string File(string n) => System.IO.Path.Combine(Path, n);
    public void Dispose() { try { Directory.Delete(Path, true); } catch { } }
}

public class StoreTests
{
    private const string Master = "Örnek-AnaParola-Test-2026!";
    private static byte[] Pw(string s) => Encoding.UTF8.GetBytes(s);

    private static async Task<RaStore> NewStoreWithSample(string path)
    {
        var s = RaStore.Create(path, Pw(Master), KdfParameters.TestFast);
        await s.MutateAsync(d =>
        {
            var f = new RaFolder { Name = "GizliMüşteriKlasörü" };
            d.Folders.Add(f);
            d.Connections.Add(new RaConnection
            {
                FolderId = f.Id, Name = "ÖrnekSunucuAdı", Host = "ornek-sunucu.example", Username = "ornek.yonetici",
                Password = "ÖrnekRdpParola-Zx9!", Domain = "ORNEKDOMAIN",
            });
        });
        return s;
    }

    [Fact]
    public async Task CorrectPasswordOpens_WrongRejected_NoPlaintextOnDisk()
    {
        using var dir = new TempDir();
        var path = dir.File("c.cra");
        (await NewStoreWithSample(path)).Dispose();
        using (var s = RaStore.Open(path, Pw(Master)))
            Assert.Equal("ÖrnekRdpParola-Zx9!", s.Data.Connections.Single().Password);
        Assert.Throws<WrongPasswordException>(() => RaStore.Open(path, Pw("yanlis-parola")));
        var bytes = File.ReadAllBytes(path);
        foreach (var secret in new[] { "ÖrnekRdpParola-Zx9!", "ornek-sunucu.example", "GizliMüşteriKlasörü", "ornek.yonetici", "ÖrnekSunucuAdı", "ORNEKDOMAIN" })
        {
            Assert.True(bytes.AsSpan().IndexOf(Encoding.UTF8.GetBytes(secret)) < 0, secret);
            Assert.True(bytes.AsSpan().IndexOf(Encoding.Unicode.GetBytes(secret)) < 0, secret);
        }
    }

    [Fact]
    public async Task TamperedFile_IsRejected()
    {
        using var dir = new TempDir();
        var path = dir.File("c.cra");
        (await NewStoreWithSample(path)).Dispose();
        var b = File.ReadAllBytes(path);
        b[^5] ^= 1;
        File.WriteAllBytes(path, b);
        Assert.Throws<VaultIntegrityException>(() => RaStore.Open(path, Pw(Master)));
    }

    [Fact]
    public async Task PasswordManagerVaultFile_IsNotAccepted()
    {
        using var dir = new TempDir();
        var path = dir.File("c.cra");
        (await NewStoreWithSample(path)).Dispose();
        var b = File.ReadAllBytes(path);
        Encoding.ASCII.GetBytes("CRYPTNV1").CopyTo(b, 0); // Password Manager imzası
        File.WriteAllBytes(path, b);
        Assert.Throws<VaultFormatException>(() => RaStore.Open(path, Pw(Master)));
    }

    [Fact]
    public async Task ChangePassword_OldRejected_NewWorks()
    {
        using var dir = new TempDir();
        var path = dir.File("c.cra");
        using (var s = await NewStoreWithSample(path))
        {
            await Assert.ThrowsAsync<WrongPasswordException>(() => s.ChangePasswordAsync(Pw("yanlis"), Pw("Yeni-Parola-Örnek-42"), KdfParameters.TestFast));
            await s.ChangePasswordAsync(Pw(Master), Pw("Yeni-Parola-Örnek-42"), KdfParameters.TestFast);
            await s.MutateAsync(d => d.Connections[0].Name = "Güncellendi");
        }
        Assert.Throws<WrongPasswordException>(() => RaStore.Open(path, Pw(Master)));
        using var s2 = RaStore.Open(path, Pw("Yeni-Parola-Örnek-42"));
        Assert.Equal("Güncellendi", s2.Data.Connections[0].Name);
    }

    [Fact]
    public async Task FailedMutation_LeavesDiskAndMemoryUnchanged()
    {
        using var dir = new TempDir();
        var path = dir.File("c.cra");
        using var s = await NewStoreWithSample(path);
        var before = File.ReadAllBytes(path);
        await Assert.ThrowsAsync<InvalidOperationException>(() => s.MutateAsync(d =>
        {
            d.Connections.Clear();
            throw new InvalidOperationException("benzetim");
        }));
        Assert.Equal(before, File.ReadAllBytes(path));
        Assert.Single(s.Data.Connections);
    }
}

public class ValidationTests
{
    [Theory]
    [InlineData("sunucu.example.com", true)]
    [InlineData("10.0.0.5", true)]
    [InlineData("fe80::1", true)]
    [InlineData("srv-01", true)]
    [InlineData("", false)]
    [InlineData("-oProxyCommand=calc", false)]
    [InlineData("host;calc", false)]
    [InlineData("host & calc", false)]
    [InlineData("host\ncalc", false)]
    [InlineData("a b", false)]
    [InlineData("user@host", false)]
    public void Host(string host, bool ok) => Assert.Equal(ok, ConnectionValidation.IsValidHost(host));

    [Theory]
    [InlineData("root", true)]
    [InlineData("DOMAIN\\yönetici", true)]
    [InlineData("ad.soyad@firma.com", true)]
    [InlineData("-oProxyCommand=calc", false)]
    [InlineData("-root", false)]
    [InlineData("ad-soyad", true)]
    [InlineData("a b", false)]
    [InlineData("root;calc", false)]
    [InlineData("x\"y", false)]
    public void User(string user, bool ok) => Assert.Equal(ok, ConnectionValidation.IsValidUser(user));

    [Fact]
    public void SshArguments_AreSeparateAndOptionInjectionSafe()
    {
        var c = new RaConnection { Protocol = RemoteProtocol.Ssh, Host = "sunucu.example", Username = "yonetici", Port = 2222 };
        var args = SshCommand.BuildArguments(c);
        // Argümanlar ayrı ayrı verilir (kabuk yok); "--" sonrası seçenek olarak yorumlanmaz.
        Assert.Equal(new[] { "-p", "2222", "--", "yonetici@sunucu.example" }, args);
        Assert.Throws<ArgumentException>(() => SshCommand.BuildArguments(new RaConnection { Host = "-oProxyCommand=calc" }));
        Assert.Throws<ArgumentException>(() => SshCommand.BuildArguments(new RaConnection { Host = "h", Username = "-oProxyCommand=calc" }));
        Assert.Throws<ArgumentException>(() => SshCommand.BuildArguments(new RaConnection { Host = "h", Username = "a;b" }));
    }

    [Fact]
    public void DefaultPorts()
    {
        Assert.Equal(3389, new RaConnection { Protocol = RemoteProtocol.Rdp }.EffectivePort);
        Assert.Equal(22, new RaConnection { Protocol = RemoteProtocol.Ssh }.EffectivePort);
        Assert.Equal(2200, new RaConnection { Protocol = RemoteProtocol.Ssh, Port = 2200 }.EffectivePort);
    }

    [Fact]
    public async Task PortProbe_ClosedPortReported()
    {
        var l = new System.Net.Sockets.TcpListener(System.Net.IPAddress.Loopback, 0);
        l.Start();
        var port = ((System.Net.IPEndPoint)l.LocalEndpoint).Port;
        var (ok, _) = await PortProbe.CheckAsync("127.0.0.1", port, TimeSpan.FromSeconds(3));
        Assert.True(ok);
        l.Stop();
        var (ok2, msg) = await PortProbe.CheckAsync("127.0.0.1", port, TimeSpan.FromSeconds(3));
        Assert.False(ok2);
        Assert.Contains("reddetti", msg);
    }
}

public class RdpInteropTests
{
    private static void Sta(Action a)
    {
        Exception? failure = null;
        var t = new Thread(() => { try { a(); } catch (Exception ex) { failure = ex; } });
        t.SetApartmentState(ApartmentState.STA);
        t.Start();
        t.Join();
        if (failure != null) throw new Exception("STA testi başarısız", failure);
    }

    /// <summary>
    /// Gerçek mstscax denetimi oluşturulur; betiklenemeyen arayüzün vtable sırası
    /// EnableCredSspSupport / PromptForCredentials yaz-oku turlarıyla doğrulanır. Bağlantı kurulmaz.
    /// </summary>
    [Fact]
    public void RdpControl_Instantiates_AndNonScriptableVtableIsCorrect()
    {
        Assert.True(RdpAxHost.IsAvailable(out _), "mstscax.dll bulunamadı");
        Sta(() =>
        {
            using var form = new System.Windows.Forms.Form
            {
                Width = 800, Height = 600, ShowInTaskbar = false,
                StartPosition = System.Windows.Forms.FormStartPosition.Manual, Location = new System.Drawing.Point(-3000, -3000),
            };
            using var ax = new RdpAxHost { Dock = System.Windows.Forms.DockStyle.Fill };
            form.Controls.Add(ax);
            form.Show();
            System.Windows.Forms.Application.DoEvents();
            var ocx = ax.Ocx;
            Assert.NotNull(ocx);
            dynamic d = ocx!;
            d.Server = "ornek.example";
            Assert.Equal("ornek.example", (string)d.Server);
            d.AdvancedSettings2.RDPPort = 3390;
            Assert.Equal(3390, (int)d.AdvancedSettings2.RDPPort);

            var ns = (IMsRdpClientNonScriptable3)ocx!;
            ns.set_EnableCredSspSupport(true);
            Assert.True(ns.get_EnableCredSspSupport());
            ns.set_EnableCredSspSupport(false);
            Assert.False(ns.get_EnableCredSspSupport());
            ns.set_PromptForCredentials(false);
            Assert.False(ns.get_PromptForCredentials());
            ns.set_PromptForCredentials(true);
            Assert.True(ns.get_PromptForCredentials());
            ns.set_NegotiateSecurityLayer(true);
            Assert.True(ns.get_NegotiateSecurityLayer());
            // Parola yalnızca yazılabilir; çağrının hatasız tamamlanması yeterli.
            ((IMsTscNonScriptable)ocx!).set_ClearTextPassword("ornek-test-parola");
            Assert.Equal(0, (int)(short)d.Connected);
        });
    }
}
