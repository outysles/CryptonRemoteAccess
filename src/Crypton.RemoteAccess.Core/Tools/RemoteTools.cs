using System.Net;
using System.Net.Sockets;
using System.Text.RegularExpressions;
using Crypton.RemoteAccess.Core.Model;

namespace Crypton.RemoteAccess.Core.Tools;

/// <summary>Bağlantı alanlarının doğrulanması. Komut satırına giden değerler burada sıkı biçimde süzülür.</summary>
public static partial class ConnectionValidation
{
    // Ana bilgisayar adı / IPv4 / köşeli parantezsiz IPv6 (yalnızca güvenli karakterler)
    [GeneratedRegex(@"^[A-Za-z0-9](?:[A-Za-z0-9\-\.]{0,251}[A-Za-z0-9])?$")]
    private static partial Regex HostName();

    // Kullanıcı adı: harf, rakam, . _ - @ ve DOMAIN\kullanıcı için ters eğik çizgi; '-' ile başlayamaz (seçenek sanılmasın)
    [GeneratedRegex(@"^[\p{L}\p{N}._@\\][\p{L}\p{N}._@\-\\]{0,127}$")]
    private static partial Regex UserName();

    public static bool IsValidHost(string? host)
    {
        if (string.IsNullOrWhiteSpace(host)) return false;
        host = host.Trim();
        if (IPAddress.TryParse(host, out _)) return !host.Contains(' ');
        return host.Length <= 253 && HostName().IsMatch(host);
    }

    public static bool IsValidUser(string? user) => string.IsNullOrEmpty(user) || UserName().IsMatch(user);

    public static bool IsValidPort(int? port) => port is null or (>= 1 and <= 65535);

    /// <summary>Kaydetmeden önce kontrol; hatalı alan adı → mesaj.</summary>
    public static Dictionary<string, string> Validate(RaConnection c)
    {
        var errors = new Dictionary<string, string>();
        if (string.IsNullOrWhiteSpace(c.Name)) errors["Name"] = "Bağlantı adı zorunludur.";
        else if (c.Name.Length > 200) errors["Name"] = "Bağlantı adı çok uzun.";
        if (string.IsNullOrWhiteSpace(c.Host)) errors["Host"] = "Sunucu adresi zorunludur.";
        else if (!IsValidHost(c.Host)) errors["Host"] = "Geçersiz sunucu adresi (yalnızca alan adı veya IP; boşluk ve özel karakter olamaz).";
        if (!IsValidPort(c.Port)) errors["Port"] = "Port 1-65535 arasında olmalı.";
        if (!IsValidUser(c.Username)) errors["Username"] = "Kullanıcı adında geçersiz karakter var.";
        if (c.Protocol == RemoteProtocol.Ssh && !string.IsNullOrWhiteSpace(c.SshKeyPath) && !File.Exists(c.SshKeyPath))
            errors["SshKeyPath"] = "Anahtar dosyası bulunamadı.";
        return errors;
    }
}

/// <summary>Windows'un yerleşik OpenSSH istemcisi için argümanlar (kabuk kullanılmaz, argümanlar tek tek verilir).</summary>
public static class SshCommand
{
    public static string? FindSshExe()
    {
        var sys = Environment.GetFolderPath(Environment.SpecialFolder.System);
        var p = Path.Combine(sys, "OpenSSH", "ssh.exe");
        return File.Exists(p) ? p : null;
    }

    public static List<string> BuildArguments(RaConnection c)
    {
        if (!ConnectionValidation.IsValidHost(c.Host)) throw new ArgumentException("Geçersiz sunucu adresi.");
        if (!ConnectionValidation.IsValidUser(c.Username)) throw new ArgumentException("Geçersiz kullanıcı adı.");
        var args = new List<string> { "-p", c.EffectivePort.ToString() };
        if (!string.IsNullOrWhiteSpace(c.SshKeyPath))
        {
            args.Add("-i");
            args.Add(Path.GetFullPath(c.SshKeyPath));
        }
        // "--" sonrası seçenek olarak yorumlanmaz; sunucu adresi '-' ile başlayamaz (doğrulamada da engelli).
        args.Add("--");
        args.Add(string.IsNullOrEmpty(c.Username) ? c.Host.Trim() : $"{c.Username}@{c.Host.Trim()}");
        return args;
    }
}

public static class PortProbe
{
    /// <summary>TCP bağlantısı kurulabiliyor mu (sunucuya veri gönderilmez).</summary>
    public static async Task<(bool ok, string message)> CheckAsync(string host, int port, TimeSpan timeout)
    {
        using var tcp = new TcpClient();
        using var cts = new CancellationTokenSource(timeout);
        try
        {
            await tcp.ConnectAsync(host, port, cts.Token).ConfigureAwait(false);
            return (true, $"{host}:{port} erişilebilir.");
        }
        catch (OperationCanceledException)
        {
            return (false, $"{host}:{port} zaman aşımı (yanıt yok).");
        }
        catch (SocketException ex)
        {
            return (false, ex.SocketErrorCode switch
            {
                SocketError.ConnectionRefused => $"{host}:{port} bağlantıyı reddetti (port kapalı).",
                SocketError.HostNotFound or SocketError.NoData => $"{host} adı çözümlenemedi.",
                _ => $"{host}:{port} erişilemedi ({ex.SocketErrorCode}).",
            });
        }
    }
}

/// <summary>Pano erişimi soyutlaması.</summary>
public interface IClipboardBackend
{
    uint SequenceNumber { get; }
    void SetSensitiveText(string text);
    void Clear();
}

/// <summary>Kopyalanan parolayı süre dolunca, pano hâlâ bizim içeriğimizi taşıyorsa temizler.</summary>
public sealed class ClipboardGuard : IDisposable
{
    private readonly IClipboardBackend _backend;
    private readonly Action<Action> _dispatch;
    private uint? _ownedSequence;
    private Timer? _timer;
    private readonly object _gate = new();

    public ClipboardGuard(IClipboardBackend backend, Action<Action>? dispatch = null)
    {
        _backend = backend;
        _dispatch = dispatch ?? (a => a());
    }

    public void CopySensitive(string text, TimeSpan clearAfter)
    {
        lock (_gate)
        {
            _backend.SetSensitiveText(text);
            _ownedSequence = _backend.SequenceNumber;
            _timer?.Dispose();
            _timer = new Timer(_ => _dispatch(ClearIfOwned), null, clearAfter, Timeout.InfiniteTimeSpan);
        }
    }

    public void ClearIfOwned()
    {
        lock (_gate)
        {
            if (_ownedSequence is uint seq && _backend.SequenceNumber == seq)
            {
                try { _backend.Clear(); } catch { }
            }
            _ownedSequence = null;
            _timer?.Dispose();
            _timer = null;
        }
    }

    public void Dispose() => ClearIfOwned();
}
