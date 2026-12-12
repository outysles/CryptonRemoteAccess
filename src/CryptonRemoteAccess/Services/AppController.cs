using System.Security;
using System.Text.Json;
using System.Windows.Input;
using System.Windows.Threading;
using Crypton.RemoteAccess.App.Mvvm;
using Crypton.RemoteAccess.Core.Crypto;
using Crypton.RemoteAccess.Core.Model;
using Crypton.RemoteAccess.Core.Security;
using Crypton.RemoteAccess.Core.Store;
using Crypton.RemoteAccess.Core.Tools;
using Microsoft.Win32;

namespace Crypton.RemoteAccess.App.Services;

/// <summary>Hassas veri içermeyen ayarlar.</summary>
public sealed class RaSettings
{
    public int InactivityLockMinutes { get; set; } = 15;
    public int ClipboardClearSeconds { get; set; } = 20;
    /// <summary>Kapalıyken kilitlenince açık oturumlar gizlenir ama bağlı kalır.</summary>
    public bool DisconnectOnLock { get; set; }

    public RaSettings Normalize()
    {
        InactivityLockMinutes = Math.Clamp(InactivityLockMinutes, 1, 480);
        ClipboardClearSeconds = Math.Clamp(ClipboardClearSeconds, 5, 300);
        return this;
    }
}

/// <summary>Uygulama durumu: kasa, kilitleme kuralları, pano.</summary>
public sealed class AppController : ObservableObject
{
    private readonly Dispatcher _ui;
    private readonly RateLimiter _unlockLimiter = new(5, TimeSpan.FromMinutes(5), TimeSpan.FromSeconds(30));
    private readonly DispatcherTimer _inactivityTimer;
    private long _lastActivityTicks = Environment.TickCount64;
    private volatile RaStore? _store;

    public string DataDir { get; }
    public string StoreFile => Path.Combine(DataDir, "connections.cra");
    public string SettingsFile => Path.Combine(DataDir, "settings.json");
    public RaSettings Settings { get; }
    public SecurityLog Log { get; }
    public ClipboardGuard Clipboard { get; }
    public RaStore? Store => _store;
    public bool IsUnlocked => _store != null;
    public bool StoreExists => File.Exists(StoreFile);

    public event Action<string?>? Locked;
    public event Action? Unlocked;

    public AppController(Dispatcher ui)
    {
        _ui = ui;
        var overrideDir = Environment.GetEnvironmentVariable("CRYPTON_RA_DATA_DIR");
        DataDir = string.IsNullOrWhiteSpace(overrideDir)
            ? Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ApplicationData), "CryptonRemoteAccess")
            : overrideDir;
        Directory.CreateDirectory(DataDir);
        Settings = LoadSettings();
        Log = new SecurityLog(Path.Combine(DataDir, "security.log"));
        Clipboard = new ClipboardGuard(new WpfClipboardBackend(), a => _ui.BeginInvoke(a));

        // Gömülü RDP penceresindeki giriş WPF'e uğramadığı için sistem geneli boşta kalma süresi kullanılır.
        _inactivityTimer = new DispatcherTimer(TimeSpan.FromSeconds(5), DispatcherPriority.Background, (_, _) =>
        {
            if (!IsUnlocked) return;
            if (SystemIdleMilliseconds() > Settings.InactivityLockMinutes * 60_000L) Lock("Hareketsizlik nedeniyle kilitlendi.");
        }, _ui);
        _inactivityTimer.Start();
        SystemEvents.SessionSwitch += OnSessionSwitch;
        SystemEvents.PowerModeChanged += OnPowerModeChanged;
    }

    public void Touch() => Interlocked.Exchange(ref _lastActivityTicks, Environment.TickCount64);

    [System.Runtime.InteropServices.StructLayout(System.Runtime.InteropServices.LayoutKind.Sequential)]
    private struct LASTINPUTINFO { public uint cbSize; public uint dwTime; }

    [System.Runtime.InteropServices.DllImport("user32.dll")]
    private static extern bool GetLastInputInfo(ref LASTINPUTINFO plii);

    /// <summary>Windows oturumunda son klavye/fare girişinden bu yana geçen süre.</summary>
    private static long SystemIdleMilliseconds()
    {
        var info = new LASTINPUTINFO { cbSize = (uint)System.Runtime.InteropServices.Marshal.SizeOf<LASTINPUTINFO>() };
        if (!GetLastInputInfo(ref info)) return 0;
        return (uint)Environment.TickCount - info.dwTime;
    }

    private RaSettings LoadSettings()
    {
        try
        {
            if (File.Exists(SettingsFile))
                return (JsonSerializer.Deserialize<RaSettings>(File.ReadAllText(SettingsFile)) ?? new RaSettings()).Normalize();
        }
        catch (JsonException) { }
        return new RaSettings();
    }

    public void SaveSettings()
    {
        Settings.Normalize();
        var tmp = SettingsFile + ".tmp";
        File.WriteAllText(tmp, JsonSerializer.Serialize(Settings, new JsonSerializerOptions { WriteIndented = true }));
        File.Move(tmp, SettingsFile, overwrite: true);
    }

    private void OnSessionSwitch(object? sender, SessionSwitchEventArgs e)
    {
        if (e.Reason is SessionSwitchReason.SessionLock or SessionSwitchReason.SessionLogoff)
            _ui.BeginInvoke(() => Lock("Windows oturumu kilitlendi/kapandı."));
    }

    private void OnPowerModeChanged(object? sender, PowerModeChangedEventArgs e)
    {
        if (e.Mode == PowerModes.Suspend) _ui.BeginInvoke(() => Lock("Cihaz uyku moduna geçti."));
    }

    public async Task CreateAsync(SecureString password)
    {
        using var pw = PasswordInput.ToUtf8(password);
        var bytes = pw.Array;
        var store = await Task.Run(() => RaStore.Create(StoreFile, bytes, Argon2.Calibrate()));
        OnUnlocked(store);
    }

    public async Task UnlockAsync(SecureString password)
    {
        if (_unlockLimiter.IsBlocked("local", out var wait))
            throw new CryptonException($"Çok fazla hatalı deneme. {Math.Ceiling(wait.TotalSeconds)} saniye sonra tekrar deneyin.");
        using var pw = PasswordInput.ToUtf8(password);
        var bytes = pw.Array;
        RaStore store;
        try
        {
            store = await Task.Run(() => RaStore.Open(StoreFile, bytes));
        }
        catch (WrongPasswordException)
        {
            _unlockLimiter.RecordFailure("local");
            Log.Write(SecurityEventType.UnlockFailed, false, "Yanlış ana parola veya değiştirilmiş kasa başlığı.");
            throw;
        }
        catch (VaultIntegrityException)
        {
            Log.Write(SecurityEventType.IntegrityFailure, false, "Kasa içeriğinin doğrulama etiketi tutmadı.");
            throw;
        }
        _unlockLimiter.RecordSuccess("local");
        OnUnlocked(store);
    }

    private void OnUnlocked(RaStore store)
    {
        _store = store;
        Log.Write(SecurityEventType.UnlockSucceeded, true);
        Touch();
        Raise(nameof(IsUnlocked));
        Unlocked?.Invoke();
    }

    public async Task ChangeMasterPasswordAsync(SecureString current, SecureString next)
    {
        var store = _store ?? throw new CryptonException("Kasa açık değil.");
        using var cur = PasswordInput.ToUtf8(current);
        using var nw = PasswordInput.ToUtf8(next);
        var kdf = await Task.Run(() => Argon2.Calibrate());
        try
        {
            await store.ChangePasswordAsync(cur.Array, nw.Array, kdf);
        }
        catch (WrongPasswordException)
        {
            Log.Write(SecurityEventType.PasswordChanged, false, "Mevcut ana parola doğrulanamadı.");
            throw new CryptonException("Mevcut ana parola yanlış.");
        }
        Log.Write(SecurityEventType.PasswordChanged, true);
    }

    public void ExportBackup(string destination)
    {
        var bytes = File.ReadAllBytes(StoreFile);
        StoreFile_Check(bytes);
        StoreFileWrite(destination, bytes);
        Log.Write(SecurityEventType.BackupCreated, true, "Şifreli kasa yedeği kullanıcının seçtiği konuma kaydedildi.");
    }

    private static void StoreFile_Check(byte[] bytes) => Core.Store.StoreFile.ParseHeader(bytes, out _);
    private static void StoreFileWrite(string path, byte[] bytes) =>
        Core.Store.StoreFile.WriteAtomic(path, bytes, w => Core.Store.StoreFile.ParseHeader(w, out _));

    /// <summary>Kilitler: pano temizlenir, veri anahtarı sıfırlanır. Oturumların ne olacağına çalışma alanı karar verir.</summary>
    public void Lock(string? reason)
    {
        if (!IsUnlocked) return;
        Clipboard.ClearIfOwned();
        var s = _store;
        _store = null;
        s?.Dispose();
        Log.Write(SecurityEventType.Locked, true, reason);
        Raise(nameof(IsUnlocked));
        Locked?.Invoke(reason);
        GC.Collect();
    }

    public void CopySensitive(string text) => Clipboard.CopySensitive(text, TimeSpan.FromSeconds(Settings.ClipboardClearSeconds));

    public void Shutdown()
    {
        Lock("Uygulama kapatıldı.");
        SystemEvents.SessionSwitch -= OnSessionSwitch;
        SystemEvents.PowerModeChanged -= OnPowerModeChanged;
        Clipboard.Dispose();
    }
}
