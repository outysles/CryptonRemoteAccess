using System.Diagnostics;
using System.Runtime.InteropServices;
using System.Windows.Forms.Integration;
using System.Windows.Threading;
using Crypton.RemoteAccess.App.Mvvm;
using Crypton.RemoteAccess.Core.Model;
using Crypton.RemoteAccess.Core.Tools;

namespace Crypton.RemoteAccess.App.Sessions;

public enum SessionState { Connecting, Connected, Disconnected, Failed }

/// <summary>Açık bir uzak oturum (sekme).</summary>
public abstract class SessionBase : ObservableObject, IDisposable
{
    private SessionState _state = SessionState.Connecting;
    private string _statusText = "Bağlanıyor…";
    private bool _isActive;

    protected SessionBase(RaConnection c)
    {
        ConnectionId = c.Id;
        Title = c.Name;
        Target = $"{c.Host}:{c.EffectivePort}";
        Protocol = c.Protocol;
    }

    public Guid SessionId { get; } = Guid.NewGuid();
    public Guid ConnectionId { get; }
    public string Title { get; }
    public string Target { get; }
    public RemoteProtocol Protocol { get; }
    public bool IsRdp => Protocol == RemoteProtocol.Rdp;
    public string Glyph => IsRdp ? "\uE7F4" : "\uE756";

    public SessionState State
    {
        get => _state;
        protected set
        {
            if (!Set(ref _state, value)) return;
            Raise(nameof(IsLive));
            StateChanged?.Invoke(this, value);
        }
    }
    public bool IsLive => State is SessionState.Connecting or SessionState.Connected;
    public string StatusText { get => _statusText; protected set => Set(ref _statusText, value); }
    public bool IsActive { get => _isActive; set => Set(ref _isActive, value); }
    public event Action<SessionBase, SessionState>? StateChanged;

    public abstract void Disconnect();
    public abstract void Dispose();
}

/// <summary>Uygulama içinde gömülü RDP oturumu.</summary>
public sealed class RdpSession : SessionBase
{
    private RdpAxHost? _ax;
    private dynamic? _ocx;
    private RaConnection? _pending;
    private readonly DispatcherTimer _resizeTimer;
    private readonly DispatcherTimer _pollTimer;
    private bool _userDisconnect;

    public RdpSession(RaConnection c) : base(c)
    {
        _pending = c;
        _ax = new RdpAxHost { Dock = System.Windows.Forms.DockStyle.Fill };
        Host = new WindowsFormsHost { Child = _ax };
        _ax.HandleCreated += (_, _) => Dispatcher.CurrentDispatcher.BeginInvoke(StartConnect, DispatcherPriority.Background);
        _resizeTimer = new DispatcherTimer { Interval = TimeSpan.FromMilliseconds(600) };
        _resizeTimer.Tick += (_, _) => { _resizeTimer.Stop(); UpdateResolution(); };
        _ax.Resize += (_, _) => { if (State == SessionState.Connected) { _resizeTimer.Stop(); _resizeTimer.Start(); } };
        // Olay aboneliği başarısız olursa bağlantı durumu düzenli yoklanır.
        _pollTimer = new DispatcherTimer { Interval = TimeSpan.FromSeconds(1) };
        _pollTimer.Tick += (_, _) => Poll();
    }

    public WindowsFormsHost Host { get; }

    private void StartConnect()
    {
        var c = _pending;
        _pending = null;
        if (c == null || _ax == null) return;
        try
        {
            _ocx = _ax.Ocx ?? throw new InvalidOperationException("RDP bileşeni başlatılamadı.");
            var ocx = _ocx!;
            ocx.Server = c.Host.Trim();
            if (!string.IsNullOrEmpty(c.Username)) ocx.UserName = c.Username;
            if (!string.IsNullOrEmpty(c.Domain)) ocx.Domain = c.Domain;
            ocx.DesktopWidth = Math.Clamp(_ax.Width, 640, 8192);
            ocx.DesktopHeight = Math.Clamp(_ax.Height, 480, 8192);
            // Bağlantı düzenleyicisinde ayar gösterilmez; her oturum için sabit profil:
            // 32 bit renk, akıllı yeniden boyutlandırma, pano açık, sürücü/yazıcı kapalı, yönetici oturumu kapalı.
            ocx.ColorDepth = 32;
            ocx.ConnectingText = "Bağlanıyor…";

            var adv = ocx.AdvancedSettings2;
            adv.RDPPort = c.EffectivePort;
            adv.SmartSizing = true;
            adv.RedirectDrives = false;
            adv.RedirectPrinters = false;
            TrySet(() => adv.RedirectClipboard = true);
            TrySet(() => ocx.AdvancedSettings9.RedirectClipboard = true);
            TrySet(() => adv.EnableAutoReconnect = true);
            // Görüntü kalitesi (font düzeltme) + düşük bant genişliği yükünü azaltan görsel efektlerin kapatılması.
            const int perfFlags = 0x01 | 0x02 | 0x04 | 0x08 | 0x80;
            TrySet(() => ocx.AdvancedSettings5.PerformanceFlags = perfFlags);
            TrySet(() => adv.Compress = 1);
            TrySet(() => adv.BitmapPersistence = 1);
            // 2 = sunucu kimliği doğrulanamazsa kullanıcıyı uyar (sessizce kabul etme).
            TrySet(() => ocx.AdvancedSettings9.AuthenticationLevel = 2);

            var ns = (IMsRdpClientNonScriptable3)ocx;
            ns.set_EnableCredSspSupport(true);
            ns.set_NegotiateSecurityLayer(true);
            ns.set_PromptForCredentials(string.IsNullOrEmpty(c.Password));
            if (!string.IsNullOrEmpty(c.Password)) ((IMsTscNonScriptable)ocx).set_ClearTextPassword(c.Password);
            c.Password = ""; // oturuma ait kopyada parolayı tutma

            HookEvents(ocx);
            State = SessionState.Connecting;
            StatusText = $"{Target} adresine bağlanıyor…";
            ocx.Connect();
            _pollTimer.Start();
        }
        catch (Exception ex)
        {
            Fail("RDP bağlantısı başlatılamadı: " + ex.Message);
        }
    }

    private static void TrySet(Action a)
    {
        try { a(); } catch { /* bu denetim sürümünde olmayan ayar */ }
    }

    private void HookEvents(object ocx)
    {
        try
        {
            ComEventsHelper.Combine(ocx, RdpEvents.Iid, RdpEvents.OnConnected, new Action(() => OnUi(() =>
            {
                State = SessionState.Connected;
                StatusText = $"{Target} bağlı.";
            })));
            ComEventsHelper.Combine(ocx, RdpEvents.Iid, RdpEvents.OnDisconnected, new Action<int>(reason => OnUi(() => OnDisconnected(reason))));
            ComEventsHelper.Combine(ocx, RdpEvents.Iid, RdpEvents.OnFatalError, new Action<int>(code => OnUi(() => Fail($"RDP istemcisinde kritik hata (kod {code})."))));
        }
        catch
        {
            // Olaylar bağlanamazsa yoklama zamanlayıcısı durumu takip eder.
        }
    }

    private static void OnUi(Action a) => System.Windows.Application.Current?.Dispatcher.BeginInvoke(a);

    private void Poll()
    {
        if (_ocx == null) return;
        try
        {
            short connected = _ocx.Connected;
            if (connected == 1 && State != SessionState.Connected)
            {
                State = SessionState.Connected;
                StatusText = $"{Target} bağlı.";
            }
            else if (connected == 0 && State == SessionState.Connected) OnDisconnected(0);
        }
        catch { }
    }

    private void OnDisconnected(int reason)
    {
        if (State is SessionState.Disconnected or SessionState.Failed) return;
        _pollTimer.Stop();
        // 1: yerel bağlantı kesme, 2: uzak kullanıcı oturumu kapattı/kesti, 3: sunucu kesti
        if (_userDisconnect || reason is 1 or 2 or 3 or 0)
        {
            State = SessionState.Disconnected;
            StatusText = reason == 3 ? "Sunucu bağlantıyı kapattı." : "Bağlantı kapandı.";
            return;
        }
        string desc = "";
        try
        {
            int ext = _ocx!.ExtendedDisconnectReason;
            desc = _ocx!.GetErrorDescription((uint)reason, (uint)ext);
        }
        catch { }
        Fail(string.IsNullOrWhiteSpace(desc) ? $"Bağlantı kesildi (kod {reason})." : desc.Trim());
    }

    private void Fail(string message)
    {
        _pollTimer.Stop();
        State = SessionState.Failed;
        StatusText = message;
    }

    private void UpdateResolution()
    {
        if (_ocx == null || _ax == null) return;
        try
        {
            uint w = (uint)Math.Clamp(_ax.Width, 640, 8192), h = (uint)Math.Clamp(_ax.Height, 480, 8192);
            _ocx.UpdateSessionDisplaySettings(w, h, w, h, 0u, 100u, 100u);
        }
        catch { /* desteklenmiyorsa SmartSizing ölçekler */ }
    }

    public void ToggleFullScreen()
    {
        try { if (_ocx != null && State == SessionState.Connected) _ocx.FullScreen = true; } catch { }
    }

    public override void Disconnect()
    {
        _userDisconnect = true;
        try { if (_ocx != null && (short)_ocx.Connected != 0) _ocx.Disconnect(); } catch { }
        if (State != SessionState.Failed)
        {
            State = SessionState.Disconnected;
            StatusText = "Bağlantı kesildi.";
        }
    }

    public override void Dispose()
    {
        _pollTimer.Stop();
        _resizeTimer.Stop();
        Disconnect();
        try { Host.Child = null; } catch { }
        try { _ax?.Dispose(); } catch { }
        try { Host.Dispose(); } catch { }
        if (_ocx != null) { try { Marshal.FinalReleaseComObject((object)_ocx); } catch { } }
        _ocx = null;
        _ax = null;
    }
}

/// <summary>Windows OpenSSH istemcisi ayrı bir terminal penceresinde çalışır.</summary>
public sealed class SshSession : SessionBase
{
    private Process? _process;

    public SshSession(RaConnection c, string sshExe) : base(c)
    {
        var psi = new ProcessStartInfo(sshExe) { UseShellExecute = false, CreateNoWindow = false };
        foreach (var a in SshCommand.BuildArguments(c)) psi.ArgumentList.Add(a);
        _process = Process.Start(psi) ?? throw new InvalidOperationException("ssh.exe başlatılamadı.");
        _process.EnableRaisingEvents = true;
        _process.Exited += (_, _) => System.Windows.Application.Current?.Dispatcher.BeginInvoke(() =>
        {
            State = SessionState.Disconnected;
            StatusText = $"SSH oturumu sona erdi (çıkış kodu {SafeExitCode()}).";
        });
        State = SessionState.Connected;
        StatusText = $"SSH terminal penceresinde açık ({Target}). Sunucu anahtarı ilk bağlantıda OpenSSH tarafından sorulur.";
    }

    private string SafeExitCode()
    {
        try { return _process?.ExitCode.ToString() ?? "?"; } catch { return "?"; }
    }

    public override void Disconnect()
    {
        try { if (_process is { HasExited: false }) _process.Kill(); } catch { }
    }

    public override void Dispose()
    {
        Disconnect();
        _process?.Dispose();
        _process = null;
    }
}
