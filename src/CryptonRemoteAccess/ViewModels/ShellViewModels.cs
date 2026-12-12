using System.Security;
using Crypton.RemoteAccess.App.Mvvm;
using Crypton.RemoteAccess.App.Services;
using Crypton.RemoteAccess.Core.Model;

namespace Crypton.RemoteAccess.App.ViewModels;

/// <summary>
/// Kabuk. Çalışma alanı (ve içindeki açık oturumlar) kilitlenince yok edilmez, yalnızca gizlenir;
/// böylece gömülü RDP pencereleri kilit ekranının üstünde görünmez ama bağlantılar düşmez.
/// </summary>
public sealed class MainViewModel : ObservableObject
{
    private object? _gate;
    private WorkspaceViewModel? _workspace;

    public MainViewModel(AppController app)
    {
        App = app;
        app.Locked += reason =>
        {
            _workspace?.OnLocked();
            Gate = new UnlockViewModel(app, reason);
        };
        app.Unlocked += () =>
        {
            Gate = null;
            if (_workspace == null) Workspace = new WorkspaceViewModel(app);
            else _workspace.OnUnlocked();
        };
        Gate = app.StoreExists ? new UnlockViewModel(app, null) : new SetupViewModel(app);
    }

    public AppController App { get; }

    /// <summary>Kilit/kurulum ekranı; null ise çalışma alanı görünür.</summary>
    public object? Gate
    {
        get => _gate;
        set { Set(ref _gate, value); Raise(nameof(IsGateVisible)); }
    }
    public bool IsGateVisible => Gate != null;

    public WorkspaceViewModel? Workspace
    {
        get => _workspace;
        private set => Set(ref _workspace, value);
    }
}

public sealed class SetupViewModel : ObservableObject
{
    private readonly AppController _app;
    private string? _error;
    private string? _status;
    private bool _busy;
    private bool _understood;

    public SetupViewModel(AppController app) => _app = app;

    public string? Error { get => _error; set => Set(ref _error, value); }
    public string? Status { get => _status; set => Set(ref _status, value); }
    public bool Busy { get => _busy; set => Set(ref _busy, value); }
    public bool Understood
    {
        get => _understood;
        set { if (Set(ref _understood, value) && value) UnderstoodField.Clear(); }
    }
    public FieldState PwField { get; } = new();
    public FieldState Pw2Field { get; } = new();
    public FieldState UnderstoodField { get; } = new();

    public async Task CreateAsync(SecureString pw, SecureString confirm)
    {
        Error = null;
        PwField.Clear(); Pw2Field.Clear(); UnderstoodField.Clear();
        if (pw.Length == 0) PwField.Fail("Ana parola zorunludur.");
        else if (pw.Length < 10) PwField.Fail("Ana parola en az 10 karakter olmalı.");
        if (confirm.Length == 0) Pw2Field.Fail("Ana parolayı tekrar girin.");
        else if (!PwField.HasError && !PasswordInput.AreEqual(pw, confirm)) Pw2Field.Fail("Parolalar aynı değil.");
        if (!Understood) UnderstoodField.Fail("Devam etmek için bu uyarıyı onaylamanız gerekiyor.");
        if (PwField.HasError || Pw2Field.HasError || UnderstoodField.HasError) return;
        Busy = true;
        Status = "Argon2id parametreleri ölçülüyor ve kasa oluşturuluyor…";
        try { await _app.CreateAsync(pw); }
        catch (Exception ex) { Error = ErrorText.ToUserMessage(ex); }
        finally { Busy = false; Status = null; }
    }
}

public sealed class UnlockViewModel : ObservableObject
{
    private readonly AppController _app;
    private string? _error;
    private bool _busy;

    public UnlockViewModel(AppController app, string? reason)
    {
        _app = app;
        Reason = reason;
    }

    public string? Reason { get; }
    public string? Error { get => _error; set => Set(ref _error, value); }
    public bool Busy { get => _busy; set => Set(ref _busy, value); }
    public FieldState PwField { get; } = new();

    public async Task UnlockAsync(SecureString password)
    {
        if (Busy) return;
        Error = null;
        PwField.Clear();
        if (password.Length == 0) { PwField.Fail("Ana parola zorunludur."); return; }
        Busy = true;
        try { await _app.UnlockAsync(password); }
        catch (Exception ex) { Error = ErrorText.ToUserMessage(ex); }
        finally { Busy = false; }
    }
}
