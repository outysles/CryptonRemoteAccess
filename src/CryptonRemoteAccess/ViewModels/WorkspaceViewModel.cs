using System.Collections.ObjectModel;
using System.Globalization;
using System.Security;
using System.Windows;
using System.Windows.Input;
using Crypton.RemoteAccess.App.Mvvm;
using Crypton.RemoteAccess.App.Services;
using Crypton.RemoteAccess.App.Sessions;
using Crypton.RemoteAccess.Core.Crypto;
using Crypton.RemoteAccess.Core.Model;
using Crypton.RemoteAccess.Core.Security;
using Crypton.RemoteAccess.Core.Store;
using Crypton.RemoteAccess.Core.Tools;
using Microsoft.Win32;

namespace Crypton.RemoteAccess.App.ViewModels;

public abstract class TreeItem : ObservableObject
{
    private readonly WorkspaceViewModel _owner;
    private bool _expanded = true;
    private bool _selected;
    private Visibility _visibility = Visibility.Visible;

    protected TreeItem(WorkspaceViewModel owner) => _owner = owner;

    public Guid Id { get; init; }
    public string Name { get; init; } = "";
    public abstract string Glyph { get; }
    public virtual string Subtitle => "";
    public abstract bool IsFolder { get; }
    public ObservableCollection<TreeItem> Children { get; } = new();
    public bool IsExpanded { get => _expanded; set => Set(ref _expanded, value); }
    public bool IsSelected
    {
        get => _selected;
        set { if (Set(ref _selected, value) && value) _owner.OnTreeSelected(this); }
    }
    public Visibility Visibility { get => _visibility; set => Set(ref _visibility, value); }
    public override string ToString() => Name;

    private DropHint _dropHint;
    /// <summary>Sürükle-bırak sırasında bırakma yeri göstergesi (üst çizgi / içine / alt çizgi).</summary>
    public DropHint DropHint { get => _dropHint; set => Set(ref _dropHint, value); }
}

public enum DropHint { None, Before, Inside, After }

public sealed class FolderItem : TreeItem
{
    public FolderItem(WorkspaceViewModel owner) : base(owner) { }
    public override string Glyph => "\uE8B7";
    public override bool IsFolder => true;
}

public sealed class ConnectionItem : TreeItem
{
    public ConnectionItem(WorkspaceViewModel owner) : base(owner) { }
    public RemoteProtocol Protocol { get; init; }
    public string Host { get; init; } = "";
    public override string Glyph => Protocol == RemoteProtocol.Rdp ? "\uE7F4" : "\uE756";
    public override string Subtitle => $"{(Protocol == RemoteProtocol.Rdp ? "RDP" : "SSH")} · {Host}";
    public override bool IsFolder => false;
}

public sealed record FolderOption(Guid? Id, string Path)
{
    public override string ToString() => Path;
}

public sealed class ConnectionEditor : ObservableObject
{
    private RemoteProtocol _protocol = RemoteProtocol.Rdp;
    private string _name = "", _host = "", _portText = "", _username = "", _password = "", _sshKeyPath = "";
    private bool _showPassword;

    public Guid? Id { get; init; }
    public DateTimeOffset Created { get; init; } = DateTimeOffset.UtcNow;
    public string Name { get => _name; set { if (Set(ref _name, value)) NameField.Clear(); } }
    public RemoteProtocol Protocol
    {
        get => _protocol;
        set
        {
            if (!Set(ref _protocol, value)) return;
            Raise(nameof(IsRdp)); Raise(nameof(IsSsh)); Raise(nameof(PortHint));
        }
    }
    public bool IsRdp { get => Protocol == RemoteProtocol.Rdp; set { if (value) Protocol = RemoteProtocol.Rdp; } }
    public bool IsSsh { get => Protocol == RemoteProtocol.Ssh; set { if (value) Protocol = RemoteProtocol.Ssh; } }
    public string PortHint => $"Boş = varsayılan ({RaConnection.DefaultPort(Protocol)})";
    public string Host { get => _host; set { if (Set(ref _host, value)) HostField.Clear(); } }
    public string PortText { get => _portText; set { if (Set(ref _portText, value)) PortField.Clear(); } }
    public string Username { get => _username; set { if (Set(ref _username, value)) UserField.Clear(); } }
    public string Password { get => _password; set => Set(ref _password, value); }
    public bool ShowPassword { get => _showPassword; set => Set(ref _showPassword, value); }
    public string Domain { get; set; } = "";
    public string SshKeyPath { get => _sshKeyPath; set { if (Set(ref _sshKeyPath, value)) KeyField.Clear(); } }
    public string Notes { get; set; } = "";
    private bool _useOwnCredentials;
    /// <summary>Klasörden devralınan kimlik bilgilerini yok say.</summary>
    public bool UseOwnCredentials
    {
        get => _useOwnCredentials;
        set { if (Set(ref _useOwnCredentials, value)) { Raise(nameof(UsesInherited)); Raise(nameof(InheritInfo)); } }
    }
    /// <summary>Kimlik bilgisini sağlayan klasör (varsa).</summary>
    public RaFolder? InheritSource { get; set; }
    public string InheritSourcePath { get; set; } = "";
    public bool HasInheritSource => InheritSource != null;
    public bool UsesInherited => InheritSource != null && !UseOwnCredentials;
    public string InheritInfo => InheritSource == null
        ? "Bu bağlantının klasörlerinden devralınan kimlik bilgisi yok; aşağıdaki bilgiler kullanılır."
        : UseOwnCredentials
            ? $"\"{InheritSourcePath}\" klasörünün kimlik bilgileri yok sayılıyor; aşağıdaki bilgiler kullanılır."
            : $"Bağlanırken \"{InheritSourcePath}\" klasörünün kimlik bilgileri kullanılır (kullanıcı: {(string.IsNullOrEmpty(InheritSource.Username) ? "—" : InheritSource.Username)}). Aşağıdaki alanlar yalnızca \"kendi kimlik bilgilerimi kullan\" seçiliyse kullanılır.";
    public bool RdpRedirectClipboard { get; set; } = true;
    public bool RdpRedirectDrives { get; set; }
    public bool RdpRedirectPrinters { get; set; }
    public bool RdpAdminSession { get; set; }
    public int RdpColorDepth { get; set; } = 32;
    public List<FolderOption> FolderOptions { get; set; } = new();
    public FolderOption? Folder { get; set; }

    public FieldState NameField { get; } = new();
    public FieldState HostField { get; } = new();
    public FieldState PortField { get; } = new();
    public FieldState UserField { get; } = new();
    public FieldState KeyField { get; } = new();

    public bool IsNew => Id == null;

    public static ConnectionEditor From(RaConnection c, List<FolderOption> options) => new()
    {
        Id = c.Id,
        Created = c.Created,
        Name = c.Name,
        Protocol = c.Protocol,
        Host = c.Host,
        PortText = c.Port?.ToString() ?? "",
        Username = c.Username,
        Password = c.Password,
        Domain = c.Domain,
        SshKeyPath = c.SshKeyPath,
        Notes = c.Notes,
        UseOwnCredentials = c.UseOwnCredentials,
        RdpRedirectClipboard = c.RdpRedirectClipboard,
        RdpRedirectDrives = c.RdpRedirectDrives,
        RdpRedirectPrinters = c.RdpRedirectPrinters,
        RdpAdminSession = c.RdpAdminSession,
        RdpColorDepth = c.RdpColorDepth,
        FolderOptions = options,
        Folder = options.FirstOrDefault(o => o.Id == c.FolderId) ?? options[0],
    };

    /// <summary>Alanları doğrular; hata varsa ilgili alanı titretir ve null döner.</summary>
    public RaConnection? TryBuild()
    {
        int? port = null;
        var portOk = true;
        if (!string.IsNullOrWhiteSpace(PortText))
        {
            if (int.TryParse(PortText.Trim(), out var p)) port = p; else portOk = false;
        }
        var c = new RaConnection
        {
            Id = Id ?? Guid.NewGuid(),
            FolderId = Folder?.Id,
            Name = Name.Trim(),
            Protocol = Protocol,
            Host = Host.Trim(),
            Port = port,
            Username = Username.Trim(),
            Password = Password,
            Domain = Protocol == RemoteProtocol.Rdp ? Domain.Trim() : "",
            SshKeyPath = Protocol == RemoteProtocol.Ssh ? SshKeyPath.Trim() : "",
            Notes = Notes,
            UseOwnCredentials = UseOwnCredentials,
            RdpRedirectClipboard = RdpRedirectClipboard,
            RdpRedirectDrives = RdpRedirectDrives,
            RdpRedirectPrinters = RdpRedirectPrinters,
            RdpAdminSession = RdpAdminSession,
            RdpColorDepth = RdpColorDepth,
            Created = Created,
            Modified = DateTimeOffset.UtcNow,
        };
        var errors = ConnectionValidation.Validate(c);
        if (!portOk) errors["Port"] = "Port bir sayı olmalı (1-65535).";
        if (errors.TryGetValue("Name", out var e1)) NameField.Fail(e1);
        if (errors.TryGetValue("Host", out var e2)) HostField.Fail(e2);
        if (errors.TryGetValue("Port", out var e3)) PortField.Fail(e3);
        if (errors.TryGetValue("Username", out var e4)) UserField.Fail(e4);
        if (errors.TryGetValue("SshKeyPath", out var e5)) KeyField.Fail(e5);
        return errors.Count == 0 ? c : null;
    }
}

/// <summary>Yönetim ana ekranındaki erişilebilir sunucu satırı.</summary>
public sealed class DashboardConnection
{
    public Guid Id { get; init; }
    public string Name { get; init; } = "";
    public string Host { get; init; } = "";
    public string ProtocolLabel { get; init; } = "";
    public string FolderPath { get; init; } = "";
    public string Glyph { get; init; } = "\uE7F4";
    public string LastConnectedText { get; init; } = "";
    public bool HasLastConnected { get; init; }
}

/// <summary>Yönetim ana ekranındaki üst klasör özeti.</summary>
public sealed class DashboardFolder
{
    public Guid Id { get; init; }
    public string Name { get; init; } = "";
    public int ConnectionCount { get; init; }
    public string ConnectionCountText => ConnectionCount == 1 ? "1 bağlantı" : $"{ConnectionCount} bağlantı";
}

/// <summary>Klasör ayrıntıları: ad ve alt öğelere uygulanabilen kimlik bilgileri.</summary>
public sealed class FolderEditor : ObservableObject
{
    private string _name = "";
    private string _password = "";
    private bool _showPassword;
    private bool _apply;

    public Guid Id { get; init; }
    public Guid? ParentId { get; init; }
    public int SortOrder { get; init; }
    public string Path { get; init; } = "";
    public string Name { get => _name; set { if (Set(ref _name, value)) NameField.Clear(); } }
    public string Username { get; set; } = "";
    public string Password { get => _password; set => Set(ref _password, value); }
    public string Domain { get; set; } = "";
    public bool ShowPassword { get => _showPassword; set => Set(ref _showPassword, value); }
    public bool ApplyCredentialsToChildren { get => _apply; set => Set(ref _apply, value); }
    public bool UseOwnCredentials { get; set; }
    public string ParentSourceInfo { get; init; } = "";
    public int ConnectionCount { get; init; }
    public FieldState NameField { get; } = new();
    public FieldState UserField { get; } = new();
}

public sealed class WorkspaceViewModel : ObservableObject
{
    private static readonly CompareInfo Cmp = CultureInfo.GetCultureInfo("tr-TR").CompareInfo;
    private readonly AppController _app;
    private RaData _data = new();
    private TreeItem? _selectedItem;
    private ConnectionEditor? _editor;
    private SessionBase? _activeSession;
    private string _search = "";
    private string? _status;
    private bool _statusIsError;
    private bool _busy;
    private bool _showSettings;
    private bool _isLocked;

    public WorkspaceViewModel(AppController app)
    {
        _app = app;
        NewConnection = new RelayCommand(StartNewConnection);
        NewFolder = new AsyncCommand(() => NewFolderAsync(false));
        NewSubfolder = new AsyncCommand(() => NewFolderAsync(true), () => SelectedItem is FolderItem);
        RenameFolder = new AsyncCommand(RenameFolderAsync, () => SelectedItem is FolderItem);
        DeleteItem = new AsyncCommand(DeleteSelectedAsync, () => SelectedItem != null);
        Save = new AsyncCommand(SaveAsync, () => Editor != null && !Busy);
        Connect = new RelayCommand(p => ConnectTo((p as ConnectionItem)?.Id ?? (SelectedItem as ConnectionItem)?.Id ?? Editor?.Id),
            p => p is ConnectionItem || SelectedItem is ConnectionItem || Editor?.Id != null);
        Duplicate = new AsyncCommand(DuplicateAsync, () => SelectedItem is ConnectionItem);
        CheckPort = new AsyncCommand(CheckPortAsync, () => Editor != null && !Busy);
        CopyUsername = new RelayCommand(() => Copy(Editor?.Username, "Kullanıcı adı"), () => !string.IsNullOrEmpty(Editor?.Username));
        CopyPassword = new RelayCommand(() => Copy(Editor?.Password, "Parola"), () => !string.IsNullOrEmpty(Editor?.Password));
        BrowseKey = new RelayCommand(() =>
        {
            var dlg = new OpenFileDialog { Title = "SSH özel anahtar dosyası", Filter = "Tüm dosyalar|*.*" };
            if (dlg.ShowDialog() == true && Editor != null) Editor.SshKeyPath = dlg.FileName;
        });
        ShowHome = new RelayCommand(GoHome);
        ActivateSession = new RelayCommand(p => { if (p is SessionBase s) ActiveSession = s; });
        CloseSession = new RelayCommand(p => Close(p as SessionBase ?? ActiveSession));
        Disconnect = new RelayCommand(() => ActiveSession?.Disconnect(), () => ActiveSession?.IsLive == true);
        Reconnect = new RelayCommand(() => { var s = ActiveSession; if (s != null) { var id = s.ConnectionId; Close(s); ConnectTo(id); } }, () => ActiveSession != null);
        FullScreen = new RelayCommand(() => (ActiveSession as RdpSession)?.ToggleFullScreen(), () => ActiveSession is RdpSession { State: SessionState.Connected });
        ToggleSettings = new RelayCommand(() => { ShowSettings = !ShowSettings; ActiveSession = null; });
        SaveFolder = new AsyncCommand(SaveFolderAsync, () => FolderEditor != null && !Busy);
        ImportMRemoteNg = new AsyncCommand(ImportMRemoteNgAsync, () => !Busy);
        ExportConnections = new AsyncCommand(ExportConnectionsAsync, () => !Busy);
        ImportConnections = new AsyncCommand(ImportConnectionsAsync, () => !Busy);
        ConnectDashboard = new RelayCommand(p =>
        {
            var id = p switch
            {
                DashboardConnection d => d.Id,
                Guid g => g,
                _ => (Guid?)null,
            };
            if (id is Guid cid) ConnectTo(cid);
        });
        OpenDashboardConnection = new RelayCommand(p =>
        {
            if (p is not DashboardConnection d) return;
            ShowSettings = false;
            ActiveSession = null;
            if (Find(Roots, d.Id) is { } node) node.IsSelected = true;
        });
        OpenDashboardFolder = new RelayCommand(p =>
        {
            if (p is not DashboardFolder f) return;
            ShowSettings = false;
            ActiveSession = null;
            if (Find(Roots, f.Id) is { } node) node.IsSelected = true;
        });
        Settings = new SettingsViewModel(app);
        Reload();
    }

    private FolderEditor? _folderEditor;
    public FolderEditor? FolderEditor
    {
        get => _folderEditor;
        set { Set(ref _folderEditor, value); Raise(nameof(HasFolderEditor)); }
    }
    public bool HasFolderEditor => FolderEditor != null;
    public ICommand SaveFolder { get; }
    public ICommand ImportMRemoteNg { get; }
    public ICommand ExportConnections { get; }
    public ICommand ImportConnections { get; }

    private async Task SaveFolderAsync()
    {
        var fe = FolderEditor;
        if (fe == null) return;
        var name = fe.Name.Trim().Replace('/', '-');
        if (name.Length == 0) { fe.NameField.Fail("Klasör adı zorunludur."); return; }
        if (!ConnectionValidation.IsValidUser(fe.Username.Trim())) { fe.UserField.Fail("Kullanıcı adında geçersiz karakter var."); return; }
        if (fe.ApplyCredentialsToChildren && fe.Username.Trim().Length == 0 && fe.Password.Length == 0)
        {
            fe.UserField.Fail("Alt öğelere uygulamak için kullanıcı adı veya parola girin.");
            return;
        }
        Busy = true;
        try
        {
            await Store.MutateAsync(d =>
            {
                var f = d.Folders.FirstOrDefault(x => x.Id == fe.Id) ?? throw new CryptonException("Klasör bulunamadı.");
                f.Name = name;
                f.Username = fe.Username.Trim();
                f.Password = fe.Password;
                f.Domain = fe.Domain.Trim();
                f.ApplyCredentialsToChildren = fe.ApplyCredentialsToChildren;
                f.UseOwnCredentials = fe.UseOwnCredentials;
            });
            Reload();
            if (Find(Roots, fe.Id) is { } node) node.IsSelected = true;
            SetStatus(fe.ApplyCredentialsToChildren
                ? "Klasör kaydedildi. Kimlik bilgileri alt klasör ve bağlantılara uygulanacak (\"üst klasörün bilgilerini kullanma\" seçili olanlar hariç)."
                : "Klasör kaydedildi.");
        }
        catch (Exception ex) { SetStatus("KAYDEDİLMEDİ: " + ErrorText.ToUserMessage(ex), true); }
        finally { Busy = false; }
    }

    // ---------------- Sürükle-bırak ----------------

    /// <summary>Ağaç öğesi bırakılabilir mi ve nereye?</summary>
    public bool CanDrop(TreeItem dragged, TreeItem? target, DropPosition pos)
    {
        if (ReferenceEquals(dragged, target)) return false;
        if (dragged is FolderItem df)
        {
            if (target is ConnectionItem) return false;
            if (target is FolderItem tf)
            {
                var newParent = pos == DropPosition.Inside ? tf.Id : _data.Folders.FirstOrDefault(f => f.Id == tf.Id)?.ParentId;
                if (newParent is Guid np && _data.GetSubtree(df.Id).Contains(np)) return false;
            }
        }
        return true;
    }

    public async Task DropAsync(TreeItem dragged, TreeItem? target, DropPosition pos)
    {
        if (!CanDrop(dragged, target, pos) || Busy) return;
        try
        {
            await Store.MutateAsync(d =>
            {
                if (dragged is FolderItem f)
                    TreeOps.MoveFolder(d, f.Id, (target as FolderItem)?.Id, target == null ? DropPosition.Inside : pos);
                else if (target is ConnectionItem tc)
                    TreeOps.MoveConnection(d, dragged.Id, null, tc.Id, pos == DropPosition.Inside ? DropPosition.After : pos);
                else
                    TreeOps.MoveConnection(d, dragged.Id, (target as FolderItem)?.Id);
            });
            Reload();
            if (Find(Roots, dragged.Id) is { } node) node.IsSelected = true;
            SetStatus($"\"{dragged.Name}\" taşındı.");
        }
        catch (Exception ex) { SetStatus("Taşınamadı: " + ErrorText.ToUserMessage(ex), true); }
    }

    // ---------------- mRemoteNG içe aktarma ----------------

    private async Task ImportMRemoteNgAsync()
    {
        var dlg = new OpenFileDialog
        {
            Title = "mRemoteNG bağlantı dosyasını seçin (confCons.xml)",
            Filter = "mRemoteNG bağlantıları (*.xml)|*.xml|Tüm dosyalar|*.*",
            InitialDirectory = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ApplicationData), "mRemoteNG"),
        };
        if (dlg.ShowDialog() != true) return;
        MRemoteNgImportResult? result = null;
        string? password = null;
        for (var attempt = 0; attempt < 4 && result == null; attempt++)
        {
            try
            {
                var path = dlg.FileName;
                var pw = password;
                result = await Task.Run(() => MRemoteNgImporter.ImportFile(path, pw));
            }
            catch (MRemoteNgPasswordException)
            {
                using var secure = Dialogs.AskPassword("mRemoteNG ana parolası",
                    attempt == 0
                        ? "Bu dosyadaki parolalar özel bir mRemoteNG ana parolasıyla şifrelenmiş. mRemoteNG'de kullandığınız ana parolayı girin:"
                        : "Parola çözülemedi. mRemoteNG ana parolasını tekrar girin:");
                if (secure == null) { SetStatus("İçe aktarma iptal edildi."); return; }
                password = new System.Net.NetworkCredential("", secure).Password;
            }
            catch (Exception ex)
            {
                SetStatus("İçe aktarılamadı: " + ErrorText.ToUserMessage(ex), true);
                return;
            }
        }
        if (result == null) { SetStatus("mRemoteNG parolası doğrulanamadı; içe aktarma yapılmadı.", true); return; }

        var summary = $"{result.Folders.Count} klasör ve {result.Connections.Count} bağlantı içe aktarılacak (klasör yapısı, kimlik bilgileri ve devralma ayarlarıyla birlikte).";
        if (result.Warnings.Count > 0) summary += "\n\n" + string.Join("\n", result.Warnings.Select(w => "• " + w));
        if (!Dialogs.Confirm("mRemoteNG'den içe aktar", summary + "\n\nİçe aktarılanlar \"mRemoteNG\" adlı yeni bir klasöre yerleştirilecek.", "İçe aktar")) return;

        Busy = true;
        try
        {
            await Store.MutateAsync(d =>
            {
                var root = new RaFolder { Name = $"mRemoteNG ({DateTime.Now:dd.MM.yyyy HH:mm})", SortOrder = TreeOps.NextFolderOrder(d, null) };
                d.Folders.Add(root);
                foreach (var f in result.Folders)
                {
                    if (f.ParentId == null) f.ParentId = root.Id;
                    d.Folders.Add(f);
                }
                foreach (var c in result.Connections)
                {
                    if (c.FolderId == null) c.FolderId = root.Id;
                    d.Connections.Add(c);
                }
            });
            _app.Log.Write(SecurityEventType.ConnectionAdded, true, $"mRemoteNG'den içe aktarma: {result.Folders.Count} klasör, {result.Connections.Count} bağlantı, {result.Skipped} atlandı.");
            Reload();
            SetStatus($"İçe aktarıldı: {result.Folders.Count} klasör, {result.Connections.Count} bağlantı" + (result.Skipped > 0 ? $", {result.Skipped} desteklenmeyen bağlantı atlandı." : "."));
        }
        catch (Exception ex) { SetStatus("İçe aktarılamadı, kasa değişmedi: " + ErrorText.ToUserMessage(ex), true); }
        finally { Busy = false; }
    }

    // ---------------- Crypton bağlantı paketi (dışa / içe aktar) ----------------

    private async Task ExportConnectionsAsync()
    {
        var snap = Store.Snapshot();
        if (snap.Folders.Count == 0 && snap.Connections.Count == 0)
        {
            Dialogs.Info("Bağlantıları dışa aktar", "Dışa aktarılacak klasör veya bağlantı yok.");
            return;
        }

        using var passphrase = Dialogs.AskNewPassword(
            "Dışa aktarım parolası",
            "Bağlantı paketi kullanıcı adları ve parolalar dahil tüm ağacı içerir. Bu dosyayı açmak için bir parola belirleyin (kasa ana parolanızdan farklı olabilir):");
        if (passphrase == null) { SetStatus("Dışa aktarma iptal edildi."); return; }

        var dlg = new SaveFileDialog
        {
            Title = "Bağlantı paketini kaydet",
            FileName = $"CryptonBaglantilar-{DateTime.Now:yyyyMMdd-HHmm}{ConnectionsPack.FileExtension}",
            Filter = ConnectionsPack.FileFilter,
        };
        if (dlg.ShowDialog() != true) { SetStatus("Dışa aktarma iptal edildi."); return; }

        Busy = true;
        try
        {
            using var utf8 = PasswordInput.ToUtf8(passphrase);
            var path = dlg.FileName;
            await Task.Run(() =>
            {
                var kdf = Argon2.Calibrate();
                ConnectionsPack.ExportToFile(path, snap, utf8.Span, kdf);
            });
            _app.Log.Write(SecurityEventType.ConnectionsPackExported, true,
                $"{snap.Folders.Count} klasör, {snap.Connections.Count} bağlantı dışa aktarıldı.");
            SetStatus($"Bağlantı paketi kaydedildi: {dlg.FileName}");
        }
        catch (Exception ex)
        {
            _app.Log.Write(SecurityEventType.ConnectionsPackExported, false, ErrorText.ToUserMessage(ex));
            SetStatus("Dışa aktarılamadı: " + ErrorText.ToUserMessage(ex), true);
        }
        finally { Busy = false; }
    }

    private async Task ImportConnectionsAsync()
    {
        var dlg = new OpenFileDialog
        {
            Title = "Crypton bağlantı paketini seçin",
            Filter = ConnectionsPack.FileFilter + "|Tüm dosyalar|*.*",
        };
        if (dlg.ShowDialog() != true) return;

        ConnectionsPack.PackResult? pack = null;
        for (var attempt = 0; attempt < 4 && pack == null; attempt++)
        {
            using var secure = Dialogs.AskPassword(
                "Paket parolası",
                attempt == 0
                    ? "Bu dosya dışa aktarımda belirlediğiniz parola ile şifrelenmiş. Paket parolasını girin:"
                    : "Parola çözülemedi. Paket parolasını tekrar girin:");
            if (secure == null) { SetStatus("İçe aktarma iptal edildi."); return; }
            try
            {
                using var utf8 = PasswordInput.ToUtf8(secure);
                var path = dlg.FileName;
                pack = await Task.Run(() => ConnectionsPack.ImportFile(path, utf8.Span));
            }
            catch (WrongPasswordException)
            {
                if (attempt == 3)
                {
                    SetStatus("Paket parolası doğrulanamadı; içe aktarma yapılmadı.", true);
                    return;
                }
            }
            catch (Exception ex)
            {
                SetStatus("İçe aktarılamadı: " + ErrorText.ToUserMessage(ex), true);
                return;
            }
        }
        if (pack == null) { SetStatus("Paket parolası doğrulanamadı; içe aktarma yapılmadı.", true); return; }

        var mode = Dialogs.AskConnectionsImportMode(pack.FolderCount, pack.ConnectionCount);
        if (mode == null) { SetStatus("İçe aktarma iptal edildi."); return; }

        Busy = true;
        try
        {
            var chosen = mode.Value;
            var data = pack.Data;
            await Store.MutateAsync(d => ConnectionsPack.ApplyImport(d, data, chosen));
            _app.Log.Write(SecurityEventType.ConnectionsPackImported, true,
                $"{pack.FolderCount} klasör, {pack.ConnectionCount} bağlantı ({chosen}).");
            Reload();
            var modeText = chosen switch
            {
                ConnectionsPack.ImportMode.Replace => "mevcut ağaç değiştirildi",
                ConnectionsPack.ImportMode.Merge => "mevcut ağaca birleştirildi",
                _ => "yeni kök klasöre aktarıldı",
            };
            SetStatus($"İçe aktarıldı: {pack.FolderCount} klasör, {pack.ConnectionCount} bağlantı ({modeText}).");
        }
        catch (Exception ex)
        {
            _app.Log.Write(SecurityEventType.ConnectionsPackImported, false, ErrorText.ToUserMessage(ex));
            SetStatus("İçe aktarılamadı, kasa değişmedi: " + ErrorText.ToUserMessage(ex), true);
        }
        finally { Busy = false; }
    }

    public AppController App => _app;
    public SettingsViewModel Settings { get; }
    public ObservableCollection<TreeItem> Roots { get; } = new();
    public ObservableCollection<SessionBase> Sessions { get; } = new();
    public ObservableCollection<DashboardConnection> DashboardConnections { get; } = new();
    public ObservableCollection<DashboardFolder> DashboardFolders { get; } = new();

    public TreeItem? SelectedItem { get => _selectedItem; private set => Set(ref _selectedItem, value); }
    public int ConnectionCount { get; private set; }
    public int FolderCount { get; private set; }
    public bool HasDashboardConnections => DashboardConnections.Count > 0;
    public bool HasDashboardFolders => DashboardFolders.Count > 0;
    public string DashboardSummary =>
        $"{ConnectionCount} bağlantı · {FolderCount} klasör" +
        (LiveSessionCount > 0 ? $" · {LiveSessionCount} aktif oturum" : "");
    public ConnectionEditor? Editor
    {
        get => _editor;
        set { Set(ref _editor, value); Raise(nameof(HasEditor)); }
    }
    public bool HasEditor => Editor != null;

    public SessionBase? ActiveSession
    {
        get => _activeSession;
        set
        {
            if (!Set(ref _activeSession, value)) return;
            foreach (var s in Sessions) s.IsActive = ReferenceEquals(s, value);
            if (value != null) ShowSettings = false;
            Raise(nameof(IsHome));
        }
    }
    public bool IsHome => ActiveSession == null;
    public bool ShowSettings { get => _showSettings; set { if (Set(ref _showSettings, value) && value) Settings.Refresh(); } }
    public bool IsLocked { get => _isLocked; private set => Set(ref _isLocked, value); }

    public string SearchText { get => _search; set { if (Set(ref _search, value)) ApplyFilter(); } }
    public string? Status { get => _status; set => Set(ref _status, value); }
    public bool StatusIsError { get => _statusIsError; set => Set(ref _statusIsError, value); }
    public bool Busy { get => _busy; set => Set(ref _busy, value); }
    public int LiveSessionCount => Sessions.Count(s => s.IsLive);

    public ICommand NewConnection { get; }
    public ICommand NewFolder { get; }
    public ICommand NewSubfolder { get; }
    public ICommand RenameFolder { get; }
    public ICommand DeleteItem { get; }
    public ICommand Save { get; }
    public ICommand Connect { get; }
    public ICommand Duplicate { get; }
    public ICommand CheckPort { get; }
    public ICommand CopyUsername { get; }
    public ICommand CopyPassword { get; }
    public ICommand BrowseKey { get; }
    public ICommand ShowHome { get; }
    public ICommand ActivateSession { get; }
    public ICommand CloseSession { get; }
    public ICommand Disconnect { get; }
    public ICommand Reconnect { get; }
    public ICommand FullScreen { get; }
    public ICommand ToggleSettings { get; }
    public ICommand ConnectDashboard { get; }
    public ICommand OpenDashboardConnection { get; }
    public ICommand OpenDashboardFolder { get; }

    private void SetStatus(string text, bool error = false)
    {
        Status = text;
        StatusIsError = error;
    }

    /// <summary>Yönetim sekmesi: düzenleyicileri kapatır, seçimi temizler ve ana panoyu gösterir.</summary>
    private void GoHome()
    {
        ActiveSession = null;
        ShowSettings = false;
        Editor = null;
        FolderEditor = null;
        ClearTreeSelection();
        RefreshDashboard();
        SetStatus("Yönetim");
    }

    private void ClearTreeSelection()
    {
        void Walk(TreeItem i)
        {
            if (i.IsSelected) i.IsSelected = false;
            foreach (var c in i.Children) Walk(c);
        }
        foreach (var r in Roots) Walk(r);
        SelectedItem = null;
    }

    private void RefreshDashboard()
    {
        ConnectionCount = _data.Connections.Count;
        FolderCount = _data.Folders.Count;
        Raise(nameof(ConnectionCount));
        Raise(nameof(FolderCount));
        Raise(nameof(DashboardSummary));
        Raise(nameof(LiveSessionCount));

        DashboardFolders.Clear();
        var cmp = StringComparer.Create(CultureInfo.GetCultureInfo("tr-TR"), true);
        foreach (var f in _data.Folders.Where(x => x.ParentId == null || _data.Folders.All(p => p.Id != x.ParentId))
                     .OrderBy(x => x.SortOrder).ThenBy(x => x.Name, cmp))
        {
            var ids = _data.GetSubtree(f.Id);
            DashboardFolders.Add(new DashboardFolder
            {
                Id = f.Id,
                Name = f.Name,
                ConnectionCount = _data.Connections.Count(c => c.FolderId is Guid fid && ids.Contains(fid)),
            });
        }
        Raise(nameof(HasDashboardFolders));

        DashboardConnections.Clear();
        var ordered = _data.Connections
            .OrderByDescending(c => c.LastConnected.HasValue)
            .ThenByDescending(c => c.LastConnected)
            .ThenBy(c => c.Name, cmp)
            .Take(24);
        foreach (var c in ordered)
        {
            DashboardConnections.Add(new DashboardConnection
            {
                Id = c.Id,
                Name = c.Name,
                Host = c.Host,
                ProtocolLabel = c.Protocol == RemoteProtocol.Rdp ? "RDP" : "SSH",
                FolderPath = c.FolderId is Guid fid ? _data.GetFolderPath(fid) : "En üst düzey",
                Glyph = c.Protocol == RemoteProtocol.Rdp ? "\uE7F4" : "\uE756",
                HasLastConnected = c.LastConnected.HasValue,
                LastConnectedText = c.LastConnected is DateTimeOffset t
                    ? RelativeTime(t)
                    : "Henüz bağlanılmadı",
            });
        }
        Raise(nameof(HasDashboardConnections));
    }

    private static string RelativeTime(DateTimeOffset when)
    {
        var local = when.ToLocalTime();
        var span = DateTimeOffset.Now - local;
        if (span.TotalMinutes < 1) return "Az önce";
        if (span.TotalHours < 1) return $"{(int)span.TotalMinutes} dk önce";
        if (span.TotalHours < 24) return $"{(int)span.TotalHours} sa önce";
        if (span.TotalDays < 7) return $"{(int)span.TotalDays} gün önce";
        return local.ToString("dd.MM.yyyy HH:mm", CultureInfo.GetCultureInfo("tr-TR"));
    }

    // ---------------- Kilit ----------------

    public void OnLocked()
    {
        IsLocked = true;
        if (_app.Settings.DisconnectOnLock)
            foreach (var s in Sessions.ToList()) Close(s);
        Editor = null;
        FolderEditor = null;
        SelectedItem = null;
        Roots.Clear();
        DashboardConnections.Clear();
        DashboardFolders.Clear();
        _data = new RaData();
        ConnectionCount = 0;
        FolderCount = 0;
        Raise(nameof(ConnectionCount));
        Raise(nameof(FolderCount));
        Raise(nameof(DashboardSummary));
        Raise(nameof(HasDashboardConnections));
        Raise(nameof(HasDashboardFolders));
    }

    public void OnUnlocked()
    {
        IsLocked = false;
        Reload();
        // Kasa açılışında yönetim panosu; klasör/bağlantı formu ağaç seçilince açılır.
        Editor = null;
        FolderEditor = null;
        ClearTreeSelection();
    }

    // ---------------- Ağaç ----------------

    private RaStore Store => _app.Store ?? throw new CryptonException("Kasa kilitli.");

    public void Reload()
    {
        var store = _app.Store;
        if (store == null) return;
        var selected = SelectedItem?.Id;
        _data = store.Snapshot();
        Roots.Clear();
        var cmp = StringComparer.Create(CultureInfo.GetCultureInfo("tr-TR"), true);
        TreeItem BuildFolder(RaFolder f, int depth)
        {
            var node = new FolderItem(this) { Id = f.Id, Name = f.Name };
            if (depth < 32)
                foreach (var sub in _data.Folders.Where(x => x.ParentId == f.Id).OrderBy(x => x.SortOrder).ThenBy(x => x.Name, cmp))
                    node.Children.Add(BuildFolder(sub, depth + 1));
            foreach (var c in _data.Connections.Where(x => x.FolderId == f.Id).OrderBy(x => x.SortOrder).ThenBy(x => x.Name, cmp))
                node.Children.Add(BuildConn(c));
            return node;
        }
        TreeItem BuildConn(RaConnection c) => new ConnectionItem(this) { Id = c.Id, Name = c.Name, Protocol = c.Protocol, Host = c.Host };
        foreach (var f in _data.Folders.Where(x => x.ParentId == null || _data.Folders.All(p => p.Id != x.ParentId)).OrderBy(x => x.SortOrder).ThenBy(x => x.Name, cmp))
            Roots.Add(BuildFolder(f, 0));
        foreach (var c in _data.Connections.Where(x => x.FolderId == null || _data.Folders.All(f => f.Id != x.FolderId)).OrderBy(x => x.SortOrder).ThenBy(x => x.Name, cmp))
            Roots.Add(BuildConn(c));
        ApplyFilter();
        RefreshDashboard();
        if (selected is Guid id && Find(Roots, id) is { } again)
        {
            _selectedItem = again;
            again.IsSelected = true;
        }
    }

    private static TreeItem? Find(IEnumerable<TreeItem> items, Guid id)
    {
        foreach (var i in items)
        {
            if (i.Id == id) return i;
            if (Find(i.Children, id) is { } r) return r;
        }
        return null;
    }

    private bool Matches(TreeItem i) =>
        Cmp.IndexOf(i.Name, _search.Trim(), CompareOptions.IgnoreCase | CompareOptions.IgnoreNonSpace) >= 0 ||
        (i is ConnectionItem c && Cmp.IndexOf(c.Host, _search.Trim(), CompareOptions.IgnoreCase) >= 0);

    private void ApplyFilter()
    {
        bool Walk(TreeItem i)
        {
            var childVisible = false;
            foreach (var c in i.Children) childVisible |= Walk(c);
            var visible = string.IsNullOrWhiteSpace(_search) || Matches(i) || childVisible;
            i.Visibility = visible ? Visibility.Visible : Visibility.Collapsed;
            if (childVisible && !string.IsNullOrWhiteSpace(_search)) i.IsExpanded = true;
            return visible;
        }
        foreach (var r in Roots) Walk(r);
    }

    internal void OnTreeSelected(TreeItem item)
    {
        // Seçim değişikliği (ör. odak geri dönünce WPF'in yeniden seçmesi) açık oturumdan uzaklaştırmaz;
        // yönetim görünümüne yalnızca kullanıcının ağaçta tıklamasıyla geçilir (bkz. WorkspaceView).
        SelectedItem = item;
        FolderEditor = null;
        Editor = null;
        if (item is ConnectionItem ci && _data.Connections.FirstOrDefault(c => c.Id == ci.Id) is { } conn)
        {
            var ed = ConnectionEditor.From(conn, FolderOptions());
            ed.InheritSource = CredentialResolver.FindSource(_data, conn.FolderId);
            if (ed.InheritSource != null) ed.InheritSourcePath = _data.GetFolderPath(ed.InheritSource.Id);
            Editor = ed;
        }
        else if (item is FolderItem fi && _data.Folders.FirstOrDefault(f => f.Id == fi.Id) is { } folder)
        {
            var parentSource = CredentialResolver.FindSource(_data, folder.ParentId);
            var ids = _data.GetSubtree(folder.Id);
            FolderEditor = new FolderEditor
            {
                Id = folder.Id,
                ParentId = folder.ParentId,
                SortOrder = folder.SortOrder,
                Path = _data.GetFolderPath(folder.Id),
                Name = folder.Name,
                Username = folder.Username,
                Password = folder.Password,
                Domain = folder.Domain,
                ApplyCredentialsToChildren = folder.ApplyCredentialsToChildren,
                UseOwnCredentials = folder.UseOwnCredentials,
                ConnectionCount = _data.Connections.Count(c => c.FolderId is Guid f && ids.Contains(f)),
                ParentSourceInfo = parentSource == null
                    ? "Üst klasörlerde alt öğelere uygulanan kimlik bilgisi yok."
                    : $"Üst klasör \"{_data.GetFolderPath(parentSource.Id)}\" kimlik bilgilerini alt öğelere uyguluyor (kullanıcı: {(string.IsNullOrEmpty(parentSource.Username) ? "—" : parentSource.Username)}).",
            };
        }
    }

    private List<FolderOption> FolderOptions()
    {
        var list = new List<FolderOption> { new(null, "(En üst düzey)") };
        list.AddRange(_data.Folders.Select(f => new FolderOption(f.Id, _data.GetFolderPath(f.Id)))
            .OrderBy(o => o.Path, StringComparer.Create(CultureInfo.GetCultureInfo("tr-TR"), true)));
        return list;
    }

    // ---------------- Düzenleme ----------------

    private void StartNewConnection()
    {
        var options = FolderOptions();
        var folderId = SelectedItem switch
        {
            FolderItem f => f.Id,
            ConnectionItem c => _data.Connections.FirstOrDefault(x => x.Id == c.Id)?.FolderId,
            _ => null,
        };
        ActiveSession = null;
        ShowSettings = false;
        FolderEditor = null;
        var source = CredentialResolver.FindSource(_data, folderId);
        Editor = new ConnectionEditor
        {
            FolderOptions = options,
            Folder = options.FirstOrDefault(o => o.Id == folderId) ?? options[0],
            InheritSource = source,
            InheritSourcePath = source == null ? "" : _data.GetFolderPath(source.Id),
        };
        SetStatus("Yeni bağlantı");
    }

    private async Task SaveAsync()
    {
        var ed = Editor;
        if (ed == null) return;
        var c = ed.TryBuild();
        if (c == null)
        {
            SetStatus("KAYDEDİLMEDİ: işaretli alanları düzeltin.", true);
            return;
        }
        Busy = true;
        try
        {
            var isNew = ed.IsNew;
            await Store.MutateAsync(d =>
            {
                var i = d.Connections.FindIndex(x => x.Id == c.Id);
                if (i >= 0) { c.LastConnected = d.Connections[i].LastConnected; if (d.Connections[i].FolderId == c.FolderId) c.SortOrder = d.Connections[i].SortOrder; else c.SortOrder = TreeOps.NextConnectionOrder(d, c.FolderId); d.Connections[i] = c; }
                else { c.SortOrder = TreeOps.NextConnectionOrder(d, c.FolderId); d.Connections.Add(c); }
            });
            if (isNew) _app.Log.Write(SecurityEventType.ConnectionAdded, true, $"{(c.Protocol == RemoteProtocol.Rdp ? "RDP" : "SSH")} bağlantısı eklendi.");
            Reload();
            if (Find(Roots, c.Id) is { } node) node.IsSelected = true;
            SetStatus("Kaydedildi.");
        }
        catch (Exception ex)
        {
            SetStatus("KAYDEDİLMEDİ: " + ErrorText.ToUserMessage(ex), true);
        }
        finally { Busy = false; }
    }

    private async Task DuplicateAsync()
    {
        if (SelectedItem is not ConnectionItem ci) return;
        var src = _data.Connections.FirstOrDefault(c => c.Id == ci.Id);
        if (src == null) return;
        var copy = RaJson.Deserialize(RaJson.Serialize(new RaData { Connections = { src } })).Connections[0];
        copy.Id = Guid.NewGuid();
        copy.Name = src.Name + " (kopya)";
        copy.Created = copy.Modified = DateTimeOffset.UtcNow;
        copy.LastConnected = null;
        // Kopya, kaynağın hemen altına yerleşir; kimlik bilgileri dahil tüm ayarlar kopyalanır.
        await Store.MutateAsync(d =>
        {
            d.Connections.Add(copy);
            TreeOps.MoveConnection(d, copy.Id, null, src.Id, DropPosition.After);
        });
        Reload();
        if (Find(Roots, copy.Id) is { } node) node.IsSelected = true;
        ShowSettings = false;
        ActiveSession = null;
        SetStatus("Bağlantı kopyalandı (kimlik bilgileri dahil). Kopyayı düzenleyip kaydedebilirsiniz.");
    }

    private async Task NewFolderAsync(bool sub)
    {
        var parent = sub && SelectedItem is FolderItem f ? f.Id : (Guid?)null;
        var name = Dialogs.Input(sub ? "Alt klasör" : "Yeni klasör", "Klasör adı:");
        if (string.IsNullOrWhiteSpace(name)) return;
        var folder = new RaFolder { Name = name.Trim().Replace('/', '-'), ParentId = parent };
        await Store.MutateAsync(d => { folder.SortOrder = TreeOps.NextFolderOrder(d, parent); d.Folders.Add(folder); });
        Reload();
        SetStatus("Klasör oluşturuldu.");
    }

    private async Task RenameFolderAsync()
    {
        if (SelectedItem is not FolderItem fi) return;
        var name = Dialogs.Input("Yeniden adlandır", "Yeni ad:", fi.Name);
        if (string.IsNullOrWhiteSpace(name) || name.Trim() == fi.Name) return;
        await Store.MutateAsync(d =>
        {
            var f = d.Folders.FirstOrDefault(x => x.Id == fi.Id);
            if (f != null) f.Name = name.Trim().Replace('/', '-');
        });
        Reload();
    }

    private async Task DeleteSelectedAsync()
    {
        var item = SelectedItem;
        if (item == null) return;
        if (item is FolderItem fi)
        {
            var ids = _data.GetSubtree(fi.Id);
            var count = _data.Connections.Count(c => c.FolderId is Guid f && ids.Contains(f));
            var ok = count > 0 || ids.Count > 1
                ? Dialogs.Confirm("Klasörü sil", $"\"{fi.Name}\" klasörü, {ids.Count - 1} alt klasör ve {count} bağlantı kalıcı olarak silinecek.", "Sil", danger: true,
                    requireCheck: $"İçindeki {count} bağlantının da silineceğini anlıyorum.")
                : Dialogs.Confirm("Klasörü sil", $"Boş \"{fi.Name}\" klasörü silinsin mi?", "Sil", danger: true);
            if (!ok) return;
            await Store.MutateAsync(d =>
            {
                d.Folders.RemoveAll(f => ids.Contains(f.Id));
                d.Connections.RemoveAll(c => c.FolderId is Guid f && ids.Contains(f));
            });
            _app.Log.Write(SecurityEventType.ConnectionDeleted, true, $"Klasör silindi ({count} bağlantı).");
        }
        else
        {
            if (!Dialogs.Confirm("Bağlantıyı sil", $"\"{item.Name}\" bağlantısı ve kayıtlı parolası silinsin mi?", "Sil", danger: true)) return;
            await Store.MutateAsync(d => d.Connections.RemoveAll(c => c.Id == item.Id));
            _app.Log.Write(SecurityEventType.ConnectionDeleted, true, "1 bağlantı silindi.");
        }
        Editor = null;
        FolderEditor = null;
        SelectedItem = null;
        Reload();
        SetStatus("Silindi.");
    }

    private async Task CheckPortAsync()
    {
        var ed = Editor;
        if (ed == null) return;
        if (!ConnectionValidation.IsValidHost(ed.Host)) { ed.HostField.Fail("Geçerli bir sunucu adresi girin."); return; }
        var port = int.TryParse(ed.PortText, out var p) ? p : RaConnection.DefaultPort(ed.Protocol);
        Busy = true;
        SetStatus($"{ed.Host}:{port} kontrol ediliyor…");
        try
        {
            var (ok, msg) = await PortProbe.CheckAsync(ed.Host.Trim(), port, TimeSpan.FromSeconds(4));
            SetStatus(msg, !ok);
        }
        finally { Busy = false; }
    }

    private void Copy(string? text, string what)
    {
        if (string.IsNullOrEmpty(text)) return;
        try
        {
            _app.CopySensitive(text);
            SetStatus($"{what} panoya kopyalandı; {_app.Settings.ClipboardClearSeconds} sn sonra temizlenecek.");
        }
        catch { SetStatus("Panoya erişilemedi.", true); }
    }

    // ---------------- Oturumlar ----------------

    public void ConnectTo(Guid? id)
    {
        if (id is not Guid cid) return;
        var store = _app.Store;
        if (store == null) return;
        var conn = store.Snapshot().Connections.FirstOrDefault(c => c.Id == cid);
        if (conn == null) { SetStatus("Önce bağlantıyı kaydedin.", true); return; }
        if (!ConnectionValidation.IsValidHost(conn.Host)) { SetStatus("Sunucu adresi geçersiz.", true); return; }
        var creds = CredentialResolver.Resolve(store.Snapshot(), conn);
        conn.Username = creds.Username;
        conn.Password = creds.Password;
        conn.Domain = creds.Domain;
        try
        {
            SessionBase session;
            if (conn.Protocol == RemoteProtocol.Rdp)
            {
                if (!RdpAxHost.IsAvailable(out _)) throw new CryptonException("Windows Uzak Masaüstü istemcisi (mstscax.dll) bulunamadı.");
                session = new RdpSession(conn); // RdpSession parolayı denetime verdikten sonra kendi kopyasından siler
            }
            else
            {
                var ssh = SshCommand.FindSshExe() ?? throw new CryptonException("Windows OpenSSH istemcisi bulunamadı (Ayarlar → Uygulamalar → İsteğe bağlı özellikler → OpenSSH İstemcisi).");
                if (!string.IsNullOrEmpty(conn.Password)) _app.CopySensitive(conn.Password);
                session = new SshSession(conn, ssh);
                conn.Password = "";
                if (session.State == SessionState.Connected && _app.Settings.ClipboardClearSeconds > 0)
                    SetStatus($"SSH terminali açıldı. Parola istenirse sağ tıkla yapıştırın (pano {_app.Settings.ClipboardClearSeconds} sn sonra temizlenir).");
            }
            session.StateChanged += OnSessionStateChanged;
            Sessions.Add(session);
            ActiveSession = session;
            Raise(nameof(LiveSessionCount));
            Raise(nameof(DashboardSummary));
            _app.Log.Write(SecurityEventType.SessionStarted, true, $"{(conn.Protocol == RemoteProtocol.Rdp ? "RDP" : "SSH")} → {conn.Host}:{conn.EffectivePort}");
            var now = DateTimeOffset.UtcNow;
            if (_data.Connections.FirstOrDefault(x => x.Id == cid) is { } local) local.LastConnected = now;
            RefreshDashboard();
            _ = store.MutateAsync(d =>
            {
                var c = d.Connections.FirstOrDefault(x => x.Id == cid);
                if (c != null) c.LastConnected = now;
            });
        }
        catch (Exception ex)
        {
            _app.Log.Write(SecurityEventType.SessionFailed, false, $"{conn.Host}: {ErrorText.ToUserMessage(ex)}");
            SetStatus("Bağlanılamadı: " + (ex is CryptonException ? ex.Message : ErrorText.ToUserMessage(ex)), true);
        }
    }

    private void OnSessionStateChanged(SessionBase s, SessionState state)
    {
        Raise(nameof(LiveSessionCount));
        Raise(nameof(DashboardSummary));
        if (state == SessionState.Failed) _app.Log.Write(SecurityEventType.SessionFailed, false, $"{s.Target}: {s.StatusText}");
        else if (state == SessionState.Disconnected) _app.Log.Write(SecurityEventType.SessionEnded, true, s.Target);
        CommandManager.InvalidateRequerySuggested();
    }

    public void Close(SessionBase? s)
    {
        if (s == null) return;
        var idx = Sessions.IndexOf(s);
        s.StateChanged -= OnSessionStateChanged;
        s.Dispose();
        Sessions.Remove(s);
        if (ReferenceEquals(ActiveSession, s))
            ActiveSession = Sessions.Count == 0 ? null : Sessions[Math.Clamp(idx - 1, 0, Sessions.Count - 1)];
        Raise(nameof(LiveSessionCount));
        Raise(nameof(DashboardSummary));
    }

    public void CloseAll()
    {
        foreach (var s in Sessions.ToList()) Close(s);
    }
}

public sealed class SettingsViewModel : ObservableObject
{
    private readonly AppController _app;
    private string? _status;
    private bool _error;
    private bool _busy;

    public SettingsViewModel(AppController app)
    {
        _app = app;
        InactivityMinutes = app.Settings.InactivityLockMinutes;
        ClipboardSeconds = app.Settings.ClipboardClearSeconds;
        DisconnectOnLock = app.Settings.DisconnectOnLock;
        SaveCommand = new RelayCommand(DoSave);
        Export = new RelayCommand(DoExport);
        OpenData = new RelayCommand(() => System.Diagnostics.Process.Start(new System.Diagnostics.ProcessStartInfo("explorer.exe", $"\"{_app.DataDir}\"") { UseShellExecute = true }));
    }

    private int _section;

    /// <summary>Alt menü: 0 Hareketsizlikte kilitle, 1 Ana parolayı değiştir, 2 Yedek ve veriler, 3 Bağlantıları aktar, 4 Güvenlik olayları.</summary>
    public int Section
    {
        get => _section;
        set
        {
            if (!Set(ref _section, value)) return;
            Status = null;
            Raise(nameof(IsGeneral));
            Raise(nameof(IsPassword));
            Raise(nameof(IsData));
            Raise(nameof(IsConnectionsPack));
            Raise(nameof(IsEvents));
        }
    }
    public bool IsGeneral => Section == 0;
    public bool IsPassword => Section == 1;
    public bool IsData => Section == 2;
    public bool IsConnectionsPack => Section == 3;
    public bool IsEvents => Section == 4;

    public int InactivityMinutes { get; set; }
    public int ClipboardSeconds { get; set; }
    public bool DisconnectOnLock { get; set; }
    public string DataDir => _app.DataDir;
    public ObservableCollection<SecurityEvent> Events { get; } = new();
    public FieldState CurPwField { get; } = new();
    public FieldState NewPwField { get; } = new();
    public FieldState NewPw2Field { get; } = new();
    public string? Status { get => _status; set => Set(ref _status, value); }
    public bool StatusIsError { get => _error; set => Set(ref _error, value); }
    public bool Busy { get => _busy; set => Set(ref _busy, value); }
    public ICommand SaveCommand { get; }
    public ICommand Export { get; }
    public ICommand OpenData { get; }

    public void Refresh()
    {
        Events.Clear();
        foreach (var e in _app.Log.ReadAll().Take(500)) Events.Add(e);
    }

    private void DoSave()
    {
        _app.Settings.InactivityLockMinutes = InactivityMinutes;
        _app.Settings.ClipboardClearSeconds = ClipboardSeconds;
        _app.Settings.DisconnectOnLock = DisconnectOnLock;
        try { _app.SaveSettings(); Status = "Ayarlar kaydedildi."; StatusIsError = false; }
        catch (Exception ex) { Status = ErrorText.ToUserMessage(ex); StatusIsError = true; }
    }

    private void DoExport()
    {
        var dlg = new SaveFileDialog { Title = "Şifreli yedeği kaydet", FileName = $"CryptonRemoteAccess-{DateTime.Now:yyyyMMdd-HHmm}.cra", Filter = "Crypton Remote Access kasası (*.cra)|*.cra" };
        if (dlg.ShowDialog() != true) return;
        try { _app.ExportBackup(dlg.FileName); Status = "Şifreli yedek kaydedildi: " + dlg.FileName; StatusIsError = false; }
        catch (Exception ex) { Status = "Yedek alınamadı: " + ErrorText.ToUserMessage(ex); StatusIsError = true; }
        Refresh();
    }

    public async Task ChangePasswordAsync(SecureString current, SecureString next, SecureString confirm)
    {
        CurPwField.Clear(); NewPwField.Clear(); NewPw2Field.Clear();
        if (current.Length == 0) CurPwField.Fail("Mevcut ana parola zorunludur.");
        if (next.Length == 0) NewPwField.Fail("Yeni ana parola zorunludur.");
        else if (next.Length < 10) NewPwField.Fail("Yeni ana parola en az 10 karakter olmalı.");
        if (confirm.Length == 0) NewPw2Field.Fail("Yeni ana parolayı tekrar girin.");
        else if (!NewPwField.HasError && !PasswordInput.AreEqual(next, confirm)) NewPw2Field.Fail("Yeni parolalar aynı değil.");
        if (CurPwField.HasError || NewPwField.HasError || NewPw2Field.HasError) return;
        Busy = true;
        Status = "Ana parola değiştiriliyor…";
        StatusIsError = false;
        try
        {
            await _app.ChangeMasterPasswordAsync(current, next);
            Status = "Ana parola değiştirildi. Eski yedekler eski parolayla açılmaya devam eder.";
        }
        catch (Exception ex) { Status = "DEĞİŞTİRİLMEDİ: " + ErrorText.ToUserMessage(ex); StatusIsError = true; }
        finally { Busy = false; Refresh(); }
    }
}
