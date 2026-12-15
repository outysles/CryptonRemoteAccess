using System.Security;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Media;
using Crypton.RemoteAccess.Core.Tools;

namespace Crypton.RemoteAccess.App.Services;

/// <summary>Tema ile uyumlu, kodla oluşturulan basit diyaloglar.</summary>
public static class Dialogs
{
    private static Window NewWindow(string title, double width = 460)
    {
        var w = new Window
        {
            Title = title,
            Width = width,
            SizeToContent = SizeToContent.Height,
            ResizeMode = ResizeMode.NoResize,
            WindowStartupLocation = WindowStartupLocation.CenterOwner,
            ShowInTaskbar = false,
            Style = (Style)Application.Current.FindResource("CryptonWindow"),
        };
        var owner = Application.Current.MainWindow;
        if (owner != null && owner.IsVisible && owner != w) w.Owner = owner;
        else w.WindowStartupLocation = WindowStartupLocation.CenterScreen;
        return w;
    }

    private static TextBlock Text(string s, string? style = null)
    {
        var t = new TextBlock { Text = s, TextWrapping = TextWrapping.Wrap, Margin = new Thickness(0, 0, 0, 10) };
        if (style != null) t.Style = (Style)Application.Current.FindResource(style);
        return t;
    }

    private static TextBlock FieldError() => new()
    {
        Style = (Style)Application.Current.FindResource("FieldError"),
        Visibility = Visibility.Collapsed,
    };

    private static StackPanel Buttons(params Button[] buttons)
    {
        var p = new StackPanel { Orientation = Orientation.Horizontal, HorizontalAlignment = HorizontalAlignment.Right, Margin = new Thickness(0, 14, 0, 0) };
        foreach (var b in buttons) p.Children.Add(b);
        return p;
    }

    private static Button Btn(string text, bool accent = false, bool danger = false)
    {
        var b = new Button { Content = text, MinWidth = 90 };
        if (accent) b.Style = (Style)Application.Current.FindResource("AccentButton");
        if (danger) b.Style = (Style)Application.Current.FindResource("DangerButton");
        return b;
    }

    public static string? Input(string title, string prompt, string initial = "")
    {
        var w = NewWindow(title);
        var box = new TextBox { Text = initial, MaxLength = 256 };
        var ok = Btn("Tamam", accent: true);
        ok.IsDefault = true;
        var cancel = Btn("İptal");
        cancel.IsCancel = true;
        string? result = null;
        var err = FieldError();
        ok.Click += (_, _) =>
        {
            if (string.IsNullOrWhiteSpace(box.Text))
            {
                err.Text = "Bu alan zorunludur.";
                err.Visibility = Visibility.Visible;
                Shake.Flag(box);
                return;
            }
            result = box.Text;
            w.DialogResult = true;
        };
        box.TextChanged += (_, _) => { err.Visibility = Visibility.Collapsed; Shake.Clear(box); };
        var root = new StackPanel { Margin = new Thickness(20) };
        root.Children.Add(Text(prompt));
        root.Children.Add(box);
        root.Children.Add(err);
        root.Children.Add(Buttons(ok, cancel));
        w.Content = root;
        w.Loaded += (_, _) => { box.Focus(); box.SelectAll(); };
        return w.ShowDialog() == true ? result : null;
    }

    /// <summary>Onay. <paramref name="requireCheck"/> verilirse onay kutusu işaretlenmeden düğme etkinleşmez.</summary>
    public static bool Confirm(string title, string message, string confirmText = "Evet", bool danger = false, string? requireCheck = null)
    {
        var w = NewWindow(title, width: 440);
        var ok = Btn(confirmText, accent: !danger, danger: danger);
        var cancel = Btn("Vazgeç");
        cancel.IsCancel = true;
        cancel.IsDefault = true;
        ok.Click += (_, _) => w.DialogResult = true;

        var body = new StackPanel { Margin = new Thickness(22, 20, 22, 8) };
        body.Children.Add(DialogHeader(
            title,
            message,
            glyph: danger ? "\uE7BA" : "\uE946",
            softBrush: danger ? "DangerSoft" : "AccentSoft",
            iconBrush: danger ? "Danger" : "Accent"));

        if (requireCheck != null)
        {
            var cb = new CheckBox
            {
                Margin = new Thickness(0, 14, 0, 0),
                Content = new TextBlock { Text = requireCheck, TextWrapping = TextWrapping.Wrap },
            };
            ok.IsEnabled = false;
            cb.Checked += (_, _) => ok.IsEnabled = true;
            cb.Unchecked += (_, _) => ok.IsEnabled = false;
            body.Children.Add(cb);
        }

        var actions = Buttons(ok, cancel);
        actions.Margin = new Thickness(0);
        w.Content = DialogShell(body, actions);
        return w.ShowDialog() == true;
    }

    public static void Info(string title, string message, bool error = false)
    {
        var w = NewWindow(title, width: 440);
        var ok = Btn("Tamam", accent: !error, danger: error);
        ok.IsDefault = true;
        ok.IsCancel = true;
        ok.Click += (_, _) => w.DialogResult = true;

        var body = new StackPanel { Margin = new Thickness(22, 20, 22, 8) };
        body.Children.Add(DialogHeader(
            title,
            message,
            glyph: error ? "\uE783" : "\uE946",
            softBrush: error ? "DangerSoft" : "AccentSoft",
            iconBrush: error ? "Danger" : "Accent"));

        var actions = Buttons(ok);
        actions.Margin = new Thickness(0);
        w.Content = DialogShell(body, actions);
        w.ShowDialog();
    }

    private static DockPanel DialogHeader(string title, string message, string glyph, string softBrush, string iconBrush)
    {
        var icon = new Border
        {
            Width = 40,
            Height = 40,
            CornerRadius = new CornerRadius(8),
            Background = (Brush)Application.Current.FindResource(softBrush),
            Margin = new Thickness(0, 0, 14, 0),
            VerticalAlignment = VerticalAlignment.Top,
            Child = new TextBlock
            {
                Text = glyph,
                Style = (Style)Application.Current.FindResource("Icon"),
                FontSize = 17,
                Foreground = (Brush)Application.Current.FindResource(iconBrush),
                HorizontalAlignment = HorizontalAlignment.Center,
                VerticalAlignment = VerticalAlignment.Center,
            },
        };
        DockPanel.SetDock(icon, Dock.Left);

        var texts = new StackPanel { VerticalAlignment = VerticalAlignment.Center };
        texts.Children.Add(new TextBlock
        {
            Text = title,
            FontSize = 15,
            FontWeight = FontWeights.SemiBold,
            Margin = new Thickness(0, 0, 0, 6),
        });
        texts.Children.Add(new TextBlock
        {
            Text = message,
            TextWrapping = TextWrapping.Wrap,
            FontSize = 12.5,
            Foreground = (Brush)Application.Current.FindResource("TextDim"),
            LineHeight = 18,
        });

        return new DockPanel { LastChildFill = true, Children = { icon, texts } };
    }

    private static Border DialogShell(UIElement body, UIElement buttons)
    {
        var footer = new Border
        {
            Background = (Brush)Application.Current.FindResource("Bg1"),
            BorderBrush = (Brush)Application.Current.FindResource("BorderBrush"),
            BorderThickness = new Thickness(0, 1, 0, 0),
            Padding = new Thickness(16, 12, 16, 12),
            Child = buttons,
        };
        DockPanel.SetDock(footer, Dock.Bottom);

        return new Border
        {
            Background = (Brush)Application.Current.FindResource("Bg0"),
            Child = new DockPanel { LastChildFill = true, Children = { footer, body } },
        };
    }

    /// <summary>Parola ister. Dönen SecureString'i çağıran Dispose etmelidir.</summary>
    public static SecureString? AskPassword(string title, string prompt)
    {
        var w = NewWindow(title);
        var pb = new PasswordBox();
        var ok = Btn("Tamam", accent: true);
        ok.IsDefault = true;
        var cancel = Btn("İptal");
        cancel.IsCancel = true;
        SecureString? result = null;
        var err = FieldError();
        ok.Click += (_, _) =>
        {
            if (pb.SecurePassword.Length == 0)
            {
                err.Text = "Parola zorunludur.";
                err.Visibility = Visibility.Visible;
                Shake.Flag(pb);
                return;
            }
            result = pb.SecurePassword.Copy();
            w.DialogResult = true;
        };
        pb.PasswordChanged += (_, _) => { err.Visibility = Visibility.Collapsed; Shake.Clear(pb); };
        var root = new StackPanel { Margin = new Thickness(20) };
        root.Children.Add(Text(prompt));
        root.Children.Add(pb);
        root.Children.Add(err);
        root.Children.Add(Buttons(ok, cancel));
        w.Content = root;
        w.Loaded += (_, _) => pb.Focus();
        var shown = w.ShowDialog() == true;
        pb.Clear();
        return shown ? result : null;
    }

    /// <summary>Yeni parola + tekrar. Dönen SecureString'i çağıran Dispose etmelidir.</summary>
    public static SecureString? AskNewPassword(string title, string prompt, int minLength = 8)
    {
        var w = NewWindow(title, width: 480);
        var pb1 = new PasswordBox();
        var pb2 = new PasswordBox { Margin = new Thickness(0, 8, 0, 0) };
        var ok = Btn("Tamam", accent: true);
        ok.IsDefault = true;
        var cancel = Btn("İptal");
        cancel.IsCancel = true;
        SecureString? result = null;
        var err = FieldError();
        ok.Click += (_, _) =>
        {
            if (pb1.SecurePassword.Length == 0)
            {
                err.Text = "Parola zorunludur.";
                err.Visibility = Visibility.Visible;
                Shake.Flag(pb1);
                return;
            }
            if (pb1.SecurePassword.Length < minLength)
            {
                err.Text = $"Parola en az {minLength} karakter olmalı.";
                err.Visibility = Visibility.Visible;
                Shake.Flag(pb1);
                return;
            }
            if (!PasswordInput.AreEqual(pb1.SecurePassword, pb2.SecurePassword))
            {
                err.Text = "Parolalar aynı değil.";
                err.Visibility = Visibility.Visible;
                Shake.Flag(pb2);
                return;
            }
            result = pb1.SecurePassword.Copy();
            w.DialogResult = true;
        };
        void ClearErr(object? _, RoutedEventArgs __)
        {
            err.Visibility = Visibility.Collapsed;
            Shake.Clear(pb1);
            Shake.Clear(pb2);
        }
        pb1.PasswordChanged += ClearErr;
        pb2.PasswordChanged += ClearErr;
        var root = new StackPanel { Margin = new Thickness(20) };
        root.Children.Add(Text(prompt));
        root.Children.Add(Text("Parola", "Label"));
        root.Children.Add(pb1);
        root.Children.Add(Text("Parola (tekrar)", "Label"));
        root.Children.Add(pb2);
        root.Children.Add(err);
        root.Children.Add(Buttons(ok, cancel));
        w.Content = root;
        w.Loaded += (_, _) => pb1.Focus();
        var shown = w.ShowDialog() == true;
        pb1.Clear();
        pb2.Clear();
        return shown ? result : null;
    }

    /// <summary>Bağlantı paketi içe aktarım modu. İptalde null.</summary>
    public static ConnectionsPack.ImportMode? AskConnectionsImportMode(int folderCount, int connectionCount)
    {
        var w = NewWindow("Bağlantı paketini içe aktar", width: 520);
        var newRoot = new RadioButton
        {
            Content = new TextBlock
            {
                TextWrapping = TextWrapping.Wrap,
                Text = "Yeni kök klasöre aktar (önerilen)\nÖrn. \"İçe aktarım (tarih)\" altına yerleştirilir; mevcut ağaç korunur.",
            },
            IsChecked = true,
            Margin = new Thickness(0, 0, 0, 10),
        };
        var merge = new RadioButton
        {
            Content = new TextBlock
            {
                TextWrapping = TextWrapping.Wrap,
                Text = "Mevcut ağaca birleştir\nPaket kökündeki klasör ve bağlantılar mevcut kök seviyesine eklenir.",
            },
            Margin = new Thickness(0, 0, 0, 10),
        };
        var replace = new RadioButton
        {
            Content = new TextBlock
            {
                TextWrapping = TextWrapping.Wrap,
                Text = "Tümünü değiştir\nMevcut klasör ve bağlantılar silinir; yalnızca paket içeriği kalır.",
            },
            Margin = new Thickness(0, 0, 0, 4),
        };
        var ok = Btn("İçe aktar", accent: true);
        ok.IsDefault = true;
        var cancel = Btn("İptal");
        cancel.IsCancel = true;
        ConnectionsPack.ImportMode? result = null;
        ok.Click += (_, _) =>
        {
            if (replace.IsChecked == true)
            {
                if (!Confirm("Tümünü değiştir",
                        "Mevcut tüm klasör ve bağlantılar kalıcı olarak silinecek. Bu işlem geri alınamaz.",
                        "Sil ve içe aktar", danger: true,
                        requireCheck: "Mevcut bağlantı ağacını silmeyi onaylıyorum"))
                    return;
                result = ConnectionsPack.ImportMode.Replace;
            }
            else if (merge.IsChecked == true)
                result = ConnectionsPack.ImportMode.Merge;
            else
                result = ConnectionsPack.ImportMode.NewRootFolder;
            w.DialogResult = true;
        };
        var root = new StackPanel { Margin = new Thickness(20) };
        root.Children.Add(Text($"{folderCount} klasör ve {connectionCount} bağlantı içe aktarılacak (kimlik bilgileri, yapı ve RDP/SSH ayarlarıyla). Dosya şifreli bir Crypton bağlantı paketidir; kasa yedeğinden (.cra) farklıdır."));
        root.Children.Add(newRoot);
        root.Children.Add(merge);
        root.Children.Add(replace);
        root.Children.Add(Buttons(ok, cancel));
        w.Content = root;
        return w.ShowDialog() == true ? result : null;
    }
}
