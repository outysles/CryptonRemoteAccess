using System.Windows;
using Crypton.RemoteAccess.App.Mvvm;
using Crypton.RemoteAccess.App.Services;
using Crypton.RemoteAccess.App.ViewModels;
using Crypton.RemoteAccess.Core.Model;

namespace Crypton.RemoteAccess.App;

public partial class App : Application
{
    private Mutex? _single;
    private AppController? _controller;
    private MainViewModel? _vm;
    private bool _exiting;

    protected override void OnStartup(StartupEventArgs e)
    {
        base.OnStartup(e);
        _single = new Mutex(true, @"Local\CryptonRemoteAccess.SingleInstance", out var first);
        if (!first)
        {
            MessageBox.Show("Crypton Remote Access zaten çalışıyor.", "Crypton Remote Access", MessageBoxButton.OK, MessageBoxImage.Information);
            Shutdown();
            return;
        }
        // Hata ayrıntıları (yığın izi, değerler) diske veya ağa yazılmaz.
        DispatcherUnhandledException += (_, args) =>
        {
            args.Handled = true;
            Dialogs.Info("Hata", ErrorText.ToUserMessage(args.Exception), error: true);
        };
        AsyncCommand.ErrorHandler = ex => Dialogs.Info("Hata", ErrorText.ToUserMessage(ex), error: true);

        _controller = new AppController(Dispatcher);
        _vm = new MainViewModel(_controller);
        var w = new MainWindow { DataContext = _vm };
        MainWindow = w;
        w.Closing += OnClosing;
        SessionEnding += (_, _) => ExitApp();
        w.Show();
    }

    private void OnClosing(object? sender, System.ComponentModel.CancelEventArgs e)
    {
        if (_exiting) return;
        var live = _vm?.Workspace?.LiveSessionCount ?? 0;
        var sessionText = live == 1
            ? "1 açık uzak oturum kapatılacak."
            : $"{live} açık uzak oturum kapatılacak.";
        if (live > 0 && !Dialogs.Confirm("Çıkış", $"{sessionText} Uygulamadan çıkmak istiyor musunuz?", "Çık", danger: true))
        {
            e.Cancel = true;
            return;
        }
        e.Cancel = true;
        Dispatcher.BeginInvoke(ExitApp);
    }

    private void ExitApp()
    {
        if (_exiting) return;
        _exiting = true;
        try { _vm?.Workspace?.CloseAll(); } catch { }
        try { _controller?.Shutdown(); } catch { }
        try { MainWindow?.Close(); } catch { }
        Shutdown();
    }

    protected override void OnExit(ExitEventArgs e)
    {
        try { _single?.ReleaseMutex(); } catch { }
        base.OnExit(e);
        Environment.Exit(e.ApplicationExitCode);
    }
}
