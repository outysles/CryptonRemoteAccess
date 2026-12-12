using System.Windows;
using System.Windows.Input;
using Crypton.RemoteAccess.App.ViewModels;

namespace Crypton.RemoteAccess.App;

public partial class MainWindow : Window
{
    public MainWindow()
    {
        InitializeComponent();
        InputBindings.Add(new KeyBinding(new Mvvm.RelayCommand(DoLock), Key.L, ModifierKeys.Control));
    }

    private void DoLock() => (DataContext as MainViewModel)?.App.Lock("Kullanıcı kilitledi.");

    private void Lock_Click(object sender, RoutedEventArgs e) => DoLock();
}
