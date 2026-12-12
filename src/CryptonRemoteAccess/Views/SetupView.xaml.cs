using System.Windows;
using System.Windows.Controls;
using Crypton.RemoteAccess.App.ViewModels;

namespace Crypton.RemoteAccess.App.Views;

public partial class SetupView : UserControl
{
    public SetupView() => InitializeComponent();

    private async void Create_Click(object sender, RoutedEventArgs e)
    {
        if (DataContext is not SetupViewModel vm) return;
        await vm.CreateAsync(NewPw.SecurePassword, NewPw2.SecurePassword);
        NewPw.Clear();
        NewPw2.Clear();
    }
}
