using System.Windows;
using System.Windows.Controls;
using System.Windows.Input;
using System.Windows.Media;
using Crypton.RemoteAccess.App.ViewModels;
using Crypton.RemoteAccess.Core.Tools;

namespace Crypton.RemoteAccess.App.Views;

public partial class WorkspaceView : UserControl
{
    public WorkspaceView()
    {
        InitializeComponent();
        InputBindings.Add(new KeyBinding(new Mvvm.RelayCommand(() => { Search.Focus(); Search.SelectAll(); }), Key.F, ModifierKeys.Control));
    }

    private static TreeViewItem? ItemFrom(object source)
    {
        var d = source as DependencyObject;
        while (d != null && d is not TreeViewItem) d = VisualTreeHelper.GetParent(d);
        return d as TreeViewItem;
    }

    /// <summary>Sağ tıklanan öğeyi önce seçer; menü işlemleri o öğeye uygulanır.</summary>
    private void Tree_PreviewMouseRightButtonDown(object sender, MouseButtonEventArgs e)
    {
        if (ItemFrom(e.OriginalSource) is { } item)
        {
            item.IsSelected = true;
            item.Focus();
        }
    }

    /// <summary>Ağaçta bir öğeye tıklamak ayrıntıları (yönetim görünümünü) açar.</summary>
    private void Tree_PreviewMouseLeftButtonUp(object sender, MouseButtonEventArgs e)
    {
        if (ItemFrom(e.OriginalSource) != null && DataContext is WorkspaceViewModel vm)
        {
            vm.ShowSettings = false;
            vm.ActiveSession = null;
        }
    }

    private void Tree_MouseDoubleClick(object sender, MouseButtonEventArgs e)
    {
        if (ItemFrom(e.OriginalSource)?.DataContext is ConnectionItem c && DataContext is WorkspaceViewModel vm)
        {
            vm.ConnectTo(c.Id);
            e.Handled = true;
        }
    }

    /// <summary>Dashboard sunucu satırında çift tıklayınca bağlanır.</summary>
    private void DashboardConnection_MouseLeftButtonDown(object sender, MouseButtonEventArgs e)
    {
        if (e.ClickCount < 2) return;
        if (sender is FrameworkElement { DataContext: DashboardConnection d } && DataContext is WorkspaceViewModel vm)
        {
            vm.ConnectTo(d.Id);
            e.Handled = true;
        }
    }

    private void DashboardFolder_MouseLeftButtonUp(object sender, MouseButtonEventArgs e)
    {
        if (sender is FrameworkElement { DataContext: DashboardFolder f } && DataContext is WorkspaceViewModel vm)
        {
            vm.OpenDashboardFolder.Execute(f);
            e.Handled = true;
        }
    }

    // ---------------- Sürükle-bırak ----------------

    private const string DragFormat = "CryptonRemoteAccess.TreeItem";
    private Point? _dragStart;
    private TreeItem? _hinted;

    private void Tree_PreviewMouseLeftButtonDown(object sender, MouseButtonEventArgs e)
    {
        _dragStart = ItemFrom(e.OriginalSource) != null ? e.GetPosition(Tree) : null;
    }

    private void Tree_PreviewMouseMove(object sender, MouseEventArgs e)
    {
        if (_dragStart is not Point start || e.LeftButton != MouseButtonState.Pressed) return;
        var pos = e.GetPosition(Tree);
        if (Math.Abs(pos.X - start.X) < SystemParameters.MinimumHorizontalDragDistance &&
            Math.Abs(pos.Y - start.Y) < SystemParameters.MinimumVerticalDragDistance) return;
        _dragStart = null;
        if (ItemFrom(e.OriginalSource)?.DataContext is not TreeItem item) return;
        // Yalnızca öğe kimliği taşınır; başka programa bırakılsa bile kimlik bilgisi sızmaz.
        DragDrop.DoDragDrop(Tree, new DataObject(DragFormat, item.Id.ToString()), DragDropEffects.Move);
        SetHint(null, DropHint.None);
    }

    private TreeItem? Dragged(DragEventArgs e)
    {
        if (DataContext is not WorkspaceViewModel vm || e.Data.GetData(DragFormat) is not string s || !Guid.TryParse(s, out var id)) return null;
        return FindItem(vm.Roots, id);
    }

    private static TreeItem? FindItem(IEnumerable<TreeItem> items, Guid id)
    {
        foreach (var i in items)
        {
            if (i.Id == id) return i;
            if (FindItem(i.Children, id) is { } r) return r;
        }
        return null;
    }

    /// <summary>Hedef öğe ve bırakma konumu: satırın üst %30'u önüne, alt %30'u arkasına, ortası içine (klasörse).</summary>
    private (TreeItem? target, DropPosition pos) Target(DragEventArgs e)
    {
        var tvi = ItemFrom(e.OriginalSource);
        if (tvi?.DataContext is not TreeItem target) return (null, DropPosition.Inside);
        var row = tvi.Template.FindName("row", tvi) as FrameworkElement ?? tvi;
        var y = e.GetPosition(row).Y;
        var h = Math.Max(row.ActualHeight, 1);
        if (target.IsFolder)
            return (target, y < h * 0.3 ? DropPosition.Before : y > h * 0.7 ? DropPosition.After : DropPosition.Inside);
        return (target, y < h * 0.5 ? DropPosition.Before : DropPosition.After);
    }

    private void Tree_DragOver(object sender, DragEventArgs e)
    {
        e.Handled = true;
        var dragged = Dragged(e);
        if (dragged == null || DataContext is not WorkspaceViewModel vm) { e.Effects = DragDropEffects.None; return; }
        var (target, pos) = Target(e);
        var ok = vm.CanDrop(dragged, target, pos);
        e.Effects = ok ? DragDropEffects.Move : DragDropEffects.None;
        SetHint(ok ? target : null, pos switch { DropPosition.Before => DropHint.Before, DropPosition.After => DropHint.After, _ => DropHint.Inside });
    }

    private void Tree_DragLeave(object sender, DragEventArgs e) => SetHint(null, DropHint.None);

    private async void Tree_Drop(object sender, DragEventArgs e)
    {
        var dragged = Dragged(e);
        var (target, pos) = Target(e);
        SetHint(null, DropHint.None);
        if (dragged == null || DataContext is not WorkspaceViewModel vm) return;
        e.Handled = true;
        await vm.DropAsync(dragged, target, pos);
    }

    private void SetHint(TreeItem? item, DropHint hint)
    {
        if (_hinted != null && !ReferenceEquals(_hinted, item)) _hinted.DropHint = DropHint.None;
        _hinted = item;
        if (item != null) item.DropHint = hint;
    }

    private async void ChangePw_Click(object sender, RoutedEventArgs e)
    {
        if (DataContext is not WorkspaceViewModel vm) return;
        await vm.Settings.ChangePasswordAsync(CurPw.SecurePassword, NewPw.SecurePassword, NewPw2.SecurePassword);
        CurPw.Clear();
        NewPw.Clear();
        NewPw2.Clear();
    }
}
