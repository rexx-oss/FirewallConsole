using System;
using System.Collections.Generic;
using System.Collections.ObjectModel;
using System.Diagnostics;
using System.IO;
using System.Linq;
using System.Runtime.InteropServices;
using System.Threading.Tasks;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Controls.Primitives;
using System.Windows.Input;
using System.Windows.Interop;
using System.Windows.Media.Imaging;
using System.Windows.Threading;
using FirewallConsole.Firewall;
using FirewallConsole.Models;
using FirewallConsole.Monitoring;
using WinForms = System.Windows.Forms;
using Application = System.Windows.Application;
using ContextMenu = System.Windows.Controls.ContextMenu;
using DataGrid = System.Windows.Controls.DataGrid;
using DragEventArgs = System.Windows.DragEventArgs;
using MenuItem = System.Windows.Controls.MenuItem;
using MessageBox = System.Windows.MessageBox;

namespace FirewallConsole;

public partial class MainWindow : Window
{
    private readonly FirewallEngine _engine = new();
    private List<FirewallRuleModel> _allRules = new();
    private readonly ObservableCollection<BlockedConnectionModel> _blockedLogs = new();
    private readonly BlockedConnectionMonitor _monitor = new();
    private bool _isWhitelistMode = true;
    private WinForms.NotifyIcon? _notifyIcon;
    private ContextMenu? _trayContextMenu;
    private MenuItem? _trayModeMenuItem;
    private readonly DispatcherTimer _watchdogTimer = new();
    private bool _isClosingFromTray = false;
    private RuleChangeWatcher? _ruleWatcher;
    private bool _passScheduled;
    private bool _passRunning;
    private bool _passDirty;
    private bool _loadingSettings;

    [DllImport("psapi.dll")]
    private static extern bool EmptyWorkingSet(IntPtr hProcess);

    [DllImport("dwmapi.dll")]
    private static extern int DwmSetWindowAttribute(IntPtr hwnd, int attr, ref int attrValue, int attrSize);

    [DllImport("user32.dll")]
    private static extern bool SetForegroundWindow(IntPtr hWnd);

    public static void TrimWorkingSet()
    {
        GC.Collect(2, GCCollectionMode.Aggressive, true, true);
        GC.WaitForPendingFinalizers();
        try
        {
            using var proc = Process.GetCurrentProcess();
            EmptyWorkingSet(proc.Handle);
        }
        catch { }
    }

    public MainWindow()
    {
        InitializeComponent();
        InitializeTrayAndIcons();
        BlockedGrid.ItemsSource = _blockedLogs;
        _monitor.BlockedConnectionReceived += Monitor_BlockedConnectionReceived;

        SourceInitialized += (s, e) => ApplyTitleBarTheme();
        Loaded += MainWindow_Loaded;

        _watchdogTimer.Interval = TimeSpan.FromSeconds(15);
        // Slow safety net only: the registry watcher (started in MainWindow_Loaded) reacts to rule changes instantly.
        _watchdogTimer.Tick += (s, e) => ScheduleQuarantinePass();
    }

    private void ApplyTitleBarTheme()
    {
        var hwnd = new WindowInteropHelper(this).Handle;
        if (hwnd == IntPtr.Zero) return;

        string theme = App.Config.GetValue("Settings", "Theme", "Light");
        int useDark = theme.Equals("Dark", StringComparison.OrdinalIgnoreCase) ? 1 : 0;

        if (DwmSetWindowAttribute(hwnd, 20, ref useDark, sizeof(int)) != 0)
        {
            DwmSetWindowAttribute(hwnd, 19, ref useDark, sizeof(int));
        }
    }

    private void Monitor_BlockedConnectionReceived(BlockedConnectionModel item)
    {
        Dispatcher.Invoke(() =>
        {
            _blockedLogs.Insert(0, item);
            if (_blockedLogs.Count > 300)
            {
                _blockedLogs.RemoveAt(_blockedLogs.Count - 1);
            }
        });
    }

    private void InitializeTrayAndIcons()
    {
        _notifyIcon = new WinForms.NotifyIcon
        {
            Text = "Firewall Console",
            Visible = true
        };

        // The window / taskbar icon comes from Icon="icon.ico" in MainWindow.xaml (multi-size .ico,
        // WPF picks the best frame for the current DPI). The tray icon is loaded from the same
        // embedded .ico at the exact small-icon size of the system, so it is not rescaled.
        try
        {
            var sri = Application.GetResourceStream(new Uri("pack://application:,,,/icon.ico", UriKind.Absolute));
            if (sri != null)
            {
                using var iconStream = sri.Stream;
                _notifyIcon.Icon = new System.Drawing.Icon(iconStream, WinForms.SystemInformation.SmallIconSize);
            }
            else
            {
                _notifyIcon.Icon = System.Drawing.SystemIcons.Application;
            }
        }
        catch
        {
            _notifyIcon.Icon = System.Drawing.SystemIcons.Application;
        }

        _trayContextMenu = new ContextMenu
        {
            Placement = PlacementMode.MousePoint
        };

        var openItem = new MenuItem { Header = "Open Console" };
        openItem.Click += (s, e) => RestoreWindow();

        _trayModeMenuItem = new MenuItem { Header = GetModeText() };
        _trayModeMenuItem.Click += (s, e) => ToggleMode();

        var sep = new Separator();

        var exitItem = new MenuItem { Header = "Exit" };
        exitItem.Click += (s, e) => ExitApp();

        _trayContextMenu.Items.Add(openItem);
        _trayContextMenu.Items.Add(_trayModeMenuItem);
        _trayContextMenu.Items.Add(sep);
        _trayContextMenu.Items.Add(exitItem);

        UpdateTrayMenuTheme();

        _notifyIcon.MouseUp += NotifyIcon_MouseUp;
        _notifyIcon.DoubleClick += (s, e) => Dispatcher.Invoke(RestoreWindow);
    }

    public void UpdateTrayMenuTheme()
    {
        if (_trayContextMenu == null) return;

        var theme = App.Config.GetValue("Settings", "Theme", "Light");
        var dictUri = theme.Equals("Dark", StringComparison.OrdinalIgnoreCase)
            ? "Themes/DarkTheme.xaml"
            : "Themes/LightTheme.xaml";

        _trayContextMenu.Resources.MergedDictionaries.Clear();
        _trayContextMenu.Resources.MergedDictionaries.Add(new ResourceDictionary
        {
            Source = new Uri(dictUri, UriKind.Relative)
        });
    }

    private void NotifyIcon_MouseUp(object? sender, WinForms.MouseEventArgs e)
    {
        if (e.Button == WinForms.MouseButtons.Right && _trayContextMenu != null)
        {
            Dispatcher.Invoke(() =>
            {
                var hwnd = new WindowInteropHelper(this).Handle;
                if (hwnd != IntPtr.Zero)
                {
                    SetForegroundWindow(hwnd);
                }
                _trayContextMenu.IsOpen = true;
            });
        }
    }

    private string GetModeText() =>
        _isWhitelistMode ? "Mode: Whitelist (Strict)" : "Mode: Blacklist (Permissive)";

    // Called when the rule store changed (or by the slow safety-net timer). Changes arrive in bursts
    // (an installer can add dozens of rules), so they are coalesced and the whole rule set is rescanned.
    private async void ScheduleQuarantinePass()
    {
        if (_passRunning)
        {
            _passDirty = true;
            return;
        }
        if (_passScheduled) return;

        _passScheduled = true;
        await Task.Delay(400);
        _passScheduled = false;

        _passRunning = true;
        try
        {
            do
            {
                _passDirty = false;
                var result = await Task.Run(() => _engine.QuarantineUnapproved());
                if (result.Disabled > 0 || result.Deleted > 0)
                {
                    StatusLabel.Text = result.Deleted > 0
                        ? $"{result.Deleted} unapproved rule(s) deleted automatically." + (result.Disabled > 0 ? $" {result.Disabled} could not be deleted and were disabled." : "")
                        : $"{result.Disabled} new unapproved rule(s) disabled. See the review list.";
                    if (IsVisible) await ReloadRulesAsync();
                }
            }
            while (_passDirty);
        }
        catch { }
        finally
        {
            _passRunning = false;
        }
    }

    public void RestoreWindow()
    {
        // Rules may have changed while the window was hidden in the tray.
        _ = ReloadRulesAsync();

        Show();
        if (WindowState == WindowState.Minimized)
        {
            WindowState = WindowState.Normal;
        }
        ShowInTaskbar = true;

        Topmost = true;
        Topmost = false;
        Activate();
        Focus();

        var hwnd = new WindowInteropHelper(this).Handle;
        if (hwnd != IntPtr.Zero)
        {
            SetForegroundWindow(hwnd);
        }
    }

    private async void MainWindow_Loaded(object sender, RoutedEventArgs e)
    {
        try
        {
            string mode = App.Config.GetValue("Settings", "Mode", "Whitelist");
            _isWhitelistMode = mode.Equals("Whitelist", StringComparison.OrdinalIgnoreCase);
            UpdateModeButtonLabel();

            bool startOnLogin = bool.TryParse(App.Config.GetValue("Settings", "StartOnLogin", "false"), out bool sol) && sol;
            ChkStartOnLogin.IsChecked = startOnLogin;

            _loadingSettings = true;
            ChkAutoDelete.IsChecked = _engine.AutoDeleteUnapproved;
            _loadingSettings = false;

            StatusLabel.Text = "Synchronizing backup rules from firecon.ini...";
            int restored = await Task.Run(() => _engine.SyncStoredRulesFromConfig());

            StatusLabel.Text = "Applying configured firewall policy...";
            var (affected, retained) = await Task.Run(() => _engine.SetOperatingMode(_isWhitelistMode));

            await ReloadRulesAsync();

            _ruleWatcher = new RuleChangeWatcher();
            _ruleWatcher.RulesChanged += () => Dispatcher.BeginInvoke(new Action(ScheduleQuarantinePass));
            bool watching = _ruleWatcher.Start();
            _watchdogTimer.Interval = watching ? TimeSpan.FromMinutes(5) : TimeSpan.FromSeconds(15);
            _watchdogTimer.Start();

            StatusLabel.Text = $"{(_isWhitelistMode ? "Whitelist" : "Blacklist")} mode: restored {restored} rules, {affected} unapproved rule(s) disabled for review.";

            TrimWorkingSet();
        }
        catch (Exception ex)
        {
            ThemedMessageBox.Show(this, $"Startup error: {ex.Message}\n\nEnsure this application is run as Administrator.",
                            "Initialization Failed", MessageBoxButton.OK, MessageBoxImage.Error);
        }
    }

    private async Task ReloadRulesAsync()
    {
        _allRules = await Task.Run(() => _engine.GetAllRules());
        ApplyFilter();
        UpdateStatsLabel();
        TrimWorkingSet();
    }

    private void UpdateStatsLabel()
    {
        StatsLabel.Text = $"Total Outbound: {_allRules.Count(r => r.Direction == "Outbound")} | Total Inbound: {_allRules.Count(r => r.Direction == "Inbound")} | Needs review: {_allRules.Count(r => !r.IsApproved)}";
    }

    private void ApplyFilter()
    {
        if (!IsInitialized) return;

        var filter = SearchBox.Text.Trim();

        IEnumerable<FirewallRuleModel> visible = _allRules;
        if (!string.IsNullOrWhiteSpace(filter))
        {
            visible = visible.Where(r =>
                r.Name.Contains(filter, StringComparison.OrdinalIgnoreCase) ||
                r.ApplicationName.Contains(filter, StringComparison.OrdinalIgnoreCase) ||
                r.LocalPorts.Contains(filter, StringComparison.OrdinalIgnoreCase));
        }
        var visibleList = visible.ToList();

        // Lower pane: everything that still needs a decision (both directions).
        var review = visibleList.Where(r => !r.IsApproved).ToList();
        ReviewGrid.ItemsSource = review;
        UpdateReviewPanel(review.Count);

        var currentTab = (RulesTabControl.SelectedItem as TabItem)?.Header?.ToString() ?? "Outbound Rules";
        if (currentTab.Contains("Blocked")) return;

        // Upper pane: current (approved) rules of the selected direction.
        bool isOutbound = currentTab.Contains("Outbound");
        var result = visibleList
            .Where(r => r.IsApproved && (isOutbound ? r.Direction == "Outbound" : r.Direction == "Inbound"))
            .ToList();

        if (isOutbound) OutboundGrid.ItemsSource = result;
        else InboundGrid.ItemsSource = result;
    }

    private void UpdateReviewPanel(int shown)
    {
        int total = _allRules.Count(r => !r.IsApproved);

        if (total > 0)
        {
            ReviewCountText.Text = shown == total ? $"({total})" : $"({shown} of {total} shown)";

            if (ReviewPanel.Visibility != Visibility.Visible)
            {
                ReviewPanel.Visibility = Visibility.Visible;
                ReviewSplitter.Visibility = Visibility.Visible;
                ReviewRow.MinHeight = 130;
                MainRulesRow.Height = new GridLength(3, GridUnitType.Star);
                ReviewRow.Height = new GridLength(1.3, GridUnitType.Star);
            }
        }
        else if (ReviewPanel.Visibility != Visibility.Collapsed)
        {
            ReviewPanel.Visibility = Visibility.Collapsed;
            ReviewSplitter.Visibility = Visibility.Collapsed;
            ReviewRow.MinHeight = 0;
            ReviewRow.Height = new GridLength(0);
        }
    }

    private DataGrid GetActiveGrid() =>
        RulesTabControl.SelectedIndex == 0 ? OutboundGrid : InboundGrid;

    private List<FirewallRuleModel> GetSelectedRules() =>
        GetActiveGrid().SelectedItems.Cast<FirewallRuleModel>().ToList();

    private void SearchBox_TextChanged(object sender, TextChangedEventArgs e) => ApplyFilter();

    private void RulesTabControl_SelectionChanged(object sender, SelectionChangedEventArgs e)
    {
        if (e.Source is TabControl) ApplyFilter();
    }

    private async void Refresh_Click(object sender, RoutedEventArgs e)
    {
        StatusLabel.Text = "Refreshing rules...";
        await ReloadRulesAsync();
        StatusLabel.Text = "Rules updated.";
    }

    private void ModeToggle_Click(object sender, RoutedEventArgs e) => ToggleMode();

    private async void ToggleMode()
    {
        _isWhitelistMode = !_isWhitelistMode;
        UpdateModeButtonLabel();

        StatusLabel.Text = _isWhitelistMode
            ? "Switching to Whitelist: default outbound action = Block..."
            : "Switching to Blacklist: default outbound action = Allow...";

        var (affected, retained) = await Task.Run(() => _engine.SetOperatingMode(_isWhitelistMode));
        await ReloadRulesAsync();

        StatusLabel.Text = _isWhitelistMode
            ? $"Whitelist mode: default outbound is Block. {affected} unapproved rule(s) disabled."
            : $"Blacklist mode: default outbound is Allow. {affected} unapproved rule(s) disabled.";
    }

    private void UpdateModeButtonLabel()
    {
        string modeLabel = GetModeText();
        ModeToggleButton.Content = modeLabel;
        if (_trayModeMenuItem != null)
        {
            _trayModeMenuItem.Header = modeLabel;
        }
        if (_notifyIcon != null)
        {
            _notifyIcon.Text = $"Firewall Console - {(_isWhitelistMode ? "Whitelist" : "Blacklist")}";
        }
    }

    private void ChkAutoDelete_Changed(object sender, RoutedEventArgs e)
    {
        if (_loadingSettings) return;

        bool enable = ChkAutoDelete.IsChecked ?? false;

        if (enable)
        {
            var answer = ThemedMessageBox.Show(this,
                "Rules added by other programs will be DELETED immediately instead of being disabled for review.\n\n" +
                "Rules you approved are never deleted. If a program edits an approved rule, the edited copy is deleted " +
                "and your saved version is restored from firecon.ini. Rules already in the review list (disabled) are left alone.\n\n" +
                "Turn on automatic deletion?",
                "Auto-delete unapproved rules", MessageBoxButton.YesNo, MessageBoxImage.Warning);

            if (answer != MessageBoxResult.Yes)
            {
                _loadingSettings = true;
                ChkAutoDelete.IsChecked = false;
                _loadingSettings = false;
                return;
            }
        }

        _engine.AutoDeleteUnapproved = enable;
        StatusLabel.Text = enable
            ? "Auto-delete is on: unapproved rules are deleted as soon as they appear."
            : "Auto-delete is off: unapproved rules are disabled and listed for review.";

        if (enable) ScheduleQuarantinePass();   // clean up anything that is enabled right now
    }

    private void ChkStartOnLogin_Changed(object sender, RoutedEventArgs e)
    {
        bool isChecked = ChkStartOnLogin.IsChecked ?? false;
        App.Config.SetValue("Settings", "StartOnLogin", isChecked.ToString().ToLowerInvariant());
        App.Config.Save(_engine.ConfigPath);

        Task.Run(() => SetStartupOnLogin(isChecked));
    }

    private static void SetStartupOnLogin(bool enable)
    {
        try
        {
            string exePath = Process.GetCurrentProcess().MainModule?.FileName 
                             ?? Path.Combine(AppDomain.CurrentDomain.BaseDirectory, "firecon.exe");
            const string taskName = "FirewallConsole_Startup";

            if (enable)
            {
                var psi = new ProcessStartInfo("schtasks.exe", $"/Create /TN \"{taskName}\" /TR \"\\\"{exePath}\\\" --startup\" /SC ONLOGON /RL HIGHEST /F")
                {
                    CreateNoWindow = true,
                    UseShellExecute = false
                };
                using var p = Process.Start(psi);
                p?.WaitForExit(2000);
            }
            else
            {
                var psi = new ProcessStartInfo("schtasks.exe", $"/Delete /TN \"{taskName}\" /F")
                {
                    CreateNoWindow = true,
                    UseShellExecute = false
                };
                using var p = Process.Start(psi);
                p?.WaitForExit(2000);
            }
        }
        catch { }
    }

    private void NewRule_Click(object sender, RoutedEventArgs e) => OpenRuleDialog();

    private void EditSelected_Click(object sender, RoutedEventArgs e)
    {
        var selected = GetSelectedRules();
        if (selected.Count > 0)
        {
            OpenEditRuleDialog(selected[0]);
        }
    }

    private void Grid_MouseDoubleClick(object sender, MouseButtonEventArgs e)
    {
        if (GetSelectedRules() is { Count: > 0 } list)
        {
            OpenEditRuleDialog(list[0]);
        }
    }

    private void BlockedGrid_MouseDoubleClick(object sender, MouseButtonEventArgs e)
    {
        if (BlockedGrid.SelectedItem is BlockedConnectionModel blocked)
        {
            if (!string.IsNullOrWhiteSpace(blocked.ApplicationName) && blocked.ApplicationName != "Unknown")
            {
                OpenRuleDialog(blocked.ApplicationName, blocked.Direction, blocked.Protocol);
            }
        }
    }

    private async void OpenEditRuleDialog(FirewallRuleModel ruleToEdit)
    {
        var dialog = new RuleDialog(ruleToEdit) { Owner = this };
        if (dialog.ShowDialog() == true && dialog.CreatedRule != null)
        {
            StatusLabel.Text = $"Updating rule '{dialog.CreatedRule.Name}'...";
            try
            {
                await Task.Run(() => _engine.UpdateRule(ruleToEdit, dialog.CreatedRule));
                await ReloadRulesAsync();
                StatusLabel.Text = $"Rule '{dialog.CreatedRule.Name}' updated.";
            }
            catch (Exception ex)
            {
                await ReloadRulesAsync();
                StatusLabel.Text = $"Could not update rule '{ruleToEdit.Name}'.";
                ThemedMessageBox.Show(this, $"Could not update the rule:\n{ex.Message}", "Update Failed",
                                MessageBoxButton.OK, MessageBoxImage.Warning);
            }
        }
    }

    private async void OpenRuleDialog(string? prefilledPath = null, string? direction = null, string? protocol = null)
    {
        var dialog = new RuleDialog(prefilledPath, direction, protocol) { Owner = this };
        if (dialog.ShowDialog() == true && dialog.CreatedRule != null)
        {
            StatusLabel.Text = $"Creating rule '{dialog.CreatedRule.Name}'...";
            await Task.Run(() => _engine.AddRule(dialog.CreatedRule));
            await ReloadRulesAsync();
            StatusLabel.Text = $"Rule '{dialog.CreatedRule.Name}' created.";
        }
    }

    // ---------------- review list (unapproved rules) ----------------

    private List<FirewallRuleModel> GetReviewSelection() =>
        ReviewGrid.SelectedItems.Cast<FirewallRuleModel>().ToList();

    private void ReviewGrid_MouseDoubleClick(object sender, MouseButtonEventArgs e)
    {
        if (GetReviewSelection() is { Count: > 0 } list)
        {
            OpenEditRuleDialog(list[0]);
        }
    }

    private async void ReviewApprove_Click(object sender, RoutedEventArgs e)
    {
        var selected = GetReviewSelection();
        if (selected.Count == 0)
        {
            StatusLabel.Text = "Select one or more rules in the review list first.";
            return;
        }

        StatusLabel.Text = $"Approving {selected.Count} rule(s)...";
        try
        {
            int reEnabled = 0;
            await Task.Run(() =>
            {
                foreach (var r in selected)
                {
                    if (_engine.ApproveRule(r)) reEnabled++;
                }
            });
            await ReloadRulesAsync();
            StatusLabel.Text = reEnabled > 0
                ? $"Approved {selected.Count} rule(s); {reEnabled} re-enabled."
                : $"Approved {selected.Count} rule(s).";
        }
        catch (Exception ex)
        {
            StatusLabel.Text = "Approve failed.";
            ThemedMessageBox.Show(this, $"Approve failed: {ex.Message}", "Approve Failed",
                                  MessageBoxButton.OK, MessageBoxImage.Error);
            await ReloadRulesAsync();
        }
    }

    private async void ReviewDelete_Click(object sender, RoutedEventArgs e)
    {
        var selected = GetReviewSelection();
        if (selected.Count == 0)
        {
            StatusLabel.Text = "Select one or more rules in the review list first.";
            return;
        }

        await DeleteRulesAsync(selected, $"Permanently delete {selected.Count} rule(s)?");
    }

    private async void ReviewDeleteAll_Click(object sender, RoutedEventArgs e)
    {
        var all = _allRules.Where(r => !r.IsApproved).ToList();
        if (all.Count == 0) return;

        await DeleteRulesAsync(all, $"Permanently delete all {all.Count} rule(s) waiting for review?\n\nThis cannot be undone.");
    }

    private async void Revoke_Click(object sender, RoutedEventArgs e)
    {
        var selected = GetSelectedRules();
        if (selected.Count == 0) return;

        StatusLabel.Text = $"Revoking {selected.Count} rule(s)...";
        await Task.Run(() =>
        {
            foreach (var r in selected)
            {
                _engine.RevokeRule(r);
            }
        });
        await ReloadRulesAsync();
        StatusLabel.Text = $"Revoked {selected.Count} rule(s); they were disabled and moved to the review list.";
    }

    private async void ToggleEnable_Click(object sender, RoutedEventArgs e)
    {
        var selected = GetSelectedRules();
        if (selected.Count == 0) return;

        await Task.Run(() =>
        {
            foreach (var r in selected)
            {
                _engine.SetRuleEnabled(r, !r.Enabled);
            }
        });
        await ReloadRulesAsync();
        StatusLabel.Text = $"Toggled enabled state for {selected.Count} rule(s).";
    }

    private async void ToggleAction_Click(object sender, RoutedEventArgs e)
    {
        var selected = GetSelectedRules();
        if (selected.Count == 0) return;

        await Task.Run(() =>
        {
            foreach (var r in selected) _engine.ToggleRuleAction(r);
        });
        await ReloadRulesAsync();
        StatusLabel.Text = $"Toggled action for {selected.Count} rule(s).";
    }

    private async void Delete_Click(object sender, RoutedEventArgs e)
    {
        var selected = GetSelectedRules();
        if (selected.Count == 0) return;

        await DeleteRulesAsync(selected, $"Permanently delete {selected.Count} rule(s)?");
    }

    private async Task DeleteRulesAsync(List<FirewallRuleModel> selected, string confirmText)
    {
        if (selected.Count == 0) return;

        var res = ThemedMessageBox.Show(this, confirmText, "Confirm Delete",
                                        MessageBoxButton.YesNo, MessageBoxImage.Warning);
        if (res != MessageBoxResult.Yes) return;

        StatusLabel.Text = $"Deleting {selected.Count} rule(s)...";
        try
        {
            var (deleted, failed) = await Task.Run(() => _engine.DeleteRules(selected));

            // Remove what was really deleted from the grids immediately (same model objects),
            // then reload from Windows below to show the real state.
            if (deleted.Count > 0)
            {
                var gone = new HashSet<FirewallRuleModel>(deleted);
                _allRules = _allRules.Where(r => !gone.Contains(r)).ToList();
                ApplyFilter();
                UpdateStatsLabel();
            }

            if (failed.Count > 0)
            {
                StatusLabel.Text = $"Deleted {deleted.Count} rule(s); {failed.Count} could not be deleted.";
                var names = string.Join("\n", failed.Take(10).Select(r => $"  {r.Direction}: {r.Name}"));
                ThemedMessageBox.Show(this,
                    $"Windows refused to delete {failed.Count} rule(s). They may be locked by Group Policy or the system:\n\n{names}",
                    "Delete Incomplete", MessageBoxButton.OK, MessageBoxImage.Warning);
            }
            else
            {
                StatusLabel.Text = $"Deleted {deleted.Count} rule(s).";
            }

            await ReloadRulesAsync();
        }
        catch (Exception ex)
        {
            StatusLabel.Text = "Delete failed.";
            ThemedMessageBox.Show(this, $"Delete failed: {ex.Message}", "Delete Failed",
                                  MessageBoxButton.OK, MessageBoxImage.Error);
            await ReloadRulesAsync();
        }
    }

    private void ToggleLogging_Click(object sender, RoutedEventArgs e)
    {
        if (_monitor.IsRunning)
        {
            _monitor.Stop();
            BtnToggleLogging.Content = "Start Logging";
            BtnToggleLogging.Background = (System.Windows.Media.Brush)FindResource("SuccessBrush");
            LoggingStatusText.Text = "Logging stopped. Monitoring paused.";
            TrimWorkingSet();
        }
        else
        {
            _monitor.Start();
            BtnToggleLogging.Content = "Stop Logging";
            BtnToggleLogging.Background = (System.Windows.Media.Brush)FindResource("DangerBrush");
            LoggingStatusText.Text = "Active: Monitoring blocked connection events. Double-click row to create rule.";
        }
    }

    private void ClearBlockedLog_Click(object sender, RoutedEventArgs e)
    {
        _blockedLogs.Clear();
        TrimWorkingSet();
    }

    private void ThemeToggle_Click(object sender, RoutedEventArgs e)
    {
        var current = App.Config.GetValue("Settings", "Theme", "Light");
        var next = current.Equals("Light", StringComparison.OrdinalIgnoreCase) ? "Dark" : "Light";
        App.SetTheme(next);
        ApplyTitleBarTheme();
        UpdateTrayMenuTheme();
    }

    private void Window_DragOver(object sender, DragEventArgs e)
    {
        if (e.Data.GetDataPresent(System.Windows.DataFormats.FileDrop))
        {
            var files = (string[])e.Data.GetData(System.Windows.DataFormats.FileDrop);
            if (files != null && files.Length > 0 && files[0].EndsWith(".exe", StringComparison.OrdinalIgnoreCase))
            {
                e.Effects = System.Windows.DragDropEffects.Copy;
                e.Handled = true;
                return;
            }
        }
        e.Effects = System.Windows.DragDropEffects.None;
        e.Handled = true;
    }

    private void Window_Drop(object sender, DragEventArgs e)
    {
        if (e.Data.GetDataPresent(System.Windows.DataFormats.FileDrop))
        {
            var files = (string[])e.Data.GetData(System.Windows.DataFormats.FileDrop);
            if (files != null && files.Length > 0 && files[0].EndsWith(".exe", StringComparison.OrdinalIgnoreCase))
            {
                OpenRuleDialog(files[0]);
            }
        }
    }

    private void Window_Closing(object sender, System.ComponentModel.CancelEventArgs e)
    {
        if (!_isClosingFromTray)
        {
            e.Cancel = true;
            Hide();
            ShowInTaskbar = false;
            TrimWorkingSet();
        }
        else
        {
            _watchdogTimer.Stop();
            _ruleWatcher?.Dispose();
            _monitor.Dispose();
            _notifyIcon?.Dispose();
        }
    }

    private void ExitApp()
    {
        _isClosingFromTray = true;
        Close();
        Application.Current.Shutdown();
    }
}
