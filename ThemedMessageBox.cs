using System;
using System.Runtime.InteropServices;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Input;
using System.Windows.Interop;

namespace FirewallConsole;

/// <summary>
/// Drop-in replacement for the native MessageBox that follows the app's Light/Dark theme.
/// Usage: ThemedMessageBox.Show(this, "text", "title", MessageBoxButton.YesNo, MessageBoxImage.Warning);
/// </summary>
public sealed class ThemedMessageBox : Window
{
    [DllImport("dwmapi.dll")]
    private static extern int DwmSetWindowAttribute(IntPtr hwnd, int attr, ref int attrValue, int attrSize);

    private MessageBoxResult _result = MessageBoxResult.None;
    private MessageBoxResult _escapeResult = MessageBoxResult.OK;
    private Button? _defaultButton;

    private ThemedMessageBox(string message, string title, MessageBoxButton buttons, MessageBoxImage image)
    {
        Title = title;
        Width = 440;
        SizeToContent = SizeToContent.Height;
        ResizeMode = ResizeMode.NoResize;
        ShowInTaskbar = false;
        SetResourceReference(BackgroundProperty, "BgBrush");

        SourceInitialized += (_, _) => ApplyTitleBarTheme();
        Loaded += (_, _) => _defaultButton?.Focus();
        PreviewKeyDown += (_, e) =>
        {
            if (e.Key == Key.Escape)
            {
                _result = _escapeResult;
                e.Handled = true;
                Close();
            }
        };

        var root = new Grid { Margin = new Thickness(22, 20, 22, 18) };
        root.RowDefinitions.Add(new RowDefinition { Height = GridLength.Auto });
        root.RowDefinitions.Add(new RowDefinition { Height = GridLength.Auto });

        // ---- message + icon badge ----
        var body = new Grid();
        body.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });
        body.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });

        (string? glyph, string brushKey) = image switch
        {
            MessageBoxImage.Error => ("\u2715", "DangerBrush"),
            MessageBoxImage.Warning => ("!", "WarningBrush"),
            MessageBoxImage.Question => ("?", "AccentBrush"),
            MessageBoxImage.Information => ("i", "AccentBrush"),
            _ => ((string?)null, "AccentBrush")
        };

        if (glyph != null)
        {
            var badge = new Border
            {
                Width = 36,
                Height = 36,
                CornerRadius = new CornerRadius(18),
                VerticalAlignment = VerticalAlignment.Top,
                Margin = new Thickness(0, 0, 16, 0),
                Child = new TextBlock
                {
                    Text = glyph,
                    FontSize = 18,
                    FontWeight = FontWeights.Bold,
                    Foreground = System.Windows.Media.Brushes.White,
                    HorizontalAlignment = HorizontalAlignment.Center,
                    VerticalAlignment = VerticalAlignment.Center
                }
            };
            badge.SetResourceReference(Border.BackgroundProperty, brushKey);
            Grid.SetColumn(badge, 0);
            body.Children.Add(badge);
        }

        var text = new TextBlock
        {
            Text = message,
            TextWrapping = TextWrapping.Wrap,
            FontSize = 13,
            VerticalAlignment = VerticalAlignment.Center
        };
        text.SetResourceReference(TextBlock.ForegroundProperty, "TextPrimary");

        var scroller = new ScrollViewer
        {
            Content = text,
            MaxHeight = 360,
            VerticalScrollBarVisibility = ScrollBarVisibility.Auto,
            VerticalAlignment = VerticalAlignment.Center
        };
        Grid.SetColumn(scroller, 1);
        body.Children.Add(scroller);
        Grid.SetRow(body, 0);
        root.Children.Add(body);

        // ---- buttons ----
        var bar = new StackPanel
        {
            Orientation = Orientation.Horizontal,
            HorizontalAlignment = HorizontalAlignment.Right,
            Margin = new Thickness(0, 22, 0, 0)
        };
        Grid.SetRow(bar, 1);

        bool destructive = buttons == MessageBoxButton.YesNo &&
                           (image == MessageBoxImage.Warning || image == MessageBoxImage.Error);

        void AddButton(string label, MessageBoxResult result, bool primary, bool isDefault)
        {
            var b = new Button
            {
                Content = label,
                MinWidth = 84,
                Margin = new Thickness(8, 0, 0, 0),
                Padding = new Thickness(14, 7, 14, 7),
                IsDefault = isDefault
            };
            if (primary)
            {
                b.SetResourceReference(BackgroundProperty, destructive ? "DangerBrush" : "AccentBrush");
                b.Foreground = System.Windows.Media.Brushes.White;
            }
            if (isDefault) _defaultButton = b;
            b.Click += (_, _) =>
            {
                _result = result;
                Close();
            };
            bar.Children.Add(b);
        }

        switch (buttons)
        {
            case MessageBoxButton.OK:
                AddButton("OK", MessageBoxResult.OK, true, true);
                _escapeResult = MessageBoxResult.OK;
                break;
            case MessageBoxButton.OKCancel:
                AddButton("OK", MessageBoxResult.OK, true, true);
                AddButton("Cancel", MessageBoxResult.Cancel, false, false);
                _escapeResult = MessageBoxResult.Cancel;
                break;
            case MessageBoxButton.YesNo:
                // For destructive questions the safe answer (No) is the default one.
                AddButton("Yes", MessageBoxResult.Yes, true, !destructive);
                AddButton("No", MessageBoxResult.No, false, destructive);
                _escapeResult = MessageBoxResult.No;
                break;
            case MessageBoxButton.YesNoCancel:
                AddButton("Yes", MessageBoxResult.Yes, true, true);
                AddButton("No", MessageBoxResult.No, false, false);
                AddButton("Cancel", MessageBoxResult.Cancel, false, false);
                _escapeResult = MessageBoxResult.Cancel;
                break;
        }

        root.Children.Add(bar);
        Content = root;
    }

    private void ApplyTitleBarTheme()
    {
        try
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
        catch { }
    }

    public static MessageBoxResult Show(Window? owner, string message, string title = "Firewall Console",
                                        MessageBoxButton buttons = MessageBoxButton.OK,
                                        MessageBoxImage image = MessageBoxImage.None)
    {
        var dlg = new ThemedMessageBox(message, title, buttons, image);

        if (owner != null && owner.IsVisible)
        {
            dlg.Owner = owner;
            dlg.WindowStartupLocation = WindowStartupLocation.CenterOwner;
        }
        else
        {
            dlg.WindowStartupLocation = WindowStartupLocation.CenterScreen;
        }

        dlg.ShowDialog();
        return dlg._result == MessageBoxResult.None ? dlg._escapeResult : dlg._result;
    }
}
