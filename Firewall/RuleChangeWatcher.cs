using System;
using System.Runtime.InteropServices;
using System.Threading;
using Microsoft.Win32;

namespace FirewallConsole.Firewall;

/// <summary>
/// Raises <see cref="RulesChanged"/> whenever a value under the Windows Firewall rule store in the registry
/// is added, changed or deleted - no matter who did it (COM/PowerShell/netsh/wf.msc or a direct registry write).
/// It costs nothing while the rules are unchanged. Events can arrive in bursts; the consumer is expected
/// to coalesce them and rescan everything instead of trying to process each event.
/// </summary>
public sealed class RuleChangeWatcher : IDisposable
{
    private const string KeyPath = @"SYSTEM\CurrentControlSet\Services\SharedAccess\Parameters\FirewallPolicy\FirewallRules";
    private const int RegNotifyChangeLastSet = 0x00000004;

    [DllImport("advapi32.dll", SetLastError = true)]
    private static extern int RegNotifyChangeKeyValue(IntPtr hKey, [MarshalAs(UnmanagedType.Bool)] bool bWatchSubtree,
                                                      int dwNotifyFilter, IntPtr hEvent, [MarshalAs(UnmanagedType.Bool)] bool fAsynchronous);

    private readonly ManualResetEvent _stop = new(false);
    private readonly ManualResetEvent _started = new(false);
    private Thread? _thread;
    private bool _running;

    public event Action? RulesChanged;

    /// <summary>Starts watching. Returns false when the registry key cannot be watched (caller should keep polling).</summary>
    public bool Start()
    {
        if (_thread != null) return _running;

        _thread = new Thread(Run) { IsBackground = true, Name = "FirewallRuleWatcher" };
        _thread.Start();
        _started.WaitOne(3000);
        return _running;
    }

    private void Run()
    {
        try
        {
            using var key = Registry.LocalMachine.OpenSubKey(KeyPath, false);
            if (key == null) return;

            IntPtr hKey = key.Handle.DangerousGetHandle();
            using var changed = new ManualResetEvent(false);
            var waitHandles = new WaitHandle[] { changed, _stop };

            // Arm once before reporting success so nothing between "Start" and the first wait is missed.
            changed.Reset();
            if (RegNotifyChangeKeyValue(hKey, false, RegNotifyChangeLastSet, changed.SafeWaitHandle.DangerousGetHandle(), true) != 0)
                return;

            _running = true;
            _started.Set();

            while (true)
            {
                int index = WaitHandle.WaitAny(waitHandles);
                if (index == 1) break;   // stop requested

                // Re-arm FIRST, then report, so a change that happens while we are reporting raises a new event.
                changed.Reset();
                if (RegNotifyChangeKeyValue(hKey, false, RegNotifyChangeLastSet, changed.SafeWaitHandle.DangerousGetHandle(), true) != 0)
                {
                    _running = false;
                    break;
                }

                try { RulesChanged?.Invoke(); } catch { }
            }
        }
        catch
        {
            _running = false;
        }
        finally
        {
            _started.Set();
        }
    }

    public void Dispose()
    {
        _stop.Set();
        try { _thread?.Join(1000); } catch { }
    }
}
