using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Linq;
using System.Runtime.InteropServices;
using System.Text;
using FirewallConsole.Storage;

namespace FirewallConsole.Firewall;

public class FirewallEngine
{
    private readonly IniConfig _config = new();
    private readonly string _iniPath;

    public FirewallEngine()
    {
        _iniPath = Path.Combine(AppDomain.CurrentDomain.BaseDirectory, "firecon.ini");
        _config.Load(_iniPath);
    }

    public IniConfig Config => _config;
    public string ConfigPath => _iniPath;

    private static dynamic GetPolicy()
    {
        Type? type = Type.GetTypeFromProgID("HNetCfg.FwPolicy2")
                     ?? Type.GetTypeFromCLSID(new Guid("{E2B3C97F-6AE1-41AC-817A-F6F92166D7DD}"));

        if (type == null)
            throw new PlatformNotSupportedException("Windows Firewall COM interface is not registered on this system.");

        return Activator.CreateInstance(type)!;
    }

    public static bool IsCoreNetworking(string? grouping)
    {
        if (string.IsNullOrWhiteSpace(grouping)) return false;
        return grouping.Contains("-25000", StringComparison.OrdinalIgnoreCase) ||
               grouping.Contains("Core Networking", StringComparison.OrdinalIgnoreCase);
    }

    private static string ConvertProtocol(int protoNum) => protoNum switch
    {
        6 => "TCP",
        17 => "UDP",
        1 => "ICMPv4",
        58 => "ICMPv6",
        _ => "Any"
    };

    private static bool RuleMatches(dynamic rule, FirewallRuleModel target)
    {
        string name = (string)(rule.Name ?? "");
        string dir = ((int)rule.Direction) == 1 ? "Inbound" : "Outbound";
        string app = (string)(rule.ApplicationName ?? "");
        string proto = ConvertProtocol((int)rule.Protocol);
        string lp = (string)(rule.LocalPorts ?? "*");
        string rp = (string)(rule.RemotePorts ?? "*");

        string ruleId = FirewallRuleModel.ComputeRuleId(name, dir, app, proto, lp, rp);
        return string.Equals(ruleId, target.Id, StringComparison.OrdinalIgnoreCase);
    }

    public int SyncStoredRulesFromConfig()
    {
        int restoredCount = 0;
        var existingRules = GetAllRules();
        var existingIds = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        foreach (var r in existingRules)
        {
            existingIds.Add(r.Id);
        }

        foreach (var line in File.Exists(_iniPath) ? File.ReadAllLines(_iniPath) : Array.Empty<string>())
        {
            var trimmed = line.Trim();
            if (trimmed.StartsWith("[Rule_", StringComparison.OrdinalIgnoreCase) && trimmed.EndsWith(']'))
            {
                string sec = trimmed[1..^1];
                string name = _config.GetValue(sec, "Name");
                string dir = _config.GetValue(sec, "Direction", "Outbound");
                string app = _config.GetValue(sec, "ApplicationName", "");
                string proto = _config.GetValue(sec, "Protocol", "Any");
                string lp = _config.GetValue(sec, "LocalPorts", "*");
                string rp = _config.GetValue(sec, "RemotePorts", "*");

                string ruleId = FirewallRuleModel.ComputeRuleId(name, dir, app, proto, lp, rp);

                if (!string.IsNullOrWhiteSpace(name) && !existingIds.Contains(ruleId))
                {
                    var model = new FirewallRuleModel
                    {
                        Id = ruleId,
                        Name = name,
                        Direction = dir,
                        Action = _config.GetValue(sec, "Action", "Allow"),
                        Enabled = bool.TryParse(_config.GetValue(sec, "Enabled", "True"), out bool en) && en,
                        Protocol = proto,
                        LocalPorts = lp,
                        RemotePorts = rp,
                        ApplicationName = app,
                        Profiles = _config.GetValue(sec, "Profiles", "All"),
                        IsApproved = bool.TryParse(_config.GetValue(sec, "IsApproved", "True"), out bool ap) && ap
                    };

                    try
                    {
                        AddRule(model);
                        restoredCount++;
                    }
                    catch { }
                }
            }
        }
        return restoredCount;
    }

    public List<FirewallRuleModel> GetAllRules()
    {
        var list = new List<FirewallRuleModel>();
        dynamic policy = GetPolicy();
        dynamic rules = policy.Rules;

        try
        {
            foreach (dynamic rule in rules)
            {
                try
                {
                    string name = rule.Name ?? "";
                    string grouping = rule.Grouping ?? "";
                    string direction = ((int)rule.Direction) == 1 ? "Inbound" : "Outbound";
                    string app = rule.ApplicationName ?? "";
                    string protoStr = ConvertProtocol((int)rule.Protocol);
                    string lp = rule.LocalPorts ?? "*";
                    string rp = rule.RemotePorts ?? "*";

                    string ruleId = FirewallRuleModel.ComputeRuleId(name, direction, app, protoStr, lp, rp);

                    bool isCore = IsCoreNetworking(grouping);
                    bool isApproved = isCore || _config.GetValue("ApprovedRules", ruleId, "false") == "true";

                    list.Add(new FirewallRuleModel
                    {
                        Id = ruleId,
                        Name = name,
                        Description = rule.Description ?? "",
                        Grouping = grouping,
                        ApplicationName = app,
                        Enabled = rule.Enabled,
                        Direction = direction,
                        Action = ((int)rule.Action) == 1 ? "Allow" : "Block",
                        Protocol = protoStr,
                        LocalPorts = lp,
                        RemotePorts = rp,
                        LocalAddresses = rule.LocalAddresses ?? "*",
                        RemoteAddresses = rule.RemoteAddresses ?? "*",
                        Profiles = ((int)rule.Profiles) == 0x7FFFFFFF ? "All" : rule.Profiles.ToString(),
                        IsApproved = isApproved
                    });
                }
                catch { }
                finally
                {
                    if (rule != null && Marshal.IsComObject(rule))
                    {
                        Marshal.ReleaseComObject(rule);
                    }
                }
            }
        }
        finally
        {
            if (rules != null && Marshal.IsComObject(rules)) Marshal.ReleaseComObject(rules);
            if (policy != null && Marshal.IsComObject(policy)) Marshal.ReleaseComObject(policy);
        }
        return list;
    }

    public (int affectedCount, int retainedCount) SetOperatingMode(bool whitelistMode)
    {
        dynamic policy = GetPolicy();
        int affected = 0;
        int retained = 0;

        int defaultOutbound = whitelistMode ? 0 : 1;
        try
        {
            policy.DefaultOutboundAction[1] = defaultOutbound;
            policy.DefaultOutboundAction[2] = defaultOutbound;
            policy.DefaultOutboundAction[4] = defaultOutbound;
        }
        catch { }

        dynamic rules = policy.Rules;
        var autoDisabledMap = new HashSet<string>(_config.GetKeys("AutoDisabled"), StringComparer.OrdinalIgnoreCase);

        try
        {
            if (whitelistMode)
            {
                foreach (dynamic rule in rules)
                {
                    try
                    {
                        if ((int)rule.Action != 1) continue;

                        string name = rule.Name ?? "";
                        string grouping = rule.Grouping ?? "";
                        string direction = ((int)rule.Direction) == 1 ? "Inbound" : "Outbound";
                        string app = rule.ApplicationName ?? "";
                        string protoStr = ConvertProtocol((int)rule.Protocol);
                        string lp = rule.LocalPorts ?? "*";
                        string rp = rule.RemotePorts ?? "*";

                        string ruleId = FirewallRuleModel.ComputeRuleId(name, direction, app, protoStr, lp, rp);

                        bool isCore = IsCoreNetworking(grouping);
                        bool isApproved = isCore || _config.GetValue("ApprovedRules", ruleId, "false") == "true";

                        if (isApproved)
                        {
                            retained++;
                        }
                        else if ((bool)rule.Enabled)
                        {
                            rule.Enabled = false;
                            _config.SetValue("AutoDisabled", ruleId, "true");
                            affected++;
                        }
                    }
                    catch { }
                    finally
                    {
                        if (rule != null && Marshal.IsComObject(rule)) Marshal.ReleaseComObject(rule);
                    }
                }
            }
            else
            {
                foreach (dynamic rule in rules)
                {
                    try
                    {
                        string name = rule.Name ?? "";
                        string direction = ((int)rule.Direction) == 1 ? "Inbound" : "Outbound";
                        string app = rule.ApplicationName ?? "";
                        string protoStr = ConvertProtocol((int)rule.Protocol);
                        string lp = rule.LocalPorts ?? "*";
                        string rp = rule.RemotePorts ?? "*";

                        string ruleId = FirewallRuleModel.ComputeRuleId(name, direction, app, protoStr, lp, rp);

                        if (autoDisabledMap.Contains(ruleId))
                        {
                            rule.Enabled = true;
                            affected++;
                        }
                    }
                    catch { }
                    finally
                    {
                        if (rule != null && Marshal.IsComObject(rule)) Marshal.ReleaseComObject(rule);
                    }
                }
                _config.RemoveSection("AutoDisabled");
            }
        }
        finally
        {
            if (rules != null && Marshal.IsComObject(rules)) Marshal.ReleaseComObject(rules);
            if (policy != null && Marshal.IsComObject(policy)) Marshal.ReleaseComObject(policy);
        }

        _config.SetValue("Settings", "Mode", whitelistMode ? "Whitelist" : "Blacklist");
        _config.Save(_iniPath);
        return (affected, retained);
    }

    public void AddRule(FirewallRuleModel model)
    {
        Type? ruleType = Type.GetTypeFromProgID("HNetCfg.FWRule");
        if (ruleType == null)
            throw new PlatformNotSupportedException("Cannot create HNetCfg.FWRule COM object.");

        dynamic newRule = Activator.CreateInstance(ruleType)!;
        newRule.Name = model.Name;
        newRule.Description = model.Description;
        if (!string.IsNullOrWhiteSpace(model.ApplicationName))
            newRule.ApplicationName = model.ApplicationName;

        newRule.Direction = model.Direction.Equals("Inbound", StringComparison.OrdinalIgnoreCase) ? 1 : 2;
        newRule.Action = model.Action.Equals("Allow", StringComparison.OrdinalIgnoreCase) ? 1 : 0;
        newRule.Enabled = model.Enabled;

        int protocol = model.Protocol.ToUpperInvariant() switch
        {
            "TCP" => 6,
            "UDP" => 17,
            "ICMPV4" => 1,
            _ => 256
        };
        newRule.Protocol = protocol;

        if (protocol is 6 or 17)
        {
            if (!string.IsNullOrWhiteSpace(model.LocalPorts) && model.LocalPorts != "*")
                newRule.LocalPorts = model.LocalPorts;
            if (!string.IsNullOrWhiteSpace(model.RemotePorts) && model.RemotePorts != "*")
                newRule.RemotePorts = model.RemotePorts;
        }

        newRule.Profiles = model.Profiles.ToUpperInvariant() switch
        {
            "DOMAIN" => 1,
            "PRIVATE" => 2,
            "PUBLIC" => 4,
            _ => 0x7FFFFFFF
        };

        dynamic policy = GetPolicy();
        policy.Rules.Add(newRule);

        model.Id = FirewallRuleModel.ComputeRuleId(model.Name, model.Direction, model.ApplicationName, model.Protocol, model.LocalPorts, model.RemotePorts);
        SaveRuleToConfig(model);

        if (newRule != null && Marshal.IsComObject(newRule)) Marshal.ReleaseComObject(newRule);
        if (policy != null && Marshal.IsComObject(policy)) Marshal.ReleaseComObject(policy);
    }

    public void UpdateRule(FirewallRuleModel oldModel, FirewallRuleModel newModel)
    {
        // If the old rule cannot be removed, stop here instead of creating a duplicate.
        DeleteRule(oldModel);
        AddRule(newModel);
    }

    private void SaveRuleToConfig(FirewallRuleModel model)
    {
        if (string.IsNullOrWhiteSpace(model.Id))
        {
            model.Id = FirewallRuleModel.ComputeRuleId(model.Name, model.Direction, model.ApplicationName, model.Protocol, model.LocalPorts, model.RemotePorts);
        }

        string sec = $"Rule_{model.Id}";
        _config.SetValue(sec, "Id", model.Id);
        _config.SetValue(sec, "Name", model.Name);
        _config.SetValue(sec, "Direction", model.Direction);
        _config.SetValue(sec, "Action", model.Action);
        _config.SetValue(sec, "Enabled", model.Enabled.ToString());
        _config.SetValue(sec, "Protocol", model.Protocol);
        _config.SetValue(sec, "LocalPorts", model.LocalPorts);
        _config.SetValue(sec, "RemotePorts", model.RemotePorts);
        _config.SetValue(sec, "ApplicationName", model.ApplicationName);
        _config.SetValue(sec, "Profiles", model.Profiles);
        _config.SetValue(sec, "IsApproved", model.IsApproved.ToString());

        if (model.IsApproved)
        {
            _config.SetValue("ApprovedRules", model.Id, "true");
        }
        else
        {
            _config.RemoveKey("ApprovedRules", model.Id);
        }

        _config.Save(_iniPath);
    }

    public void SetRuleEnabled(FirewallRuleModel target, bool enabled)
    {
        dynamic policy = GetPolicy();
        try
        {
            foreach (dynamic rule in policy.Rules)
            {
                try
                {
                    if (RuleMatches(rule, target))
                    {
                        rule.Enabled = enabled;
                    }
                }
                finally
                {
                    if (rule != null && Marshal.IsComObject(rule)) Marshal.ReleaseComObject(rule);
                }
            }
        }
        finally
        {
            if (policy != null && Marshal.IsComObject(policy)) Marshal.ReleaseComObject(policy);
        }

        target.Enabled = enabled;
        _config.SetValue($"Rule_{target.Id}", "Enabled", enabled.ToString());
        _config.Save(_iniPath);
    }

    public void ToggleRuleAction(FirewallRuleModel target)
    {
        dynamic policy = GetPolicy();
        string newAction = "Allow";
        try
        {
            foreach (dynamic rule in policy.Rules)
            {
                try
                {
                    if (RuleMatches(rule, target))
                    {
                        int currentAction = (int)rule.Action;
                        rule.Action = currentAction == 1 ? 0 : 1;
                        newAction = currentAction == 1 ? "Block" : "Allow";
                    }
                }
                finally
                {
                    if (rule != null && Marshal.IsComObject(rule)) Marshal.ReleaseComObject(rule);
                }
            }
        }
        finally
        {
            if (policy != null && Marshal.IsComObject(policy)) Marshal.ReleaseComObject(policy);
        }

        target.Action = newAction;
        _config.SetValue($"Rule_{target.Id}", "Action", newAction);
        _config.Save(_iniPath);
    }

    public void ApproveRule(FirewallRuleModel target)
    {
        target.IsApproved = true;
        _config.SetValue("ApprovedRules", target.Id, "true");
        _config.RemoveKey("AutoDisabled", target.Id);
        SaveRuleToConfig(target);
    }

    public void RevokeRule(FirewallRuleModel target)
    {
        target.IsApproved = false;
        _config.RemoveKey("ApprovedRules", target.Id);
        SaveRuleToConfig(target);

        if (target.Action.Equals("Allow", StringComparison.OrdinalIgnoreCase))
        {
            SetRuleEnabled(target, false);
        }
    }

    // ------------------------------------------------------------------
    //  Deletion
    //
    //  INetFwRules.Remove(name) is direction-blind, removes only the FIRST rule
    //  with that name, and does not work for indirect-resource names such as
    //  "@FirewallAPI.dll,-80204". So rules are located by their full identity
    //  (name + direction + app + protocol + ports, the same Id the UI uses),
    //  renamed to a unique temporary name and removed by that name. If COM
    //  refuses, the rule is removed with PowerShell's Remove-NetFirewallRule,
    //  which works on the rule's internal ID (what wf.msc uses).
    // ------------------------------------------------------------------

    [DllImport("shlwapi.dll", CharSet = CharSet.Unicode)]
    private static extern int SHLoadIndirectString(string pszSource, StringBuilder pszOutBuf, int cchOutBuf, IntPtr ppvReserved);

    private static string ResolveDisplayName(string name)
    {
        if (string.IsNullOrEmpty(name) || !name.StartsWith('@')) return name;
        try
        {
            var sb = new StringBuilder(1024);
            return SHLoadIndirectString(name, sb, sb.Capacity, IntPtr.Zero) == 0 ? sb.ToString() : name;
        }
        catch
        {
            return name;
        }
    }

    private sealed class ComCandidate
    {
        public object Rule = null!;
        public string RawName = "";
        public string Id = "";
        public string Action = "";
        public string Profiles = "";
        public string LocalAddresses = "";
        public string RemoteAddresses = "";
    }

    public void DeleteRule(FirewallRuleModel target)
    {
        var (_, failed) = DeleteRules(new List<FirewallRuleModel> { target });
        if (failed.Count > 0)
            throw new InvalidOperationException($"Windows refused to delete the rule '{target.Name}'.");
    }

    /// <summary>
    /// Deletes the given rules. Returns the rules that were really removed and the ones that could not be.
    /// Only rules that were really removed are cleaned out of firecon.ini.
    /// </summary>
    public (List<FirewallRuleModel> Deleted, List<FirewallRuleModel> Failed) DeleteRules(IReadOnlyList<FirewallRuleModel> targets)
    {
        foreach (var t in targets)
        {
            if (string.IsNullOrWhiteSpace(t.Id))
            {
                t.Id = FirewallRuleModel.ComputeRuleId(t.Name, t.Direction, t.ApplicationName, t.Protocol, t.LocalPorts, t.RemotePorts);
            }
        }

        var removed = new HashSet<FirewallRuleModel>();

        try
        {
            removed.UnionWith(DeleteViaCom(targets));
        }
        catch { }

        var remaining = targets.Where(t => !removed.Contains(t)).ToList();
        if (remaining.Count > 0)
        {
            removed.UnionWith(DeleteViaPowerShell(remaining));
        }

        var deleted = targets.Where(removed.Contains).ToList();
        var failed = targets.Where(t => !removed.Contains(t)).ToList();

        foreach (var t in deleted)
        {
            _config.RemoveSection($"Rule_{t.Id}");
            _config.RemoveKey("ApprovedRules", t.Id);
            _config.RemoveKey("AutoDisabled", t.Id);
        }
        if (deleted.Count > 0)
        {
            _config.Save(_iniPath);
        }

        return (deleted, failed);
    }

    private HashSet<FirewallRuleModel> DeleteViaCom(IReadOnlyList<FirewallRuleModel> targets)
    {
        var done = new HashSet<FirewallRuleModel>();
        var wantedNames = new HashSet<string>(targets.Select(t => t.Name), StringComparer.Ordinal);
        var wantedIds = new HashSet<string>(targets.Select(t => t.Id), StringComparer.OrdinalIgnoreCase);
        var candidates = new List<ComCandidate>();

        dynamic policy = GetPolicy();
        try
        {
            // Pass 1: find every live rule whose full identity matches one of the targets.
            dynamic rules = policy.Rules;
            try
            {
                foreach (dynamic rule in rules)
                {
                    bool keep = false;
                    try
                    {
                        string name = (string)(rule.Name ?? "");
                        if (wantedNames.Contains(name))
                        {
                            string dir = ((int)rule.Direction) == 1 ? "Inbound" : "Outbound";
                            string app = (string)(rule.ApplicationName ?? "");
                            string proto = ConvertProtocol((int)rule.Protocol);
                            string lp = (string)(rule.LocalPorts ?? "*");
                            string rp = (string)(rule.RemotePorts ?? "*");
                            string id = FirewallRuleModel.ComputeRuleId(name, dir, app, proto, lp, rp);

                            if (wantedIds.Contains(id))
                            {
                                string action = ((int)rule.Action) == 1 ? "Allow" : "Block";
                                string profiles = ((int)rule.Profiles) == 0x7FFFFFFF ? "All" : (((object)rule.Profiles).ToString() ?? "");
                                string la = (string)(rule.LocalAddresses ?? "*");
                                string ra = (string)(rule.RemoteAddresses ?? "*");

                                candidates.Add(new ComCandidate
                                {
                                    Rule = rule,
                                    RawName = name,
                                    Id = id,
                                    Action = action,
                                    Profiles = profiles,
                                    LocalAddresses = la,
                                    RemoteAddresses = ra
                                });
                                keep = true;
                            }
                        }
                    }
                    catch { }
                    finally
                    {
                        if (!keep && rule != null && Marshal.IsComObject(rule))
                        {
                            Marshal.ReleaseComObject(rule);
                        }
                    }
                }
            }
            finally
            {
                if (rules != null && Marshal.IsComObject(rules)) Marshal.ReleaseComObject(rules);
            }

            // Pass 2: pair each target with exactly one live rule (never the same rule twice).
            var used = new HashSet<ComCandidate>();
            var plan = new List<(FirewallRuleModel Target, ComCandidate Cand)>();
            foreach (var t in targets)
            {
                var pool = candidates
                    .Where(c => !used.Contains(c) && string.Equals(c.Id, t.Id, StringComparison.OrdinalIgnoreCase))
                    .ToList();
                if (pool.Count == 0) continue;

                var best = pool.FirstOrDefault(c =>
                               c.Action == t.Action &&
                               c.Profiles == t.Profiles &&
                               c.LocalAddresses == t.LocalAddresses &&
                               c.RemoteAddresses == t.RemoteAddresses)
                           ?? pool[0];
                used.Add(best);
                plan.Add((t, best));
            }

            // Pass 3: give every chosen rule a unique temporary name.
            var renamed = new List<(FirewallRuleModel Target, ComCandidate Cand, string Tmp)>();
            foreach (var (target, cand) in plan)
            {
                string tmp = "__fc_del_" + Guid.NewGuid().ToString("N");
                try
                {
                    dynamic r = cand.Rule;
                    r.Name = tmp;
                    renamed.Add((target, cand, tmp));
                }
                catch { }
            }

            // Pass 4: remove them by that unique name.
            dynamic removeRules = policy.Rules;
            try
            {
                foreach (var (target, cand, tmp) in renamed)
                {
                    try
                    {
                        removeRules.Remove(tmp);
                        done.Add(target);
                    }
                    catch
                    {
                        // Put the original name back so nothing is left half-renamed.
                        try
                        {
                            dynamic r = cand.Rule;
                            r.Name = cand.RawName;
                        }
                        catch { }
                    }
                }
            }
            finally
            {
                if (removeRules != null && Marshal.IsComObject(removeRules)) Marshal.ReleaseComObject(removeRules);
            }
        }
        finally
        {
            foreach (var c in candidates)
            {
                if (c.Rule != null && Marshal.IsComObject(c.Rule)) Marshal.ReleaseComObject(c.Rule);
            }
            if (policy != null && Marshal.IsComObject(policy)) Marshal.ReleaseComObject(policy);
        }

        return done;
    }

    private const string PsDeleteScript = """
$ErrorActionPreference = 'Stop'
$data = [System.Text.Encoding]::UTF8.GetString([System.Convert]::FromBase64String('@@DATA@@'))

function Norm($v) {
    if ($null -eq $v) { return '*' }
    $s = ((@($v) | ForEach-Object { "$_" }) -join ',') -replace '\s', ''
    if ($s -eq '' -or $s -eq 'Any') { return '*' }
    return $s.ToLowerInvariant()
}

$all = @(Get-NetFirewallRule)
$done = @{}

foreach ($line in ($data -split "`n")) {
    if (-not $line.Trim()) { continue }
    try {
        $f = $line.TrimEnd("`r") -split "`t"
        $idx = $f[0]; $name = $f[1]; $dir = $f[2]; $app = $f[3]; $proto = $f[4]; $lp = $f[5]; $rp = $f[6]

        $cands = @($all | Where-Object {
            $_.DisplayName -eq $name -and "$($_.Direction)" -eq $dir -and -not $done.ContainsKey("$($_.InstanceID)")
        })

        foreach ($r in $cands) {
            $a = $r | Get-NetFirewallApplicationFilter
            $p = $r | Get-NetFirewallPortFilter
            $prog = "$($a.Program)"
            if ($prog -eq 'Any') { $prog = '' }
            $pp = "$($p.Protocol)"
            if (@('TCP', 'UDP', 'ICMPv4', 'ICMPv6') -notcontains $pp) { $pp = 'Any' }

            if (($prog -ieq $app) -and ($pp -ieq $proto) -and ((Norm ($p.LocalPort)) -eq (Norm $lp)) -and ((Norm ($p.RemotePort)) -eq (Norm $rp))) {
                $r | Remove-NetFirewallRule
                $done["$($r.InstanceID)"] = $true
                Write-Output "OK`t$idx"
                break
            }
        }
    }
    catch { }
}
""";

    private static HashSet<FirewallRuleModel> DeleteViaPowerShell(IReadOnlyList<FirewallRuleModel> targets)
    {
        var done = new HashSet<FirewallRuleModel>();

        static string Clean(string? s) => (s ?? "").Replace('\t', ' ').Replace('\r', ' ').Replace('\n', ' ');

        var data = new StringBuilder();
        for (int i = 0; i < targets.Count; i++)
        {
            var t = targets[i];
            data.Append(i).Append('\t')
                .Append(Clean(ResolveDisplayName(t.Name))).Append('\t')
                .Append(Clean(t.Direction)).Append('\t')
                .Append(Clean(t.ApplicationName)).Append('\t')
                .Append(Clean(t.Protocol)).Append('\t')
                .Append(Clean(t.LocalPorts)).Append('\t')
                .Append(Clean(t.RemotePorts)).Append('\n');
        }

        string b64 = Convert.ToBase64String(Encoding.UTF8.GetBytes(data.ToString()));
        string script = PsDeleteScript.Replace("@@DATA@@", b64);
        string scriptPath = Path.Combine(Path.GetTempPath(), "fc_del_" + Guid.NewGuid().ToString("N") + ".ps1");

        try
        {
            File.WriteAllText(scriptPath, script, new UTF8Encoding(true));

            var psi = new ProcessStartInfo("powershell.exe",
                $"-NoProfile -NonInteractive -ExecutionPolicy Bypass -File \"{scriptPath}\"")
            {
                CreateNoWindow = true,
                UseShellExecute = false,
                RedirectStandardOutput = true
            };

            using var p = Process.Start(psi);
            if (p == null) return done;

            var outputTask = p.StandardOutput.ReadToEndAsync();
            if (!p.WaitForExit(120000))
            {
                try { p.Kill(true); } catch { }
                return done;
            }

            string output = outputTask.GetAwaiter().GetResult();
            foreach (var rawLine in output.Split('\n'))
            {
                var line = rawLine.Trim();
                if (line.StartsWith("OK\t", StringComparison.Ordinal) &&
                    int.TryParse(line.Substring(3), out int idx) &&
                    idx >= 0 && idx < targets.Count)
                {
                    done.Add(targets[idx]);
                }
            }
        }
        catch { }
        finally
        {
            try { File.Delete(scriptPath); } catch { }
        }

        return done;
    }
}
