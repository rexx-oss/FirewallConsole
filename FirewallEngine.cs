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
    private readonly object _sync = new();     // protects firecon.ini access
    private readonly object _opLock = new();    // serializes rule-changing operations (add / toggle / quarantine pass)

    /// <summary>
    /// When on, enabled rules that are not approved are DELETED instead of being disabled for review.
    /// Persisted in firecon.ini.
    /// </summary>
    public bool AutoDeleteUnapproved
    {
        get
        {
            lock (_sync)
            {
                return _config.GetValue("Settings", "AutoDeleteUnapproved", "false") == "true";
            }
        }
        set
        {
            lock (_sync)
            {
                _config.SetValue("Settings", "AutoDeleteUnapproved", value ? "true" : "false");
                _config.Save(_iniPath);
            }
        }
    }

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

    // ------------------------------------------------------------------
    //  Rule snapshots and fingerprints
    //
    //  A fingerprint covers everything that decides what a rule does (name, direction,
    //  program, protocol, ports, action, profiles, addresses, service, ICMP types,
    //  interface types, edge traversal) but NOT the enabled state. A rule is "approved"
    //  only while its current fingerprint is in the [ApprovedRules] section of firecon.ini,
    //  so any change made by someone else puts the rule back into review.
    // ------------------------------------------------------------------

    private sealed class RuleSnapshot
    {
        public string Name = "";
        public string Description = "";
        public string Grouping = "";
        public string App = "";
        public bool Enabled;
        public string Direction = "Outbound";
        public string Action = "Allow";
        public string Protocol = "Any";
        public string LocalPorts = "*";
        public string RemotePorts = "*";
        public string LocalAddresses = "*";
        public string RemoteAddresses = "*";
        public string Profiles = "All";
        public string Id = "";
        public string Fingerprint = "";
    }

    private static RuleSnapshot Snapshot(dynamic rule)
    {
        var s = new RuleSnapshot();
        s.Name = (string)(rule.Name ?? "");
        s.Description = (string)(rule.Description ?? "");
        s.Grouping = (string)(rule.Grouping ?? "");
        s.App = (string)(rule.ApplicationName ?? "");
        s.Enabled = (bool)rule.Enabled;
        s.Direction = ((int)rule.Direction) == 1 ? "Inbound" : "Outbound";
        s.Action = ((int)rule.Action) == 1 ? "Allow" : "Block";
        s.Protocol = ConvertProtocol((int)rule.Protocol);
        s.LocalPorts = (string)(rule.LocalPorts ?? "*");
        s.RemotePorts = (string)(rule.RemotePorts ?? "*");
        s.LocalAddresses = (string)(rule.LocalAddresses ?? "*");
        s.RemoteAddresses = (string)(rule.RemoteAddresses ?? "*");
        s.Profiles = ((int)rule.Profiles) == 0x7FFFFFFF ? "All" : (((object)rule.Profiles).ToString() ?? "");

        string service = "", icmp = "", iface = "All", edge = "False";
        try { service = (string)(rule.ServiceName ?? ""); } catch { }
        try { icmp = (string)(rule.IcmpTypesAndCodes ?? ""); } catch { }
        try { iface = (string)(rule.InterfaceTypes ?? "All"); } catch { }
        try { edge = ((bool)rule.EdgeTraversal).ToString(); } catch { }

        s.Id = FirewallRuleModel.ComputeRuleId(s.Name, s.Direction, s.App, s.Protocol, s.LocalPorts, s.RemotePorts);
        s.Fingerprint = FirewallRuleModel.ComputeFingerprint(
            s.Name, s.Direction, s.App, s.Protocol, s.LocalPorts, s.RemotePorts,
            s.Action, s.Profiles, s.LocalAddresses, s.RemoteAddresses, service, icmp, iface, edge);
        return s;
    }

    private bool IsApprovedFingerprint(string fingerprint)
    {
        lock (_sync)
        {
            return _config.GetValue("ApprovedRules", fingerprint, "false") == "true";
        }
    }

    // Approvals used to be keyed by the 16-char rule id; they are now keyed by the 32-char fingerprint.
    private bool _migrated;

    private void EnsureMigrated()
    {
        if (_migrated) return;
        lock (_sync)
        {
            if (_migrated) return;
            try
            {
                if (_config.GetValue("Settings", "ApprovalFormat", "1") != "2")
                {
                    MigrateApprovals();
                }
                _migrated = true;
            }
            catch { }
        }
    }

    private void MigrateApprovals()
    {
        var legacyApproved = _config.GetKeys("ApprovedRules").Where(k => k.Length == 16).ToList();
        var legacySet = new HashSet<string>(legacyApproved, StringComparer.OrdinalIgnoreCase);
        var legacyAuto = new HashSet<string>(_config.GetKeys("AutoDisabled").ToList(), StringComparer.OrdinalIgnoreCase);

        dynamic policy = GetPolicy();
        dynamic rules = policy.Rules;
        try
        {
            foreach (dynamic rule in rules)
            {
                try
                {
                    RuleSnapshot s = Snapshot(rule);
                    if (legacySet.Contains(s.Id)) _config.SetValue("ApprovedRules", s.Fingerprint, "true");
                    if (legacyAuto.Contains(s.Id)) _config.SetValue("Quarantined", s.Fingerprint, "true");
                }
                catch { }
                finally
                {
                    if (rule != null && Marshal.IsComObject(rule)) Marshal.ReleaseComObject(rule);
                }
            }
        }
        finally
        {
            if (rules != null && Marshal.IsComObject(rules)) Marshal.ReleaseComObject(rules);
            if (policy != null && Marshal.IsComObject(policy)) Marshal.ReleaseComObject(policy);
        }

        foreach (var k in legacyApproved) _config.RemoveKey("ApprovedRules", k);
        _config.RemoveSection("AutoDisabled");
        _config.SetValue("Settings", "ApprovalFormat", "2");
        _config.Save(_iniPath);
    }

    public List<FirewallRuleModel> GetAllRules()
    {
        EnsureMigrated();

        var list = new List<FirewallRuleModel>();
        dynamic policy = GetPolicy();
        dynamic rules = policy.Rules;

        try
        {
            foreach (dynamic rule in rules)
            {
                try
                {
                    RuleSnapshot s = Snapshot(rule);
                    bool isApproved = IsCoreNetworking(s.Grouping) || IsApprovedFingerprint(s.Fingerprint);

                    list.Add(new FirewallRuleModel
                    {
                        Id = s.Id,
                        Fingerprint = s.Fingerprint,
                        Name = s.Name,
                        Description = s.Description,
                        Grouping = s.Grouping,
                        ApplicationName = s.App,
                        Enabled = s.Enabled,
                        Direction = s.Direction,
                        Action = s.Action,
                        Protocol = s.Protocol,
                        LocalPorts = s.LocalPorts,
                        RemotePorts = s.RemotePorts,
                        LocalAddresses = s.LocalAddresses,
                        RemoteAddresses = s.RemoteAddresses,
                        Profiles = s.Profiles,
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

    // ------------------------------------------------------------------
    //  Quarantine: every enabled rule that is not approved (Allow OR Block, either direction)
    //  is disabled - never deleted - and remembered so it can be reviewed later.
    //  This runs in both Whitelist and Blacklist mode and is never undone by switching mode.
    // ------------------------------------------------------------------

    private static FirewallRuleModel ToModel(RuleSnapshot s) => new FirewallRuleModel
    {
        Id = s.Id,
        Fingerprint = s.Fingerprint,
        Name = s.Name,
        Description = s.Description,
        Grouping = s.Grouping,
        ApplicationName = s.App,
        Enabled = s.Enabled,
        Direction = s.Direction,
        Action = s.Action,
        Protocol = s.Protocol,
        LocalPorts = s.LocalPorts,
        RemotePorts = s.RemotePorts,
        LocalAddresses = s.LocalAddresses,
        RemoteAddresses = s.RemoteAddresses,
        Profiles = s.Profiles,
        IsApproved = false
    };

    /// <summary>
    /// One pass over the rule store. Every enabled rule that is not approved is either disabled (default)
    /// or, with AutoDeleteUnapproved on, deleted. After a deletion the approved rules saved in firecon.ini
    /// are restored, so a program that edits a rule you approved gets its edit reverted.
    /// </summary>
    public (int Disabled, int Deleted, int Retained, List<string> Names) QuarantineUnapproved()
    {
        EnsureMigrated();

        lock (_opLock)
        {
            bool autoDelete = AutoDeleteUnapproved;
            int disabled = 0;
            int deleted = 0;
            int retained = 0;
            var names = new List<string>();
            var toDelete = new List<FirewallRuleModel>();

            dynamic policy = GetPolicy();
            dynamic rules = policy.Rules;
            try
            {
                foreach (dynamic rule in rules)
                {
                    try
                    {
                        if (!(bool)rule.Enabled) continue;   // already inactive, nothing to do

                        RuleSnapshot s = Snapshot(rule);
                        if (IsCoreNetworking(s.Grouping) || IsApprovedFingerprint(s.Fingerprint))
                        {
                            retained++;
                            continue;
                        }

                        if (names.Count < 5) names.Add(ResolveDisplayName(s.Name));

                        if (autoDelete)
                        {
                            // Deleted after the enumeration, never while enumerating.
                            toDelete.Add(ToModel(s));
                            continue;
                        }

                        rule.Enabled = false;
                        lock (_sync)
                        {
                            _config.SetValue("Quarantined", s.Fingerprint, "true");
                        }
                        disabled++;
                    }
                    catch { }
                    finally
                    {
                        if (rule != null && Marshal.IsComObject(rule)) Marshal.ReleaseComObject(rule);
                    }
                }
            }
            finally
            {
                if (rules != null && Marshal.IsComObject(rules)) Marshal.ReleaseComObject(rules);
                if (policy != null && Marshal.IsComObject(policy)) Marshal.ReleaseComObject(policy);
            }

            if (toDelete.Count > 0)
            {
                // Backups of approved rules stay in firecon.ini (removeBackups: false) so an edited
                // approved rule can be put back below.
                var result = DeleteRulesCore(toDelete, false);
                deleted = result.Deleted.Count;

                // Anything Windows refused to delete is at least switched off.
                foreach (var f in result.Failed)
                {
                    SetEnabledByFingerprint(f.Name, f.Fingerprint, false);
                    lock (_sync)
                    {
                        _config.SetValue("Quarantined", f.Fingerprint, "true");
                    }
                    disabled++;
                }

                if (deleted > 0)
                {
                    try { SyncStoredRulesFromConfig(); } catch { }
                }
            }

            if (disabled > 0)
            {
                lock (_sync)
                {
                    _config.Save(_iniPath);
                }
            }

            return (disabled, deleted, retained, names);
        }
    }

    /// <summary>
    /// Whitelist = default outbound action Block, Blacklist = default outbound action Allow.
    /// The mode only controls that default; unapproved rules are quarantined in both modes.
    /// </summary>
    public (int affectedCount, int retainedCount) SetOperatingMode(bool whitelistMode)
    {
        dynamic policy = GetPolicy();
        int defaultOutbound = whitelistMode ? 0 : 1;
        try
        {
            policy.DefaultOutboundAction[1] = defaultOutbound;
            policy.DefaultOutboundAction[2] = defaultOutbound;
            policy.DefaultOutboundAction[4] = defaultOutbound;
        }
        catch { }
        finally
        {
            if (policy != null && Marshal.IsComObject(policy)) Marshal.ReleaseComObject(policy);
        }

        var q = QuarantineUnapproved();

        lock (_sync)
        {
            _config.SetValue("Settings", "Mode", whitelistMode ? "Whitelist" : "Blacklist");
            _config.Save(_iniPath);
        }
        return (q.Disabled + q.Deleted, q.Retained);
    }

    public void AddRule(FirewallRuleModel model)
    {
        // Held until the rule AND its approval are recorded, so a concurrent pass never sees it half-done.
        lock (_opLock)
        {
            AddRuleCore(model);
        }
    }

    private void AddRuleCore(FirewallRuleModel model)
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
        // A rule that is not approved is created disabled (it goes straight to the review list).
        newRule.Enabled = model.Enabled && model.IsApproved;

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

        // Use the fingerprint of the rule as Windows really stored it.
        RuleSnapshot created = Snapshot(newRule);
        model.Fingerprint = FindLiveFingerprint(model) ?? created.Fingerprint;

        lock (_sync)
        {
            if (!model.IsApproved && model.Enabled)
            {
                _config.SetValue("Quarantined", model.Fingerprint, "true");
                model.Enabled = false;
            }
            SaveRuleToConfig(model);
        }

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

        if (!string.IsNullOrEmpty(model.Fingerprint))
        {
            if (model.IsApproved)
            {
                _config.SetValue("ApprovedRules", model.Fingerprint, "true");
            }
            else
            {
                _config.RemoveKey("ApprovedRules", model.Fingerprint);
            }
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
        lock (_opLock)
        {
            ToggleRuleActionCore(target);
        }
    }

    private void ToggleRuleActionCore(FirewallRuleModel target)
    {
        string newAction = target.Action;
        string newFingerprint = target.Fingerprint;

        dynamic policy = GetPolicy();
        try
        {
            foreach (dynamic rule in policy.Rules)
            {
                try
                {
                    if (!RuleMatches(rule, target)) continue;

                    RuleSnapshot before = Snapshot(rule);
                    // Duplicates share an id: only touch the exact rule that was selected.
                    if (!string.IsNullOrEmpty(target.Fingerprint) && before.Fingerprint != target.Fingerprint) continue;

                    rule.Action = before.Action == "Allow" ? 0 : 1;

                    RuleSnapshot after = Snapshot(rule);
                    newAction = after.Action;
                    newFingerprint = after.Fingerprint;

                    // Changing the action from this app must not push an approved rule back into review.
                    MoveApproval(before.Fingerprint, after.Fingerprint);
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
        target.Fingerprint = newFingerprint;
        lock (_sync)
        {
            _config.SetValue($"Rule_{target.Id}", "Action", newAction);
            _config.Save(_iniPath);
        }
    }

    private void MoveApproval(string oldFingerprint, string newFingerprint)
    {
        if (oldFingerprint == newFingerprint) return;
        lock (_sync)
        {
            if (_config.GetValue("ApprovedRules", oldFingerprint, "false") == "true")
            {
                _config.RemoveKey("ApprovedRules", oldFingerprint);
                _config.SetValue("ApprovedRules", newFingerprint, "true");
            }
            if (_config.GetValue("Quarantined", oldFingerprint, "false") == "true")
            {
                _config.RemoveKey("Quarantined", oldFingerprint);
                _config.SetValue("Quarantined", newFingerprint, "true");
            }
        }
    }

    /// <summary>Enables/disables exactly the live rule(s) with this name and fingerprint.</summary>
    private void SetEnabledByFingerprint(string name, string fingerprint, bool enabled)
    {
        dynamic policy = GetPolicy();
        dynamic rules = policy.Rules;
        try
        {
            foreach (dynamic rule in rules)
            {
                try
                {
                    string n = (string)(rule.Name ?? "");
                    if (!string.Equals(n, name, StringComparison.Ordinal)) continue;

                    RuleSnapshot s = Snapshot(rule);
                    if (s.Fingerprint == fingerprint)
                    {
                        rule.Enabled = enabled;
                    }
                }
                catch { }
                finally
                {
                    if (rule != null && Marshal.IsComObject(rule)) Marshal.ReleaseComObject(rule);
                }
            }
        }
        finally
        {
            if (rules != null && Marshal.IsComObject(rules)) Marshal.ReleaseComObject(rules);
            if (policy != null && Marshal.IsComObject(policy)) Marshal.ReleaseComObject(policy);
        }
    }

    private string? FindLiveFingerprint(FirewallRuleModel model)
    {
        string? found = null;
        dynamic policy = GetPolicy();
        dynamic rules = policy.Rules;
        try
        {
            foreach (dynamic rule in rules)
            {
                try
                {
                    string n = (string)(rule.Name ?? "");
                    if (!string.Equals(n, model.Name, StringComparison.Ordinal)) continue;

                    RuleSnapshot s = Snapshot(rule);
                    if (string.Equals(s.Id, model.Id, StringComparison.OrdinalIgnoreCase))
                    {
                        found = s.Fingerprint;   // the newest matching rule is the last one
                    }
                }
                catch { }
                finally
                {
                    if (rule != null && Marshal.IsComObject(rule)) Marshal.ReleaseComObject(rule);
                }
            }
        }
        finally
        {
            if (rules != null && Marshal.IsComObject(rules)) Marshal.ReleaseComObject(rules);
            if (policy != null && Marshal.IsComObject(policy)) Marshal.ReleaseComObject(policy);
        }
        return found;
    }

    /// <summary>
    /// Approves a rule. If the rule had been disabled by the quarantine it is switched back on.
    /// Returns true when the rule was re-enabled.
    /// </summary>
    public bool ApproveRule(FirewallRuleModel target)
    {
        EnsureMigrated();

        bool wasQuarantined;
        lock (_sync)
        {
            target.IsApproved = true;
            wasQuarantined = _config.GetValue("Quarantined", target.Fingerprint, "false") == "true";
            _config.RemoveKey("Quarantined", target.Fingerprint);
            _config.SetValue("ApprovedRules", target.Fingerprint, "true");
        }

        if (wasQuarantined)
        {
            SetEnabledByFingerprint(target.Name, target.Fingerprint, true);
            target.Enabled = true;
        }

        lock (_sync)
        {
            SaveRuleToConfig(target);
        }
        return wasQuarantined;
    }

    /// <summary>Withdraws approval: the rule is disabled and goes back to the review list.</summary>
    public void RevokeRule(FirewallRuleModel target)
    {
        bool wasEnabled = target.Enabled;
        SetEnabledByFingerprint(target.Name, target.Fingerprint, false);

        lock (_sync)
        {
            target.Enabled = false;
            target.IsApproved = false;
            _config.RemoveKey("ApprovedRules", target.Fingerprint);
            if (wasEnabled)
            {
                _config.SetValue("Quarantined", target.Fingerprint, "true");
            }
            SaveRuleToConfig(target);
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
        public string Fingerprint = "";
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
        => DeleteRulesCore(targets, true);

    private (List<FirewallRuleModel> Deleted, List<FirewallRuleModel> Failed) DeleteRulesCore(IReadOnlyList<FirewallRuleModel> targets, bool removeBackups)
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

        lock (_sync)
        {
            foreach (var t in deleted)
            {
                if (removeBackups) _config.RemoveSection($"Rule_{t.Id}");
                if (!string.IsNullOrEmpty(t.Fingerprint))
                {
                    _config.RemoveKey("ApprovedRules", t.Fingerprint);
                    _config.RemoveKey("Quarantined", t.Fingerprint);
                }
            }
            if (deleted.Count > 0)
            {
                _config.Save(_iniPath);
            }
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
                            RuleSnapshot snap = Snapshot(rule);

                            if (wantedIds.Contains(snap.Id))
                            {
                                candidates.Add(new ComCandidate
                                {
                                    Rule = rule,
                                    RawName = name,
                                    Id = snap.Id,
                                    Fingerprint = snap.Fingerprint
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

                var best = pool.FirstOrDefault(c => c.Fingerprint == t.Fingerprint) ?? pool[0];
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
