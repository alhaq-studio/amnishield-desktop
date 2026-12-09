using System;
using System.IO;
using System.Net;
using System.Text;
using System.Diagnostics;
using System.Threading;
using System.ServiceProcess;
using System.Collections.Generic;
using System.Runtime.InteropServices;
using System.Text.RegularExpressions;
using System.Web.Script.Serialization;
using Microsoft.Win32;

namespace AmnShield
{
    public class GuardianService : ServiceBase
    {
        public const string ServiceNameId = "AmnShieldGuardian";
        private const string ConfigDir = @"C:\ProgramData\AmnShield";
        private const string ConfigPath = @"C:\ProgramData\AmnShield\config.json";
        private const string EnforcementConfigPath = @"C:\ProgramData\AmnShield\enforcement.json";
        private const string HostsPath = @"C:\Windows\System32\drivers\etc\hosts";

        private const string ChromeExtensionId = "llbdoeiphjhnjlohogddiignodbmlomo";
        private const string ChromeUpdateUrl = "https://clients2.google.com/service/update2/crx";
        private const string EdgeExtensionId = "efdpcgkjbapgkncdgnimpeddblnhbaac";
        private const string EdgeUpdateUrl = "https://edge.microsoft.com/extensionwebstorebase/v1/crx";
        private const string AmnGazeChromeId = "opchbfkgkhchldkjhkcjhijogldbflna";
        private const string ChromePolicyKey = @"SOFTWARE\Policies\Google\Chrome";
        private const string EdgePolicyKey = @"SOFTWARE\Policies\Microsoft\Edge";
        
        private Thread _workerThread;
        private bool _isRunning;
        private FileSystemWatcher _watcher;
        private HttpListener _httpListener;
        private readonly object _lock = new object();
        
        // Active configurations
        private List<string> _bannedApps = new List<string>();
        private List<string> _bannedDomains = new List<string>();
        private List<string> _customDomains = new List<string>();
        private bool _focusModeActive = false;
        private bool _adultPackActive = true;
        private bool _socialPackActive = false;
        private bool _extensionEnforced = false;
        private int _policyCheckCounter = 0;
        private int _configCheckCounter = 0;
        private DateTime _lastConfigWriteUtc = DateTime.MinValue;

        [DllImport("dnsapi.dll", EntryPoint = "DnsFlushResolverCache")]
        private static extern bool DnsFlushResolverCache();

        // Strict system processes whitelist (forbidden to kill)
        private readonly HashSet<string> _systemWhitelist = new HashSet<string>(StringComparer.OrdinalIgnoreCase)
        {
            "explorer", "taskmgr", "svchost", "lsass", "services", "winlogon", 
            "csrss", "smss", "wininit", "spoolsv", "dwm", "runtimebroker", 
            "taskhostw", "taskhost", "searchindexer", "searchhost", "searchapp",
            "ctfmon", "conhost", "cmd", "powershell", "pwsh", "sihost", "fontdrvhost",
            "system", "idle", "audiodg", "memory compression", "registry",
            "aggregatorhost", "applicationframehost", "shellexperiencehost", "shellhost",
            "startmenuexperiencehost", "textinputhost", "useroobebroker", "systemsettings",
            "lockapp", "tabtip", "dllhost", "unsecapp", "wlanext", "wmiprvse",
            "wmiregistrationservice", "lsaiso", "ngciso", "secure system",
            "widgets", "widgetservice", "widgetboard", "wsl", "wslhost", "wslservice",
            "vmmem", "vmcompute", "vmms",
            "winget", "windowspackagemanagerserver", "winstore.app", "winappruntime",
            "storedesktopextension", "storeexperiencehost", "purchasedesktopextension",
            "storestub",
            "phoneexperiencehost", "crossdeviceservice", "crossdeviceresume",
            "crossdevicesettingshost", "crossdevicestreaminghost", "crossdevicefileshost",
            "crossdevicesharehost", "filesynchelper", "filecoauth", "onedrive.sync.service",
            "offloaditemservice",
            "msmpeng", "nissrv", "securityhealthservice", "securityhealthsystray",
            "sechealthui", "smartscreen", "sense", "mpdefendercoreservice",
            "control", "regedit", "mmc", "msconfig", "perfmon", "resmon", 
            "cleanmgr", "dfrgui", "mdsched", "iscsicpl", "odbcad32", 
            "recoverydrive", "osrecoveryagent", "postonce", "msinfo32", "psr", 
            "mstsc", "charmap", "magnify", "narrator", "osk", "voiceaccess", 
            "livecaptions", "appverif", "appcertui", "gpuview", "wpa", "wprui",
            "dell.coreservices.client", "dell.remediation.agent", "dell.techhub",
            "dell.techhub.analytics.subagent", "dell.techhub.datamanager.subagent",
            "dell.techhub.diagnostics.subagent", "dell.techhub.instrumentation.subagent",
            "dell.techhub.instrumentation.userprocess", "dell.uca.manager", "dell.update.subagent",
            "dellsupportassistremediationservice", "supportassistagent", "dcu-cli",
            "bootpartitionmgmt", "deployer", "dellsupportassistcontrolpanel",
            "intelaudioservice", "inteldisplayumservice", "intelgraphicssoftware.service",
            "ipf_helper", "ipf_uf", "ipfsvc", "wavesaudioservice", "wavessysvc64",
            "rtkauduservice64", "rtkngui64", "rtkaudioservice", "igfxhk", "igfxtray", "hkcmd",
            "tokenbroker", "webaccountmanager", "msa", "credprov", "microsoftaccount", "accountsd",
            "rg", "ripgrep", "esbuild", "tsgo", "rcedit", "winpty-agent", "openconsole", "vsce-sign",
            "amnshield_flutter", "amnshieldguardian", "flutter", "dart", "dartaotruntime",
            "dartvm", "node", "git", "adb", "language_server_windows_x64", "elevation_service",
            "identity_helper"
        };

        public GuardianService()
        {
            this.ServiceName = ServiceNameId;
            this.CanStop = true;
            this.CanPauseAndContinue = false;
            this.AutoLog = true;
        }

        protected override void OnStart(string[] args)
        {
            _isRunning = true;
            
            // Ensure Config directory exists
            if (!Directory.Exists(ConfigDir))
            {
                Directory.CreateDirectory(ConfigDir);
            }

            // Load initial config
            LoadConfiguration();
            LoadEnforcementConfiguration();

            // Set up Config file watcher
            SetupFileWatcher();

            // Start HTTP API Status Server for browser extension sync
            StartHttpApiServer();

            // Start worker thread
            _workerThread = new Thread(MonitorLoop)
            {
                IsBackground = true,
                Priority = ThreadPriority.BelowNormal
            };
            _workerThread.Start();
        }

        protected override void OnStop()
        {
            _isRunning = false;
            if (_watcher != null)
            {
                _watcher.EnableRaisingEvents = false;
                _watcher.Dispose();
            }

            if (_httpListener != null && _httpListener.IsListening)
            {
                try { _httpListener.Stop(); } catch { }
            }

            // Cleanup hosts file blocks when stopping service
            lock (_lock)
            {
                UpdateHostsFile(new List<string>());
            }
        }

        private void StartHttpApiServer()
        {
            try
            {
                _httpListener = new HttpListener();
                _httpListener.Prefixes.Add("http://127.0.0.1:48192/");
                _httpListener.Start();

                ThreadPool.QueueUserWorkItem((state) =>
                {
                    while (_isRunning && _httpListener != null && _httpListener.IsListening)
                    {
                        try
                        {
                            var ctx = _httpListener.GetContext();
                            ThreadPool.QueueUserWorkItem((_) => ProcessHttpRequest(ctx));
                        }
                        catch
                        {
                            // Catch shutdown errors silently
                        }
                    }
                });
            }
            catch (Exception ex)
            {
                EventLog.WriteEntry(string.Format("HTTP API Server Error: {0}", ex.Message), EventLogEntryType.Warning);
            }
        }

        private void ProcessHttpRequest(HttpListenerContext ctx)
        {
            try
            {
                string origin = ctx.Request.Headers["Origin"] ?? "";
                bool isLocalOrExtension = string.IsNullOrEmpty(origin) ||
                    origin.StartsWith("chrome-extension://", StringComparison.OrdinalIgnoreCase) ||
                    origin.StartsWith("moz-extension://", StringComparison.OrdinalIgnoreCase) ||
                    origin.StartsWith("http://localhost", StringComparison.OrdinalIgnoreCase) ||
                    origin.StartsWith("http://127.0.0.1", StringComparison.OrdinalIgnoreCase) ||
                    origin.StartsWith("https://app.amnishield.com", StringComparison.OrdinalIgnoreCase);

                if (!isLocalOrExtension)
                {
                    ctx.Response.StatusCode = 403;
                    ctx.Response.Close();
                    return;
                }

                if (!string.IsNullOrEmpty(origin))
                {
                    ctx.Response.Headers.Add("Access-Control-Allow-Origin", origin);
                    ctx.Response.Headers.Add("Vary", "Origin");
                }
                ctx.Response.Headers.Add("Access-Control-Allow-Methods", "GET, OPTIONS, POST");
                ctx.Response.Headers.Add("Access-Control-Allow-Headers", "Content-Type, Authorization");

                if (ctx.Request.HttpMethod == "OPTIONS")
                {
                    ctx.Response.StatusCode = 204;
                    ctx.Response.Close();
                    return;
                }

                string path = (ctx.Request.Url != null ? ctx.Request.Url.AbsolutePath : "/").ToLowerInvariant();
                if ((path == "/enforcement" || path == "/enforcement/") && ctx.Request.HttpMethod == "POST")
                {
                    string bodyText = "";
                    using (var reader = new StreamReader(ctx.Request.InputStream, ctx.Request.ContentEncoding ?? Encoding.UTF8))
                    {
                        bodyText = reader.ReadToEnd();
                    }

                    Match m = Regex.Match(bodyText, "\"enabled\"\\s*:\\s*(true|false)", RegexOptions.IgnoreCase);
                    if (!m.Success)
                    {
                        byte[] errBuf = Encoding.UTF8.GetBytes("{\"success\":false,\"error\":\"Missing boolean 'enabled' field\"}");
                        ctx.Response.StatusCode = 400;
                        ctx.Response.ContentType = "application/json";
                        ctx.Response.ContentLength64 = errBuf.Length;
                        ctx.Response.OutputStream.Write(errBuf, 0, errBuf.Length);
                        ctx.Response.OutputStream.Close();
                        return;
                    }

                    bool enabled = string.Equals(m.Groups[1].Value, "true", StringComparison.OrdinalIgnoreCase);
                    lock (_lock)
                    {
                        _extensionEnforced = enabled;
                        SaveEnforcementConfiguration(enabled);
                        ApplyBrowserExtensionPolicies(enabled);
                    }

                    string okJson = string.Format("{{\"success\":true,\"extension_enforced\":{0}}}", enabled ? "true" : "false");
                    byte[] okBuf = Encoding.UTF8.GetBytes(okJson);
                    ctx.Response.StatusCode = 200;
                    ctx.Response.ContentType = "application/json";
                    ctx.Response.ContentLength64 = okBuf.Length;
                    ctx.Response.OutputStream.Write(okBuf, 0, okBuf.Length);
                    ctx.Response.OutputStream.Close();
                    return;
                }

                if ((path == "/update-domains" || path == "/update-domains/") && ctx.Request.HttpMethod == "POST")
                {
                    string bodyText = "";
                    using (var reader = new StreamReader(ctx.Request.InputStream, ctx.Request.ContentEncoding ?? Encoding.UTF8))
                    {
                        bodyText = reader.ReadToEnd();
                    }

                    var ser = new JavaScriptSerializer { MaxJsonLength = int.MaxValue };
                    var parsedBody = ser.Deserialize<Dictionary<string, object>>(bodyText);
                    if (parsedBody == null || !parsedBody.ContainsKey("blocked_domains"))
                    {
                        byte[] errBuf = Encoding.UTF8.GetBytes("{\"success\":false,\"error\":\"Missing blocked_domains\"}");
                        ctx.Response.StatusCode = 400;
                        ctx.Response.ContentType = "application/json";
                        ctx.Response.ContentLength64 = errBuf.Length;
                        ctx.Response.OutputStream.Write(errBuf, 0, errBuf.Length);
                        ctx.Response.OutputStream.Close();
                        return;
                    }

                    var newCustom = ExtractStringList(parsedBody["blocked_domains"]);
                    lock (_lock)
                    {
                        var oldCustomSet = new HashSet<string>(_customDomains, StringComparer.OrdinalIgnoreCase);
                        var newCustomSet = new HashSet<string>(newCustom, StringComparer.OrdinalIgnoreCase);
                        var merged = new List<string>();
                        var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

                        foreach (var d in _bannedDomains)
                        {
                            // Drop domains that were previously custom-only and are now removed
                            if (oldCustomSet.Contains(d) && !newCustomSet.Contains(d)) continue;
                            if (seen.Add(d)) merged.Add(d);
                        }
                        foreach (var d in newCustom)
                        {
                            if (seen.Add(d)) merged.Add(d);
                        }

                        _customDomains = newCustom;
                        _bannedDomains = merged;

                        var cfgObj = new Dictionary<string, object>
                        {
                            { "banned_apps", _bannedApps },
                            { "banned_domains", _bannedDomains },
                            { "custom_domains", _customDomains },
                            { "focus_mode_active", _focusModeActive },
                            { "adult_pack_active", _adultPackActive },
                            { "social_pack_active", _socialPackActive }
                        };
                        string tmpPath = ConfigPath + ".tmp";
                        File.WriteAllText(tmpPath, ser.Serialize(cfgObj));
                        if (File.Exists(ConfigPath)) File.Delete(ConfigPath);
                        File.Move(tmpPath, ConfigPath);
                        _lastConfigWriteUtc = File.GetLastWriteTimeUtc(ConfigPath);

                        UpdateHostsFile(_focusModeActive ? _bannedDomains : new List<string>());
                    }

                    string okJson = ser.Serialize(new Dictionary<string, object>
                    {
                        { "success", true },
                        { "updated_domains", newCustom }
                    });
                    byte[] okBuf = Encoding.UTF8.GetBytes(okJson);
                    ctx.Response.StatusCode = 200;
                    ctx.Response.ContentType = "application/json";
                    ctx.Response.ContentLength64 = okBuf.Length;
                    ctx.Response.OutputStream.Write(okBuf, 0, okBuf.Length);
                    ctx.Response.OutputStream.Close();
                    return;
                }

                bool focus;
                bool enforced;
                bool adultActive;
                bool socialActive;
                int bannedAppsCount;
                List<string> domainsCopy;
                List<string> customCopy;

                lock (_lock)
                {
                    focus = _focusModeActive;
                    enforced = _extensionEnforced;
                    adultActive = _adultPackActive;
                    socialActive = _socialPackActive;
                    bannedAppsCount = _bannedApps.Count;
                    domainsCopy = focus ? new List<string>(_bannedDomains) : new List<string>();
                    customCopy = new List<string>(_customDomains);
                }

                var sb = new StringBuilder();
                sb.Append("{\"status\":\"online\",");
                sb.Append("\"service_mode\":\"windows_service\",");
                sb.AppendFormat("\"extension_enforced\":{0},", enforced ? "true" : "false");
                sb.AppendFormat("\"focus_mode_active\":{0},", focus ? "true" : "false");
                sb.AppendFormat("\"adult_pack_active\":{0},", adultActive ? "true" : "false");
                sb.AppendFormat("\"social_pack_active\":{0},", socialActive ? "true" : "false");
                sb.Append("\"custom_domains\":[");
                for (int i = 0; i < customCopy.Count; i++)
                {
                    sb.AppendFormat("\"{0}\"", customCopy[i].Replace("\\", "\\\\").Replace("\"", "\\\""));
                    if (i < customCopy.Count - 1) sb.Append(",");
                }
                sb.Append("],");
                sb.AppendFormat("\"banned_apps_count\":{0},", bannedAppsCount);
                sb.AppendFormat("\"banned_domains_count\":{0},", domainsCopy.Count);
                sb.Append("\"banned_domains\":[");
                for (int i = 0; i < domainsCopy.Count; i++)
                {
                    sb.AppendFormat("\"{0}\"", domainsCopy[i].Replace("\\", "\\\\").Replace("\"", "\\\""));
                    if (i < domainsCopy.Count - 1) sb.Append(",");
                }
                sb.Append("]}");

                string responseJson = sb.ToString();

                byte[] buffer = Encoding.UTF8.GetBytes(responseJson);
                ctx.Response.ContentType = "application/json";
                ctx.Response.ContentLength64 = buffer.Length;
                ctx.Response.OutputStream.Write(buffer, 0, buffer.Length);
                ctx.Response.OutputStream.Close();
            }
            catch
            {
                // Ignore disconnect exceptions
            }
        }

        private void SetupFileWatcher()
        {
            try
            {
                _watcher = new FileSystemWatcher(ConfigDir, "*.json")
                {
                    NotifyFilter = NotifyFilters.LastWrite | NotifyFilters.FileName | NotifyFilters.Size,
                    EnableRaisingEvents = true
                };
                
                _watcher.Changed += (s, e) => OnConfigFileChanged(e.Name);
                _watcher.Created += (s, e) => OnConfigFileChanged(e.Name);
            }
            catch (Exception ex)
            {
                EventLog.WriteEntry(string.Format("Watcher Error: {0}", ex.Message), EventLogEntryType.Warning);
            }
        }

        private void OnConfigFileChanged(string fileName)
        {
            if (string.IsNullOrEmpty(fileName)) return;
            if (string.Equals(fileName, "config.json", StringComparison.OrdinalIgnoreCase))
            {
                LoadConfiguration();
            }
            else if (string.Equals(fileName, "enforcement.json", StringComparison.OrdinalIgnoreCase))
            {
                LoadEnforcementConfiguration();
            }
        }

        private void LoadEnforcementConfiguration()
        {
            Thread.Sleep(100);

            lock (_lock)
            {
                if (!File.Exists(EnforcementConfigPath))
                {
                    return;
                }

                try
                {
                    string json = File.ReadAllText(EnforcementConfigPath);
                    _extensionEnforced = ParseJsonBool(json, "extension_enforced");
                    ApplyBrowserExtensionPolicies(_extensionEnforced);
                }
                catch (Exception ex)
                {
                    EventLog.WriteEntry(string.Format("Load Enforcement Config Error: {0}", ex.Message), EventLogEntryType.Warning);
                }
            }
        }

        private void SaveEnforcementConfiguration(bool enabled)
        {
            try
            {
                if (!Directory.Exists(ConfigDir))
                {
                    Directory.CreateDirectory(ConfigDir);
                }
                string content = string.Format("{{\n  \"extension_enforced\": {0}\n}}\n", enabled ? "true" : "false");
                File.WriteAllText(EnforcementConfigPath, content);
            }
            catch (Exception ex)
            {
                EventLog.WriteEntry(string.Format("Save Enforcement Config Error: {0}", ex.Message), EventLogEntryType.Warning);
            }
        }

        private void ApplyBrowserExtensionPolicies(bool enforce)
        {
            try
            {
                UpdateBrowserPolicy(
                    ChromePolicyKey,
                    ChromeExtensionId,
                    ChromeUpdateUrl,
                    "IncognitoModeAvailability",
                    "BrowserGuestModeEnabled",
                    enforce);

                UpdateBrowserPolicy(
                    EdgePolicyKey,
                    EdgeExtensionId,
                    EdgeUpdateUrl,
                    "InPrivateModeAvailability",
                    "AllowGuestMode",
                    enforce);
            }
            catch (Exception ex)
            {
                EventLog.WriteEntry(string.Format("Apply Browser Policy Error: {0}", ex.Message), EventLogEntryType.Warning);
            }
        }

        private void UpdateBrowserPolicy(
            string policyKeyPath,
            string extensionId,
            string updateUrl,
            string incognitoValueName,
            string guestValueName,
            bool enforce)
        {
            // Clean up legacy AmniShield entries from ExtensionInstallForcelist without touching unrelated extensions
            try
            {
                using (RegistryKey forcelistKey = Registry.LocalMachine.OpenSubKey(policyKeyPath + @"\ExtensionInstallForcelist", true))
                {
                    if (forcelistKey != null)
                    {
                        string[] names = forcelistKey.GetValueNames();
                        foreach (string name in names)
                        {
                            object valObj = forcelistKey.GetValue(name);
                            string valStr = valObj != null ? valObj.ToString() : "";
                            if (valStr.StartsWith(ChromeExtensionId + ";", StringComparison.OrdinalIgnoreCase) ||
                                valStr.StartsWith(EdgeExtensionId + ";", StringComparison.OrdinalIgnoreCase) ||
                                valStr.StartsWith(AmnGazeChromeId + ";", StringComparison.OrdinalIgnoreCase))
                            {
                                forcelistKey.DeleteValue(name, false);
                            }
                        }
                    }
                }
            }
            catch { }

            RegistryKey policyKey = enforce
                ? Registry.LocalMachine.CreateSubKey(policyKeyPath)
                : Registry.LocalMachine.OpenSubKey(policyKeyPath, true);

            if (policyKey == null) return;

            using (policyKey)
            {
                var serializer = new JavaScriptSerializer();
                Dictionary<string, object> settingsMap = new Dictionary<string, object>(StringComparer.OrdinalIgnoreCase);

                object existingRaw = policyKey.GetValue("ExtensionSettings");
                if (existingRaw is string && !string.IsNullOrEmpty((string)existingRaw))
                {
                    try
                    {
                        var parsed = serializer.Deserialize<Dictionary<string, object>>((string)existingRaw);
                        if (parsed != null)
                        {
                            foreach (var kvp in parsed)
                            {
                                settingsMap[kvp.Key] = kvp.Value;
                            }
                        }
                    }
                    catch { }
                }

                if (enforce)
                {
                    bool alreadyMatches = false;
                    object existingEntryObj;
                    if (settingsMap.TryGetValue(extensionId, out existingEntryObj))
                    {
                        var existingEntry = existingEntryObj as IDictionary<string, object>;
                        if (existingEntry != null)
                        {
                            object modeObj, urlObj, pinObj;
                            existingEntry.TryGetValue("installation_mode", out modeObj);
                            existingEntry.TryGetValue("update_url", out urlObj);
                            existingEntry.TryGetValue("toolbar_pin", out pinObj);
                            if (string.Equals(modeObj != null ? modeObj.ToString() : "", "force_installed", StringComparison.Ordinal) &&
                                string.Equals(urlObj != null ? urlObj.ToString() : "", updateUrl, StringComparison.Ordinal) &&
                                string.Equals(pinObj != null ? pinObj.ToString() : "", "force_pinned", StringComparison.Ordinal))
                            {
                                alreadyMatches = true;
                            }
                        }
                    }

                    // Remove mismatched Chrome ID if previously written under Edge policy
                    if (string.Equals(policyKeyPath, EdgePolicyKey, StringComparison.OrdinalIgnoreCase) &&
                        settingsMap.ContainsKey(ChromeExtensionId))
                    {
                        settingsMap.Remove(ChromeExtensionId);
                        alreadyMatches = false;
                    }

                    if (!alreadyMatches)
                    {
                        var desired = new Dictionary<string, object>
                        {
                            { "installation_mode", "force_installed" },
                            { "update_url", updateUrl },
                            { "toolbar_pin", "force_pinned" }
                        };
                        settingsMap[extensionId] = desired;
                        policyKey.SetValue("ExtensionSettings", serializer.Serialize(settingsMap), RegistryValueKind.String);
                    }

                    object incVal = policyKey.GetValue(incognitoValueName);
                    if (!(incVal is int) || (int)incVal != 1)
                    {
                        policyKey.SetValue(incognitoValueName, 1, RegistryValueKind.DWord);
                    }

                    object guestVal = policyKey.GetValue(guestValueName);
                    if (!(guestVal is int) || (int)guestVal != 0)
                    {
                        policyKey.SetValue(guestValueName, 0, RegistryValueKind.DWord);
                    }
                }
                else
                {
                    bool changed = settingsMap.Remove(extensionId);
                    if (string.Equals(policyKeyPath, EdgePolicyKey, StringComparison.OrdinalIgnoreCase))
                    {
                        if (settingsMap.Remove(ChromeExtensionId))
                        {
                            changed = true;
                        }
                    }

                    if (changed)
                    {
                        if (settingsMap.Count == 0)
                        {
                            policyKey.DeleteValue("ExtensionSettings", false);
                        }
                        else
                        {
                            policyKey.SetValue("ExtensionSettings", serializer.Serialize(settingsMap), RegistryValueKind.String);
                        }
                    }

                    policyKey.DeleteValue(incognitoValueName, false);
                    policyKey.DeleteValue(guestValueName, false);
                }
            }
        }

        private void LoadConfiguration()
        {
            // Small delay to ensure writer has released file lock
            Thread.Sleep(150);

            lock (_lock)
            {
                if (!File.Exists(ConfigPath))
                {
                    _lastConfigWriteUtc = DateTime.MinValue;
                    _bannedApps = new List<string>();
                    _bannedDomains = new List<string>();
                    _customDomains = new List<string>();
                    _focusModeActive = false;
                    UpdateHostsFile(new List<string>());
                    return;
                }

                string json = null;
                for (int attempt = 0; attempt < 5; attempt++)
                {
                    try
                    {
                        using (var fs = new FileStream(ConfigPath, FileMode.Open, FileAccess.Read, FileShare.ReadWrite))
                        using (var sr = new StreamReader(fs, Encoding.UTF8))
                        {
                            json = sr.ReadToEnd();
                        }
                        break;
                    }
                    catch (IOException)
                    {
                        Thread.Sleep(100);
                    }
                    catch (Exception ex)
                    {
                        EventLog.WriteEntry(string.Format("Load Config Error: {0}", ex.Message), EventLogEntryType.Error);
                        return;
                    }
                }

                if (string.IsNullOrEmpty(json)) return;

                try
                {
                    _lastConfigWriteUtc = File.GetLastWriteTimeUtc(ConfigPath);

                    var ser = new JavaScriptSerializer { MaxJsonLength = int.MaxValue };
                    Dictionary<string, object> parsed = null;
                    try
                    {
                        parsed = ser.Deserialize<Dictionary<string, object>>(json);
                    }
                    catch { }

                    if (parsed != null)
                    {
                        _bannedApps = parsed.ContainsKey("banned_apps") ? ExtractStringList(parsed["banned_apps"]) : new List<string>();
                        _bannedDomains = parsed.ContainsKey("banned_domains") ? ExtractStringList(parsed["banned_domains"]) : new List<string>();
                        _customDomains = parsed.ContainsKey("custom_domains") ? ExtractStringList(parsed["custom_domains"]) : new List<string>();
                        _focusModeActive = parsed.ContainsKey("focus_mode_active") && parsed["focus_mode_active"] is bool && (bool)parsed["focus_mode_active"];
                        _adultPackActive = parsed.ContainsKey("adult_pack_active") && parsed["adult_pack_active"] is bool ? (bool)parsed["adult_pack_active"] : true;
                        _socialPackActive = parsed.ContainsKey("social_pack_active") && parsed["social_pack_active"] is bool && (bool)parsed["social_pack_active"];
                    }
                    else
                    {
                        _bannedApps = ParseJsonArray(json, "banned_apps");
                        _bannedDomains = ParseJsonArray(json, "banned_domains");
                        _customDomains = ParseJsonArray(json, "custom_domains");
                        _focusModeActive = ParseJsonBool(json, "focus_mode_active");
                        _adultPackActive = json.IndexOf("adult_pack_active", StringComparison.OrdinalIgnoreCase) >= 0 ? ParseJsonBool(json, "adult_pack_active") : true;
                        _socialPackActive = ParseJsonBool(json, "social_pack_active");
                    }

                    // Apply domain redirects (only if master shield is active)
                    UpdateHostsFile(_focusModeActive ? _bannedDomains : new List<string>());
                }
                catch (Exception ex)
                {
                    EventLog.WriteEntry(string.Format("Load Config Error: {0}", ex.Message), EventLogEntryType.Error);
                }
            }
        }

        private static List<string> ExtractStringList(object raw)
        {
            var list = new List<string>();
            var enumerable = raw as System.Collections.IEnumerable;
            if (enumerable == null || raw is string) return list;
            foreach (object item in enumerable)
            {
                if (item != null)
                {
                    string s = item.ToString().Trim();
                    if (!string.IsNullOrEmpty(s)) list.Add(s);
                }
            }
            return list;
        }

        private List<string> ParseJsonArray(string json, string key)
        {
            var list = new List<string>();
            // Matches: "key"\s*:\s*\[([^\]]*)\]
            Match match = Regex.Match(json, string.Format("\"{0}\"\\s*:\\s*\\[([^\\]]*)\\]", key), RegexOptions.IgnoreCase);
            if (match.Success)
            {
                string rawArray = match.Groups[1].Value;
                // Matches items inside array
                foreach (Match itemMatch in Regex.Matches(rawArray, "\"([^\"]+)\""))
                {
                    string item = itemMatch.Groups[1].Value.Trim();
                    if (!string.IsNullOrEmpty(item))
                    {
                        list.Add(item);
                    }
                }
            }
            return list;
        }

        private bool ParseJsonBool(string json, string key)
        {
            Match match = Regex.Match(json, string.Format("\"{0}\"\\s*:\\s*(true|false)", key), RegexOptions.IgnoreCase);
            return match.Success && string.Equals(match.Groups[1].Value, "true", StringComparison.OrdinalIgnoreCase);
        }

        public static string[] BuildCleanedHostsLines(string[] existingLines, IEnumerable<string> domains)
        {
            var cleanLines = new List<string>();
            bool inBlockSection = false;

            if (existingLines != null)
            {
                foreach (var line in existingLines)
                {
                    if (line.Contains("# AmnShield Blocklist Start"))
                    {
                        inBlockSection = true;
                        continue;
                    }
                    if (line.Contains("# AmnShield Blocklist End"))
                    {
                        inBlockSection = false;
                        continue;
                    }
                    if (inBlockSection)
                    {
                        // Guard against a missing End marker: only strip AmnShield-looking lines inside an unclosed block
                        string trimmedLine = line.Trim();
                        if (string.IsNullOrEmpty(trimmedLine) ||
                            trimmedLine.StartsWith("127.0.0.1 ", StringComparison.Ordinal) ||
                            trimmedLine.StartsWith("::1 ", StringComparison.Ordinal))
                        {
                            continue;
                        }
                        inBlockSection = false;
                    }
                    cleanLines.Add(line);
                }
            }

            if (domains != null)
            {
                var hostsToBlock = new List<string>();
                var seenHosts = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

                foreach (var raw in domains)
                {
                    if (string.IsNullOrEmpty(raw)) continue;
                    string cleanDomain = raw.Trim().ToLowerInvariant();
                    if (cleanDomain.StartsWith("http://", StringComparison.Ordinal)) cleanDomain = cleanDomain.Substring(7);
                    else if (cleanDomain.StartsWith("https://", StringComparison.Ordinal)) cleanDomain = cleanDomain.Substring(8);
                    int slashIdx = cleanDomain.IndexOf('/');
                    if (slashIdx >= 0) cleanDomain = cleanDomain.Substring(0, slashIdx);
                    cleanDomain = cleanDomain.Trim();
                    if (string.IsNullOrEmpty(cleanDomain) || cleanDomain == "localhost" || !cleanDomain.Contains(".")) continue;

                    string bare = cleanDomain.StartsWith("www.", StringComparison.Ordinal) ? cleanDomain.Substring(4) : cleanDomain;
                    if (string.IsNullOrEmpty(bare)) continue;

                    if (seenHosts.Add(bare)) hostsToBlock.Add(bare);
                    string withWww = "www." + bare;
                    if (seenHosts.Add(withWww)) hostsToBlock.Add(withWww);
                }

                if (hostsToBlock.Count > 0)
                {
                    cleanLines.Add("# AmnShield Blocklist Start");
                    foreach (var h in hostsToBlock)
                    {
                        cleanLines.Add("127.0.0.1 " + h);
                        cleanLines.Add("::1 " + h);
                    }
                    cleanLines.Add("# AmnShield Blocklist End");
                }
            }

            return cleanLines.ToArray();
        }

        private void UpdateHostsFile(List<string> domains)
        {
            for (int attempt = 0; attempt < 5; attempt++)
            {
                try
                {
                    if (!File.Exists(HostsPath)) return;

                    string[] existingLines = File.ReadAllLines(HostsPath);
                    string[] nextLines = BuildCleanedHostsLines(existingLines, domains);

                    bool changed = existingLines.Length != nextLines.Length;
                    if (!changed)
                    {
                        for (int i = 0; i < existingLines.Length; i++)
                        {
                            if (!string.Equals(existingLines[i], nextLines[i], StringComparison.Ordinal))
                            {
                                changed = true;
                                break;
                            }
                        }
                    }

                    if (changed)
                    {
                        FileAttributes attrs = File.GetAttributes(HostsPath);
                        if ((attrs & FileAttributes.ReadOnly) == FileAttributes.ReadOnly)
                        {
                            File.SetAttributes(HostsPath, attrs & ~FileAttributes.ReadOnly);
                        }
                        File.WriteAllLines(HostsPath, nextLines);
                        FlushDnsCache();
                    }
                    return;
                }
                catch (IOException)
                {
                    Thread.Sleep(150);
                }
                catch (UnauthorizedAccessException ex)
                {
                    EventLog.WriteEntry(string.Format("Hosts Update Access Denied: {0}", ex.Message), EventLogEntryType.Warning);
                    return;
                }
                catch (Exception ex)
                {
                    EventLog.WriteEntry(string.Format("Hosts Update Error: {0}", ex.Message), EventLogEntryType.Warning);
                    return;
                }
            }
        }

        private void FlushDnsCache()
        {
            try
            {
                DnsFlushResolverCache();
            }
            catch { }

            try
            {
                var psi = new ProcessStartInfo("ipconfig", "/flushdns")
                {
                    CreateNoWindow = true,
                    UseShellExecute = false
                };
                using (Process p = Process.Start(psi))
                {
                    if (p != null) p.WaitForExit(3000);
                }
            }
            catch { }
        }

        private void MonitorLoop()
        {
            while (_isRunning)
            {
                try
                {
                    List<string> currentBannedApps;
                    bool active;
                    lock (_lock)
                    {
                        currentBannedApps = new List<string>(_bannedApps);
                        active = _focusModeActive;
                    }

                    if (active && currentBannedApps.Count > 0)
                    {
                        var cleanBannedApps = new List<string>(currentBannedApps.Count);
                        foreach (var banned in currentBannedApps)
                        {
                            string cleanBanned = banned.Replace(".exe", "").Trim();
                            if (!string.IsNullOrEmpty(cleanBanned))
                            {
                                cleanBannedApps.Add(cleanBanned);
                            }
                        }

                        Process[] processes = Process.GetProcesses();
                        foreach (var process in processes)
                        {
                            try
                            {
                                string name = process.ProcessName;
                                
                                // Skip whitelist system processes
                                if (_systemWhitelist.Contains(name))
                                {
                                    continue;
                                }

                                 // Check if app name matches the blocklist (Exact or UWP Store App prefix match)
                                 bool isBanned = false;
                                 foreach (var cleanBanned in cleanBannedApps)
                                 {
                                     if (string.Equals(name, cleanBanned, StringComparison.OrdinalIgnoreCase) ||
                                         (cleanBanned.Length >= 3 && name.StartsWith(cleanBanned, StringComparison.OrdinalIgnoreCase)) ||
                                         (name.Length >= 3 && cleanBanned.StartsWith(name, StringComparison.OrdinalIgnoreCase)))
                                     {
                                         isBanned = true;
                                         break;
                                     }
                                 }

                                if (isBanned)
                                {
                                    process.Kill();
                                    EventLog.WriteEntry(string.Format("Terminated blocked application: {0}.exe", name), EventLogEntryType.Information);
                                }
                            }
                            catch
                            {
                                // Ignore process exit or access denied errors
                            }
                        }
                    }
                }
                catch (Exception ex)
                {
                    EventLog.WriteEntry(string.Format("Monitor Error: {0}", ex.Message), EventLogEntryType.Warning);
                }

                // Periodically check config.json timestamp (~5s) as fallback for missed FileSystemWatcher events
                _configCheckCounter++;
                if (_configCheckCounter >= 5)
                {
                    _configCheckCounter = 0;
                    try
                    {
                        if (File.Exists(ConfigPath))
                        {
                            DateTime currentWrite = File.GetLastWriteTimeUtc(ConfigPath);
                            if (currentWrite != _lastConfigWriteUtc)
                            {
                                LoadConfiguration();
                            }
                        }
                    }
                    catch { }
                }

                // Periodically re-assert browser policies (~10s) if enforcement is active
                _policyCheckCounter++;
                if (_policyCheckCounter >= 10)
                {
                    _policyCheckCounter = 0;
                    bool shouldEnforce;
                    lock (_lock)
                    {
                        shouldEnforce = _extensionEnforced;
                    }
                    if (shouldEnforce)
                    {
                        ApplyBrowserExtensionPolicies(true);
                    }
                }

                // Run monitor check every 1 second
                Thread.Sleep(1000);
            }
        }

        public static void Main()
        {
            ServiceBase.Run(new GuardianService());
        }
    }
}
