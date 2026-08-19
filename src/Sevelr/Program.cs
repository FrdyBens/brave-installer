using System;
using System.Diagnostics;
using System.IO;
using System.Linq;
using System.Management;
using System.Security.AccessControl;
using System.Security.Principal;
using System.Text.Json;
using System.Text.Json.Serialization;
using System.Threading;
using System.Collections.Generic;

namespace Sevelr
{
    class Program
    {
        static Mutex? _appMutex;

        static void Main(string[] args)
        {
            Console.Title = "Sevelr Launcher";
            
            bool isNewInstance;
            _appMutex = new Mutex(true, "Global\\SevelrLauncherMutex", out isNewInstance);
            if (!isNewInstance)
            {
                Console.WriteLine("[ERROR] Another instance of Sevelr launcher is already running.");
                return;
            }

            string mode = args.Length > 0 ? args[0].ToLower() : "--launch";
            
            try
            {
                var env = new EnvironmentContext();
                
                if (mode == "--status") { env.PrintStatus(); return; }
                if (mode == "--repair") { env.Repair(); return; }

                // Default Launch Pipeline
                env.InitializeLogs();
                env.Logger.Log("Starting Sevelr initialization...");
                
                var config = env.LoadConfig();
                env.ValidateBraveExecutable();
                
                // Pass only the Settings half of the config tuple here
                env.EnforceSecurity(config.Settings); 
                
                env.GenerateEnforcementExtension(config);
                env.LaunchBrave();
            }
            catch (Exception ex)
            {
                Console.ForegroundColor = ConsoleColor.Red;
                Console.WriteLine($"\n[FATAL ERROR] {ex.Message}");
                Console.ResetColor();
            }
        }
    }

    public class EnvironmentContext
    {
        public string UserProfile => Environment.GetFolderPath(Environment.SpecialFolder.UserProfile);
        public string LocalAppData => Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData);
        public string SevelrRoot => Path.Combine(LocalAppData, "BraveSoftware", "Brave-Browser", "Sevelr");
        public string NormalBraveRoot => Path.Combine(LocalAppData, "BraveSoftware", "Brave-Browser", "User Data");
        public string LogDir => Path.Combine(SevelrRoot, "logs");
        public string ExtensionDir => Path.Combine(SevelrRoot, "launcher", "extension");
        public string ConfigDir => Path.Combine(AppDomain.CurrentDomain.BaseDirectory, "..", "config");
        public string DownloadDir => Path.Combine(UserProfile, "Downloads", "Sevelr");
        public SimpleLogger Logger { get; private set; }
        public string ValidatedBravePath { get; private set; } = "";

        public EnvironmentContext()
        {
            Logger = new SimpleLogger(Path.Combine(LogDir, "sevelr.log"));
        }

        public void InitializeLogs()
        {
            Directory.CreateDirectory(SevelrRoot);
            Directory.CreateDirectory(LogDir);
        }

        public void ValidateBraveExecutable()
        {
            string[] possiblePaths = {
                Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles), "BraveSoftware", "Brave-Browser", "Application", "brave.exe"),
                Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ProgramFilesX86), "BraveSoftware", "Brave-Browser", "Application", "brave.exe"),
                Path.Combine(LocalAppData, "BraveSoftware", "Brave-Browser", "Application", "brave.exe")
            };

            ValidatedBravePath = possiblePaths.FirstOrDefault(File.Exists) 
                ?? throw new FileNotFoundException("Brave Browser executable not found on this system.");
                
            Logger.Log($"Found Brave at: {ValidatedBravePath}");
        }

        public (SettingsConfig Settings, AllowedDomainsConfig Domains) LoadConfig()
        {
            string settingsPath = Path.Combine(ConfigDir, "settings.json");
            string domainsPath = Path.Combine(ConfigDir, "allowed-domains.json");

            if (!File.Exists(settingsPath) || !File.Exists(domainsPath))
                throw new Exception("Configuration files missing from config directory.");

            var settings = JsonSerializer.Deserialize<SettingsConfig>(File.ReadAllText(settingsPath))!;
            var domains = JsonSerializer.Deserialize<AllowedDomainsConfig>(File.ReadAllText(domainsPath))!;
            
            if (domains.DefaultAction?.ToLower() != "deny")
                throw new Exception("Security violation: allowed-domains.json defaultAction must be 'deny'.");

            Logger.Log("Configuration validated successfully.");
            return (settings, domains);
        }

        public void EnforceSecurity(SettingsConfig config)
        {
            // 1. Path Safety Check
            if (SevelrRoot.Equals(NormalBraveRoot, StringComparison.OrdinalIgnoreCase))
                throw new Exception("CRITICAL: Sevelr root resolves to normal Brave User Data. Aborting.");

            Directory.CreateDirectory(SevelrRoot);
            Directory.CreateDirectory(DownloadDir);

            // 2. Encryption (EFS)
            if (config.RequireEncryption)
            {
                try
                {
                    File.Encrypt(SevelrRoot);
                    Logger.Log("EFS Encryption verified on Sevelr profile.");
                }
                catch (Exception ex)
                {
                    throw new Exception($"EFS Encryption is required but could not be applied: {ex.Message}");
                }
            }

            // 3. NTFS ACL Hardening
            try
            {
                var dirInfo = new DirectoryInfo(SevelrRoot);
                var ds = dirInfo.GetAccessControl();
                
                // Strip inheritance, keep current rules copied explicitly
                ds.SetAccessRuleProtection(isProtected: true, preserveInheritance: false);
                
                // Clear existing explicitly
                foreach (FileSystemAccessRule rule in ds.GetAccessRules(true, false, typeof(NTAccount)))
                    ds.RemoveAccessRule(rule);

                var currentUser = WindowsIdentity.GetCurrent().User;
                
                // CORRECTED: LocalSystemSid instead of SystemSid
                var systemSid = new SecurityIdentifier(WellKnownSidType.LocalSystemSid, null);

                var inheritFlags = InheritanceFlags.ContainerInherit | InheritanceFlags.ObjectInherit;
                
                ds.AddAccessRule(new FileSystemAccessRule(currentUser!, FileSystemRights.FullControl, inheritFlags, PropagationFlags.None, AccessControlType.Allow));
                ds.AddAccessRule(new FileSystemAccessRule(systemSid, FileSystemRights.FullControl, inheritFlags, PropagationFlags.None, AccessControlType.Allow));

                dirInfo.SetAccessControl(ds);
                Logger.Log("NTFS ACLs applied safely.");
            }
            catch (Exception ex)
            {
                Logger.Log($"[WARNING] Could not apply strict NTFS ACLs: {ex.Message}");
            }
        }

        public void GenerateEnforcementExtension((SettingsConfig Settings, AllowedDomainsConfig Domains) config)
        {
            if (Directory.Exists(ExtensionDir)) Directory.Delete(ExtensionDir, true);
            Directory.CreateDirectory(ExtensionDir);

            // Manifest V3
            var manifest = new
            {
                manifest_version = 3,
                name = "Sevelr Enforcement",
                version = "1.0",
                description = "Strict domain enforcement generated by Sevelr.",
                permissions = new[] { "declarativeNetRequest" },
                host_permissions = new[] { "<all_urls>" },
                declarative_net_request = new
                {
                    rule_resources = new[] { new { id = "ruleset_1", enabled = true, path = "rules.json" } }
                }
            };

            File.WriteAllText(Path.Combine(ExtensionDir, "manifest.json"), JsonSerializer.Serialize(manifest));

            // Generate Rules
            var rules = new List<object>();
            
            // Rule 1: Block All (Priority 1)
            rules.Add(new {
                id = 1, priority = 1,
                action = new { type = "redirect", redirect = new { extensionPath = "/blocked.html" } },
                condition = new { urlFilter = "*", resourceTypes = new[] { "main_frame", "sub_frame" } }
            });
            rules.Add(new {
                id = 2, priority = 1,
                action = new { type = "block" },
                condition = new { urlFilter = "*", resourceTypes = new[] { "xmlhttprequest", "websocket", "other", "script", "image" } }
            });

            // Rule 3: Allow Extension itself (Priority 10)
            rules.Add(new {
                id = 3, priority = 10,
                action = new { type = "allow" },
                condition = new { urlFilter = "chrome-extension://*", resourceTypes = new[] { "main_frame", "sub_frame", "xmlhttprequest", "other", "script", "image", "stylesheet" } }
            });

            // Rule 4: Prevent uninstall bypass by blocking brave://extensions
            rules.Add(new {
                id = 4, priority = 20,
                action = new { type = "redirect", redirect = new { extensionPath = "/blocked.html" } },
                condition = new { urlFilter = "*://*/extensions*", resourceTypes = new[] { "main_frame" } }
            });

            // Rule 5: Allow essential browser URLs
            rules.Add(new {
                id = 5, priority = 10,
                action = new { type = "allow" },
                condition = new { urlFilter = "brave://*", resourceTypes = new[] { "main_frame", "sub_frame" } }
            });

            // Dynamic User Rules (Priority 10)
            int ruleId = 100;
            foreach (var d in config.Domains.Domains)
            {
                string cleanDomain = d.Domain.Trim().ToLower().TrimEnd('.');
                string filter = d.IncludeSubdomains ? $"||{cleanDomain}" : $"|https://{cleanDomain}/*";
                
                rules.Add(new {
                    id = ruleId++, priority = 10,
                    action = new { type = "allow" },
                    condition = new { urlFilter = filter, resourceTypes = new[] { "main_frame", "sub_frame", "xmlhttprequest", "websocket", "other", "script", "image", "stylesheet", "font" } }
                });
            }

            File.WriteAllText(Path.Combine(ExtensionDir, "rules.json"), JsonSerializer.Serialize(rules));

            // Write Block Page
            // Write Block Page
            string blockHtml = @"
            <!DOCTYPE html>
            <html>
            <head><title>Blocked by Policy</title>
            <style>
                body { background-color: #f8f9fa; color: #202124; font-family: 'Segoe UI', Tahoma, Geneva, Verdana, sans-serif; display: flex; flex-direction: column; align-items: center; justify-content: center; height: 100vh; margin: 0; }
                .container { max-width: 600px; text-align: center; padding: 40px; background: white; border-radius: 8px; box-shadow: 0 4px 6px rgba(0,0,0,0.1); border-top: 4px solid #d93025; }
                .icon { font-size: 48px; margin-bottom: 20px; }
                h1 { font-size: 24px; font-weight: 500; margin-top: 0; margin-bottom: 16px; color: #d93025; }
                p { font-size: 16px; line-height: 1.5; color: #5f6368; margin-bottom: 24px; }
                .fine-print { font-size: 12px; color: #80868b; border-top: 1px solid #e8eaed; padding-top: 16px; }
            </style>
            </head>
            <body>
                <div class='container'>
                    <div class='icon'>🛑</div>
                    <h1>Access Restricted</h1>
                    <p>You have been blocked from accessing this page by your organization and you can't do anything about it. Everything is available to you, but you can't do a thing.</p>
                    <div class='fine-print'>ERR_BLOCKED_BY_ADMINISTRATOR<br>Managed by Sevelr Policy Enforcement</div>
                </div>
            </body>
            </html>";
            File.WriteAllText(Path.Combine(ExtensionDir, "blocked.html"), blockHtml);
            Logger.Log("DNR Enforcement extension generated and locked.");
        }

        public void LaunchBrave()
        {
            // Prevent dual execution
            if (Process.GetProcessesByName("brave").Any(p => GetCommandLine(p).Contains("Sevelr")))
            {
                Logger.Log("Sevelr instance is already running.");
                Console.WriteLine("A Sevelr profile is already active.");
                return;
            }

            string args = $"--user-data-dir=\"{SevelrRoot}\" " +
                          $"--load-extension=\"{ExtensionDir}\" " +
                          $"--no-default-browser-check " +
                          $"--no-first-run " +
                          $"--disable-sync " +
                          $"--disable-background-networking " +
                          $"--disk-cache-dir=\"{Path.Combine(SevelrRoot, "Cache")}\"";

            Logger.Log($"Launching Brave with isolated profile...");
            Process.Start(new ProcessStartInfo
            {
                FileName = ValidatedBravePath,
                Arguments = args,
                UseShellExecute = false
            });
        }

        public void PrintStatus()
        {
            ValidateBraveExecutable();
            Console.WriteLine("=== SEVELR STATUS ===");
            Console.WriteLine($"Brave Executable: {ValidatedBravePath}");
            Console.WriteLine($"Profile Path:     {SevelrRoot}");
            
            bool isEnc = false;
            try { isEnc = (new FileInfo(SevelrRoot).Attributes & FileAttributes.Encrypted) == FileAttributes.Encrypted; } catch { }
            Console.WriteLine($"EFS Encrypted:    {(isEnc ? "YES" : "NO")}");
            
            bool running = Process.GetProcessesByName("brave").Any(p => GetCommandLine(p).Contains("Sevelr"));
            Console.WriteLine($"Running:          {(running ? "YES" : "NO")}");
        }

        public void Repair()
        {
            Console.WriteLine("Running Sevelr Diagnostics and Repair...");
            try
            {
                ValidateBraveExecutable();
                var config = LoadConfig();
                
                // Pass only the Settings half of the config tuple here
                EnforceSecurity(config.Settings);
                
                GenerateEnforcementExtension(config);
                Console.WriteLine("Repair successful. Paths, ACLs, and Extensions rebuilt.");
            }
            catch (Exception ex)
            {
                Console.WriteLine($"Repair encountered an error: {ex.Message}");
            }
        }

        private string GetCommandLine(Process process)
        {
            try
            {
                using var searcher = new ManagementObjectSearcher($"SELECT CommandLine FROM Win32_Process WHERE ProcessId = {process.Id}");
                using var objects = searcher.Get();
                return objects.Cast<ManagementBaseObject>().SingleOrDefault()?["CommandLine"]?.ToString() ?? "";
            }
            catch { return ""; }
        }
    }

    public class SimpleLogger
    {
        private readonly string _path;
        private readonly object _lock = new object();
        public SimpleLogger(string path) { _path = path; }
        
        public void Log(string message)
        {
            lock (_lock)
            {
                try
                {
                    var fi = new FileInfo(_path);
                    if (fi.Exists && fi.Length > 5 * 1024 * 1024) File.Move(_path, _path + ".old", true); // Rotate at 5MB
                    File.AppendAllText(_path, $"[{DateTime.Now:O}] {message}\n");
                }
                catch { /* Fail silently to prevent crashing launcher */ }
            }
        }
    }

    // Config Models
    public class SettingsConfig
    {
        [JsonPropertyName("requireEncryption")] public bool RequireEncryption { get; set; }
        [JsonPropertyName("enforceDomainAllowlist")] public bool EnforceDomainAllowlist { get; set; }
        [JsonPropertyName("defaultDomainAction")] public string DefaultAction { get; set; } = "deny";
    }

    public class AllowedDomainsConfig
    {
        [JsonPropertyName("version")] public int Version { get; set; }
        [JsonPropertyName("defaultAction")] public string DefaultAction { get; set; } = "deny";
        [JsonPropertyName("domains")] public List<DomainEntry> Domains { get; set; } = new();
    }

    public class DomainEntry
    {
        [JsonPropertyName("domain")] public string Domain { get; set; } = "";
        [JsonPropertyName("includeSubdomains")] public bool IncludeSubdomains { get; set; }
    }
}