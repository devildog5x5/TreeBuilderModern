using System;
using System.IO;
using Newtonsoft.Json;

namespace TreeBuilderApp.Models
{
    /// <summary>
    /// Connection types we support.
    /// AD uses integrated auth by default, LDAP needs explicit credentials.
    /// </summary>
    public enum DirectoryType
    {
        ActiveDirectory,
        LDAP
    }
    
    /// <summary>
    /// Stores connection settings for connecting to a directory server.
    /// Can be saved/loaded to persist between sessions.
    /// </summary>
    public class ConnectionSettings
    {
        // What type of directory are we connecting to?
        public DirectoryType DirectoryType { get; set; } = DirectoryType.ActiveDirectory;
        
        // Server hostname or IP
        // For AD, can be blank to auto-discover from domain membership
        public string Server { get; set; } = string.Empty;
        
        // Port - 389 for LDAP, 636 for LDAPS, 3268 for Global Catalog
        public int Port { get; set; } = 389;
        
        // Use SSL/TLS? Always recommend this for production
        public bool UseSSL { get; set; }
        
        // For explicit credentials (not using current Windows user)
        public string Username { get; set; } = string.Empty;
        
        // Note: Password is NOT saved to disk for security
        [JsonIgnore]
        public string Password { get; set; } = string.Empty;
        
        // Base DN for searches - e.g., DC=company,DC=com
        public string BaseDN { get; set; } = string.Empty;
        
        // Use current Windows credentials (AD only)
        public bool UseCurrentUser { get; set; } = true;
        
        // Friendly name for this connection (for saved connections list)
        public string ConnectionName { get; set; } = "New Connection";
        
        // When this connection was last used
        public DateTime LastUsed { get; set; }
        
        // Build the connection string/path for DirectoryEntry
        public string GetConnectionPath()
        {
            var protocol = UseSSL ? "LDAPS" : "LDAP";
            var port = UseSSL ? 636 : Port;
            
            if (DirectoryType == DirectoryType.ActiveDirectory && string.IsNullOrEmpty(Server))
            {
                // Auto-discover from domain - uses serverless binding
                return string.IsNullOrEmpty(BaseDN) 
                    ? "LDAP://RootDSE" 
                    : $"LDAP://{BaseDN}";
            }
            
            // Explicit server specified
            var serverPart = Port == 389 || Port == 636 
                ? Server 
                : $"{Server}:{port}";
                
            return string.IsNullOrEmpty(BaseDN)
                ? $"{protocol}://{serverPart}"
                : $"{protocol}://{serverPart}/{BaseDN}";
        }
        
        // Default settings file location
        private static string SettingsPath => Path.Combine(
            Environment.GetFolderPath(Environment.SpecialFolder.ApplicationData),
            "TreeBuilder",
            "connections.json");
        
        /// <summary>
        /// Save connection settings (without password) to app data folder
        /// </summary>
        public void Save()
        {
            var dir = Path.GetDirectoryName(SettingsPath);
            if (!string.IsNullOrEmpty(dir) && !Directory.Exists(dir))
            {
                Directory.CreateDirectory(dir);
            }
            
            LastUsed = DateTime.Now;
            var json = JsonConvert.SerializeObject(this, Formatting.Indented);
            File.WriteAllText(SettingsPath, json);
        }
        
        /// <summary>
        /// Load last used connection settings
        /// </summary>
        public static ConnectionSettings? Load()
        {
            if (!File.Exists(SettingsPath))
                return null;
                
            try
            {
                var json = File.ReadAllText(SettingsPath);
                return JsonConvert.DeserializeObject<ConnectionSettings>(json);
            }
            catch
            {
                return null;
            }
        }
    }
}

