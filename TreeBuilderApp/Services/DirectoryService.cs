using System;
using System.Collections.Generic;
using System.DirectoryServices;
using System.Threading.Tasks;
using TreeBuilderApp.Models;

namespace TreeBuilderApp.Services
{
    /// <summary>
    /// Service for connecting to and browsing directory services (AD/LDAP).
    /// Handles all the DirectoryServices operations so the UI doesn't have to.
    /// 
    /// Note: Uses System.DirectoryServices which is Windows-only.
    /// For cross-platform, would need to use System.DirectoryServices.Protocols instead.
    /// </summary>
    public class DirectoryService : IDisposable
    {
        private DirectoryEntry? _rootEntry;
        private ConnectionSettings? _settings;
        private bool _isConnected;
        
        // Events for UI updates
        public event EventHandler<string>? StatusChanged;
        public event EventHandler<string>? ErrorOccurred;
        
        public bool IsConnected => _isConnected;
        public string? CurrentBaseDN => _settings?.BaseDN;
        
        /// <summary>
        /// Connect to a directory server using the provided settings.
        /// Returns true if connection successful.
        /// </summary>
        public async Task<bool> ConnectAsync(ConnectionSettings settings)
        {
            return await Task.Run(() =>
            {
                try
                {
                    _settings = settings;
                    
                    RaiseStatus("Attempting connection...");
                    
                    // First, try to get the default domain if no server specified
                    if (string.IsNullOrEmpty(settings.Server) && settings.DirectoryType == DirectoryType.ActiveDirectory)
                    {
                        return ConnectToLocalDomain();
                    }
                    else
                    {
                        return ConnectToServer(settings);
                    }
                }
                catch (Exception ex)
                {
                    RaiseError($"Connection failed: {ex.Message}");
                    _isConnected = false;
                    return false;
                }
            });
        }
        
        /// <summary>
        /// Connect to the local domain using current credentials.
        /// This is the simplest path for domain-joined machines.
        /// </summary>
        private bool ConnectToLocalDomain()
        {
            try
            {
                RaiseStatus("Detecting local domain...");
                
                // Try to get domain info from current user context
                // This works on domain-joined machines
                using var rootDSE = new DirectoryEntry("LDAP://RootDSE");
                
                // Try to read the default naming context - this triggers the bind
                var defaultNC = rootDSE.Properties["defaultNamingContext"]?.Value?.ToString();
                
                if (string.IsNullOrEmpty(defaultNC))
                {
                    RaiseError("Could not determine domain. This machine may not be domain-joined. Try specifying a server.");
                    return false;
                }
                
                _settings!.BaseDN = defaultNC;
                RaiseStatus($"Found domain: {defaultNC}");
                
                // Now connect to the actual domain root
                _rootEntry = new DirectoryEntry($"LDAP://{defaultNC}");
                
                // Force a property read to verify connection
                var domainName = _rootEntry.Name;
                
                _isConnected = true;
                _settings.Save();
                RaiseStatus($"Connected to {defaultNC}");
                return true;
            }
            catch (System.Runtime.InteropServices.COMException comEx)
            {
                // Common error: machine not domain-joined
                if (comEx.HResult == unchecked((int)0x8007054B)) // ERROR_NO_SUCH_DOMAIN
                {
                    RaiseError("This machine is not joined to a domain. Please specify a server address.");
                }
                else if (comEx.HResult == unchecked((int)0x80072020)) // Server not operational
                {
                    RaiseError("Cannot contact domain controller. Check network connectivity.");
                }
                else
                {
                    RaiseError($"COM Error: {comEx.Message} (0x{comEx.HResult:X8})");
                }
                _isConnected = false;
                return false;
            }
            catch (Exception ex)
            {
                RaiseError($"Failed to detect domain: {ex.Message}");
                _isConnected = false;
                return false;
            }
        }
        
        /// <summary>
        /// Connect to a specific server with optional credentials.
        /// </summary>
        private bool ConnectToServer(ConnectionSettings settings)
        {
            try
            {
                var server = settings.Server.Trim();
                var port = settings.Port > 0 ? settings.Port : 389;
                
                // Build the LDAP path
                string ldapPath;
                if (string.IsNullOrEmpty(settings.BaseDN))
                {
                    // Connect to RootDSE first to discover the base DN
                    ldapPath = port == 389 
                        ? $"LDAP://{server}/RootDSE" 
                        : $"LDAP://{server}:{port}/RootDSE";
                }
                else
                {
                    ldapPath = port == 389 
                        ? $"LDAP://{server}/{settings.BaseDN}" 
                        : $"LDAP://{server}:{port}/{settings.BaseDN}";
                }
                
                RaiseStatus($"Connecting to {server}...");
                
                DirectoryEntry entry;
                if (settings.UseCurrentUser)
                {
                    entry = new DirectoryEntry(ldapPath);
                }
                else
                {
                    // Use provided credentials
                    entry = new DirectoryEntry(ldapPath, settings.Username, settings.Password);
                }
                
                // If we connected to RootDSE, get the actual base DN
                if (ldapPath.Contains("RootDSE"))
                {
                    var defaultNC = entry.Properties["defaultNamingContext"]?.Value?.ToString();
                    entry.Dispose();
                    
                    if (string.IsNullOrEmpty(defaultNC))
                    {
                        RaiseError("Could not determine base DN from server.");
                        return false;
                    }
                    
                    settings.BaseDN = defaultNC;
                    
                    // Now connect to the actual base
                    var basePath = port == 389 
                        ? $"LDAP://{server}/{defaultNC}" 
                        : $"LDAP://{server}:{port}/{defaultNC}";
                    
                    entry = settings.UseCurrentUser
                        ? new DirectoryEntry(basePath)
                        : new DirectoryEntry(basePath, settings.Username, settings.Password);
                }
                
                // Verify connection by reading a property
                var name = entry.Name;
                
                _rootEntry = entry;
                _settings = settings;
                _isConnected = true;
                settings.Save();
                
                RaiseStatus($"Connected to {settings.BaseDN}");
                return true;
            }
            catch (System.Runtime.InteropServices.COMException comEx)
            {
                HandleComException(comEx);
                _isConnected = false;
                return false;
            }
            catch (Exception ex)
            {
                RaiseError($"Connection failed: {ex.Message}");
                _isConnected = false;
                return false;
            }
        }
        
        /// <summary>
        /// Handle common COM exceptions with user-friendly messages.
        /// </summary>
        private void HandleComException(System.Runtime.InteropServices.COMException comEx)
        {
            // Common LDAP/AD error codes
            switch (comEx.HResult)
            {
                case unchecked((int)0x8007052E): // ERROR_LOGON_FAILURE
                    RaiseError("Invalid username or password.");
                    break;
                case unchecked((int)0x80072020): // Server not operational
                    RaiseError("Cannot connect to server. Check the server address and network connectivity.");
                    break;
                case unchecked((int)0x80072030): // No such object
                    RaiseError("The specified Base DN does not exist on the server.");
                    break;
                case unchecked((int)0x80072035): // Unwilling to perform
                    RaiseError("Server refused the operation. Check credentials and permissions.");
                    break;
                case unchecked((int)0x8007203A): // Server not reachable
                    RaiseError("Server is not reachable. Check the address and firewall settings.");
                    break;
                default:
                    RaiseError($"Directory error: {comEx.Message} (0x{comEx.HResult:X8})");
                    break;
            }
        }
        
        /// <summary>
        /// Disconnect and clean up resources.
        /// </summary>
        public void Disconnect()
        {
            _rootEntry?.Dispose();
            _rootEntry = null;
            _isConnected = false;
            RaiseStatus("Disconnected");
        }
        
        /// <summary>
        /// Get the root node of the directory tree.
        /// This is the starting point for browsing.
        /// </summary>
        public DirectoryEntryNode? GetRootNode()
        {
            if (!_isConnected || _rootEntry == null) return null;
            
            try
            {
                var node = new DirectoryEntryNode
                {
                    Name = GetPropertyValue(_rootEntry, "name") ?? _rootEntry.Name,
                    DistinguishedName = GetPropertyValue(_rootEntry, "distinguishedName") ?? "",
                    ObjectClass = GetPrimaryObjectClass(_rootEntry),
                    Path = _rootEntry.Path
                };
                
                // Add dummy child so the node shows as expandable
                node.Children.Add(DirectoryEntryNode.CreateDummy());
                
                return node;
            }
            catch (Exception ex)
            {
                RaiseError($"Failed to get root: {ex.Message}");
                return null;
            }
        }
        
        /// <summary>
        /// Load children for a given node (lazy loading).
        /// Called when user expands a tree node.
        /// </summary>
        public List<DirectoryEntryNode> GetChildren(DirectoryEntryNode parent)
        {
            var children = new List<DirectoryEntryNode>();
            
            if (!_isConnected) return children;
            
            try
            {
                using var entry = new DirectoryEntry(parent.Path);
                if (_settings != null && !_settings.UseCurrentUser)
                {
                    entry.Username = _settings.Username;
                    entry.Password = _settings.Password;
                }
                
                foreach (DirectoryEntry child in entry.Children)
                {
                    try
                    {
                        var node = new DirectoryEntryNode
                        {
                            Name = GetPropertyValue(child, "name") ?? child.Name,
                            DistinguishedName = GetPropertyValue(child, "distinguishedName") ?? "",
                            ObjectClass = GetPrimaryObjectClass(child),
                            Path = child.Path
                        };
                        
                        // Check if this node has children (for showing expand arrow)
                        if (HasChildren(child))
                        {
                            node.Children.Add(DirectoryEntryNode.CreateDummy());
                        }
                        
                        children.Add(node);
                    }
                    finally
                    {
                        child.Dispose();
                    }
                }
            }
            catch (Exception ex)
            {
                RaiseError($"Failed to load children: {ex.Message}");
            }
            
            return children;
        }
        
        /// <summary>
        /// Search for objects matching a filter.
        /// Uses LDAP filter syntax: (objectClass=user), (&(objectClass=user)(name=John*)), etc.
        /// </summary>
        public List<DirectoryEntryNode> Search(string ldapFilter, string[]? propertiesToLoad = null)
        {
            var results = new List<DirectoryEntryNode>();
            
            if (!_isConnected || _rootEntry == null) return results;
            
            try
            {
                using var searcher = new DirectorySearcher(_rootEntry)
                {
                    Filter = ldapFilter,
                    SearchScope = SearchScope.Subtree,
                    PageSize = 1000  // Handle large result sets
                };
                
                // Only load properties we need for better performance
                if (propertiesToLoad != null)
                {
                    searcher.PropertiesToLoad.AddRange(propertiesToLoad);
                }
                else
                {
                    searcher.PropertiesToLoad.AddRange(new[] { "name", "distinguishedName", "objectClass" });
                }
                
                foreach (SearchResult result in searcher.FindAll())
                {
                    var node = new DirectoryEntryNode
                    {
                        Name = GetSearchResultProperty(result, "name"),
                        DistinguishedName = GetSearchResultProperty(result, "distinguishedName"),
                        ObjectClass = GetSearchResultObjectClass(result),
                        Path = result.Path
                    };
                    results.Add(node);
                }
                
                RaiseStatus($"Found {results.Count} objects");
            }
            catch (Exception ex)
            {
                RaiseError($"Search failed: {ex.Message}");
            }
            
            return results;
        }
        
        /// <summary>
        /// Get all properties of a specific object by DN.
        /// Useful for the detail view when user selects an item.
        /// </summary>
        public Dictionary<string, object> GetObjectProperties(string distinguishedName)
        {
            var props = new Dictionary<string, object>();
            
            if (!_isConnected) return props;
            
            try
            {
                // Need to escape special characters in DN for LDAP path
                var escapedDN = EscapeLdapPath(distinguishedName);
                var path = $"LDAP://{escapedDN}";
                
                using var entry = (_settings != null && _settings.UseCurrentUser)
                    ? new DirectoryEntry(path)
                    : new DirectoryEntry(path, _settings?.Username, _settings?.Password);
                
                // Get all properties
                foreach (string propName in entry.Properties.PropertyNames)
                {
                    var values = entry.Properties[propName];
                    if (values.Count == 1)
                    {
                        props[propName] = values[0]!;
                    }
                    else if (values.Count > 1)
                    {
                        var list = new List<object>();
                        foreach (var val in values)
                        {
                            list.Add(val!);
                        }
                        props[propName] = list;
                    }
                }
            }
            catch (Exception ex)
            {
                RaiseError($"Failed to get properties: {ex.Message}");
            }
            
            return props;
        }
        
        #region Helper Methods
        
        /// <summary>
        /// Escape special characters in LDAP path.
        /// Forward slashes need to be escaped for the path portion.
        /// </summary>
        private string EscapeLdapPath(string dn)
        {
            // Forward slashes in DN values need to be escaped with backslash for LDAP paths
            return dn.Replace("/", "\\/");
        }
        
        /// <summary>
        /// Safely get a property value from a DirectoryEntry.
        /// Returns null if property doesn't exist.
        /// </summary>
        private string? GetPropertyValue(DirectoryEntry entry, string propertyName)
        {
            try
            {
                if (entry.Properties.Contains(propertyName) && entry.Properties[propertyName].Count > 0)
                {
                    return entry.Properties[propertyName][0]?.ToString();
                }
            }
            catch { }
            return null;
        }
        
        /// <summary>
        /// Get the primary object class (most specific one).
        /// objectClass is multi-valued, we want the most specific.
        /// </summary>
        private string GetPrimaryObjectClass(DirectoryEntry entry)
        {
            try
            {
                if (entry.Properties.Contains("objectClass"))
                {
                    var classes = entry.Properties["objectClass"];
                    // Last one is usually the most specific
                    if (classes.Count > 0)
                    {
                        return classes[classes.Count - 1]?.ToString() ?? "unknown";
                    }
                }
            }
            catch { }
            return "unknown";
        }
        
        /// <summary>
        /// Check if a directory entry has child objects.
        /// </summary>
        private bool HasChildren(DirectoryEntry entry)
        {
            try
            {
                return entry.Children.GetEnumerator().MoveNext();
            }
            catch
            {
                return false;
            }
        }
        
        /// <summary>
        /// Get property from search result (which uses different API than DirectoryEntry)
        /// </summary>
        private string GetSearchResultProperty(SearchResult result, string propertyName)
        {
            if (result.Properties.Contains(propertyName) && result.Properties[propertyName].Count > 0)
            {
                return result.Properties[propertyName][0]?.ToString() ?? "";
            }
            return "";
        }
        
        private string GetSearchResultObjectClass(SearchResult result)
        {
            if (result.Properties.Contains("objectClass"))
            {
                var classes = result.Properties["objectClass"];
                if (classes.Count > 0)
                {
                    return classes[classes.Count - 1]?.ToString() ?? "unknown";
                }
            }
            return "unknown";
        }
        
        private void RaiseStatus(string message)
        {
            StatusChanged?.Invoke(this, message);
        }
        
        private void RaiseError(string message)
        {
            ErrorOccurred?.Invoke(this, message);
        }
        
        #endregion
        
        public void Dispose()
        {
            _rootEntry?.Dispose();
        }
    }
}
