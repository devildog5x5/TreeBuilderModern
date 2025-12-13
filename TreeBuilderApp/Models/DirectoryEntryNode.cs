using System;
using System.Collections.ObjectModel;

namespace TreeBuilderApp.Models
{
    /// <summary>
    /// Represents a node in the directory tree (OU, User, Group, Computer, etc.)
    /// This is our view-friendly wrapper around directory entries.
    /// </summary>
    public class DirectoryEntryNode
    {
        // The distinguished name (DN) is the unique identifier in LDAP
        // Example: CN=John Smith,OU=Users,DC=company,DC=com
        public string DistinguishedName { get; set; } = string.Empty;
        
        // Common name - the friendly display name
        public string Name { get; set; } = string.Empty;
        
        // Object class determines what type of entry this is
        // Common values: user, group, computer, organizationalUnit, container
        public string ObjectClass { get; set; } = string.Empty;
        
        // Path in LDAP format (LDAP://server/DN)
        public string Path { get; set; } = string.Empty;
        
        // Child nodes - populated on demand (lazy loading for performance)
        public ObservableCollection<DirectoryEntryNode> Children { get; set; } = new();
        
        // Flag to indicate if we've loaded children yet
        public bool ChildrenLoaded { get; set; }
        
        // Dummy node for showing expand arrow before we load children
        public bool HasDummyChild => Children.Count == 1 && Children[0].Name == "__DUMMY__";
        
        // Icon based on object type - used in the tree view
        public string Icon
        {
            get
            {
                return ObjectClass.ToLower() switch
                {
                    "user" => "👤",
                    "group" => "👥",
                    "computer" => "💻",
                    "organizationalunit" => "📁",
                    "container" => "📦",
                    "domaindns" => "🌐",
                    "domain" => "🌐",
                    _ => "📄"
                };
            }
        }
        
        // Display text for the tree view
        public string DisplayText => $"{Icon} {Name}";
        
        /// <summary>
        /// Creates a dummy child node - used to show the expand arrow
        /// before we actually load the children (lazy loading)
        /// </summary>
        public static DirectoryEntryNode CreateDummy()
        {
            return new DirectoryEntryNode { Name = "__DUMMY__" };
        }
    }
}

