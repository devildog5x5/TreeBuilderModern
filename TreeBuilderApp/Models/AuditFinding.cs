using System;

namespace TreeBuilderApp.Models
{
    /// <summary>
    /// Severity levels for security audit findings.
    /// Used to prioritize what needs attention first.
    /// </summary>
    public enum FindingSeverity
    {
        Info,       // Just informational, no action needed
        Low,        // Minor issue, fix when convenient
        Medium,     // Should be addressed in normal maintenance
        High,       // Security risk, prioritize fixing
        Critical    // Serious vulnerability, fix immediately
    }
    
    /// <summary>
    /// Categories of audit checks we perform.
    /// Helps organize findings by type of issue.
    /// </summary>
    public enum AuditCategory
    {
        PasswordPolicy,     // Password-related issues
        AccountStatus,      // Disabled, locked, expired accounts
        Privileges,         // Admin rights, group memberships
        StaleAccounts,      // Old accounts that haven't been used
        ServiceAccounts,    // Service account security
        GroupMembership,    // Nested groups, excessive memberships
        Configuration       // General AD configuration issues
    }
    
    /// <summary>
    /// Represents a single security audit finding.
    /// Contains all the info needed to understand and remediate the issue.
    /// </summary>
    public class AuditFinding
    {
        // Unique ID for this finding
        public string Id { get; set; } = Guid.NewGuid().ToString();
        
        // What we found
        public string Title { get; set; } = string.Empty;
        
        // Detailed description of the issue
        public string Description { get; set; } = string.Empty;
        
        // How bad is it?
        public FindingSeverity Severity { get; set; }
        
        // What category does this fall under?
        public AuditCategory Category { get; set; }
        
        // Which object has this issue (DN or name)
        public string AffectedObject { get; set; } = string.Empty;
        
        // Object type (user, group, etc.)
        public string ObjectType { get; set; } = string.Empty;
        
        // What should be done to fix it
        public string Recommendation { get; set; } = string.Empty;
        
        // When we found this
        public DateTime FoundAt { get; set; } = DateTime.Now;
        
        // Color coding for UI display based on severity
        public string SeverityColor
        {
            get
            {
                return Severity switch
                {
                    FindingSeverity.Critical => "#FF5252",
                    FindingSeverity.High => "#FF8F00",
                    FindingSeverity.Medium => "#FFB300",
                    FindingSeverity.Low => "#00CED1",
                    _ => "#90EE90"  // Info
                };
            }
        }
        
        // Icon for severity
        public string SeverityIcon
        {
            get
            {
                return Severity switch
                {
                    FindingSeverity.Critical => "🔴",
                    FindingSeverity.High => "🟠",
                    FindingSeverity.Medium => "🟡",
                    FindingSeverity.Low => "🔵",
                    _ => "🟢"
                };
            }
        }
        
        // Summary for list display
        public string DisplaySummary => $"{SeverityIcon} [{Category}] {Title}";
    }
}

