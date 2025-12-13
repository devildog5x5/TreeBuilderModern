using System;
using System.Collections.Generic;
using System.DirectoryServices;
using System.DirectoryServices.AccountManagement;
using System.Threading.Tasks;
using TreeBuilderApp.Models;

namespace TreeBuilderApp.Services
{
    /// <summary>
    /// Service for performing security audits on Active Directory.
    /// Checks for common misconfigurations and security risks.
    /// 
    /// Note: These checks are based on common AD security best practices.
    /// For production use, consider adding more checks based on your environment.
    /// </summary>
    public class SecurityAuditService
    {
        private readonly DirectoryService _directoryService;
        
        // Events for progress updates
        public event EventHandler<string>? ProgressChanged;
        public event EventHandler<AuditFinding>? FindingDiscovered;
        
        public SecurityAuditService(DirectoryService directoryService)
        {
            _directoryService = directoryService;
        }
        
        /// <summary>
        /// Run all security audit checks.
        /// Returns a list of all findings.
        /// </summary>
        public async Task<List<AuditFinding>> RunFullAuditAsync()
        {
            var findings = new List<AuditFinding>();
            
            // Run each category of checks
            RaiseProgress("Checking for users with password never expires...");
            findings.AddRange(await CheckPasswordNeverExpiresAsync());
            
            RaiseProgress("Checking for disabled accounts...");
            findings.AddRange(await CheckDisabledAccountsAsync());
            
            RaiseProgress("Checking for stale accounts...");
            findings.AddRange(await CheckStaleAccountsAsync());
            
            RaiseProgress("Checking for admin accounts...");
            findings.AddRange(await CheckAdminAccountsAsync());
            
            RaiseProgress("Checking for accounts with no password required...");
            findings.AddRange(await CheckNoPasswordRequiredAsync());
            
            RaiseProgress("Checking for reversible encryption...");
            findings.AddRange(await CheckReversibleEncryptionAsync());
            
            RaiseProgress("Audit complete.");
            return findings;
        }
        
        /// <summary>
        /// Find user accounts where password is set to never expire.
        /// This is a security risk as old passwords can be compromised.
        /// </summary>
        public async Task<List<AuditFinding>> CheckPasswordNeverExpiresAsync()
        {
            return await Task.Run(() =>
            {
                var findings = new List<AuditFinding>();
                
                // LDAP filter for users with "Password Never Expires" flag set
                // userAccountControl flag 65536 = DONT_EXPIRE_PASSWORD
                var filter = "(&(objectClass=user)(objectCategory=person)(userAccountControl:1.2.840.113556.1.4.803:=65536))";
                
                var users = _directoryService.Search(filter, new[] { "name", "distinguishedName", "sAMAccountName", "description" });
                
                foreach (var user in users)
                {
                    var finding = new AuditFinding
                    {
                        Title = "Password Never Expires",
                        Description = $"User account '{user.Name}' has password set to never expire. " +
                                     "This means the password could remain unchanged indefinitely, increasing the risk of compromise.",
                        Severity = FindingSeverity.Medium,
                        Category = AuditCategory.PasswordPolicy,
                        AffectedObject = user.DistinguishedName,
                        ObjectType = "User",
                        Recommendation = "Unless this is a service account with proper controls, " +
                                        "consider enabling password expiration and setting a maximum password age."
                    };
                    
                    findings.Add(finding);
                    RaiseFinding(finding);
                }
                
                return findings;
            });
        }
        
        /// <summary>
        /// Find disabled user accounts.
        /// These should be reviewed and deleted if no longer needed.
        /// </summary>
        public async Task<List<AuditFinding>> CheckDisabledAccountsAsync()
        {
            return await Task.Run(() =>
            {
                var findings = new List<AuditFinding>();
                
                // userAccountControl flag 2 = ACCOUNTDISABLE
                var filter = "(&(objectClass=user)(objectCategory=person)(userAccountControl:1.2.840.113556.1.4.803:=2))";
                
                var users = _directoryService.Search(filter, new[] { "name", "distinguishedName", "whenChanged" });
                
                foreach (var user in users)
                {
                    var finding = new AuditFinding
                    {
                        Title = "Disabled Account Present",
                        Description = $"Account '{user.Name}' is disabled but still exists in the directory. " +
                                     "Disabled accounts can sometimes be re-enabled by attackers if they gain admin access.",
                        Severity = FindingSeverity.Low,
                        Category = AuditCategory.AccountStatus,
                        AffectedObject = user.DistinguishedName,
                        ObjectType = "User",
                        Recommendation = "Review disabled accounts periodically. If the account is no longer needed, " +
                                        "consider deleting it or moving it to an archive OU."
                    };
                    
                    findings.Add(finding);
                    RaiseFinding(finding);
                }
                
                return findings;
            });
        }
        
        /// <summary>
        /// Find accounts that haven't logged in for 90+ days.
        /// These could be orphaned accounts or accounts of former employees.
        /// </summary>
        public async Task<List<AuditFinding>> CheckStaleAccountsAsync()
        {
            return await Task.Run(() =>
            {
                var findings = new List<AuditFinding>();
                
                // Calculate timestamp for 90 days ago in Windows FILETIME format
                var staleDate = DateTime.Now.AddDays(-90);
                var fileTime = staleDate.ToFileTime();
                
                // Find users who haven't logged in for 90 days
                // lastLogonTimestamp is replicated across DCs (unlike lastLogon)
                var filter = $"(&(objectClass=user)(objectCategory=person)(lastLogonTimestamp<={fileTime}))";
                
                try
                {
                    var users = _directoryService.Search(filter, new[] { "name", "distinguishedName", "lastLogonTimestamp" });
                    
                    foreach (var user in users)
                    {
                        var finding = new AuditFinding
                        {
                            Title = "Stale Account (90+ days inactive)",
                            Description = $"Account '{user.Name}' has not logged in for more than 90 days. " +
                                         "This could indicate an orphaned account or an account belonging to someone who has left.",
                            Severity = FindingSeverity.Medium,
                            Category = AuditCategory.StaleAccounts,
                            AffectedObject = user.DistinguishedName,
                            ObjectType = "User",
                            Recommendation = "Review this account with the user's manager. If no longer needed, disable then delete."
                        };
                        
                        findings.Add(finding);
                        RaiseFinding(finding);
                    }
                }
                catch
                {
                    // Some environments may not have lastLogonTimestamp populated
                }
                
                return findings;
            });
        }
        
        /// <summary>
        /// Find accounts in sensitive admin groups.
        /// These should be carefully managed and reviewed.
        /// </summary>
        public async Task<List<AuditFinding>> CheckAdminAccountsAsync()
        {
            return await Task.Run(() =>
            {
                var findings = new List<AuditFinding>();
                
                // Check membership in Domain Admins, Enterprise Admins, Schema Admins
                var adminGroups = new[]
                {
                    "Domain Admins",
                    "Enterprise Admins", 
                    "Schema Admins",
                    "Administrators"
                };
                
                foreach (var groupName in adminGroups)
                {
                    try
                    {
                        var filter = $"(&(objectClass=user)(memberOf:1.2.840.113556.1.4.1941:=CN={groupName},*))";
                        var users = _directoryService.Search(filter, new[] { "name", "distinguishedName", "sAMAccountName" });
                        
                        foreach (var user in users)
                        {
                            var finding = new AuditFinding
                            {
                                Title = $"Member of {groupName}",
                                Description = $"Account '{user.Name}' is a member of the privileged '{groupName}' group. " +
                                             "Accounts with elevated privileges are high-value targets for attackers.",
                                Severity = groupName.Contains("Schema") || groupName.Contains("Enterprise") 
                                    ? FindingSeverity.High 
                                    : FindingSeverity.Medium,
                                Category = AuditCategory.Privileges,
                                AffectedObject = user.DistinguishedName,
                                ObjectType = "User",
                                Recommendation = "Ensure this account legitimately needs admin access. " +
                                                "Consider implementing privileged access workstations (PAW) and Just-In-Time (JIT) admin access."
                            };
                            
                            findings.Add(finding);
                            RaiseFinding(finding);
                        }
                    }
                    catch
                    {
                        // Group may not exist (e.g., Enterprise Admins in non-root domain)
                    }
                }
                
                return findings;
            });
        }
        
        /// <summary>
        /// Find accounts where password is not required.
        /// This is a critical security issue.
        /// </summary>
        public async Task<List<AuditFinding>> CheckNoPasswordRequiredAsync()
        {
            return await Task.Run(() =>
            {
                var findings = new List<AuditFinding>();
                
                // userAccountControl flag 32 = PASSWD_NOTREQD
                var filter = "(&(objectClass=user)(objectCategory=person)(userAccountControl:1.2.840.113556.1.4.803:=32))";
                
                var users = _directoryService.Search(filter, new[] { "name", "distinguishedName" });
                
                foreach (var user in users)
                {
                    var finding = new AuditFinding
                    {
                        Title = "Password Not Required",
                        Description = $"Account '{user.Name}' does not require a password. " +
                                     "This is a critical security vulnerability as the account may have no password or a blank password.",
                        Severity = FindingSeverity.Critical,
                        Category = AuditCategory.PasswordPolicy,
                        AffectedObject = user.DistinguishedName,
                        ObjectType = "User",
                        Recommendation = "Immediately require a password for this account and set a strong password."
                    };
                    
                    findings.Add(finding);
                    RaiseFinding(finding);
                }
                
                return findings;
            });
        }
        
        /// <summary>
        /// Find accounts storing password with reversible encryption.
        /// This is almost as bad as storing passwords in plain text.
        /// </summary>
        public async Task<List<AuditFinding>> CheckReversibleEncryptionAsync()
        {
            return await Task.Run(() =>
            {
                var findings = new List<AuditFinding>();
                
                // userAccountControl flag 128 = ENCRYPTED_TEXT_PASSWORD_ALLOWED
                var filter = "(&(objectClass=user)(objectCategory=person)(userAccountControl:1.2.840.113556.1.4.803:=128))";
                
                var users = _directoryService.Search(filter, new[] { "name", "distinguishedName" });
                
                foreach (var user in users)
                {
                    var finding = new AuditFinding
                    {
                        Title = "Reversible Encryption Enabled",
                        Description = $"Account '{user.Name}' stores its password using reversible encryption. " +
                                     "This means the password can be recovered in plaintext, which is a significant security risk.",
                        Severity = FindingSeverity.High,
                        Category = AuditCategory.PasswordPolicy,
                        AffectedObject = user.DistinguishedName,
                        ObjectType = "User",
                        Recommendation = "Disable reversible encryption unless specifically required by an application. " +
                                        "The user will need to change their password after this setting is changed."
                    };
                    
                    findings.Add(finding);
                    RaiseFinding(finding);
                }
                
                return findings;
            });
        }
        
        private void RaiseProgress(string message)
        {
            ProgressChanged?.Invoke(this, message);
        }
        
        private void RaiseFinding(AuditFinding finding)
        {
            FindingDiscovered?.Invoke(this, finding);
        }
    }
}

