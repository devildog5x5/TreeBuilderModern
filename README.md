# TreeBuilder Modern

A modern Windows application for browsing Active Directory / LDAP directories and performing security audits.

**Successor to the original VB6 TreeBuilder** - completely rewritten in C# / .NET 8 / WPF.

![TreeBuilder Screenshot](docs/screenshot.png)

## Features

### Directory Browsing
- **Connect to Active Directory** using current Windows credentials or explicit login
- **Connect to any LDAP server** with configurable settings
- **Browse the directory tree** with lazy-loading for performance
- **View object properties** for users, groups, computers, OUs, etc.

### Security Auditing
Automatically scan for common security misconfigurations:

| Check | Severity | Description |
|-------|----------|-------------|
| Password Never Expires | Medium | Accounts with passwords that never expire |
| No Password Required | Critical | Accounts that don't require a password |
| Reversible Encryption | High | Accounts storing passwords with reversible encryption |
| Stale Accounts | Medium | Accounts inactive for 90+ days |
| Disabled Accounts | Low | Disabled accounts still in the directory |
| Admin Group Membership | Medium-High | Members of privileged groups |

### Export
- Export audit findings to CSV for reporting
- View detailed remediation recommendations

## Requirements

- Windows 10/11 (64-bit)
- .NET 8.0 Runtime
- Network access to Active Directory or LDAP server

## Installation

### From Installer
1. Download `TreeBuilderInstaller.msi` from Releases
2. Run the installer
3. Launch from Start Menu → TreeBuilder Modern

### Build from Source
```powershell
git clone https://github.com/devildog5x5/TreeBuilderModern.git
cd TreeBuilderModern
dotnet build -c Release

# Run the app
.\TreeBuilderApp\bin\Release\net8.0-windows\TreeBuilder.exe
```

## Usage

### Connecting to Active Directory

1. **Leave Server blank** to auto-discover from your domain membership
2. **Leave Username/Password blank** to use your current Windows credentials
3. Click **CONNECT**

### Connecting to LDAP

1. Enter the **server hostname or IP**
2. Enter **username** (e.g., `cn=admin,dc=example,dc=com`)
3. Enter **password**
4. Click **CONNECT**

### Running a Security Audit

1. Connect to a directory
2. Click **RUN SECURITY AUDIT**
3. Review findings in the center panel
4. Click on any finding to see details and recommendations
5. **EXPORT** to CSV for reporting

## Project Structure

```
TreeBuilderModern/
├── TreeBuilderApp/              # Main WPF application
│   ├── Models/                  # Data models
│   │   ├── DirectoryEntryNode.cs
│   │   ├── AuditFinding.cs
│   │   └── ConnectionSettings.cs
│   ├── Services/                # Business logic
│   │   ├── DirectoryService.cs
│   │   └── SecurityAuditService.cs
│   ├── App.xaml                 # Theme and styles
│   ├── MainWindow.xaml          # Main UI
│   └── MainWindow.xaml.cs       # UI logic
├── TreeBuilderInstaller/        # WiX installer
└── README.md
```

## Security Audit Checks Explained

### Password Never Expires
Accounts with this flag set can keep the same password indefinitely. This increases risk if the password is compromised through phishing or credential stuffing.

### No Password Required
A critical vulnerability - these accounts may have blank passwords or be accessible without authentication.

### Reversible Encryption
Passwords stored with reversible encryption can be recovered in plaintext by anyone with admin access. Nearly as bad as storing passwords in clear text.

### Stale Accounts
Accounts that haven't logged in for 90+ days may belong to former employees or be orphaned. These are targets for attackers.

### Disabled Accounts
While disabled accounts can't log in, they can be re-enabled by attackers who gain admin access. Consider deleting accounts that are no longer needed.

### Admin Group Membership
Accounts in Domain Admins, Enterprise Admins, Schema Admins, and Administrators are high-value targets. Ensure each membership is justified.

## License

MIT License - feel free to use and modify.

## Author

Robert Foster - Video Scripts

## Credits

- Original TreeBuilder concept from the Novell eDirectory days
- Modernized for Active Directory and contemporary LDAP environments
