using System;
using System.Collections.ObjectModel;
using System.IO;
using System.Linq;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Media;
using TreeBuilderApp.Models;
using TreeBuilderApp.Services;
using Microsoft.Win32;

namespace TreeBuilderApp
{
    /// <summary>
    /// Main window for TreeBuilder Modern.
    /// Handles directory browsing and security auditing UI.
    /// 
    /// Layout: Three panels
    /// - Left: Connection settings and directory tree
    /// - Center: Security audit results
    /// - Right: Object details/properties
    /// </summary>
    public partial class MainWindow : Window
    {
        // Services for directory operations
        private readonly DirectoryService _directoryService;
        private readonly SecurityAuditService _auditService;
        
        // Data collections for UI binding
        private ObservableCollection<AuditFinding> _auditFindings = new();
        
        public MainWindow()
        {
            InitializeComponent();
            
            // Set up services
            _directoryService = new DirectoryService();
            _directoryService.StatusChanged += DirectoryService_StatusChanged;
            _directoryService.ErrorOccurred += DirectoryService_ErrorOccurred;
            
            _auditService = new SecurityAuditService(_directoryService);
            _auditService.ProgressChanged += AuditService_ProgressChanged;
            _auditService.FindingDiscovered += AuditService_FindingDiscovered;
            
            // Bind audit results list
            AuditResultsListView.ItemsSource = _auditFindings;
            
            // Try to load last connection settings
            LoadLastConnection();
        }

        #region Connection Handling
        
        /// <summary>
        /// Load previously saved connection settings
        /// </summary>
        private void LoadLastConnection()
        {
            var settings = ConnectionSettings.Load();
            if (settings != null)
            {
                ServerTextBox.Text = settings.Server;
                UsernameTextBox.Text = settings.Username;
                // Don't load password for security
            }
        }
        
        /// <summary>
        /// Connect/disconnect button click handler
        /// </summary>
        private async void ConnectButton_Click(object sender, RoutedEventArgs e)
        {
            if (_directoryService.IsConnected)
            {
                // Disconnect
                _directoryService.Disconnect();
                UpdateConnectionUI(false);
                DirectoryTreeView.Items.Clear();
                _auditFindings.Clear();
                UpdateAuditCounts();
                return;
            }
            
            // Build connection settings from UI
            var settings = new ConnectionSettings
            {
                Server = ServerTextBox.Text.Trim(),
                Username = UsernameTextBox.Text.Trim(),
                Password = PasswordBox.Password,
                UseCurrentUser = string.IsNullOrEmpty(UsernameTextBox.Text.Trim()),
                DirectoryType = DirectoryType.ActiveDirectory
            };
            
            // Disable UI during connection
            ConnectButton.IsEnabled = false;
            ConnectButton.Content = "Connecting...";
            
            var success = await _directoryService.ConnectAsync(settings);
            
            if (success)
            {
                UpdateConnectionUI(true);
                LoadDirectoryTree();
            }
            else
            {
                UpdateConnectionUI(false);
            }
            
            ConnectButton.IsEnabled = true;
        }
        
        /// <summary>
        /// Update UI elements based on connection state
        /// </summary>
        private void UpdateConnectionUI(bool connected)
        {
            if (connected)
            {
                ConnectionIndicator.Fill = new SolidColorBrush(Color.FromRgb(0, 230, 118));
                ConnectionLabel.Text = "CONNECTED";
                ConnectButton.Content = "🔌 DISCONNECT";
                RunAuditButton.IsEnabled = true;
                UpdateStatus($"Connected to {_directoryService.CurrentBaseDN}");
            }
            else
            {
                ConnectionIndicator.Fill = new SolidColorBrush(Color.FromRgb(255, 82, 82));
                ConnectionLabel.Text = "DISCONNECTED";
                ConnectButton.Content = "🔌 CONNECT";
                RunAuditButton.IsEnabled = false;
                ExportAuditButton.IsEnabled = false;
            }
        }
        
        #endregion

        #region Directory Tree
        
        /// <summary>
        /// Load the root of the directory tree
        /// </summary>
        private void LoadDirectoryTree()
        {
            DirectoryTreeView.Items.Clear();
            
            var rootNode = _directoryService.GetRootNode();
            if (rootNode != null)
            {
                DirectoryTreeView.Items.Add(rootNode);
            }
        }
        
        /// <summary>
        /// Handle tree node expansion - lazy load children
        /// </summary>
        private void TreeViewItem_Expanded(object sender, RoutedEventArgs e)
        {
            if (e.OriginalSource is TreeViewItem treeItem && 
                treeItem.DataContext is DirectoryEntryNode node)
            {
                // Only load if we have the dummy child (not loaded yet)
                if (node.HasDummyChild)
                {
                    node.Children.Clear();
                    
                    var children = _directoryService.GetChildren(node);
                    foreach (var child in children)
                    {
                        node.Children.Add(child);
                    }
                    
                    node.ChildrenLoaded = true;
                }
            }
        }
        
        /// <summary>
        /// Handle tree selection change - show object details
        /// </summary>
        private void DirectoryTreeView_SelectedItemChanged(object sender, RoutedPropertyChangedEventArgs<object> e)
        {
            if (e.NewValue is DirectoryEntryNode node)
            {
                ShowObjectDetails(node.DistinguishedName, node.Name, node.ObjectClass);
            }
        }
        
        #endregion

        #region Security Audit
        
        /// <summary>
        /// Run the security audit
        /// </summary>
        private async void RunAuditButton_Click(object sender, RoutedEventArgs e)
        {
            if (!_directoryService.IsConnected) return;
            
            // Clear previous results
            _auditFindings.Clear();
            UpdateAuditCounts();
            
            // Disable button during audit
            RunAuditButton.IsEnabled = false;
            RunAuditButton.Content = "Running...";
            
            try
            {
                var findings = await _auditService.RunFullAuditAsync();
                
                // Results are already in _auditFindings via the event handler
                UpdateAuditCounts();
                ExportAuditButton.IsEnabled = _auditFindings.Count > 0;
                
                AuditProgressText.Text = $"Audit complete. Found {findings.Count} findings.";
            }
            catch (Exception ex)
            {
                AuditProgressText.Text = $"Audit failed: {ex.Message}";
            }
            finally
            {
                RunAuditButton.IsEnabled = true;
                RunAuditButton.Content = "🔍 RUN SECURITY AUDIT";
            }
        }
        
        /// <summary>
        /// Update the severity count display
        /// </summary>
        private void UpdateAuditCounts()
        {
            CriticalCount.Text = _auditFindings.Count(f => f.Severity == FindingSeverity.Critical).ToString();
            HighCount.Text = _auditFindings.Count(f => f.Severity == FindingSeverity.High).ToString();
            MediumCount.Text = _auditFindings.Count(f => f.Severity == FindingSeverity.Medium).ToString();
            LowCount.Text = _auditFindings.Count(f => f.Severity == FindingSeverity.Low || f.Severity == FindingSeverity.Info).ToString();
        }
        
        /// <summary>
        /// Handle audit finding selection - show details
        /// </summary>
        private void AuditResultsListView_SelectionChanged(object sender, SelectionChangedEventArgs e)
        {
            if (AuditResultsListView.SelectedItem is AuditFinding finding)
            {
                ShowFindingDetails(finding);
            }
        }
        
        /// <summary>
        /// Export audit results to CSV
        /// </summary>
        private void ExportAuditButton_Click(object sender, RoutedEventArgs e)
        {
            if (_auditFindings.Count == 0) return;
            
            var dialog = new SaveFileDialog
            {
                Filter = "CSV File (*.csv)|*.csv|Text File (*.txt)|*.txt",
                Title = "Export Audit Results",
                DefaultExt = ".csv",
                FileName = $"SecurityAudit_{DateTime.Now:yyyyMMdd_HHmmss}"
            };
            
            if (dialog.ShowDialog() == true)
            {
                try
                {
                    using var writer = new StreamWriter(dialog.FileName);
                    
                    // Header
                    writer.WriteLine("Severity,Category,Title,AffectedObject,ObjectType,Description,Recommendation");
                    
                    foreach (var finding in _auditFindings)
                    {
                        writer.WriteLine($"\"{finding.Severity}\",\"{finding.Category}\",\"{EscapeCsv(finding.Title)}\",\"{EscapeCsv(finding.AffectedObject)}\",\"{finding.ObjectType}\",\"{EscapeCsv(finding.Description)}\",\"{EscapeCsv(finding.Recommendation)}\"");
                    }
                    
                    UpdateStatus($"Exported {_auditFindings.Count} findings to {Path.GetFileName(dialog.FileName)}");
                }
                catch (Exception ex)
                {
                    UpdateStatus($"Export failed: {ex.Message}");
                }
            }
        }
        
        private string EscapeCsv(string value)
        {
            return value.Replace("\"", "\"\"").Replace("\n", " ").Replace("\r", "");
        }
        
        #endregion

        #region Details Panel
        
        /// <summary>
        /// Show details for a directory object
        /// </summary>
        private void ShowObjectDetails(string distinguishedName, string name, string objectClass)
        {
            DetailsPanel.Children.Clear();
            
            // Header
            AddDetailHeader($"📄 {name}");
            AddDetailProperty("Object Class", objectClass);
            AddDetailProperty("Distinguished Name", distinguishedName);
            
            // Get all properties
            var props = _directoryService.GetObjectProperties(distinguishedName);
            
            if (props.Count > 0)
            {
                AddDetailSeparator();
                AddDetailHeader("Properties");
                
                foreach (var prop in props.OrderBy(p => p.Key))
                {
                    var valueStr = prop.Value is System.Collections.IEnumerable enumerable && !(prop.Value is string)
                        ? string.Join(", ", enumerable.Cast<object>().Select(v => v?.ToString() ?? ""))
                        : prop.Value?.ToString() ?? "";
                    
                    // Truncate very long values
                    if (valueStr.Length > 200)
                    {
                        valueStr = valueStr.Substring(0, 200) + "...";
                    }
                    
                    AddDetailProperty(prop.Key, valueStr);
                }
            }
        }
        
        /// <summary>
        /// Show details for an audit finding
        /// </summary>
        private void ShowFindingDetails(AuditFinding finding)
        {
            DetailsPanel.Children.Clear();
            
            AddDetailHeader($"{finding.SeverityIcon} {finding.Title}");
            
            // Severity badge
            var severityBorder = new Border
            {
                Background = new SolidColorBrush((Color)ColorConverter.ConvertFromString(finding.SeverityColor)),
                CornerRadius = new CornerRadius(3),
                Padding = new Thickness(8, 4, 8, 4),
                HorizontalAlignment = HorizontalAlignment.Left,
                Margin = new Thickness(0, 0, 0, 12)
            };
            severityBorder.Child = new TextBlock
            {
                Text = finding.Severity.ToString().ToUpper(),
                FontWeight = FontWeights.Bold,
                FontSize = 10,
                Foreground = Brushes.White
            };
            DetailsPanel.Children.Add(severityBorder);
            
            AddDetailProperty("Category", finding.Category.ToString());
            AddDetailProperty("Affected Object", finding.AffectedObject);
            AddDetailProperty("Object Type", finding.ObjectType);
            
            AddDetailSeparator();
            AddDetailHeader("Description");
            AddDetailText(finding.Description);
            
            AddDetailSeparator();
            AddDetailHeader("Recommendation");
            AddDetailText(finding.Recommendation);
        }
        
        // Helper methods for building the details panel
        private void AddDetailHeader(string text)
        {
            DetailsPanel.Children.Add(new TextBlock
            {
                Text = text,
                FontSize = 14,
                FontWeight = FontWeights.Bold,
                Foreground = (SolidColorBrush)FindResource("TextPrimaryBrush"),
                Margin = new Thickness(0, 0, 0, 8),
                TextWrapping = TextWrapping.Wrap
            });
        }
        
        private void AddDetailProperty(string name, string value)
        {
            var stack = new StackPanel { Margin = new Thickness(0, 0, 0, 6) };
            stack.Children.Add(new TextBlock
            {
                Text = name,
                FontSize = 10,
                Foreground = (SolidColorBrush)FindResource("TextMutedBrush")
            });
            stack.Children.Add(new TextBlock
            {
                Text = string.IsNullOrEmpty(value) ? "(empty)" : value,
                FontSize = 12,
                Foreground = (SolidColorBrush)FindResource("TextSecondaryBrush"),
                TextWrapping = TextWrapping.Wrap
            });
            DetailsPanel.Children.Add(stack);
        }
        
        private void AddDetailText(string text)
        {
            DetailsPanel.Children.Add(new TextBlock
            {
                Text = text,
                FontSize = 12,
                Foreground = (SolidColorBrush)FindResource("TextSecondaryBrush"),
                TextWrapping = TextWrapping.Wrap,
                Margin = new Thickness(0, 0, 0, 8)
            });
        }
        
        private void AddDetailSeparator()
        {
            DetailsPanel.Children.Add(new Border
            {
                Height = 1,
                Background = (SolidColorBrush)FindResource("BorderDarkBrush"),
                Margin = new Thickness(0, 8, 0, 8)
            });
        }
        
        #endregion

        #region Event Handlers
        
        private void DirectoryService_StatusChanged(object? sender, string message)
        {
            Dispatcher.Invoke(() => UpdateStatus(message));
        }
        
        private void DirectoryService_ErrorOccurred(object? sender, string message)
        {
            Dispatcher.Invoke(() =>
            {
                UpdateStatus($"Error: {message}");
                MessageBox.Show(message, "Error", MessageBoxButton.OK, MessageBoxImage.Error);
            });
        }
        
        private void AuditService_ProgressChanged(object? sender, string message)
        {
            Dispatcher.Invoke(() => AuditProgressText.Text = message);
        }
        
        private void AuditService_FindingDiscovered(object? sender, AuditFinding finding)
        {
            Dispatcher.Invoke(() =>
            {
                _auditFindings.Add(finding);
                UpdateAuditCounts();
            });
        }
        
        private void UpdateStatus(string message)
        {
            StatusText.Text = message;
        }
        
        #endregion
        
        private void Window_Closing(object sender, System.ComponentModel.CancelEventArgs e)
        {
            _directoryService.Dispose();
        }
    }
}

