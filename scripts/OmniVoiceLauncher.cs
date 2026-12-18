using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Drawing;
using System.Drawing.Drawing2D;
using System.IO;
using System.Net;
using System.Net.Security;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Text.RegularExpressions;
using System.Threading;
using System.Windows.Forms;

namespace OmniVoiceLauncher
{
    internal sealed class LaunchOptions
    {
        public bool CheckOnly;
        public bool TrayOnly;
        public bool NoAudio;
        public bool NoBrowser;
        public bool EnableTls = true;
        public string BindHost = "0.0.0.0";
        public int Port = 8765;
        public int AutoCloseMs = 650;
    }

    internal static class Program
    {
        [STAThread]
        private static int Main(string[] args)
        {
            LaunchOptions opts = ParseArgs(args);
            string repoRoot = ResolveRepoRoot();
            if (string.IsNullOrEmpty(repoRoot))
            {
                if (!opts.CheckOnly)
                {
                    MessageBox.Show(
                        "OMNI-VOICE repository root could not be located.\n" +
                        "Keep OMNI-VOICE.exe inside the project folder.",
                        "OMNI-VOICE Launcher",
                        MessageBoxButtons.OK,
                        MessageBoxIcon.Error
                    );
                }
                return 2;
            }

            string pythonw = Path.Combine(repoRoot, ".venv", "Scripts", "pythonw.exe");
            string python = Path.Combine(repoRoot, ".venv", "Scripts", "python.exe");
            string runnerExe = File.Exists(pythonw) ? pythonw : (File.Exists(python) ? python : string.Empty);
            string trayScript = Path.Combine(repoRoot, "scripts", "tray_app.py");

            if (string.IsNullOrEmpty(runnerExe) || !File.Exists(trayScript))
            {
                if (!opts.CheckOnly)
                {
                    string bootstrapPs1 = Path.Combine(repoRoot, "scripts", "bootstrap_windows_install.ps1");
                    if (File.Exists(bootstrapPs1))
                    {
                        DialogResult choice = MessageBox.Show(
                            "OMNI-VOICE runtime (.venv) is not set up in this folder yet.\n\n" +
                            "Run automatic 1-click setup now? (Installs Python 3.12, dependencies & voice models, then launches OMNI-VOICE.)",
                            "OMNI-VOICE First-Time Setup",
                            MessageBoxButtons.YesNo,
                            MessageBoxIcon.Question
                        );
                        if (choice == DialogResult.Yes)
                        {
                            try
                            {
                                Process.Start(new ProcessStartInfo
                                {
                                    FileName = "powershell.exe",
                                    Arguments = JoinQuotedArgs(new[]
                                    {
                                        "-NoProfile",
                                        "-ExecutionPolicy",
                                        "Bypass",
                                        "-File",
                                        bootstrapPs1,
                                        "-RepoRoot",
                                        repoRoot
                                    }),
                                    WorkingDirectory = repoRoot,
                                    UseShellExecute = true
                                });
                                return 0;
                            }
                            catch (Exception ex)
                            {
                                MessageBox.Show(
                                    "Could not launch automatic setup:\n" + ex.Message,
                                    "OMNI-VOICE Launcher",
                                    MessageBoxButtons.OK,
                                    MessageBoxIcon.Error
                                );
                            }
                        }
                    }
                    else
                    {
                        MessageBox.Show(
                            "OMNI-VOICE runtime (.venv) is missing.\n" +
                            "Run 'scripts\\bootstrap_windows_install.ps1' (or 'uv sync --locked') in the project folder.",
                            "OMNI-VOICE Launcher",
                            MessageBoxButtons.OK,
                            MessageBoxIcon.Warning
                        );
                    }
                }
                return 3;
            }

            if (opts.CheckOnly)
            {
                Console.WriteLine("OMNI-VOICE Launcher OK: " + repoRoot);
                return 0;
            }

            if (opts.TrayOnly)
            {
                try
                {
                    StartTrayProcess(repoRoot, runnerExe, trayScript, opts);
                    return 0;
                }
                catch (Exception ex)
                {
                    MessageBox.Show(
                        "Failed to start OMNI-VOICE:\n" + ex.Message,
                        "OMNI-VOICE Launcher",
                        MessageBoxButtons.OK,
                        MessageBoxIcon.Error
                    );
                    return 4;
                }
            }

            Application.EnableVisualStyles();
            Application.SetCompatibleTextRenderingDefault(false);
            using (LauncherSplashForm form = new LauncherSplashForm(repoRoot, runnerExe, trayScript, opts))
            {
                Application.Run(form);
                return form.ExitCodeResult;
            }
        }

        internal static Process StartTrayProcess(
            string repoRoot,
            string runnerExe,
            string trayScript,
            LaunchOptions opts
        )
        {
            string resolvedBindHost = string.IsNullOrWhiteSpace(opts.BindHost)
                ? "0.0.0.0"
                : opts.BindHost.Trim();
            List<string> launchArgs = new List<string>
            {
                trayScript,
                "--launch-hub",
                "--bind-host",
                resolvedBindHost,
                "--port",
                opts.Port.ToString()
            };
            if (opts.NoAudio) launchArgs.Add("--no-audio");
            if (opts.EnableTls) launchArgs.Add("--enable-tls");

            ProcessStartInfo psi = new ProcessStartInfo
            {
                FileName = runnerExe,
                Arguments = JoinQuotedArgs(launchArgs),
                WorkingDirectory = repoRoot,
                UseShellExecute = false,
                CreateNoWindow = true,
                WindowStyle = ProcessWindowStyle.Hidden
            };
            return Process.Start(psi);
        }

        private static LaunchOptions ParseArgs(string[] args)
        {
            LaunchOptions opts = new LaunchOptions();
            for (int i = 0; i < args.Length; i++)
            {
                string arg = (args[i] ?? string.Empty).Trim().ToLowerInvariant();
                if (arg == "--check") opts.CheckOnly = true;
                else if (arg == "--tray-only") opts.TrayOnly = true;
                else if (arg == "--no-audio") opts.NoAudio = true;
                else if (arg == "--no-browser") opts.NoBrowser = true;
                else if (arg == "--enable-tls") opts.EnableTls = true;
                else if (arg == "--no-tls") opts.EnableTls = false;
                else if (arg == "--loopback-only") opts.BindHost = "127.0.0.1";
                else if (arg == "--bind-host" && i + 1 < args.Length)
                {
                    string rawHost = (args[++i] ?? string.Empty).Trim();
                    if (!string.IsNullOrEmpty(rawHost))
                    {
                        opts.BindHost = rawHost;
                    }
                }
                else if (arg == "--port" && i + 1 < args.Length)
                {
                    int parsedPort;
                    if (int.TryParse(args[++i], out parsedPort) && parsedPort >= 1 && parsedPort <= 65535)
                    {
                        opts.Port = parsedPort;
                    }
                }
                else if (arg == "--auto-close-ms" && i + 1 < args.Length)
                {
                    int parsedMs;
                    if (int.TryParse(args[++i], out parsedMs) && parsedMs >= 100 && parsedMs <= 10000)
                    {
                        opts.AutoCloseMs = parsedMs;
                    }
                }
            }
            return opts;
        }

        private static string ResolveRepoRoot()
        {
            string baseDir = AppDomain.CurrentDomain.BaseDirectory.TrimEnd(
                Path.DirectorySeparatorChar,
                Path.AltDirectorySeparatorChar
            );
            string[] candidates = new[]
            {
                baseDir,
                Path.GetFullPath(Path.Combine(baseDir, ".."))
            };
            foreach (string candidate in candidates)
            {
                if (File.Exists(Path.Combine(candidate, "scripts", "tray_app.py")) &&
                    File.Exists(Path.Combine(candidate, "pyproject.toml")))
                {
                    return candidate;
                }
            }
            return string.Empty;
        }

        internal static string ResolveLauncherVersionBadge(string repoRoot)
        {
            try
            {
                string pyproj = Path.Combine(repoRoot, "pyproject.toml");
                if (File.Exists(pyproj))
                {
                    string raw = File.ReadAllText(pyproj, Encoding.UTF8);
                    Match m = Regex.Match(raw, "(?m)^\\s*version\\s*=\\s*\"([^\"]+)\"");
                    if (m.Success)
                    {
                        string ver = m.Groups[1].Value.Trim().TrimStart('v', 'V');
                        if (!string.IsNullOrEmpty(ver))
                        {
                            return "v" + ver;
                        }
                    }
                }
            }
            catch { }
            return "v2.9.0";
        }

        private static string QuoteArg(string value)
        {
            if (string.IsNullOrEmpty(value)) return "\"\"";
            bool needsQuotes = false;
            foreach (char ch in value)
            {
                if (char.IsWhiteSpace(ch) || ch == '"')
                {
                    needsQuotes = true;
                    break;
                }
            }
            if (!needsQuotes) return value;

            StringBuilder sb = new StringBuilder();
            sb.Append('"');
            int backslashes = 0;
            foreach (char ch in value)
            {
                if (ch == '\\')
                {
                    backslashes++;
                }
                else if (ch == '"')
                {
                    sb.Append('\\', backslashes * 2 + 1);
                    sb.Append('"');
                    backslashes = 0;
                }
                else
                {
                    if (backslashes > 0)
                    {
                        sb.Append('\\', backslashes);
                        backslashes = 0;
                    }
                    sb.Append(ch);
                }
            }
            if (backslashes > 0)
            {
                sb.Append('\\', backslashes * 2);
            }
            sb.Append('"');
            return sb.ToString();
        }

        private static string JoinQuotedArgs(IEnumerable<string> values)
        {
            List<string> quoted = new List<string>();
            foreach (string v in values)
            {
                quoted.Add(QuoteArg(v));
            }
            return string.Join(" ", quoted.ToArray());
        }
    }

    internal sealed class LauncherSplashForm : Form
    {
        private static readonly Color BgCanvas = Color.FromArgb(13, 15, 18);
        private static readonly Color SurfaceCard = Color.FromArgb(20, 23, 28);
        private static readonly Color BorderHairline = Color.FromArgb(46, 53, 66);
        private static readonly Color TextPrimary = Color.FromArgb(241, 243, 245);
        private static readonly Color TextSecondary = Color.FromArgb(161, 168, 179);
        private static readonly Color AccentCyan = Color.FromArgb(56, 189, 248);
        private static readonly Color StateReady = Color.FromArgb(52, 211, 153);
        private static readonly Color StateError = Color.FromArgb(248, 113, 113);

        private readonly string _repoRoot;
        private readonly string _runnerExe;
        private readonly string _trayScript;
        private readonly LaunchOptions _opts;
        private readonly string _consoleUrl;
        private readonly string _healthUrl;
        private readonly string _caCertPath;

        private readonly Label _titleLabel;
        private readonly Label _versionBadge;
        private readonly Label _subtitleLabel;
        private readonly Label _statusLabel;
        private readonly Label _detailLabel;
        private readonly Button _actionPrimaryBtn;
        private readonly Button _actionSecondaryBtn;
        private readonly System.Windows.Forms.Timer _animTimer;

        private readonly bool _animationsEnabled;
        private int _phase = 0; // 0 = loading, 1 = ready, 2 = error

        [DllImport("user32.dll", SetLastError = true)]
        private static extern bool SystemParametersInfo(uint uiAction, uint uiParam, ref bool pvParam, uint fWinIni);

        private static bool QueryWindowsAnimationsEnabled()
        {
            bool enabled = true;
            try
            {
                if (!SystemParametersInfo(0x1042, 0, ref enabled, 0))
                {
                    return true;
                }
            }
            catch { }
            return enabled;
        }
        private float _animProgress = 0.0f;
        private bool _dragging = false;
        private Point _dragOrigin;
        private volatile bool _cancelled = false;
        private Thread _workerThread;

        public int ExitCodeResult { get; private set; }

        public LauncherSplashForm(
            string repoRoot,
            string runnerExe,
            string trayScript,
            LaunchOptions opts
        )
        {
            _repoRoot = repoRoot;
            _runnerExe = runnerExe;
            _trayScript = trayScript;
            _opts = opts;
            string scheme = opts.EnableTls ? "https" : "http";
            _consoleUrl = string.Format("{0}://127.0.0.1:{1}/", scheme, opts.Port);
            _healthUrl = string.Format("{0}://127.0.0.1:{1}/health", scheme, opts.Port);
            _caCertPath = Path.Combine(repoRoot, "certs", "ca.crt");
            _animationsEnabled = QueryWindowsAnimationsEnabled();
            ExitCodeResult = 0;

            Text = "OMNI-VOICE Launcher";
            FormBorderStyle = FormBorderStyle.None;
            StartPosition = FormStartPosition.CenterScreen;
            AutoScaleMode = AutoScaleMode.None;
            ClientSize = new Size(456, 224);
            BackColor = BgCanvas;
            ForeColor = TextPrimary;
            DoubleBuffered = true;
            ShowInTaskbar = true;

            string icoPath = Path.Combine(repoRoot, "assets", "omni_voice.ico");
            if (File.Exists(icoPath))
            {
                try { Icon = new Icon(icoPath); } catch { }
            }

            _titleLabel = new Label
            {
                Text = "OMNI-VOICE",
                Font = new Font("Segoe UI", 14f, FontStyle.Bold),
                ForeColor = TextPrimary,
                BackColor = Color.Transparent,
                Location = new Point(82, 24),
                AutoSize = true
            };

            _versionBadge = new Label
            {
                Text = Program.ResolveLauncherVersionBadge(_repoRoot),
                Font = new Font("Consolas", 9f, FontStyle.Bold),
                ForeColor = AccentCyan,
                BackColor = SurfaceCard,
                Location = new Point(214, 29),
                Size = new Size(54, 20),
                TextAlign = ContentAlignment.MiddleCenter
            };

            _subtitleLabel = new Label
            {
                Text = "Hands-Free Windows & Android Voice OS Controller",
                Font = new Font("Segoe UI", 9f, FontStyle.Regular),
                ForeColor = TextSecondary,
                BackColor = Color.Transparent,
                Location = new Point(82, 52),
                Size = new Size(348, 20)
            };

            _statusLabel = new Label
            {
                Text = "Checking active Core Hub session...",
                Font = new Font("Segoe UI Semibold", 10f, FontStyle.Regular),
                ForeColor = TextPrimary,
                BackColor = Color.Transparent,
                Location = new Point(24, 92),
                Size = new Size(408, 22)
            };

            _detailLabel = new Label
            {
                Text = string.Format("Endpoint: {0}", _consoleUrl),
                Font = new Font("Consolas", 8.5f, FontStyle.Regular),
                ForeColor = TextSecondary,
                BackColor = Color.Transparent,
                Location = new Point(24, 118),
                Size = new Size(408, 36)
            };

            _actionPrimaryBtn = BuildAccessibleButton("Open Logs", new Point(204, 174), new Size(116, 36));
            _actionPrimaryBtn.Visible = false;
            _actionPrimaryBtn.Click += new EventHandler(OnOpenLogsClick);

            _actionSecondaryBtn = BuildAccessibleButton("Hide to Tray", new Point(328, 174), new Size(104, 36));
            _actionSecondaryBtn.Click += new EventHandler(OnCancelOrCloseClick);
            CancelButton = _actionSecondaryBtn;

            Controls.Add(_titleLabel);
            Controls.Add(_versionBadge);
            Controls.Add(_subtitleLabel);
            Controls.Add(_statusLabel);
            Controls.Add(_detailLabel);
            Controls.Add(_actionPrimaryBtn);
            Controls.Add(_actionSecondaryBtn);

            MouseDown += new MouseEventHandler(OnFormMouseDown);
            MouseMove += new MouseEventHandler(OnFormMouseMove);
            MouseUp += new MouseEventHandler(OnFormMouseUp);

            _animTimer = new System.Windows.Forms.Timer { Interval = 36 };
            _animTimer.Tick += new EventHandler(OnAnimTick);
            _animTimer.Start();

            Shown += new EventHandler(OnFormShown);
        }

        private Button BuildAccessibleButton(string text, Point location, Size size)
        {
            Button btn = new Button
            {
                Text = text,
                Location = location,
                Size = size,
                FlatStyle = FlatStyle.Flat,
                BackColor = SurfaceCard,
                ForeColor = TextPrimary,
                Font = new Font("Segoe UI Semibold", 9f, FontStyle.Regular),
                Cursor = Cursors.Hand,
                AccessibleName = text,
                TabStop = true
            };
            btn.FlatAppearance.BorderColor = BorderHairline;
            btn.FlatAppearance.BorderSize = 1;
            btn.FlatAppearance.MouseOverBackColor = Color.FromArgb(30, 36, 44);
            btn.GotFocus += new EventHandler(delegate { btn.FlatAppearance.BorderColor = AccentCyan; });
            btn.LostFocus += new EventHandler(delegate { btn.FlatAppearance.BorderColor = BorderHairline; });
            return btn;
        }

        private void OnFormMouseDown(object sender, MouseEventArgs e)
        {
            if (e.Button == MouseButtons.Left)
            {
                _dragging = true;
                _dragOrigin = e.Location;
            }
        }

        private void OnFormMouseMove(object sender, MouseEventArgs e)
        {
            if (_dragging)
            {
                Location = new Point(
                    Location.X + e.X - _dragOrigin.X,
                    Location.Y + e.Y - _dragOrigin.Y
                );
            }
        }

        private void OnFormMouseUp(object sender, MouseEventArgs e)
        {
            _dragging = false;
        }

        private void OnAnimTick(object sender, EventArgs e)
        {
            if (_phase != 0 || !_animationsEnabled)
            {
                return;
            }
            _animProgress += 0.025f;
            if (_animProgress > 1.0f) _animProgress = 0.0f;
            Invalidate(new Rectangle(24, 156, 408, 12));
            Invalidate(new Rectangle(22, 22, 50, 50));
        }

        protected override void OnPaint(PaintEventArgs e)
        {
            base.OnPaint(e);
            Graphics g = e.Graphics;
            g.SmoothingMode = SmoothingMode.AntiAlias;

            using (Pen borderPen = new Pen(BorderHairline, 1f))
            {
                g.DrawRectangle(borderPen, 0, 0, ClientSize.Width - 1, ClientSize.Height - 1);
            }

            Color stateColor = _phase == 1 ? StateReady : (_phase == 2 ? StateError : AccentCyan);

            // Vector waveform tile (zero raster artifacts)
            Rectangle iconBox = new Rectangle(24, 24, 46, 46);
            using (SolidBrush tileBg = new SolidBrush(SurfaceCard))
            using (Pen tileBorder = new Pen(BorderHairline, 1f))
            {
                g.FillRectangle(tileBg, iconBox);
                g.DrawRectangle(tileBorder, iconBox);
            }

            float[] barHeights = new float[] { 12f, 24f, 18f, 10f };
            float[] barX = new float[] { 34f, 41f, 48f, 55f };
            for (int i = 0; i < barHeights.Length; i++)
            {
                float pulse = (_phase == 0 && _animationsEnabled)
                    ? (float)(0.82 + 0.25 * Math.Sin((_animProgress * 2.0 * Math.PI) + i * 0.9))
                    : 1.0f;
                float h = Math.Max(6f, Math.Min(30f, barHeights[i] * pulse));
                float y = 24f + (46f - h) / 2f;
                using (Pen barPen = new Pen(stateColor, 3.2f))
                {
                    barPen.StartCap = LineCap.Round;
                    barPen.EndCap = LineCap.Round;
                    g.DrawLine(barPen, barX[i], y, barX[i], y + h);
                }
            }

            // Progress rail
            Rectangle railRect = new Rectangle(24, 158, 408, 6);
            using (SolidBrush railBrush = new SolidBrush(SurfaceCard))
            {
                g.FillRectangle(railBrush, railRect);
            }
            if (_phase == 1 || _phase == 2)
            {
                using (SolidBrush fillBrush = new SolidBrush(stateColor))
                {
                    g.FillRectangle(fillBrush, railRect);
                }
            }
            else
            {
                int segW = 132;
                int offset = _animationsEnabled
                    ? (int)((railRect.Width + segW) * _animProgress) - segW
                    : 0;
                int drawX = Math.Max(railRect.X, railRect.X + offset);
                int drawRight = Math.Min(railRect.Right, railRect.X + offset + segW);
                if (drawRight > drawX)
                {
                    using (SolidBrush fillBrush = new SolidBrush(stateColor))
                    {
                        g.FillRectangle(fillBrush, drawX, railRect.Y, drawRight - drawX, railRect.Height);
                    }
                }
            }
        }

        private void OnFormShown(object sender, EventArgs e)
        {
            _workerThread = new Thread(new ThreadStart(RunLaunchSequence));
            _workerThread.IsBackground = true;
            _workerThread.Start();
        }

        private void SetUiState(int phase, string status, string detail, bool showLogsBtn, string closeBtnText)
        {
            if (IsDisposed || _cancelled) return;
            try
            {
                BeginInvoke(new MethodInvoker(delegate
                {
                    if (IsDisposed) return;
                    _phase = phase;
                    _statusLabel.Text = status;
                    _detailLabel.Text = detail;
                    _actionPrimaryBtn.Visible = showLogsBtn;
                    _actionSecondaryBtn.Text = closeBtnText;
                    Invalidate();
                }));
            }
            catch { }
        }

        private void FinishSuccess(string model, int toolCount)
        {
            if (!_opts.NoBrowser && !IsDisposed && !_cancelled)
            {
                try
                {
                    // ShellExecute URL launch reliably requires the STA UI thread on Windows.
                    Invoke(new MethodInvoker(delegate
                    {
                        try
                        {
                            Process.Start(new ProcessStartInfo
                            {
                                FileName = _consoleUrl,
                                UseShellExecute = true
                            });
                        }
                        catch { }
                    }));
                }
                catch { }
            }
            string readyDetail = string.Format(
                "Active model: {0}  |  {1} MCP tools ready",
                string.IsNullOrEmpty(model) ? "gemini-3.8-live" : model,
                toolCount > 0 ? toolCount : 16
            );
            SetUiState(1, "Connected - Opening Operator Console...", readyDetail, false, "Done");
            Thread.Sleep(_opts.AutoCloseMs);
            if (!IsDisposed && !_cancelled)
            {
                try
                {
                    BeginInvoke(new MethodInvoker(delegate
                    {
                        ExitCodeResult = 0;
                        Close();
                    }));
                }
                catch { }
            }
        }

        private void RunLaunchSequence()
        {
            string model;
            int toolCount;
            if (ProbeHealth(out model, out toolCount))
            {
                try
                {
                    // Ensure System Tray attaches to the active Hub if it is not yet running.
                    Program.StartTrayProcess(_repoRoot, _runnerExe, _trayScript, _opts);
                }
                catch { }
                FinishSuccess(model, toolCount);
                return;
            }

            SetUiState(
                0,
                "Starting OMNI-VOICE System Tray & Core Hub...",
                "Loading local voice pipeline, Host MCP spoke, and Gemini Live...",
                false,
                "Hide to Tray"
            );

            Process trayProc;
            try
            {
                trayProc = Program.StartTrayProcess(_repoRoot, _runnerExe, _trayScript, _opts);
            }
            catch (Exception ex)
            {
                ExitCodeResult = 4;
                SetUiState(2, "Failed to launch System Tray process", ex.Message, true, "Close");
                return;
            }

            DateTime deadline = DateTime.UtcNow.AddSeconds(45);
            bool switchedMsg = false;
            while (!_cancelled && DateTime.UtcNow < deadline)
            {
                if (ProbeHealth(out model, out toolCount))
                {
                    FinishSuccess(model, toolCount);
                    return;
                }
                if (trayProc != null && trayProc.HasExited && trayProc.ExitCode != 0)
                {
                    ExitCodeResult = 5;
                    string errTail = ReadLogTail();
                    SetUiState(
                        2,
                        string.Format("Core Hub exited early (code {0})", trayProc.ExitCode),
                        string.IsNullOrEmpty(errTail)
                            ? "Port 8765 may be occupied or .env configuration failed. Check logs."
                            : errTail,
                        true,
                        "Close"
                    );
                    return;
                }
                if (!switchedMsg && (DateTime.UtcNow - (deadline.AddSeconds(-45))).TotalSeconds > 4.0)
                {
                    switchedMsg = true;
                    SetUiState(
                        0,
                        "Connecting Gemini Live & Windows MCP...",
                        string.Format("Waiting for {0} to report healthy...", _consoleUrl),
                        false,
                        "Hide to Tray"
                    );
                }
                Thread.Sleep(300);
            }

            if (!_cancelled)
            {
                ExitCodeResult = 6;
                string tail = ReadLogTail();
                SetUiState(
                    2,
                    "Timed out waiting for OMNI-VOICE Core Hub",
                    string.IsNullOrEmpty(tail) ? "Inspect logs/hub_tray.log for details." : tail,
                    true,
                    "Close"
                );
            }
        }

        private static string ComputeCertSha256Hex(X509Certificate cert)
        {
            using (SHA256 sha = SHA256.Create())
            {
                byte[] hash = sha.ComputeHash(cert.GetRawCertData());
                StringBuilder sb = new StringBuilder(hash.Length * 2);
                foreach (byte b in hash)
                {
                    sb.Append(b.ToString("x2"));
                }
                return sb.ToString();
            }
        }

        private bool ProbeHealth(out string activeModel, out int toolCount)
        {
            activeModel = string.Empty;
            toolCount = 0;
            try
            {
                if (_opts.EnableTls && File.Exists(_caCertPath))
                {
                    X509Certificate2 pinnedCa = new X509Certificate2(_caCertPath);
                    string expectedCaSha256 = ComputeCertSha256Hex(pinnedCa);
                    ServicePointManager.ServerCertificateValidationCallback =
                        delegate(object s, X509Certificate cert, X509Chain chain, SslPolicyErrors errs)
                        {
                            if (errs == SslPolicyErrors.None) return true;
                            if (cert == null) return false;
                            if ((errs & SslPolicyErrors.RemoteCertificateNameMismatch) != 0)
                            {
                                return false;
                            }
                            if ((errs & SslPolicyErrors.RemoteCertificateNotAvailable) != 0)
                            {
                                return false;
                            }
                            using (X509Certificate2 leafCert = new X509Certificate2(cert))
                            using (X509Chain verifyChain = new X509Chain())
                            {
                                verifyChain.ChainPolicy.RevocationMode = X509RevocationMode.NoCheck;
                                verifyChain.ChainPolicy.VerificationFlags = X509VerificationFlags.AllowUnknownCertificateAuthority;
                                verifyChain.ChainPolicy.ExtraStore.Add(pinnedCa);
                                if (!verifyChain.Build(leafCert))
                                {
                                    return false;
                                }
                                foreach (X509ChainStatus status in verifyChain.ChainStatus)
                                {
                                    if (status.Status != X509ChainStatusFlags.NoError &&
                                        status.Status != X509ChainStatusFlags.UntrustedRoot)
                                    {
                                        return false;
                                    }
                                }
                                int count = verifyChain.ChainElements.Count;
                                if (count <= 0) return false;
                                X509Certificate2 rootCert = verifyChain.ChainElements[count - 1].Certificate;
                                return string.Equals(
                                    ComputeCertSha256Hex(rootCert),
                                    expectedCaSha256,
                                    StringComparison.OrdinalIgnoreCase
                                );
                            }
                        };
                }
                HttpWebRequest req = (HttpWebRequest)WebRequest.Create(_healthUrl);
                req.Method = "GET";
                req.Timeout = 1400;
                req.ReadWriteTimeout = 1400;
                using (HttpWebResponse resp = (HttpWebResponse)req.GetResponse())
                using (Stream st = resp.GetResponseStream())
                using (StreamReader sr = new StreamReader(st))
                {
                    string body = sr.ReadToEnd();
                    if ((int)resp.StatusCode == 200 && body.IndexOf("\"status\":\"ok\"", StringComparison.OrdinalIgnoreCase) >= 0)
                    {
                        Match mModel = Regex.Match(body, "\"activeModel\"\\s*:\\s*\"([^\"]+)\"");
                        if (mModel.Success) activeModel = mModel.Groups[1].Value;
                        Match mTools = Regex.Match(body, "\"toolCount\"\\s*:\\s*(\\d+)");
                        if (mTools.Success) int.TryParse(mTools.Groups[1].Value, out toolCount);
                        return true;
                    }
                    // Also handle spaced JSON formatting from FastAPI/uvicorn
                    if ((int)resp.StatusCode == 200 && Regex.IsMatch(body, "\"status\"\\s*:\\s*\"ok\""))
                    {
                        Match mModel = Regex.Match(body, "\"activeModel\"\\s*:\\s*\"([^\"]+)\"");
                        if (mModel.Success) activeModel = mModel.Groups[1].Value;
                        Match mTools = Regex.Match(body, "\"toolCount\"\\s*:\\s*(\\d+)");
                        if (mTools.Success) int.TryParse(mTools.Groups[1].Value, out toolCount);
                        return true;
                    }
                }
            }
            catch { }
            return false;
        }

        private string ReadLogTail()
        {
            string[] candidates = new[]
            {
                Path.Combine(_repoRoot, "logs", "hub_tray.log"),
                Path.Combine(_repoRoot, "logs", "tray_launcher.log")
            };
            foreach (string path in candidates)
            {
                try
                {
                    if (!File.Exists(path)) continue;
                    string[] lines = File.ReadAllLines(path);
                    for (int i = lines.Length - 1; i >= 0; i--)
                    {
                        string trimmed = (lines[i] ?? string.Empty).Trim();
                        if (trimmed.Length > 0)
                        {
                            return trimmed.Length > 150 ? trimmed.Substring(0, 147) + "..." : trimmed;
                        }
                    }
                }
                catch { }
            }
            return string.Empty;
        }

        internal static string ResolveLauncherVersionBadge(string repoRoot)
        {
            try
            {
                string pyproj = Path.Combine(repoRoot, "pyproject.toml");
                if (File.Exists(pyproj))
                {
                    string raw = File.ReadAllText(pyproj, Encoding.UTF8);
                    Match m = Regex.Match(raw, "(?m)^\\s*version\\s*=\\s*\"([^\"]+)\"");
                    if (m.Success)
                    {
                        string ver = m.Groups[1].Value.Trim().TrimStart('v', 'V');
                        if (!string.IsNullOrEmpty(ver))
                        {
                            return "v" + ver;
                        }
                    }
                }
            }
            catch { }
            return "v2.9.0";
        }

        private void OnOpenLogsClick(object sender, EventArgs e)
        {
            string hubLog = Path.Combine(_repoRoot, "logs", "hub_tray.log");
            string trayLog = Path.Combine(_repoRoot, "logs", "tray_launcher.log");
            string target = File.Exists(hubLog) ? hubLog : (File.Exists(trayLog) ? trayLog : Path.Combine(_repoRoot, "logs"));
            try
            {
                if (File.Exists(target))
                {
                    Process.Start(new ProcessStartInfo { FileName = "notepad.exe", Arguments = "\"" + target + "\"", UseShellExecute = true });
                }
                else if (Directory.Exists(target))
                {
                    Process.Start(new ProcessStartInfo { FileName = target, UseShellExecute = true });
                }
            }
            catch { }
        }

        private void OnCancelOrCloseClick(object sender, EventArgs e)
        {
            _cancelled = true;
            Close();
        }
    }
}
