; OMNI-VOICE Windows Setup Installer (Inno Setup 6+)
; Compiles cleanly without administrator privileges and bootstraps uv + Python 3.12 + ONNX voice models.

#ifndef MyAppVersion
  #define MyAppVersion "2.10.0"
#endif
#ifndef StageDir
  #define StageDir "..\portable-stage"
#endif
#ifndef OutputDir
  #define OutputDir "..\dist"
#endif

#define MyAppName "OMNI-VOICE"
#define MyAppPublisher "Mukul Saini"
#define MyAppURL "https://omni-voice-seven.vercel.app"
#define MyAppRepoURL "https://github.com/smukulsaini369090-hub/OMNI-VOICE"
#define MyAppExeName "OMNI-VOICE.exe"

[Setup]
AppId={{9E8B2D4C-4F1A-4A5D-9C8E-7D6F5A4B3C2D}
AppName={#MyAppName}
AppVersion={#MyAppVersion}
AppVerName={#MyAppName} v{#MyAppVersion}
AppPublisher={#MyAppPublisher}
AppPublisherURL={#MyAppURL}
AppSupportURL={#MyAppRepoURL}/issues
AppUpdatesURL={#MyAppRepoURL}/releases
DefaultDirName={localappdata}\OMNI-VOICE
DefaultGroupName={#MyAppName}
DisableProgramGroupPage=yes
DisableDirPage=no
PrivilegesRequired=lowest
RedirectionGuard=no
ArchitecturesAllowed=x64compatible
ArchitecturesInstallIn64BitMode=x64compatible
CloseApplications=yes
RestartApplications=no
LicenseFile={#StageDir}\LICENSE
SetupIconFile={#StageDir}\assets\omni_voice.ico
UninstallDisplayIcon={app}\{#MyAppExeName}
UninstallDisplayName={#MyAppName}
OutputDir={#OutputDir}
OutputBaseFilename=omni-voice-windows-setup-{#MyAppVersion}
Compression=lzma2/max
SolidCompression=yes
WizardStyle=modern

[Languages]
Name: "english"; MessagesFile: "compiler:Default.isl"

[Tasks]
Name: "desktopicon"; Description: "Create a &Desktop shortcut"; GroupDescription: "Additional icons:"
Name: "runbootstrap"; Description: "Install Python 3.12 runtime, voice models, and launch OMNI-VOICE now"; GroupDescription: "Setup actions:"
Name: "autostart"; Description: "Start OMNI-VOICE automatically when signing in to &Windows (System Tray)"; GroupDescription: "Setup actions:"; Flags: unchecked

[Files]
Source: "{#StageDir}\*"; DestDir: "{app}"; Flags: ignoreversion recursesubdirs createallsubdirs

[Icons]
Name: "{autoprograms}\{#MyAppName}\{#MyAppName}"; Filename: "{app}\{#MyAppExeName}"; WorkingDir: "{app}"; IconFilename: "{app}\assets\omni_voice.ico"; Comment: "Launch OMNI-VOICE System Tray & Operator Console"
Name: "{autoprograms}\{#MyAppName}\OMNI-VOICE (Local HTTP - Zero Certs)"; Filename: "{app}\{#MyAppExeName}"; Parameters: "--loopback-only --no-tls"; WorkingDir: "{app}"; IconFilename: "{app}\assets\omni_voice.ico"; Comment: "Launch OMNI-VOICE in local HTTP mode without HTTPS certificates"
Name: "{autoprograms}\{#MyAppName}\Repair or Reinstall Environment"; Filename: "powershell.exe"; Parameters: "-NoProfile -ExecutionPolicy Bypass -File ""{app}\scripts\bootstrap_windows_install.ps1"" -RepoRoot ""{app}"""; WorkingDir: "{app}"; IconFilename: "{app}\assets\omni_voice.ico"
Name: "{autoprograms}\{#MyAppName}\Uninstall {#MyAppName}"; Filename: "{uninstallexe}"
Name: "{autodesktop}\{#MyAppName}"; Filename: "{app}\{#MyAppExeName}"; WorkingDir: "{app}"; IconFilename: "{app}\assets\omni_voice.ico"; Tasks: desktopicon; Comment: "Launch OMNI-VOICE Hands-Free Voice OS Controller"

[Run]
Filename: "powershell.exe"; Parameters: "-NoProfile -ExecutionPolicy Bypass -File ""{app}\scripts\install_windows_task.ps1"" -RepoRoot ""{app}"" -Tray -InstallStartMenu"; WorkingDir: "{app}"; StatusMsg: "Registering OMNI-VOICE Windows startup task..."; Flags: runhidden; Tasks: autostart
Filename: "powershell.exe"; Parameters: "-NoProfile -ExecutionPolicy Bypass -File ""{app}\scripts\bootstrap_windows_install.ps1"" -RepoRoot ""{app}"""; WorkingDir: "{app}"; StatusMsg: "Installing Python 3.12 runtime and ONNX voice models..."; Description: "Complete Python/model setup and launch OMNI-VOICE"; Tasks: runbootstrap; Flags: postinstall waituntilterminated

[UninstallRun]
Filename: "powershell.exe"; Parameters: "-NoProfile -ExecutionPolicy Bypass -File ""{app}\scripts\install_windows_task.ps1"" -Uninstall"; WorkingDir: "{app}"; Flags: runhidden; RunOnceId: "UnregisterOmniVoiceScheduledTask"

[UninstallDelete]
Type: filesandordirs; Name: "{app}\.venv"
Type: filesandordirs; Name: "{app}\models"
Type: filesandordirs; Name: "{app}\logs"
Type: filesandordirs; Name: "{app}\__pycache__"
