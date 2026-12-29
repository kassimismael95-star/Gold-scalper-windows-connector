#define AppName "Gold Scalper AI Connector"
#define AppVersion "5.40.63"
#define AppPublisher "Gold Scalper AI"
#define AppExe "GoldScalperAI_Connector.exe"

[Setup]
AppId={{9C02A7D1-7D4C-4D7A-9A8B-5B37E9C1A510}
AppName={#AppName}
AppVersion={#AppVersion}
AppPublisher={#AppPublisher}
DefaultDirName={localappdata}\Programs\Gold Scalper AI Connector
DefaultGroupName=Gold Scalper AI Connector
OutputDir=installer-output
OutputBaseFilename=GoldScalperAI_Connector_Setup_{#AppVersion}
SetupIconFile=GoldScalperAI.ico
UninstallDisplayIcon={app}\{#AppExe}
ArchitecturesAllowed=x64
ArchitecturesInstallIn64BitMode=x64
PrivilegesRequired=lowest
Compression=lzma2
SolidCompression=yes
WizardStyle=modern
DisableProgramGroupPage=no
CloseApplications=yes
RestartApplications=no

[Files]
Source: "dist\GoldScalperAI_Connector\*"; DestDir: "{app}"; Flags: ignoreversion recursesubdirs createallsubdirs
Source: "GoldScalperAI.ico"; DestDir: "{app}"; Flags: ignoreversion

[Icons]
Name: "{group}\Gold Scalper AI Connector"; Filename: "{app}\{#AppExe}"; Parameters: "desktop"; WorkingDir: "{app}"; IconFilename: "{app}\GoldScalperAI.ico"
Name: "{autodesktop}\Gold Scalper AI Connector"; Filename: "{app}\{#AppExe}"; Parameters: "desktop"; WorkingDir: "{app}"; IconFilename: "{app}\GoldScalperAI.ico"; Tasks: desktopicon

[Tasks]
Name: "desktopicon"; Description: "Create a desktop shortcut"; GroupDescription: "Additional shortcuts:"; Flags: unchecked

[Run]
; Register automatic logon startup even for silent installs. The connector uses
; Task Scheduler with an interactive, least-privilege token for MT5 compatibility.
Filename: "{app}\{#AppExe}"; Parameters: "install-startup"; Flags: runhidden nowait
; Launch the tray application only for interactive installs.
Filename: "{app}\{#AppExe}"; Parameters: "desktop"; Description: "Launch Gold Scalper AI Connector"; Flags: postinstall nowait skipifsilent

[UninstallRun]
Filename: "{app}\{#AppExe}"; Parameters: "uninstall-startup"; Flags: runhidden; RunOnceId: "RemoveGoldScalperAIStartup"
