#define MyAppName "Gold Scalper AI Connector"
#define MyAppVersion "5.7.0"
#define MyAppPublisher "Gold Scalper AI"
#define MyAppExeName "GoldScalperAI_CONNECTOR.exe"

[Setup]
AppId={{9D1E8F52-1A9C-4C51-9E74-0A8D7E2C5731}
AppName={#MyAppName}
AppVersion={#MyAppVersion}
AppPublisher={#MyAppPublisher}

DefaultDirName={autopf}\Gold Scalper AI Connector
DefaultGroupName=Gold Scalper AI

OutputDir=dist\installer
OutputBaseFilename=GoldScalperAI-Worker-Setup

ArchitecturesAllowed=x64
ArchitecturesInstallIn64BitMode=x64

PrivilegesRequired=admin

UninstallDisplayName={#MyAppName}
UninstallDisplayIcon={app}\{#MyAppExeName}

Compression=lzma2
SolidCompression=yes
WizardStyle=modern

CloseApplications=yes
RestartApplications=no

[Languages]
Name: "english"; MessagesFile: "compiler:Default.isl"

[Tasks]
Name: "desktopicon"; \
    Description: "Create a desktop shortcut"; \
    GroupDescription: "Additional shortcuts:"; \
    Flags: unchecked

[Files]
Source: "dist\GoldScalperAI_CONNECTOR.exe"; \
    DestDir: "{app}"; \
    Flags: ignoreversion

[Icons]
Name: "{group}\Gold Scalper AI Connector"; \
    Filename: "{app}\{#MyAppExeName}"

Name: "{autodesktop}\Gold Scalper AI Connector"; \
    Filename: "{app}\{#MyAppExeName}"; \
    Tasks: desktopicon

[Run]
Filename: "{app}\{#MyAppExeName}"; \
    Description: "Start Gold Scalper AI Connector"; \
    Flags: postinstall nowait skipifsilent
