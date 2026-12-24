; AZUL installer — build with Inno Setup 6:  ISCC.exe packaging\AZUL.iss
; Expects the PyInstaller one-file build at ..\dist\AZUL.exe (repo root dist/).
; Keep MyAppVersion in sync with pyproject.toml / azul/__init__.py.

#define MyAppName "AZUL"
#define MyAppVersion "1.4.1"
#define MyAppPublisher "AZUL contributors"
#define MyAppExeName "AZUL.exe"

[Setup]
AppId={{A7C3E29F-4D6B-4A1E-9F02-1B5D8C3A74E6}
AppName={#MyAppName}
AppVerName=AZUL
AppVersion={#MyAppVersion}
VersionInfoVersion=1.4.1
VersionInfoCompany=AZUL contributors
VersionInfoDescription=AZUL malware scanner setup
VersionInfoProductName=AZUL
VersionInfoTextVersion=1.4.1
AppPublisher={#MyAppPublisher}
AppPublisherURL=https://github.com/account-IlIl/AZUL
DefaultDirName={autopf}\AZUL
DefaultGroupName=AZUL
DisableProgramGroupPage=yes
PrivilegesRequired=admin
OutputDir=Output
OutputBaseFilename=AZUL-Setup
Compression=lzma2
SolidCompression=yes
WizardStyle=modern
SetupIconFile=azul.ico
UninstallDisplayIcon={app}\{#MyAppExeName}
ArchitecturesAllowed=x64compatible
ArchitecturesInstallIn64BitMode=x64compatible
CloseApplications=force

[Languages]
Name: "english"; MessagesFile: "compiler:Default.isl"

[Tasks]
Name: "desktopicon"; Description: "Create a desktop shortcut"; GroupDescription: "Shortcuts:"

[Files]
Source: "..\dist\AZUL.exe"; DestDir: "{app}"; Flags: ignoreversion
Source: "..\dist\AZUL-CLI.exe"; DestDir: "{app}"; Flags: ignoreversion

[Icons]
Name: "{group}\AZUL"; Filename: "{app}\{#MyAppExeName}"
Name: "{autodesktop}\AZUL"; Filename: "{app}\{#MyAppExeName}"; Tasks: desktopicon

[Run]
Filename: "{sys}\ie4uinit.exe"; Parameters: "-show"; Flags: runhidden; Description: "Refresh icon cache"
Filename: "{app}\{#MyAppExeName}"; Description: "Launch AZUL"; Flags: nowait postinstall skipifsilent

[InstallDelete]
; Clean up the mis-named Start-menu shortcut created by v1.1.0-v1.1.2
; installers (missing DefaultGroupName -> literal "(Default)" folder).
Type: files; Name: "{commonprograms}\(Default)\AZUL.lnk"
Type: dirifempty; Name: "{commonprograms}\(Default)"

[UninstallDelete]
Type: files; Name: "{commonprograms}\(Default)\AZUL.lnk"
Type: dirifempty; Name: "{commonprograms}\(Default)"
