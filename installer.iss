; Inno Setup script for a classic installer (requires Inno Setup 6 + bundled portable build).
; Build:  iscc installer.iss  (after tools\build_portable.ps1 produced dist\ClearSource-portable)
#define AppName "清源 ClearSource"
#define AppVersion "1.4.0"
#define AppExe "cs.cmd"

[Setup]
AppId={{7D3B9E0A-5C6F-4B2E-9A1E-CLEARSOURCE1}
AppName={#AppName}
AppVersion={#AppVersion}
AppPublisher=ClearSource Project
DefaultDirName={autopf}\ClearSource
DefaultGroupName={#AppName}
DisableProgramGroupPage=yes
OutputDir=dist
OutputBaseFilename=ClearSource-Setup-{#AppVersion}
Compression=lzma2
SolidCompression=yes
ArchitecturesInstallIn64BitMode=x64compatible
PrivilegesRequired=lowest
PrivilegesRequiredOverridesAllowed=dialog
UninstallDisplayIcon={app}\ClearSource\clearsource\__init__.py
WizardStyle=modern

[Languages]
Name: "chinesesimplified"; MessagesFile: "compiler:Languages\ChineseSimplified.isl"

[Files]
Source: "dist\ClearSource-portable\*"; DestDir: "{app}"; Flags: recursesubdirs createallsubdirs

[Icons]
Name: "{group}\清源 体检"; Filename: "{cmd}"; Parameters: "/k ""{app}\cs.cmd doctor --no-disk"""; WorkingDir: "{app}"
Name: "{group}\清源 自检"; Filename: "{cmd}"; Parameters: "/k ""{app}\cs.cmd selfcheck --verbose"""; WorkingDir: "{app}"
Name: "{group}\卸载 清源"; Filename: "{uninstallexe}"

[Run]
Filename: "{cmd}"; Parameters: "/k ""{app}\cs.cmd selfcheck"""; Description: "运行自检"; Flags: postinstall nowait skipifsilent

[UninstallDelete]
; Keep %LOCALAPPDATA%\ClearSource (vault + reports) on purpose: it holds rollback data.
