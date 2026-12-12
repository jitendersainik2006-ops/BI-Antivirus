; BI Antivirus Enterprise - Standalone Windows installer
; Built with Inno Setup 7; Python 3.12 runtime and required packages are bundled.

#define MyAppName "BI Antivirus Enterprise"
#define MyAppVersion "2.7.5"
#define MyAppPublisher "Black Intel Cyber Defense Platform"
#define MyAppURL "https://github.com/jitendersainik2006-ops/BI-Antivirus"
#define SourceDir "D:\BI-Antivirus"
#define RuntimeDir "D:\BI-Antivirus\build\standalone_setup_runtime_final"

[Setup]
AppId={{C27E4B25-F79B-4B7C-A5D8-31688B7F5389}
AppName={#MyAppName}
AppVersion={#MyAppVersion}
AppPublisher={#MyAppPublisher}
AppPublisherURL={#MyAppURL}
AppSupportURL={#MyAppURL}
AppUpdatesURL={#MyAppURL}
DefaultDirName={localappdata}\Programs\Black Intel\BI Antivirus
DefaultGroupName={#MyAppName}
AllowNoIcons=yes
OutputDir={#SourceDir}\build\standalone_setup_output_v2.7.5
OutputBaseFilename=BI_Antivirus_Windows_v2.7.5_Standalone_Setup
SetupIconFile={#SourceDir}\bi_antivirus\resources\bi_antivirus.ico
UninstallDisplayIcon={app}\bi_antivirus\resources\bi_antivirus.ico
Compression=lzma2/max
SolidCompression=yes
WizardStyle=modern
WizardSizePercent=100
PrivilegesRequired=lowest
ArchitecturesAllowed=x64compatible
ArchitecturesInstallIn64BitMode=x64
VersionInfoVersion={#MyAppVersion}.0
VersionInfoCompany={#MyAppPublisher}
VersionInfoDescription=BI Antivirus Enterprise Endpoint Protection
VersionInfoCopyright=Copyright (C) 2026 Black Intel Cyber Defense
VersionInfoProductName={#MyAppName}
VersionInfoProductVersion={#MyAppVersion}

[Languages]
Name: "english"; MessagesFile: "compiler:Default.isl"

[Tasks]
Name: "desktopicon"; Description: "{cm:CreateDesktopIcon}"; GroupDescription: "{cm:AdditionalIcons}"; Flags: checkedonce

[Files]
; App entry points and user-facing documentation
Source: "{#SourceDir}\main.py"; DestDir: "{app}"; Flags: ignoreversion
Source: "{#SourceDir}\Launch_BIAntivirus.bat"; DestDir: "{app}"; Flags: ignoreversion
Source: "{#SourceDir}\Launch_BIAntivirus.vbs"; DestDir: "{app}"; Flags: ignoreversion
Source: "{#SourceDir}\run_gui.bat"; DestDir: "{app}"; Flags: ignoreversion
Source: "{#SourceDir}\run_cli.bat"; DestDir: "{app}"; Flags: ignoreversion
Source: "{#SourceDir}\README.md"; DestDir: "{app}"; Flags: ignoreversion
Source: "{#SourceDir}\docs\WINDOWS_SETUP.md"; DestDir: "{app}\docs"; Flags: ignoreversion

; Core application, assets, and shared project data. Omit tests, secrets, caches, and user settings.
Source: "{#SourceDir}\bi_antivirus\*"; DestDir: "{app}\bi_antivirus"; Flags: ignoreversion recursesubdirs createallsubdirs; Excludes: "*.pyc,__pycache__,tests,tests\*,*.env,*.key,*.pem,*.jks"
Source: "{#SourceDir}\shared\*"; DestDir: "{app}\shared"; Flags: ignoreversion recursesubdirs createallsubdirs; Excludes: "*.pyc,__pycache__"
Source: "{#SourceDir}\integrations\templates\*"; DestDir: "{app}\integrations\templates"; Flags: ignoreversion recursesubdirs createallsubdirs; Excludes: "*.pyc,__pycache__"
Source: "{#SourceDir}\data\signatures.db"; DestDir: "{app}\data"; Flags: ignoreversion onlyifdoesntexist uninsneveruninstall

; Isolated Python 3.12 runtime (stdlib, Tcl/Tk, native DLLs, psutil and cryptography stack)
Source: "{#RuntimeDir}\*"; DestDir: "{app}\python_runtime"; Flags: ignoreversion recursesubdirs createallsubdirs; Excludes: "*.pyc,__pycache__,test,tests,*.log,*.tmp"

[Dirs]
Name: "{app}\data"; Flags: uninsneveruninstall
Name: "{app}\data\quarantine"; Flags: uninsneveruninstall
Name: "{app}\data\backups"; Flags: uninsneveruninstall
Name: "{app}\data\logs"; Flags: uninsneveruninstall
Name: "{app}\logs"; Flags: uninsneveruninstall

[Icons]
Name: "{group}\{#MyAppName}"; Filename: "wscript.exe"; Parameters: """{app}\Launch_BIAntivirus.vbs"""; WorkingDir: "{app}"; IconFilename: "{app}\bi_antivirus\resources\bi_antivirus.ico"; Comment: "Launch BI Antivirus"
Name: "{group}\BI Antivirus Dashboard (GUI)"; Filename: "{app}\run_gui.bat"; WorkingDir: "{app}"; IconFilename: "{app}\bi_antivirus\resources\bi_antivirus.ico"; Comment: "Launch BI Antivirus dashboard"
Name: "{group}\Uninstall {#MyAppName}"; Filename: "{uninstallexe}"; IconFilename: "{app}\bi_antivirus\resources\bi_antivirus.ico"
Name: "{autodesktop}\{#MyAppName}"; Filename: "wscript.exe"; Parameters: """{app}\Launch_BIAntivirus.vbs"""; WorkingDir: "{app}"; IconFilename: "{app}\bi_antivirus\resources\bi_antivirus.ico"; Tasks: desktopicon; Comment: "Launch BI Antivirus"

[Run]
Filename: "wscript.exe"; Parameters: """{app}\Launch_BIAntivirus.vbs"""; Description: "{cm:LaunchProgram,{#StringChange(MyAppName, '&', '&&')}}"; Flags: postinstall nowait skipifsilent

[Code]
procedure CurUninstallStepChanged(CurUninstallStep: TUninstallStep);
var
  QuarantineDir: String;
  Preserve: Boolean;
begin
  if CurUninstallStep = usUninstall then
  begin
    QuarantineDir := ExpandConstant('{app}\data\quarantine');
    if DirExists(QuarantineDir) then
    begin
      Preserve := True;
      if not UninstallSilent then
        Preserve := (MsgBox('Do you want to retain the quarantined files?' + #13#10#13#10 +
                            'Choosing No permanently deletes the quarantine data.',
                            mbConfirmation, MB_YESNO) = IDYES);
      if not Preserve then
        DelTree(QuarantineDir, True, True, True);
    end;
  end;
end;
