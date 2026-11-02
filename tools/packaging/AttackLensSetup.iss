; AttackLens Inno Setup Script
; Enterprise Splunk Companion Setup Wizard

#define MyAppName "AttackLens Platform"
#define MyAppVersion "0.4.0"
#define MyAppPublisher "AttackLens Security"
#define MyAppURL "https://github.com/GVN2307/AttackLens"
#define MyAppExeName "AttackLens.exe"
#define SourceDist "..\..\dist\AttackLens"

[Setup]
AppId={{B78E4F2A-8941-4C58-971B-CEB6A78D9051}
AppName={#MyAppName}
AppVersion={#MyAppVersion}
AppPublisher={#MyAppPublisher}
AppPublisherURL={#MyAppURL}
AppSupportURL={#MyAppURL}
AppUpdatesURL={#MyAppURL}
DefaultDirName={autopf}\AttackLens
DefaultGroupName={#MyAppName}
AllowNoIcons=yes
LicenseFile=..\..\LICENSE
OutputDir=..\..\dist
OutputBaseFilename=AttackLens-v0.4.0-Setup
Compression=lzma2/ultra64
SolidCompression=yes
WizardStyle=modern
ArchitecturesInstallIn64BitMode=x64compatible
PrivilegesRequired=admin
UninstallDisplayIcon={app}\{#MyAppExeName}

[Languages]
Name: "english"; MessagesFile: "compiler:Default.isl"

[Tasks]
Name: "desktopicon"; Description: "{cm:CreateDesktopIcon}"; GroupDescription: "{cm:AdditionalIcons}"
Name: "quicklaunchicon"; Description: "Create a Quick Launch icon"; GroupDescription: "{cm:AdditionalIcons}"; Flags: unchecked; OnlyBelowVersion: 6.1; Check: not IsAdminInstallMode
Name: "addtopath"; Description: "Add AttackLens to system PATH environment variable"; GroupDescription: "System Environment:"; Flags: checkedonce

[Files]
; Standalone executable and Python runtime
Source: "{#SourceDist}\{#MyAppExeName}"; DestDir: "{app}"; Flags: ignoreversion
Source: "{#SourceDist}\_internal\*"; DestDir: "{app}\_internal"; Flags: ignoreversion recursesubdirs createallsubdirs
; Configuration and rules (editable by administrator)
Source: "{#SourceDist}\config\*"; DestDir: "{app}\config"; Flags: ignoreversion recursesubdirs createallsubdirs
; Built React dashboard SPA
Source: "{#SourceDist}\frontend\dist\*"; DestDir: "{app}\frontend\dist"; Flags: ignoreversion recursesubdirs createallsubdirs

[Icons]
Name: "{group}\AttackLens Web Dashboard"; Filename: "{app}\{#MyAppExeName}"; Parameters: "serve --port 8087"; Comment: "Launch AttackLens UI Dashboard and API Service"
Name: "{group}\AttackLens Splunk Live Monitor"; Filename: "{app}\{#MyAppExeName}"; Parameters: "splunk"; Comment: "Stream live telemetry from local/remote Splunk instance"
Name: "{group}\AttackLens Live Directory Tailer"; Filename: "{app}\{#MyAppExeName}"; Parameters: "live"; Comment: "Tail active Splunk / Syslog directory in real time"
Name: "{group}\AttackLens Command Prompt"; Filename: "cmd.exe"; Parameters: "/k cd /d ""{app}"""; Comment: "Open shell in AttackLens root"
Name: "{group}\{cm:UninstallProgram,{#MyAppName}}"; Filename: "{uninstallexe}"
Name: "{autodesktop}\AttackLens Platform"; Filename: "{app}\{#MyAppExeName}"; Parameters: "serve --port 8087"; Tasks: desktopicon

[Registry]
Root: HKLM; Subkey: "SYSTEM\CurrentControlSet\Control\Session Manager\Environment"; \
    ValueType: expandsz; ValueName: "Path"; ValueData: "{olddata};{app}"; \
    Check: NeedsAddPath(ExpandConstant('{app}')); Tasks: addtopath

Root: HKLM; Subkey: "Software\AttackLens"; \
    ValueType: string; ValueName: "InstallDir"; ValueData: "{app}"; Flags: uninsdeletekey
Root: HKLM; Subkey: "Software\AttackLens"; \
    ValueType: string; ValueName: "Version"; ValueData: "{#MyAppVersion}"

[Run]
Filename: "{app}\{#MyAppExeName}"; Parameters: "serve --port 8087"; Description: "Launch AttackLens Web Dashboard (http://localhost:8087)"; Flags: nowait postinstall skipifsilent

[Code]
var
  SplunkConfigPage: TInputQueryWizardPage;

procedure InitializeWizard;
begin
  // Create Splunk Companion custom configuration dialog page
  SplunkConfigPage := CreateInputQueryPage(
    wpSelectDir,
    'Splunk Companion Configuration',
    'Configure how AttackLens integrates with your Splunk deployment.',
    'AttackLens operates alongside Splunk Universal Forwarders and Enterprise Indexers. ' +
    'Specify your Splunk REST endpoint and watch directory below (or leave defaults):'
  );

  SplunkConfigPage.Add('Splunk Management REST URL (port 8089):', False);
  SplunkConfigPage.Values[0] := 'https://localhost:8089';

  SplunkConfigPage.Add('Splunk Authentication Token (Bearer/Session Key):', False);
  SplunkConfigPage.Values[1] := 'SPLUNK_API_BEARER_TOKEN';

  SplunkConfigPage.Add('Splunk Live Spool / Log Directory:', False);
  SplunkConfigPage.Values[2] := 'C:\Program Files\Splunk\var\log\splunk';

  SplunkConfigPage.Add('AttackLens Web Dashboard Port (default: 8087):', False);
  SplunkConfigPage.Values[3] := '8087';
end;

procedure CurStepChanged(CurStep: TSetupStep);
var
  ConfigFile: string;
  JsonContent: string;
begin
  if CurStep = ssPostInstall then
  begin
    // Generate companion configuration JSON based on user inputs
    ConfigFile := ExpandConstant('{app}\config\splunk_companion.json');
    JsonContent := 
      '{' + #13#10 +
      '  "splunk_url": "' + SplunkConfigPage.Values[0] + '",' + #13#10 +
      '  "splunk_token": "' + SplunkConfigPage.Values[1] + '",' + #13#10 +
      '  "splunk_watch_dir": "' + SplunkConfigPage.Values[2] + '",' + #13#10 +
      '  "dashboard_port": ' + SplunkConfigPage.Values[3] + #13#10 +
      '}' + #13#10;
    SaveStringToFile(ConfigFile, JsonContent, False);
  end;
end;

function NeedsAddPath(Param: string): boolean;
var
  OrigPath: string;
begin
  if not RegQueryStringValue(HKEY_LOCAL_MACHINE,
    'SYSTEM\CurrentControlSet\Control\Session Manager\Environment',
    'Path', OrigPath)
  then begin
    Result := True;
    exit;
  end;
  Result := Pos(';' + Param + ';', ';' + OrigPath + ';') = 0;
end;
