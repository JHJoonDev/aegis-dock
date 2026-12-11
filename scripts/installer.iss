; Compile through build-installer.ps1; PackageDir contains only validated ZIP files.
#ifndef PackageDir
  #error PackageDir must point to the validated package directory
#endif
#ifndef AppVersion
  #define AppVersion "0.2.0"
#endif
#ifndef AppName
  #define AppName "AegisDock"
#endif
#ifndef AppGuid
  #define AppGuid "D4F8E2A1-7B93-4C5E-A812-9F3E6B4C2D71"
#endif
#ifndef OutputDir
  #define OutputDir "..\dist"
#endif
#ifndef OutputBaseName
  #define OutputBaseName "AegisDock-" + AppVersion + "-Setup"
#endif

[Setup]
AppId=AegisDock.{#AppGuid}
AppName={#AppName}
AppVersion={#AppVersion}
AppPublisher=AegisDock
DefaultDirName={localappdata}\Programs\{#AppName}
DefaultGroupName={#AppName}
PrivilegesRequired=lowest
ArchitecturesAllowed=x64compatible
ArchitecturesInstallIn64BitMode=x64compatible
MinVersion=10.0.22000
OutputDir={#OutputDir}
OutputBaseFilename={#OutputBaseName}
SetupIconFile=..\assets\brand\aegis-dock.ico
UninstallDisplayIcon={app}\aegis-dock.ico
Compression=lzma2
SolidCompression=yes
WizardStyle=modern
DisableProgramGroupPage=yes
LicenseFile={#PackageDir}\LICENSE.txt
CloseApplications=yes
RestartApplications=yes
Uninstallable=yes
ChangesEnvironment=no

[Languages]
Name: "english"; MessagesFile: "compiler:Default.isl"
#if FileExists(AddBackslash(CompilerPath) + "Languages\Korean.isl")
Name: "korean"; MessagesFile: "compiler:Languages\Korean.isl"
#endif

[CustomMessages]
english.DesktopTask=Create a desktop shortcut
english.StartupTask=Start %1 when I sign in to Windows
english.SettingsShortcut=%1 Settings
english.LaunchApp=Launch %1
english.WebViewRequired=The settings window requires Microsoft Edge WebView2 Runtime. Install it from https://developer.microsoft.com/microsoft-edge/webview2/ before using Settings. Continue installing %1?
korean.DesktopTask=바탕 화면 바로 가기 만들기
korean.StartupTask=Windows 로그인 시 %1 자동 실행
korean.SettingsShortcut=%1 설정
korean.LaunchApp=%1 실행
korean.WebViewRequired=설정 창에 Microsoft Edge WebView2 Runtime이 필요합니다. 설정을 사용하기 전에 https://developer.microsoft.com/microsoft-edge/webview2/ 에서 설치하세요. %1 설치를 계속하시겠습니까?

[Tasks]
Name: "desktopicon"; Description: "{cm:DesktopTask}"; Flags: unchecked
Name: "startup"; Description: "{cm:StartupTask,{#AppName}}"; Flags: unchecked

[Files]
Source: "{#PackageDir}\*"; DestDir: "{app}"; Flags: ignoreversion recursesubdirs createallsubdirs
Source: "..\assets\brand\aegis-dock.ico"; DestDir: "{app}"; Flags: ignoreversion

[Icons]
Name: "{userprograms}\{#AppName}\{#AppName}"; Filename: "{app}\aegis-dock.exe"; Parameters: "--config ""{userappdata}\{#AppName}\config.toml"""; WorkingDir: "{app}"; IconFilename: "{app}\aegis-dock.ico"
Name: "{userprograms}\{#AppName}\{cm:SettingsShortcut,{#AppName}}"; Filename: "{app}\aegis-dock-settings.exe"; Parameters: "--config ""{userappdata}\{#AppName}\config.toml"""; WorkingDir: "{app}"; IconFilename: "{app}\aegis-dock.ico"
Name: "{userprograms}\{#AppName}\{cm:UninstallProgram,{#AppName}}"; Filename: "{uninstallexe}"
Name: "{userdesktop}\{#AppName}"; Filename: "{app}\aegis-dock.exe"; Parameters: "--config ""{userappdata}\{#AppName}\config.toml"""; WorkingDir: "{app}"; IconFilename: "{app}\aegis-dock.ico"; Tasks: desktopicon

[Run]
Filename: "{app}\aegis-dock.exe"; Parameters: "--config ""{userappdata}\{#AppName}\config.toml"""; Description: "{cm:LaunchApp,{#AppName}}"; Flags: nowait postinstall skipifsilent
Filename: "{app}\aegis-dock.exe"; Parameters: "--config ""{userappdata}\{#AppName}\config.toml"""; Flags: nowait skipifnotsilent shellexec; Check: ShouldLaunchAfterSilentInstall

[Code]
const
  RunKey = 'Software\Microsoft\Windows\CurrentVersion\Run';
  WebViewKey = 'Software\Microsoft\EdgeUpdate\Clients\{F3017226-FE2A-4295-8BDF-00C3A9A7E4C5}';

var
  InitialStartupExists: Boolean;
  InitialStartupCommand: String;
  StartupDefaultApplied: Boolean;

function StartupCommand: String;
begin
  Result := '"' + ExpandConstant('{app}\aegis-dock.exe') + '" --config "' +
    ExpandConstant('{userappdata}\{#AppName}\config.toml') + '"';
end;

function RuntimeInRegistry(Root: Integer): Boolean;
var
  Version: String;
begin
  Result := RegQueryStringValue(Root, WebViewKey, 'pv', Version) and
    (Version <> '') and (Version <> '0.0.0.0');
end;

function InitializeSetup: Boolean;
begin
  Result := True;
  if not (RuntimeInRegistry(HKCU32) or RuntimeInRegistry(HKCU64) or
    RuntimeInRegistry(HKLM32) or RuntimeInRegistry(HKLM64)) then
  begin
    Log('WebView2 Runtime not detected; Settings requires the official runtime.');
    Result := SuppressibleMsgBox(ExpandConstant('{cm:WebViewRequired,{#AppName}}'),
      mbConfirmation, MB_YESNO, IDYES) = IDYES;
  end;
end;

procedure InitializeWizard;
begin
  { Preserve startup on upgrades, including values created by Settings. }
  InitialStartupExists := RegQueryStringValue(HKCU, RunKey, '{#AppName}',
    InitialStartupCommand);
end;

function ShouldLaunchAfterSilentInstall: Boolean;
var
  Index: Integer;
  Argument: String;
begin
  Result := True;
  if CompareText(Copy('{#AppName}', 1, 22), 'AegisDockInstallerTest') = 0 then
  begin
    Result := False;
    Exit;
  end;
  for Index := 1 to ParamCount do
  begin
    Argument := Lowercase(ParamStr(Index));
    if (Argument = '/nolaunch') or (Argument = '/norestart') then
    begin
      Result := False;
      Exit;
    end;
  end;
end;

function HasStartupTaskOverride: Boolean;
var
  Index: Integer;
  Argument, Tasks: String;
begin
  Result := False;
  for Index := 1 to ParamCount do
  begin
    Argument := Lowercase(ParamStr(Index));
    { /TASKS replaces all defaults; /MERGETASKS only overrides named tasks. }
    if (Pos('/tasks=', Argument) = 1) or (Pos('/loadinf=', Argument) = 1) then
    begin
      Result := True;
      Exit;
    end;
    if Pos('/mergetasks=', Argument) = 1 then
    begin
      Tasks := Copy(Argument, Length('/mergetasks=') + 1, Length(Argument));
      StringChangeEx(Tasks, '"', '', True);
      StringChangeEx(Tasks, ' ', '', True);
      Tasks := ',' + Tasks + ',';
      if (Pos(',startup,', Tasks) > 0) or (Pos(',!startup,', Tasks) > 0) or
        (Pos(',*startup,', Tasks) > 0) then
      begin
        Result := True;
        Exit;
      end;
    end;
  end;
end;

procedure ApplyStartupDefault;
begin
  if StartupDefaultApplied then
    Exit;
  StartupDefaultApplied := True;
  if not HasStartupTaskOverride then
  begin
    if InitialStartupExists then
      WizardSelectTasks('startup')
    else
      WizardSelectTasks('!startup');
  end;
end;

procedure CurPageChanged(CurPageID: Integer);
begin
  { Task defaults are populated after InitializeWizard. Apply once so returning
    to the page never overwrites a user's checkbox choice. }
  if CurPageID = wpSelectTasks then
    ApplyStartupDefault;
end;

procedure CurStepChanged(CurStep: TSetupStep);
var
  Command: String;
begin
  { Fallback for silent/skipped task pages, before any installation actions. }
  if CurStep = ssInstall then
    ApplyStartupDefault;
  if CurStep = ssPostInstall then
  begin
    if WizardIsTaskSelected('startup') then
    begin
      if not RegWriteStringValue(HKCU, RunKey, '{#AppName}', StartupCommand) then
        RaiseException('Unable to save the Windows startup setting.');
    end
    else if RegQueryStringValue(HKCU, RunKey, '{#AppName}', Command) and
      ((CompareText(Command, StartupCommand) = 0) or
       (InitialStartupExists and (Command = InitialStartupCommand))) then
      { Also remove the unchanged old path when startup is unchecked on relocation. }
      RegDeleteValue(HKCU, RunKey, '{#AppName}');
  end;
end;

procedure CurUninstallStepChanged(CurUninstallStep: TUninstallStep);
var
  Command: String;
begin
  { Never delete another installation's startup entry or any AppData config. }
  if (CurUninstallStep = usUninstall) and
    RegQueryStringValue(HKCU, RunKey, '{#AppName}', Command) and
    (CompareText(Command, StartupCommand) = 0) then
    RegDeleteValue(HKCU, RunKey, '{#AppName}');
end;
