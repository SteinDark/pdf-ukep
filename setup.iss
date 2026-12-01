#ifndef AppVersion
  #error AppVersion is required
#endif
#ifndef AppExe
  #error AppExe is required
#endif
#ifndef SetupOutput
  #error SetupOutput is required
#endif

#ifdef QA
  #define ProgramId "PDF-UKep.QA.5db80537"
  #define InstallFolder "{localappdata}\PDF-UKep-QA-5db80537\App"
  #define DesktopFolder "{localappdata}\PDF-UKep-QA-5db80537\Desktop"
  #define StartFolder "{localappdata}\PDF-UKep-QA-5db80537\Start"
  #define DisplayName "PDF-УКЭП (QA)"
  #define InstallPrivilege "lowest"
#else
  #define ProgramId "SteinDark.PDF-UKep"
  #define InstallFolder "{autopf}\PDF-UKep"
  #define DesktopFolder "{autodesktop}"
  #define StartFolder "{autoprograms}"
  #define DisplayName "PDF-УКЭП"
  #define InstallPrivilege "admin"
#endif

[Setup]
AppId={#ProgramId}
AppName={#DisplayName}
AppVersion={#AppVersion}
AppPublisher=SteinDark
AppPublisherURL=https://github.com/SteinDark/pdf-ukep
AppUpdatesURL=https://github.com/SteinDark/pdf-ukep/releases
DefaultDirName={#InstallFolder}
DisableDirPage=auto
UsePreviousAppDir=yes
AlwaysShowDirOnReadyPage=yes
DisableProgramGroupPage=yes
PrivilegesRequired={#InstallPrivilege}
#ifndef QA
PrivilegesRequiredOverridesAllowed=dialog commandline
UsePreviousPrivileges=yes
#endif
ArchitecturesAllowed=x64compatible
ArchitecturesInstallIn64BitMode=x64compatible
MinVersion=10.0
UninstallDisplayIcon={app}\PDF-UKep.exe
UninstallDisplayName={#DisplayName}
SetupIconFile=pdf-ukep.ico
WizardStyle=modern
Compression=lzma2
SolidCompression=yes
OutputDir={#SetupOutput}
OutputBaseFilename=PDF-UKep-Setup-{#AppVersion}
CloseApplications=yes
RestartApplications=no

[Languages]
Name: "russian"; MessagesFile: "compiler:Languages\Russian.isl"
Name: "english"; MessagesFile: "compiler:Default.isl"

[Files]
Source: "{#AppExe}"; DestDir: "{app}"; DestName: "PDF-UKep.exe"; Flags: ignoreversion
Source: "README-RU.txt"; DestDir: "{app}"; Flags: ignoreversion

[Icons]
Name: "{#DesktopFolder}\PDF-УКЭП"; Filename: "{app}\PDF-UKep.exe"; WorkingDir: "{app}"; IconFilename: "{app}\PDF-UKep.exe"
Name: "{#StartFolder}\PDF-УКЭП"; Filename: "{app}\PDF-UKep.exe"; WorkingDir: "{app}"; IconFilename: "{app}\PDF-UKep.exe"

[Run]
Filename: "{app}\PDF-UKep.exe"; Description: "{cm:LaunchProgram,PDF-УКЭП}"; Flags: nowait postinstall skipifsilent

[Code]
procedure SHChangeNotify(wEventId: Integer; uFlags: Cardinal; pszItem1: String;
  dwItem2: Cardinal);
  external 'SHChangeNotify@shell32.dll stdcall';

procedure RefreshDesktop();
begin
  { SHCNE_UPDATEDIR with SHCNF_PATHW | SHCNF_FLUSHNOWAIT. }
  SHChangeNotify($00001000, $1005, ExpandConstant('{#DesktopFolder}'), 0);
end;

procedure CurStepChanged(CurStep: TSetupStep);
begin
  if CurStep = ssPostInstall then RefreshDesktop();
end;

procedure CurUninstallStepChanged(CurUninstallStep: TUninstallStep);
begin
  if CurUninstallStep = usPostUninstall then RefreshDesktop();
end;

