; Inno Setup script for the ADBlock Windows web server.
; Build: iscc.exe installer.iss   (output: dist-installer\adblock-webserver-setup.exe)
[Setup]
; Stable identity so an upgrade replaces the previous install (and keeps its
; folder as the default) instead of installing side by side.
AppId={{8F2A61D4-6C0B-4B3E-9E77-ADB10C1A5F27}
AppName=ADBlock 拦截服务器
AppVersion=1.96
AppPublisher=wxcvm
DefaultDirName={code:PreferredInstallDir}
DefaultGroupName=ADBlock
DisableProgramGroupPage=yes
; Never skip the destination page: on an upgrade Inno hides it, so the folder
; could not be changed (only /VERYSILENT skips it now).
DisableDirPage=no
UsePreviousAppDir=yes
#ifdef UnifiedRestoreBundle
#ifndef UnifiedRestorePayloadSha256
#error UnifiedRestoreBundle requires a verified payload SHA-256
#endif
OutputDir=dist-unified-candidate
OutputBaseFilename=adblock-unified-candidate
#else
OutputDir=dist-installer
OutputBaseFilename=adblock-webserver-setup
#endif
Compression=lzma2
SolidCompression=yes
ArchitecturesAllowed=x64compatible
ArchitecturesInstallIn64BitMode=x64compatible
PrivilegesRequired=lowest
PrivilegesRequiredOverridesAllowed=dialog commandline
WizardStyle=modern
; A running webserver.exe would lock its files: let Inno close files belonging
; to THIS installation; never kill other installations merely by process name.
CloseApplications=force
RestartApplications=no

[Languages]
Name: "chinese"; MessagesFile: "compiler:Default.isl"

[Tasks]
Name: "desktopicon"; Description: "创建桌面快捷方式"; GroupDescription: "附加任务:"
Name: "autostart"; Description: "开机自动启动"; GroupDescription: "附加任务:"; Flags: unchecked

#ifdef UnifiedRestoreBundle
Name: "restoreexport"; Description: "另存恢复服务安装器（手动确认授权，不自动运行）"; GroupDescription: "附加任务:"; Flags: unchecked; Check: OfferRestoreExport
#endif

[Files]
#ifdef UnifiedRestoreBundle
Source: "dist-service-candidate\adblock-listener-restore-candidate.exe"; Flags: dontcopy
#endif
; Program files are always replaced, but the resources folder is USER DATA:
; it holds the CA (.crt/.key), statistics (*.dat), the exported rule files
; (blocklist.txt / cosmetic.css), allowlist.txt, webserver.ini side files and
; any custom block image. Never overwrite those on an upgrade
; (onlyifdoesntexist), so updating keeps the certificate and the statistics.
Source: "dist\*"; DestDir: "{app}"; Excludes: "resources\*,\webserver.ini,\webserver.ini.*.tmp"; Flags: recursesubdirs createallsubdirs ignoreversion
Source: "dist\resources\*"; DestDir: "{app}\resources"; Excludes: "localhost-2410.*,localhost-leaf.*,*.dat,stats.json,update_cache.json,control_token.txt,ca_rotation.json,webserver.log,webserver.log.1,crash.log,allowlist.txt,blocklist.txt,cosmetic.css"; Flags: recursesubdirs createallsubdirs onlyifdoesntexist

[Icons]
Name: "{group}\ADBlock 仪表盘"; Filename: "{app}\webserver.exe"; Parameters: "--resources ""{app}\resources"""; WorkingDir: "{app}"
Name: "{group}\卸载 ADBlock"; Filename: "{uninstallexe}"
Name: "{autodesktop}\ADBlock"; Filename: "{app}\webserver.exe"; Parameters: "--resources ""{app}\resources"""; WorkingDir: "{app}"; Tasks: desktopicon


[Run]
; Register autostart through the application's own HKCU Run key. A Startup
; folder shortcut (as before) plus that Run key meant TWO autostart entries and
; therefore two server processes after logon.
Filename: "{app}\webserver.exe"; Parameters: "--install-autostart"; Tasks: autostart; Flags: runhidden skipifsilent
Filename: "{app}\webserver.exe"; Parameters: "--resources ""{app}\resources"""; WorkingDir: "{app}"; Description: "安装完成后启动 ADBlock"; Flags: postinstall nowait skipifsilent
; The in-app updater installs with /VERYSILENT. Every entry above is skipped in
; that mode (skipifsilent) and RestartApplications=no keeps Inno from bringing
; the server back either, so the update killed the running dashboard and left
; nothing behind - it looked like "更新失败". Start it again for the silent path.
Filename: "{app}\webserver.exe"; Parameters: "--resources ""{app}\resources"""; WorkingDir: "{app}"; Flags: nowait; Check: WizardSilent

[UninstallRun]
Filename: "{app}\webserver.exe"; Parameters: "--uninstall-autostart"; Flags: runhidden skipifdoesntexist

[Code]
function PreferredInstallDir(Param: String): String;
begin
  { Preserve Inno's UsePreviousAppDir on upgrades. For a fresh install,
    prefer D: only if it actually exists, otherwise use a user-writable C: path. }
  if DirExists('D:\') then
    Result := 'D:\ADBlock'
  else
    Result := ExpandConstant('{localappdata}\Programs\ADBlock');
end;

function InitializeSetup(): Boolean;
var
  ResultCode: Integer;
  Pid: String;
begin
  { Only stop the instance the updater pointed at (/PID=...), so a server
    running from a different folder or user session is never killed. Manual
    installs use Inno Restart Manager instead of killing processes by filename. }
  Pid := ExpandConstant('{param:PID|}');
  if Pid <> '' then
    Exec('taskkill.exe', '/F /PID ' + Pid, '', SW_HIDE, ewWaitUntilTerminated, ResultCode);
  { Do not kill unrelated webserver.exe processes. Inno CloseApplications handles
    only locked files in the selected upgrade destination. }
  Result := True;
end;


#ifdef UnifiedRestoreBundle
{ A development-only single-download bundle. Export is not execution.
  The existing normal and silent upgrade paths remain unchanged. }
function OfferRestoreExport(): Boolean;
begin
  Result := not WizardSilent and
    not RegKeyExists(HKLM64, 'SYSTEM\CurrentControlSet\Services\ADBlockListenerRestore');
end;

procedure CurStepChanged(CurStep: TSetupStep);
var
  Target, Payload: String;
begin
  if CurStep <> ssPostInstall then
    Exit;
  if WizardSilent then
    Exit;
  if not OfferRestoreExport() then
    Exit;
  if not WizardIsTaskSelected('restoreexport') then
    Exit;
  Target := 'adblock-listener-restore-candidate.exe';
  if not GetSaveFileName('另存恢复服务安装器', Target,
    ExpandConstant('{userdocs}'), 'EXE (*.exe)|*.exe', 'exe') then
    Exit;
  try
    ExtractTemporaryFile('adblock-listener-restore-candidate.exe');
    Payload := ExpandConstant('{tmp}\adblock-listener-restore-candidate.exe');
    if CompareText(GetSHA256OfFile(Payload), '{#UnifiedRestorePayloadSha256}') <> 0 then
      RaiseException('内置服务组件校验失败。');
    if not FileCopy(Payload, Target, True) then
      RaiseException('无法保存服务安装器（不会覆盖已有文件）。');
    if CompareText(GetSHA256OfFile(Target), '{#UnifiedRestorePayloadSha256}') <> 0 then
      RaiseException('已保存文件校验失败，请勿运行。');
    MsgBox('服务安装器已另存，尚未安装或授权。请核对可信发布者签名后，手动打开并确认授权。', mbInformation, MB_OK);
  except
    Log('Optional service payload export did not complete.');
    MsgBox('普通 ADBlock 升级已完成，但服务安装器另存未完成。请勿运行未通过校验的文件。', mbError, MB_OK);
  end;
end;
#endif
