; Candidate only: built separately from the ordinary AdBlock installer.
; Do not publish or invoke via the ordinary per-user updater.
[Setup]
AppId={{8F5A735A-21E0-4FE4-9FA1-89D20DCB9601}
AppName=ADBlock 监听地址恢复服务（测试版）
AppVersion=0.1
AppPublisher=wxcvm
DefaultDirName={autopf}\ADBlockListenerRestore
DisableDirPage=yes
UsePreviousAppDir=no
DisableProgramGroupPage=yes
PrivilegesRequired=admin
ArchitecturesAllowed=x64compatible
ArchitecturesInstallIn64BitMode=x64compatible
OutputDir=dist-service-candidate
OutputBaseFilename=adblock-listener-restore-candidate
Compression=lzma2
SolidCompression=yes
WizardStyle=modern
CloseApplications=no
RestartApplications=no
Uninstallable=yes

[Files]
Source: "listener_restore_service_candidate.exe"; DestDir: "{app}"; DestName: "listener_restore_service.exe"; Flags: ignoreversion
Source: "listener_restore_setup_candidate.exe"; DestDir: "{app}"; DestName: "listener_restore_setup.exe"; Flags: ignoreversion

[Code]
const
  ServiceKey = 'SYSTEM\CurrentControlSet\Services\ADBlockListenerRestore';
var
  PairPage: TInputQueryWizardPage;

function FixedDir(): String;
begin
  Result := ExpandConstant('{autopf}\ADBlockListenerRestore');
end;

function InitializeSetup(): Boolean;
begin
  Result := False;
  if WizardSilent then
    Exit;
  if DirExists(FixedDir()) or RegKeyExists(HKLM64, ServiceKey) then
  begin
    MsgBox('已存在服务或安装目录。测试版不支持覆盖安装，请先正常卸载并确认旧服务已停止。', mbError, MB_OK);
    Exit;
  end;
  Result := True;
end;

procedure InitializeWizard();
begin
  PairPage := CreateInputQueryPage(wpWelcome, '授权监听地址',
    '只恢复明确填写的本地监听地址和端口。',
    '请先退出正在占用这些端口的 ADBlock。地址不启用时填写 -。测试版不从用户配置自动导入。');
  PairPage.Add('IPv4：', False);
  PairPage.Add('IPv6：', False);
  PairPage.Add('HTTP 端口：', False);
  PairPage.Add('HTTPS 端口：', False);
  PairPage.Values[0] := '-';
  PairPage.Values[1] := '-';
  PairPage.Values[2] := '80';
  PairPage.Values[3] := '443';
end;

function LiteralToken(const Value: String; V6: Boolean): Boolean;
var
  I: Integer;
  Allowed: String;
begin
  Result := False;
  if Value = '-' then
  begin
    Result := True;
    Exit;
  end;
  if (Length(Value) = 0) or (Length(Value) > 45) then
    Exit;
  Allowed := '0123456789.';
  if V6 then
    Allowed := '0123456789abcdefABCDEF:';
  for I := 1 to Length(Value) do
    if Pos(Value[I], Allowed) = 0 then
      Exit;
  Result := True;
end;

function ValidPort(const Value: String): Integer;
var
  I: Integer;
begin
  Result := 0;
  if (Length(Value) = 0) or (Length(Value) > 5) then
    Exit;
  for I := 1 to Length(Value) do
    if Pos(Value[I], '0123456789') = 0 then
      Exit;
  Result := StrToIntDef(Value, 0);
  if (Result < 1) or (Result > 65535) or (Result = 8686) then
    Result := 0;
end;

function ValidPair(): Boolean;
var
  H, S: Integer;
begin
  H := ValidPort(PairPage.Values[2]);
  S := ValidPort(PairPage.Values[3]);
  Result := LiteralToken(PairPage.Values[0], False) and
    LiteralToken(PairPage.Values[1], True) and
    ((PairPage.Values[0] <> '-') or (PairPage.Values[1] <> '-')) and
    (H > 0) and (S > 0) and (H <> S);
end;

function NextButtonClick(CurPageID: Integer): Boolean;
begin
  Result := True;
  if CurPageID = PairPage.ID then
  begin
    Result := ValidPair();
    if not Result then
      MsgBox('请输入有效的 IP 字面量及两个不同的端口。', mbError, MB_OK);
  end;
end;

function PrepareToInstall(var NeedsRestart: Boolean): String;
begin
  Result := '';
  if (CompareText(WizardDirValue, FixedDir()) <> 0) or
    DirExists(FixedDir()) or RegKeyExists(HKLM64, ServiceKey) then
    Result := '拒绝非固定目录或覆盖已有服务。'
  else if not ValidPair() then
    Result := '监听配置未通过校验。';
end;

procedure CurStepChanged(CurStep: TSetupStep);
var
  Args: String;
  ResultCode: Integer;
begin
  if CurStep = ssPostInstall then
  begin
    { Tokens have been checked above; the native helper validates the full
      IP semantics and protects the installed file/registry ACLs. }
    Args := '--install ' + PairPage.Values[0] + ' ' + PairPage.Values[1] +
      ' ' + PairPage.Values[2] + ' ' + PairPage.Values[3];
    if not Exec(ExpandConstant('{app}\listener_restore_setup.exe'), Args,
      ExpandConstant('{sys}'), SW_HIDE, ewWaitUntilTerminated, ResultCode) then
      RaiseException('无法启动服务安装工具：' + IntToStr(ResultCode));
    if ResultCode <> 0 then
      RaiseException('服务安装未成功：' + IntToStr(ResultCode) +
        '。请检查服务状态和残留目录，不要将失败视为已启用。');
  end;
end;

function InitializeUninstall(): Boolean;
var
  ResultCode: Integer;
begin
  Result := False;
  if CompareText(ExpandConstant('{app}'), FixedDir()) <> 0 then
    Exit;
  if not Exec(ExpandConstant('{app}\listener_restore_setup.exe'), '--remove',
    ExpandConstant('{sys}'), SW_HIDE, ewWaitUntilTerminated, ResultCode) then
  begin
    MsgBox('无法运行服务卸载工具。保留服务文件。', mbError, MB_OK);
    Exit;
  end;
  if ResultCode <> 0 then
  begin
    MsgBox('服务停止或删除失败，保留文件。错误：' + IntToStr(ResultCode), mbError, MB_OK);
    Exit;
  end;
  Result := True;
end;
