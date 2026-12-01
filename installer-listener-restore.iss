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
#ifdef ListenerRestoreCIFixture
OutputBaseFilename=adblock-listener-restore-ci-fixture
#else
OutputBaseFilename=adblock-listener-restore-candidate
#endif
Compression=lzma2
SolidCompression=yes
WizardStyle=modern
CloseApplications=no
RestartApplications=no
Uninstallable=yes

[Files]
Source: "listener_restore_install_acl_candidate.exe"; DestName: "listener_restore_install_acl.exe"; Flags: dontcopy
Source: "listener_restore_service_candidate.exe"; DestDir: "{app}"; DestName: "listener_restore_service.exe"; Flags: ignoreversion
Source: "listener_restore_setup_candidate.exe"; DestDir: "{app}"; DestName: "listener_restore_setup.exe"; Flags: ignoreversion

[UninstallDelete]
Type: dirifempty; Name: "{app}"

[Code]
const
  ServiceKey = 'SYSTEM\CurrentControlSet\Services\ADBlockListenerRestore';
var
  ImportPage, PairPage: TInputQueryWizardPage;
  ServiceInstallExitCode: Integer;

function GetFileAttributesW(lpFileName: String): LongWord;
  external 'GetFileAttributesW@kernel32.dll stdcall';

function FixedDir(): String;
begin
  Result := ExpandConstant('{autopf}\ADBlockListenerRestore');
end;

function SafeFreshDestination(): Boolean;
var
  Attr: LongWord;
begin
  Attr := GetFileAttributesW(ExpandConstant('{autopf}'));
  Result := (Attr <> $FFFFFFFF) and ((Attr and $10) <> 0) and
    ((Attr and $400) = 0) and
    (GetFileAttributesW(FixedDir()) = $FFFFFFFF) and
    not DirExists(FixedDir()) and not FileExists(FixedDir()) and
    not RegKeyExists(HKLM64, ServiceKey);
end;

function InitializeSetup(): Boolean;
begin
  Result := False;
#ifdef ListenerRestoreCIFixture
  { A separate compile-time fixture, never a production installer option. }
  if (GetEnv('GITHUB_ACTIONS') <> 'true') or
     (GetEnv('RUNNER_ENVIRONMENT') <> 'github-hosted') then
    Exit;
#else
  if WizardSilent then
    Exit;
#endif
  if not SafeFreshDestination() then
  begin
    MsgBox('已存在服务或安装目录。测试版不支持覆盖安装，请先正常卸载并确认旧服务已停止。', mbError, MB_OK);
    Exit;
  end;
  Result := True;
end;

procedure InitializeWizard();
begin
  ImportPage := CreateInputQueryPage(wpWelcome, '导入当前监听设置（可选）',
    '可粘贴 ADBlock 设置页复制的四项配置。',
    '留空可手动填写。导入只是预填，下一页必须核对地址和端口。');
  ImportPage.Add('IPv4 IPv6 HTTP HTTPS：', False);
  PairPage := CreateInputQueryPage(ImportPage.ID, '授权监听地址',
    '只恢复明确填写的本地监听地址和端口。',
    '地址不启用时填写 -。请核对导入内容，确认后才授权。服务不占用 HTTP/HTTPS 端口。');
  PairPage.Add('IPv4：', False);
  PairPage.Add('IPv6：', False);
  PairPage.Add('HTTP 端口：', False);
  PairPage.Add('HTTPS 端口：', False);
  PairPage.Values[0] := '-';
  PairPage.Values[1] := '-';
  PairPage.Values[2] := '80';
  PairPage.Values[3] := '443';
#ifdef ListenerRestoreCIFixture
  PairPage.Values[1] := 'fd42:96:abdc::79';
  PairPage.Values[2] := '18089';
  PairPage.Values[3] := '18449';
#endif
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

function ImportTuple(const Value: String): Boolean;
var
  Rest, Token: String;
  Parts: array[0..3] of String;
  I, P: Integer;
begin
  Result := False;
  Rest := Trim(Value);
  if Rest = '' then
  begin
    Result := True;
    Exit;
  end;
  if Length(Rest) > 159 then
    Exit;
  for I := 0 to 3 do
  begin
    P := Pos(' ', Rest);
    if I < 3 then
    begin
      if P < 2 then
        Exit;
      Token := Copy(Rest, 1, P - 1);
      Delete(Rest, 1, P);
    end
    else
    begin
      if (P <> 0) or (Rest = '') then
        Exit;
      Token := Rest;
    end;
    Parts[I] := Token;
  end;
  if not LiteralToken(Parts[0], False) or not LiteralToken(Parts[1], True) or
     ((Parts[0] = '-') and (Parts[1] = '-')) or
     (ValidPort(Parts[2]) = 0) or (ValidPort(Parts[3]) = 0) or
     (ValidPort(Parts[2]) = ValidPort(Parts[3])) then
    Exit;
  for I := 0 to 3 do
    PairPage.Values[I] := Parts[I];
  Result := True;
end;

function NextButtonClick(CurPageID: Integer): Boolean;
begin
  Result := True;
  if CurPageID = ImportPage.ID then
  begin
    Result := ImportTuple(ImportPage.Values[0]);
    if not Result then
      MsgBox('复制的配置格式不正确。请重新复制，或清空后手动填写。', mbError, MB_OK);
  end
  else if CurPageID = PairPage.ID then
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
    not SafeFreshDestination() then
    Result := '拒绝非固定目录或覆盖已有服务。'
  else if not ValidPair() then
    Result := '监听配置未通过校验。';
end;

function Bootstrap(const Args: String): Integer;
var
  RC: Integer;
begin
  if not Exec(ExpandConstant('{tmp}\listener_restore_install_acl.exe'), Args,
    ExpandConstant('{sys}'), SW_HIDE, ewWaitUntilTerminated, RC) then
  begin
    if RC = 0 then RC := 1;
    Result := RC;
  end
  else
    Result := RC;
  Log('Listener installer ACL ' + Args + ' result: ' + IntToStr(Result));
end;

procedure CurStepChanged(CurStep: TSetupStep);
var
  Args: String;
  ResultCode: Integer;
begin
  if CurStep = ssInstall then
  begin
    ServiceInstallExitCode := 20;
    { Native CreateDirectory uses an explicit protected descriptor and fails
      if anything already exists at the fixed destination. }
    ExtractTemporaryFile('listener_restore_install_acl.exe');
    ResultCode := Bootstrap('--prepare-directory');
    if ResultCode <> 0 then
    begin
      SuppressibleMsgBox('无法建立受保护服务目录：' + IntToStr(ResultCode), mbError, MB_OK, IDOK);
      Abort;
    end;
  end
  else if CurStep = ssPostInstall then
  begin
    ResultCode := Bootstrap('--seal-files');
    if ResultCode = 0 then
    begin
      Args := '--install ' + PairPage.Values[0] + ' ' + PairPage.Values[1] +
        ' ' + PairPage.Values[2] + ' ' + PairPage.Values[3];
      if not Exec(ExpandConstant('{app}\listener_restore_setup.exe'), Args,
        ExpandConstant('{sys}'), SW_HIDE, ewWaitUntilTerminated, ResultCode) then
      begin
        if ResultCode = 0 then ResultCode := 1;
      end;
    end;
    if ResultCode = 0 then
      ServiceInstallExitCode := 0
    else
    begin
      Log('Listener service NOT installed successfully: ' + IntToStr(ResultCode));
      SuppressibleMsgBox('服务安装未成功：' + IntToStr(ResultCode) +
        '。恢复服务未确认启用。请卸载本候选组件或检查残留服务。', mbError, MB_OK, IDOK);
    end;
  end;
end;

function GetCustomSetupExitCode(): Integer;
begin
  Result := ServiceInstallExitCode;
end;

procedure CurPageChanged(CurPageID: Integer);
begin
  if (CurPageID = wpFinished) and (ServiceInstallExitCode <> 0) then
    WizardForm.FinishedLabel.Caption := '监听恢复服务安装未成功。请检查日志或卸载残留组件。';
end;

function InitializeUninstall(): Boolean;
var
  ResultCode: Integer;
begin
  Result := False;
  if CompareText(ExpandConstant('{app}'), FixedDir()) <> 0 then
    Exit;
  { On an unsuccessful fresh install, no registered service needs removal.
    If a service key remains, use the protected native lifecycle check. }
  if not RegKeyExists(HKLM64, ServiceKey) then
  begin
    Result := True;
    Exit;
  end;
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
