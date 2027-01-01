[Setup]
AppName=Mini Antivirus
AppVersion=1.0.0
AppPublisher=Mini Antivirus
DefaultDirName={autopf}\MiniAntivirus
DefaultGroupName=Mini Antivirus
PrivilegesRequired=admin
OutputDir=dist
OutputBaseFilename=MiniAntivirus_Setup
Compression=lzma2/ultra64
SolidCompression=yes
WizardStyle=modern
ArchitecturesAllowed=x64compatible
ArchitecturesInstallIn64BitMode=x64compatible

[Languages]
Name: "english"; MessagesFile: "compiler:Default.isl"

[Tasks]
Name: "desktopicon"; Description: "{cm:CreateDesktopIcon}"; GroupDescription: "{cm:AdditionalIcons}"

Name: "sysmon"; Description: "Bật Sysmon để Sigma thấy cả lệnh chạy rất nhanh"

[Files]
Source: "sysmon.xml"; DestDir: "{app}"; Flags: ignoreversion
; Đóng gói toàn bộ file .exe và thư mục _internal từ bản build PyInstaller
Source: "dist\MiniAntivirus\*"; DestDir: "{app}"; Flags: ignoreversion recursesubdirs createallsubdirs
Source: "sigma\*"; DestDir: "{app}\sigma"; Flags: ignoreversion recursesubdirs skipifsourcedoesntexist

[Icons]
Name: "{group}\Mini Antivirus"; Filename: "{app}\MiniAntivirus.exe"
Name: "{group}\Gỡ cài đặt Mini Antivirus"; Filename: "{uninstallexe}"
Name: "{autodesktop}\Mini Antivirus"; Filename: "{app}\MiniAntivirus.exe"; Tasks: desktopicon

[Run]
; Bật Sysmon trước khi chạy dịch vụ; máy đã có Sysmon thì giữ nguyên cấu hình cũ
Filename: "powershell.exe"; Parameters: "-NoProfile -Command ""if (-not (Get-Service Sysmon,Sysmon64 -ErrorAction SilentlyContinue)) {{ Enable-WindowsOptionalFeature -Online -FeatureName Sysmon -NoRestart -ErrorAction Stop; sysmon -accepteula -i '{app}\sysmon.xml' }"""; Tasks: sysmon; Flags: runhidden waituntilterminated
; 1. Cài đặt và khởi chạy dịch vụ bảo vệ nền (SYSTEM)
Filename: "{app}\MiniAVService.exe"; Parameters: "--startup auto install"; Flags: runhidden waituntilterminated
Filename: "sc.exe"; Parameters: "failure MiniAntivirusService reset= 86400 actions= restart/5000/restart/10000/restart/60000"; Flags: runhidden waituntilterminated
Filename: "sc.exe"; Parameters: "failureflag MiniAntivirusService 1"; Flags: runhidden waituntilterminated
Filename: "{app}\MiniAVService.exe"; Parameters: "start"; Flags: runhidden waituntilterminated

; 2. Tạo tác vụ tự khởi động giao diện khi đăng nhập Windows
Filename: "schtasks.exe"; Parameters: "/Create /F /TN MiniAntivirusGuard /TR ""\""{app}\MiniAntivirus.exe\"" --tray"" /SC ONLOGON /RL HIGHEST"; Flags: runhidden waituntilterminated
; Không để Task Scheduler tự tắt app khi dùng pin hoặc sau 3 ngày
Filename: "powershell.exe"; Parameters: "-NoProfile -Command ""$s=New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries -ExecutionTimeLimit ([TimeSpan]::Zero); Set-ScheduledTask -TaskName MiniAntivirusGuard -Settings $s"""; Flags: runhidden waituntilterminated

; 3. Mở giao diện sau khi cài xong (tùy chọn trên màn hình kết thúc)
Filename: "{app}\MiniAntivirus.exe"; Description: "Khởi chạy Mini Antivirus ngay bây giờ"; Flags: nowait postinstall skipifsilent

[UninstallRun]
; Dọn dẹp sạch sẽ service và tác vụ ngầm khi người dùng bấm Uninstall
Filename: "taskkill.exe"; Parameters: "/F /IM MiniAntivirus.exe"; Flags: runhidden waituntilterminated; RunOnceId: "KillUI"
Filename: "{app}\MiniAVService.exe"; Parameters: "stop"; Flags: runhidden waituntilterminated; RunOnceId: "StopSvc"
Filename: "{app}\MiniAVService.exe"; Parameters: "remove"; Flags: runhidden waituntilterminated; RunOnceId: "RemoveSvc"
Filename: "schtasks.exe"; Parameters: "/Delete /F /TN MiniAntivirusGuard"; Flags: runhidden waituntilterminated; RunOnceId: "DelTask"

[Code]
// Ghi hash của chính bộ cài vào HKLM trước khi dịch vụ chạy, để nó không coi bộ cài là app lạ
procedure CurStepChanged(CurStep: TSetupStep);
var
  List: String;
begin
  if CurStep <> ssInstall then exit;
  if not RegQueryMultiStringValue(HKLM64, 'SOFTWARE\MiniAntivirus', 'Exclusions', List) then
    List := '';
  if List <> '' then List := List + #0;
  List := List + 'sha256:' + Lowercase(GetSHA256OfFile(ExpandConstant('{srcexe}'))) + #0 +
    'sha256:' + Lowercase(GetSHA256OfFile(ParamStr(0)));
  RegWriteMultiStringValue(HKLM64, 'SOFTWARE\MiniAntivirus', 'Exclusions', List);
end;
