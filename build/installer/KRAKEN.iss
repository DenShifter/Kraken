; Inno Setup — установщик KRAKEN.
; Компилируется скриптом build/build_windows.py (он передаёт /DMyAppVersion=…).
;
; Что делает:
;   * спрашивает папку установки (по умолчанию %LOCALAPPDATA%\Programs\KRAKEN —
;     без прав администратора);
;   * ставит KRAKEN.exe, _internal, KRAKENUpdater.exe, web\ и скрипты;
;   * создаёт ярлыки в меню «Пуск» и (по желанию) на рабочем столе;
;   * после установки предлагает запустить программу.
;
; Данные (state.db, сессии, логи, пресеты) в установщик НЕ входят и при
; удалении программы не стираются: они живут в %LOCALAPPDATA%\KRAKEN.

#define MyAppName "KRAKEN"
#define MyAppPublisher "DenShifter"
#define MyAppURL "https://github.com/DenShifter/Kraken"
#define MyAppExeName "KRAKEN.exe"
#ifndef MyAppVersion
  #define MyAppVersion "2.1.13"
#endif

[Setup]
AppId={{B7C1F2A4-5A01-4BE2-9C2D-202600000001}
AppName={#MyAppName}
AppVersion={#MyAppVersion}
AppVerName={#MyAppName} {#MyAppVersion}
AppPublisher={#MyAppPublisher}
AppPublisherURL={#MyAppURL}
AppSupportURL={#MyAppURL}
AppUpdatesURL={#MyAppURL}/releases
DefaultDirName={localappdata}\Programs\{#MyAppName}
DisableDirPage=no
DisableProgramGroupPage=no
DefaultGroupName={#MyAppName}
AllowNoIcons=no
OutputDir=..\dist
OutputBaseFilename=KRAKEN-Setup-{#MyAppVersion}
Compression=lzma2/max
SolidCompression=yes
WizardStyle=modern
; Пути — ОТНОСИТЕЛЬНО ПАПКИ .iss (build/installer): Inno приклеивает их к
; каталогу скрипта, и ..\build\installer\wizard_sidebar.bmp уводит на две
; папки выше нужной — компилятор честно пишет «Could not read».
SetupIconFile=..\icon.ico
WizardImageFile=wizard_sidebar.bmp
WizardSmallImageFile=wizard_small.bmp
PrivilegesRequired=lowest
PrivilegesRequiredOverridesAllowed=dialog
ArchitecturesAllowed=x64compatible
ArchitecturesInstallIn64BitMode=x64compatible
UninstallDisplayIcon={app}\{#MyAppExeName}
ShowLanguageDialog=no

[Tasks]
Name: "desktopicon"; Description: "{cm:CreateDesktopIcon}"; GroupDescription: "{cm:AdditionalIcons}"; Flags: unchecked

[Files]
Source: "..\dist\KRAKEN\*"; DestDir: "{app}"; Flags: ignoreversion recursesubdirs createallsubdirs

[Icons]
Name: "{group}\{#MyAppName}"; Filename: "{app}\{#MyAppExeName}"
Name: "{group}\{cm:UninstallProgram,{#MyAppName}}"; Filename: "{uninstallexe}"
Name: "{autodesktop}\{#MyAppName}"; Filename: "{app}\{#MyAppExeName}"; Tasks: desktopicon

[Run]
Filename: "{app}\{#MyAppExeName}"; Description: "{cm:LaunchProgram,{#MyAppName}}"; Flags: nowait postinstall skipifsilent

[UninstallDelete]
; пользовательских данных здесь нет — они в %LOCALAPPDATA%\KRAKEN и не трогаются
