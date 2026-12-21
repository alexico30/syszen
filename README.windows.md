<img src="assets/win.svg" width="100%" alt="Windows 10 и 11">

[← syszen](README.md) · [Релизы](https://github.com/alexico30/syszen/releases) · [Issues](https://github.com/alexico30/syszen/issues)

# syszen для Windows 10 и 11

Скачайте ZIP для Windows x86_64 из [релизов](https://github.com/alexico30/syszen/releases). Распакуйте в постоянную папку, например `C:\Users\Имя\syszen`. В этой папке откройте PowerShell. Установка из ZIP не требует Rust.

## Запуск при входе в систему

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File .\packaging\windows\install-task.ps1
Start-ScheduledTask -TaskName syszen-user-daemon
```

Через несколько секунд проверьте работу одной командой.

```powershell
.\syszen.exe check
```

- **OK** — служба работает и обновляет данные.
- **WARN** — служба работает с ограничениями. Выполните `.\syszen.exe doctor`.
- **FAIL** — прочитайте подсказку. Если задача только запущена, повторите проверку через несколько секунд.

## Удаление

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File .\packaging\windows\uninstall-task.ps1
```

После успешной остановки и удаления задачи можно удалить папку. Для обновления распакуйте новый архив и повторите установку.

## Для разработчиков

Для готовой программы этот раздел можно пропустить.

## Требования (Prerequisites)

Перед запуском любых команд ниже нужно:

- Windows 10/11 `x86_64`, PowerShell и доступ в интернет.
- Для установки одной командой — `winget` (Microsoft App Installer; обычно уже есть в Windows 10/11). Bootstrap сам скачает недостающие Git, Rust через `rustup` и Visual Studio 2022 Build Tools с C++ workload; установщики Git/Build Tools могут попросить права администратора.
- Для ручной сборки — заранее установленные Git, Rust через `rustup` (`stable-x86_64-pc-windows-msvc`) и Visual Studio 2022 Build Tools с workload **Desktop development with C++** / компонентом MSVC x64. Без Build Tools сборка падает на отсутствующем `linker.exe`.
- Перейти в корневую директорию клонированного репозитория командой `cd` — туда, где лежат `Cargo.toml` и папка `packaging`. Например:

```powershell
cd "$HOME\syszen"
Test-Path .\Cargo.toml   # должно вернуть True
```

Если `Test-Path` вернул `False`, вы не в корне репозитория: команды вида `cargo build` и `.\packaging\windows\...` из другой папки закономерно дадут «не найдено».

## Автоматическая сборка из исходников

Откройте PowerShell и выполните одну команду — она скачает недостающие зависимости, клонирует ветку `windows` в `$HOME\syszen` (или аккуратно обновит чистый существующий checkout), создаст конфиг `%APPDATA%\syszen\config`, если его ещё нет, соберёт release, поставит задачу автозапуска и запустит daemon:

```powershell
irm https://raw.githubusercontent.com/alexico30/syszen/windows/packaging/windows/bootstrap.ps1 | iex
```

Если репозиторий уже клонирован, тот же bootstrap запускается из его корня:

```powershell
cd "$HOME\syszen"
powershell -NoProfile -ExecutionPolicy Bypass -File .\packaging\windows\bootstrap.ps1
```

Полезные параметры локального запуска: `-InstallDir D:\Apps\syszen` (другая папка), `-SkipTask` (только скачать/собрать, без автозапуска), `-NoStart` (поставить задачу, но не запускать сейчас). Существующий конфиг и незакоммиченные изменения bootstrap не затирает: при грязном checkout он остановится и скажет, что делать.

Нативный порт **syszen** под **Windows 10 / 11 (`x86_64`)** на чистом Rust (`std` + прямой Win32 FFI в `kernel32`, `psapi`, `powrprof`, `winmm`, `user32`, `advapi32`) без сторонних крейтов.

## Ручная сборка на Windows

Если зависимости из раздела «Требования» уже стоят, а репозиторий клонирован (если нет: `git clone --branch windows https://github.com/alexico30/syszen.git`, затем `cd syszen`):

```powershell
cd "$HOME\syszen"
rustup toolchain install stable-x86_64-pc-windows-msvc --profile default
rustup default stable-x86_64-pc-windows-msvc
cargo test --all-targets --locked
cargo build --release --locked
# или сборка + упаковка релизного ZIP-архива в 1 команду:
powershell -NoProfile -ExecutionPolicy Bypass -File .\packaging\windows\build-release.ps1
```

Бинарник появится в `target\release\syszen.exe` (при использовании `build-release.ps1` локальный архив с SHA-256 появится в `dist\syszen-v1.2.1-windows-x86_64.zip`, а готовый релизный архив CI публикуется как `syszen-v1.2.1-x86_64-pc-windows-msvc.zip`). Скрипт релиза сначала проверяет `cargo fmt`/`clippy`, очищает staging-папку в `dist` и кладёт в архив `syszen.conf.example`. В распакованном ZIP `syszen.exe` лежит в корне папки, а скрипты — в `packaging\windows`, как в репозитории. При повторном запуске `bootstrap.ps1` перед пересборкой EXE корректно останавливает daemon через `syszen.exe daemon stop` с ожиданием отката приоритетов, EcoQoS и схемы питания, не завершая принудительно остальные процессы syszen, и запускает задачу снова.

Частые ошибки: `cargo` не найден — закройте и заново откройте PowerShell после установки Rust или выполните `$env:Path += ";$HOME\.cargo\bin"`; запуск `.ps1` запрещён политикой — используйте форму с `-ExecutionPolicy Bypass -File`, как выше; `linker.exe` не найден — не установлен C++ workload из Build Tools, проще всего прогнать bootstrap одной командой.


## Возможности на Windows

- `syszen.exe status [--json]` — ОЗУ с прогресс-баром, commit, CPU%, питание (AC/Battery), схема электропитания, активные окна и топ процессов.
- `syszen.exe watch` — полноэкранный flicker-free TUI со sparkline-графиками, **Stutter DNA** и сортировкой (`w` Working Set, `p` Private, `c` CPU ms, `q` выход).
- `syszen.exe doctor [--json]` — цветная проверка API памяти, инвариантов конфига, активной схемы питания, `CREATE_WAITABLE_TIMER_HIGH_RESOLUTION`, прав.
- `syszen.exe latency [--json]` — замер точности таймера `1 мс` (`QueryPerformanceCounter` + High Resolution Waitable Timer).
- `syszen.exe explain [live|last|<match>]` — разбор причин статтеров (**Stutter DNA**), проверка отката и сводка за сессию.
- `syszen.exe why [--json]` — короткий разбор последнего фриза по Freeze Black Box и карточка последнего микро-эксперимента.
- `syszen.exe ui [--port=7878]` — локальный Web Cockpit (`127.0.0.1` + `#token=` из `BCryptGenRandom` + строгий CSP).
- `syszen.exe export-html <out.html>` — автономный offline Flight Recorder HTML.
- `syszen.exe bench [--json]` — воспроизводимый A/B/B/A бенчмарк задержек таймера под фоновой нагрузкой.
- `syszen.exe completions powershell` — автодополнение команд для PowerShell.
- `syszen.exe report` — обезличенный Markdown-отчёт для GitHub Issues.
- **Signal correctness на Windows:** цель Stutter DNA определяется парой PID + абсолютное время создания процесса, поэтому переиспользованный PID не наследует счётчики и verification прежнего процесса; verification ограничена фиксированным 10-секундным окном и отменяется с rollback при смене identity цели.
- `syszen.exe clean [--dry-run|--apply]` — безопасная проверка/очистка `%LOCALAPPDATA%\Temp`, `CrashDumps`, `WER` (по умолчанию только просмотр, симлинки и системные папки не трогает). Сканирование и удаления ограничены общим бюджетом и глубиной, перед удалением проверяется identity объекта, а усечённый результат честно помечается `truncated` и требует повторного запуска для продолжения.
- Bounded maintenance на Windows: Janitor делит общий бюджет сканирования и удалений между целями, при исчерпании бюджета и реальном прогрессе продолжает работу через минуту и не запускается в Gaming; невалидный, относительный, отсутствующий или корневой `LOCALAPPDATA` блокирует clean. Working-set trim ограничен числом попыток за tick по профилю (`balanced` 4, `aggressive` 8, `extreme` 16), кандидаты обрабатываются от большего working set к меньшему, а неудачный trim получает cooldown. Пороги trim и защита foreground, видимых окон, игры, аудио и Protected не изменены.
- `syszen.exe daemon --foreground` / `syszen.exe daemon stop` — фоновая оптимизация и closed-loop Stutter DNA с RAII-откатом (`Ctrl+C` и `daemon stop` возвращают приоритеты, EcoQoS, схему питания и `timeEndPeriod(1)`; `daemon stop` дожидается завершения отката), защитой от повторного запуска (single-instance mutex + `syszen.lock`), поддержкой `enable_battery_guard` для ноутбуков, `game_whitelist`, `protect_whitelist` и `deferrable_whitelist` в конфиге. Ключ `aggressiveness = balanced|aggressive|extreme` задаёт дозу подавления невидимого фона: по умолчанию `aggressive` применяет EcoQoS и понижение приоритета, cloud sync/индексаторы/backup получают самую жёсткую дозу, а foreground, видимые окна (включая дочерние/рендер/GPU/аудио процессы активных браузеров), игра и защищённые приложения (коммуникации и медиаплееры) не подавляются и восстанавливаются при возврате в фокус. Для обнаружения игр и верификации статтеров daemon просыпается не реже чем раз в 5 с, а runtime JSON и профили пишет с троттлингом по `active_poll_ms`/`idle_poll_ms`.
- Crash recovery на Windows: перед изменением приоритета процесса, EcoQoS или схемы электропитания daemon записывает оригиналы в write-ahead журнал `%LOCALAPPDATA%\syszen\tweaks.tsv`; identity процесса — PID плюс абсолютное время создания, поэтому повторное использование PID не перенаправляет restore. После SIGKILL/crash следующий запуск восстанавливает оригиналы до новой политики, чужие изменения не затирает, а неудачный restore остаётся pending для следующего запуска. Журнал пишется не чаще раза за tick и только при изменениях, в steady state записи нет; в `dry_run` recovery не выполняется и чужой журнал не переписывается. Исходное EcoQoS читается через `GetProcessInformation`: explicit off не путается с system-managed состоянием, а если оригинал прочитать нельзя, EcoQoS процесса не меняется.
