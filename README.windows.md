# syszen — `windows` branch (Windows 10/11 Port)

Нативный порт **syszen** под **Windows 10 / 11 (`x86_64`)** на чистом Rust (`std` + прямой Win32 FFI в `kernel32`, `psapi`, `powrprof`, `winmm`, `user32`, `advapi32`) без сторонних крейтов.

## Сборка на Windows

Требуется только стандартный Rust (`x86_64-pc-windows-msvc` или `gnu`):

```powershell
cargo test --all-targets --locked
cargo build --release --locked
```

Бинарник появится в `target\release\syszen.exe`.

## Автозапуск в 1 команду (без прав администратора)

```powershell
.\packaging\windows\install-task.ps1
# удалить задачу автозапуска:
.\packaging\windows\uninstall-task.ps1
```

## Возможности на Windows

- `syszen.exe status [--json]` — ОЗУ с прогресс-баром, commit, CPU%, питание (AC/Battery), схема электропитания, активные окна и топ процессов.
- `syszen.exe watch` — полноэкранный flicker-free TUI (сортировка: `w` Working Set, `p` Private, `c` CPU ms, `q` выход).
- `syszen.exe doctor [--json]` — цветная проверка API памяти, инвариантов конфига, активной схемы питания, `CREATE_WAITABLE_TIMER_HIGH_RESOLUTION`, прав.
- `syszen.exe latency [--json]` — замер точности таймера `1 мс` (`QueryPerformanceCounter` + High Resolution Waitable Timer).
- `syszen.exe completions powershell` — автодополнение команд для PowerShell.
- `syszen.exe report` — обезличенный Markdown-отчёт для GitHub Issues.
- `syszen.exe clean [--dry-run|--apply]` — безопасная проверка/очистка `%LOCALAPPDATA%\Temp`, `CrashDumps`, `WER` (по умолчанию только просмотр, симлинки и системные папки не трогает).
- `syszen.exe daemon --foreground` — фоновая оптимизация с RAII-откатом (`Ctrl+C` возвращает приоритеты, схему питания и `timeEndPeriod(1)`), поддержкой `enable_battery_guard` для ноутбуков, `game_whitelist` и `protect_whitelist` в конфиге.
