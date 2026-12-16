# syszen — `windows` branch (Windows 10/11 Port)

Нативный порт **syszen** под **Windows 10 / 11 (`x86_64`)** на чистом Rust (`std` + прямой Win32 FFI в `kernel32`, `psapi`, `powrprof`, `winmm`, `user32`, `advapi32`) без сторонних крейтов.

## Сборка на Windows

Требуется только стандартный Rust (`x86_64-pc-windows-msvc` или `gnu`):

```powershell
cargo test --all-targets --locked
cargo build --release --locked
```

Бинарник появится в `target\release\syszen.exe`.

## Что умеет на Windows

- `syszen.exe status [--json]` — ОЗУ, commit, CPU%, схема электропитания, активные окна и топ процессов.
- `syszen.exe watch` — живой мониторинг раз в секунду.
- `syszen.exe doctor [--json]` — проверка API памяти, инвариантов конфига, активной схемы питания, `CREATE_WAITABLE_TIMER_HIGH_RESOLUTION`, прав.
- `syszen.exe latency [--json]` — замер точности таймера `1 мс` (`QueryPerformanceCounter` + High Resolution Waitable Timer).
- `syszen.exe clean [--dry-run|--apply]` — безопасная проверка/очистка `%LOCALAPPDATA%\Temp`, `CrashDumps`, `WER` (по умолчанию только просмотр, без системных папок и без удаления симлинков).
- `syszen.exe daemon --foreground` — фоновая оптимизация с RAII-откатом (`Ctrl+C` аккуратно возвращает приоритеты, схему питания и `timeEndPeriod(1)`):
  - Защищает критические процессы ОС (`csrss.exe`, `dwm.exe`, `audiodg.exe`, антивирус/античиты, активное окно).
  - Переводит фоновые индексаторы (`SearchIndexer.exe`, `TiWorker.exe`, `CompatTelRunner.exe`) в `EcoQoS` + `BELOW_NORMAL`.
  - Под давлением ОЗУ аккуратно сжимает рабочий набор простаивающих фоновых приложений.
  - В игровом режиме включает High Performance / `timeBeginPeriod(1)` / `ABOVE_NORMAL` и автоматически откатывает всё при закрытии игры.
