<img src="assets/release.jpg" width="100%" alt="Изменения в 1.3.0">

[← syszen](README.md) · [Релизы](https://github.com/alexico30/syszen/releases) · [Issues](https://github.com/alexico30/syszen/issues)

# Changelog

## v1.3.0

Minor-релиз поверх v1.2.1: Network Guard, отдельная сетевая подсистема с пассивной диагностикой и opt-in активной оптимизацией при конкуренции. Исправлено чрезмерное сужение фоновых scope в Gaming, из-за которого страдали рабочий стол, второй монитор и alt-tab. Дозы `aggressive`, формат конфига и защита foreground, видимых окон, игры, аудио и Protected-приложений сохранены; новых зависимостей нет.

### Перед публикацией

- Проверить запуск службы и свежесть данных можно одной командой — `syszen check` в Linux или `.\syszen.exe check` в Windows.
- Исправлен откат профиля AMDGPU при числовом ответе драйвера. На Windows команда остановки сообщает о неполном восстановлении настроек.
- Ошибки разбора конфигурации видны в `config check`, `doctor` и `report`. Повреждённые JSON-объекты больше не ломают историю и панель.
- Профиль публикуется после успешной синхронизации файла. При сбое записи журнал Linux повторяет попытку, очередь ограничена 64 событиями.
- Устаревший лог MangoHud перестаёт давать сигнал об активных кадрах. Предупреждение `psi_io` в Linux отражает давление ввода-вывода во всей системе.
- Готовый Linux-архив поддерживает `sudo make install-system` без Rust. Для доступа к аппаратному помощнику после обновления добавьте пользователя в группу `syszen-hw` и заново войдите в систему.

### Новое

- **Network Guard (Linux)**: добавлена пассивная сетевая наблюдаемость в `syszen net status`, `status`, `doctor`, `report` и Cockpit: интерфейс и линк, очереди, IRQ/RPS, softnet, TCP retrans/timeouts, UDP errors, DNS, congestion control/qdisc/ECN и стабильные диагнозы. Сбор идёт из `/proc` и `/sys` на существующем tick без новых потоков, активного опроса и обязательных внешних зависимостей.
- **`syszen net bench`**: по явному запуску выполняет TCP-connect ABBA idle/contention/contention/idle и показывает p50/p95/p99, failures и дельту loaded p95. JSON помечает `mechanism=tcp_connect_abba_contention` и `proves_bufferbloat=false`; недоступная или неразрешимая цель честно возвращает `unavailable`.
- **Активная оптимизация сети в Gaming**: при явном `enable_network_guard = true` отдельный `syszen-net-helper` применяет CAKE `diffserv4` с flow isolation и ack-filter, понижает только единогласно deferrable Background/Indexer scope до DSCP CS1 через nft `socket cgroupv2`, выполняет RPS steering для single-queue NIC и отключает Wi-Fi power save на время игры. IRQ affinity не изменяется (net-helper не получает `CAP_SYS_ADMIN`) и остаётся пассивной диагностикой. Bufferbloat shaping остаётся отдельным opt-in и требует известных `net_up_mbps`/`net_down_mbps`.

### Безопасность и откат

- `syszen-net-helper` отделён от аппаратного helper и имеет только `CAP_NET_ADMIN` без `CAP_SYS_ADMIN`. Сокет — `0660` в выделенной группе `syszen-net` (systemd-sysusers), а сверх группы вызывающий авторизуется только по данным ядра: `SO_PEERCRED`, живой владелец `/proc/<pid>`, ненулевая сессия с лидером того же uid и собственный `user.slice/user-<uid>.slice/`; затем действуют owner/heartbeat и rate limits. Принимает ограниченное typed desired state без команд, путей и shell от клиента и сам выводит фиксированные argv `tc`/`nft`/`ip`/`iw`.
- Исходный root qdisc восстанавливается точно: `fq` снимается и возвращается вместе с handle и полным набором параметров (limit, flow_limit, buckets, orphan_mask, quantum, priomap, weights, maxrate, refill/horizon таймеры и т.д.). Если параметры нельзя воспроизвести или встретился неизвестный ключ, apply закрывается fail closed как чужое состояние, а не подменяет qdisc «по имени».
- Прогресс и degraded ведутся независимо по каждому механизму: сбой одного не скрывает здоровые и не удерживает guard в degraded после восстановления; restore трогает только механизмы, которые apply действительно успел изменить.
- Перед сетевой мутацией записывается journal intent/before/readback в `/var/lib/syszen/net-state`. Чужие qdisc/nft/RPS/IRQ/Wi-Fi значения не перезаписываются: конфликт приводит к fail closed/Degraded. Свои изменения откатываются при выходе из Gaming, dry-run, отключении конфига, heartbeat timeout, shutdown и crash recovery.

### Исправлено

- **Topology steering больше не душит рабочий стол**: найден храповой баг, при котором маска фоновых scope каждые 30 секунд пересчитывалась от уже зажатого `cpuset.cpus.effective` и на 16 CPU сужалась 16 → 4 → одна SMT-пара (2 логических CPU одного физического ядра), куда попадали все обычные приложения второго монитора и alt-tab. Теперь маска считается от parent/online CPU, распределяется по физическим ядрам вместо концентрации на SMT-паре и составляет 1/2 логических CPU в `balanced`, 3/8 в `aggressive` и 1/4 в `extreme`. Cpuset-ограничение получают только `Indexer` и единогласно deferrable scope: обычный интерактивный `Background` на Linux может быть видимым окном, поэтому topology steering и CPU stutter-clamp его больше не сужают; даже для deferrable/Indexer stutter-clamp имеет floor в 2 логических CPU вместо одного.
- **Обычный `Background` больше не получает жёстких доз**: scope, не являющийся `Indexer` или единогласно deferrable, всегда ограничен balanced-профилем, потому что видимое окно второго монитора выглядит idle по счётчикам до самого alt-tab. Stutter IO-fallback для него имеет floor 64/32, 32/16 и 16/8 МиБ/с по эскалации вместо 8/4, 4/2 и 2/1; CPU/IO weight не опускается ниже 20/40, direct reclaim ограничен 64 МиБ, thermal cap не ниже 20. Dynamic `memory.high` применяется только к scope, все процессы которого idle не менее 60 секунд и который не sustained-active, с floor 512 МиБ; недавняя активность снимает существующий clamp. Жёсткие дозы сохранены только `Indexer` и единогласно deferrable работе.

### Аудит безопасности и корректности

Полный внешний аудит перед публикацией v1.3.0 дал 7 блокеров P0 и 13 существенных P1, все подтверждённые по коду и исправленные в этом же релизе.

- **Режим сокета стал явным параметром**: `seqpacket_listen` больше не выставляет `0666` безусловно. Аппаратный helper сохраняет `0666` (демон — пользовательский сервис, отдельной группы нет), сетевой helper выставляет `0660` и полагается на группу `syszen-net` из systemd-юнита. Раньше ручной запуск net-helper без socket activation открывал глобальные CAKE/nft/RPS/Wi-Fi любому локальному uid ≥ 1000.
- **Запуск внешних команд переписан на один поток и `poll(2)`**: из net-helper убраны `thread::spawn`-читатели (при `TasksMax=16` и `panic = "abort"` паника спавна прерывала привилегированный apply), убраны `mpsc`-каналы и запуск `/usr/bin/kill`; группа процессов убивается прямым `kill(-pgid, SIGKILL)` до `waitpid`, что закрывает окно повторного использования PID. Вывод ограничен 256 KiB, stdin/stdout/stderr неблокирующие, дедлайн и grace-период сохранены.
- **Журнал больше не застревает в `degraded`**: `reconcile_live` сам перезаписывает журнал фазой `applied` при восстановлении и возвращает `false`, если запись не удалась; недостижимая ветка в heartbeat-пути удалена.
- **Политика не выдумывает применённое состояние**: при `NotFound`/`PermissionDenied`/`ConnectionRefused` и отсутствии необходимости restore `applied`/`unknown` больше не выставляются, поэтому несмонтированный сокет или отсутствие группы не выглядят как активный guard. Проверка outstanding-состояния идёт строго до записи intent: иначе сам записанный ключ делал `needs_restore()` истинным и guard планировал restore объектов, которых helper не создавал.
- **Таймаут helper соответствует реальной работе**: Apply/Restore ограничены общим бюджетом запроса helper'а (`NET_HELPER_REQUEST_BUDGET_MS = 20 000 мс`), который клампит каждую внешнюю команду, а клиентский дедлайн выводится из того же бюджета с запасом (`NET_GUARD_CLIENT_TIMEOUT_MS = 24 000 мс`). Раньше клиент ждал 8000 мс при реальной транзакции до 21 внешней команды, терял ответ уже после мутации; дешёвые вызовы остаются на `helper_timeout_ms`.
- **Смена набора scope больше не пересобирает сеть**: если изменился только список bulk-scope, helper обновляет одну nft-таблицу одной транзакцией (`scopes_updated`) вместо полного сноса и пересборки CAKE/IFB/RPS/Wi-Fi.
- **`uninstall-system` останавливает и аппаратный helper**: stop/disable теперь охватывает `syszen-helper.socket`/`.service`, а незавершённый `/var/lib/syszen/hw-state` прерывает удаление вместо тихой потери журнала.
- **Портируемость ABI**: `src/sys.rs` содержит `compile_error!` для не-x86_64 целей (файл реализует только x86_64 Linux syscall ABI), `getrandom` вынесен в `sys::getrandom_fill` с корректным номером syscall вместо локального `318` в `webui`, `notify_desktop` использует `execvp` с argv, подготовленным до `fork`.
- **Гигиена парсинга и топологии**: `parse_probe_target` больше не принимает голый IPv6 без скобок (`::1:443`), `parse_default_route` требует нулевую маску, счётчики SNMP читаются как `u64` (значение `> i64::MAX` больше не теряет строку), диагноз `single_rx_queue_without_rps` не срабатывает на пустом `rps_cpus`, IRQ-токены сопоставляются целыми словами (`xe` больше не матчит `xen`/`exec`), колонки `/proc/interrupts` индексируются по заголовку с учётом offline CPU, а capacity учитывается только при реально прочитанном значении.
- **Устойчивость и гигиена**: дубликаты любых HTTP-заголовков отклоняются (не только `host`), счётчик воркеров освобождается через RAII при панике, `systemctl set-property ManagedOOMPreference=avoid` ограничен таймаутом 250 мс и очищается по актуальным ролям, аппаратный helper делает явный restore при ошибке `epoll.wait`, lock-файл в `/tmp` открывается с `O_NOFOLLOW`/`O_CLOEXEC` и проверкой владельца и regular-file, а ZRAM-метрики и компакция работают со всеми `zram*`, не только `zram0`.
- **Личный контекст убран из общего кода**: очистка `/tmp/helium-cache` заменена на общий `clean_chromium_tmp_caches`, который отбирает по владельцу и типу, не ходит по симлинкам и подчиняется бюджету очистки.
- **Гигиена привилегированных парсеров**: у самописного JSON-парсера net-helper появился лимит глубины (32), `has_vm_lock` аппаратного helper при нечитаемом `/proc/<pid>/status` или отсутствии `VmLck` теперь fail-closed, `notify-send` вызывается с литеральным `--` перед динамическими аргументами, `uclamp` отбрасывает `NaN`/отрицательные значения, токен Cockpit при недоступном OS RNG возвращает `os-rng-unavailable` вместо предсказуемого xorshift, а неудачный `rename` runtime JSON убирает свой временный файл.
- **Честный degraded только по реальной мутации**: отказ `snapshot_before` (включая `EOPNOTSUPP`) больше не помечает guard как `degraded`, потому что ничего не было изменено и владения нет.
- **Отчёт `net bench` больше не выдаёт сбой за идеальную сеть**: при отсутствии сэмплов текстовый вывод печатает `unavailable` с числом сэмплов и сбоев, а JSON отдаёт `null` вместо `0.000` в перцентилях и дельте, так что неудачный пробинг нельзя прочитать как нулевую задержку.
- **Повреждённый cgroup-журнал больше не удаляется молча**: recovery возвращает `InvalidData` с путём файла, оставляет сам файл и живые clamp'ы на месте, если запись не удалось разобрать — вместо тихого удаления и угадывания, что именно нужно было откатить.

### Тесты и проверяемость
- **Второй внешний adversarial-аудит (2026-12-20) закрыт**: P0 не найдено; 5 существенных (P1) и 6 важных (P2) дефектов исправлены с инвариантными тестами. Predictive-PSI больше не давит обычный Background и соблюдает гейт хронического refault; пол cpu.weight 20 обычного фона переживает MenuIdle-фазу и thermal (единая функция floor'а); errored PSI-триггер переоткрывается с bounded backoff вместо тихой потери на всю сессию; nft-скрипт стал идемпотентным (`add table` + `flush table`), поэтому scope-only апдейт работает со второго раза; per-scope EACCES на `cpuset.cpus` больше не отключает steering глобально, а глобальный отказ пере-пробуется после TTL; битый hw-журнал сохраняется с отказом apply (вместо удаления), битый cgroup-журнал карантинится без crash-loop'а демона; валидация конфига одинакова на старте и на SIGHUP; ESC-байты в comm/unit вырезаются во всех live-выводах; отсутствие watermark/cpu_dma_latency деградирует в skipped вместо отката всего boost; proto-валидация проверяет поле только при запрошенной ручке; токен Cockpit при недоступном OS RNG — fail-closed. Также удалено мёртвое поле `memory_high_dynamic` и обезличен пример конфига.
- На каждой из трёх веток под Linux прошли 421 тест. Сборка для Windows GNU прошла 120 тестов под Wine. Для проверки Windows MSVC используется отдельный CI на Windows.
- Тесты имитируют враждебный вход: мусор в `/proc`-парсерах, урезанные и повреждённые журналы, чужие cgroup/qdisc/nft/RPS значения, лимит глубины JSON, квантование ядра в сравнениях memory/uclamp, offline CPU в `/proc/interrupts`.

### Ограничения

- **Требуется перелогин после обновления с прежней версии (Linux-хелпер).** Аппаратный helper теперь, как и сетевой, слушает сокет `0660` в отдельной группе `syszen-hw` вместо прежнего `0666`. Обновившись, добавьте себя в группу и перелогиньтесь, иначе gaming-boost молча не включится: `sudo usermod -aG syszen-hw $USER`. Причина: прежний `0666` позволял любому локальному uid ≥ 1000 (включая systemd `DynamicUser` 61184–65519) на время игры перехватывать EPP/GPU/watermark/THP/DMA.
- Клиент Network Guard, чья сессия принадлежит другому пользователю (запуск демона через `su`, `sudo -i` или root-SSH), отвергается с `peer_session_invalid`: это осознанный fail-closed выбор kernel-only авторизации, описанный в `SECURITY.md`.
- Активный Network Guard по умолчанию выключен; пассивная диагностика и `syszen net bench` доступны без него.
- Windows-порт в этом срезе не получает сетевой QoS. Реальный Wi-Fi, канал с выраженной очередью и bufferbloat shaping требуют отдельной живой A/B-проверки; рост FPS не заявляется.

## v1.2.1 (2026-12-18)

Patch-релиз поверх v1.2.0: исправления безопасности, корректности сигналов, восстановления после сбоев и калибровки kernel-механизмов, а также снижение цены горячих путей. Формат конфига и дозы `aggressive` совместимы; новых зависимостей нет.

### Улучшено

- **Hot-path performance**: `SystemMetrics`, procfs scratch-буферы, Windows metrics/process/visible buffers и snapshot переиспользуются между tick; убраны повторный `EnumWindows`, клоны `active_roles`/eligible cgroup, лишние Vec/join и клонирование `applied` при reconcile io.latency/io.max, а helper больше не собирает вектор полей на каждую строку maps. Дозы, guardrails, journal intent, foreign ownership, rollback и restore-семантика не изменены.

- **Release verification**: CI проверяет документацию с запретом предупреждений, синтаксис shell/PowerShell-скриптов, layout Linux/Windows архивов и системной установки, а release workflow до публикации сверяет overlay веток, версию внутри бинарников, состав ровно трёх архивов и `SHA256SUMS.txt`. Право записи в репозиторий оставлено только publish job; остальные job работают с `contents: read` и не сохраняют checkout credentials. Дозы, guardrails и пользовательское поведение не изменены.

### Исправлено

- **Windows policy/bootstrap**: приоритет игры теперь задаётся как нижняя граница `AboveNormal` и не понижает исходные `High`/`Realtime`, а фон и stutter-clamp задают верхнюю границу и не повышают уже более низкий приоритет; журнал отклоняет невалидные исходные/предыдущие приоритеты. Добавлена команда `syszen daemon stop` на именованных stop/done событиях с ожиданием отката приоритетов, EcoQoS и схемы питания; `bootstrap.ps1` и `uninstall-task.ps1` используют её вместо принудительного завершения, а daemon fail-closed завершается без mutex, stop/done event или console handler. Релизный ZIP теперь сохраняет layout `packaging\windows`, а `install-task.ps1` без `-ExePath` находит и корневой `syszen.exe` архива, и `target\release\syszen.exe` репозитория. Относительные или корневые `APPDATA`/`LOCALAPPDATA` и XDG/HOME-пути больше не уводят конфиг, state, профили, incidents и журнал относительно рабочего каталога. Дозы `aggressive` не изменены, новых зависимостей и настроек не добавлено.

- **Freeze/IO mechanism calibration**: `io.weight` теперь записывается только при включённом iocost, который его исполняет; BFQ больше не считается механизмом `io.weight`, потому что использует `io.bfq.weight`. Без iocost ранее установленный `io.weight` overlay снимается с восстановлением исходного значения, а stutter IO-доза идёт через ограниченные `io.max` caps и deprioritizing `io.latency` target владельца Stutter с тем же TTL, expiry, rollback и bounded retry; `PermissionDenied` при снятии уже установленной IO-дозы больше не классифицируется как unsupported и не стирает overlay. Freeze и thaw считаются завершёнными только по подтверждению `cgroup.events` самого scope и его предков, а не по успешной записи `cgroup.freeze`; задержанное подтверждение ядра отслеживается на существующем tick без нового polling. Дозы `aggressive` не изменены, новых зависимостей и настроек не добавлено.

- **sched_ext mechanism calibration**: при включённом sched_ext `cpu.weight`, `cpu.idle` и uclamp не записываются как дозы, потому что BPF-планировщик может не реализовывать cgroup CPU callbacks; role-значения возвращаются к сохранённым исходным, а CPU-виновник stutter на TTL сужается через `cpuset` ниже topology background mask с throughput floor и единым владением с topology steering. Doctor прямо называет недоказанность пропорциональных контролей и действующие fallback-механизмы, а `syszen bench` маркирует себя как nice/yield probe (JSON schema v2, `proves_isolation=false`) и под sched_ext предупреждает, что изоляцию не доказывает. Дозы `aggressive`, guardrails foreground/видимых окон/игры/аудио/Protected и циклы опроса не изменены; новых зависимостей и настроек не добавлено.

- **Environment path validation**: относительные или корневые `XDG_*`/`HOME` больше не уводят конфиг, state, профили, incidents, lock и cgroup journal относительно рабочего каталога; используются существующие fallback-пути. Дозы `aggressive` не изменены, новых зависимостей и настроек не добавлено.

- **Kernel/device calibration**: выравнивание `memory.high`, сравнение квантования `memory.low/high` и пересчёт vmstat-страниц в байты используют реальный размер страницы вместо жёстких 4096 B; `pgscan_direct`/`pgsteal_direct` читаются по точным ключам, поэтому `pgscan_direct_throttle` не считается отсканированными страницами, а `allocstall_*` по-прежнему суммируется по зонам. PSI считается присутствующим только при строках `some`/`full`. `syszen doctor` предупреждает, когда leaf `memory.low` ограничен нулевыми предками cgroup; `io_weight_control` OK при iocost либо доступных `io.max`/`io.latency` fallback и WARN только когда действующего IO-механизма нет. Generic syszen не записывает чужие предки и не включает iocost молча; ancestor budget устанавливает только явный overlay машины, например `my-pc`. Дозы `aggressive` на 4K-машине не изменены, новых зависимостей, настроек и циклов опроса не добавлено.

- **Bounded PSS refresh**: policy больше не обновляет `smaps_rollup` для всех top-25 heavy-процессов одним пиком. `exe` top heavy перечитывается каждый tick, поэтому whitelist-, Protected- и Game-классификация остаётся свежей после `execve`; повторные чтения `smaps_rollup` выполняются только для Background-кандидатов, oldest-first и максимум по 8 за tick в спокойном desktop при TTL 15 секунд либо по 4 за tick в остальных режимах при TTL 4 секунды. Первое появление Background в top-25 и смена `exe` обогащаются сразу, а неудачная попытка чтения получает тот же TTL-backoff вместо повтора на каждом tick. Из policy убраны неиспользуемые чтения `io`, `status` и `oom_score_adj`; полный enrich для CLI и incident сохранён. Дозы `aggressive`, пороги и guardrails не изменены, новых зависимостей, настроек и циклов опроса не добавлено.

- **Helper hardening**: привилегированный helper теперь строго валидирует каждый запрос по команде (magic, version, флаги, диапазоны полей и правила attached fd) до авторизации, rate limit и любых побочных эффектов; malformed, truncated и oversized пакеты отклоняются без изменения состояния, а клиент проверяет ответ helper по команде и статусу и уходит в backoff при недоступности. Дорогая работа ограничена от флуда: `process_madvise` — per-peer token bucket, ZRAM compact/recompress и новый hardware apply — cooldown с `EAGAIN`, при этом ping, heartbeat владельца и restore не ограничиваются, чтобы rollback никогда не задерживался. Сокет helper остаётся `0666`, потому что демон — per-user служба без выделенной группы `syszen`; компенсация — авторизация каждой команды по `SO_PEERCRED`, owner/heartbeat-модель, строгая валидация и лимиты (подробно в `SECURITY.md`). При старте и выходе из `dry_run` daemon выполняет один ping без побочных эффектов, чтобы `helper.connected` отражал фактическую доступность, а не отсутствие операций; ping не создаёт backoff, не меняет счётчики операций и `last_action`. Дозы `aggressive` и легитимные батчи не изменены, новых зависимостей, настроек и циклов опроса не добавлено.

- **Signal correctness**: Responsiveness Risk больше не доверяет глобальному I/O PSI без материального подтверждённого I/O stall цели или corroborated fallback, а нечисловые/отрицательные входные сигналы не могут исказить score. Stutter DNA определяет цель по PID + `starttime`, verification ограничена фиксированным 10-секундным окном до/после и при смене identity цели или истечении окна отменяется с rollback вместо обучения на чужом процессе или другой фазе нагрузки. Удалены мёртвые поля без реального источника (`mem_busy_pct`, `freq_ratio`, `irq_rate_zscore` и неиспользуемые счётчики sample); thermal-причина теперь требует фактического thermal-backoff состояния. Sustained-active Background сохраняет прежние пороги входа и получил более низкие пороги выхода против флаппинга профиля, а profile sampling и сохранение разведены по отдельным таймерам. Дозы `aggressive`, guardrails и циклы опроса не изменены, новых зависимостей и настроек не добавлено.

- **Bounded maintenance**: Linux Janitor и `syszen clean` больше не обходят деревья без ограничений: общий бюджет сканирования и удалений делится между целями, глубина ограничена, symlink не раскрываются, а перед удалением проверяется identity объекта, поэтому подменённый файл или каталог не удаляется. При исчерпании бюджета результат помечается `truncated`; Janitor планирует продолжение через минуту только при реальном прогрессе, а CLI показывает нижнюю оценку размера и возвращает ненулевой код. Ready Room получил глобальный лимит сканирования shader-кэшей в дополнение к лимиту на корень и бюджету байтов, пропускает symlink-корни и подкаталоги, а `fadvise` открывает файл с `O_NOFOLLOW` и проверяет identity. На Windows clean получил тот же bounded-подход, проверку абсолютного существующего не-корневого `LOCALAPPDATA` и identity-проверки перед удалением; working-set trim ограничен числом попыток за tick по профилю (`balanced` 4, `aggressive` 8, `extreme` 16), а неудачный trim получает cooldown и не голодает остальные кандидаты. Дозы `aggressive`, guardrails foreground/видимых окон/игры/аудио/Protected и пороги trim не изменены; новых зависимостей, настроек и циклов опроса не добавлено.

- **Ownership/crash recovery (Linux и helper)**: Linux cgroup-мутации теперь предваряются write-ahead журналом в runtime-каталоге с `boot_id`, identity scope по пути и `st_dev`/`st_ino`, оригиналами, предыдущими и намеренными значениями восьми полей, `io.latency`/`io.max` и `cpuset.cpus`. После `SIGKILL`/crash recovery выполняется после daemon lock и до новой политики, восстанавливает только собственные значения, не трогает foreign-изменения и пересозданные scope, сохраняет неудачный restore как pending и не создаёт journal I/O при неизменном apply. Helper хранит EPP/GPU/watermark/THP в `/var/lib/syszen/hw-state` через `StateDirectory` с режимом `0600` и `boot_id`, записывает журнал до первой аппаратной мутации, работает fail-closed при недоступном журнале, сохраняет pending при ошибке restore и не журналирует `dma_latency`, который ядро снимает при закрытии fd. Дополнительно `clean`, Janitor и Ready Room блокируются при пустом, относительном, отсутствующем или корневом `HOME`. Дозы `aggressive` не изменены, новых зависимостей, настроек и циклов опроса не добавлено.
- **Anti-thrash Stutter и активный Background**: stutter-clamp больше не записывается как эксперимент, если текущий effective CPU/IO weight уже не выше дозы; доза при необходимости опускается ниже текущего веса, а невозможность применить реальное снижение, отмена или timeout verification и результат без заметного улучшения дают scope 5-минутный cooldown. В Gaming mode устойчиво активный обычный Background scope по существующим cgroup-счётчикам получает дозу профиля на ступень мягче, тогда как idle и очень тяжёлые scope, deferrable scope, Indexer, Game и Protected сохраняют прежнюю дозу. Новых циклов опроса, настроек и зависимостей не добавлено.
- **Corroboration для I/O PSI**: глобальный I/O PSI больше не создаёт мнимый stall в Stutter DNA и не эскалирует Deferrable Governor без подтверждения. Attribution использует I/O stall target scope, а governor дополнительно принимает активность диска и высокий writeback/dirty; без NVMe-телеметрии сохраняется прежний fallback на глобальный PSI. Дозы `aggressive`, `io.latency` targets, `io.max` и freeze duty-cycle при подтверждённой контенции не ослаблены, новых циклов опроса не добавлено.
- **Reconciliation safety**: смешанный Indexer+Background scope больше не получает базовый freeze; чистый не-deferrable Indexer сохраняет freeze, а all-deferrable mixed scope получает governor duty-cycle thaw. Stutter expiry ведётся отдельно для CPU и IO, неэффективный clamp снимается сразу после verification, а не дожидается TTL. Неудачная очистка overlay/cpuset при смене роли, потере deferrable-единства или выключении I/O shield/Freeze сохраняется в pending-reconcile с bounded retry вместо потери tracking; чужой cpuset/overlay не перезаписывается и не считается успешным применением. Подавленная PolicyMemory и неудачный DirectReclaim получают bounded backoff без record_cooldown и без разрушения sustained-active baseline. Дозы aggressive, веса, ioprio и io.max не ослаблены, новых циклов опроса, настроек и зависимостей не добавлено.

## v1.2.0 (2026-12-17)

Большое обновление арбитража ресурсов и самоконтроля демона. Все прежние функции сохранены, формат конфига обратно совместим, новых зависимостей нет.

### Новое

- **Resource Arbiter**: ограничения cgroup теперь принадлежат отдельным владельцам (`Role`, `Phase`, `Stutter`, `Thermal`, `Freeze`, `Deferrable`, `DynamicMemory`). Снятие одного overlay не стирает остальные, role reapply не уничтожает временные clamp, а значения, изменённые systemd, GameMode или администратором, считаются чужими и не перезаписываются. Неудачная транзакция откатывает уже записанные поля в обратном порядке.
- **Culprit Strike**: виновный фоновый scope выбирается по свежим дельтам CPU, throttling, памяти, `memory.high` events и I/O именно для доминирующей причины Stutter DNA, а не по lifetime totals или RSS. Foreground scope и scope того же приложения исключены.
- **I/O Latency Shield и Deferrable Governor**: при устойчивом I/O-давлении deferrable scope ступенчато получают `io.latency`, per-device `io.max`, CPU/IO веса и `cpu.idle`; верхний уровень при включённой заморозке использует ограниченный freeze duty-cycle и staggered resume. Существующие `io.max` caps никогда не ослабляются, отсутствующие kernel interfaces дают безопасный fallback.
- **Anon PSS attribution**: `smaps_rollup` разделяет `Pss_Anon`, `Pss_File` и `Pss_Shmem`. Кандидаты и бюджеты `MADV_COLD/PAGEOUT` опираются на резидентную анонимную память `Pss_Anon` без двойного вычитания `SwapPss`, а file-heavy scope обрабатываются через cgroup reclaim.
- **THP defrag guard**: в Gaming mode helper переводит только синхронные режимы `always`/`defer` в `defer+madvise` и восстанавливает исходное значение после игры или при остановке. Явные `madvise`/`never` администратора не трогаются. Отключается `enable_thp_tuning = false`.
- **Ready Room**: при входе в Gaming mode прогрев shader-кэшей ограничен бюджетом доступной памяти (64 MiB в норме, 16 MiB при умеренном давлении, пропуск при дефиците), обходит один уровень шард-каталогов Mesa, выбирает самые свежие файлы при ограниченном сканировании и имеет 10-минутный cooldown от флаппинга режима. Отключается `enable_ready_room = false`.
- **Janitor**: периодическая безопасная чистка кэшей выполняется вне игры и деградации overhead budget, агрегирует статистику всех целей и фиксирует результат в `last_action`. Отключается `enable_janitor = false`.
- **Aggressiveness profiles**: новый ключ `aggressiveness = balanced|aggressive|extreme` задаёт дозу фонового сжатия. По умолчанию включён `aggressive`: reclaim/pageout/pregame начинаются раньше, бюджеты `MADV_COLD/PAGEOUT` и чувствительность к PSI выше, Janitor чистит кэши с меньшего возраста, а в Gaming mode Linux сильнее снижает CPU/IO веса, `cpu.uclamp.max` и `memory.high` фона при более высоких весах игры и защищённых scope. На Windows невидимый фон получает EcoQoS и понижение приоритета по профилю, а cloud sync, индексаторы и backup — самую жёсткую дозу; foreground, видимые окна, игра и защищённые приложения (включая рендер/аудио дочерние процессы браузеров и медиа/коммуникации) не подавляются и восстанавливаются при возврате в фокус. `balanced` возвращает прежние консервативные дозы, `extreme` включается только явно.

### Легче в фоне

- **Overhead budget**: демон измеряет собственный tick/CPU/RSS, коалесцирует записи state/stutter/policy/telemetry JSON по изменению содержимого и heartbeat, а `epoll` спит до ближайшего реального дедлайна вместо фиксированной секунды.
- При устойчивой собственной перегрузке вспомогательные записи и maintenance плавно откладываются с гистерезисом восстановления; thaw/resume решения I/O governor при этом не замедляются.

### Исправлено и усилено (релизный аудит)

- **`syszen-helper` и systemd**: добавлена проверка совпадения `/proc/self/fdinfo/<pidfd>` `Pid:` с `req.pid` перед `process_madvise`; `HwBoostGuard` получил атомарный откат при ошибке первого применения и восстановление подсистем при отключении флагов через `SIGHUP`; в `syszen-helper.service` добавлен `-/sys/kernel/mm/transparent_hugepage` и `-`-префиксы `ReadWritePaths` для систем без необязательных sysfs-узлов.
- **Cgroup Resource Arbiter & Policy**: `memory.high` для фонового clamp выравнивается по странице (4096 B); `Background`/`Indexer` теперь явно ограничивают `memory.low`; сравнение значений учитывает квантование ядра (`cpu.uclamp` до 0.06, `memory.*` до 4096 B); временные ошибки отдельного scope больше не отключают `cpuset` глобально; `WorkloadPhase` и I/O governor больше не затирают веса `Aggressive`/`Extreme` профилей; снята верхняя граница 256 MiB для `Extreme` batch; убраны дублирующийся стартовый вызов Janitor, лишний повтор `io_resume_queue` при ENOENT/EACCES и «висячие» PSI fd при `EPOLLERR`.
- **UI и обвязка**: Cockpit корректно сбрасывает DOM-поля `Stutter DNA` и `Freeze Black Box` при `stutter == null`; исправлены аргументы запуска `gnome-terminal`/`xfce4-terminal` в Cinnamon-апплете; CI запущен и для PR в `my-pc`; полностью обновлён визуальный дизайн GitHub в стиле Precision Telemetry / Zen Enso (dark и light SVG).

### Конфигурация и совместимость

- Добавлены необязательные ключи `enable_thp_tuning`, `enable_ready_room`, `enable_janitor` (по умолчанию `true`), `deferrable_whitelist` (по умолчанию пуст) и `aggressiveness` (по умолчанию `aggressive`). Старые конфиги продолжают работать; для прежней консервативной дозы укажите `aggressiveness = balanced`. Фиксированные пороги памяти в конфиге по-прежнему имеют приоритет над автоматической шкалой профиля.
- Общая функциональность развивается в `main` и переносится в `my-pc` и `windows` с сохранением overlay каждой ветки; Linux-специфичные cgroup/THP механизмы остаются в Linux-части.

## v1.1.0 (2026-12-16)

Серьёзное обновление наблюдаемости и доказуемости действий без утяжеления фонового демона. Формат конфига обратно совместим; новых обязательных настроек нет.

### Новое

- **Freeze Black Box**: существующее кольцо Stutter DNA из 60 точек теперь даёт компактную сводку последнего пика — цель, stall, возраст, окно наблюдения, вероятную причину и уверенность. Отдельного цикла, хранилища и постоянных записей на диск не добавлено.
- **`syszen why`**: короткая команда объясняет последний фриз по чёрному ящику и показывает карточку микро-эксперимента; `syszen explain live` получил тот же вывод, а `--json` возвращает расширенный live JSON.
- **Micro-experiments**: обратимое действие по отдельному фоновому scope отображается как проверяемый эксперимент со статусом `verifying`, `completed` или `rolled_back`, stall до/после, reward и качеством Diff-in-Diff оценки. Вредный результат по-прежнему автоматически откатывается и учит Policy Memory.
- **Cockpit**: добавлены карточки Freeze Black Box и Micro-experiment. Они используют уже существующий SSE/poll/export payload и не создают дополнительных запросов.

### Легче и быстрее

- Классификация игр, защищённых процессов, индексаторов, браузеров и whitelist больше не выделяет lowercase-копии `comm`, `exe`, `cmdline` и `cgroup` на каждый вызов: сравнения стали ASCII case-insensitive и безаллокационными.
- Причина в каждой точке Stutter DNA хранится как статическая строка без аллокации.
- Обрезка `/proc/<pid>/cmdline` больше не удаляет ведущие пробелы по одному с квадратичным сдвигом строки.

### Совместимость

- Поля `blackbox` и `experiment` в live JSON добавлены аддитивно; прежние поля и команды сохранены.
- Общая функциональность развивается в `main` и переносится в `my-pc` и `windows` с сохранением их overlay.

## v1.0.1 (2026-12-16)

Patch-релиз с исправлениями производительности, безопасности и установки. Формат конфига обратно совместим; новых обязательных настроек нет.

### Исправлено

- Linux-daemon больше не просыпается на каждый хронический IO PSI сигнал: события коалесцируются, а `incidents.jsonl` пишется не чаще раза в 60 секунд, кроме смены режима. Это убирает лишние полные сканы процессов и раздувание журнала в простое.
- Stutter-действия больше не применяются к foreground-приложению и его scope: Chromium/Helium и другие активные приложения не будут сами себя душить CPU/IO clamp или reclaim.
- Подтверждённый rollback теперь надёжно учит Policy Memory даже при шумной Diff-in-Diff оценке, а cooldown вредного scope увеличен до 5 минут.
- Windows-daemon исключает foreground-приложение из stutter-действий, троттлит запись profile/runtime JSON, чистит stale process tracking и не запускает clean сразу при старте на давно включённой машине.

### Улучшено

- `game_whitelist` и `protect_whitelist` теперь работают и на Linux с теми же ключами конфига, что и на Windows; дубли и нечитаемые конфиги дают предупреждения.
- Тяжёлое обогащение процессов из `/proc` кратко кэшируется, поэтому активный tick стал дешевле.
- Привилегированный helper требует интерактивный UID для zram и gaming-hardware действий; zram-обслуживание не захватывает владение игровым железом.
- Пользовательский systemd unit получил sandboxing, а `make check` теперь честно проверяет форматирование, clippy и тесты.
- Ветка `my-pc`: deploy сохраняет существующий `/etc/syszen.conf`, обновляет его только явно и с backup, безопасно перезапускает helper socket/service; PKGBUILD переведён на Arch-пути и помечен как host-specific `znver4` пакет.
- Ветка `windows`: добавлены раздел «Требования (Prerequisites)», установка одной PowerShell-командой через bootstrap, понятные ошибки при отсутствующих `cargo`/`syszen.exe`, а release/autostart скрипты стали строже и безопаснее.

### Сборка и релизы

- CI и release handling выровнены для веток `main`, `my-pc` и `windows`; patch-фиксы выходят как `1.0.1`, `1.0.2` и далее, серьёзные обновления — как `1.1.0`, `1.2.0` и далее.

## v1.0.0 (2026-12-16)

First stable public release of `syszen` — built from the ground up in **zero-dependency pure-std Rust** (`0` external crates, `--offline --locked`).

### Core Architecture & Control Engines
- **Event-driven user daemon (`syszen daemon`)**: sleeps on `epoll` (`timerfd`, `signalfd`, `POLLPRI` PSI pressure triggers, `inotify` on `app.slice` for instant game/compile launch detection).
- **Socket-activated privileged helper (`syszen-helper`)**: communicates over `AF_UNIX` `SOCK_SEQPACKET` with `SO_PEERCRED`, `pidfd` (`SCM_RIGHTS`), `starttime` verification, `VmLck` guard, strict systemd sandboxing, and automatic heartbeat/disconnect rollback.
- **7-Axis Stutter DNA (`src/stutter.rs`)**: decomposes latency events across `cpu_runqueue_contention`, `direct_reclaim_stall`, `swap_thrash_refault`, `vram_gtt_spill`, `io_wait_contention`, `irq_dpc_latency`, and `thermal_limit` using `schedstat` (`run_delay`), PSI, `vmstat`, DRM/VRAM telemetry, and counterfactual Difference-in-Differences against the `psi_irq` control channel.
- **Causal Policy Memory (`src/profile.rs`)**: tracks outcome-driven action effectiveness per app (`profiles.tsv` `pol1=`) with 21-day half-life decay, LCB/UCB shrinkage (`W0 = 2.0`), 14d/30d suppression of counterproductive actions, and 3-session dose escalation.
- **WorkloadPhase State Machine (`src/policy.rs`)**: distinguishes active `Gameplay`, `Loading`, `ShaderCompile`, and `MenuIdle` states to protect loading screens from counter-productive memory trimming.
- **Predictive PSI + Refault PD Governor (`src/policy.rs`)**: smooth predictive pressure response with instant halt whenever `workingset_refault_anon > 100 pages/s`.
- **Core/SMT + IRQ `cpuset` Steering (`src/topology.rs`, `src/cgroup.rs`)**: builds `OnceLock<CpuTopology>` (`SMT`, `L3`, hybrid `P+E` scoring) and reads `/proc/interrupts` deltas to steer background scopes onto quieter cores while respecting foreign `cpuset` settings via RAII restore.
- **Thermal-Trajectory Horizon Governor (`src/policy.rs`)**: computes thermal time-to-limit (`TTL <= 60s / 30s / 15s`) and applies graduated pre-emptive throttling before hitting hard `83°C` backoff.
- **MangoHud + DRM `fdinfo` + Logistic `ResponsivenessRisk` (`src/telemetry.rs`)**: dynamic MangoHud CSV tailing (when present) and Linux DRM client metrics combined into a `0–100` responsiveness risk score.

### Observability, UI & Tooling
- **Live IPC & Telemetry Snapshots**: `$XDG_RUNTIME_DIR/syszen-state.json`, `syszen-stutter.json`, `syszen-telemetry.json`, plus append-only `incidents.jsonl` Flight Recorder.
- **Built-in Web Cockpit (`syszen ui` + `assets/cockpit.html`)**: localhost-only `127.0.0.1` HTTP server with SSE live streaming (`/api/events`), `?mini=1` Mini-HUD, DNS-rebinding `Host` protection, `#token=` auth, strict CSP, and standalone `syszen export-html`.
- **Cinnamon Desktop Applet (`packaging/cinnamon/syszen@local`)**: panel indicator displaying live mode, Stutter DNA peak, and Responsiveness Risk (`make install-applet`).
- **Full Diagnostic CLI**: `status`, `watch` TUI, `doctor`, `latency`, `history`, `explain [last|live|policy|<ts>]`, `bench` (ABBA scheduler contention benchmark), `config <check|show|init>`, `completions <bash|zsh|fish>`, `report`, `clean`.
- **Zero-Alloc Hot Path**: streamed `/proc/<pid>/stat` parser without extra per-PID file opens, `OnceLock` static hardware caches, and reused scratch buffers (~`4 MiB` daemon RSS, ~`2.5 MiB` helper RSS).
- **Atomic `SIGHUP` Config Reload**: rejects invalid configurations without interrupting running policy enforcement.

### Multi-Branch Support
- **`main`**: portable `x86_64` Linux build, auto-scaled memory thresholds (`0 = auto`), generic distro/sensor discovery.
- **`my-pc`**: tuned CachyOS profile for Ryzen 7 7800X3D (`-C target-cpu=znver4`), RX 6700, `sched_ext`, and hybrid ZRAM.
- **`windows`**: native pure-std Win32 FFI port (`EmptyWorkingSet`, `EcoQoS`, `SetPriorityClass`, `timeBeginPeriod` / High-Res Waitable Timer RAII, PowerShell scheduled task installer & Web Cockpit).
