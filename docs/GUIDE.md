<img src="../assets/guide.svg" width="100%" alt="Справочник">

[← syszen](../README.md) · [Релизы](https://github.com/alexico30/syszen/releases) · [Issues](https://github.com/alexico30/syszen/issues)

# Справочник syszen для Linux

[На главную](../README.md) · [Команды](#команды) · [Конфигурация](#конфигурация) · [Сеть](#сеть) · [FAQ](#faq)

## С чего начать

1. Выполните `syszen check`. Если увидите `OK`, служба работает и данные обновляются.
2. При `WARN` откройте `syszen doctor`. Например, `psi_io` говорит об ожидании ввода-вывода на всём компьютере.
3. При `FAIL` прочтите подсказку. Если служба остановлена, выполните `systemctl --user start syszen.service`, немного подождите и повторите проверку.
4. После фриза попробуйте `syszen why`. Для сохранения отчёта выполните `syszen export-html report.html`.

Для автоматизации используйте `syszen check --json`. Код выхода 1 означает ошибку проверки. Предупреждения допускают код 0.

## Команды

| Команда | Назначение |
| --- | --- |
| `syszen status [--json]` | Состояние демона, PSI, ОЗУ, ZRAM, GPU, NVMe, сети/Network Guard и топ процессов |
| `syszen why [--json]` | Последний фриз из чёрного ящика: цель, пик, возраст и причина |
| `syszen explain [last\|live\|policy\|<ts>]` | Причинный разбор инцидента, текущего состояния или Policy Memory |
| `syszen watch` | Живой TUI со спарклайнами и Stutter DNA |
| `syszen ui [--port=7878]` | Локальный Web Cockpit и Mini-HUD |
| `syszen doctor [--json]` | Проверка ядра, сокета, ZRAM, PSI, топологии, конфигурации, ancestor budget для `memory.low` и фактически действующих CPU/IO механизмов |
| `syszen history [--json]` | Хронология инцидентов, режимов и фаз нагрузки |
| `syszen bench [--json]` | Воспроизводимый ABBA nice/yield probe задержек планировщика; под sched_ext не доказывает изоляцию |
| `syszen net status/bench [--json]` | Пассивная сетевая диагностика и явный TCP-connect ABBA probe; bench не доказывает bufferbloat |
| `syszen latency [--json]` | Точность `clock_nanosleep` и дельта IRQ PSI |
| `syszen export-html <file>` | Автономный офлайн Flight Recorder |
| `syszen config <init\|check\|show>` | Создание, проверка и просмотр эффективной конфигурации |
| `syszen clean [--dry-run\|--apply]` | Безопасная ревизия и очистка временных файлов и кэшей |
| `syszen completions <bash\|zsh\|fish>` | Автодополнение для оболочки |
| `syszen report` | Markdown-отчёт для GitHub Issues. Проверьте содержимое перед отправкой |
| `syszen --version` | Версия сборки |

### Пример вывода

```text
◈ syszen 1.3.0 — pure-std causal governor
Daemon: running mode=desktop dwell=412s tick=15000ms age=120ms (live) profiles=23
Advised: cold=128.4 MiB pageout=42.0 MiB 5m_net=+38.5 MiB refault_health=good (0.012/GiB, factor=1.10x)
Helper: connected=true hw_boost=false ok=12 err=0 watermark=10 dma_lat=-1us profile=0:BOOTUP_DEFAULT
Network Guard: enabled=false connected=false applied=false degraded=false interface=- priority=false wifi_latency=false rps_mask=0 bufferbloat_guard=false bulk_scopes=0 ok=0 err=0 last_error=-
Telemetry: risk=8/100 (clean) | phase=desktop | FrameTime: unavailable (MangoHud log inactive) | PolicyMemory: 4 cells (2 trusted, 0 suppressed)
Governors: pred_psi=0.0ms/s refault_halt=false thermal_tier=0 bg_cpuset=auto
Mem: 22.8/31.2 GiB avail [####----------] 27% cached 5.2 GiB
```

## Возможности

### Диагностика вместо догадок

- **Stutter DNA** раскладывает фриз на семь осей: `cpu_runqueue`, `direct_reclaim`, `swap_thrash`, `vram_gtt`, `io_wait`, `irq_dpc` и `thermal`. Цель определяется парой PID + `starttime`, поэтому переиспользованный PID не наследует счётчики прежнего процесса; verification использует фиксированное 10-секундное окно до/после и отменяется с rollback при смене identity цели или истечении окна. Мёртвые сигналы без реального источника удалены: thermal-причина требует фактического состояния thermal backoff, а не только высокой температуры.
- **Freeze Black Box** хранит последние 60 точек в памяти. Команда `syszen why` показывает цель, пик stall, возраст события и вероятную причину без нового цикла опроса и постоянных записей на диск.
- **Честная телеметрия:** PSI, `schedstat`, `vmstat`, DRM `fdinfo`, температура, wake jitter и — если включён MangoHud — реальные frame times с median, p95, p99 и 1% low. Если данных нет, syszen прямо пишет `unavailable`, а не рисует выдуманный FPS. Responsiveness Risk учитывает глобальный I/O PSI только при материальном подтверждённом I/O stall цели или corroborated fallback, поэтому чужой io_uring wait не становится доминирующим сигналом.

### Каузальная политика

- **Diff-in-Diff** сравнивает эффект действия с контрольным каналом, чтобы не приписывать себе случайное улучшение фона.
- **Policy Memory** запоминает результат по приложению, причине и действию: полураспад доказательств — 21 день, вредные меры попадают в карантин, полезные могут осторожно усиливаться.
- **Micro-experiments:** обратимое действие над отдельным фоновым scope получает карточку «гипотеза → действие → stall до/после → reward → качество оценки» и автоматический rollback при ухудшении.
- **Predictive PSI + Refault PD** упреждает давление памяти и мгновенно тормозит вытеснение при всплеске `workingset_refault_anon`.
- **Resource Arbiter + Culprit Strike:** ограничения cgroup имеют владельцев (`Role`, `Phase`, `Stutter`, `Thermal`, `Freeze`, `Deferrable`, `DynamicMemory`): снятие одного overlay не стирает чужие, внешние изменения systemd/GameMode/администратора не перезаписываются, а виновный scope выбирается по дельтам счётчиков именно для доминирующей причины фриза и никогда не совпадает с foreground.
- **I/O Latency Shield + Deferrable Governor:** при устойчивом I/O-давлении фоновые deferrable scope ступенчато получают `io.latency`, `io.max`, веса и, на верхнем уровне, ограниченную заморозку с duty-cycle и staggered resume. Существующие caps никогда не ослабляются; `deferrable_whitelist` применяется только когда весь scope deferrable. Глобальный I/O PSI сам по себе не считается доказательством контенции: Stutter DNA опирается на I/O stall target scope, а эскалация governor требует подтверждения от foreground stall, активности диска или writeback/dirty; при подтверждённой контенции дозы `aggressive` не ослабляются. Без iocost `io.weight` не записывается: stutter IO-доза идёт через ограниченные `io.max` caps и `io.latency` target с TTL, откатом и bounded retry.
- **Aggressiveness profiles:** `aggressiveness = balanced|aggressive|extreme` задаёт дозу фонового сжатия. По умолчанию включён `aggressive`: reclaim/pageout/pregame начинаются раньше, бюджеты памяти и чувствительность к PSI выше, а в Gaming mode фон получает заметно меньшие CPU/IO веса, `cpu.uclamp.max` и `memory.high`. `balanced` возвращает консервативные дозы, `extreme` включается только явно.

- **Network Guard:** пассивная наблюдаемость сети всегда доступна через `syszen net status`, `doctor`, `status` и Cockpit: интерфейс и линк, очереди, IRQ/RPS, softnet, TCP retrans/timeouts, UDP errors, DNS, congestion control/qdisc/ECN и стабильные диагнозы без новых потоков и активного опроса. `syszen net bench` по явному запуску делает TCP-connect ABBA и честно помечает, что не доказывает bufferbloat. Активные изменения выключены по умолчанию (`enable_network_guard = false`) и включаются только в Gaming через отдельный `syszen-net-helper`: CAKE `diffserv4` с flow isolation и ack-filter, понижение только единогласно deferrable Background/Indexer scope до DSCP CS1 через nft `socket cgroupv2`, RPS steering для single-queue NIC и отключение Wi-Fi power save на время игры. Сокет net-helper — `0660` в отдельной группе `syszen-net` (создаётся systemd-sysusers, пользователь добавляется администратором), а сверх группы вызывающий проверяется по данным ядра: `SO_PEERCRED`, живой владелец `/proc/<pid>`, сессия с лидером того же uid и собственный `user.slice/user-<uid>.slice/`. Исходный root qdisc восстанавливается точно — вместе с handle и полным набором параметров `fq`, а не только по имени класса; если параметры нельзя воспроизвести (или встретился неизвестный ключ), apply закрывается fail closed как чужое состояние. Каждый механизм ведёт независимый progress/degraded, поэтому один сбой не скрывает здоровые механизмы и не держит guard в degraded после восстановления. IRQ affinity не изменяется (для этого net-helper понадобился бы `CAP_SYS_ADMIN`) и остаётся пассивной диагностикой. Bufferbloat shaping — отдельный opt-in и требует известных `net_up_mbps`/`net_down_mbps`. Чужие qdisc/nft/RPS/Wi-Fi значения не перезаписываются: конфликт даёт fail closed/Degraded, а свои изменения журналируются с readback и откатываются при выходе из Gaming, dry-run, отключении конфига, heartbeat timeout и shutdown.

### Режимы, фазы и железо

- **WorkloadPhase** различает `Gameplay`, `Loading`, `ShaderCompile` и `MenuIdle`, поэтому не мешает подгрузке ассетов агрессивной чисткой памяти.
- **Core/SMT и IRQ steering** уводит только `Indexer` и единогласно deferrable scope с горячих ядер игры и прерываний, сохраняя чужие лимиты и откатывая `cpuset.cpus` через RAII. Обычный интерактивный `Background` cpuset-ограничение не получает: на Linux он может быть видимым окном второго монитора или целью alt-tab. Маска считается от parent/online CPU, а не от уже зажатого scope, распределяется по физическим ядрам и составляет 1/2 логических CPU в `balanced`, 3/8 в `aggressive` и 1/4 в `extreme`. При включённом sched_ext пропорциональные `cpu.weight`/`cpu.idle`/uclamp не считаются доказанными дозами и не записываются как таковые; CPU-виновник stutter временно сужается через `cpuset` ниже background mask с единым владением у topology steering; обычный `Background` при этом всегда ограничен balanced-профилем и мягкими throughput/memory floor для stutter, dynamic `memory.high` и thermal horizon; жёсткие дозы остаются только `Indexer` и единогласно deferrable работе.
- **Thermal Horizon** прогнозирует время до троттлинга и плавно снижает нагрузку заранее, а не после жёсткого сброса частот.
- **Anon PSS Attribution + THP Guard:** `smaps_rollup` разделяет `Pss_Anon`, `Pss_File` и `Pss_Shmem`: бюджет `MADV_COLD/PAGEOUT` ограничен реальной анонимной памятью, file-heavy scope уходит в cgroup reclaim, а THP defrag в игре мягко переводится из `always/defer` в `defer+madvise` с восстановлением и без вмешательства в явную политику администратора. Policy перечитывает `exe` top heavy каждый tick для свежей классификации, а повторные `smaps_rollup` выполняет только для Background ограниченными порциями oldest-first; первое появление и смена `exe` не ждут очереди.
- **Daemon Overhead Budget:** демон измеряет собственный tick/CPU/RSS, коалесцирует записи runtime JSON по hash и heartbeat, спит в `epoll` до ближайшего реального дедлайна и при устойчивой перегрузке плавно откладывает вспомогательную работу, не задерживая I/O governor.
- **Ready Room + Janitor:** при входе в игру shader-кэши прогреваются по бюджету доступной памяти и свежести файлов с cooldown от флаппинга режима, глобальным лимитом сканирования и без следования symlink; безопасная чистка кэшей не конкурирует с игрой за I/O, ограничена общим бюджетом сканирования и удалений, проверяет identity удаляемых объектов, агрегирует статистику и фиксирует результат в `last_action`. Если бюджет исчерпан при реальном прогрессе, Janitor продолжит работу через минуту; `syszen clean` честно показывает усечённый результат и предлагает повторный запуск.
- Автоматически подхватываются **cgroup v2**, **ZRAM**, **MGLRU**, **sched_ext**, **AMDGPU** и **MangoHud**, если они есть в системе.

### Интерфейсы

- CLI для статуса, диагностики, истории, бенчмарков и причинного разбора инцидентов.
- Терминальный TUI `syszen watch` со спарклайнами и Stutter DNA.
- Локальный Web Cockpit на `127.0.0.1` с SSE-потоком и компактным Mini-HUD.
- Автономный HTML Flight Recorder, Cinnamon-апплет и shell completions для Bash, Zsh и Fish.

## Архитектура

На Linux привилегии разделены между тремя процессами:

| Компонент | Ответственность |
| --- | --- |
| **`syszen`** | Непривилегированный пользовательский демон, CLI, TUI и Cockpit. Спит в `epoll`, управляет только пользовательским поддеревом cgroup v2 и публикует локальную телеметрию. |
| **`syszen-helper`** | Привилегированный помощник, запускаемый systemd socket activation по требованию. Проверяет вызывающего по `SO_PEERCRED`, строго валидирует каждый запрос по команде до побочных эффектов и ограничивает флуд дорогих команд, не задерживая ping, heartbeat владельца и restore; выполняет только allowlisted действия, откатывает их по таймауту, отключению или сигналу, а после crash восстанавливает аппаратные значения из persistent journal до приёма клиентов. Сокет `0666` нужен per-user демону без выделенной группы `syszen` и компенсируется авторизацией каждой команды, owner/heartbeat-моделью, строгой валидацией и лимитами. |
| **`syszen-net-helper`** | Отдельный привилегированный сетевой помощник, запускаемый systemd socket activation только для opt-in Network Guard. Имеет только `CAP_NET_ADMIN` без `CAP_SYS_ADMIN`; сокет `0660` в группе `syszen-net`, и сверх группы вызывающий проверяется по kernel-данным (`SO_PEERCRED`, живой владелец `/proc/<pid>`, сессия с лидером того же uid, свой `user.slice/user-<uid>.slice/`), затем — owner/heartbeat и rate limits. Принимает ограниченное typed desired state без команд, путей и shell от клиента и сам выводит фиксированные argv `tc`/`nft`/`ip`/`iw`. Перед мутацией пишет journal intent/before/readback и per-mechanism progress в `/var/lib/syszen/net-state`; чужие qdisc/nft/RPS/Wi-Fi значения не перезаписывает, исходный qdisc восстанавливает с точными параметрами и handle, а свои изменения откатывает при выходе из Gaming, dry-run, отключении конфига, heartbeat timeout, сигнале или crash recovery. |

## Конфигурация

Создать конфиг с комментариями, проверить его и применить без перезапуска демона:

```bash
syszen config init
syszen config check
syszen config show
systemctl --user reload syszen.service
```

Если новый конфиг нарушает инварианты, демон отвергнет его и продолжит работу на предыдущей рабочей конфигурации.

### Профили агрессивности (`aggressiveness`)

| Профиль | Автопороги памяти (`cold` / `pageout` / `pregame`) | Бюджет `madvise` (batch / pregame / max) | PSI `some10` | Возраст кэшей Janitor |
| --- | --- | --- | --- | --- |
| `balanced` | `34%` / `22%` / `44%` | `1x` / `1x` / `1x` | `1.0x` (базовый) | `clean_max_age_days` |
| `aggressive` *(по умолчанию)* | `40%` / `28%` / `50%` | `2x` / `2x` / `2x` | `0.6x` | `<= 7` дней |
| `extreme` *(opt-in)* | `46%` / `34%` / `56%` | `4x` / `3x` / `3x` | `0.3x` | `<= 3` дней |

В Gaming mode обычный `Background` scope, не являющийся единогласно deferrable, всегда ограничен balanced-профилем: видимое окно второго монитора может выглядеть idle по счётчикам ровно до момента alt-tab, поэтому sustained-active не используется как прокси видимости. Единогласно deferrable scope и `Indexer` получают настроенный профиль и жёсткие дозы; для обычного `Background` stutter CPU/IO weight не опускается ниже 20/40, IO-fallback сохраняет floor 64/32, 32/16 или 16/8 МиБ/с по эскалации, direct reclaim ограничен 64 МиБ, thermal cap не ниже 20, а dynamic `memory.high` применяется только к scope, все процессы которого idle не менее 60 секунд и который не sustained-active, с floor 512 МиБ и снятием clamp при недавней активности. Новых циклов опроса не добавляется. Profile sampling каждые 10 секунд и сохранение каждые 60 секунд используют отдельные таймеры и не сдвигают друг друга. Stutter-clamp применяется только если он реально снижает текущий effective CPU/IO weight, а отменённая, просроченная или не давшая заметного улучшения verification ставит scope на 5-минутный cooldown вместо повторения шумового эксперимента. Reconciliation safety: смешанный Indexer+Background scope не получает базовый freeze, Stutter expiry ведётся отдельно для CPU и IO, неэффективный clamp снимается сразу после verification, а неудачная очистка overlay/cpuset и подавленные PolicyMemory/неудачный DirectReclaim получают bounded retry/backoff без потери tracking и без разрушения sustained-active baseline; жёсткие дозы aggressive/extreme сохранены только для `Indexer` и единогласно deferrable работы.

Ключевые опции: `aggressiveness`, `enable_thp_tuning`, `enable_ready_room`, `enable_janitor`, `deferrable_whitelist`; Network Guard добавляет opt-in `enable_network_guard` и независимые `net_priority`, `net_wifi_latency`, `net_rps_steering`, `net_bufferbloat_guard`, `net_up_mbps`, `net_down_mbps`, `net_probe_target`. Фиксированные пороги (`low_mem_cold_mb`, `low_mem_pageout_mb`, `pregame_flush_avail_mb` > 0) перекрывают автошкалу профиля.

## Сеть

Для наблюдения используйте `syszen net status`. При активном VPN проверьте, какой маршрут и интерфейс видит система. Счётчики туннеля могут отличаться от показаний физического адаптера. Статус `enabled=true` означает, что механизм разрешён настройками. Фактическое применение проверяйте отдельно по `applied`.

Если нужны активные изменения, администратор добавляет пользователя в группу командой `sudo usermod -aG syszen-net "$USER"`. После нового входа запустите `sudo systemctl enable --now syszen-net-helper.socket`. Установите `enable_network_guard = true` и проверьте `dry_run` в конфигурации. Затем выполните `syszen config check && systemctl --user reload syszen.service`.

Проверка `syszen net bench` инициирует соединения с тестовым узлом. Задержка соединения включает путь до него. По одному такому тесту установить причину потерь или повышенной задержки нельзя.

## Безопасность

- Пользовательский демон не требует root и управляет только собственным cgroup-поддеревом.
- Helpers проверяют вызывающего через `SO_PEERCRED` и работают в systemd-песочницах: `syszen-helper` дополнительно использует `pidfd` и `starttime`, а отдельный `syszen-net-helper` имеет только `CAP_NET_ADMIN`, принимает ограниченное typed desired state без команд, путей и shell от клиента и выполняет только фиксированные сетевые операции.
- Web Cockpit слушает только `127.0.0.1`, проверяет `Host` и токен, а также отдаёт строгий Content-Security-Policy.
- syszen не инжектит DLL или `LD_PRELOAD`, не использует `ptrace`, Vulkan-слои и чтение памяти игр.
- Настройки тюнинга откатываются через RAII при выходе, отключении helper или получении сигнала. Перед первой мутацией Linux-демон записывает write-ahead журнал cgroup в runtime-каталог: `boot_id`, identity scope (относительный путь плюс `st_dev`/`st_ino`), оригиналы и намеренные значения полей, `io.latency`/`io.max` и `cpuset.cpus`. После `SIGKILL` или crash следующий запуск до новой политики восстанавливает только значения, всё ещё равные записанным syszen; чужие изменения и пересозданный scope с тем же путём не трогаются, а неудачный restore остаётся pending для повторной попытки. Helper аналогично хранит оригиналы EPP, AMD GPU level/profile, watermark и THP в `/var/lib/syszen/hw-state` (`StateDirectory`, режим `0600`, проверка `boot_id`) и не применяет boost, если журнал нельзя записать. `dma_latency` не журналируется: ограничение снимается ядром при закрытии fd. Неизменный apply журнал не переписывает, новых циклов опроса не добавляется; в `dry_run` recovery откладывается до выхода из dry-run. Network Guard аналогично журналирует intent/before/readback и прогресс по каждому механизму в `/var/lib/syszen/net-state`, не перезаписывает чужие qdisc/nft/RPS/Wi-Fi значения и при конфликте переходит в Degraded вместо борьбы с администратором; исходный root qdisc восстанавливается с точными параметрами и handle, а свои изменения откатываются при выходе из Gaming, dry-run, отключении конфига, heartbeat timeout и shutdown.

Модель угроз и порядок сообщения об уязвимостях: [SECURITY.md](../SECURITY.md).

## FAQ

<details>
<summary><strong>Это замена GameMode?</strong></summary>

Нет. syszen сосредоточен на замкнутом контуре задержек и памяти: диагностике причин фризов, фоновых scope, Policy Memory и проверяемых обратимых действиях, а не только на переключении профиля при запуске игры.

</details>

<details>
<summary><strong>Нужен ли root?</strong></summary>

Основной демон работает от обычного пользователя. Root нужен для установки и запуска небольших системных helper, которые выполняют ограниченные наборы привилегированных аппаратных и сетевых действий по требованию.

</details>

<details>
<summary><strong>syszen обещает рост FPS?</strong></summary>

Нет. Проект не продаёт магические проценты. Он измеряет давление и задержки, объясняет вероятную причину, применяет минимальную обратимую меру и проверяет, помогло ли это на конкретной системе.

</details>

<details>
<summary><strong>Нужен ли интернет во время работы?</strong></summary>

Нет. Демон, CLI и Cockpit работают локально. Для сборки нужен Rust toolchain, но сторонние крейты не загружаются.

</details>

<details>
<summary><strong>Что произойдёт, если действие ухудшит ситуацию?</strong></summary>

Micro-experiment фиксирует ухудшение, действие откатывается, а Policy Memory снижает доверие к такой мере для приложения и причины фриза. Повторные вредные попытки могут отправить её в карантин.

</details>
