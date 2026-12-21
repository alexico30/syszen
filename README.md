<p align="center">
  <img src="assets/hero.png" width="100%" alt="syszen — светящийся диск чёрной дыры на фоне звёзд">
</p>

<p align="center">
  <strong>Находит причины фризов и ограничивает фоновую нагрузку во время игры.</strong><br>
  <sub>syszen 1.3.0 • Linux и Windows • Rust без сторонних крейтов • MIT</sub>
</p>

<p align="center">
  <a href="https://github.com/alexico30/syszen/releases/latest"><strong>↓ Скачать</strong></a> ·
  <a href="#быстрая-установка">Установка</a> ·
  <a href="#проверка">Проверка</a> ·
  <a href="docs/GUIDE.md">Справочник</a> ·
  <a href="CHANGELOG.md">Что нового</a>
</p>

> **Для ПК автора** откройте [инструкцию my-pc](README.my-pc.md). Установка занимает одну команду — `make deploy-my-pc`.

## Проверка

После установки подождите несколько секунд и выполните **одну команду**.

| Где | Команда |
| --- | --- |
| Linux, включая Arch и CachyOS | `syszen check` |
| Windows, в PowerShell из папки с программой | `.\syszen.exe check` |

**OK** — служба работает, данные свежие. **WARN** — служба работает с ограничениями. **FAIL** — проверка не прошла. Для подробностей замените `check` на `doctor`. Если видите `dry_run`, включено только наблюдение.

## Если игра зависла

- После фриза выполните `syszen why`, чтобы узнать вероятную причину.
- Во время игры syszen может временно ограничить тяжёлые фоновые задачи.
- Если задержки выросли, syszen пытается отменить изменение и запоминает результат.

<a id="быстрая-установка"></a>
<img src="assets/launch.jpg" width="100%" alt="Быстрая установка">

### Linux

Для обычного ПК выбирайте **Linux x86_64** из [релизов](https://github.com/alexico30/syszen/releases). Нужны systemd, cgroup v2, PSI и GNU Make. Сверьте архив с `SHA256SUMS.txt`, распакуйте и откройте терминал в каталоге с `Makefile`.

<details>
<summary><strong>Собрать из исходников вместо загрузки архива</strong></summary>

Понадобятся Git, компоновщик, стабильный Rust и Cargo. После сборки продолжайте в этом же каталоге.

```bash
git clone --branch main https://github.com/alexico30/syszen.git
cd syszen
make test
make build
```

</details>

```bash
sudo make install-system
sudo usermod -aG syszen-hw "$USER"
```

Полностью выйдите из сеанса и войдите снова, чтобы применилось членство в группе. Затем запустите помощник и пользовательский демон.

```bash
sudo systemctl enable --now syszen-helper.socket
systemctl --user daemon-reload
systemctl --user enable --now syszen.service
syszen check
```

Если служба только запустилась, дайте ей несколько секунд и повторите `syszen check`.

<details>
<summary><strong>Обновление и удаление на Linux</strong></summary>

Перед обновлением остановите демон командой `systemctl --user stop syszen.service`. Установите новую версию тем же способом и повторите команды запуска. Если раньше выполняли `make install-user`, проверьте `type -a syszen` и `systemctl --user cat syszen.service`. Старая копия в `~/.local` и личный юнит могут иметь приоритет над системными. Для перехода на системную установку удалите прежнюю личную копию через `make uninstall-user`.

Для удаления откройте папку установки и выполните команды ниже.

```bash
systemctl --user disable --now syszen.service
sudo make uninstall-system
systemctl --user daemon-reload
```

Пользовательские настройки сохранятся. Если помощник сообщил о незавершённом откате, сохраните его журнал и проверьте `journalctl -u syszen-helper -u syszen-net-helper`.

</details>

### Windows

Скачайте архив **Windows x86_64** для Windows 10 или 11. Распакуйте в постоянный каталог и откройте в нём PowerShell. Задача автозапуска использует полный путь к EXE.

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File .\packaging\windows\install-task.ps1
Start-ScheduledTask -TaskName syszen-user-daemon
Start-Sleep -Seconds 5
.\syszen.exe check
```

[Сборка с MSVC, запуск и удаление](https://github.com/alexico30/syszen/blob/windows/README.windows.md) · [Ветка Windows](https://github.com/alexico30/syszen/tree/windows)

<a id="команды"></a>
<img src="assets/tools.jpg" width="100%" alt="Команды">

| Команда | Что покажет |
| --- | --- |
| `syszen why` | Последний фриз и пик задержки |
| `syszen history` | События в хронологическом порядке |
| `syszen explain last` | Подробности последнего события |
| `syszen watch` | Живые графики в терминале |
| `syszen ui` | Локальную панель с адресом для браузера |
| `syszen export-html report.html` | Самостоятельный HTML-отчёт для разбора без демона |

Для скриптов есть `syszen status --json` и `syszen history --json`. Полный список доступен через `syszen help`.

<a id="архитектура"></a>
<img src="assets/core.jpg" width="100%" alt="Архитектура">

<img src="assets/architecture.svg" width="100%" alt="Замер нагрузки, диагностика, временное ограничение фона, проверка и возможный откат">

На Linux демон работает от имени пользователя. Доступ к оборудованию и управление сетью вынесены в два отдельных процесса. На Windows работают механизмы Win32, включая приоритеты процессов, EcoQoS и схемы питания. Набор метрик зависит от ОС и драйверов.

[Устройство демона](docs/NEXT_LEVEL_ARCHITECTURE.md) · [Методика измерений](docs/MEASUREMENTS.md) · [Модель безопасности](SECURITY.md)

<a id="конфигурация"></a>
<img src="assets/options.jpg" width="100%" alt="Настройки">

На Linux можно начать с наблюдения. Выполните `syszen config init`, в созданном файле установите `dry_run = true` и проверьте настройки перед применением.

```bash
syszen config check && systemctl --user reload syszen.service
```

<details>
<summary><strong>Сеть и Network Guard</strong></summary>

Пассивная диагностика доступна через `syszen net status`. Активные изменения сети по умолчанию выключены. Для них нужны группа `syszen-net`, новый сеанс, активный сокет `syszen-net-helper.socket`, параметр `enable_network_guard = true` и отключённый `dry_run`. Перед включением посмотрите [настройки](docs/GUIDE.md#сеть) и ограничения для VPN.

</details>

<a id="ветки"></a>
<img src="assets/platform.jpg" width="100%" alt="Платформы">

| Ветка | Для кого |
| --- | --- |
| [main](https://github.com/alexico30/syszen/tree/main) | Большинство ПК с Linux x86_64 |
| [my-pc](https://github.com/alexico30/syszen/blob/my-pc/README.my-pc.md) | Персональная конфигурация Ryzen 7 7800X3D и Radeon RX 6700 с `znver4`, UID 1000 и `MemoryLow=12G` |
| [windows](https://github.com/alexico30/syszen/blob/windows/README.windows.md) | Windows 10 и 11 x86_64 |

## Безопасность

Панель открывается на `127.0.0.1`. Ссылка содержит токен доступа, оставьте её у себя. Перед публикацией отчёта проверьте имена процессов и пути. Об уязвимостях сообщайте [приватно](SECURITY.md).

## FAQ

**Вырастет ли FPS?** Цель проекта — сократить задержки и редкие длинные кадры. Сравнивайте одинаковые сцены и время кадра. Без свежего лога MangoHud на Linux данные о кадрах могут быть недоступны.

[Другие вопросы](docs/GUIDE.md#faq) · [Все команды Linux](docs/GUIDE.md#команды) · [История версий](CHANGELOG.md)

## Разработка

`make check` запускает форматирование в режиме проверки, Clippy и тесты. Для Windows используйте [инструкции ветки](https://github.com/alexico30/syszen/blob/windows/README.windows.md).

[GitHub Actions](https://github.com/alexico30/syszen/actions/workflows/ci.yml) · [Лицензия MIT](LICENSE)

---

<p align="center"><img src="assets/logo-dark.svg" width="44" alt="syszen"><br><sub>syszen　 /　 Linux + Windows</sub></p>
