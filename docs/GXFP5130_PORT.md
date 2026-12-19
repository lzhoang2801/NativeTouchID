# Портирование Goodix GXFP5130 в NativeTouchID — этапы 1–6

Статус: **этапы 1–3 live-проверены; этапы 4–6 реализованы локально и покрыты
synthetic/unit-тестами; live-проверка этапов 4–6 не выполнялась** (нет
подтверждённого валидного PSK и отдельного согласования на live-команды).
Live-проверки этапов 2 и 3 выполнены через временный OpenCore-профиль на
флешке (без установки kext в `/Library/Extensions`); read-only probe,
`GetVersion`/`0xA8`, `QueryMcuState`/`0xAF→0xAE`, `0x82`, chip id и отказ
bridge-команд без root подтверждены на сенсоре. Временный профиль удалён с
флешки, `refind.conf` восстановлен из бэкапа.

Цель порта: заставить работать нативный Touch ID (System Settings, sudo/PAM, `ntidctl`)
с сенсором **Goodix GXFP5130**, подключённым через eSPI-mailbox и GPIO, на macOS 15.8.3
(на текущей машине проверялась Hackintosh-конфигурация Huawei MateBook).

Ограничения, принятые на этапе 1:

- не менять OpenCore EFI/конфиг, NVRAM, kexts в `/Library/Extensions`, разделы Windows и
  прошивку сенсора без отдельного подтверждения;
- не прошивать сенсор и не выполнять опасные persistent-команды (в частности provisioning
  с перезаписью PSK и production-write);
- перед `sudo`, загрузкой kext/демона и перезагрузкой согласовывать действия и план
  восстановления;
- факты, полученные из исходников Linux-драйверов, отделены от подтверждённых на macOS
  наблюдений; открытые вопросы перечислены в разделе «Риски и открытые вопросы».

---

## 1. Текущая архитектура NativeTouchID и точки интеграции

### 1.1 Kext

`NativeTouchID.kext` сейчас содержит один сервис `NativeTouchID`, матчущийся на
`IOResources`. Он не является драйвером сенсора: его задача — патчи/взаимодействие с ACM
и публикация EOS-моста.

- `NativeTouchID/kext/NativeTouchIDService.{hpp,cpp}` — сервис `IOResources`,
  публикует `apple-coprocessor-version`, ждёт `IOBSD`.
- `NativeTouchID/kext/NativeTouchIDUserClient.{hpp,cpp}` — user client с типом
  `NTID_USER_CLIENT_TYPE` (`0x4E544944`), ABI v2, методы 0..4:
  `GetStatus`, `SetAvailability`, `GrantMatchCredential`, `PublishEOSBridge`,
  `UnpublishEOSBridge`.
- `NativeTouchID/common/NativeTouchIDShared.h` — общий ABI kext/daemon:
  `NTID_ABI_VERSION = 2`, `NativeTouchIDStatusOut` с флагами
  `ACMPatched`, `ACMSymbolsReady`, `BiometryEnabled`, `EOSPropertySet`,
  `EOSNubPublished`.
- `NativeTouchID/kext/Info.plist` — единственный personality
  `com.lzhoang2801.NativeTouchID` с `IOProviderClass = IOResources`,
  `IOUserClientClass = NativeTouchIDUserClient`; зависимости от Lilu и KPI iokit/libkern.

Точка расширения по принятому решению: **отдельный IOKit-сервис внутри существующего
`NativeTouchID.kext`**, а не изменение ABI существующего сервиса. Это позволяет сохранить
совместимость `NativeTouchIDUserClient` и одновременно получить отдельный ABI для
GXFP5130-транспорта.

### 1.2 Daemon

`ntidd` — root-only демон (`NativeTouchID/daemon/core/ntid_daemon_main.cpp`):

- допускает режимы без root: `--list-sensors`, `--probe-only`, `--tool`;
- в daemon-режиме требует root, открывает `NativeTouchID` UserClient (до 10 попыток с
  200 ms), проверяет `abiVersion == NTID_ABI_VERSION` и наличие
  `kNTIDStatusACMPatched`, иначе завершается;
- сейчас ищет сенсоры только через USB: `NTIDSensorDescriptor.usbMatches` +
  `IOServiceMatching(kIOUSBDeviceClassName)` / `IOServiceAddMatchingNotification`
  (`kIOFirstMatchNotification`, `kIOTerminatedNotification`);
- при обнаружении USB-сенсора вызывает `activateSession(driverID, vendorID, productID,
  entryID)`: создаёт драйвер через `NTIDSensorRegistry::createByID`, открывает его,
  запускает `NTIDBridgeResponder` (Unix-сокет `/var/run/ntid.sock`, bridge XPC/plist),
  настраивает link-local IPv6 на `BM_EOS_INTERFACE_NAME`, выставляет
  `setAvailability(true)` и публикует EOS-мост;
- сессия сенсора **не переживает** detach/terminate и перезапускается заново;
- `NTIDPowerMonitor` вызывает `prepareForSleep()` / `handleWake()` драйвера.

Интерфейс сенсора (`NativeTouchID/daemon/sensors/ntid_sensor.hpp`):

- `INTIDSensorDriver`: `descriptor()`, `probe()`, `open()`, `close()`, `serialNumber()`,
  `statusSummary()`, `startEnroll()`, `continueEnroll()`, `startMatch()`,
  `startPresenceDetect()`, `cancelOperation()`, `prepareForSleep()`, `handleWake()`,
  `handleControlCommand()`, `probeHardwareSummary()`, `runStandaloneTool()`;
- колбэки: `onFingerDown/Up`, `onCaptureFeedback`, `onEnrollProgress`,
  `onEnrollCompleted`, `onEnrollFailed`, `onMatchResult`, `onNoMatch`, `onLog`;
- `NTIDSensorDescriptor` содержит `id`, `displayName`, `vendor`, `usbMatches`,
  `capabilities`, `enrollSamples`, `serialFallback`;
- `NTIDSensorInitOptions` содержит `verbose`, `matchedVendorID/ProductID`,
  `matchedRegistryEntryID`, `driverOptions` (`--opt key=value`).

Реестр (`NativeTouchID/daemon/sensors/ntid_sensor_registry.cpp`):

- зарегистрирован только `goodix533c` (`Goodix GF5288/GM168SEC USB Fingerprint Sensor`,
  capabilities `MatchOnHost | EncryptedTransport`, 12 samples);
- `autoSelect()` перебирает драйверы и оставляет первый, чей `probe()` успешен;
- `formatSensorList()` печатает `usb=none`, если `usbMatches` пуст, и вызывает `probe()`
  для каждого драйвера;
- daemon-режим отфильтровывает дескрипторы с пустым `usbMatches`, поэтому ACPI-сенсор
  сейчас не сможет попасть в `watchedSensors` без изменения модели обнаружения.

### 1.3 Драйвер goodix533c

`NativeTouchID/daemon/sensors/goodix533c/`:

- USB transport и собственный протокол GF5288/533C;
- PSK читается из `/var/db/NativeTouchID/goodix533c.psk` (32 raw байта или 64 hex);
- слот `0xBB010002` используется для Windows DPAPI blob; `extract-psk` умеет выгрузить
  DPAPI blob из слота сенсора для расшифровки на Windows через
  `Tools/decrypt_psk.bat`;
- `probeHardwareSummary()` возвращает строку с `psk_sha256=<64 hex>`, которую использует
  установщик;
- биометрия: match-on-host, matcher Milan (`libgoodix_milan.a`), хранилище шаблонов
  `NTIDTemplateStore` (opaque blob на запись, привязан к `driverID`, каталог
  `/var/db/NativeTouchID/templates`).

### 1.4 TLS-PSK в daemon

`NativeTouchID/daemon/transport/ntid_tls_psk.{hpp,cpp}` реализует **урезанный TLS 1.2
PSK server**:

- `NTIDTlsPskServer`: PSK 32 байта, cipher
  `TLS_PSK_WITH_AES_128_CBC_SHA256` (`0x00AE`), состояние `AwaitClientHello` …
  `Established`/`Failed`;
- `parseHandshakeMsg()` ожидает одно handshake-сообщение целиком внутри одного TLS
  record (нет сборки handshake из нескольких record и разбора нескольких сообщений в
  одном record);
- `processInput()` обрабатывает handshake и после `Established` больше не принимает
  данные;
- `NTIDTlsPskSession`: хранит только client traffic keys (`clientEncKey[16]`,
  `clientMacKey[32]`, `clientSeq`), умеет только `decryptApplicationRecord()` для
  полного TLS record с 5-байтным заголовком; API для шифрования server-side записей,
  потоковой расшифровки/накопления plaintext и обработки фрагментации отсутствует.

Для GXFP5130 это нужно проверить и, вероятно, расширить (см. раздел 7).

### 1.5 Сборка и установка

- Xcode targets: `NativeTouchID` (kext), `ntidd`, `ntidctl`, статическая библиотека
  `goodix_milan`; `MACOSX_DEPLOYMENT_TARGET = 13.0`;
- submodule `Dependencies/goodix53x5-libfprint`; `HEADER_SEARCH_PATHS` включают
  `matcher/milan/compat`;
- OpenCV и SIGFM в проекте отсутствуют; для GXFP5130 используется собственная
  BSD-3-Clause реализация matcher без внешних зависимостей
  (`matcher/gxfp5130/`), шаблоны не байт-совместимы с форматом libfprint/OpenCV;
- `Tools/install_daemon.sh`:
  - ставит `/usr/local/libexec/ntidd`, `/usr/local/bin/ntidctl`,
    `/Library/LaunchDaemons/com.lzhoang2801.ntidd.plist`;
  - перед заменой/удалением сохраняет существующие plist/бинарники/`/var/db/NativeTouchID`
    в `/var/db/NativeTouchID-backups/<timestamp>/` (root-only, `0700`);
  - ищет `sensor_id` через `ntidd --list-sensors` (`present=1`, включая ACPI-сенсор
    `gxfp5130` с `transport=acpi`);
  - для `goodix533c` сохраняет прежний сценарий `<sensor_id>.psk`/`.dpapi` и проверку
    SHA-256 PSK по `psk_sha256=` из `--probe-only`; при наличии Windows-provisioned
    custom PSK выгружает `<sensor_id>.dpapi` для расшифровки на Windows через
    `Tools/decrypt_psk.bat`;
  - для `gxfp5130` требует валидный `/var/db/NativeTouchID/gxfp5130.psk` (32 raw или
    64 hex, regular file без symlink, `root:wheel 0600`) либо `<DIR>/gxfp5130.psk`;
    без него устанавливает файлы, но не запускает LaunchDaemon и не трогает сенсор.
    PSK никогда не читается из сенсора и не записывается в него; временные
    `<DIR>/gxfp5130.psk`/`.dpapi` удаляются после успешной установки.

---

## 2. Аппаратная часть, ACPI и GPIO

### 2.1 Подтверждённые факты из DSDT dump (не live)

Разобраны два dump по 628265 байт:

- временный `/private/var/folders/.../opencode/acpi-inspect-4610/DSDT.aml`
  (sha256 начинается на `d5169109…`, содержит `_PS3`);
- `/Users/line/Documents/Codex/2026-11-22/rfr/work/model/DSDT.aml`
  (sha256 начинается на `ed8dbd6a…`, содержит `XPS3`).

Они различаются ровно 2 байтами: checksum (offset 10) и один байт по offset `0x10716`
(`_PS3` vs `XPS3`); SHA-256 обоих валиден. Содержимое `SPBA`/`_CRS` идентично.

ACPI-устройство `SPBA`:

- `_STA = 15`, `_UID = "1"`, `name = "GXFP5130"`, `compatible = "GXFP5130"`;
- `_CRS` (buffer `0x77`, 4 ресурса: `Memory32Fixed`, `GpioInt` и два `GpioIo`):
  1. `Memory32Fixed`: `0xFE800000`, length `0x1000`, flags `0x01`;
  2. `GpioInt` pin **75**: `GNUM(0x0902000B)` → группа 2, base `0x40`, pin `0x0B`;
     источник `\_SB.GPI0`; `ConnType = Int`, `GeneralFlags = 0x0001`,
     `IntFlags = 0x0010` (ExclusiveAndWake, Level, ActiveHigh);
  3. `GpioIo` pin **304**: `GNUM(0x090C0010)` → группа 12, base `0x120`, pin 16;
     `write-done-gpios`, `ConnType = Io`, `GeneralFlags = 0x0001`,
     `IntFlags = 0x0002` (OutputOnly, ActiveLow), `PinConfig = 2` (PullDown);
  4. `GpioIo` pin **301**: `GNUM(0x090C000D)` → группа 12, base `0x120`, pin 13;
     `read-done-gpios`, те же флаги, что у pin 304.

`_CRS` патчится по offsets `0x23`, `0x46`, `0x69`.

Сверено с ACPICA (`rsserial.c`, `acrestyp.h`): `ACPI_ACTIVE_HIGH = 0`,
`ACPI_ACTIVE_LOW = 1`; `Level = 0`; `Consumer = 1`; `IoRestriction Output = 2`;
`PullDown = 2`.

### 2.2 Наблюдения в ioreg (текущая машина)

- `SPBA` — `IOACPIPlatformDevice`, `_STA = 15`, `_UID = "1"`, `name = "GXFP5130"`,
  `compatible = "GXFP5130"`, `IODeviceMemory = 0xFE800000` length 4096.
- `GPI0` — `IOACPIPlatformDevice`, `_STA = 15`, `name = "INTC1055"`,
  4 MMIO-окна по 65536: `0xFD6E0000`, `0xFD6D0000`, `0xFD6A0000`, `0xFD690000`;
  `IOInterruptControllers = ("io-apic-0")`,
  `IOInterruptSpecifiers = (<0e00000007000000>)`.
- В ioreg **не опубликованы** GPIO-ресурсы `_CRS` для `SPBA` как свойства устройства;
  их можно получить только разбором `_CRS` из kext (как это делает `VoodooI2C`, вызывая
  `evaluateObject("_CRS")` на `IOACPIPlatformDevice`).
- Загружены `org.coolstar.VoodooGPIO 1.1`, `VoodooI2C 2.9.1`, `VoodooI2CServices`,
  `VoodooI2CHID`, `Lilu 1.7.3`, `ECEnabler`, `AppleACPIEC`.
- `NativeTouchID.kext` на момент разведки не загружен.
- `VoodooGPIO.kext/Contents/Info.plist`: personality
  `VoodooGPIOTigerLakeLP` (`IOClass = VoodooGPIOTigerLakeLP`,
  `IONameMatch = ["INTC1055"]`, `IOProviderClass = IOService`), но в IOService tree
  экземпляров `VoodooGPIO*` нет (по IOKitDiagnostics все классы VoodooGPIO = 0).
  Исходники VoodooGPIO локально отсутствуют (пустой submodule). Копии
  `VoodooGPIO.kext` в бэкапах/OC-папках на Desktop не исследовались.

### 2.3 Ключевой блокер и варианты

**Не подтверждён способ управления тремя GPIO (pin 75/304/301) из macOS.** Без
`write-done`/`read-done` (два output GPIO) обмен с сенсором невозможен. Для первого
sync-этапа IRQ pin 75 можно не использовать (см. раздел 3), но два output GPIO
обязательны.

Возможные пути (требуют проверки на этапе 2):

1. **Через `VoodooGPIO`**: если удастся выяснить, почему `VoodooGPIOTigerLakeLP` не
   создается для `INTC1055` (несовпадение provider/ACPI, отсутствие нужной версии
   драйвера, проблемы с `IOService` matching), и получить экземпляр `VoodooGPIO` с API
   управления пинами. Исходников локально нет — сначала нужен read-only анализ
   бинарника/plist и диагностика IOKit matching.
2. **Прямой MMIO к контроллеру `GPI0`**: технически возможен, но без документации на
   регистры Tiger Lake LP GPIO и без учёта power/ownership/clocks это рискованно и
   может конфликтовать с прошивкой/другими ОС. Не делать без подтверждённого описания
   регистров и отдельного согласования.
3. **ACPI-методы/сторонний helper**: проверить, есть ли в DSDT методы `SHPO`/`GPCL` и
   что они делают; использовать только если это безопасный и документированный путь.

`VoodooI2CDeviceNub` — рабочий образец разбора `_CRS` из kext: он вызывает
`evaluateObject("_CRS")` на `IOACPIPlatformDevice`, парсит ACPI resources
(`VoodooI2CACPIResourcesParser::parseACPIGPIO`) и ищет GPIO-контроллер через
`IOService::serviceMatching("VoodooGPIO")` / `waitForMatchingService`. Это можно
повторить для получения индексов GPIO и IRQ, но не заменяет отсутствующий драйвер
контроллера.

### 2.4 Подтверждено по live ACPI архивам (`hackintosh-acpi.tar.gz` / `hackintosh-acpi-dsl.tar.gz`)

Архивы живой ACPI-таблицы распакованы вне репозитория (read-only исходные данные):

- `aml/DSDT` имеет sha256
  `d5169109bc305e829bd8760f09529089dd55f831665c2c682502ca4057c68d10`
  и **байт-в-байт совпадает** с ранним временным dump `DSDT.aml`. Отличие от
  `model/DSDT.aml` (`ed8dbd6a…`) по-прежнему только в `_PS3`/`XPS3` + checksum.
- В `SSDT1`–`SSDT18` нет дополнительных описаний `SPBA`, `GXFP5130`, `HW_FP`
  (все SSDT — OEM ID `HUAWEI`, таблицы платформы Intel: DptfTabl, Pmax_Dev,
  CpuSsdt, SaSsdt, IgfxSsdt, TcssSsdt, MlgTable, Tpm2Tabl, WmiTable, UsbCTabl,
  PtidDevc, TbtTypeC, RPL-P, xh_adlLP, SocGpe, SocCmn, PcdTabl). `SSDT12`/`SSDT13`
  лишь вызывают `\_SB.SHPO`/`SGOV` для других пинов (WAKG/EDMX), т.е. методы
  `\_SB.*` — общий GPIO-хелпер платформы.
- `SPBA` в живом DSDT:
  - `_HID = _CID = "GXFP5130"`, `_UID = 1`;
  - `_STA` возвращает `0x0F` только если `HFTE && HWEP`, иначе `0`;
  - `_INI` безусловно вызывает `SHPO(0x0902000B, 1)`, `SHPO(0x090C0010, 1)`,
    `SHPO(0x090C000D, 1)` (переводит pin 75/304/301 в host ownership), затем при
    `HWEP == 0x02` подменяет `_HID`/`_CID` на `"SIL6250"`;
  - `_CRS` содержит 4 ресурса: `Memory32Fixed(0xFE800000, 0x1000)`, `GpioInt`
    pin `GNUM(0x0902000B)` = 75 и два `GpioIo` pin `GNUM(0x090C0010)` = 304 и
    `GNUM(0x090C000D)` = 301; offsets полей `GPIN/SPIN/CPIN` — `0x23`/`0x46`/`0x69`,
    значения подставляются через `GNUM`.
- `GPI0` в живом DSDT:
  - `_HID` = `"INTC1055"` (или `"PNP0C02"` при `GPHD == 1`), `_STA` = `0x0F`
    (или `0x08` при `GPHD == 1`);
  - `_CRS`: Interrupt `0x0E` (`Level, ActiveLow, Shared`) + 4 окна `Memory32Fixed`
    по `0x10000`: `SBRG + 0x6E0000`, `SBRG + 0x6D0000`, `SBRG + 0x6A0000`,
    `SBRG + 0x690000`. По live ioreg окна равны `0xFD6E0000`, `0xFD6D0000`,
    `0xFD6A0000`, `0xFD690000`, т.е. `SBRG = 0xFD000000`.
- В `\_SB` живого DSDT есть общий GPIO-хелпер `GPCL` + методы:
  - `GPCL` — `Package(0x12)` из 18 групп по 9 полей: `[0]` offset от `SBRG`,
    `[1]` число пинов, `[2]` `PADCFG` base, `[3]` `HOSTSW_OWN`, `[4]` `PAD_OWN`,
    `[5]` `GPI_IE`, `[6]`/`[7]` lock/status, `[8]` `GNUM` base;
  - `GGRP(arg) = (arg & 0x00FF0000) >> 16`, `GNMB(arg) = arg & 0xFFFF`,
    `GADR(group, field) = GINF(group, field) + SBRG`; группа 12 (pin 301/304):
    `SBRG + 0x6A0000`, `npins = 0x19`, `PADCFG base = 0x880`,
    `HOSTSW_OWN = 0xB4`, `PAD_OWN = 0x2C`, `GPI_IE = 0x144`, lock/status = `0x88/0x8C`,
    `GNUM base = 0x120`; pin 301 = `0x12D`, pin 304 = `0x130`;
  - группа 2 (pin 75): `SBRG + 0x6E0000`, `npins = 0x19`, `PADCFG base = 0x9A0`,
    `HOSTSW_OWN = 0xB8`, `PAD_OWN = 0x38`, `GPI_IE = 0x148`, lock/status = `0x90/0x94`,
    `GNUM base = 0x40`; pin 75 = `0x4B`;
  - `SHPO(pin, value)`/`GHPO(pin)` работают с `HOSTSW_OWN` (`GADR(group,3) +
    (pin>>5)*4`, бит `pin & 0x1F`): `SHPO` пишет 1 для host ownership; по Linux
    `intel_pad_acpi_mode` bit=0 = ACPI ownership, bit=1 = host;
  - `GGOV` читает bit0 `PADCFG0` (`GPIOTXSTATE`), `GGIV` — bit1 (`GPIORXSTATE`),
    `SGOV` пишет bit0 `PADCFG0`; все три адресуют `PADCFG0` по
    `GADR(group,2) + pin*0x10`. Рядом есть `SGII` (bit23 `PADCFG0`), `SGRA`
    (bit20 `PADCFG0`), `SGWP` (bits 10..13 `PADCFG1` = `PADCFG0+4`), `GPC0/SPC0`
    (полный `PADCFG0`), `GPC1/SPC1` (`PADCFG1`), но их точная семантика (direction/
    pad mode/lock) по DSDT без документации Tiger Lake LP не подтверждена;
  - эти методы объявлены в scope `\_SB`, а не в `GPI0`; вызов из kext через
    `IOACPIPlatformDevice::evaluateObject("\\_SB.SGOV", ...)` / `GGIV` / `SHPO`
    технически возможен по объявлению API, но **на живой системе не проверялся**.
- Live ioreg подтверждает: `SPBA` — `IOACPIPlatformDevice`, `_STA=15`, `_UID="1"`,
  `name="GXFP5130"`, `compatible="GXFP5130"`, `IODeviceMemory=0xFE800000 len 4096`;
  `GPI0` — `IOACPIPlatformDevice`, `_STA=15`, `name="INTC1055"`, 4 MMIO-окна
  64 KiB, `IOInterruptSpecifiers=(<0e00000007000000>)`. GPIO-ресурсы `SPBA._CRS` в
  ioreg свойствами не публикуются — их нужно извлекать вызовом `_CRS`.

Границы применимости этих выводов:

- `_INI` уже выполняет `SHPO(..., 1)` на boot; наша реализация не должна повторно
  менять ownership без необходимости, но может read-only проверить `GHPO`.
- `SGOV` меняет только output latch (`GPIOTXSTATE`), но не настраивает direction/
  pad mode. До подтверждения полной последовательности настройки (например,
  `PADCFG0` direction + `GPIOTXSTATE` через `SPC0`/`SGOV` или безопасный тест
  через ACPI) нельзя считать GPIO backend готовым к реальному обмену.
- `VoodooGPIO` на живой системе не создал экземпляр для `INTC1055`; причина не
  установлена. Наша реализация не должна зависеть от него как от обязательного
  компонента.

---

## 3. Транспорт eSPI mailbox

Источник: `research/gxfp5130-linux/kernel/transport/` (`gxfp_espi_tx.c`,
`gxfp_espi_rx_sync.c`, `gxfp_espi_rx_irq.c`, `gxfp_espi_common.c`),
`kernel/hw/gxfp_gpio.c`, `gxfp_mmio.c`.

### 3.1 MMIO и TX

- Mailbox MMIO: `0xFE800000`, размер `0x1000`; доступ qword-ами (8 байт), с barrier
  после записи/чтения.
- TX-буфер: максимум `0x200` байт.
- Формат TX-обёртки: `8 + mp_len + pad`, `pad` до выравнивания `mp_len` на 8:
  - `[0] = 0xF0` (magic);
  - `[1..2]` = `mp_len` little-endian uint16;
  - `[3] = (b0 + b1 + b2) & 0xFF`;
  - `[4..5]` = `seq16` little-endian;
  - `[6..7]` = два нулевых байта;
  - `[8..]` = MP frame;
  - хвост дополнен нулями до 8-байтной границы.
- `seq16` инициализируется `0x8881` и перед каждой записью инкрементируется
  (`atomic_inc_return & 0xFFFF`).
- После записи qword-ами — импульс `write-done`:
  `0` → 50 µs → `1` → 4000 µs → `0` → 200 µs.
- `gxfp_espi_xfer()` после TX ждёт 1000 µs и вызывает **синхронное** чтение RX.

### 3.2 RX

- Окно RX: offset `0x200` от начала mailbox, максимум `0xE00` байт (читается
  qword-ами).
- MP head: `[flags = type << 4][len16 LE][sum]`,
  `sum = (b0 + b1 + b2) & 0xFF`; типы `0xA` (CMD), `0xB` (TLS), `0xC` (NOTICE);
  `mp_len < 0x6C00`; `total = 4 + mp_len`.
- Sync RX (`gxfp_espi_read_assemble`):
  - читает первый chunk окна, без полной валидации head (в sync-пути `validate_head =
    false`, но `mp_len` извлекается и `total` проверяется на границы `rx_cap`);
  - для каждого следующего chunk: `pulse(read-done)` (1 → 50 µs → 0 → 200 µs
    clear delay) + ожидание `15000 µs` (`GXFP_DEFAULT_TIMEOUT_US`), читает chunk;
  - в конце — ещё один impulse `read-done`;
  - ошибка/таймаут приводят к `-EIO` / `-EMSGSIZE` / `-EBADMSG`.
- IRQ RX (`gxfp_espi_rx_irq.c`):
  - Linux использует threaded IRQ с `IRQF_ONESHOT | IRQF_NO_AUTOEN`, fallback на
    `IRQF_TRIGGER_HIGH`;
  - IRQ включается только после успешного старта;
  - по прерыванию валидирует head (`validate_head = true`), читает chunks, по
    завершении ставит `read_done = 1`, кладёт tap в rxq, затем thread сбрасывает
    `read_done = 0`.
- Для первого bring-up можно опираться на **sync RX** и не трогать IRQ pin 75, но
  это всё равно требует `write-done` и `read-done`.

### 3.3 Linux UAPI как ориентир для разреза kext/daemon

`/dev/gxfp` (Linux):

- `open` требует `CAP_SYS_ADMIN`, допускается один reader;
- `write`: `[gxfp_tx_pkt_hdr][payload]`, где `mp_flags = type << 4`, payload ≤ 508;
  драйвер сам добавляет MP header;
- `read`: `[gxfp_tap_hdr 32 байта][MP payload]`, поля заголовка: `len`, `type`,
  `_rsvd0`, `ts_ns`, `head16[16]` (первые 16 байт payload); максимум payload
  128 KiB;
- `poll` и ioctl `GXFP_IOCTL_FLUSH_RXQ`.

Это хорошая модель для нового macOS UserClient: kext отвечает за MMIO/GPIO/IRQ и
формирование tap-записей, daemon — за Goodix-протокол, TLS и алгоритмы.

---

## 4. Протокол Goodix и команды

Источник: `research/gxfp5130-linux/libfprint/libfprint/drivers/gxfpmoc/`
(`src/proto`, `src/cmd`, `src/flow`, `include/gxfp/proto/goodix_cmd.h`).

### 4.1 Каналы и команды

- MP type: `CMD = 0x0A`, `TLS = 0x0B`, `NOTICE = 0x0C`.
- Команды:
  - `0x01` — SEND_NOP / protocol init (используется в recovery);
  - `0x0E` — NOTIFY_POWER_STATE;
  - `0x20` — GET_IMAGE (async capture, payload `01 00` в автоматическом режиме);
  - `0x32` — FDT_DOWN, `0x34` — FDT_UP, `0x36` — FDT_MODE,
    `0xDA` — FDT_STATUS;
  - `0x82` — REG_READ;
  - `0x90` — UPLOAD_CONFIG_MCU (ожидается ACK `0xB0`);
  - `0xA1` — RESET_DEVICE (flags: MCU/SENSOR);
  - `0xA6` — READ_OTP;
  - `0xA8` — версия (payload `01`, в ответе ASCII-версия);
  - `0xAE`/`0xAF` — QUERY/TRIGGER_MCU_STATE: запрос `0xAF` с payload
    `55 <u16 timestamp>` и ожиданием ответа `0xAE`; ответ 20 байт:
    версия (byte 0), флаги (byte 1: bit0 POV image valid, bit1 TLS connected,
    bit3 locked и др.), счётчики изображений (byte 2), поля 3..8, 9..14, 15, 16..19;
  - `0xB0` — ACK;
  - `0xD0` — TLS_SERVER_INIT (payload `00 00`, async);
  - `0xD1` — D1 (unstick TLS);
  - `0xD2` — SET_SLEEP_MODE;
  - `0xD4` — TLS_UNLOCK (ожидает ACK; в userspace timeout 500 ms, в kernel
    `reset.c` — 15000 µs; расхождение нужно проверить на устройстве);
  - `0xD5` — TLS_UNLOCK_FORCE (async);
  - `0xE0` — PRODUCTION_WRITE_MCU (ожидает тот же cmd, timeout 2000 ms, 4 попытки);
  - `0xE4` — PRESET_PSK_READ (payload 8 байт: `u32 data_type`; ответ:
    `payload[0] == 0`, `u32 data_type` на +1, `u32 len` на +5, data на +9;
    ожидается тот же cmd, 4 попытки × 2000 ms).

`goodix_xfer` в `gxfpmoc` отправляет frame как `GOODIX_MP_TYPE_CMD` и ждёт
`GOODIX_MP_TYPE_CMD` с нужной командой (селектор по cmd).

### 4.2 Startup / recovery / shutdown

По `kernel` и `gxfpmoc`:

- startup: задержка 150 ms; до 3 попыток `get_version` (20 ms между), затем
  `query_mcu_state`; при ошибке версии — `recover_session(unstick_tls=1)` и повтор
  `get_version`;
- shutdown: `NOTIFY_POWER_STATE` (state 1) + sleep cleanup `D2`;
- recovery:
  - kernel-путь: power notify 1 (до 3 попыток), ожидание 200000 µs;
    опционально protocol init (`0x01`), TLS unlock (`0xD4`), sleep cleanup (`0xD2`,
    post-delay 200 ms), reset (`0xA1`) flags `0x03` (MCU|SENSOR) до 6 попыток с
    500 ms, ожидание 200000 µs;
  - userspace `gxfp_device_recovery()` (`device_recovery.c`): flush rxq, notify
    power, при `unstick_tls` — `D1`, NOP, TLS unlock; затем `SET_SLEEP_MODE`;
    при `reset_flag` — reset device; flush rxq;
  - reset не должен выполняться вслепую: на этапе 2 — только read-only команды
    (`0xA8`, `0xAE`, `0x82`/`0xA6` при необходимости), без `0xA1`, `0xE0` и
    provisioning.

Открытый вопрос: таймауты и точные задержки Linux-реализаций могут отличаться от
поведения реального сенсора на этой машине; проверять по трассам.

---

## 5. TLS-PSK, сессия, FDT и изображения

### 5.1 TLS-PSK

Источники: `tls_engine_mbedtls.c`, `tls_service.c`, `tls_cmd.c`, `PSK.md`.

- mbedTLS server, **TLS 1.2 only**, PSK 32 байта, identity `Client_identity`, cipher
  по умолчанию PSK AES128-CBC-SHA256.
- Отправка TLS: каждое complete TLS record упаковывается в MP
  `GOODIX_MP_TYPE_TLS` (`0x0B`), `send_tls_record_cb` вызывает
  `gxfp_dev_send_packet(type=0x0B, rec, rec_len)`; rxq 256 KiB.
- `tls_service_init`: `gxfp_cmd_tls_server_init` (`0xD0`, payload `00 00`, async),
  состояние `CONNECTING`, handshake timeout 20 s; после handshake (если
  `manual_pending_request == false`) автоматически вызывает `gxfp_cmd_get_image`
  (`0x20`, payload `01 00`).
- TCP/TLS plaintext: `mbedtls_ssl_read` вытягивает plaintext через `bio_recv`
  (rxq_pop); plaintext сканируется `gxfp_plain_scan_for_nonpov_image_chunks`.
- `tls_service_feed_tap_record`: для `hdr->type == 0x0B` передаёт payload в
  `gxfp_tls_engine_feed_cipher_record`; для других типов — в общий разбор событий.

### 5.2 Извлечение изображения из TLS plaintext

- Ищутся non-POV image chunks: Goodix body: старшая тетрада `cmd == 2`,
  `payload_len >= 5`, `payload[0] != 0xAA`.
- 5-байтный заголовок изображения, тело и CRC32-MPEG2 в последних 4 байтах;
  проверка CRC в image sink (`algo/image/plain.c`):
  `expected = b[-2] << 24 | b[-1] << 16 | b[-4] << 8 | b[-3]`
  (порядок байт специфичен для Linux-реализации).
- `gxfp_plain_image_sink_extract` возвращает `out_hdr[5]`, `out_body`,
  `out_body_len`.

### 5.3 Сессия и FDT

`flow/session.c`:

- `session_open`:
  1. открывает устройство, flush rxq;
  2. читает chip ID; если `chip_id == 0x2208` —
     `session_apply_milanl_cfg`: read OTP (`0xA6`), parse OTP cfg
     (`tcode`/`fdt_delta`/`dac`), default cfg template + OTP patch, checksum,
     upload config (`0x90`, ожидание ACK `0xB0`);
  3. требует ровно 32 байта PSK, инициализирует TLS service (`0xD0`);
  4. FDT flow init, применяет `fdt_delta` из OTP;
- `activate`: TLS handshake → `FDT_MODE_WAIT_UP`; после FDT UP — dark capture
  (`GET_IMAGE`), decode, сохранение dark frame, `FDT_MODE_IDLE`, `activate_complete`;
- `capture`: запрос `GET_IMAGE` → plaintext scan → decode → `FPN` subtract dark +
  stretch → `image_ready`;
- `await_finger_off`: `FDT_MODE_WAIT_UP`; `await_finger_on`: `FDT_MODE_WAIT_DOWN`;
  WAIT_UP retry budget 20 × 750 ms (~15 s);
- `wait`/`poll` event loop ходит в `gxfp_tls_service_step`, забирает tap-записи
  (CMD/NOTICE/TLS), обновляет FDT и вызывает callbacks.

FDT (`flow/fdt.c`):

- modes: `IDLE`, `WAIT_UP`, `WAIT_DOWN`;
- команды: `0x36` mode, `0x32` down, `0x34` up;
- статусы: `0x0002` down→up base, `0x0200` up, `0x0080`/`0x0082` reverse и др.;
- базовые таблицы `up_table_5130`/`down_table_5130` — 24 байта (10 entries),
  encoding с `FDT_UP_DEFAULT_OFFSET 0x15`, `FDT_UP_NOTOUCH_FALLBACK 0x1300`,
  `dac_offset` из OTP (`tcode`/`fdt_delta`);
- `feed_record` обрабатывает FDT_STATUS/DOWN/MODE/UP из CMD/NOTICE.

### 5.4 Декодирование изображения и FPN

`src/algo/image/decoder.c`:

- авто-детект режимов:
  - `MILANG_RAW`: `0x36 × 0xB0` (54 × 176), packed `0x39C0`;
  - `MILANG_NAV`: `0x36 × 0x10` (54 × 16), packed `0x0540`;
  - `CHICAGOH_RAW`: `0x40 × 0x50` (64 × 80), packed `0x1E00`;
  - `CHICAGOH_NAV`: `0x40 × 0x19` (64 × 25), packed `0x0960`;
  - U16LE-варианты: `0x2800` / `0x0C80`;
- допускаются длины: точная, `+4` (CRC tail), `+5` (header), `+5+4`;
- Milan 12-bit: nibble unpack, column-major → row-major transpose;
- Chicago 12-bit: с transpose, кроме `payload_len == 0x960`, либо U16LE.

`src/algo/image/fpn.c`:

- для каждого пикселя — абсолютная разница с dark frame;
- затем глобальный линейный stretch в 0..4095 по min/max внутренних пикселей
  `[1..rows-2][1..cols-2]`.

Размер итогового изображения в libfprint-драйвере GXFP: `img_width = 176`,
`img_height = 54`; 12-bit пиксели конвертируются в 8-bit `(p * 255) / 4095` для
`FpImage`.

---

## 6. PSK и provisioning

- GXFP5130 использует 32-байтный PSK для TLS-PSK. Сенсор хранит PSK в
  provisioning blob `BB010002`.
- `Goodix_Cache.bin` на `/Volumes/Untitled/ProgramData/Goodix/` (332 байта, mtime
  Jun 8 2024) проверен read-only: 324-байтный Windows DPAPI blob + 8-байтный
  trailing `seed8`, версия blob 1, provider GUID
  `df9d8cd0-1501-11d1-8c7a-00c04fc297eb`, master key version 1, master key GUID
  `c7a89b51-1143-4bde-bc09-e01e5bcdb8d6`, flags `0x4`, description 64 байта
  `"This is the description string.\0"`, `algCrypt = 0x6610` (AES-256),
  `algCryptLen = 256`, saltLen 32, hmacKeyLen 0, `algHash = 0x800e`, hashLen 512,
  hmac2KeyLen 32, dataLen 48 (32 байта PSK + padding), signLen 64. Формат
  соответствует `tools/unseal_bb010002.py`.
- **На macOS этот blob расшифровать нельзя**: нужен Windows DPAPI
  (`CryptUnprotectData` с профилем Windows-пользователя). `Tools/decrypt_psk.bat`
  расшифровывает `.dpapi` на Windows в `.psk`.
- **Актуальность cache не подтверждена** (mtime Jun 8 2024): не факт, что PSK
  сенсора до сих пор совпадает с сохранённым blob.
- Linux-путь (`gxfp_psk_tool --build-bb010002` + `--upload-bb010002`) генерирует и
  **перезаписывает PSK сенсора**, что ломает Windows Hello. Без явного согласия
  этот путь не использовать.
- `Goodix_Cache.bin` и любые PSK/DPAPI материалы не коммитить и не логировать;
  в логах допускается только SHA-256/идентификаторы, но не raw bytes.
- Существующий `install_daemon.sh` ожидает `<sensor_id>.psk`/`.dpapi` и
  `psk_sha256=` в `--probe-only`; для GXFP5130 нужно решить, как хранить PSK
  (`/var/db/NativeTouchID/gxfp5130.psk`, 32 raw или 64 hex, права 0600 root) и
  как проверять соответствие PSK сенсору без раскрытия секрета.

---

## 7. Матчер и биометрические требования

- libfprint GXFP-драйвер (`drivers/gxfp.c`): `img_width = 176`, `img_height = 54`,
  `DEFAULT_ENROLL_SAMPLES = 16`, scan type `press`, алгоритм SIGFM.
- PSK raw32 читается из `/var/lib/fprintd/gxfp/psk_raw32.bin` или из переменной
  `FP_GXFP_PSK` (в нашей port-архитектуре — из защищённого файла daemon).
- SIGFM (`libfprint/sigfm/sigfm.cpp`):
  - OpenCV SIFT + CLAHE (`clipLimit = 2.0`, tiles `4 × 4`);
  - `BFMatcher` с kNN = 2, ratio test `0.85`, `min_match = 5`,
    angle tolerance `0.10 rad`, length_match `0.05`;
  - C API: `sigfm_extract`, `sigfm_match_score`, `sigfm_serialize_binary`,
    `sigfm_deserialize_binary`, `sigfm_keypoints_count`, `sigfm_copy_info`,
    `sigfm_free_info`;
  - сериализация — бинарный формат (keypoints + descriptors).
- В NativeTouchID сейчас нет OpenCV и SIGFM; используется `libgoodix_milan.a`
  (matcher Milan). Для GXFP нужен отдельный matcher/template-формат, не
  смешивающийся с 533C. `NTIDTemplateStore` уже изолирует шаблоны по `driverID`,
  поэтому хранить SIGFM-blob можно как opaque bytes, но:
  - нужно добавить зависимость OpenCV + SIGFM в сборку (или реализовать
    совместимый алгоритм/сериализацию без OpenCV — отдельное решение);
  - **лицензии**: корень `gxfp5130-linux` — GPL-2.0, `libfprint/COPYING` —
    LGPL-2.1, `sigfm.cpp` — LGPL-2.1, `gxfpmoc/LICENSE` — MIT.
    NativeTouchID — BSD-3-Clause. Перед копированием кода нужно юридически
    проверить совместимость LGPL-2.1/OpenCV с лицензией проекта и способом
    линковки; при необходимости писать собственную реализацию по описанию
    алгоритма либо подключать как отдельную динамическую библиотеку с
    соблюдением LGPL-требований.
- **Решение этапа 5**: выбрана собственная независимая реализация matcher
  (`matcher/gxfp5130/gxfp5130_matcher.{hpp,cpp}`) под BSD-3-Clause, без
  OpenCV, без линковки и без копирования кода LGPL-2.1/GPL-2.0 upstream.
  Реализация следует описанному выше алгоритму и параметрам SIGFM:
  - вход: `DecodedImage` 12-bit → 8-bit (`p/4095*255`), CLAHE-подобное
    локальное выравнивание контраста (tiles `4×4`, `clipLimit = 2.0`,
    билинейная интерполяция LUT), DoG scale-space (3 октавы, 6 гауссовых
    слоёв, `sigma = 1.6`, 3 уровня DoG), ключевые точки с субпиксельной
    ориентацией по 36-бинной гистограмме градиентов и 128-байтовым
    дескриптором (`4×4` ячеек × 8 ориентаций, L2-нормировка, clamp 0.2);
  - сопоставление: ratio test `0.85` по евклидовым расстояниям (kNN=2),
    `min_match = 5`, уникальные пары точек, геометрическая согласованность
    пар по длине (`length_match = 0.05`) и углу (`angle_tol_rad = 0.10`),
    порог матча по умолчанию `40`; максимум 192 ключевых точки на кадр;
  - шаблон: собственный формат с magic `GXFM` (LE `0x4D465847`), версией
    `1`, размерами изображения, `enrolledSamples`, количеством samples и
    CRC32 IEEE в хвосте; координаты/scale/angle хранятся как LE float,
    дескрипторы — по 128 байт; лимиты: 32 sample, 256 keypoint/sample;
    десериализация валидирует CRC, версию, размеры, конечность float,
    диапазоны координат и точное совпадение длины; формат намеренно не
    совместим с OpenCV/libfprint `SigfmImgInfo`;
  - enrollment: 16 образцов (`enrollSamples` дескриптора GXFP5130),
    quality-report с числом ключевых точек и покрытием 4×4 сетки; adapt
    добавляет успешный probe к шаблону (максимум 8 adapted samples после
    enrolled, поддержка считается только по enrolled-образцам с
    `min_support = 1` и тем же порогом).

---

## 8. Целевая архитектура порта (предложение к этапам 2–5)

Разделение по аналогии с Linux kernel + userspace:

### 8.1 Kext: новый сервис `GXFP5130` внутри `NativeTouchID.kext`

Новый IOKit-сервис (условное имя `GXFP5130Service`, отдельный UserClient с
собственным типом/ABI) отвечает только за транспорт:

- матчинг `IOACPIPlatformDevice` `SPBA` (проверить реальный `_HID`/`name`/
  `compatible` и свойства; не трогать `NativeTouchID` personality);
- разбор `_CRS` через `IOACPIPlatformDevice::evaluateObject("_CRS")` по образцу
  `VoodooI2C`: извлечь MMIO-окно `0xFE800000`/`0x1000`, GPIO-ресурсы (pin 75/304/301)
  и IRQ-спецификатор;
- реализация GPIO backend: сначала попытаться найти рабочий `VoodooGPIO` для
  `INTC1055`; если недоступен — остановиться на диагностике, не писать в
  неизвестные MMIO-регистры `GPI0` без подтверждённой документации;
- отображение MMIO mailbox (`IOMemoryMap`/`mapDeviceMemoryWithIndex`), qword
  read/write с barrier;
- TX-обёртка (`0xF0`, len, checksum, seq16 `0x8881`, padding) и импульс
  `write-done`;
- RX sync (окно `0x200`/`0xE00`, chunks, `read-done` pulse, таймауты) и, позже,
  IRQ-путь (pin 75) с очередью tap-записей;
- UserClient ABI для daemon:
  - `GetInfo` (версия ABI, MMIO/GPIO состояние, статус IRQ);
  - `SendMP(type, flags, payload)` → TX + ожидание/чтение RX (или раздельные
    `Write`/`Read` как в Linux UAPI);
  - `ReadTap`/`Poll` (tap header + payload, `FlushRxq`);
  - опционально `RequestIRQ` / асинхронное ожидание tap-записей;
  - права: доступ только root/administrator (как у существующего UserClient).
- Все длительные паузы (4000 µs, 15000 µs, 200000 µs) реализовать с учётом
  контекста: короткие — `IODelay`, длинные — в sleepable-пути daemon/через
  разбиение, не блокируя прерывания и систему без необходимости.

Почему транспорт в kext, а протокол/TLS в daemon:

- MMIO и GPIO должны быть под контролем kext, как в Linux;
- TLS-PSK, Goodix framing, FDT и декодирование изображений проще и безопаснее
  держать в userspace (уже есть C++/CommonCrypto, отладка, тесты);
- daemon уже владеет `NTIDSensorDriver` и bridge responder.

### 8.2 Daemon: новый драйвер `gxfp5130`

- новый каталог `NativeTouchID/daemon/sensors/gxfp5130/` с драйвером
  `NTIDGxfp5130Sensor`:
  - `descriptor()`: id `gxfp5130`, display name, vendor Goodix, capabilities
    `MatchOnHost | EncryptedTransport`, `enrollSamples = 16`, serial fallback;
  - `probe()`: через UserClient проверить наличие сервиса/сенсора (без записи в
    сенсор; на этапе 2 — read-only `GetInfo`/версия);
  - `open()`: загрузить PSK, инициализировать транспорт, выполнить startup
    sequence, открыть сессию, активировать TLS/FDT;
  - `startMatch`/`startEnroll`/`startPresenceDetect`: FDT-ожидание пальца,
    `GET_IMAGE`, декодирование, FPN, SIGFM, вызовы callbacks;
  - `handleControlCommand()`: диагностические команды (`status`, `version`,
    `capture` в отладочном режиме, `recover` только по явному разрешению);
  - `prepareForSleep()`/`handleWake()`: power notify/sleep cleanup/recovery в
    соответствии с проверенным протоколом.
- расширить модель обнаружения:
  - либо добавить в `NTIDSensorDescriptor`/registry признак non-USB target
    (ACPI/IOKit service name) и в `ntid_daemon_main.cpp` watch по
    `IOServiceMatching(GXFP service)` + notifications, не ломая USB-путь;
  - либо отдельный watcher для `GXFP5130` service с тем же lifecycle
    `activateSession`/`deactivateSession`.
- расширить `formatSensorList()`/`--list-sensors`, чтобы GXFP5130 отображался
  без `usb=...` (например, `transport=acpi`), и `probeHardwareSummary()` для
  `psk_sha256=`/версии.
- `NTIDTemplateStore` и `NTIDBridgeResponder` уже ключуются по `driverID`,
  поэтому новый драйвер сможет использовать существующий enroll/match/bridge
  поток без смешения шаблонов с 533C; нужно проверить, что matcher-вызовы в
  responder не завязаны жёстко на Milan API.

### 8.3 Расширение TLS-PSK

Для GXFP5130 нужно проверить/добавить в `ntid_tls_psk`:

- накопление входящих TLS record'ов и handshake-сообщений across records,
  разбор нескольких handshake-сообщений в одном record (фрагментация и
  coalescing);
- обработку данных после `Established`: расшифровку application records
  потоково с сохранением `clientSeq` и накоплением plaintext, включая
  несколько record'ов в одном MP payload и разбиение MP payload по record'ам;
- при необходимости — шифрование server application records (проверить по
  трассе, шлёт ли Linux-host данные по TLS в GXFP-сценарии; по коду
  `tls_service.c` изображения идут от сенсора к host, а команды — по CMD);
- обработку ошибок/закрытия TLS, повторный handshake после recovery;
- тестовые векторы TLS 1.2 PSK для unit-тестов без сенсора.

---

## 9. Риски и открытые вопросы

| Область | Статус / риск | Что нужно проверить |
|---|---|---|
| GPIO доступ | **Подтверждено read-only live**: ACPI-методы `\_SB` работают через `IOACPIPlatformDevice` `_SB`; `GHPO=1` для write-done/read-done, маски методов `0x1f`, `GPCL` 18 групп; `SGOV`/pulse работают для read-only команд `0xA8` и `0xAF→0xAE`. Не проверены: длинные MP/TLS-обмены, chunked RX, IRQ pin 75, PADCFG RMW | следующий live-этап — MP/TLS-сессия и захват; не писать в `GPI0` и не делать reset/production без плана восстановления |
| Live ACPI | Подтверждено: live `DSDT` = `d5169109…` (совпадает с ранним dump); `SPBA`/`GPI0`/`GPCL`/`SHPO`/`SGOV`/`GGIV` разобраны; на живой системе `_SB` resolved, `acpi_path=1`, `GHPO=1`, `GGRP=12`, `GINF=0x6a0000`, `GADR=0xfd6a0880`, `GPCL count=18`, `_STA=15` | SSDT дополнительных описаний сенсора не содержат; проверить IRQ-путь и длинные обмены на этапе 3+ |
| IRQ pin 75 | Для sync RX не обязателен; IRQ-путь сложнее в kext | сначала sync bring-up; IRQ — после стабильного обмена |
| Тайминги | Linux-тайминги (4000/15000/200000 µs) и busy-wait | измерить на устройстве, не блокировать kext надолго |
| PSK | `Goodix_Cache.bin` — DPAPI, расшифровка только на Windows; актуальность cache неизвестна | получить `.psk` на Windows-разделе с профилем, проверить TLS handshake; не перезаписывать PSK сенсора |
| TLS | Текущий `NTIDTlsPskServer` не потоковый и не поддерживает фрагментацию/шифрование server app | расширить и покрыть тестами; проверить реальные TLS records от сенсора |
| Команды | Таймауты `D4` расходятся (500 ms userspace vs 15000 µs kernel) | подтвердить на трассе; не выполнять reset/production без подтверждения |
| Прошивка/PSK сенсора | `E0`, `BB010002` upload, `A1` reset могут изменить состояние | на ранних этапах только read-only (`A8`, `AE`, `82`/`A6` с осторожностью); recovery — только с планом восстановления |
| OpenCV/SIGFM | Решено в этапе 5: собственная BSD-3-Clause реализация `matcher/gxfp5130` без OpenCV/LGPL, исходники upstream не копировались | проверить качество/score на реальных изображениях GXFP5130 и при необходимости откалибровать порог; формат шаблона не совместим с libfprint/OpenCV |
| Matcher | GXFP5130 matcher, callbacks и lifecycle в `NTIDGxfp5130Sensor` реализованы локально; responder/store работают с opaque blob и изоляцией по `driverID`; Milan matcher/`goodix_milan` не менялись, 533C покрыт сборкой/тестами | live self-enroll/self-match, чужой палец, перезапуск daemon с шаблоном из store, adaptive/extend-enroll, калибровка порога; live-проверка этапа 6 не выполнялась |
| Kext/daemon ABI | Новый UserClient должен быть независим от ABI v2 | версионировать новый ABI, проверять в daemon |
| Daemon gating | daemon выходит без ACM patch и не смотрит ACPI-сенсоры | расширить standby/discovery; проверить на целевой macOS 15.8.3 |
| Установщик | `install_daemon.sh` адаптирован локально: non-USB `gxfp5130`, проверка `gxfp5130.psk` (формат/тип/права), отказ от запуска без PSK, сценарий Windows DPAPI, бэкап и очистка временных файлов; 533C-ветка сохранена | проверить установку/удаление на живой системе после получения валидного PSK и согласования `sudo`; live-установка не выполнялась |
| Код/лицензии | Исходники Linux — справочные, лицензии отличаются от BSD-3-Clause проекта | не копировать дословно без проверки; фиксировать происхождение кода |

---

## 10. Поэтапный план этапов 2–6

Каждый этап завершается коммитом в ветке `feat/gxfp5130`, отчётом и проверкой без
изменения системы, пока явно не согласованы загрузка kext/daemon, `sudo` или
перезагрузка.

### Этап 2 — низкоуровневый транспорт и read-only probe

Цель: доказать, что macOS-kext может управлять транспортом GXFP5130 и читать
идентификацию сенсора, не меняя его состояние.

- Реализовать в `NativeTouchID.kext` новый сервис + UserClient (без изменения ABI v2
  существующего сервиса):
  - matching `SPBA` / разбор `_CRS`;
  - backend GPIO (сначала проверить `VoodooGPIO`; при недоступности — остановиться на
    диагностике, не писать напрямую в `GPI0`);
  - MMIO map, TX wrapper, sync RX, tap-очередь/чтение;
  - read-only команды `GetInfo`, `Version` (`0xA8`), `QueryMcuState` (`0xAE`/`0xAF`);
  - метод `ReadRaw`/`WriteRaw` для диагностики с ограничениями и правами root.
- Добавить в daemon минимальный standalone-путь `--probe-only --sensor gxfp5130`
  (без запуска полного daemon/bridge), печатающий версию прошивки/чип и состояние
  MCU, без PSK и без изменения сенсора.
- Подготовить план восстановления перед любой загрузкой kext (бэкап текущего
  состояния kext/LaunchDaemons, способ загрузиться без нового kext, проверка
  `kextstat`, `-ntidoff`).
- Критерии приёмки:
  - `xcodebuild` проходит;
  - после согласованной загрузки: `SPBA` найден, MMIO читается, `write-done`/
    `read-done` подтверждены осциллографом/логом (или косвенно стабильными
    ответами), `0xA8` возвращает версию, `0xAF→0xAE` возвращает MCU state;
  - отсутствие записи в PSK/config/OTP; система и Windows-раздел не изменены;
  - без GPIO-доступа этап фиксирует результат диагностики и не переходит к этапу 3.

**Статус реализации этапа 2 (live-проверка выполнена):**

- Добавлен общий ABI `NativeTouchID/common/NativeTouchIDGxfpShared.h`:
  `GXFP5130Service` / `GXFP5130UserClient` (`NTID_GXFP_USER_CLIENT_TYPE
  0x47584650`, ABI 1), методы `GetInfo`, `GetVersion`, `QueryMcuState`,
  `ReadRaw`, `WriteRaw`.
- `NativeTouchID/kext/GXFP5130Service.{hpp,cpp}`: personality
  `com.lzhoang2801.NativeTouchID.GXFP5130` с `IOProviderClass=IOService`,
  `IONameMatch=["GXFP5130"]`; разбор `_CRS` (`Memory32Fixed`, `GpioInt`,
  два `GpioIo`); map MMIO index 0; ACPI GPIO backend через
  `\_SB.GHPO/GGIV/GGOV/GPC0/GPC1/SGOV`; TX wrapper/seq16/MMIO qword/GPIO
  pulse; sync RX chunk `0xE00`; Goodix body/MP framing/checksum; read-only
  `GetVersion` (`0xA8`) и `QueryMcuState` (`0xAF→0xAE`); строки диагностики
  пинов и ACPI в `GetInfo`.
- ACPI scope исправлен по live-диагностике: Apple
  `AppleACPIPlatformExpert::evaluateObject/evaluateInteger` принимает только
  4-символьное ACPI-имя относительно scope устройства и возвращает
  `kIOReturnBadArgument` (`0xe00002c2`) для полного пути длиннее 4 символов.
  Поэтому `GXFP5130Service` получает `\_SB` как `IOACPIPlatformDevice` через
  `acpiDevice->getParentEntry(gIOACPIPlane)` (`acpiScopeDevice`) и вызывает
  `GPCL`, `GHPO`, `GGIV`, `GGOV`, `GPC0`, `GPC1`, `GINF`, `GADR`, `GGRP`,
  `SGOV` 4-символьными именами относительно него; `_STA` читается на самом
  `SPBA`. Режим `acpi_path=1` (`kNTIDGxfpAcpiPathSbScope`) подтверждает этот
  путь. В `GetInfo` добавлены `NTIDGxfpAcpiProbe` (`scopeName`, результаты и
  значения `GHPO/GGRP/GINF/GADR/GPCL/_STA`) и `methodRet[5]/methodValue[5]`
  для каждого пина.
- `GXFP5130UserClient`: открытие разрешено без root (для
  `--list-sensors`/`--probe-only`), `ReadRaw`/`WriteRaw` требуют
  administrator. `ReadRaw` читает mailbox с alignment 8 и лимитом `0xE00`;
  `WriteRaw` пишет только TX-окно `0..0x200` без pulse `write-done` и без
  отправки команд сенсору.
- Безопасность этапа 2: `start`/`GetInfo` не делают GPIO-записей и не
  отправляют команд; `SGOV` вызывается только в `GetVersion`/`QueryMcuState`
  через `prepareGpiosForXfer()` после проверки `GHPO==1` для write-done и
  read-done. Если ACPI-методы/ownership недоступны, `gpioReady=0` и TX
  отказывает с `kIOReturnNotReady`, без прямых записей в `GPI0`.
- Daemon: `ntid_gxfp_client.{hpp,cpp}` и
  `sensors/gxfp5130/ntid_sensor_gxfp5130.{hpp,cpp}`; `--list-sensors`
  показывает `gxfp5130 transport=acpi present=...` (токен `$3` сохранён для
  `install_daemon.sh`); `--probe-only --sensor gxfp5130` печатает
  `GetInfo`-диагностику, версию (`0xA8`) и MCU state (`0xAF→0xAE`) при
  `gpio_ready=1`; `--tool info|version|mcu-state|read-raw` — read-only
  утилиты. На момент этапа 2 полный capture/TLS/enroll/match и non-USB
  daemon watch ещё не были реализованы (non-USB watch добавлен на этапе 3).
- Временный minimal test kext (`build/gxfp-test`, вне git) линкуется из
  `NativeTouchID_info.o`, `GXFP5130Service.o`, `GXFP5130UserClient.o` и
  stub, подписывается ad-hoc и кладётся только в копию профиля
  `EFI/OC-S0IX-NTID` на флешке. В stub обязательны C-функции `_start`/`_stop`
  (Mach-O символы `__start`/`__stop`) и `NativeTouchID_kern_start/stop`:
  без них `kmod_info.start=0`, и ядро отклоняет kext с
  `module start pointer is outside of kext range`.
- Live-проверка (18.12.2026, временный профиль на флешке):
  `kextstat` показывает `com.lzhoang2801.NativeTouchID (1.0.0)`,
  `ioreg` — зарегистрированный `GXFP5130Service`;
  `ntidd --probe-only --sensor gxfp5130` возвращает
  `abi=1 flags=0x7f provider=SPBA hid=GXFP5130 mailbox=0xfe800000/0x1000
  acpi_path=1 gpio_ready=1`.
  - write-done: `raw=304 enc=0x090c0010 owned=1 mask=0x1f
    pad0=0x84000200 pad1=0x00000066`, `ret=[0,0,0,0,0]`,
    `val=[1,0,0,0x84000200,0x66]`;
  - read-done: `raw=301 enc=0x090c000d owned=1 mask=0x1f
    pad0=0x84000200 pad1=0x00000063`, `ret=[0,0,0,0,0]`,
    `val=[1,0,0,0x84000200,0x63]`;
  - irq (только read-only диагностика, в sync RX не используется): `raw=75
    enc=0x0902000b owned=1 mask=0x1f pad0=0x80100101 pad1=0x0000104b`;
  - `acpi_probe`: `scope=1 name=_SB`, `GHPO=1`, `GGRP=12`,
    `GINF=0x6a0000`, `GADR=0xfd6a0880`, `GPCL type=1 count=18`, `_STA=15`;
  - `--tool info`/`--tool version`: прошивка `GF_GCC_EC_20067`, `raw_len=16`,
    `raw=47465f4743435f45435f323030363700`;
  - `--tool mcu-state`: `version=2 state_raw=0x00 flags=0x0(none)
    payload_len=20 reserved=310300000100006300000000000000000b0c`.
  - `--tool read-raw` без root корректно отказывает с требованием administrator;
    `WriteRaw`, PSK, TLS, FDT, enroll/match не запускались, сенсор и
    `/Library/Extensions` не изменялись.
- Локально `xcodebuild` kext и `ntidd` (Debug) проходят; `--list-sensors`
  выводит оба драйвера; без загруженного kext `--probe-only --sensor gxfp5130`
  завершается с ошибкой «kernel service not found».

### Этап 3 — kext↔daemon bridge и Goodix MP

Цель: стабильный обмен MP-кадрами CMD/NOTICE через UserClient.

- Реализовать в daemon слой `gxfp` transport (`send_mp`, receive tap records,
  flush, timeouts) и протокол `goodix_xfer` с селектором ответа по cmd.
- Реализовать базовые команды startup: `0xA8`, `0xAE`, `0x82`/`0xA6` (только
  read-only), `0x90`/`0x20`/`0xD*` пока не вызывать без отдельного согласования.
- Добавить `gxfp5130` драйвер в registry и non-USB discovery/watch в daemon,
  `--list-sensors` с `transport=acpi`; аккуратно сохранить USB-путь 533C.
- Добавить unit-тесты framing/checksum/MP parser на синтетических векторах.
- Критерии приёмки:
  - `ntidd --list-sensors` показывает `gxfp5130 present=1`, `goodix533c` не сломан;
  - `--probe-only` через daemon возвращает версию/MCU state через kext;
  - в логах только метаданные, без PSK;
  - тесты framing/MP проходят в CI/локально.

**Статус реализации этапа 3 (реализовано и live-проверено 18.12.2026):**

- ABI v1 расширен аддитивно: селекторы `SendMp=5`, `ReceiveMp=6`, `ReadRx=7`,
  `FlushRx=8`, флаг `kNTIDGxfpInfoBridgeReady`, `NTID_GXFP_MP_TX_PAYLOAD_MAX=500`
  и структуры `NTIDGxfpSendMpIn/ReceiveMpOut/ReadRxIn/ReadRxOut`; селекторы 0–4
  и ABI v2 не изменены. Все новые методы требуют administrator
  (`kIOClientPrivilegeAdministrator`).
- `GXFP5130Service` владеет MMIO/GPIO и кадрированием: `sendMp` собирает MP-кадр
  и вызывает `espiWrite`; `receiveMp` делает синхронный `espiRead` в буфер
  `4+0x6C00` с проверкой MP-заголовка/чексуммы; `readRx` отдаёт сохранённый кадр
  чанками до `0xE00`; `flushRx` сбрасывает только локальное состояние буфера.
  `start`/`GetInfo` по-прежнему не пишут GPIO.
- Daemon: `sensors/gxfp5130/gxfp5130_proto.{hpp,cpp}` (Goodix/MP framing,
  checksum, parser, построение `0x82`/`0xAF`, разбор chip id);
  `transport/ntid_gxfp_transport.{hpp,cpp}` повторяет синхронную модель
  kext/`gxfp_xfer` (send → 1 мс → один RX → разбор; при несовпадении/ошибке
  retry с задержкой 15 мс) и добавляет read-only команды `mp-version` (`0xA8`),
  `mp-mcu-state` (`0xAF→0xAE`), `reg-read` (`0x82`), `chip-id`, `read-otp`
  (`0xA6`). Новые команды работают через bridge и без root возвращают
  требование administrator.
- Non-USB discovery/watch: в `NTIDSensorDescriptor` добавлено
  `ioKitServiceName` (`GXFP5130Service` для `gxfp5130`), watcher обобщён на
  IOKit-сервис; USB-путь `goodix533c` (`27c6:533c`) сохранён.
- Тесты: `Tests/gxfp5130_proto_tests.cpp` (синтетические векторы framing,
  checksum, MP parser, chip id, MCU trigger) и `Tools/run_tests.sh`; шаг
  добавлен в `.github/workflows/main.yml`. Локально тесты проходят, Debug
  сборка `xcodebuild` успешна.
- Локальная проверка с загруженным старым test kext этапа 2: `--list-sensors`
  показывает `goodix533c ... present=0` и `gxfp5130 transport=acpi present=1`;
  `--probe-only` даёт `gpio_ready=1 bridge_ready=0`; bridge-команда без нового
  kext корректно сообщает `bridge not supported by loaded NativeTouchID.kext`.
  Обновлённый minimal test kext собран в `build/gxfp-test` (stub без Lilu,
  ad-hoc подпись, SHA-256 `a8083fb4692642307c533ef79b7bea1b70f4d2ebbc725a6a5697d48b2479b6c2`).
- Live-проверка этапа 3 (18.12.2026, временный профиль `EFI/OC-S0IX-NTID`
  на флешке; оригинальные `EFI/OC` и `OC-S0IX` не менялись):
  - загруженный kext: `com.lzhoang2801.NativeTouchID (1.0.0)`
    UUID `9D069943-B8A2-3CDC-8502-7EDA4B7769DA`, binary SHA-256
    `a8083fb4692642307c533ef79b7bea1b70f4d2ebbc725a6a5697d48b2479b6c2`;
    `/Library/Extensions/NativeTouchID.kext` отсутствует;
  - `--list-sensors`: `goodix533c usb=27c6:533c present=0` и
    `gxfp5130 transport=acpi present=1 ... gpio=ready`;
  - `--sensor gxfp5130 --probe-only` (без root):
    `abi=1 flags=0x0000027f ... gpio_ready=1 bridge_ready=1`, плюс
    `version="GF_GCC_EC_20067"`, `mcu_version=2 state_raw=0x00
    mcu_payload_len=20 mcu_reserved=3103...0b0c`;
  - без root `--tool mp-version` и `--tool chip-id` возвращают
    `requires administrator privileges`;
  - под administrator через bridge:
    - `mp-version`: `firmware="GF_GCC_EC_20067" ascii_valid=1 raw_len=16
      raw=47465f4743435f45435f323030363700`;
    - `mp-mcu-state`: `version=2 state_raw=0x00 flags=0x0(none)
      payload_len=20 reserved=310300000100006300000000000000000b0c`;
    - `reg-read 0:4`: `data=a2042500`;
    - `chip-id`: `chip_id=0x2504 expected_gxfp5130=0x2504 match=1
      expected_milanl=0x2208 milanl_match=0` (0x2504 — GXFP5130/ChicagoHS,
      0x2208 — MilanL);
    - `read-otp` (`0xA6`): `Operation timed out`; по эталону
      `session.c` OTP-bootstrap (`0xA6`) выполняется только при
      `chip_id == 0x2208`, для 0x2504 этот шаг не нужен;
  - `0x90`/`0x20`/`0xD*` не вызывались, PSK не читался и в логах не
    появлялся; сенсор и Windows/EFI не изменялись;
  - временный профиль `EFI/OC-S0IX-NTID` удалён, `refind.conf` восстановлен
    из `build/flash-backups/20261218-143502/refind.conf` (SHA-256
    `62e1c65c...`), `OC-S0IX/config.plist` не изменён, флешка размонтирована.
    Test kext остаётся в памяти до следующей штатной перезагрузки:
    `kmutil unload -b com.lzhoang2801.NativeTouchID` вернул
    `kext is in use or retained`; отдельная перезагрузка не требуется, при
    следующей штатной перезагрузке `default_selection "macOS - normal"`
    загрузит обычный профиль без `NativeTouchID`.

### Этап 4 — TLS-PSK, сессия, FDT, захват и декодирование изображения

Цель: получить стабильный захват изображения с GXFP5130 и сохранить его для
диагностики, ещё без биометрического matcher.

- Расширить `ntid_tls_psk`:
  - streaming handshake с фрагментацией/coalescing, повторный handshake;
  - потоковая расшифровка application records и накопление plaintext;
  - unit-тесты на TLS 1.2 PSK (RFC/сгенерированные векторы) и на разрезанные
    records; проверить необходимость server app encryption по трассе.
- Реализовать в daemon GXFP session:
  - загрузка PSK из `/var/db/NativeTouchID/gxfp5130.psk` (32 raw/64 hex, 0600);
  - `session_open`: chip ID, при `0x2208` — MilanL OTP/config bootstrap (на
    первом запуске только после подтверждения, что `0x90` не меняет PSK и
    безопасен; фиксировать точный blob/OTP);
  - `0xD0` + TLS handshake, FDT mode/status, dark capture, FPN;
  - `GET_IMAGE` (`0x20`), извлечение image chunk из TLS plaintext, CRC-проверка,
    decoder, FPN;
  - диагностический tool/команда для сохранения raw/decoded изображения
    (PNG/raw) в `--verbose`/`--tool capture`, с явным путём и без секретов.
- Критерии приёмки:
  - с валидным PSK TLS handshake проходит, FDT стабильно детектирует
    down/up, dark capture и обычный capture возвращают корректное изображение
    `176×54` (проверить визуально и по CRC/размеру);
  - повторный sleep/wake и close корректно выполняют cleanup (`D2`/power notify)
    без reset-команд, если они не согласованы;
  - PSK сенсора не изменён, Windows Hello продолжает работать (проверить при
    возможности на Windows-разделе);
  - при несовпадении PSK/ошибке handshake есть понятная диагностика и
    отсутствует автоматическая перезапись PSK.

**Статус реализации этапа 4 (код и synthetic-тесты готовы; live-проверка не выполнялась):**

- TLS/PSK streaming: `transport/ntid_tls_psk.{hpp,cpp}` — TLS 1.2 PSK
  handshake с фрагментацией/coalescing, повторный handshake, потоковая
  расшифровка application records; synthetic-тесты `Tests/gxfp5130_tls_tests.cpp`.
- Изображение/FDT: `sensors/gxfp5130/gxfp5130_image.{hpp,cpp}` (Goodix chunk,
  CRC32/MPEG2, decoder Milan/Chicago raw/nav/U16LE, FPN subtraction/stretch
  0..4095), `gxfp5130_fdt.{hpp,cpp}` (mode/status payloads, `WAIT_UP` retry
  750 мс × 20, reverse/UP); тесты `gxfp5130_image_tests`,
  `gxfp5130_fdt_tests`.
- PSK и MilanL bootstrap: `gxfp5130_psk.{hpp,cpp}` (32 raw/64 hex, regular
  non-symlink файл без group/other bits, без логирования секрета),
  `gxfp5130_milanl.{hpp,cpp}` (OTP/config template/checksum/patch только для
  chip `0x2208`).
- Session flow: `gxfp5130_transport_if.hpp`, `gxfp5130_session.{hpp,cpp}`
  (flush RX → chip ID → MilanL только для `0x2208` → `0xD0` → TLS handshake →
  FDT WAIT_UP → dark capture `0x20` → `Idle`; последующий capture с FPN;
  `shutdown(true)` отправляет best-effort `0x0E` notify + `0xD2` sleep cleanup
  с ACK expectation, без reset-команд; локальные ключи/буферы очищаются).
- Transport: `NTIDGxfpTransport` реализует `gxfp5130::Transport` и добавленные
  `sendAsyncCommand`, `sendAckCommand`, `uploadConfigMcu`.
- Интеграция в `NTIDGxfp5130Sensor`:
  - `open()` загружает PSK из `--opt psk-file=<path>` или
    `/var/db/NativeTouchID/gxfp5130.psk`, открывает session (`0xD0`) и
    запускает worker, который ведёт TLS/FDT/dark capture; локальный буфер PSK
    обнуляется сразу после `Session::open`;
  - `handleControlCommand`: `info`, `psk-info` (только путь/состояние, без
    секрета), `capture <path>` (асинхронный запрос worker'у, ожидание до 45 с);
  - `--tool capture <path>` (алиас `capture-pgm`): отдельная temporary
    session, explicit path, `.raw` → little-endian 16-bit, иначе 16-bit PGM
    (`P5`, maxval 4095, big-endian); `--opt psk-file=...` учитывается и в CLI;
  - `prepareForSleep()` останавливает worker и вызывает `shutdown(true)`
    (`0x0E`+`0xD2`), `handleWake()` перечитывает PSK/переинициализирует
    session; `close()` делает cleanup и освобождает ресурсы;
  - `statusSummary()` показывает chip id, `psk_source`, TLS/mode состояние и
    последнюю ошибку без PSK.
- Тесты: `Tests/gxfp5130_session_tests.cpp` (PSK file/permissions/symlink/
  directory/size, MilanL OTP/config/checksum/patch, synthetic TLS-PSK
  handshake, activation dark capture, encrypted capture/FPN, timeout,
  `pump()` RX/error, cleanup/no-cleanup) добавлены в `Tools/run_tests.sh`;
  `./Tools/run_tests.sh` — 5 бинарников зелёные; Debug/Release
  `xcodebuild ... CODE_SIGNING_ALLOWED=NO` собираются.
- **Не выполнялось live**: `0xD0`, `0x20`, `0xD2`, `0x0E`, а также MilanL
  `0xA6`/`0x90` на `0x2208` не отправлялись; валидный/актуальный PSK не
  получен (DPAPI blob требует Windows, актуальность cache не подтверждена).
  Live-проверка этапа 4 требует отдельного согласования и валидного PSK.
- Открытые вопросы этапа 4: поведение/таймауты `D4` и chunked RX > `0xE00`
  на реальном трафике, IRQ pin 75/PADCFG RMW; вопрос лицензий/matcher закрыт
  в этапе 5 собственной реализацией (см. ниже); responder lifecycle для
  GXFP5130 и установщик — этап 6.

### Этап 5 — SIGFM matcher и шаблоны

Цель: enrollment и match-on-host для GXFP5130.

- Принять решение по зависимостям и лицензиям (OpenCV/SIGFM), оформить в
  `docs` и сборке; при необходимости — отдельная библиотека/собственная
  реализация.
- Интегрировать SIGFM в `ntidd` (или отдельный target), реализовать:
  - конвертацию изображения 12-bit → 8-bit, извлечение и сравнение;
  - сериализацию/десериализацию шаблона, порог match/score, min_match и
    ratio/angle/length параметры;
  - enrollment на 16 образцов (или проверенный порог), progress/feedback
    callbacks;
  - хранение в `NTIDTemplateStore` под `driverID = gxfp5130` без пересечения с
    Milan/533C;
  - unit-тесты на синтетических/захваченных изображениях, проверка
    false-accept/false-reject на наборе.
- Критерии приёмки:
  - self-enroll и self-match проходят на реальном сенсоре с разумным score;
  - чужой палец/NULL дают no-match;
  - шаблон сериализуется/восстанавливается после перезапуска daemon;
  - существующий 533C matcher не затронут.

**Статус реализации этапа 5 (код и synthetic-тесты готовы; live-проверка не выполнялась):**

- Matcher: `matcher/gxfp5130/gxfp5130_matcher.{hpp,cpp}` — независимая
  BSD-3-Clause реализация без OpenCV/SIGFM-зависимостей (см. раздел 7):
  CLAHE 4×4/2.0, DoG scale-space, 128-байтовые дескрипторы, ratio test 0.85
  по евклидовым расстояниям, `min_match = 5`, `length_match = 0.05`,
  `angle_tol_rad = 0.10`, порог `40`, лимит 192 keypoints/кадр.
- Шаблон: собственный бинарный формат `GXFM` v1 (LE, dimensions,
  `enrolledSamples`, samples/keypoints с LE float, 128B descriptors,
  CRC32 IEEE, строгая валидация и лимиты 32 samples × 256 keypoints).
  Формат не совместим с libfprint/OpenCV `SigfmImgInfo` и не смешивается с
  Milan/533C благодаря `NTIDTemplateStore` (`driverID = gxfp5130`, opaque blob).
- `NTIDGxfp5130Sensor` интеграция:
  - `startEnroll`, `continueEnroll`, `startMatch` (декодирование gallery
    blobs через `deserializeTemplate`), `startPresenceDetect`,
    `cancelOperation` реализованы; `cancelOperation(0)` сбрасывает
    операцию, manual `capture` во время операции отклоняется;
  - worker после `activateComplete` вооружает FDT `WAIT_DOWN` только при
    активной операции; `fingerDown` → `onFingerDown` → `requestCapture`
    (кроме PresenceDetect) → `imageReady`/FPN-кадр → matcher →
    `onCaptureFeedback`/`onEnrollProgress`/`onEnrollCompleted`/
    `onEnrollFailed`/`onMatchResult`/`onNoMatch` → `armFingerUp` →
    `fingerUp` → `onFingerUp` → повторное вооружение `WAIT_DOWN`, пока
    операция активна; между операциями/при отмене используется локальный
    `Session::disarmFingerDetection()` без отправки команд сенсору;
  - enrollment target = `enrollSamples` дескриптора (16), progress
    считается по принятым образцам; adapted samples (до 8) обновляются и
    сериализуются для `extend-enroll`/adaptive update через существующий
    responder callback без изменений Milan-части и 533C;
  - при sleep/wake/close operation state и worker templates сбрасываются;
    PSK/сессия cleanup-путь этапа 4 не изменён.
- Тесты: добавлен `Tests/gxfp5130_matcher_tests.cpp` (synthetic geometry
  scanline/rotation/ratio 0.8 pass/0.9 reject, 176×54 и 176×120 synthetic
  fingerprint-like кадры, CLAHE low-contrast, shift, rot 10°/30°, wrong
  finger seeds no-match, 16-sample enrollment, adaptive cap/rotation,
  serialization roundtrip/determinism/magic/version/CRC/truncation/
  corruption/limits, empty gallery/template, threshold override);
  `gxfp5130_session_tests.cpp` дополнен проверкой `disarmFingerDetection`
  (локальный, без отправки `FDT_MODE`/`FDT_DOWN`/`FDT_UP`).
  `./Tools/run_tests.sh` — 6 бинарников зелёные; Debug и Release
  `xcodebuild ... CODE_SIGNING_ALLOWED=NO` собираются.
- **Не выполнялось live**: валидный PSK не получен, `0xD0`/`0x20`/`0xD2`/
  `0x0E` и FDT down/up на реальном сенсоре не запускались; self-enroll/
  match, чужой палец, сохранение/загрузка шаблона после перезапуска daemon,
  sleep/wake и калибровка порога `40` на реальных кадрах GXFP5130 не
  проверялись. Synthetic-тесты не заменяют проверку на сенсоре. Открытые
  вопросы: производительность matcher на устройстве, поведение FDT
  `WAIT_DOWN`/`WAIT_UP` при удержании пальца и отмене, обработка ошибок
  сессии/отключения сенсора в responder (этап 6).

### Этап 6 — полная интеграция Touch ID, установщик и проверка системы

Цель: рабочий нативный Touch ID в System Settings, sudo/PAM и `ntidctl`.

- Довести `NTIDBridgeResponder`/lifecycle под GXFP5130:
  - finger down/up, enroll progress/complete/fail, match/no-match, cancel,
    sleep/wake, detach/reconnect;
  - проверить, что responder не делает предположений о Milan API.
- Адаптировать `Tools/install_daemon.sh`:
  - обнаружение `gxfp5130` (transport=acpi/non-USB);
  - проверка `gxfp5130.psk`/`.dpapi` и `psk_sha256=` без утечки PSK;
  - не запускать провижининг сенсора; сохранить сценарий Windows DPAPI для
    Windows Hello;
  - опции установки/удаления и бэкап текущих файлов.
- Обновить README/доки (поддерживаемые сенсоры, ограничения, пути PSK,
  диагностика, восстановление).
- Провести согласованное тестирование на macOS 15.8.3:
  - `sudo -v`/PAM, System Settings → Touch ID, `ntidctl`;
  - enroll/match/no-match, sleep/wake, reboot;
  - проверить отсутствие конфликтов с VoodooGPIO/VoodooI2C и стабильность
    после 10+ циклов.
- Критерии приёмки:
  - enrollment и разблокировка через Touch ID работают в System Settings,
    sudo/PAM и `ntidctl`;
  - 533C-путь регрессионно не сломан (сборка/тесты/проверка кода);
  - документирован план восстановления и отката (kext/daemon/PSK/конфиг).

**Статус реализации этапа 6 (код, synthetic/unit-тесты и сборка готовы; live-проверка не выполнялась):**

- Lifecycle/ошибки responder:
  - в `NTIDSensorCallbacks` добавлен аддитивный optional callback
    `onOperationFailed(uint64_t opId, const std::string &reason)`;
    `ntid_daemon_main.cpp` связывает его с
    `NTIDBridgeResponder::handleSensorOperationFailed()`;
  - `NTIDBridgeResponder::onQueueSensorOperationFailed()` валидирует
    `opId`/`activeOp_`, логирует ошибку, полностью сбрасывает active state
    (`UID`/`UUID`/ACM/extend/флаги), вызывает `sensor_->cancelOperation(opId)`
    и отправляет `BM_ORDINAL_ENROLL_CANCELLED` / `BM_ORDINAL_MATCH_CANCELLED` /
    `BM_ORDINAL_PRESENCE_DETECT_CANCELLED`; `resetActiveOp()` очищает все
    связанные поля; `replaceActiveOp()` перед новым `Enroll`/`Match`/
    `PresenceDetect` отменяет предыдущую операцию драйвера, чтобы stale
    callbacks не попадали в новый `opId`;
  - control-команды драйвера (включая ручной `capture`, ожидающий касание до
    45 с) вынесены в отдельную serial-очередь `sensorControlQueue_`;
    базовые `status`/`sensors`/`list`/`clear` остаются на bridge-очереди,
    поэтому ожидание capture не блокирует cancel/BridgeXPC/sleep-wake;
    `stopOnQueue()` дожидается завершения очереди драйвера.
- Worker `NTIDGxfp5130Sensor`:
  - добавлена явная машина `FingerFlow` (`Idle`/`WaitDown`/`Capturing`/`WaitUp`)
    с `flowOpId`, `flowMode` и `fingerDownLatched`; `onFingerDown` и
    `onFingerUp` парно сбалансированы при нормальном завершении, отмене,
    ошибке `armFingerUp`/`requestCapture`, смене операции, sleep и close;
    устаревшие `imageReady` для неактивного `opId` отбрасываются без
    обработки; `WaitDown` при отмене/замене операции снимается локально без
    команд сенсору; `WaitUp` при завершении/отмене операции снимается
    локально с немедленным сбалансированным `onFingerUp`, не дожидаясь
    FDT retry/timeout;
  - `Session::disarmFingerDetection()` сбрасывает локальный `FdtFlow` в
    `Idle`/`Capturing`/`WaitFinger*` без отправки `FDT_MODE`/`FDT_DOWN`/`FDT_UP`
    (в `Capturing` режим сессии не меняется); повторное вооружение заново
    отправляет полный mode/down sequence;
  - fatal-ошибка `pump`/`events.error`: worker фиксирует `sessionFailed_`,
    `lastError_`, сбрасывает `activeOpId_`/`requestedMode_`/gallery/templates,
    завершает pending/current manual capture, снимает `onFingerUp`, выполняет
    best-effort `Session::shutdown(true)` (`0x0E` + `0xD2`, без reset-команд),
    затем ровно один раз вызывает `onOperationFailed`; ошибка `armFingerUp`
    после обработки кадра также сбрасывает операцию и уведомляет responder;
  - `close()` после join worker очищает callbacks; `prepareForSleep()` при
    активной операции уведомляет responder через `onOperationFailed` (операция
    отменяется в UI), сбрасывает manual capture и вызывает
    `shutdown(true)`; `handleWake()` перечитывает PSK, открывает/активирует
    новую сессию и worker либо помечает `sessionFailed_` с понятной ошибкой
    (повтор — на следующем sleep/wake или после перезапуска daemon).
- Установщик `Tools/install_daemon.sh`:
  - выбирает первый `present=1` из `--list-sensors` (для `gxfp5130` это
    `transport=acpi`); для `gxfp5130` не использует `psk_sha256=`/`extract-psk`
    (их нет в probe), проверяет локальный или установленный `gxfp5130.psk` на
    regular file без symlink, 32 raw/64 hex и размер входа перед чтением;
    устанавливает state-файл с `root:wheel 0600`; без валидного PSK не делает
    `launchctl bootstrap` и печатает инструкцию для Windows DPAPI/`decrypt_psk.bat`
    без вывода секрета;
  - после успешной установки удаляет временные `<DIR>/gxfp5130.psk`/`.dpapi`
    (как и для 533C), а 533C-ветка `extract-psk`/сверки hash сохранена;
  - добавлены `bash -n`-проверка и проверка helper-функций на временном
    каталоге (без `sudo`/установки).
- Проверки: `./Tools/run_tests.sh` — все 6 бинарников зелёные;
  `gxfp5130_session_tests.cpp` дополнен локальным disarm в `Idle`/`Capturing`;
  `xcodebuild -jobs 4 -scheme NativeTouchID -configuration Debug/Release build
  CODE_SIGNING_ALLOWED=NO` — `BUILD SUCCEEDED` для обеих конфигураций.
- **Live не выполнялось:** валидный PSK не получен, live `0xD0`/`0x20`/`0xD2`/
  `0x0E`, FDT down/up, enroll/match/no-match, System Settings/PAM/`sudo`,
  sleep/wake и установка LaunchDaemon не запускались. Открытые вопросы:
  handshake с реальным PSK, длинные MP/TLS-обмены, chunked RX > `0xE00`,
  IRQ pin 75, PADCFG RMW, таймауты `D4`, реальная точность matcher и порог
  `40`, поведение FDT при удержании пальца/отмене, совместимость с VoodooGPIO.

### 10.1 Live-чеклист этапа 6 (требует валидного PSK и явного согласования)

Статус: **не выполнялся; live-команды и `sudo` запрещены без отдельного
подтверждения пользователя.** Цель — проверить нативный Touch ID в System
Settings, sudo/PAM и `ntidctl`, не меняя EFI/OpenCore, NVRAM, Windows,
`/Library/Extensions` и прошивку сенсора.

**Предусловия:**

- Получен валидный `gxfp5130.psk` (32 raw или 64 hex), известен его SHA-256;
  если PSK расшифрован из `Goodix_Cache.bin` на Windows — отдельно отмечено,
  что актуальность cache не подтверждена, и PSK сенсора не перезаписывается.
- Снят бэкап текущих `/Library/LaunchDaemons/com.lzhoang2801.ntidd.plist`,
  `/usr/local/libexec/ntidd`, `/usr/local/bin/ntidctl`,
  `/var/db/NativeTouchID` и `/etc/pam.d/sudo_local` (если есть) на
  пользовательский диск; известен план отката из раздела 11.
- Есть явное подтверждение на: `sudo`, временную загрузку test kext
  (`kmutil load --bundle-path ...` без правки EFI/`/Library/Extensions`),
  запуск/остановку daemon, sleep/wake и live-команды `0xD0`/`0x20`/`0xD2`/
  `0x0E` и FDT `WAIT_DOWN`/`WAIT_UP`. Отдельно запрещены `0xE0`, `0xA1`,
  `0x90` без согласования, upload/provisioning PSK, запись в `GPI0` и любые
  изменения EFI/NVRAM/Windows.

**Шаги (каждый — только после подтверждения):**

1. Read-only до установки:
   - `kextstat | grep -i 'NativeTouchID\|VoodooGPIO'`;
   - `build/<Config>/ntidd/ntidd --list-sensors` (или установленный
     `/usr/local/libexec/ntidd --list-sensors`);
   - `... --sensor gxfp5130 --probe-only` — ожидаются `present=1`,
     `gpio_ready=1`, `bridge_ready=1`, ожидаемый `chip_id`/`vendor`; ничего не
     писать в сенсор при неуспехе.
2. Загрузить временный test kext только по согласованию; проверить
   `ioreg -l -w0 | grep -i GXFP` и отсутствие изменений в EFI.
3. Установить daemon через `./install_daemon.sh` (проверит `gxfp5130.psk`,
   сделает бэкап и запустит LaunchDaemon) либо запустить `ntidd` вручную с
   согласованным `--opt psk-file=...`; проверить лог: `opened chip=0x...`,
   `activation complete: dark_frame=...`.
4. Read-only проверки: `sudo ntidctl status`, `sudo ntidctl info`,
   `sudo ntidctl psk-info`, `sudo ntidctl sensors`, `sudo ntidctl list` —
   убедиться, что `op=idle`, `sensor=gxfp5130...`, PSK не печатается.
5. System Settings → Touch ID & Password → Add Fingerprint: enroll должен
   принимать 16 образцов с progress/feedback; проверить успешный
   `BM_STATUS_ENROLL_RESULT`, затем сохранение шаблона в `ntidctl list`.
6. Match/разблокировка своим пальцем, no-match чужим пальцем/NULL,
   adaptive/extend-enroll (если доступно в UI), проверить отсутствие
   ложных accept и корректные `BM_STATUS_MATCH_RESULT`/no-match.
7. По согласованию включить PAM (`/etc/pam.d/sudo_local` из шаблона),
   проверить `sudo -v` с Touch ID и откат файла после теста.
8. Sleep/wake по согласованию: проверить логи cleanup `0x0E`/`0xD2`,
   повторный `activation complete` после wake, восстановление enroll/match;
   смоделировать отмену операции во время ожидания и во время capture.
9. Перезапуск daemon по согласованию (`launchctl kickstart -k ...`) и
   проверка, что шаблон сохранился и match снова работает; 10+ циклов
   unlock/reboot-sleep.
10. Только при отдельном согласовании — ручной
    `sudo ntidctl capture /tmp/ntid_gxfp_test.pgm` (проверяет `0xD0`/FDT/
    `0x20`, безопасно остановить при ошибке), затем удалить тестовый файл.
11. Завершить тест: остановить daemon, выгрузить test kext, удалить
    временные PSK/вывод capture, восстановить бэкапы/plist/PAM и проверить
    `kextstat`, `ioreg` и отсутствие изменений EFI/Windows/NVRAM. При
    необходимости штатной перезагрузки — только после согласования.

**Критерии приёмки live-этапа 6:** enrollment 16/16 и сохранение шаблона;
match/разблокировка System Settings; no-match чужим пальцем; `sudo -v`/PAM;
шаблон переживает перезапуск daemon; sleep/wake и отмена операции без
зависших finger-событий/операций; нет reset/PSK-write команд и изменений
EFI/NVRAM/Windows; 533C-путь проходит сборку/тесты и не регрессирует.
**При ошибке:** остановить daemon, не отправлять reset/upload PSK, выгрузить
test kext и восстановить бэкап по разделу 11; зафиксировать логи без PSK.

---

## 11. План восстановления перед загрузкой kext/daemon

Перед любым `sudo`, установкой, загрузкой kext/daemon или перезагрузкой
запросить явное подтверждение и выполнить бэкап/проверку:

1. **Зафиксировать текущее состояние (read-only):**
   - `kextstat | grep -i 'NativeTouchID\|VoodooGPIO'`;
   - проверить наличие `/Library/Extensions/NativeTouchID.kext`,
     `/Library/LaunchDaemons/com.lzhoang2801.ntidd.plist`,
     `/usr/local/libexec/ntidd`, `/usr/local/bin/ntidctl`,
     `/var/db/NativeTouchID`;
   - сохранить вывод `ioreg -l -w0 -p IODeviceTree -n SPBA` (или актуальный
     `IOACPIPlane`-дамп `SPBA`) и `log show --last 5m` при необходимости.
   - На момент подготовки этапа 2 перечисленные файлы NativeTouchID в системе
     отсутствуют; загружен только `org.coolstar.VoodooGPIO`.
2. **Бэкап на пользовательский диск** (не в EFI и не в `/Library`):
   создать каталог вида `/Users/line/Desktop/NativeTouchID-backup-<timestamp>/`
   и скопировать туда существующие kext/daemon/plist/`/var/db/NativeTouchID`
   (если появятся), а также текущие логи. EFI/OpenCore, NVRAM, Windows-раздел
   и прошивку сенсора не изменять.
3. **Загрузка только для теста после согласования:**
   - не добавлять kext в OpenCore EFI и не трогать `config.plist`;
   - использовать отдельную сборку из `build/<Config>/NativeTouchID/NativeTouchID.kext`
     и точечную загрузку через `kmutil load --bundle-path ...` (или
     `kextutil` по согласованию);
   - daemon запускать вручную/через временный plist только после проверки
     `--list-sensors` и `--probe-only --sensor gxfp5130`; `--probe-only`
     выполнять первым, без установки LaunchDaemon.
4. **Откат без переустановки системы:**
   - остановить daemon: `sudo launchctl bootout system/com.lzhoang2801.ntidd`
     (если временный plist загружен);
   - выгрузить kext: `sudo kmutil unload -b com.lzhoang2801.NativeTouchID`
     (или `sudo kextunload <path>` для соответствующей сборки);
   - при необходимости перезагрузиться с boot-arg `-ntidoff` (Lilu
     `bootargOff` уже поддерживает его) — добавление boot-arg в OpenCore
     NVRAM требует отдельного явного подтверждения;
   - восстановить файлы из бэкапа либо удалить временные тестовые копии;
   - проверить `kextstat`, отсутствие `GXFP5130Service`/`GXFP5130UserClient`
     в `ioreg`, работу `VoodooGPIO` и отсутствие изменений в EFI/Windows.
5. **Критерий безопасности:** если после загрузки `SPBA` не матчится, `_CRS`
   не разобран или `GHPO(304/301)!=1`, зафиксировать диагностику и не
   запускать TX/команды; не писать в `GPI0` напрямую и не использовать
   `SHPO`/`A1`/`E0`/upload PSK без отдельного плана.

---

## 12. Источники (локально, в `research/`, не коммитятся)

- `research/gxfp5130-linux/` (commit `2648a85`): kernel transport/GPIO/MMIO,
  `libfprint/libfprint/drivers/gxfpmoc/` (протокол, session, FDT, TLS, decoder,
  sensor_cfg, production_cmd), `libfprint/libfprint/sigfm/`,
  `libfprint/libfprint/drivers/gxfp.c`, `userspace/PSK.md`.
- `research/gxfpmoc/` (commit `2ca07e9`) — снимок gxfpmoc; сверять с
  `gxfp5130-linux/libfprint/...` при расхождениях.
- `research/gxfp_linux_driver/` (commit `14e200a`, deprecated) — ранний драйвер.
- `research/goodix-fingerprint-spi-linux/` (commit `7b82848`) — GXFP51A0/SPI1,
  **не смешивать** с GXFP5130.
- ACPI: временный DSL/AML dump и `iasl`/`acpiexec` из
  `/Users/line/Documents/Codex/2026-11-22/rfr/work/tools/`.
- NativeTouchID: `NativeTouchID/kext/*`, `NativeTouchID/common/NativeTouchIDShared.h`,
  `NativeTouchID/daemon/**`, `Tools/install_daemon.sh`, `Tools/decrypt_psk.bat`,
  `NativeTouchID.xcodeproj/project.pbxproj`.
